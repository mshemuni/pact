"""Checks on a client certificate and its private key, before pact uses them (todo.md 1.4).

``check_client_certificate()`` reads a certificate and its key and reports what
is wrong:

- a file that can't be read, or isn't a certificate or a key;
- a password that is missing, not needed or wrong;
- a key that doesn't match the certificate;
- a certificate that isn't valid today;
- a certificate that isn't made for client authentication.

The key is in a separate PEM or DER file, in the certificate's own PEM file,
or, with the certificate, in one PKCS#12 file (``.p12`` / ``.pfx``).

Each finding names the part it is about, so a connector can report it on the
right setting, and there is at most one finding per part. The texts are
marked for translation; their values are never secret.

The pilot's other checks (the chain to the issuing CA, a DNS name equal to
the machine's FQDN) are for enrolled machine certificates and come with the
certificate store.
"""

import enum
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID

from pact.i18n import N_

# A PKCS#12 file is a DER SEQUENCE whose content starts with the PKCS#7 "data" type
# (OID 1.2.840.113549.1.7.1). Used only to tell "wrong password" from "not PKCS#12".
_PKCS7_DATA_OID = bytes.fromhex("06092a864886f70d010701")

# Errors cryptography raises for data it can't read.
_UNREADABLE = (ValueError, UnsupportedAlgorithm)


class Part(enum.StrEnum):
    """What a finding is about."""

    CERTIFICATE = "certificate"  # the certificate file, or the whole PKCS#12 file
    KEY = "key"  # the separate private key file
    PASSWORD = "password"  # the password of the key or of the PKCS#12 file


@dataclass(frozen=True)
class Finding:
    """One thing wrong with a part. ``template`` is in pact's gettext domain."""

    part: Part
    template: str
    values: dict[str, object] = field(default_factory=dict, hash=False)


def _read(path: str | os.PathLike) -> bytes | None:
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def _load_certificate(data: bytes) -> x509.Certificate | None:
    for load in (x509.load_pem_x509_certificate, x509.load_der_x509_certificate):
        try:
            return load(data)
        except _UNREADABLE:
            continue
    return None


def _looks_like_pkcs12(data: bytes) -> bool:
    return data[:1] == b"\x30" and _PKCS7_DATA_OID in data[:64]


def _holds_pem_key(data: bytes) -> bool:
    return b"PRIVATE KEY-----" in data


def _same_key(key, certificate: x509.Certificate) -> bool:
    def spki(public_key) -> bytes:
        return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    return spki(key.public_key()) == spki(certificate.public_key())


def _is_encrypted(load: Callable, data: bytes) -> bool:
    """Whether a key needs a password: loading it without one raises ``TypeError``."""
    try:
        load(data, None)
    except TypeError:
        return True
    except _UNREADABLE:
        return False
    return False


def _load_key(data: bytes, password: bytes | None):
    """The private key, or the ``Finding`` that says why it can't be read."""
    load = serialization.load_pem_private_key if b"-----BEGIN" in data else serialization.load_der_private_key
    try:
        return load(data, password)
    except TypeError:
        # cryptography raises TypeError for a password that is missing or not needed.
        if password is None:
            return Finding(Part.PASSWORD, N_("required, since the key is encrypted"))
        return Finding(Part.PASSWORD, N_("leave it empty: the key isn't encrypted"))
    except _UNREADABLE:
        if password is not None and _is_encrypted(load, data):
            return Finding(Part.PASSWORD, N_("wrong password"))
        return Finding(Part.KEY, N_("not a private key: use PEM or DER"))


def _load_pkcs12(data: bytes, password: bytes | None):
    """``(key, certificate)``, or the ``Finding`` that says why they can't be read."""
    # Without a password, try none and the empty one: tools differ in which they use.
    for attempt in [password] if password is not None else [None, b""]:
        try:
            key, certificate, _ = pkcs12.load_key_and_certificates(data, attempt)
        except _UNREADABLE:
            continue
        # Without a key, cryptography returns a certificate as an "additional" one, so check the key first.
        if key is None:
            return Finding(Part.CERTIFICATE, N_("the PKCS#12 file holds no private key"))
        if certificate is None:
            return Finding(Part.CERTIFICATE, N_("the PKCS#12 file holds no certificate"))
        return key, certificate
    if password is None:
        return Finding(Part.PASSWORD, N_("required, since the key is encrypted"))
    return Finding(Part.PASSWORD, N_("wrong password"))


def _check_certificate(certificate: x509.Certificate, now: datetime) -> Finding | None:
    """Today within the validity dates, and client authentication allowed."""
    if now < certificate.not_valid_before_utc:
        date = certificate.not_valid_before_utc.date().isoformat()
        return Finding(Part.CERTIFICATE, N_("not valid until {date}"), {"date": date})
    if now > certificate.not_valid_after_utc:
        date = certificate.not_valid_after_utc.date().isoformat()
        return Finding(Part.CERTIFICATE, N_("expired on {date}"), {"date": date})
    try:
        usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return None  # no list of uses: every use is allowed
    if not {ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE} & set(usages):
        return Finding(Part.CERTIFICATE, N_("not made for client authentication"))
    return None


def holds_key(path: str | os.PathLike) -> bool:
    """Whether the certificate file also holds its private key: PKCS#12, or PEM with a key. Never raises."""
    data = _read(path)
    if data is None:
        return False
    if _load_certificate(data) is None:
        return _looks_like_pkcs12(data)
    return _holds_pem_key(data)


def check_client_certificate(
    certificate: str | os.PathLike,
    private_key: str | os.PathLike | None = None,
    password: str | None = None,
    now: datetime | None = None,
) -> list[Finding]:
    """Everything wrong with a client certificate and its key, at most one finding per part.

    ``private_key`` is the key's own file, or ``None`` when the certificate
    file holds the key. ``password`` decrypts the key or the PKCS#12 file.
    An empty list means the certificate can be used. Never raises for a bad
    file; the password never appears in a finding.
    """
    now = now or datetime.now(UTC)
    secret = password.encode() if password else None
    data = _read(certificate)
    if data is None:
        return [Finding(Part.CERTIFICATE, N_("can't be read"))]

    findings: list[Finding] = []
    loaded = _load_certificate(data)

    if loaded is None:  # not PEM or DER: a PKCS#12 file holding the certificate and the key
        if not _looks_like_pkcs12(data):
            return [Finding(Part.CERTIFICATE, N_("not a certificate: use PEM, DER or PKCS#12"))]
        if private_key is not None:
            findings.append(Finding(Part.KEY, N_("leave it empty: the certificate file holds the key")))
        result = _load_pkcs12(data, secret)
        if isinstance(result, Finding):
            return findings + [result]
        key, loaded = result
        if not _same_key(key, loaded):
            return findings + [Finding(Part.CERTIFICATE, N_("the key in the certificate file doesn't match the certificate"))]
        problem = _check_certificate(loaded, now)
        return findings + ([problem] if problem else [])

    problem = _check_certificate(loaded, now)
    if problem:
        findings.append(problem)

    if private_key is not None:
        key_data = _read(private_key)
        if key_data is None:
            return findings + [Finding(Part.KEY, N_("can't be read"))]
        key_part = Part.KEY
    elif _holds_pem_key(data):
        key_data, key_part = data, Part.CERTIFICATE  # the key is in the certificate's own PEM file
    else:
        return findings + [Finding(Part.KEY, N_("required, since the certificate file holds no key"))]

    key = _load_key(key_data, secret)
    if isinstance(key, Finding):
        if key.part is Part.KEY:
            key = Finding(key_part, key.template, key.values)
        if not any(f.part is key.part for f in findings):
            findings.append(key)
    elif not _same_key(key, loaded) and not any(f.part is key_part for f in findings):
        if key_part is Part.KEY:
            findings.append(Finding(Part.KEY, N_("doesn't match the certificate")))
        else:
            findings.append(Finding(Part.CERTIFICATE, N_("the key in the certificate file doesn't match the certificate")))
    return findings
