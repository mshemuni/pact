"""Checks on a client certificate and its private key, before pardus-connector uses them (todo.md 1.4).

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

``check_enrolled_certificate()`` adds what a certificate that pardus-connector requested
itself needs: it was issued by the expected CA, and it is for whom it was
requested. A machine's has a DNS name equal to the machine's full name, and a
user's has their principal name (UPN).
"""

import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID

from pardus_connector import utils
from pardus_connector.errors import IssuerUnreadable
from pardus_connector.i18n import N_
from pardus_connector.utils import Checker, Part

@dataclass(frozen=True)
class Finding:
    """One thing wrong with a part. ``template`` is in pardus-connector's gettext domain."""

    part: Part
    template: str
    values: dict[str, object] = field(default_factory=dict, hash=False)


def _read(path: str | os.PathLike) -> bytes | None:
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def load_certificate(data: bytes) -> x509.Certificate | None:
    """The PEM or DER certificate, or ``None`` if it isn't one."""
    for load in (x509.load_pem_x509_certificate, x509.load_der_x509_certificate):
        try:
            return load(data)
        except utils.UNREADABLE_ERRORS:
            continue
    return None


def _looks_like_pkcs12(data: bytes) -> bool:
    return data[:1] == b"\x30" and utils.PKCS7_DATA_OID in data[:64]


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
    except utils.UNREADABLE_ERRORS:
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
    except utils.UNREADABLE_ERRORS:
        if password is not None and _is_encrypted(load, data):
            return Finding(Part.PASSWORD, N_("wrong password"))
        return Finding(Part.KEY, N_("not a private key: use PEM or DER"))


def _load_pkcs12(data: bytes, password: bytes | None):
    """``(key, certificate)``, or the ``Finding`` that says why they can't be read."""
    # Without a password, try none and the empty one: tools differ in which they use.
    for attempt in [password] if password is not None else [None, b""]:
        try:
            key, certificate, _ = pkcs12.load_key_and_certificates(data, attempt)
        except utils.UNREADABLE_ERRORS:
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


def _check_certificate(certificate: x509.Certificate, now: datetime, behind: timedelta) -> Finding | None:
    """Today within the validity dates, and client authentication allowed. The PC's clock may be ``behind`` by that much."""
    if now + behind < certificate.not_valid_before_utc:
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
    if load_certificate(data) is None:
        return _looks_like_pkcs12(data)
    return _holds_pem_key(data)


def check_client_certificate(
    certificate: str | os.PathLike,
    private_key: str | os.PathLike | None = None,
    password: str | None = None,
    now: datetime | None = None,
    behind: timedelta = timedelta(0),
) -> list[Finding]:
    """Everything wrong with a client certificate and its key, at most one finding per part.

    ``private_key`` is the key's own file, or ``None`` when the certificate
    file holds the key. ``password`` decrypts the key or the PKCS#12 file.
    An empty list means the certificate can be used. Never raises for a bad
    file; the password never appears in a finding. ``behind`` is how much the
    PC's clock may be behind, for a certificate that isn't valid yet by it.
    """
    now = now or datetime.now(UTC)
    secret = password.encode() if password else None
    data = _read(certificate)
    if data is None:
        return [Finding(Part.CERTIFICATE, N_("can't be read"))]

    findings: list[Finding] = []
    loaded = load_certificate(data)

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
        problem = _check_certificate(loaded, now, behind)
        return findings + ([problem] if problem else [])

    problem = _check_certificate(loaded, now, behind)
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


def load_issuers(path: str | os.PathLike) -> list[x509.Certificate]:
    """The CA certificates in a PEM or DER file. Raises ``IssuerUnreadable`` if there are none."""
    data = _read(path) or b""
    try:
        return x509.load_pem_x509_certificates(data)
    except utils.UNREADABLE_ERRORS:
        certificate = load_certificate(data)
    if certificate is None:
        raise IssuerUnreadable(path=str(path))
    return [certificate]


def holds_certificate(path: object) -> bool:
    """Whether ``load_issuers()`` finds a certificate in a file."""
    try:
        return bool(load_issuers(path))  # type: ignore[arg-type]
    except IssuerUnreadable:
        return False


def is_issued_by(certificate: x509.Certificate, issuer: x509.Certificate, now: datetime) -> bool:
    """Whether ``issuer`` is a CA, valid today, that signed the certificate."""
    if not issuer.not_valid_before_utc <= now <= issuer.not_valid_after_utc:
        return False
    try:
        if not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return False
        certificate.verify_directly_issued_by(issuer)
    except (x509.ExtensionNotFound, InvalidSignature, TypeError, *utils.UNREADABLE_ERRORS):
        return False
    return True


def _names_like(name: str, certificate: x509.Certificate) -> list[str]:
    """The certificate's names of the same kind as ``name``: a user's principal names, or a machine's DNS names."""
    try:
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    if not Checker.is_principal_name(name):
        return names.get_values_for_type(x509.DNSName)
    others = names.get_values_for_type(x509.OtherName)
    texts = [_utf8_string(other.value) for other in others if other.type_id.dotted_string == utils.PRINCIPAL_NAME_OID]
    return [text for text in texts if text is not None]


def _utf8_string(data: bytes) -> str | None:
    """The text of an ASN.1 UTF8String in DER, or ``None`` if it isn't one. cryptography doesn't read other names."""
    if len(data) < 2 or data[0] != utils.UTF8_STRING_TAG:
        return None
    length, start = data[1], 2
    if length & 0x80:  # a long text: this says how many bytes the length has
        start += length & 0x7F
        length = int.from_bytes(data[2:start])
    if len(data) - start != length:
        return None
    try:
        return data[start:].decode()
    except UnicodeDecodeError:
        return None


def check_enrolled_certificate(
    certificate: str | os.PathLike,
    private_key: str | os.PathLike,
    issuers: Iterable[x509.Certificate],
    name: str,
    now: datetime | None = None,
) -> list[Finding]:
    """Everything wrong with a certificate that pardus-connector requested, at most one finding per part.

    On top of ``check_client_certificate()``: one of ``issuers`` (see
    ``load_issuers()``) signed the certificate itself, and it is for ``name``.
    That is the machine's full name, which must be one of its DNS names, or a
    user's principal name, which must be one of its principal names. It may
    be valid only from a little later than the PC's clock (``utils.CLOCK_BEHIND_MAX``).
    ``private_key`` is the key that pardus-connector made for the request. Never raises
    for a bad certificate or key.
    """
    now = now or datetime.now(UTC)
    try:
        findings = check_client_certificate(certificate, private_key, now=now, behind=utils.CLOCK_BEHIND_MAX)
        if any(f.part is Part.CERTIFICATE for f in findings):
            return findings
        loaded = load_certificate(_read(certificate) or b"")
        if loaded is None:
            return [*findings, Finding(Part.CERTIFICATE, N_("can't be read"))]
        if not any(is_issued_by(loaded, issuer, now) for issuer in issuers):
            return [*findings, Finding(Part.CERTIFICATE, N_("not issued by the expected CA"))]
        names = _names_like(name, loaded)
        if name.lower() not in [each.lower() for each in names]:
            values = {"name": name, "names": ", ".join(names) or "-"}
            return [*findings, Finding(Part.CERTIFICATE, N_("made for {names}, not for {name}"), values)]
    except (x509.DuplicateExtension, x509.UnsupportedGeneralNameType, *utils.UNREADABLE_ERRORS):
        # cryptography reads extensions only when they are asked for, so a damaged one shows up here.
        return [Finding(Part.CERTIFICATE, N_("a part of the certificate can't be read"))]
    return findings
