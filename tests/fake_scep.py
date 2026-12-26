"""A SCEP server together with strongSwan's ``pki``, which talks to it (#121).

``pki`` 6.0.1 was tried first, against Debian's ``scepserver`` and a server of
our own. What it prints here is what it printed there.
"""

import functools
import hashlib
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from conftest import DER, PEM, Authority
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pardus_connector.enrollment.scep import Printed

PASSWORD = "s3cret-Çhallenge"
AGENT = x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.1")
URL = "http://ca.example.org/scep"

REFUSED = "failInfo:     badRequest - transaction not permitted or supported\nreply status is not 'SUCCESS'"
WAITS = "  SCEP request pending, polling every 1 seconds up to 1 seconds\n  going to sleep for 1 seconds"
ENOUGH = "maximum poll time reached: 1 seconds"
LOST = "libcurl request failed [52]: Empty reply from server\ndid not receive a valid SCEP response: HTTP 0"
UNREACHABLE = (
    "libcurl request failed [7]: Failed to connect to ca.example.org port 80 after 0 ms: Could not connect to server\n"
    "did not receive a valid scep response: HTTP 0"
)
NO_FETCHER = (
    f"unable to fetch from {URL}?operation=GetCACert, no capable fetcher found\n"
    "did not receive a valid SCEP response: HTTP 0"
)


@functools.cache
def rsa_key(number=0):
    """Few and shared, as they take long to make."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def scep_ca(pki, name="SCEP CA", number=0, **options):
    """An ``Authority`` with an RSA key, so that requests can be encrypted for it."""
    return Authority(SimpleNamespace(key=lambda: rsa_key(number), cert_file=pki.cert_file), name, **options)


def server_certificate(ca, key=None, agent=True, encrypts=True, days_before=1, days_after=30, usage=None):
    """A certificate that a CA made for a SCEP server, or with ``agent=False`` for any PC."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent" if agent else "pc9.example.org")])
    usage = usage or (AGENT if agent else ExtendedKeyUsageOID.CLIENT_AUTH)
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
             "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")  # fmt: skip
    given = {"key_encipherment"} if encrypts else {"digital_signature"}
    return (
        ca._builder(name, key or rsa_key(1), days_before, days_after)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(x509.KeyUsage(**{each: each in given for each in names}), critical=True)
        .sign(ca.key, hashes.SHA256())
    )


@dataclass(frozen=True)
class Seen:
    """A request as the server got it."""

    kind: str  # "first" or "renewal"
    number: str  # its transaction ID
    password: str | None
    subject: str  # of a first request
    names: tuple[str, ...]
    cipher: str
    encrypted_for: x509.Certificate
    trusted: tuple[x509.Certificate, ...]


class ScepServer:
    """Takes the place of ``run_pki``."""

    def __init__(self, ca):
        self.ca = ca
        self.certificates = [ca.certificate]  # what it says are its own
        self.password = PASSWORD  # None if it needs none
        self.renews = True
        self.renewal_needs_password = False
        self.knows_aes = True
        self.approves = False  # whether a person has to approve each request
        self.approved, self.denied, self.waiting = set(), set(), set()
        self.issue = {}  # how the certificates are, for Authority.issue()
        self.seen = []
        self.issued = {}  # by transaction ID
        self.answers = []  # instead of its own to the next requests: (status, messages, output)
        self.looks = 0
        self.look = None  # an answer when its certificates are asked for: (status, messages)
        self.commands = []

    def __call__(self, arguments, password):
        self.commands.append(list(arguments))
        command, *rest = arguments
        options = {}
        for name, value in zip(rest[::2], rest[1::2], strict=True):
            options.setdefault(name, []).append(value)
        return self._certificates(options) if command == "--scepca" else self._request(options, password)

    def _certificates(self, options):
        self.looks += 1
        if self.look is not None:
            return Printed(*self.look[:1], messages=self.look[1])
        for number, each in enumerate(self.certificates):
            kind = "--caout" if each.issuer == each.subject else "--raout"
            Path(f"{options[kind][0]}-{number}.der").write_bytes(each.public_bytes(DER))
        return Printed(0, messages='Root CA cert "CN=SCEP CA"\nRoot CA cert is untrusted, valid until Dec 26 09:07:55 2036')

    def _request(self, options, password):
        key = serialization.load_pem_private_key(Path(options["--in"][0]).read_bytes(), None)
        number = hashlib.sha1(key.public_key().public_bytes(DER, serialization.PublicFormat.PKCS1)).hexdigest().upper()
        start = f"transaction ID: {number}"
        cipher = options.get("--cipher", ["aes"])[0]
        if cipher == "aes" and not self.knows_aes:
            return Printed(1, messages="AES_CBC encryption algorithm not supported by CA")
        renewal = "--cert" in options
        if renewal and not self.renews:
            return Printed(1, messages=f"{start}\nRenewal operation not supported by SCEP server")

        read = lambda name: x509.load_der_x509_certificate(Path(name).read_bytes())  # noqa: E731
        if renewal:
            old = x509.load_pem_x509_certificate(Path(options["--cert"][0]).read_bytes())
            old_key = serialization.load_pem_private_key(Path(options["--key"][0]).read_bytes(), None)
            assert old.public_key() == old_key.public_key() and "--dn" not in options
        self.seen.append(Seen(
            "renewal" if renewal else "first", number, password, "" if renewal else options["--dn"][0],
            tuple(options.get("--san", ())), cipher, read(options["--cacert-enc"][0]),
            tuple(read(each) for name in ("--cacert-sig", "--cacert") for each in options.get(name, ())),
        ))  # fmt: skip
        if self.answers:
            answer = self.answers.pop(0)
            if answer is not None:
                status, messages, *output = answer
                return Printed(status, *output or (b"",), messages=f"{start}\n{messages}")
        needs = self.password is not None and (not renewal or self.renewal_needs_password)
        if number in self.denied or (needs and password != self.password and number not in self.waiting):
            return Printed(1, messages=f"{start}\n{REFUSED}")
        if self.approves and number not in self.approved:
            self.waiting.add(number)
            return Printed(1, messages=f"{start}\n{WAITS}\n{start}\n{ENOUGH}")
        if number not in self.issued:
            self.issued[number] = self.ca.issue(key, names=tuple(options.get("--san", ())), **self.issue)
        done = f'{start}\nIssued certificate "CN=pc1.example.org"\nIssued certificate is trusted, valid from …'
        return Printed(0, self.issued[number].public_bytes(PEM), done)
