"""Shared test helpers: certificates and keys generated on the fly."""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


class Pki:
    """Writes certificates and keys into a temporary directory and returns their paths."""

    def __init__(self, directory):
        self.directory = directory
        self.pairs = 0

    @staticmethod
    def key():
        return ec.generate_private_key(ec.SECP256R1())  # fast to generate

    @staticmethod
    def certificate(key, *, days_before=1, days_after=30, usages=(ExtendedKeyUsageOID.CLIENT_AUTH,)):
        """A self-signed certificate for ``key``. ``usages=None`` leaves out the list of uses."""
        now = datetime.now(UTC)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pc1.example.org")])
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=days_before))
            .not_valid_after(now + timedelta(days=days_after))
        )
        if usages is not None:
            builder = builder.add_extension(x509.ExtendedKeyUsage(list(usages)), critical=False)
        return builder.sign(key, hashes.SHA256())

    def write(self, name, data):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def cert_file(self, certificate, name="cert.pem", encoding=PEM):
        return self.write(name, certificate.public_bytes(encoding))

    def key_file(self, key, name="key.pem", password=None, encoding=PEM, traditional=False):
        form = serialization.PrivateFormat.TraditionalOpenSSL if traditional else serialization.PrivateFormat.PKCS8
        encryption = (
            serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
        )
        return self.write(name, key.private_bytes(encoding, form, encryption))

    def pkcs12_file(self, key, certificate, name="client.p12", password=None):
        encryption = (
            serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
        )
        return self.write(name, pkcs12.serialize_key_and_certificates(b"client", key, certificate, None, encryption))

    def pair(self, password=None, **certificate_options):
        """A certificate and its key in two new PEM files."""
        self.pairs += 1
        key = self.key()
        return (
            self.cert_file(self.certificate(key, **certificate_options), f"cert{self.pairs}.pem"),
            self.key_file(key, f"key{self.pairs}.pem", password=password),
        )


class Authority:
    """A CA that issues certificates for machines, and for users with their principal name (UPN)."""

    def __init__(self, pki, name="Example CA", ca=True, days_before=100, days_after=1000):
        self.key = pki.key()
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.certificate = self._builder(self.name, self.key, days_before, days_after).add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        ).sign(self.key, hashes.SHA256())  # fmt: skip
        self.file = pki.cert_file(self.certificate, f"{name}-{self.certificate.serial_number}.pem")

    def _builder(self, subject, key, days_before, days_after):
        now = datetime.now(UTC)
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=days_before))
            .not_valid_after(now + timedelta(days=days_after))
        )

    def issue(
        self, key, names=("pc1.example.org",), usage=ExtendedKeyUsageOID.CLIENT_AUTH, days_before=1, days_after=30, user=None
    ):
        """``user`` is a principal name, which takes the place of the machine's ``names``."""
        builder = self._builder(x509.Name([]), key, days_before, days_after)
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        if user is not None:
            text = user.encode()
            other = x509.OtherName(x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), bytes([0x0C, len(text)]) + text)
            builder = builder.add_extension(x509.SubjectAlternativeName([other]), critical=False)
        elif names is not None:
            names = x509.SubjectAlternativeName([x509.DNSName(name) for name in names])
            builder = builder.add_extension(names, critical=False)
        return builder.sign(self.key, hashes.SHA256())


@pytest.fixture
def pki(tmp_path):
    directory = tmp_path / "pki"
    directory.mkdir()
    return Pki(directory)


@pytest.fixture
def ca(pki):
    return Authority(pki)
