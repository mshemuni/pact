"""Certificates from CAs that have no directory to take the machine's name from (todo.md 1.6, #120, #121).

With Active Directory, the CA looks up who asks. Any other CA has to be told, so
the request has the machine's name. While the certificate in use is valid, it is
the login for the next one, as both EST and SCEP provide for.
"""

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import ClassVar

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from pardus_connector import utils as root_utils
from pardus_connector.certificate_store import Enrollment
from pardus_connector.certificates import load_certificate
from pardus_connector.enrollment.base import EnrollmentSource, common_name, sign_request


class NamedSource(EnrollmentSource):
    """A CA that takes the machine's name from the request."""

    gives_numbers: ClassVar[bool] = False

    def __init__(
        self, issuer: Path, key_size: int, dns_name: str, own_name: Callable[[], str], now: Callable[[], datetime]
    ) -> None:
        """``dns_name`` is for whom. If it is empty, it is for what ``own_name`` says."""
        self.issuer = issuer
        self.key_size = key_size
        self._dns_name = dns_name.lower()
        self._own_name = own_name
        self._now = now

    def dns_name(self) -> str:
        return self._dns_name or self._own_name()

    def build_request(self, key: rsa.RSAPrivateKey, name: str, current: Enrollment | None) -> bytes:
        """A request with the machine's name as a DNS name too.

        In a renewal, the names have to be the same as in the current certificate (RFC 7030, 4.2.2).
        """
        old = self.renewable(current)
        if old is None:
            return sign_request(key, common_name(name), x509.SubjectAlternativeName([x509.DNSName(name)]))
        names = old.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        # Without a subject, only the other names say whose it is, so they are critical (RFC 5280).
        return sign_request(key, old.subject, names.value, names.critical)

    def renewable(self, current: Enrollment | None) -> x509.Certificate | None:
        """The current certificate, if a new one can be requested with it as the login.

        It must not have expired, and has to be for the name that the machine has now.
        """
        if current is None or not current.private_key.is_file():
            return None
        try:
            certificate = load_certificate(current.certificate.read_bytes())
            if certificate is None or self._now() > certificate.not_valid_after_utc:
                return None
            names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except (OSError, x509.ExtensionNotFound, x509.DuplicateExtension, *root_utils.UNREADABLE_ERRORS):
            return None
        own = [name.lower() for name in names.get_values_for_type(x509.DNSName)]
        return certificate if self.dns_name().lower() in own else None
