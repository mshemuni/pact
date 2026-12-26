"""Certificates from an EST server (RFC 7030, todo.md 1.6, #120).

EST (Enrollment over Secure Transport) is a standard way to request a
certificate over HTTPS, mostly from CAs other than AD CS. It needs no domain.

The first request is made with a user name and a password. A renewal is logged
in with the certificate in use while that is valid, and needs the password only
if the server asks for it all the same. The conversation is in
``pardus_connector.enrollment.est_client``, a separate process with a time
limit. This module starts it and makes sense of the server's answer.

An EST server gives a request that has to wait for approval no number. The same
request is sent again instead, and the server recognizes it (RFC 7030, 4.2.3).
Any other request whose result isn't known is never repeated: a server may
issue another certificate for it (seen with ``estserver``).
"""

import base64
import contextlib
import logging
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.client import ACCEPTED, OK, SERVICE_UNAVAILABLE, UNAUTHORIZED
from pathlib import Path
from typing import ClassVar

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from pardus_connector import utils as root_utils
from pardus_connector.certificate_store import Enrollment
from pardus_connector.certificates import load_certificate, load_issuers
from pardus_connector.enrollment import utils
from pardus_connector.enrollment.base import Answer, Connection, EnrollmentSource, common_name, sign_request
from pardus_connector.enrollment.exchange import Exchange, run_process
from pardus_connector.enrollment.kerberos import machine_name
from pardus_connector.enrollment.utils import Checker, Fixer, Outcome
from pardus_connector.errors import EnrollmentFailed, EnrollmentPasswordMissing, EnrollmentPasswordRefused
from pardus_connector.passwords import StoredPassword

log = logging.getLogger(__name__)

# Gives a task to the process that talks to the server.
Talker = Callable[[Mapping[str, object]], Exchange]


def talk_to_server(task: Mapping[str, object]) -> Exchange:
    """Run ``pardus_connector.enrollment.est_client``."""
    return run_process(utils.EST_COMMAND, task)


@dataclass(frozen=True)
class EstSettings:
    """One EST server and what to ask it for. The password isn't here, but in a ``StoredPassword``."""

    server: str  # its host name, and its port if that isn't 443
    ca: Path  # the file with the CA of the server's own certificate, PEM or DER
    issuer: Path  # the file with the issuing CA's certificate
    user: str  # who requests the first certificate
    label: str = ""  # an extra part of the address, for servers that have several CAs
    dns_name: str = ""  # for whom; by default, the machine's full name
    key_size: int = utils.KEY_SIZE

    def __post_init__(self) -> None:
        for name in ("ca", "issuer"):
            object.__setattr__(self, name, Path(getattr(self, name)))
        if not Checker.is_server(self.server):
            raise ValueError("server must be a host name, with a port if needed")
        if self.label and not Checker.is_est_label(self.label):
            raise ValueError("label must be one part of a web address")
        if self.dns_name and not Checker.is_host_name(self.dns_name):
            raise ValueError("dns_name must be a host name")
        if not Checker.is_key_size(self.key_size):
            raise ValueError(f"key_size must be {utils.KEY_SIZE_MIN} to {utils.KEY_SIZE_MAX} bits")

    @property
    def address(self) -> tuple[str, int]:
        host, _, port = self.server.partition(":")
        return host, int(port or utils.EST_PORT)

    @property
    def name(self) -> str:
        """The server, for people and for the store's records."""
        return self.name_of(self.server, self.label)

    @staticmethod
    def name_of(server: str, label: str) -> str:
        """The same address always gets the same name. It also takes settings that are wrong."""
        return server.lower().removesuffix(f":{utils.EST_PORT}") + (f"/{label}" if label else "")


class EstSource(EnrollmentSource):
    """A CA behind an EST server."""

    gives_numbers: ClassVar[bool] = False

    def __init__(
        self,
        settings: EstSettings,
        talk: Talker = talk_to_server,
        own_name: Callable[[], str] = machine_name,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.settings = settings
        self.issuer = settings.issuer
        self.key_size = settings.key_size
        self.password = StoredPassword(settings.name, settings.user)
        self._talk = talk
        self._own_name = own_name
        self._now = now

    @property
    def name(self) -> str:
        return self.settings.name

    def dns_name(self) -> str:
        return self.settings.dns_name.lower() or self._own_name()

    def build_request(self, key: rsa.RSAPrivateKey, name: str, current: Enrollment | None) -> bytes:
        """A request with the machine's name as a DNS name too: this CA has no directory to take it from.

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

    @contextlib.contextmanager
    def connect(self, current: Enrollment | None = None) -> Iterator["EstConnection"]:
        yield EstConnection(self, current if self.renewable(current) is not None else None, self._talk)


@dataclass(frozen=True)
class EstConnection(Connection):
    """``current`` is the certificate to log in with, if there is one. The server is only contacted by the methods."""

    source: EstSource
    current: Enrollment | None
    talk: Talker = field(repr=False)

    def check(self) -> None:
        """Find out whether the server is there, is the right one, and takes the certificate, before a request is made."""
        if self.current is None and self.source.password.is_refused():
            raise EnrollmentPasswordRefused(source=self.source.name, user=self.source.settings.user)
        exchange = self.talk(self._task(utils.EST_CA_CERTIFICATES))
        if exchange.answer is None:
            raise EnrollmentFailed(source=self.source.name, reason=exchange.reason)
        # Whatever it answers, it let us in. A wrong label shows with the request itself.

    def request(self, csr: bytes) -> Answer:
        password = None if self.source.password.is_refused() else self.source.password.read()
        login = {"user": self.source.settings.user, "password": password} if password is not None else {}
        operation = utils.EST_ENROLL if self.current is None else utils.EST_RENEW
        exchange = self.talk(self._task(operation) | login | {"csr": base64.b64encode(csr).decode()})
        if not exchange.sent:
            raise EnrollmentFailed(source=self.source.name, reason=exchange.reason)
        if exchange.answer is None:
            return Answer(Outcome.UNCLEAR, reason=exchange.reason)
        if exchange.answer.get("status") == UNAUTHORIZED:
            self._not_let_in(password, bool(exchange.answer.get("logged_in")))
        return _understand(exchange.answer, csr)

    def ask_again(self, pending: Enrollment) -> Answer:
        """Send the same request again, which is how EST asks what became of it."""
        return self.request(pending.request)

    def _not_let_in(self, password: str | None, logged_in: bool) -> None:
        """The server wants a login that we don't have, or refused ours. Either way, it took no request."""
        name, user = self.source.name, self.source.settings.user
        if password is not None and logged_in:
            self.source.password.refuse(password)
        if self.source.password.is_refused():
            raise EnrollmentPasswordRefused(source=name, user=user)
        if password is None:
            raise EnrollmentPasswordMissing(source=name, user=user)
        raise EnrollmentFailed(source=name, reason="the server takes neither Basic nor Digest logins, or wants another one")

    def _task(self, operation: str) -> dict[str, object]:
        settings = self.source.settings
        host, port = settings.address
        label = f"/{settings.label}" if settings.label else ""
        trusted = [certificate.public_bytes(serialization.Encoding.PEM).decode() for certificate in load_issuers(settings.ca)]
        task = {"host": host, "port": port, "path": f"{utils.EST_PATH}{label}/{operation}", "ca": "".join(trusted)}
        if self.current is not None:
            task |= {"certificate": str(self.current.certificate), "key": str(self.current.private_key)}
        return task


def _understand(answer: Mapping[str, object], csr: bytes) -> Answer:
    """What the server made of the request, from its HTTP status (RFC 7030, 4.2.3)."""
    status = answer.get("status")
    if status == OK:
        certificate = _certificate_for(csr, _decode(answer.get("body")))
        if certificate is None:
            return Answer(Outcome.UNCLEAR, reason="the answer holds no certificate for this request")
        return Answer(Outcome.ISSUED, certificate.public_bytes(serialization.Encoding.DER))
    if status == ACCEPTED:
        log.info("the EST server says that the request waits, and to ask again after: %s", answer.get("retry_after") or "-")
        return Answer(Outcome.WAITING)
    if isinstance(status, int) and (300 <= status < 500 or status in (SERVICE_UNAVAILABLE, 501)):
        return Answer(Outcome.REFUSED, reason=_reason(answer))  # it says itself that it didn't take the request
    return Answer(Outcome.UNCLEAR, reason=_reason(answer))  # such as a gateway that didn't get the CA's answer


def _certificate_for(csr: bytes, body: bytes) -> x509.Certificate | None:
    """The certificate for the request's key, among those in an answer. Some servers send the CA's along."""
    text = re.sub(rb"-----[A-Z0-9 ]+-----|\s", b"", body)
    try:
        data = body if body[:1] == b"\x30" else base64.b64decode(text, validate=True)
        found = pkcs7.load_der_pkcs7_certificates(data)
        wanted = x509.load_der_x509_csr(csr).public_key()
        return next((each for each in found if each.public_key() == wanted), None)
    except root_utils.UNREADABLE_ERRORS:  # what base64 raises is a ValueError too
        return None


def _reason(answer: Mapping[str, object]) -> str:
    """The status, and what the server says about it."""
    said = f"HTTP {answer.get('status')} {answer.get('phrase') or ''}"
    if answer.get("location"):
        said += f", to {answer['location']}"
    if answer.get("type") == "text/plain" or not str(answer.get("type", "")).startswith(("text/", "application/")):
        said += f": {_decode(answer.get('body')).decode(errors='replace')}"
    return Fixer.to_line(said).removesuffix(":").strip()[: utils.REASON_MAX]


def _decode(body: object) -> bytes:
    try:
        return base64.b64decode(str(body or ""), validate=True)
    except ValueError:
        return b""
