"""Certificates from a SCEP server (RFC 8894, todo.md 1.6, #121).

SCEP (Simple Certificate Enrolment Protocol) does the same job as EST, and is
older: many network devices use it, and the Network Device Enrollment Service
(NDES) of AD CS speaks it. strongSwan's tool ``pki`` does the talking. This
module calls it and makes sense of what it prints.

SCEP usually runs over plain HTTP. The request, with the password in it, is
encrypted for a certificate that the server sends, so everything depends on whose
that is. It has to be the issuing CA's, or one that this CA made for handling
requests, or the one that an administrator gave. Any other certificate of the
same CA isn't enough: every PC has one, and could then read the password.

A renewal is signed with the certificate in use, and has no password at first.
Some servers want it all the same. SCEP has one answer for every refused request,
so it can't be told whether the password was wrong.

A server gives a request that has to wait for approval no number. The same
request is sent again instead, as the standard recommends (5.2). ``pki`` makes the
number of a request from its key, so it stays the same.
"""

import contextlib
import logging
import os
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pardus_connector import utils as root_utils
from pardus_connector.certificate_store import Enrollment
from pardus_connector.certificates import is_issued_by, load_certificate, load_issuers
from pardus_connector.enrollment import utils
from pardus_connector.enrollment.base import Answer, Connection
from pardus_connector.enrollment.kerberos import machine_name
from pardus_connector.enrollment.named import NamedSource
from pardus_connector.enrollment.utils import Checker, Fixer, Outcome
from pardus_connector.errors import (
    EnrollmentFailed,
    EnrollmentServerUntrusted,
    EnrollmentToolMissing,
    ScepRequestRefused,
)
from pardus_connector.passwords import StoredPassword

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Printed:
    """What ``pki`` gave back."""

    status: int | None  # None if it was stopped because it took too long, or couldn't be started
    output: bytes = field(default=b"", repr=False)
    messages: str = ""  # what it told, without what is of no interest

    @property
    def reason(self) -> str:
        """What went wrong, in its words."""
        found = next((match[1] for match in (each.search(self.messages) for each in utils.PKI_REASONS) if match), None)
        last = (self.messages.splitlines() or ["it ended without an answer"])[-1]
        return Fixer.to_line(found or last)[: utils.REASON_MAX]


# Runs ``pki`` with these arguments, and a password if there is one.
Pki = Callable[[Sequence[str], str | None], Printed]


def run_pki(arguments: Sequence[str], password: str | None = None) -> Printed:
    """Run strongSwan's ``pki``, for at most ``utils.CA_TIMEOUT`` seconds. Raises ``FileNotFoundError`` if it isn't there.

    The password goes to it in a file that is only in memory and has no name:
    everybody can read a program's arguments.
    """
    with contextlib.ExitStack() as stack:
        options, handed = [], []
        if password is not None:
            if not Checker.is_pki_text(password):
                raise ValueError("pki can't take this password")
            quote = "'" if '"' in password else '"'
            given = os.memfd_create("options")
            stack.callback(os.close, given)
            os.write(given, f"--password {quote}{password}{quote}\n".encode())
            options, handed = ["--options", f"/proc/self/fd/{given}"], [given]
        environment = {name: value for name, value in os.environ.items() if name != "LANGUAGE"} | {"LC_ALL": "C.UTF-8"}
        with subprocess.Popen(
            [*utils.PKI_COMMAND, *arguments, *options],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, pass_fds=handed,
        ) as process:  # fmt: skip
            try:
                output, errors = process.communicate(timeout=utils.CA_TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                # Reads the rest too, so what it told in the last moment isn't missed: it may have sent the request.
                output, errors = process.communicate()
                return Printed(None, messages=f"{_messages(errors)}\nno answer within {utils.CA_TIMEOUT} seconds".lstrip())
            except BaseException:
                process.kill()
                raise
    return Printed(process.returncode, output, _messages(errors))


def _messages(errors: bytes) -> str:
    lines = errors.decode(errors="replace").splitlines()
    return "\n".join(line for line in lines if line.strip() and not line.startswith(utils.PKI_NOISE))


@dataclass(frozen=True)
class ScepSettings:
    """One SCEP server and what to ask it for. The password isn't here, but in a ``StoredPassword``."""

    url: str
    issuer: Path  # the file with the issuing CA's certificate
    server_certificate: Path | None = None  # the file with the server's own one, if the CA's doesn't vouch for it
    dns_name: str = ""  # for whom; by default, the machine's full name
    key_size: int = utils.KEY_SIZE

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", Path(self.issuer))
        if self.server_certificate is not None:
            object.__setattr__(self, "server_certificate", Path(self.server_certificate))
        if not Checker.is_web_address(self.url):
            raise ValueError("url must be an address with http or https, and without a query")
        if self.dns_name and not Checker.is_host_name(self.dns_name):
            raise ValueError("dns_name must be a host name")
        if not Checker.is_key_size(self.key_size):
            raise ValueError(f"key_size must be {utils.KEY_SIZE_MIN} to {utils.KEY_SIZE_MAX} bits")

    @property
    def name(self) -> str:
        """The server, for people and for the store's records."""
        return self.name_of(self.url)

    @staticmethod
    def name_of(url: str) -> str:
        """The same address always gets the same name. It also takes one that is wrong."""
        scheme, colon, rest = url.partition("://")
        host, slash, path = rest.partition("/")
        port = {"http": ":80", "https": ":443"}.get(scheme.lower(), "")
        return f"{scheme.lower()}{colon}{host.lower().removesuffix(port)}{slash}{path}".rstrip("/")


class ScepSource(NamedSource):
    """A CA behind a SCEP server."""

    def __init__(
        self,
        settings: ScepSettings,
        pki: Pki = run_pki,
        own_name: Callable[[], str] = machine_name,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        super().__init__(settings.issuer, settings.key_size, settings.dns_name, own_name, now)
        self.settings = settings
        self.password = self.password_of(settings.url, settings.dns_name)
        self.now = now
        self._pki = pki

    @staticmethod
    def password_of(url: str, dns_name: str) -> StoredPassword:
        """SCEP knows no user names. A password is often good for one machine's name only, so there is one for each."""
        return StoredPassword(ScepSettings.name_of(url), dns_name.lower())

    @property
    def name(self) -> str:
        return self.settings.name

    def refusal(self, reason: str) -> ScepRequestRefused:
        return ScepRequestRefused(source=self.name, reason=reason)

    @contextlib.contextmanager
    def connect(self, current: Enrollment | None = None) -> Iterator["ScepConnection"]:
        with tempfile.TemporaryDirectory(prefix="pardus-connector-scep-") as directory:  # only for root
            yield ScepConnection(self, current if self.renewable(current) is not None else None, Path(directory), self._pki)


class ScepConnection(Connection):
    """``current`` is the certificate to renew, if there is one. ``directory`` is for files, and is deleted afterwards."""

    def __init__(self, source: ScepSource, current: Enrollment | None, directory: Path, pki: Pki) -> None:
        self._source = source
        self._current = current
        self._directory = directory
        self._pki = pki
        self._server: list[str] = []  # the arguments that name the server and its certificates

    def check(self) -> None:
        """Get the server's certificates, and find the one to encrypt the request for. That needs no password."""
        source, settings = self._source, self._source.settings
        received = self._directory / "received"
        received.mkdir()
        try:
            printed = self._pki(
                ["--scepca", "--url", settings.url, "--caout", f"{received}/ca", "--raout", f"{received}/ra", "--outform", "der"], None
            )  # fmt: skip
        except FileNotFoundError:
            raise EnrollmentToolMissing(source=source.name, package=utils.PKI_PACKAGE) from None
        except OSError as error:
            raise EnrollmentFailed(source=source.name, reason=error.strerror or str(error)) from None
        if utils.PKI_NO_HTTP.search(printed.messages):
            raise EnrollmentToolMissing(source=source.name, package=utils.PKI_HTTP_PACKAGE)
        certificates = [load_certificate(path.read_bytes()) for path in sorted(received.iterdir())]
        found = [certificate for certificate in certificates if certificate is not None]
        if not found:
            raise EnrollmentFailed(source=source.name, reason=printed.reason)

        issuers = load_issuers(settings.issuer)
        given = load_issuers(settings.server_certificate) if settings.server_certificate is not None else []
        encryption = self._for_requests(found, issuers, given)
        if encryption is None:
            log.error(
                "none of the certificates of %s is one to encrypt a request for: %s",
                source.name, "; ".join(certificate.subject.rfc4514_string() or "-" for certificate in found),
            )  # fmt: skip
            raise EnrollmentServerUntrusted(source=source.name)
        # The server signs its answer with its own certificate. pki has to get that one: it only follows the way up to a
        # root CA, which the issuing CA may not be. Any that the CA signed will do here, as the store checks the
        # certificate that is in the answer against the CA's again.
        now = source.now()
        signers = [each for each in found if not _is_ca(each) and any(is_issued_by(each, ca, now) for ca in issuers)]
        first, *others = [self._file(f"trusted{number}", each) for number, each in enumerate([*issuers, *given, *signers])]
        self._server = ["--url", settings.url, "--cacert-enc", self._file("encryption", encryption), "--cacert-sig", first]
        self._server += [argument for path in others for argument in ("--cacert", path)]

    def request(self, csr: bytes, key: Path | None) -> Answer:
        """A renewal goes without the password first, as the standard wants it (2.4).

        A second attempt is safe: nothing was issued if the server refused the first.
        """
        if key is None:
            raise ValueError("pki makes the request itself, so it needs the key")
        password = self._source.password.read()
        if self._current is None:
            return self._ask(csr, key, password)
        answer = self._ask(csr, key, None)
        if answer.outcome is Outcome.REFUSED and password is not None and self._current is not None:
            log.info("%s refused a renewal without the password, so it gets the password too: %s", self._source.name, answer.reason)
            answer = self._ask(csr, key, password)
        return answer

    def ask_again(self, pending: Enrollment) -> Answer:
        """Send the same request again. With the password, as it isn't known whether the server wanted it the first time."""
        self.check()
        return self._ask(pending.request, pending.private_key, self._source.password.read())

    def _ask(self, csr: bytes, key: Path, password: str | None) -> Answer:
        """Send one request. Raises ``EnrollmentFailed`` if the server surely didn't get it."""
        names = _names(csr)
        arguments = ["--scep", *self._server, "--in", str(key), "--outform", "pem"]
        arguments += ["--interval", str(utils.PKI_POLL), "--maxpolltime", str(utils.PKI_POLL)]
        arguments += [argument for name in names for argument in ("--san", name)]
        printed = self._run([*arguments, *self._login(names)], password)
        if not _was_sent(printed) and utils.PKI_NO_RENEWAL.search(printed.messages):
            log.info("%s doesn't renew certificates, so it is asked for a new one with the password", self._source.name)
            self._current = None
            printed = self._run([*arguments, *self._login(names)], self._source.password.read())
        if not _was_sent(printed):
            raise EnrollmentFailed(source=self._source.name, reason=printed.reason)
        return _understand(printed)

    def _login(self, names: Sequence[str]) -> list[str]:
        """The certificate to renew, whose subject the new one gets too, or else the subject."""
        if self._current is not None:
            return ["--cert", str(self._current.certificate), "--key", str(self._current.private_key)]
        name = names[0]
        # A name that is too long for a common name is in the request as a DNS name. pki wants a subject all the same.
        return ["--dn", f"CN={name if len(name) <= utils.COMMON_NAME_MAX else name.partition('.')[0]}"]

    def _run(self, arguments: Sequence[str], password: str | None) -> Printed:
        """Run ``pki``, again with 3DES if the server says that it knows no AES."""
        try:
            printed = self._pki(arguments, password)
            if not _was_sent(printed) and utils.PKI_NO_AES.search(printed.messages):
                printed = self._pki([*arguments, "--cipher", "des3"], password)
        except OSError as error:
            return Printed(None, messages=error.strerror or str(error))
        return printed

    def _for_requests(
        self, found: Sequence[x509.Certificate], issuers: Sequence[x509.Certificate], given: Sequence[x509.Certificate]
    ) -> x509.Certificate | None:
        """The certificate to encrypt a request for, among those that the server sent. ``None`` if none can be trusted with it."""
        now = self._source.now()
        cas = [each for each in found if each in issuers or _is_ca(each)]
        # With certificates of its own, the server is somebody other than the CA, and couldn't read what is for the CA.
        candidates = [each for each in found if each not in cas] or cas
        for each in candidates:
            valid = each.not_valid_before_utc <= now + root_utils.CLOCK_BEHIND_MAX and now <= each.not_valid_after_utc
            if not valid or not isinstance(each.public_key(), rsa.RSAPublicKey) or not _encrypts(each):
                continue
            if each in issuers or each in given or (_is_agent(each) and any(is_issued_by(each, ca, now) for ca in issuers)):
                return each
        return None

    def _file(self, name: str, certificate: x509.Certificate) -> str:
        path = self._directory / f"{name}.der"
        path.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
        return str(path)


def _is_ca(certificate: x509.Certificate) -> bool:
    try:
        return certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except (x509.ExtensionNotFound, *root_utils.UNREADABLE_ERRORS):
        return False


def _is_agent(certificate: x509.Certificate) -> bool:
    """Whether a certificate is for handling requests in the CA's name, and not just any that the CA issued."""
    try:
        usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except (x509.ExtensionNotFound, *root_utils.UNREADABLE_ERRORS):
        return False
    return any(usage.dotted_string in utils.REQUEST_AGENT for usage in usages)


def _encrypts(certificate: x509.Certificate) -> bool:
    """Whether it is one to encrypt for. A server often has a second certificate, for signing only."""
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        return usage.key_encipherment or usage.key_cert_sign  # many CAs that decrypt requests don't say so
    except x509.ExtensionNotFound:
        return True
    except root_utils.UNREADABLE_ERRORS:
        return False


def _names(csr: bytes) -> list[str]:
    """The DNS names in a request, for ``pki`` makes its own request with them."""
    request = x509.load_der_x509_csr(csr)
    return request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)


def _was_sent(printed: Printed) -> bool:
    """Whether the server may have got the request."""
    if utils.PKI_WAITS.search(printed.messages):
        return True  # it even has it, whatever came after that
    return bool(utils.PKI_SENDING.search(printed.messages)) and not utils.PKI_NOT_SENT.search(printed.messages)


def _understand(printed: Printed) -> Answer:
    """What became of a request that was sent."""
    if printed.status == 0 and load_certificate(printed.output) is not None:
        return Answer(Outcome.ISSUED, printed.output)
    if utils.PKI_REFUSED.search(printed.messages):
        return Answer(Outcome.REFUSED, reason=printed.reason)
    if utils.PKI_WAITS.search(printed.messages):
        # Even if something went wrong afterwards: the server has the request, and can be asked again.
        return Answer(Outcome.WAITING)
    status = utils.PKI_HTTP_STATUS.search(printed.messages)
    refused = status is not None and Checker.is_refusal(int(status[1]))
    return Answer(Outcome.REFUSED if refused else Outcome.UNCLEAR, reason=printed.reason)
