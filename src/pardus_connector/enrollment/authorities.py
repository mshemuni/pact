"""What Active Directory lists about its certification authorities, so that nobody has to type it (#124, todo.md 1.6).

Each CA of Active Directory Certificate Services has an entry there, with its
host, its name, its own certificate and the templates it offers (MS-WCCE
2.2.2.11.2), and each template has one too (MS-CRTD). They belong to the whole
forest, so a controller of any of its domains has them, and says itself where.

``look_up()`` reads them with the machine's ticket and changes nothing. It is
only used when an administrator creates or changes a profile, which then keeps
what was found (Q101).
"""

import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from pardus_connector import utils as root_utils
from pardus_connector.certificates import load_certificate
from pardus_connector.enrollment import utils
from pardus_connector.enrollment.controllers import ask, can_be_read, find_controllers
from pardus_connector.enrollment.kerberos import Entry, Runner, read_entries, run_tool
from pardus_connector.enrollment.utils import Checker, Fixer, Obstacle
from pardus_connector.errors import CommandFailed, DirectoryNotRead

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Template:
    """A certificate template that a CA offers."""

    name: str
    label: str = ""  # the display name, which is what the CA's own tools show
    # Why a certificate from it is of no use to log a machine in to a network. Empty if it fits. Whether the CA gives
    # this machine one is only known when it is asked.
    obstacles: tuple[Obstacle, ...] = ()
    user_obstacles: tuple[Obstacle, ...] = ()  # the same for logging in a person


@dataclass(frozen=True)
class CaCertificate:
    """A CA's own certificate."""

    subject: str
    expires: str  # ISO 8601, in UTC
    fingerprint: str  # SHA-256
    pem: str

    @property
    def is_valid(self) -> bool:
        """Whether it hasn't expired."""
        return datetime.fromisoformat(self.expires) >= datetime.now(UTC)


def describe(certificate: x509.Certificate) -> CaCertificate:
    return CaCertificate(
        Fixer.to_line(certificate.subject.rfc4514_string()),
        certificate.not_valid_after_utc.isoformat(),
        certificate.fingerprint(hashes.SHA256()).hex(":").upper(),
        certificate.public_bytes(Encoding.PEM).decode(),
    )


@dataclass(frozen=True)
class Authority:
    """A certification authority."""

    host: str
    name: str  # as the CA wants to be called when it is asked
    label: str = ""  # its full name, where ``name`` is a shortened one
    certificates: tuple[CaCertificate, ...] = ()  # those valid today, the one that lasts longest first
    templates: tuple[Template, ...] = ()

    @property
    def fitting(self) -> tuple[Template, ...]:
        """The templates for logging a machine in to a network."""
        return tuple(template for template in self.templates if not template.obstacles)

    @property
    def fitting_users(self) -> tuple[Template, ...]:
        """The templates for logging people in to a network."""
        return tuple(template for template in self.templates if not template.user_obstacles)


@dataclass(frozen=True)
class Directory:
    """What a domain controller told. Without any authority, there is none, or the machine may not see it."""

    controller: str
    authorities: tuple[Authority, ...] = ()


def look_up(
    controller: str = "",
    run: Runner = run_tool,
    find: Callable[[str], Iterable[str]] = find_controllers,
    is_there: Callable[[str], bool] = can_be_read,
) -> Directory:
    """Ask ``controller``, or else the first domain controller in DNS that can tell. Raises what ``ask()`` does."""
    return ask(controller, lambda host, _account, cache: read_directory(host, cache, run), run, find, is_there)


def read_configuration(controller: str, cache: str, run: Runner = run_tool) -> str:
    """Where the forest's configuration is. Raises ``CommandFailed`` or ``DirectoryNotRead``."""
    top = read_entries("", "(objectClass=*)", ["configurationNamingContext"], controller, cache, run, scope="base")
    configuration = "".join(entry.text("configurationNamingContext") for entry in top)
    if not configuration:
        raise DirectoryNotRead(controller=controller, reason="it doesn't say where the forest's configuration is")
    return configuration


def read_directory(controller: str, cache: str, run: Runner = run_tool) -> Directory:
    """What ``controller`` tells, with the ticket in ``cache``. Raises ``CommandFailed`` or ``DirectoryNotRead``."""
    configuration = read_configuration(controller, cache, run)

    def children(container: str, kind: str, attributes: Iterable[str]) -> list[Entry]:
        base = container.format(configuration=configuration)
        try:
            return read_entries(base, f"(objectClass={kind})", attributes, controller, cache, run, scope="one")
        except CommandFailed as error:
            if error.values["status"] == utils.LDAP_NO_SUCH_OBJECT:  # nothing was ever set up there
                return []
            raise

    found = children(
        utils.ENROLLMENT_SERVICES, "pKIEnrollmentService",
        ["cn", "displayName", "dNSHostName", "cACertificate", "certificateTemplates"],
    )  # fmt: skip
    if not found:
        return Directory(controller)
    attributes = ["cn", "displayName", "flags", "pKIExtendedKeyUsage", "msPKI-Certificate-Name-Flag", "msPKI-RA-Signature"]
    templates = {
        entry.text("cn").lower(): _template(entry)
        for entry in children(utils.CERTIFICATE_TEMPLATES, "pKICertificateTemplate", attributes)
    }
    authorities = [authority for entry in found if (authority := _authority(entry, templates)) is not None]
    return Directory(controller, tuple(sorted(authorities, key=lambda each: (each.name.lower(), each.host))))


def _authority(entry: Entry, templates: Mapping[str, Template]) -> Authority | None:
    """One CA, or ``None`` for an entry that can't be used."""
    host, name = entry.text("dNSHostName").rstrip("."), entry.text("cn")
    if not Checker.is_host_name(host) or not Checker.is_ca_text(name):
        log.warning("ignoring the certification authority %r in Active Directory: its host is %r", name, host)
        return None
    label = entry.text("displayName")
    offered = (
        templates.get(each.lower(), Template(each, "", (Obstacle.UNKNOWN,), (Obstacle.UNKNOWN,)))
        for each in entry.texts("certificateTemplates")
        if Checker.is_ca_text(each)
    )
    return Authority(
        host, name, label if label != name else "", tuple(_certificates(name, entry.values("cACertificate"))),
        tuple(sorted(offered, key=lambda each: each.name.lower())),
    )  # fmt: skip


def _certificates(name: str, found: Iterable[bytes]) -> list[CaCertificate]:
    """The CA's certificates that are valid today. A renewed CA may have more than one."""
    usable = []
    for data in found:
        try:
            certificate = load_certificate(data)
            if certificate is None:
                raise ValueError("it can't be read")
            if not certificate.not_valid_before_utc <= datetime.now(UTC) <= certificate.not_valid_after_utc:
                raise ValueError(f"it is valid from {certificate.not_valid_before_utc} to {certificate.not_valid_after_utc}")
            usable.append((certificate.not_valid_after_utc, describe(certificate)))
        except root_utils.UNREADABLE_ERRORS as error:
            log.warning("ignoring a certificate of %r in Active Directory: %s", name, error)
    return [each for _, each in sorted(usable, key=lambda pair: pair[0], reverse=True)]


def _template(entry: Entry) -> Template:
    purposes, names = entry.texts("pKIExtendedKeyUsage"), entry.number("msPKI-Certificate-Name-Flag")
    for_machines = bool(entry.number("flags") & utils.TEMPLATE_FOR_MACHINES)
    both = {
        # Without any purpose, every one is allowed.
        Obstacle.NO_CLIENT_AUTHENTICATION: bool(purposes) and not set(utils.CLIENT_AUTHENTICATION) & set(purposes),
        Obstacle.NEEDS_SIGNATURE: bool(entry.number("msPKI-RA-Signature")),
    }
    machines = {Obstacle.NOT_FOR_COMPUTERS: not for_machines, Obstacle.NO_DNS_NAME: not names & utils.TEMPLATE_DNS_NAME}
    users = {Obstacle.NOT_FOR_USERS: for_machines, Obstacle.NO_PRINCIPAL_NAME: not names & utils.TEMPLATE_PRINCIPAL_NAME}

    def those(checks: Mapping[Obstacle, bool]) -> tuple[Obstacle, ...]:
        return tuple(obstacle for obstacle in Obstacle if checks.get(obstacle))

    return Template(entry.text("cn"), entry.text("displayName"), those(machines | both), those(users | both))
