"""pardus-connector's errors. Every failure is a ``PardusConnectorError`` (todo.md 1.9)."""

from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar

from pardus_connector import utils
from pardus_connector.i18n import N_, translate

if TYPE_CHECKING:
    from pardus_connector.connectors import Problem


class PardusConnectorError(Exception):
    """Base class of every pardus-connector error.

    Each client shows an error in its own language, so an error carries a
    ``code`` and its ``values``, not only a finished sentence (todo.md 3.5).
    ``str(error)`` is the English message, for logs, which are always in
    English (Q29); ``message(language)`` is the message in another language.

    ``template`` is marked with ``N_()`` for translation. An error class from
    another package sets ``domain`` to its own gettext domain.

    Values never hold a password, key or other secret: they end up in logs
    and are sent to every client. They are never translated.
    """

    code: ClassVar[str] = "pardus-connector-error"
    template: ClassVar[str] = N_("pardus-connector failed")
    domain: ClassVar[str] = utils.TEXT_DOMAIN

    def __init__(self, **values: object) -> None:
        self.values: dict[str, object] = values
        super().__init__(self.message())

    def message(self, language: str | None = None) -> str:
        """The message in ``language`` (``"en"``, ``"tr"``, …); English when ``None``."""
        return translate(self.template, language, self.domain, self.values)


class AuthenticationFailed(PardusConnectorError):
    """802.1X authentication was refused. Values: ``interface``, ``reason``."""

    code = "authentication-failed"
    template = N_("802.1X authentication failed on {interface}: {reason}")


class AuthenticationTimeout(PardusConnectorError):
    """The switch or access point didn't answer in time. Values: ``interface``, ``seconds``."""

    code = "authentication-timeout"
    template = N_("802.1X authentication on {interface} got no answer within {seconds} seconds")


class AccessDenied(PardusConnectorError):
    """The caller may not do this, or an administrator's password wasn't given (Q51)."""

    code = "access-denied"
    template = N_("you are not allowed to do this")


class OnlyTheirOwn(AccessDenied):
    """A profile for a named user can be created only by that user, not by an administrator (Q69). Values: ``user``."""

    code = "only-their-own"
    template = N_("only {user} can create a profile for {user}")


class TooManyRequests(PardusConnectorError):
    """One user has too many requests waiting in the daemon."""

    code = "too-many-requests"
    template = N_("too many requests are waiting; try again when they are done")


class ServiceUnavailable(PardusConnectorError):
    """A client can't reach pardus-connector's daemon, or got no answer from it. Values: ``reason``."""

    code = "service-unavailable"
    template = N_("pardus-connector's service can't be reached: {reason}")


class PyGObjectMissing(PardusConnectorError):
    """A client can't talk to the daemon, because Python can't load PyGObject. Values: ``reason``."""

    code = "pygobject-missing"
    template = N_("PyGObject can't be loaded ({reason}); on Pardus it is in the package python3-gi")


class InternalError(PardusConnectorError):
    """Something unexpected went wrong in the daemon. Clients get no details, as those could hold anything."""

    code = "internal-error"
    template = N_("something went wrong in pardus-connector's service; its log has the details")


class CommandFailed(PardusConnectorError):
    """A system tool such as ``nmcli`` failed. Values: ``command``, ``status``, ``output``.

    ``output`` is the tool's error output. pardus-connector never passes secrets as
    arguments, so the command line is safe to show.
    """

    code = "command-failed"
    template = N_("{command} failed with exit status {status}: {output}")


class BackupFailed(PardusConnectorError):
    """A system file couldn't be backed up, so the change must not go ahead. Values: ``path``, ``reason``."""

    code = "backup-failed"
    template = N_("could not back up {path}, so it was not changed: {reason}")


class CertificateRequestPending(PardusConnectorError):
    """A certificate was requested and the result isn't known, so no other may be requested. Values: ``source``, ``requested``."""

    code = "certificate-request-pending"
    template = N_("the certificate requested from {source} on {requested} is still pending, so no other is requested")


class NoCertificateRequest(PardusConnectorError):
    """There is no certificate request to finish or cancel."""

    code = "no-certificate-request"
    template = N_("no certificate request is pending")


class CertificateUnreadable(PardusConnectorError):
    """What the CA sent isn't a certificate. The request stays pending, as the CA may have issued one. Values: ``source``."""

    code = "certificate-unreadable"
    template = N_("the answer from {source} isn't a certificate")


class CertificateRejected(PardusConnectorError):
    """A new certificate failed pardus-connector's checks and is never used. Values: ``serial``, ``reason``.

    The CA's administrators can revoke it by its serial number, in hexadecimal.
    """

    code = "certificate-rejected"
    template = N_("the new certificate with serial number {serial} can't be used: {reason}")


class IssuerUnreadable(PardusConnectorError):
    """The file with the issuing CA's certificate can't be used. Values: ``path``."""

    code = "issuer-unreadable"
    template = N_("{path} can't be read, or holds no CA certificate")


class MachineAccountMissing(PardusConnectorError):
    """The keytab holds no computer account, or several and none has the machine's name. Values: ``path``."""

    code = "machine-account-missing"
    template = N_("{path} holds no key of this machine's computer account; the machine must be joined to the domain")


class DnsHostNameWrong(PardusConnectorError):
    """Active Directory has another DNS name for the machine, so no certificate was requested.

    Values: ``account``, ``found``, ``expected``.
    """

    code = "dns-host-name-wrong"
    template = N_(
        "no certificate was requested: the DNS name of {account} in Active Directory is {found}, but must be "
        "{expected}. An administrator can correct it with `pardus-connector fix dns-hostname`"
    )


class NoDomainController(PardusConnectorError):
    """No profile names a domain controller to ask, as ``enrolled-certificate`` profiles do."""

    code = "no-domain-controller"
    template = N_("no profile with a certificate that pardus-connector requests itself names a domain controller to ask")


class ComputerAccountNotFound(PardusConnectorError):
    """The domain controller has no computer account of this name. Values: ``account``, ``controller``."""

    code = "computer-account-not-found"
    template = N_("{controller} has no computer account named {account}")


class ComputerNameMismatch(PardusConnectorError):
    """The machine's computer account has another name than the machine. Values: ``account``, ``name``."""

    code = "computer-name-mismatch"
    template = N_(
        "the computer account {account} doesn't have this machine's name, {name}, so pardus-connector doesn't change its "
        "DNS name"
    )


class DnsHostNameUnexpected(PardusConnectorError):
    """Active Directory has a DNS name that is neither the full nor the short name.

    Someone may have set it on purpose, so pardus-connector leaves it to a domain
    administrator. Values: ``account``, ``found``, ``expected``.
    """

    code = "dns-host-name-unexpected"
    template = N_(
        "the DNS name of {account} in Active Directory is {found}, not this machine's short name, so pardus-connector "
        "doesn't change it: a domain administrator must set it to {expected}"
    )


class DnsHostNameNotChanged(PardusConnectorError):
    """The DNS name in Active Directory couldn't be changed. Values: ``account``, ``expected``, ``reason``."""

    code = "dns-host-name-not-changed"
    template = N_("the DNS name of {account} in Active Directory couldn't be changed to {expected}: {reason}")


class DnsHostNameStillWrong(PardusConnectorError):
    """After the change, Active Directory still has another DNS name. Values: ``account``, ``found``, ``expected``."""

    code = "dns-host-name-still-wrong"
    template = N_(
        "the DNS name of {account} in Active Directory is still {found} after the change, not {expected}. "
        "Try again later: the domain controllers may not have caught up yet"
    )


class ServiceNamesNotKept(PardusConnectorError):
    """The DNS name was corrected, but service principal names that went with the old one couldn't be added again.

    Values: ``account``, ``expected``, ``names``, ``reason``.
    """

    code = "service-names-not-kept"
    template = N_(
        "Active Directory now has {expected} as the DNS name of {account}, but these service principal names are "
        "missing and couldn't be added: {names}. A domain administrator must add them. Reason: {reason}"
    )


class EnrollmentFailed(PardusConnectorError):
    """The CA couldn't be asked, or didn't answer a question that is safe to repeat. Values: ``source``, ``reason``."""

    code = "enrollment-failed"
    template = N_("{source} couldn't be asked for the certificate: {reason}")


class CertificateRequestRefused(PardusConnectorError):
    """The CA refused to issue a certificate. Values: ``source``, ``reason``."""

    code = "certificate-request-refused"
    template = N_("{source} refused the certificate request: {reason}")


class CertificateRequestWaiting(PardusConnectorError):
    """Someone has to approve the request at the CA. The certificate is fetched later. Values: ``source``, ``request``."""

    code = "certificate-request-waiting"
    template = N_("the certificate request is waiting for approval at {source}, as number {request}")


class CertificateOutcomeUnknown(PardusConnectorError):
    """The CA gave no clear answer, so it may have issued a certificate. Values: ``source``, ``reason``."""

    code = "certificate-outcome-unknown"
    template = N_(
        "it isn't known whether {source} issued a certificate, so no other is requested "
        "until an administrator has looked: {reason}"
    )


class RenewalStopped(PardusConnectorError):
    """The last certificate failed pardus-connector's checks, so the daily run requests no other. Values: ``source``."""

    code = "renewal-stopped"
    template = N_(
        "the last certificate from {source} couldn't be used, so no other is requested "
        "until an administrator renews it with `pardus-connector certificate renew`"
    )


class NoCertificate(PardusConnectorError):
    """A profile needs a certificate that pardus-connector hasn't got yet."""

    code = "no-certificate"
    template = N_("pardus-connector has no certificate for this profile yet")


class TdbMissing(PardusConnectorError):
    """Samba's database can't be read without the Python module ``tdb``. Values: ``reason``."""

    code = "tdb-missing"
    template = N_("Samba's database can't be read ({reason}); install the package python3-tdb")


class SambaSecretsUnreadable(PardusConnectorError):
    """Samba's database can't be read, or holds something unexpected. Values: ``path``, ``reason``."""

    code = "samba-secrets-unreadable"
    template = N_("the machine's password can't be read from {path}: {reason}")


class MachinePasswordMissing(PardusConnectorError):
    """Samba has no password of a computer account, and SSSD isn't what joined the machine. Values: ``path``."""

    code = "machine-password-missing"
    template = N_("{path} has no password of this machine's computer account; the machine must be joined to the domain")


class MachinePasswordNotShared(PardusConnectorError):
    """The machine is joined with SSSD, and Samba has no copy of its password. Values: ``path``."""

    code = "machine-password-not-shared"
    template = N_(
        "Samba has no copy of this machine's password in {path}. An administrator can correct it with "
        "`pardus-connector fix samba-password`"
    )


class MachinePasswordOutdated(PardusConnectorError):
    """The machine is joined with SSSD, and Samba's copy is an earlier password. Values: ``path``, ``account``."""

    code = "machine-password-outdated"
    template = N_(
        "Samba's copy of the password of {account} in {path} is outdated. An administrator can correct it with "
        "`pardus-connector fix samba-password`"
    )


class MachinePasswordNotKept(PardusConnectorError):
    """Samba's copy is right, but SSSD won't update it. Values: ``option``, ``section``, ``path``."""

    code = "machine-password-not-kept"
    template = N_(
        "Samba's copy of this machine's password would become outdated: {option} isn't true in [{section}] of {path}. "
        "An administrator can correct it with `pardus-connector fix samba-password`"
    )


class ProfileNotFound(PardusConnectorError):
    """No profile has this name. Values: ``name``."""

    code = "profile-not-found"
    template = N_("there is no profile named {name}")


class InvalidProfile(PardusConnectorError):
    """A profile can't be saved or applied as it is. Values: ``name``.

    ``problems`` lists every problem found, one per setting (Q37), for each
    client to show in its own language. ``str()`` adds them in English, for logs.
    """

    code = "invalid-profile"
    template = N_("profile {name} can't be used as it is")

    def __init__(self, problems: Iterable["Problem"] = (), **values: object) -> None:
        self.problems: tuple[Problem, ...] = tuple(problems)
        super().__init__(**values)

    def __str__(self) -> str:
        details = "; ".join(f"{p.field}: {p.message()}" for p in self.problems)
        return f"{super().__str__()}: {details}" if details else super().__str__()
