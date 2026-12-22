"""pact's errors. Every failure is a ``PactError`` (todo.md 1.9)."""

from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar

from pact import utils
from pact.i18n import N_, translate

if TYPE_CHECKING:
    from pact.connectors import Problem


class PactError(Exception):
    """Base class of every pact error.

    Each client shows an error in its own language, so an error carries a
    ``code`` and its ``values``, not only a finished sentence (todo.md 3.5).
    ``str(error)`` is the English message, for logs, which are always in
    English (Q29); ``message(language)`` is the message in another language.

    ``template`` is marked with ``N_()`` for translation. An error class from
    another package sets ``domain`` to its own gettext domain.

    Values never hold a password, key or other secret: they end up in logs
    and are sent to every client. They are never translated.
    """

    code: ClassVar[str] = "pact-error"
    template: ClassVar[str] = N_("pact failed")
    domain: ClassVar[str] = utils.TEXT_DOMAIN

    def __init__(self, **values: object) -> None:
        self.values: dict[str, object] = values
        super().__init__(self.message())

    def message(self, language: str | None = None) -> str:
        """The message in ``language`` (``"en"``, ``"tr"``, …); English when ``None``."""
        return translate(self.template, language, self.domain, self.values)


class AuthenticationFailed(PactError):
    """802.1X authentication was refused. Values: ``interface``, ``reason``."""

    code = "authentication-failed"
    template = N_("802.1X authentication failed on {interface}: {reason}")


class AuthenticationTimeout(PactError):
    """The switch or access point didn't answer in time. Values: ``interface``, ``seconds``."""

    code = "authentication-timeout"
    template = N_("802.1X authentication on {interface} got no answer within {seconds} seconds")


class AccessDenied(PactError):
    """The caller may not do this, or an administrator's password wasn't given (Q51)."""

    code = "access-denied"
    template = N_("you are not allowed to do this")


class OnlyTheirOwn(AccessDenied):
    """A profile for a named user can be created only by that user, not by an administrator (Q69). Values: ``user``."""

    code = "only-their-own"
    template = N_("only {user} can create a profile for {user}")


class TooManyRequests(PactError):
    """One user has too many requests waiting in the daemon."""

    code = "too-many-requests"
    template = N_("too many requests are waiting; try again when they are done")


class ServiceUnavailable(PactError):
    """A client can't reach pact's daemon, or got no answer from it. Values: ``reason``."""

    code = "service-unavailable"
    template = N_("pact's service can't be reached: {reason}")


class PyGObjectMissing(PactError):
    """A client can't talk to the daemon, because Python can't load PyGObject. Values: ``reason``."""

    code = "pygobject-missing"
    template = N_("PyGObject can't be loaded ({reason}); on Pardus it is in the package python3-gi")


class InternalError(PactError):
    """Something unexpected went wrong in the daemon. Clients get no details, as those could hold anything."""

    code = "internal-error"
    template = N_("something went wrong in pact's service; its log has the details")


class CommandFailed(PactError):
    """A system tool such as ``nmcli`` failed. Values: ``command``, ``status``, ``output``.

    ``output`` is the tool's error output. pact never passes secrets as
    arguments, so the command line is safe to show.
    """

    code = "command-failed"
    template = N_("{command} failed with exit status {status}: {output}")


class BackupFailed(PactError):
    """A system file couldn't be backed up, so the change must not go ahead. Values: ``path``, ``reason``."""

    code = "backup-failed"
    template = N_("could not back up {path}, so it was not changed: {reason}")


class CertificateRequestPending(PactError):
    """A certificate was requested and the result isn't known, so no other may be requested. Values: ``source``, ``requested``."""

    code = "certificate-request-pending"
    template = N_("the certificate requested from {source} on {requested} is still pending, so no other is requested")


class NoCertificateRequest(PactError):
    """There is no certificate request to finish or cancel."""

    code = "no-certificate-request"
    template = N_("no certificate request is pending")


class CertificateUnreadable(PactError):
    """What the CA sent isn't a certificate. The request stays pending, as the CA may have issued one. Values: ``source``."""

    code = "certificate-unreadable"
    template = N_("the answer from {source} isn't a certificate")


class CertificateRejected(PactError):
    """A new certificate failed pact's checks and is never used. Values: ``serial``, ``reason``.

    The CA's administrators can revoke it by its serial number, in hexadecimal.
    """

    code = "certificate-rejected"
    template = N_("the new certificate with serial number {serial} can't be used: {reason}")


class IssuerUnreadable(PactError):
    """The file with the issuing CA's certificate can't be used. Values: ``path``."""

    code = "issuer-unreadable"
    template = N_("{path} can't be read, or holds no CA certificate")


class MachineAccountMissing(PactError):
    """The keytab holds no computer account, or several and none has the machine's name. Values: ``path``."""

    code = "machine-account-missing"
    template = N_("{path} holds no key of this machine's computer account; the machine must be joined to the domain")


class DnsHostNameWrong(PactError):
    """Active Directory has another DNS name for the machine, so no certificate was requested.

    Values: ``account``, ``found``, ``expected``.
    """

    code = "dns-host-name-wrong"
    template = N_(
        "no certificate was requested: the DNS name of {account} in Active Directory is {found}, but must be "
        "{expected}. An administrator can correct it with `pact fix dns-hostname`"
    )


class NoDomainController(PactError):
    """No profile names a domain controller to ask, as ``enrolled-certificate`` profiles do."""

    code = "no-domain-controller"
    template = N_("no profile with a certificate that pact requests itself names a domain controller to ask")


class ComputerAccountNotFound(PactError):
    """The domain controller has no computer account of this name. Values: ``account``, ``controller``."""

    code = "computer-account-not-found"
    template = N_("{controller} has no computer account named {account}")


class ComputerNameMismatch(PactError):
    """The machine's computer account has another name than the machine. Values: ``account``, ``name``."""

    code = "computer-name-mismatch"
    template = N_(
        "the computer account {account} doesn't have this machine's name, {name}, so pact doesn't change its DNS name"
    )


class DnsHostNameUnexpected(PactError):
    """Active Directory has a DNS name that is neither the full nor the short name.

    Someone may have set it on purpose, so pact leaves it to a domain
    administrator. Values: ``account``, ``found``, ``expected``.
    """

    code = "dns-host-name-unexpected"
    template = N_(
        "the DNS name of {account} in Active Directory is {found}, not this machine's short name, so pact doesn't "
        "change it: a domain administrator must set it to {expected}"
    )


class DnsHostNameNotChanged(PactError):
    """adcli couldn't change the DNS name in Active Directory. Values: ``account``, ``expected``, ``reason``."""

    code = "dns-host-name-not-changed"
    template = N_("the DNS name of {account} in Active Directory couldn't be changed to {expected}: {reason}")


class DnsHostNameStillWrong(PactError):
    """After the change, Active Directory still has another DNS name. Values: ``account``, ``found``, ``expected``."""

    code = "dns-host-name-still-wrong"
    template = N_(
        "the DNS name of {account} in Active Directory is still {found} after the change, not {expected}. "
        "Try again later: the domain controllers may not have caught up yet"
    )


class EnrollmentFailed(PactError):
    """The CA couldn't be asked, or didn't answer a question that is safe to repeat. Values: ``source``, ``reason``."""

    code = "enrollment-failed"
    template = N_("{source} couldn't be asked for the certificate: {reason}")


class CertificateRequestRefused(PactError):
    """The CA refused to issue a certificate. Values: ``source``, ``reason``."""

    code = "certificate-request-refused"
    template = N_("{source} refused the certificate request: {reason}")


class CertificateRequestWaiting(PactError):
    """Someone has to approve the request at the CA. The certificate is fetched later. Values: ``source``, ``request``."""

    code = "certificate-request-waiting"
    template = N_("the certificate request is waiting for approval at {source}, as number {request}")


class CertificateOutcomeUnknown(PactError):
    """The CA gave no clear answer, so it may have issued a certificate. Values: ``source``, ``reason``."""

    code = "certificate-outcome-unknown"
    template = N_(
        "it isn't known whether {source} issued a certificate, so no other is requested "
        "until an administrator has looked: {reason}"
    )


class RenewalStopped(PactError):
    """The last certificate failed pact's checks, so the daily run requests no other. Values: ``source``."""

    code = "renewal-stopped"
    template = N_(
        "the last certificate from {source} couldn't be used, so no other is requested "
        "until an administrator renews it with `pact certificate renew`"
    )


class NoCertificate(PactError):
    """A profile needs a certificate that pact hasn't got yet."""

    code = "no-certificate"
    template = N_("pact has no certificate for this profile yet")


class ProfileNotFound(PactError):
    """No profile has this name. Values: ``name``."""

    code = "profile-not-found"
    template = N_("there is no profile named {name}")


class InvalidProfile(PactError):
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
