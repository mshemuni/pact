"""pardus-connector's errors. Every failure is a ``PardusConnectorError`` (todo.md 1.9)."""

from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar

from pardus_connector import utils
from pardus_connector.i18n import N_, translate, translate_reason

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

    def message(self, language: str | None = None) -> str:
        values = dict(self.values)
        if values.get("reason"):
            values["reason"] = translate_reason(str(values["reason"]), language)
        return translate(self.template, language, self.domain, values)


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


class NoLogin(PardusConnectorError):
    """A profile that uses the login to the PC has no password yet, so it can't be connected with (#113).

    Its status says so too. A fingerprint or an automatic login gives no password.
    """

    code = "no-login"
    template = N_("no password from a domain login yet; log in at the screen, or lock and unlock it")


class NoUserCertificate(PardusConnectorError):
    """A profile that uses a certificate from the login to the PC has none yet, so it can't be connected with (#116)."""

    code = "no-user-certificate"
    template = N_("no certificate for a domain user at the screen yet; `pardus-connector certificate` shows why")


class LoginDomainUnknown(PardusConnectorError):
    """Somebody logged in without a domain in their name, and there is none to add (Q87). Values: ``user``."""

    code = "login-domain-unknown"
    template = N_("{user} logged in without a domain, and this machine's isn't known; set the domain in the profile")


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


class DirectoryNotRead(PardusConnectorError):
    """A domain controller didn't tell which certification authorities there are (#124). Values: ``controller``, ``reason``."""

    code = "directory-not-read"
    template = N_("Active Directory couldn't be read at {controller}: {reason}")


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


class EnrollmentPasswordRefused(EnrollmentFailed):
    """The server refused the password for requesting a certificate (#120). Values: ``source``, ``user``."""

    code = "enrollment-password-refused"
    template = N_(
        "{source} refused the password of {user}. It isn't sent again until an administrator enters one, "
        "with `pardus-connector change PROFILE --ask-password`"
    )


class EnrollmentPasswordMissing(EnrollmentFailed):
    """The server wants a password, and there is none (#120). Values: ``source``, ``user``."""

    code = "enrollment-password-missing"
    template = N_(
        "{source} asks for the password of {user}, and pardus-connector has none. An administrator can enter it, "
        "with `pardus-connector change PROFILE --ask-password`"
    )


class EnrollmentToolMissing(EnrollmentFailed):
    """What pardus-connector needs to ask this kind of server isn't installed (#121). Values: ``source``, ``package``."""

    code = "enrollment-tool-missing"
    template = N_("no certificate can be requested from {source} without the package {package}. Install it, and then try again")


class EnrollmentServerUntrusted(EnrollmentFailed):
    """A SCEP server has no certificate that the request may be encrypted for, so nothing was sent (#121). Values: ``source``."""

    code = "enrollment-server-untrusted"
    template = N_(
        "nothing was sent to {source}: it has no certificate for requests that the issuing CA vouches for. If it uses "
        "one of its own, an administrator has to give it in the profile"
    )


class NoTicket(PardusConnectorError):
    """Somebody who is logged in has no valid Kerberos ticket to ask the CA with (#116). Values: ``user``.

    Such as after a login while the domain couldn't be reached.
    """

    code = "no-ticket"
    template = N_(
        "{user} has no valid Kerberos ticket, so no certificate was requested. Unlocking the screen while the domain "
        "can be reached gets one"
    )


class TicketOfAnother(PardusConnectorError):
    """The Kerberos ticket in somebody's session is another account's (#116). Values: ``user``, ``other``."""

    code = "ticket-of-another"
    template = N_("the Kerberos ticket in the session of {user} is for {other}, so no certificate was requested with it")


class NoPrincipalName(PardusConnectorError):
    """Active Directory has no principal name for a user, which their certificate is checked for (#116).

    Values: ``user``, ``controller``.
    """

    code = "no-principal-name"
    template = N_(
        "no certificate was requested: {controller} has no user principal name (UPN) for {user}, and the certificate "
        "needs one. A domain administrator can set it"
    )


class CertificateRequestRefused(PardusConnectorError):
    """The CA refused to issue a certificate. Values: ``source``, ``reason``."""

    code = "certificate-request-refused"
    template = N_("{source} refused the certificate request: {reason}")


class ScepRequestRefused(CertificateRequestRefused):
    """The same from a SCEP server, whose answer doesn't tell a wrong password from other reasons (#121).

    Values: ``source``, ``reason``.
    """

    code = "scep-request-refused"
    template = N_(
        "{source} refused the certificate request: {reason}. That can also mean that the password is missing, wrong or "
        "already used. An administrator can enter another one, with `pardus-connector change PROFILE --ask-password`"
    )


class CertificateRequestWaiting(PardusConnectorError):
    """Someone has to approve the request at the CA. The certificate is fetched later. Values: ``source``, ``request``."""

    code = "certificate-request-waiting"
    template = N_("the certificate request is waiting for approval at {source}, as number {request}")


class CertificateRequestWaitingUnnumbered(CertificateRequestWaiting):
    """The same, for a CA that gives such a request no number (#120). Values: ``source``."""

    code = "certificate-request-waiting-unnumbered"
    template = N_("the certificate request is waiting for approval at {source}")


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


class NotJoinedWithSssd(PardusConnectorError):
    """Only on an SSSD join does Samba need to be given a copy of the machine's password. Values: ``path``."""

    code = "not-joined-with-sssd"
    template = N_(
        "{path} has no Active Directory domain, so there is nothing to correct: Samba's copy of the machine's password "
        "is only missing on a machine that is joined to the domain with SSSD"
    )


class ToolMissing(PardusConnectorError):
    """A system tool isn't installed. Values: ``tool``, ``package``."""

    code = "tool-missing"
    template = N_("{tool} isn't installed; install the package {package}")


class NoControllerAnswers(PardusConnectorError):
    """No domain controller was found that answers, or none that can do what is needed. Values: ``domain``."""

    code = "no-controller-answers"
    template = N_("no domain controller of {domain} answers")


class SambaIsController(PardusConnectorError):
    """Samba is set up as a domain controller here, so its settings are left alone. Values: ``path``, ``role``."""

    code = "samba-is-controller"
    template = N_("Samba is set up as a domain controller in {path} ({role}), so pardus-connector doesn't change it")


class SambaSettingNotChanged(PardusConnectorError):
    """A setting of Samba can't be corrected in its file. Values: ``path``, ``name``, ``found``, ``expected``."""

    code = "samba-setting-not-changed"
    template = N_(
        "nothing was changed: with {name} = {expected} in {path}, Samba would still use {found}. Another file that it "
        "includes may set it"
    )


class SssdConfigRefused(PardusConnectorError):
    """SSSD wouldn't take the changed settings, so the old ones were put back. Values: ``path``, ``reason``."""

    code = "sssd-config-refused"
    template = N_("nothing was changed: SSSD doesn't accept the change to {path}: {reason}")


class MachinePasswordNotChanged(PardusConnectorError):
    """The computer account's password is still the old one, and every file is as before. Values: ``account``, ``reason``."""

    code = "machine-password-not-changed"
    template = N_("the password of {account} couldn't be changed, and everything is as it was: {reason}")


class MachinePasswordNotCopied(PardusConnectorError):
    """The password was changed and the keytab has it, but Samba's copy isn't right. Values: ``account``, ``path``, ``reason``."""

    code = "machine-password-not-copied"
    template = N_(
        "the password of {account} was changed in Active Directory, and this machine can still log in to the domain, "
        "but Samba has no working copy of it in {path}: {reason}. Correct that, then run "
        "`pardus-connector fix samba-password` again. Don't put back an older {path}: it holds the old password"
    )


class MachineKeytabNotWorking(PardusConnectorError):
    """The password may have been changed, and the keytab doesn't work. Values: ``account``, ``path``, ``controller``, ``reason``."""

    code = "machine-keytab-not-working"
    template = N_(
        "the password of {account} may have been changed in Active Directory, but this machine can't log in at "
        "{controller} with the keys in {path}: {reason}. If `kinit -k '{account}'` still fails once the domain answers, "
        "the machine must be joined to the domain again. Don't put back an older {path}: it holds the old password"
    )


class SssdNotRestarted(PardusConnectorError):
    """Everything was corrected, but SSSD still runs with the old settings. Values: ``reason``."""

    code = "sssd-not-restarted"
    template = N_(
        "Samba's copy of the machine's password was corrected, but SSSD couldn't be restarted: {reason}. Until it is, "
        "with `systemctl restart sssd`, domain users may not be able to log in"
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
