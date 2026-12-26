"""Single sign-on with the domain login (todo.md 1.6, Q14).

A domain user logs in to the PC, and that login gets them on the network too:

- **with their password (#113):** the PAM hook (``pardus_connector.login_hook``)
  gives it to the daemon, which has this connector build the settings;
- **with a certificate (#116):** a program in their session requests it with
  the Kerberos ticket from the login (``pardus_connector.user_enrollment``),
  and the daemon keeps it (``pardus_connector.enrollment.user``).
"""

import dataclasses
from collections.abc import Mapping

from pardus_connector.connectors import utils
from pardus_connector.connectors.base import Connector, EapSettings, Field, Login, Problem
from pardus_connector.connectors.ca import CA_FIELDS, REQUEST_FIELDS, address_problems, ca_problems, ca_source
from pardus_connector.connectors.certificate import tls_settings
from pardus_connector.connectors.directory import DirectoryService
from pardus_connector.connectors.password import UserPassword
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems, server_save_problems
from pardus_connector.connectors.utils import Checker, FieldKind, Scope
from pardus_connector.enrollment import EnrollmentSource
from pardus_connector.enrollment.user import UserCertificate
from pardus_connector.errors import LoginDomainUnknown, NoLogin, NoUserCertificate, PardusConnectorError
from pardus_connector.i18n import N_
from pardus_connector.machine_password import joined_domain

_ENTERED = {f.name: f for f in UserPassword.fields}


class DomainLoginSSO(DirectoryService):
    """Whoever logs in to the PC with a domain account, with their password or with a certificate of theirs (Q14).

    It has no secret of its own, so a profile is complete before anyone has
    logged in. Until then it has no connection, and the machine's is used.
    """

    name = "domain-login"
    label = N_("Domain login (single sign-on)")
    scopes = frozenset({Scope.USER})
    after_refusal = N_(
        "If your password changed, lock the screen and unlock it with the new one, or log out and in again. "
        "If you have a certificate, `pardus-connector certificate` shows it."
    )
    from_login = True
    fields = (
        Field(
            "credentials",
            FieldKind.CHOICE,
            N_("Credentials"),
            help=N_(
                "What users log in to the network with: the password of their domain login, a certificate that "
                "pardus-connector requests for them, or auto: the certificate and, while there is none, the password. "
                "For certificates, the settings of the CA are needed; without them, auto uses the password."
            ),
            required=False,
            default=utils.AUTO_CREDENTIALS,
            choices=(utils.AUTO_CREDENTIALS, utils.PASSWORD_CREDENTIALS, utils.CERTIFICATE_CREDENTIALS),
        ),
        _ENTERED["method"],
        Field(
            "domain",
            FieldKind.TEXT,
            N_("Domain"),
            help=N_(
                "Added to the name of a user who logs in without one, such as example.org for user@example.org. "
                "Leave it empty for the domain this machine has joined."
            ),
            required=False,
        ),
        _ENTERED["anonymous_identity"],
        *(dataclasses.replace(f, required=False) for f in CA_FIELDS),
        *REQUEST_FIELDS,
        *SERVER_FIELDS,
    )

    def uses_computer_account(self, settings: Mapping[str, object]) -> bool:
        return False

    def has_given_secrets(self, settings: Mapping[str, object]) -> bool:
        return False  # a login's password is never used for anything else

    def uses_password(self, settings: Mapping[str, object]) -> bool:
        # With "auto" too, as long as there is no certificate.
        return self.with_defaults(settings)["credentials"] != utils.CERTIFICATE_CREDENTIALS

    def uses_certificate(self, settings: Mapping[str, object]) -> bool:
        """Whether users get a certificate. Needs settings that ``validate`` accepted, as does everything below."""
        values = self.with_defaults(settings)
        return values["credentials"] != utils.PASSWORD_CREDENTIALS and values["ca_host"] is not None

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = Connector.validate(self, settings) + server_problems(settings)
        taken = {p.field for p in problems}
        values = self.with_defaults(settings)
        missing = [f.name for f in CA_FIELDS if values[f.name] is None]
        if values["credentials"] == utils.CERTIFICATE_CREDENTIALS or (
            values["credentials"] == utils.AUTO_CREDENTIALS and len(missing) < len(CA_FIELDS)
        ):
            problems += [Problem(name, N_("required to request a certificate")) for name in missing]
        if "domain" not in taken and values["domain"] is not None and not Checker.is_domain_name(values["domain"]):
            problems.append(self.problem("domain", N_("must be a domain's name, such as example.org")))
        return problems + ca_problems(values, taken)

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return address_problems(self.with_defaults(settings)) + server_save_problems(settings)

    def scope_problems(self, settings: Mapping[str, object], scope: Scope) -> list[Problem]:
        return []

    def private_settings(self, settings: Mapping[str, object]) -> list[str]:
        # With "auto", the password is used where NetworkManager refuses the key.
        return [] if self.uses_password(settings) else ["credentials"]

    def waiting_for_login(self, settings: Mapping[str, object]) -> type[PardusConnectorError]:
        return NoLogin if self.uses_password(settings) else NoUserCertificate

    def source(self, settings: Mapping[str, object]) -> EnrollmentSource:
        """The CA that the settings name."""
        return ca_source(self.with_defaults(settings))

    def certificate(self, settings: Mapping[str, object], person: str) -> UserCertificate:
        """The certificate of ``person``, an account as the system names it, for profiles with these settings."""
        return UserCertificate(self.source(settings), str(self.with_defaults(settings)["template"]), person)

    def renew_at(self, settings: Mapping[str, object]) -> float:
        """The share of a certificate's lifetime, in percent, after which this profile has it renewed."""
        return self.with_defaults(settings)["renew_at"]  # type: ignore[return-value]

    def build(self, settings: Mapping[str, object], scope: Scope) -> None:
        return None  # nobody has logged in

    def build_from_login(self, settings: Mapping[str, object], login: Login) -> EapSettings | None:
        values = self.with_defaults(settings)
        if login.client_cert is None:
            if not self.uses_password(settings):
                return None
            return self.build_with(values, self.identity(values, login), login.password, person=login.person)
        # A certificate from a CA that the profile doesn't name any more isn't used.
        if not self.uses_certificate(settings) or not self.certificate(settings, login.person).has(login.client_cert):
            return None
        mine = {
            "identity": login.name, "client_cert": login.client_cert, "private_key": login.private_key,
            "private_key_password": None,
        }  # fmt: skip
        return tls_settings(values | mine, person=login.person)

    @staticmethod
    def identity(values: Mapping[str, object], login: Login) -> str:
        """The name sent to the network with a password (Q87): a full one as it is, a short one with the domain.

        Raises ``LoginDomainUnknown`` if a short one has no domain.
        """
        if Checker.is_directory_name(login.name):
            return login.name
        domain = values["domain"] or joined_domain()
        if not domain:
            raise LoginDomainUnknown(user=login.name)
        return f"{login.name}@{domain}"
