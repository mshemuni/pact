"""Single sign-on with the domain login, the password way (todo.md 1.6, #113).

A domain user logs in to the PC, and the same name and password log in to the
network. The PAM hook (``pardus_connector.login_hook``) gives them to the
daemon, which has this connector build the settings.
"""

from collections.abc import Mapping

from pardus_connector.connectors.base import Connector, EapSettings, Field, Login, Problem
from pardus_connector.connectors.directory import DirectoryService
from pardus_connector.connectors.password import UserPassword
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems
from pardus_connector.connectors.utils import Checker, FieldKind, Scope
from pardus_connector.errors import LoginDomainUnknown
from pardus_connector.i18n import N_
from pardus_connector.machine_password import joined_domain

_ENTERED = {f.name: f for f in UserPassword.fields}


class DomainLoginSSO(DirectoryService):
    """The name and password of whoever logs in to the PC with a domain account (Q14).

    It has no secret of its own, so a profile is complete before anyone has
    logged in. Until then it has no connection, and the machine's is used.
    """

    name = "domain-login"
    label = N_("Domain login (single sign-on)")
    scopes = frozenset({Scope.USER})
    after_refusal = N_(
        "If your password changed, lock the screen and unlock it with the new one, or log out and in again."
    )
    from_login = True
    fields = (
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
        *SERVER_FIELDS,
    )

    def uses_computer_account(self, settings: Mapping[str, object]) -> bool:
        return False

    def has_given_secrets(self, settings: Mapping[str, object]) -> bool:
        return False  # a login's password is never used for anything else

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = Connector.validate(self, settings) + server_problems(settings)
        domain = settings.get("domain")
        if not {p.field for p in problems} & {"domain"} and not self.is_missing(domain) and not Checker.is_domain_name(domain):
            problems.append(self.problem("domain", N_("must be a domain's name, such as example.org")))
        return problems

    def scope_problems(self, settings: Mapping[str, object], scope: Scope) -> list[Problem]:
        return []

    def build(self, settings: Mapping[str, object], scope: Scope) -> None:
        return None  # nobody has logged in

    def build_from_login(self, settings: Mapping[str, object], login: Login) -> EapSettings:
        values = self.with_defaults(settings)
        return self.build_with(values, self.identity(values, login), login.password, person=login.person)

    @staticmethod
    def identity(values: Mapping[str, object], login: Login) -> str:
        """The name sent to the network (Q87): a full one as it is, a short one with the domain.

        Raises ``LoginDomainUnknown`` if a short one has no domain.
        """
        if Checker.is_directory_name(login.name):
            return login.name
        domain = values["domain"] or joined_domain()
        if not domain:
            raise LoginDomainUnknown(user=login.name)
        return f"{login.name}@{domain}"
