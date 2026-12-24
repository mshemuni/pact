"""The LDAP mode: a login that a directory checks, such as Active Directory (todo.md 1.5, #108).

The client never speaks LDAP: it sends a name and a password with PEAP or TTLS,
and the RADIUS server checks them against the directory. They are entered, or
are those of the machine's own computer account.
"""

import dataclasses
from collections.abc import Mapping

from pardus_connector.connectors import utils
from pardus_connector.connectors.base import Connector, EapSettings, Field, Problem
from pardus_connector.connectors.password import UserPassword
from pardus_connector.connectors.utils import Checker, FieldKind, Scope
from pardus_connector.errors import PardusConnectorError
from pardus_connector.i18n import N_
from pardus_connector.machine_password import machine_password

_ENTERED = {f.name: f for f in UserPassword.fields}


class DirectoryService(UserPassword):
    """An account in the organization's directory: one that is entered, or the machine's computer account (Q12).

    The computer account is for machine profiles only. Its password changes by
    itself, so it is read again whenever a profile is applied, and the daemon
    applies the profile when it changes (Q82).
    """

    name = "directory-service"
    label = N_("Directory service (LDAP / Active Directory)")
    fields = (
        Field(
            "credentials",
            FieldKind.CHOICE,
            N_("Credentials"),
            help=N_(
                "Whose name and password are used: entered ones, or those of this machine's computer account, "
                "which only a machine profile can use."
            ),
            required=False,
            default=utils.ENTERED_CREDENTIALS,
            choices=(utils.ENTERED_CREDENTIALS, utils.COMPUTER_ACCOUNT),
        ),
        _ENTERED["method"],
        dataclasses.replace(
            _ENTERED["identity"],
            help=N_(
                "The name to log in with: user@example.org or DOMAIN\\user. With the computer account, "
                "leave it empty for host/ and the machine's full name."
            ),
            required=False,
        ),
        dataclasses.replace(
            _ENTERED["password"], help=N_("Not used with the computer account."), required=False
        ),
        *(f for f in UserPassword.fields if f.name not in ("method", "identity", "password")),
    )

    def uses_computer_account(self, settings: Mapping[str, object]) -> bool:
        return self.with_defaults(settings)["credentials"] == utils.COMPUTER_ACCOUNT

    def has_given_secrets(self, settings: Mapping[str, object]) -> bool:
        return not self.uses_computer_account(settings)

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings)
        if self.uses_computer_account(settings):
            return problems
        taken = {p.field for p in problems}
        problems += [
            Problem(name, N_("required"))
            for name in ("identity", "password")
            if name not in taken and Connector.is_missing(settings.get(name))
        ]
        identity = settings.get("identity")
        if not {p.field for p in problems} & {"identity"} and not Checker.is_directory_name(identity):
            problems.append(self.problem("identity", N_("must be like user@example.org or DOMAIN\\user")))
        return problems

    def scope_problems(self, settings: Mapping[str, object], scope: Scope) -> list[Problem]:
        if not self.uses_computer_account(settings):
            return []
        if scope is not Scope.MACHINE:
            return [self.problem("credentials", N_("only a machine profile can use the computer account"))]
        try:
            machine_password()
        except PardusConnectorError as error:
            return [Problem("credentials", error.template, error.values, error.domain)]
        return []

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        if not self.uses_computer_account(settings):
            return super().build(settings, scope)
        account = machine_password()
        identity = self.with_defaults(settings)["identity"] or account.identity
        return super().build({**settings, "identity": identity, "password": account.password}, scope)
