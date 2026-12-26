"""The Login mode: a username and password, sent with PEAP or TTLS (todo.md 1.2).

``DirectoryService`` (1.5) extends it later with the computer account and
domain identity formats.
"""

from collections.abc import Mapping

from pardus_connector.connectors import utils
from pardus_connector.connectors.base import Connector, EapSettings, Field, Problem
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems, server_save_problems
from pardus_connector.connectors.utils import FieldKind, Scope
from pardus_connector.i18n import N_


class UserPassword(Connector):
    """A username and password, for machine and user auth.

    The RADIUS server's certificate is checked unless ``check_server`` is
    turned off: without the check, a fake access point or switch can capture
    the password (1.5). Turning it off is allowed, never the default.
    """

    name = "user-password"
    label = N_("Username and password")
    scopes = frozenset({Scope.MACHINE, Scope.USER})
    after_refusal = N_(
        "If your password changed, enter the new one in the program Pardus Connector, "
        "or with `pardus-connector change {profile} --ask-password`."
    )
    fields = (
        Field(
            "method",
            FieldKind.CHOICE,
            N_("Method"),
            help=N_(
                "How the username and password are sent: PEAP with MSCHAPv2 (the usual choice with "
                "Active Directory), TTLS with PAP, or TTLS with MSCHAPv2."
            ),
            required=False,
            default=utils.DEFAULT_PASSWORD_METHOD,
            choices=tuple(utils.PASSWORD_METHODS),
        ),
        Field(
            "identity",
            FieldKind.TEXT,
            N_("Username"),
            help=N_("The name to log in with, such as user@example.org or DOMAIN\\user."),
        ),
        Field("password", FieldKind.TEXT, N_("Password"), secret=True),
        Field(
            "anonymous_identity",
            FieldKind.TEXT,
            N_("Anonymous identity"),
            help=N_(
                "Sent unencrypted instead of the username, before the encrypted tunnel is set up. "
                "Leave it empty to send the username."
            ),
            required=False,
        ),
        *SERVER_FIELDS,
    )

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        return super().validate(settings) + server_problems(settings)

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return server_save_problems(settings)

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        values = self.with_defaults(settings)
        return self.build_with(values, values["identity"], values["password"])

    @staticmethod
    def build_with(values: Mapping[str, object], identity: str, password: str, person: str | None = None) -> EapSettings:
        """The EAP settings for a name and a password. ``values`` has the other settings, defaults included."""
        method, inner_method = utils.PASSWORD_METHODS[values["method"]]
        return EapSettings(
            method=method,
            inner_method=inner_method,
            identity=identity,
            anonymous_identity=values["anonymous_identity"],
            password=password,
            ca_cert=values["ca_cert"],
            server_name=values["server_name"],
            check_server=values["check_server"],
            person=person,
        )
