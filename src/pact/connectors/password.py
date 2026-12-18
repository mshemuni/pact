"""The Login mode: a username and password, sent with PEAP or TTLS (todo.md 1.2).

``DirectoryService`` (1.5) extends it later with the computer account and
domain identity formats.
"""

from collections.abc import Mapping

from pact.connectors import utils
from pact.connectors.base import Connector, EapSettings, Field, FieldKind, Problem, Scope
from pact.i18n import N_


class UserPassword(Connector):
    """A username and password, for machine and user auth.

    The RADIUS server's certificate is checked unless ``check_server`` is
    turned off: without the check, a fake access point or switch can capture
    the password (1.5). Turning it off is allowed, never the default.
    """

    name = "user-password"
    label = N_("Username and password")
    scopes = frozenset({Scope.MACHINE, Scope.USER})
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
        Field(
            "ca_cert",
            FieldKind.FILE,
            N_("CA certificate"),
            help=N_("The certificate of the authority that signed the RADIUS server's certificate."),
            required=False,
        ),
        Field(
            "server_name",
            FieldKind.TEXT,
            N_("Server name"),
            help=N_("The RADIUS server's name as written in its certificate, such as radius.example.org."),
            required=False,
        ),
        Field(
            "check_server",
            FieldKind.BOOLEAN,
            N_("Check the server"),
            help=N_(
                "Check the RADIUS server's certificate. Without this check, a fake access point or "
                "switch can capture the password."
            ),
            required=False,
            default=True,
        ),
    )

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings)
        # Anything but an explicit "no" keeps the check on.
        if settings.get("check_server") is not False:
            for name in ("ca_cert", "server_name"):
                if self.is_missing(settings.get(name)):
                    problems.append(self.problem(name, N_("required to check the RADIUS server's certificate")))
        return problems

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        values = self.with_defaults(settings)
        method, inner_method = utils.PASSWORD_METHODS[values["method"]]
        return EapSettings(
            method=method,
            inner_method=inner_method,
            identity=values["identity"],
            anonymous_identity=values["anonymous_identity"],
            password=values["password"],
            ca_cert=values["ca_cert"],
            server_name=values["server_name"],
            check_server=values["check_server"],
        )
