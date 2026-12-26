"""The login to the PC, used for the campus network too."""

from collections.abc import Mapping

from pardus_connector.connectors import Connector, EapSettings, Login, Problem, Scope
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems, server_save_problems
from pardus_connector.i18n import N_

from campus_connector import utils
from campus_connector.account import campus_settings


class CampusLogin(Connector):
    name = "campus-login"
    label = N_("Campus login (single sign-on)")
    domain = utils.TEXT_DOMAIN
    scopes = frozenset({Scope.USER})
    fields = (utils.REALM, *SERVER_FIELDS)
    from_login = True

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        return super().validate(settings) + server_problems(settings)

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return server_save_problems(settings)

    def build(self, settings: Mapping[str, object], scope: Scope) -> None:
        return None  # nobody has logged in yet

    def build_from_login(self, settings: Mapping[str, object], login: Login) -> EapSettings:
        # What was typed at the login screen: ayse, ayse@example.edu or EXAMPLE\ayse.
        user = login.name.rpartition("\\")[2].partition("@")[0]
        return campus_settings(self.with_defaults(settings), user, login.password)
