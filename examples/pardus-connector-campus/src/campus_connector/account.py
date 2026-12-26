"""The campus account: a student number and its password."""

from collections.abc import Mapping

from pardus_connector.connectors import Connector, EapMethod, EapSettings, Field, FieldKind, InnerMethod, Problem, Scope
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems, server_save_problems
from pardus_connector.i18n import N_

from campus_connector import utils
from campus_connector.utils import Checker


class CampusAccount(Connector):
    name = "campus-account"
    label = N_("Campus account")
    domain = utils.TEXT_DOMAIN
    scopes = frozenset({Scope.USER})
    fields = (
        Field(
            "number",
            FieldKind.TEXT,
            N_("Student number"),
            help=N_("The eight digits on your student card."),
        ),
        Field("password", FieldKind.TEXT, N_("Password"), secret=True),
        utils.REALM,
        *SERVER_FIELDS,
    )
    after_refusal = N_(
        "If you have a new campus password, enter it in the program Pardus Connector, "
        "or with `pardus-connector change {profile} --ask-password`."
    )

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings) + server_problems(settings)
        wrong = {problem.field for problem in problems}
        if "number" not in wrong and not Checker.is_student_number(settings["number"]):
            problems.append(self.problem("number", N_("must have {count} digits"), count=utils.NUMBER_LENGTH))
        return problems

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return server_save_problems(settings)

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        values = self.with_defaults(settings)
        return campus_settings(values, values["number"], values["password"])


def campus_settings(values: Mapping[str, object], user: str, password: str) -> EapSettings:
    """How the campus network lets somebody in. ``values`` has the other settings, defaults included."""
    realm = values["realm"]
    return EapSettings(
        method=EapMethod.PEAP,
        inner_method=InnerMethod.MSCHAPV2,
        identity=f"{user}@{realm}",
        anonymous_identity=f"anonymous@{realm}",
        password=password,
        ca_cert=values["ca_cert"],
        server_name=values["server_name"],
        check_server=values["check_server"],
    )
