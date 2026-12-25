"""What people read about profiles, in their language, the same in every front end.

The texts are finished but not made safe for a terminal: a network's name can
hold control characters (``Fixer.to_printable``).
"""

from pardus_connector import utils as root_utils
from pardus_connector.backends import Owner, Status, Target
from pardus_connector.backends.utils import TargetKind
from pardus_connector.client import ConnectorInfo, ProfileInfo
from pardus_connector.connectors.utils import Scope
from pardus_connector.errors import AccessDenied, PardusConnectorError
from pardus_connector.frontends.utils import Fixer
from pardus_connector.i18n import N_, translate, translate_reason
from pardus_connector.profiles import Profile


class Texts:
    """pardus-connector's texts in one language."""

    def __init__(self, language: str) -> None:
        self.language = language

    def text(self, text: str, **values: object) -> str:
        """One of pardus-connector's texts, with its values filled in."""
        return translate(text, self.language, values=values or None)

    def network(self, target: Target | None) -> str:
        """What a profile is for, such as ``eno1 (cable)``. ``None`` is that of a profile whose file can't be read."""
        if target is None:
            return "?"
        template = N_("{name} (cable)") if target.kind is TargetKind.WIRED else N_("{name} (Wi-Fi)")
        return self.text(template, name=target.name)

    def owner(self, profile: Profile | ProfileInfo | Owner) -> str:
        """Whom a profile is for."""
        if profile.scope is None:
            return "?"
        if profile.scope is Scope.MACHINE:
            return self.text(N_("the machine"))
        return profile.user if profile.user is not None else self.text(N_("any user"))

    def scopes(self, connector: ConnectorInfo) -> str:
        """Whom a connector's profiles can be for."""
        texts = {Scope.MACHINE: N_("the machine"), Scope.USER: N_("users")}
        return ", ".join(self.text(texts[scope]) for scope in Scope if scope in connector.scopes)

    def state(self, status: Status | None) -> str:
        """``connected``, for example. ``None`` is a status that isn't known."""
        return self.text(status.state) if status is not None else self.text(N_("unknown"))

    def reason(self, status: Status | None) -> str:
        """Why the status is as it is. Empty if there is nothing to say."""
        return translate_reason(status.reason, self.language) if status is not None and status.reason else ""

    def status(self, status: Status | None) -> str:
        """The state with its reason, such as ``failed: the login was refused``."""
        return ": ".join(part for part in (self.state(status), self.reason(status)) if part)

    def error(self, error: PardusConnectorError) -> str:
        """An error that stands by itself, with a capital letter at the beginning unless a name such as a profile's is there."""
        if type(error) is AccessDenied:  # the client can't tell which of the two it was
            return self.text(N_("This needs a password that wasn't given, or you aren't allowed to do it."))
        text = error.message(self.language)
        begins_with_name = translate(error.template, self.language, error.domain).startswith("{")
        return text if begins_with_name else Fixer.to_capital(text, self.language)

    def value(self, value: object) -> str:
        """A setting's value."""
        if isinstance(value, bool):
            return self.text(N_("yes")) if value else self.text(N_("no"))
        return str(value)

    def file(self, value: object) -> str:
        """What to call a file: pardus-connector's own copy of one has no name that anybody knows."""
        if isinstance(value, bytes):
            return self.text(N_("from Active Directory"))
        if str(value).startswith(f"{root_utils.FILES_DIR}/"):
            return self.text(N_("stored by pardus-connector"))
        return str(value)

    def what_to_do(self, info: ProfileInfo, connector: ConnectorInfo | None) -> str | None:
        """What the user can do about a login that the network refused (#81), or ``None``.

        ``connector`` is the profile's, which says it, such as to give a new password.
        """
        if not info.is_refused or connector is None or not connector.after_refusal:
            return None
        return translate(connector.after_refusal, self.language, connector.domain, {"profile": info.name})
