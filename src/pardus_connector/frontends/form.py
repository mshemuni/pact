"""A profile while somebody fills it in (#118), for the front ends with a form: the GUI and the TUI (#119).

``Form`` knows what the form shows at first, what stays when another connector
is chosen, what an administrator locked (#128), and what has to be sent to the
daemon. It shows nothing and asks the daemon nothing. ``save`` does the
latter, and takes as long as a login does, so a window calls it in a thread.
"""

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from pardus_connector import utils as root_utils
from pardus_connector.backends import Network, Owner, Target, TargetKind
from pardus_connector.backends.utils import LOGIN_ERRORS
from pardus_connector.ca_settings import Choice
from pardus_connector.client import Client, ConnectorInfo, Defaults, Directory, ProfileInfo
from pardus_connector.connectors import Connector, Field, Problem
from pardus_connector.connectors.utils import FieldKind, Scope
from pardus_connector.errors import InvalidProfile, PardusConnectorError
from pardus_connector.frontends import authorities, fields
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import FIRST_CONNECTOR, NO_CERTIFICATE_ERRORS, Checker, Fixer, Place
from pardus_connector.i18n import N_
from pardus_connector.profiles import Profile

# What is wrong with a form: a problem for each place, a setting's with its name.
Marks = dict[tuple[Place, str], Problem]


class Form:
    """What a new profile's form holds, or that of ``profile``, which is to be changed.

    ``me`` is the account of whoever fills it in, and ``infos`` are the
    profiles there are. ``open`` has to be called with a connector first, and
    again whenever another connector or another kind of network is chosen.
    """

    def __init__(
        self, texts: Texts, connectors: Mapping[str, ConnectorInfo], me: str, infos: Iterable[ProfileInfo] = (), profile: Profile | None = None
    ) -> None:  # fmt: skip
        self.connectors = connectors
        self.old = profile
        self.name = profile.name if profile is not None else ""
        self.target: Target | None = profile.target if profile is not None else None
        self.owner = Owner(profile.scope, profile.user) if profile is not None else Owner.for_user(me)
        self._chosen_owner = self.owner  # ``owner`` is another one while the connector can't be for them
        self.connector: ConnectorInfo | None = None
        self.locked: frozenset[str] = frozenset()  # the settings that can't be changed here
        self.defaults = Defaults()
        self.values: dict[str, object] = {}  # what each field shows; text as it was typed, and None for a blank one
        self._texts = texts
        self._me = me
        infos = list(infos)
        self._names = {info.name for info in infos}
        self._taken = {(info.target, info.scope, info.user) for info in infos}
        self._given: dict[tuple[str, FieldKind], object] = {}  # what the person filled in, also for connectors chosen before

    # --- choosing ---------------------------------------------------------------------------------

    @property
    def is_mine(self) -> bool:
        """Whether the profile is for whoever fills in the form, so that saving it needs no administrator's password."""
        was = Owner(self.old.scope, self.old.user) if self.old is not None else self.owner
        return self.owner == was == Owner.for_user(self._me)

    def first_connector(self) -> str:
        """The connector to open the form with: the profile's, or for a new one the most probable."""
        if self.old is not None:
            return self.old.connector
        if FIRST_CONNECTOR in self.connectors:
            return FIRST_CONNECTOR
        return next((name for name, info in self.connectors.items() if Scope.USER in info.scopes), "") or next(iter(self.connectors), "")

    def first_network(self, networks: Sequence[Network]) -> Target | None:
        """The network to start with: one that is there and that has no profile for them yet, if there is one."""

        def rank(network: Network) -> tuple[bool, bool]:
            return (network.target, self.owner.scope, self.owner.user) in self._taken, not network.available

        return min(networks, key=rank).target if networks else None

    def suggested_name(self) -> str:
        """A name for a new profile, after its network, that no other profile has."""
        name = start = Fixer.to_profile_name(self.target.name if self.target is not None else "")
        number = 2
        while name in self._names:
            ending = f"-{number}"
            name, number = start[: root_utils.PROFILE_NAME_MAX - len(ending)] + ending, number + 1
        return name

    def owners(self) -> list[Owner]:
        """Whom the profile can be for with this connector. The first is the most probable."""
        assert self.connector is not None
        possible = [Owner.for_user(self._me), Owner.machine(), Owner.for_user()]
        if self.old is not None:  # one for somebody else can stay theirs, but only they can create one (Q69)
            possible.append(Owner(self.old.scope, self.old.user))
        return [owner for owner in dict.fromkeys(possible) if owner.scope in self.connector.scopes]

    def choose_owner(self, owner: Owner) -> None:
        self.owner = self._chosen_owner = owner

    def open(self, connector: ConnectorInfo, defaults: Defaults) -> None:
        """Show the settings of ``connector``, with what an administrator set for it on this kind of network (#128).

        What was typed before stays where the connector has the same setting,
        and so does what the stored profile has. A profile that is changed gets
        the defaults only with another connector: it keeps what it has blank.
        """
        self.connector, self.defaults, self.locked = connector, defaults, defaults.locked
        self.owner = self._chosen_owner if self._chosen_owner in self.owners() else self.owners()[0]
        if self.old is None:
            values = dict(defaults.values)
        elif connector.name == self.old.connector:
            values = dict(self.old.settings)
        else:
            before = self.connectors.get(self.old.connector)
            values = dict(defaults.values) | (fields.kept(self.old.settings, before, connector) if before is not None else {})
        self.values = {}
        for each in connector.fields:
            value = values.get(each.name)
            if value is None and each.kind is FieldKind.BOOLEAN and each.required and each.default is None:
                value = False  # what a switch shows that nobody has touched
            given = self._given.get((each.name, each.kind), value)
            if each.kind is not FieldKind.CHOICE or given is None or given in each.choices:
                value = given
            self.values[each.name] = defaults.values.get(each.name) if each.name in self.locked else value

    def field(self, name: str) -> Field:
        assert self.connector is not None
        return next(each for each in self.connector.fields if each.name == name)

    def give(self, name: str, value: object) -> None:
        """Take what the person filled in: text as it was typed, a file's path or content, yes or no, or ``None`` for nothing."""
        if name in self.locked:
            raise ValueError(f"{name} is locked")
        self.values[name] = self._given[name, self.field(name).kind] = value

    def has_stored(self, name: str) -> bool:
        """Whether the stored profile may have a secret for this field, which it keeps if the field stays empty."""
        return self.old is not None and self.connector is not None and self.connector.name == self.old.connector and self.field(name).secret

    # --- what Active Directory has (#124) -----------------------------------------------------------

    def missing_from_directory(self) -> list[str]:
        """The settings that are blank and that Active Directory may know."""
        return authorities.missing(self.connector, self.values) if self.connector is not None else []

    def look_up(self, directory: Directory) -> Choice:
        """Fill in what Active Directory has for the blank ones. If the person has to choose, ``give`` that and call it again."""
        assert self.connector is not None
        choice = authorities.choose(self.connector, self.values, directory)
        for name, value in choice.settings.items():
            self.give(name, value)
        return choice

    # --- saving ----------------------------------------------------------------------------------

    def settings(self) -> dict[str, object]:
        """The settings to send. What is blank, and what can't be read as its field's kind, is left out."""
        return self._read()[0]

    def profile(self) -> Profile:
        """The profile to send. ``wrong`` has to be empty for one to save; otherwise it is only good for checking the rest."""
        assert self.connector is not None
        name = self.name if self._wrong_name() is None else self.suggested_name()
        target = self.target or Target(TargetKind.WIFI, "?")
        return Profile(
            name=name, target=target, scope=self.owner.scope, user=self.owner.user, connector=self.connector.name, settings=self.settings()
        )

    def wrong(self) -> Marks:
        """What is wrong as far as that can be told without the daemon, which knows the rest."""
        assert self.connector is not None
        marks: Marks = {}
        name = self._wrong_name()
        if name is not None:
            marks[Place.NAME, ""] = name
        if self.target is None:
            marks[Place.NETWORK, ""] = Problem("target", N_("required"))
        marks |= self.marks(self.defaults.problems)
        marks |= {(Place.SETTING, name): problem for name, problem in self._read()[1].items()}
        for each in self.connector.fields:
            if each.required and Connector.is_missing(self.values[each.name]) and not self.has_stored(each.name):
                marks.setdefault((Place.SETTING, each.name), Problem(each.name, N_("required")))
        return marks

    def marks(self, problems: Iterable[Problem]) -> Marks:
        """The places of the daemon's problems with this profile."""
        assert self.connector is not None
        settings = {each.name for each in self.connector.fields}
        marks: Marks = {}
        for problem in problems:
            if problem.field in settings:
                marks[Place.SETTING, problem.field] = problem
            elif problem.field == "user":
                marks[Place.OWNER, ""] = problem
            elif problem.field in (Place.NAME, Place.NETWORK, Place.OWNER, Place.CONNECTOR):
                marks[Place(problem.field), ""] = problem
            else:  # such as a line of the settings file
                marks[Place.FORM, problem.field] = problem
        return marks

    def _wrong_name(self) -> Problem | None:
        if self.old is not None:
            return None
        if not self.name:
            return Problem("name", N_("required"))
        if not Checker.is_profile_name(self.name):
            template = N_("must be 1 to {max} letters, digits, '.', '_' or '-', starting with a letter or digit")
            return Problem("name", template, {"max": root_utils.PROFILE_NAME_MAX})
        if self.name in self._names:
            return Problem("name", N_("there is already a profile with this name"))
        return None

    def _read(self) -> tuple[dict[str, object], dict[str, Problem]]:
        """The settings as their fields' kinds, and the problems with those that can't be read."""
        assert self.connector is not None
        settings: dict[str, object] = {}
        problems: dict[str, Problem] = {}
        for each in self.connector.fields:
            value = self.values[each.name]
            if Connector.is_missing(value):
                continue
            if isinstance(value, str) and each.name not in self.locked:
                try:
                    value = fields.typed(self._texts, each, value)
                except ValueError:
                    problems[each.name] = fields.wrong(each)
                    continue
            settings[each.name] = value
        return settings, problems


@dataclass(frozen=True)
class Result:
    """What came of saving a form."""

    marks: Mapping[tuple[Place, str], Problem] = field(default_factory=dict)  # what is wrong with it; then nothing was saved
    stored: bool = False  # whether the profile is there now as it was filled in
    error: PardusConnectorError | None = None  # why it isn't, or why it doesn't work although it is stored


def save(client: Client, form: Form, quiet: Client) -> Result:
    """Save what was filled in and log in with it, or say everything that is wrong with it (Q37).

    Somebody is asked for a password only for a form without a mistake that
    shows without the daemon. ``quiet`` is a client that never has anybody
    asked: over SSH, even one's own profile needs a password (#119).
    """
    marks, profile = form.wrong(), form.profile()
    if marks:
        if form.is_mine and not form.defaults.problems:
            try:
                marks = form.marks(quiet.check(profile)) | marks
            except PardusConnectorError:  # what is known is enough to go on with
                pass
        return Result(marks)
    try:
        client.save(profile)
    except InvalidProfile as error:
        return Result(form.marks(error.problems), error=error)
    except (*LOGIN_ERRORS, *NO_CERTIFICATE_ERRORS) as error:  # a new profile stays, a changed one is as before
        return Result(stored=form.old is None and _is_there(client, profile.name), error=error)
    except PardusConnectorError as error:
        return Result(error=error)
    return Result(stored=True)


def _is_there(client: Client, name: str) -> bool:
    try:
        return any(info.name == name for info in client.profiles())
    except PardusConnectorError:
        return False


# --- after the network refused somebody (Q70) -------------------------------------------------------


def to_give_again(info: ProfileInfo, connector: ConnectorInfo | None) -> list[Field]:
    """The secrets to ask for after the network refused a user's profile. Empty if a new one wouldn't help, or isn't theirs to give."""
    if not info.is_refused or not info.own or connector is None or not connector.after_refusal:
        return []
    return [each for each in connector.fields if each.secret]


def first_to_show(infos: Collection[ProfileInfo], connectors: Mapping[str, ConnectorInfo]) -> ProfileInfo | None:
    """The profile to show when a front end starts: one that needs a new password, else one's own that failed, else the first own one."""
    waits = [info for info in infos if to_give_again(info, connectors.get(info.connector or ""))]
    failed = [info for info in infos if info.own and info.is_refused]
    own = [info for info in infos if info.own]
    return next(iter([*waits, *failed, *own, *infos]), None)


def with_secrets(form: Form, secrets: Mapping[str, str]) -> Form:
    """The form with new secrets, as far as they were typed: the others stay as they are stored."""
    for name, secret in secrets.items():
        if secret:
            form.give(name, secret)
    return form
