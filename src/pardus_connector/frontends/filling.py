"""What the GUI and the TUI do while somebody fills in a form (#118, #119).

``Form`` knows what the form holds. ``Filling`` gets the rest from the daemon:
the networks to choose from, what an administrator set, and what Active
Directory has. It draws nothing: a ``FormView`` does.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Protocol

from pardus_connector.backends import Network, Owner, Target, TargetKind
from pardus_connector.ca_settings import Choice
from pardus_connector.client import Defaults, Directory
from pardus_connector.connectors import Connector
from pardus_connector.enrollment.utils import Checker
from pardus_connector.errors import PardusConnectorError
from pardus_connector.frontends import authorities
from pardus_connector.frontends.desk import Desk
from pardus_connector.frontends.form import Form, Marks, Result, save
from pardus_connector.frontends.inputs import Question, question
from pardus_connector.frontends.utils import Fixer, Place
from pardus_connector.i18n import N_

Key = tuple[Place, str]  # a line of the form. A setting's has its name
Options = Sequence[tuple[object, str]]  # what there is to choose from: the values with their texts


@dataclass(frozen=True)
class Lookup:
    """What the form says about Active Directory (#124), under the settings."""

    title: str = ""
    found: Sequence[str] = ()  # what was filled in
    name: str = ""  # of the setting that there is a choice for
    options: Options = ()
    help: str = ""  # about that choice
    text: str = ""
    button: str = ""  # asks Active Directory


class FormView(Protocol):
    """What draws the form."""

    def show_networks(self, options: Options, chosen: Target | None, typing: bool) -> None:
        """Offer these networks. ``typing`` tells whether the name of a Wi-Fi network is typed in instead."""

    def show_name(self, name: str) -> None: ...

    def show_owners(self, options: Options, chosen: Owner) -> None: ...

    def show_owner_note(self, text: str) -> None: ...

    def show_connector(self, name: str) -> None: ...

    def show_settings(self, questions: Mapping[str, Question]) -> None:
        """Show the connector's settings, in place of those that are there."""

    def show_lookup(self, lookup: Lookup) -> None: ...

    def show_marks(self, marks: Mapping[Key, str]) -> None:
        """Mark these lines, and no other. The keyboard goes to the first, which has to be seen with its mark."""

    def unmark(self, key: Key) -> None: ...

    def say(self, text: str, busy: bool = False) -> None:
        """Say something beside the buttons. ``busy`` while it waits for something."""

    def show_ready(self, ready: bool) -> None:
        """Whether the form can be saved now."""

    def show_locked(self, locked: bool) -> None:
        """Whether nothing can be changed now, nor given up."""


class Filling:
    """A form that somebody fills in, for the ``desk``. Call ``start`` when the view is there."""

    def __init__(self, desk: Desk, form: Form, view: FormView) -> None:
        self.form = form
        self.typing = False  # whether the name of a Wi-Fi network is typed in
        self.waits = 0  # for how many answers it waits before anything can be saved
        self._desk, self._texts, self._worker, self._view = desk, desk.texts, desk.worker, view
        self._ssid = ""
        self._networks: list[Network] = []
        self._opening = 0  # the number of the last request for an administrator's defaults
        self._named = False  # whether the person gave the name themself
        self._looking = form.target is None  # whether there is no network to choose yet
        self._directory: Directory | None = None  # what Active Directory has, while there is a choice
        self._choice = Choice()
        self._says_wait = False  # whether what it says beside the buttons is that it waits

    def start(self) -> None:
        self._offer_networks()
        self.choose_connector(self.form.first_connector())
        if self._looking:
            self._wait(self._texts.text(N_("Looking for networks…")))
        self._ask(self._desk.quiet.networks, done=self._networks_found, failed=lambda error: self._networks_found([], error))

    @property
    def is_open(self) -> bool:
        """Whether the form is still there. Somebody can close it before the view is there, or before an answer (#140)."""
        return self._desk.form is self.form

    def _ask(self, function: Callable[..., Any], *arguments: object, done: Callable[[Any], None], failed: Callable[[PardusConnectorError], None]) -> None:  # fmt: skip
        """Get something for the form. Nobody hears of it once the form is closed."""

        def if_open(take: Callable[[Any], None]) -> Callable[[Any], None]:
            return lambda answer: take(answer) if self.is_open else None

        self._worker.start(function, *arguments, done=if_open(done), failed=if_open(failed))

    @property
    def title(self) -> str:
        if self.form.old is None:
            return self._texts.text(N_("New profile"))
        return self._texts.text(N_("Change {name}"), name=self.form.name)

    @property
    def places(self) -> list[Place]:
        """The lines above the settings. The name of a profile stays, so it isn't there when one is changed."""
        return [Place.NETWORK, Place.OWNER, Place.CONNECTOR, *([Place.NAME] if self.form.old is None else [])]

    def label(self, place: Place) -> tuple[str, str]:
        """What a line is called, and what to know about it."""
        name, help = {
            Place.NETWORK: (N_("Network"), ""),
            Place.OWNER: (N_("For"), ""),
            Place.CONNECTOR: (N_("Connector"), N_("The way to log in to the network.")),
            Place.NAME: (N_("Name"), N_("What pardus-connector calls the profile: letters without accents, digits, '.', '_' and '-'.")),
        }[place]
        return self._texts.text(name), self._texts.text(help) if help else ""

    @property
    def connectors(self) -> Options:
        """The connectors to choose from."""
        return [(name, info.text(info.label, self._texts.language)) for name, info in self.form.connectors.items()]

    # --- the network ------------------------------------------------------------------------------

    def _networks_found(self, networks: Sequence[Network], error: PardusConnectorError | None = None) -> None:
        # One that says it has no 802.1X is nothing for a profile. Its name can still be typed in.
        self._networks = [each for each in networks if each.is_8021x is not False]
        if self._looking:
            before, self._looking = self._kind, False
            self._answered()
            self.form.target = self.form.first_network(self._networks)
            self._offer_networks()
            self._target_changed(before)
        else:
            self._offer_networks()
        if error is not None:
            self._say(self._texts.error(error))

    def _offer_networks(self) -> None:
        """What to choose from: what there is now, the profile's own, and any Wi-Fi network by its name."""
        _, target = self._texts.text, self.form.target
        if self._looking:
            self._view.show_networks([(None, _(N_("Looking for networks…")))], None, False)
            return
        options: list[tuple[object, str]] = []
        for each in self._networks:
            name = self._texts.network(each.target)
            if each.target.kind is TargetKind.WIRED and not each.available:
                name = _(N_("{network}: the cable is out"), network=name)
            options.append((each.target, name))
        if target is not None and not self.typing and target not in dict(options):
            options.insert(0, (target, self._texts.network(target)))
        options.append((None, _(N_("Another Wi-Fi network…"))))
        self.typing = self.typing or target is None
        self._view.show_networks(options, None if self.typing else target, self.typing)

    def choose_network(self, target: Target | None) -> None:
        """Take a network from the list, or ``None`` to type in a name."""
        if self._looking:
            return
        before, self.typing = self._kind, target is None
        if target is None:
            self.type_network(self._ssid)
        else:
            self.form.target = target
            self._target_changed(before)

    def type_network(self, name: str) -> None:
        """Take the name of a Wi-Fi network that isn't in the list."""
        self._ssid = name
        if not self.typing:
            return
        before = self._kind
        try:
            self.form.target = Target.wifi(name)
        except ValueError:  # empty or too long
            self.form.target = None
        self._target_changed(before)

    @property
    def _kind(self) -> TargetKind:
        """The kind of network, for which an administrator can have set something of its own."""
        if self.form.target is not None:
            return self.form.target.kind
        return TargetKind.WIRED if self._looking else TargetKind.WIFI

    def _target_changed(self, before: TargetKind) -> None:
        self._view.unmark((Place.NETWORK, ""))
        if self.form.old is None and not self._named:
            self.form.name = self.form.suggested_name() if self.form.target is not None else ""
            self._view.show_name(self.form.name)
            self._view.unmark((Place.NAME, ""))
        if self._kind is not before and self.form.connector is not None:
            self.choose_connector(self.form.connector.name)

    def type_name(self, name: str) -> None:
        """Take the profile's name. It then no longer follows the network's."""
        if name != self.form.name:
            self._named, self.form.name = True, name
            self._view.unmark((Place.NAME, ""))

    # --- whom it is for -----------------------------------------------------------------------------

    def _offer_owners(self) -> None:
        mine = Owner.for_user(self._desk.me)
        options = []
        for owner in self.form.owners():
            text = self._texts.text(N_("{user} (you)"), user=self._desk.me) if owner == mine else self._texts.owner(owner)
            options.append((owner, text))
        self._view.show_owners(options, self.form.owner)
        self._explain_owner()

    def choose_owner(self, owner: Owner) -> None:
        self.form.choose_owner(owner)
        self._view.unmark((Place.OWNER, ""))
        self._explain_owner()

    def _explain_owner(self) -> None:
        self._view.show_owner_note("" if self.form.is_mine else self._texts.text(N_("Saving it needs an administrator's password.")))

    # --- the connector and its settings ----------------------------------------------------------------

    def choose_connector(self, name: str) -> None:
        """Get what an administrator set for this connector, and show its settings."""
        self._opening += 1
        number = self._opening
        self._wait(self._texts.text(N_("Reading…")))

        def show(defaults: Defaults, error: PardusConnectorError | None = None) -> None:
            self._answered()
            if number != self._opening:  # another one was chosen meanwhile
                return
            self.form.open(self.form.connectors[name], defaults)
            self._view.show_connector(name)
            self._view.unmark((Place.CONNECTOR, ""))
            self._offer_owners()
            self._show_settings()
            self._offer_lookup()
            problems = [f"{Fixer.to_printable(p.field)}: {p.message(self._texts.language)}" for p in defaults.problems]
            if error is not None:
                problems.append(self._texts.error(error))
            if problems:
                self._say(" ".join(problems))

        if name not in self.form.connectors:
            self._answered()
            self._say(self._texts.text(N_("no connector named {connector} is installed"), connector=name))
            return
        self._ask(self._desk.quiet.defaults, name, self._kind, done=show, failed=lambda error: show(Defaults(), error))

    def _show_settings(self) -> None:
        form = self.form
        assert form.connector is not None
        self._view.show_settings({
            each.name: question(
                self._texts, form.connector, each, form.values[each.name], locked=each.name in form.locked, stored=form.has_stored(each.name)
            )
            for each in form.connector.fields
        })  # fmt: skip

    def give(self, name: str, value: object) -> None:
        """Take what somebody filled in for a setting."""
        self.form.give(name, value)
        self._view.unmark((Place.SETTING, name))

    # --- what Active Directory has (#124) ----------------------------------------------------------------

    def _offer_lookup(self) -> None:
        """Offer to look up what is still missing."""
        self._directory = None
        if not self.form.missing_from_directory():
            self._view.show_lookup(Lookup())
            return
        text = N_("Active Directory may know the settings of the CA. Looking them up needs an administrator's password.")
        self._view.show_lookup(Lookup(text=self._texts.text(text), button=self._texts.text(N_("Look them up"))))

    def ask_directory(self) -> None:
        controller = self.form.values.get("controller")
        name = str(controller) if not Connector.is_missing(controller) and Checker.is_host_name(controller) else ""
        self._lock(self._texts.text(N_("Asking Active Directory…")))
        self._ask(self._desk.client.authorities, name, done=self._directory_read, failed=self._directory_not_read)

    def _directory_not_read(self, error: PardusConnectorError) -> None:
        self._unlock()
        self._say(self._texts.text(N_("The missing settings of the CA couldn't be looked up: {reason}"), reason=error.message(self._texts.language)))

    def _directory_read(self, directory: Directory) -> None:
        self._unlock()
        self._fill_in(directory, {})

    def _fill_in(self, directory: Directory, taken: Mapping[str, object]) -> None:
        """Fill in what Active Directory has, and ask where there is a choice. Nothing is saved before somebody presses Save.

        ``taken`` is what was filled in before they chose.
        """
        connector = self.form.connector
        assert connector is not None
        choice = self.form.look_up(directory)
        choice = replace(choice, settings={**taken, **choice.settings})
        self._directory, self._choice = directory if choice.open else None, choice
        self._show_settings()
        _, lookup = self._texts.text, Lookup()
        if choice.settings:
            found = [Fixer.to_printable(line) for line in authorities.found(self._texts, connector, choice)]
            title = _(N_("Found in Active Directory, at {controller}:"), controller=directory.controller)
            lookup = Lookup(Fixer.to_printable(title), found)
        if choice.open:
            name = connector.text(self.form.field(choice.open).label, self._texts.language)
            options = [(None, _(N_("Choose one…"))), *((each, each) for each in choice.options)]
            lookup = replace(lookup, name=name, options=options, help=_(N_("Active Directory has more than one that fits.")))
        elif choice.authority is None:
            lookup = replace(lookup, text=_(N_("Active Directory lists no CA that fits, or this PC may not see it. `pardus-connector certificate authorities --all` shows what there is.")))  # fmt: skip
        elif "template" in choice.settings:
            lookup = replace(lookup, text=_(N_("Whether this PC may use the template is only known for sure when it asks the CA.")))
        self._view.show_lookup(lookup)

    def choose_found(self, value: object) -> None:
        """Take one of what Active Directory has for a setting. There may be a choice for another one afterwards."""
        if value is None or self._directory is None:
            return
        self.form.give(self._choice.open, value)
        self._fill_in(self._directory, {**self._choice.settings, self._choice.open: value})

    # --- saving -------------------------------------------------------------------------------------------

    def save(self) -> None:
        """Save the form and log in with it, unless it waits for something."""
        if self.waits:
            return
        self._mark({})
        self._lock(self._texts.text(N_("Working; a login can take a minute or two…")))
        self._worker.start(save, self._desk.client, self.form, self._desk.quiet, done=self._saved, failed=lambda error: self._saved(Result(error=error)))

    def _saved(self, result: Result) -> None:
        self._unlock()
        if result.stored:
            self._desk.saved(result)
        elif result.marks:
            self._mark(result.marks)
        elif result.error is not None:
            self._say(self._texts.error(result.error))

    def _mark(self, marks: Marks) -> None:
        """Mark every line that is wrong (Q37), and say the rest."""
        language = self._texts.language
        lines: list[Key] = [(place, "") for place in self.places]
        lines += [(Place.SETTING, each.name) for each in (self.form.connector.fields if self.form.connector is not None else ())]
        marked = {key: marks[key].message(language) for key in lines if key in marks}
        said = [f"{Fixer.to_printable(problem.field)}: {problem.message(language)}" for key, problem in marks.items() if key not in marked]
        if marked:
            said.insert(0, self._texts.text(N_("Nothing was saved. Correct what is marked.")))
        self._view.show_marks(marked)
        self._say(" ".join(said))

    # --- waiting -----------------------------------------------------------------------------------------------

    def _say(self, text: str, busy: bool = False) -> None:
        self._says_wait = busy
        self._view.say(text, busy)

    def _wait(self, text: str) -> None:
        """Wait for an answer while the form can be filled in, but not saved."""
        self.waits += 1
        self._view.show_ready(False)
        self._say(text, busy=True)

    def _answered(self) -> None:
        self.waits -= 1
        if not self.waits:
            self._view.show_ready(True)
            if self._says_wait:
                self._say("")

    def _lock(self, text: str) -> None:
        """Wait for an answer while nothing can be changed."""
        self._view.show_locked(True)
        self._wait(text)

    def _unlock(self) -> None:
        self._answered()
        self._view.show_locked(False)
