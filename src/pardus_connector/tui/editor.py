"""The form for a new profile, and for changing one."""

from collections.abc import Callable, Mapping
from pathlib import Path

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widget import Widget

from pardus_connector.backends import Owner, Target
from pardus_connector.frontends.desk import Desk
from pardus_connector.frontends.filling import Filling, Key, Lookup, Options
from pardus_connector.frontends.form import Form
from pardus_connector.frontends.inputs import Question
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Kind, Place
from pardus_connector.i18n import N_
from pardus_connector.tui.widgets import Button, Choice, Entry, Field, Label, Row, TakesKeyboard

# Asks for a file: the question, where to begin, and what to call with the path of the one that was chosen.
ChooseFile = Callable[[str, Path, Callable[[str], None]], None]


class FileInput(Vertical):
    """A file's path, typed or chosen from the folders. It is opened as the user, when the profile is saved (Q42)."""

    def __init__(self, texts: Texts, name: str, value: object, changed: Callable[[object], None], entered: Callable[[], None], choose_file: ChooseFile) -> None:  # fmt: skip
        super().__init__()
        self._texts, self._title = texts, name
        self._changed, self._choose_file = changed, choose_file
        self.entry = Entry("", self._typed, entered)
        self.button = Button(texts.text(N_("Choose a file…")), self._choose)
        self.clear = Button(texts.text(N_("Remove the file")), lambda: self.take(None))
        self._show(value)

    def compose(self) -> ComposeResult:
        yield Field(self.entry)
        with Horizontal(classes="field"):
            yield self.button
            yield self.clear

    def take(self, value: str | None) -> None:
        """Take the file that was chosen, or none."""
        self._show(value)
        self._changed(value)

    def _typed(self, text: str) -> None:
        self.take(text or None)

    def _show(self, value: object) -> None:
        name = self._texts.file(value) if value is not None else ""
        is_path = name == value
        if self.entry.value != (name if is_path else ""):
            self.entry.show(name if is_path else "")
        self.entry.placeholder = "" if is_path else name  # one of pardus-connector's own, which has no path to type
        self.clear.disabled = value is None

    def _choose(self) -> None:
        start = Path(self.entry.value).expanduser().parent if self.entry.value else Path.home()
        self._choose_file(self._title, start if start.is_dir() else Path.home(), self.take)


class Editor(Vertical):
    """A form with its buttons, for the ``desk``."""

    BINDINGS = [("ctrl+s", "save"), ("escape", "cancel")]

    def __init__(self, desk: Desk, form: Form, choose_file: ChooseFile) -> None:
        super().__init__(id="editor")
        self.form = form
        self.filling = filling = Filling(desk, form, self)
        self._desk, self._texts, self._choose_file = desk, desk.texts, choose_file
        _ = desk.texts.text

        self.name_entry = Entry("", filling.type_name, filling.save, length=64)
        self.network = Choice([], None, self._network_chosen)
        self.ssid = Entry("", filling.type_network, filling.save, default=_(N_("The Wi-Fi network's name")))
        self._ssid_field = Field(self.ssid)
        self.owner = Choice([], None, self._owner_chosen)
        self.connector = Choice(filling.connectors, None, lambda name: filling.choose_connector(str(name)))
        contents: dict[Place, tuple[Widget, TakesKeyboard]] = {
            Place.NETWORK: (Vertical(Field(self.network), self._ssid_field), self.network),
            Place.OWNER: (Field(self.owner), self.owner),
            Place.CONNECTOR: (Field(self.connector), self.connector),
            Place.NAME: (Field(self.name_entry), self.name_entry),
        }
        self.places = {}
        for place in filling.places:
            title, help = filling.label(place)
            self.places[place] = Row(title, contents[place][0], help, contents[place][1])
        self.settings: dict[str, Row] = {}
        self.inputs: dict[str, Entry | Choice | FileInput] = {}  # what the settings are filled in with
        self.look_up: Button | None = None
        self.options: Choice | None = None  # between what Active Directory has, if there is a choice

        self._content = VerticalScroll(id="form", can_focus=False)
        self._settings, self._lookup = Vertical(id="settings"), Vertical(id="lookup")
        self.message = Label(id="message")
        self.save = Button(_(N_("Save")), filling.save)
        self.cancel = Button(_(N_("Cancel")), self.action_cancel)

    def compose(self) -> ComposeResult:
        with self._content:
            yield Label(self.filling.title, classes="heading")
            yield from self.places.values()
            yield Label(self._texts.text(N_("Settings")), classes="heading")
            yield self._settings
            yield self._lookup
        with Horizontal(id="buttons"):
            yield self.message
            yield self.save
            yield self.cancel

    def on_mount(self) -> None:
        if not self.filling.is_open:
            return
        # Its scroll bar exists from now on. Textual makes one when it is needed first, and never ends one that it makes while
        # the form is being removed.
        _ = self._content.vertical_scrollbar
        self.filling.start()
        self.network.focus()

    # --- what somebody does --------------------------------------------------------------------------

    def action_save(self) -> None:
        self.filling.save()

    def action_cancel(self) -> None:
        if not self._content.disabled:
            self._desk.cancelled()

    def _network_chosen(self, target: object) -> None:
        assert target is None or isinstance(target, Target)
        self._show_ssid(target is None)
        self.filling.choose_network(target)
        if target is None:
            self.ssid.take_keyboard()

    def _show_ssid(self, typing: bool) -> None:
        self._ssid_field.display = typing
        self.places[Place.NETWORK].focus_on = self.ssid if typing else self.network

    def _owner_chosen(self, owner: object) -> None:
        assert isinstance(owner, Owner)
        self.filling.choose_owner(owner)

    # --- what the form shows ------------------------------------------------------------------------------

    def show_networks(self, options: Options, chosen: Target | None, typing: bool) -> None:
        self.network.offer(options, chosen)
        self._show_ssid(typing)

    def show_name(self, name: str) -> None:
        self.name_entry.show(name)

    def show_owners(self, options: Options, chosen: Owner) -> None:
        self.owner.offer(options, chosen)

    def show_owner_note(self, text: str) -> None:
        self.places[Place.OWNER].note(text)

    def show_connector(self, name: str) -> None:
        if self.connector.chosen != name:
            self.connector.offer(self.filling.connectors, name)

    def show_settings(self, questions: Mapping[str, Question]) -> None:
        self._settings.remove_children()
        self.inputs = {}
        self.settings = {name: self._setting(name, each) for name, each in questions.items()}
        rows: list[Widget] = [*self.settings.values()]
        self._settings.mount_all(rows or [Label(self._texts.text(N_("This connector has no settings.")))])

    def _setting(self, name: str, question: Question) -> Row:
        """The line for one of the connector's settings."""

        def give(value: object) -> None:
            self.filling.give(name, value)

        value, title, entered = question.value, question.name, self.filling.save
        if question.kind is Kind.NOTHING:
            lock = Label(self._texts.text(N_("Locked by an administrator")), classes="lock")
            return Row(title, Vertical(Label(str(value)), lock), question.help)
        if question.kind is Kind.FILE:
            file = self.inputs[name] = FileInput(self._texts, title, value, give, entered, self._choose_file)
            return Row(title, file, question.help, file.entry)
        entry: Entry | Choice
        if question.kind is Kind.SWITCH:
            entry = Choice([(each, self._texts.value(each)) for each in (True, False)], bool(value), give)
        elif question.kind is Kind.CHOICE:
            entry = Choice(question.options, value, give)
        else:
            text = "" if value is None else str(value)
            secret = question.kind is Kind.SECRET
            entry = Entry(text, lambda typed: give(typed or None), entered, secret=secret, default=question.default)
        self.inputs[name] = entry
        return Row(title, Field(entry), question.help, entry)

    def show_lookup(self, lookup: Lookup) -> None:
        self._lookup.remove_children()
        self.look_up = self.options = None
        parts: list[Widget] = []
        if lookup.title:
            parts += [Label(lookup.title), *(Label(f"  {each}", classes="found") for each in lookup.found)]
        if lookup.options:
            self.options = Choice(lookup.options, None, self._take_found)
            parts.append(Row(lookup.name, Field(self.options), lookup.help, self.options))
        if lookup.text:
            parts.append(Label(lookup.text))
        if lookup.button:
            self.look_up = Button(lookup.button, self.filling.ask_directory)
            parts.append(self.look_up)
        self._lookup.mount_all(parts)
        if self.options is not None:
            self.options.take_keyboard()

    def _take_found(self, value: object) -> None:
        self.filling.choose_found(value)
        if self.options is None:  # what had the keyboard is gone
            self.save.focus()

    def show_marks(self, marks: Mapping[Key, str]) -> None:
        first = None
        for key, row in self._rows().items():
            row.mark(marks.get(key, ""))
            first = first or (row if key in marks else None)
        if first is not None:
            if first.focus_on is not None:
                first.focus_on.take_keyboard()
            self.call_after_refresh(first.scroll_visible, animate=False)  # with what is wrong, under the input

    def unmark(self, key: Key) -> None:
        self._rows()[key].mark("")

    def _rows(self) -> dict[Key, Row]:
        """The form's lines, from top to bottom."""
        rows: dict[Key, Row] = {(place, ""): row for place, row in self.places.items()}
        return rows | {(Place.SETTING, name): row for name, row in self.settings.items()}

    def say(self, text: str, busy: bool = False) -> None:
        self.message.show(text)

    def show_ready(self, ready: bool) -> None:
        self.save.disabled = not ready

    def show_locked(self, locked: bool) -> None:
        self._content.disabled = self.cancel.disabled = locked
        if not locked:
            self.save.focus()  # what had the keyboard couldn't be used meanwhile
