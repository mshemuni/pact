"""The form for a new profile, and for changing one."""

from collections.abc import Mapping

from gi.repository import GLib, Gtk

from pardus_connector.backends import Owner, Target
from pardus_connector.frontends.desk import Desk
from pardus_connector.frontends.filling import Filling, Key, Lookup, Options
from pardus_connector.frontends.form import Form
from pardus_connector.frontends.inputs import Question
from pardus_connector.frontends.utils import Place
from pardus_connector.gui import inputs, utils, widgets
from pardus_connector.i18n import N_


class Editor(Gtk.Box):
    """A form with its buttons, for the ``desk``."""

    def __init__(self, desk: Desk, form: Form, choose_file: inputs.ChooseFile) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.form = form
        self.filling = filling = Filling(desk, form, self)
        self._texts, self._choose_file = desk.texts, choose_file
        self._suggesting = False
        _ = desk.texts.text

        self.name = Gtk.Entry(activates_default=True, max_length=64)
        self.name.connect("changed", lambda _entry: None if self._suggesting else filling.type_name(self.name.get_text()))
        self.network = inputs.Choice([], None, self._network_chosen)
        self.ssid = Gtk.Entry(activates_default=True, visible=False, placeholder_text=_(N_("The Wi-Fi network's name")))
        self.ssid.connect("changed", lambda _entry: filling.type_network(self.ssid.get_text()))
        widgets.name_it(self.ssid, _(N_("The Wi-Fi network's name")))
        self.owner = inputs.Choice([], None, self._owner_chosen)
        self.connector = inputs.Choice(filling.connectors, None, lambda name: filling.choose_connector(str(name)))
        contents = {Place.NETWORK: self.network, Place.OWNER: self.owner, Place.CONNECTOR: self.connector, Place.NAME: self.name}
        self.places = {}
        for place in filling.places:
            name, help = filling.label(place)
            self.places[place] = inputs.Row(name, contents[place], help)
        self.places[Place.NETWORK].insert_child_after(self.ssid, self.network)
        self.settings: dict[str, inputs.Row] = {}

        profile = widgets.box(*self.places.values(), vertical=True, spacing=utils.SPACE)
        self._settings = widgets.box(vertical=True, spacing=utils.SPACE)
        self._lookup = widgets.box(vertical=True, spacing=utils.SMALL)
        self.look_up: Gtk.Button | None = None
        self.options: inputs.Choice | None = None  # between what Active Directory has, if there is a choice
        self._content = widgets.box(
            widgets.label(filling.title, "pc-title"),
            widgets.section(_(N_("Profile")), profile),
            widgets.section(_(N_("Settings")), widgets.box(self._settings, self._lookup, vertical=True, spacing=utils.SPACE)),
            vertical=True, spacing=utils.MARGIN,
        )  # fmt: skip

        self.message = Gtk.Label(xalign=0, wrap=True, hexpand=True, accessible_role=Gtk.AccessibleRole.ALERT)
        self.spinner = Gtk.Spinner(visible=False)
        self.cancel = widgets.text_button(_(N_("Cancel")), desk.cancelled)
        self.save = widgets.text_button(_(N_("Save")), filling.save, "suggested-action")
        bar = widgets.box(self.spinner, self.message, self.cancel, self.save, spacing=utils.SPACE)
        for side in ("top", "bottom", "start", "end"):
            getattr(bar, f"set_margin_{side}")(utils.SPACE)
        self._page = widgets.page(self._content)
        for widget in (self._page, Gtk.Separator(), bar):
            self.append(widget)
        filling.start()

    # --- what somebody does --------------------------------------------------------------------------

    def _network_chosen(self, target: object) -> None:
        assert target is None or isinstance(target, Target)
        self.ssid.set_visible(target is None)
        self.filling.choose_network(target)
        if target is None:
            self.ssid.grab_focus()

    def _owner_chosen(self, owner: object) -> None:
        assert isinstance(owner, Owner)
        self.filling.choose_owner(owner)

    # --- what the form shows ------------------------------------------------------------------------------

    def show_networks(self, options: Options, chosen: Target | None, typing: bool) -> None:
        self.network.offer(options, chosen)
        self.ssid.set_visible(typing)

    def show_name(self, name: str) -> None:
        self._suggesting = True
        self.name.set_text(name)
        self._suggesting = False

    def show_owners(self, options: Options, chosen: Owner) -> None:
        self.owner.offer(options, chosen)

    def show_owner_note(self, text: str) -> None:
        self.places[Place.OWNER].note(text)

    def show_connector(self, name: str) -> None:
        if self.connector.value != name:
            self.connector.offer(self.filling.connectors, name)

    def show_settings(self, questions: Mapping[str, Question]) -> None:
        widgets.clear(self._settings)
        self.settings = {name: inputs.setting(self._texts, each, self._taker(name), self._choose_file) for name, each in questions.items()}
        for row in self.settings.values():
            self._settings.append(row)
        if not self.settings:
            self._settings.append(widgets.label(self._texts.text(N_("This connector has no settings."))))

    def _taker(self, name: str) -> inputs.Changed:
        return lambda value: self.filling.give(name, value)

    def show_lookup(self, lookup: Lookup) -> None:
        widgets.clear(self._lookup)
        self.look_up = self.options = None
        parts: list[Gtk.Widget] = []
        if lookup.title:
            parts += [widgets.label(lookup.title), *(widgets.label(line, "pc-help", selectable=True) for line in lookup.found)]
        if lookup.options:
            # Not at once, because it takes away what was just used.
            self.options = inputs.Choice(lookup.options, None, lambda value: GLib.idle_add(self._take_found, value))
            parts.append(inputs.Row(lookup.name, self.options, lookup.help))
        if lookup.text:
            parts.append(widgets.label(lookup.text))
        if lookup.button:
            self.look_up = widgets.text_button(lookup.button, self.filling.ask_directory)
            self.look_up.set_halign(Gtk.Align.START)
            parts.append(self.look_up)
        for part in parts:
            self._lookup.append(part)
        self._lookup.set_visible(bool(parts))
        if self.options is not None:
            self.options.grab_focus()

    def _take_found(self, value: object) -> bool:
        self.filling.choose_found(value)
        if self.options is None:  # what had the keyboard is gone
            self.save.grab_focus()
        return GLib.SOURCE_REMOVE

    def show_marks(self, marks: Mapping[Key, str]) -> None:
        first = None
        for key, row in self._rows().items():
            row.mark(marks.get(key, ""))
            first = first or (row if key in marks else None)
        if first is not None:
            first.focus.grab_focus()
            widgets.scroll_to(self._page, first)

    def unmark(self, key: Key) -> None:
        self._rows()[key].mark("")

    def _rows(self) -> dict[Key, inputs.Row]:
        """The form's lines, from top to bottom."""
        rows: dict[Key, inputs.Row] = {(place, ""): row for place, row in self.places.items()}
        return rows | {(Place.SETTING, name): row for name, row in self.settings.items()}

    def say(self, text: str, busy: bool = False) -> None:
        self.message.set_label(text)
        self.spinner.set_visible(busy)
        self.spinner.set_spinning(busy)

    def show_ready(self, ready: bool) -> None:
        self.save.set_sensitive(ready)

    def show_locked(self, locked: bool) -> None:
        self._content.set_sensitive(not locked)
        self.cancel.set_sensitive(not locked)
        if not locked:
            self.save.grab_focus()  # what had the keyboard couldn't be used meanwhile
