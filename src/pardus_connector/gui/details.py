"""The main area for the chosen profile: how it does, whom it is for, its settings, and its certificate."""

from collections.abc import Callable, Mapping

from gi.repository import Gtk

from pardus_connector.frontends.pages import Page, SettingsPart
from pardus_connector.frontends.texts import Texts
from pardus_connector.gui import utils, widgets
from pardus_connector.i18n import N_


class Details(Gtk.Box):
    """A profile's page.

    ``show_settings`` is called when somebody wants to see the settings of a
    profile that isn't theirs, for which an administrator's password is
    needed, and ``give_again`` with the new secrets after the network refused
    the old ones.
    """

    def __init__(self, texts: Texts, show_settings: Callable[[], None], give_again: Callable[[Mapping[str, str]], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=utils.MARGIN)
        self._texts = texts
        self._show_settings = show_settings
        self._give_again = give_again
        self.icon = widgets.icon(utils.UNKNOWN_ICON)
        self.icon.set_pixel_size(32)
        self.title = widgets.label("", "pc-title")
        self.status = widgets.label("", selectable=True)
        self.advice = widgets.label("", selectable=True)
        texts_ = widgets.box(self.title, self.status, self.advice, vertical=True)
        texts_.set_hexpand(True)
        self.icon.set_valign(Gtk.Align.START)
        self.secrets: dict[str, Gtk.PasswordEntry] = {}
        self.send: Gtk.Button | None = None
        self._free = True  # whether something can be sent now
        self._ask, self._about = widgets.box(vertical=True), widgets.box(vertical=True)
        self._settings, self._certificates = widgets.box(vertical=True), widgets.box(vertical=True)
        self._ask.set_visible(False)
        self._shown: dict[Gtk.Box, object] = {}  # what each of them shows
        for part in (widgets.box(self.icon, texts_, spacing=utils.SPACE), self._ask, self._about, self._settings, self._certificates):
            self.append(part)

    # --- showing ----------------------------------------------------------------------------------

    def show_page(self, page: Page) -> None:
        """Show a profile. A new password that is being typed stays."""
        _ = self._texts.text
        self.icon.set_from_icon_name(utils.STATE_ICONS[page.state] if page.state is not None else utils.UNKNOWN_ICON)
        self.title.set_label(page.name)
        self.status.set_label(page.status)
        self.advice.set_label(page.advice)
        self.advice.set_visible(bool(page.advice))
        self._show_question(page)
        self._put(self._about, page.about, _(N_("Profile")), lambda: widgets.facts(page.about))
        self._put(self._settings, (page.name, page.settings), _(N_("Settings")), lambda: self._make_settings(page.settings))
        self._certificates.set_visible(bool(page.certificates))
        self._put(self._certificates, page.certificates, _(N_("Certificate")), lambda: self._make_certificates(page))

    def _make_settings(self, settings: SettingsPart) -> Gtk.Widget:
        if settings.question:
            button = widgets.text_button(self._texts.text(N_("Show the settings")), self._show_settings)
            button.set_halign(Gtk.Align.START)
            return widgets.box(widgets.label(settings.question), button, vertical=True)
        parts = [widgets.facts(settings.rows)] if settings.rows else []
        return widgets.box(*parts, *map(widgets.label, settings.lines), vertical=True, spacing=utils.SPACE)

    def _make_certificates(self, page: Page) -> Gtk.Widget:
        parts = []
        for title, lines in page.certificates:
            parts.append(widgets.label(title))
            parts += [widgets.label(line, "pc-help", selectable=True) for line in lines]
        return widgets.box(*parts, vertical=True)

    def _show_question(self, page: Page) -> None:
        """Ask for a new password after the network refused the old one (Q70)."""
        asked = (page.name, tuple(page.secrets)) if page.secrets else None
        if self._shown.get(self._ask) == asked:
            return
        self._shown[self._ask], self.secrets, self.send = asked, {}, None
        widgets.clear(self._ask)
        self._ask.set_visible(bool(page.secrets))
        if not page.secrets:
            return
        texts, parts = self._texts, []
        parts.append(widgets.label(texts.text(N_("The network refused the login. If your password changed, enter the new one here."))))
        for key, name in page.secrets:
            entry = Gtk.PasswordEntry(show_peek_icon=True, hexpand=True)
            widgets.name_it(entry, name)
            entry.connect("activate", lambda _entry: self._sent())
            entry.connect("changed", lambda _entry: self._typed())
            self.secrets[key] = entry
            title = Gtk.Label(label=name, mnemonic_widget=entry)
            parts.append(widgets.box(title, entry, spacing=utils.SPACE))
        self.send = widgets.text_button(texts.text(N_("Save and connect")), self._sent, "suggested-action")
        self.send.set_halign(Gtk.Align.END)
        parts.append(self.send)
        self._ask.append(widgets.section(texts.text(N_("New password")), widgets.box(*parts, vertical=True, spacing=utils.SPACE)))
        self._typed()

    def _typed(self) -> None:
        if self.send is not None:
            self.send.set_sensitive(self._free and any(entry.get_text() for entry in self.secrets.values()))

    def set_free(self, free: bool) -> None:
        """Whether new secrets can be sent now, or something else is going on."""
        self._free = free
        self._typed()

    def _sent(self) -> None:
        typed = {name: entry.get_text() for name, entry in self.secrets.items()}
        if self._free and any(typed.values()):
            self._give_again(typed)

    def forget_secrets(self) -> None:
        """Empty the fields for new passwords."""
        for entry in self.secrets.values():
            entry.set_text("")

    def _put(self, place: Gtk.Box, what: object, title: str, make: Callable[[], Gtk.Widget]) -> None:
        """Show a section, unless it is there already: the text that somebody is reading or selecting has to stay."""
        if place in self._shown and self._shown[place] == what:
            return
        self._shown[place] = what
        widgets.clear(place)
        place.append(widgets.section(title, make()))
