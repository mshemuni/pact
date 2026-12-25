"""The main area for the chosen profile: how it does, whom it is for, its settings, and its certificate."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from gi.repository import Gtk

from pardus_connector import utils as root_utils
from pardus_connector.client import CertificateInfo, ConnectorInfo, ProfileInfo
from pardus_connector.connectors import Problem
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.frontends import notices
from pardus_connector.frontends.form import to_give_again
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.gui import utils, widgets
from pardus_connector.i18n import N_
from pardus_connector.profiles import Profile


@dataclass(frozen=True)
class Known:
    """What is known of a profile besides its status: its settings, or why there are none."""

    profile: Profile | None = None
    problems: Sequence[Problem] = field(default_factory=tuple)  # with a stored profile's file, or what differs from a lock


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
        self._asked: tuple[str, tuple[str, ...]] | None = None  # the profile and the secrets that are asked for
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

    def show_profile(self, info: ProfileInfo, connector: ConnectorInfo | None, certificates: Sequence[CertificateInfo]) -> None:
        """Show what everyone may see of a profile. A new password that is being typed stays."""
        texts = self._texts
        self.icon.set_from_icon_name(utils.STATE_ICONS[info.status.state] if info.status is not None else utils.UNKNOWN_ICON)
        self.title.set_label(info.name)
        self.status.set_label(Fixer.to_printable(texts.status(info.status)))
        self._show_question(info, connector)
        advice = "" if self.secrets else texts.what_to_do(info, connector) or ""
        self.advice.set_label(advice)
        self.advice.set_visible(bool(advice))
        name = info.connector or "?"
        about = [
            (texts.text(N_("Network")), texts.network(info.target)),
            (texts.text(N_("For")), texts.owner(info)),
            (texts.text(N_("Connector")), connector.text(connector.label, texts.language) if connector is not None else name),
        ]
        self._put(self._about, about, texts.text(N_("Profile")), lambda: widgets.facts(about))
        self._show_certificates([each for each in certificates if info.name in each.profiles])

    def show_settings(self, info: ProfileInfo, connector: ConnectorInfo | None, known: Known | None) -> None:
        """Show the profile's settings, without its secrets. ``None`` if they are still being read."""
        texts = self._texts
        title = texts.text(N_("Settings"))
        if known is None:
            self._put(self._settings, None, title, lambda: widgets.label(texts.text(N_("Reading…"))))
            return
        if known.profile is None:
            problems = [Fixer.to_printable(f"{problem.field}: {problem.message(texts.language)}") for problem in known.problems]
            if problems:
                self._put(self._settings, problems, title, lambda: widgets.box(*map(widgets.label, problems), vertical=True))
            else:
                self._put(self._settings, (info.name, info.own), title, lambda: self._make_question(info.own))
            return
        rows = []
        for each in connector.fields if connector is not None else ():
            if each.name in known.profile.settings and not each.secret:  # the daemon never sends one; don't rely on it
                value = known.profile.settings[each.name]
                shown = file_name(texts, value) if each.kind is FieldKind.FILE else texts.value(value)
                rows.append((connector.text(each.label, texts.language), shown))
        warning = notices.lock_warning(texts, info.name, known.problems)

        def make() -> Gtk.Widget:
            parts = [widgets.facts(rows) if rows else widgets.label(texts.text(N_("This profile has no settings.")))]
            if warning:
                parts.append(widgets.label(warning))
            return widgets.box(*parts, vertical=True, spacing=utils.SPACE)

        self._put(self._settings, (rows, warning), title, make)

    def _make_question(self, own: bool) -> Gtk.Widget:
        """In place of settings that need a password. One's own only need one from another PC, such as with ``ssh -X``."""
        message = N_("Showing the settings needs your password.") if own else N_("Only administrators can see the settings of this profile.")
        text = widgets.label(self._texts.text(message))
        button = widgets.text_button(self._texts.text(N_("Show the settings")), self._show_settings)
        button.set_halign(Gtk.Align.START)
        return widgets.box(text, button, vertical=True)

    def _show_question(self, info: ProfileInfo, connector: ConnectorInfo | None) -> None:
        """Ask for a new password after the network refused the old one (Q70)."""
        fields = to_give_again(info, connector)
        asked = (info.name, tuple(each.name for each in fields)) if fields else None
        if asked == self._asked:
            return
        self._asked, self.secrets, self.send = asked, {}, None
        widgets.clear(self._ask)
        self._ask.set_visible(bool(fields))
        if connector is None or not fields:
            return
        texts, parts = self._texts, []
        parts.append(widgets.label(texts.text(N_("The network refused the login. If your password changed, enter the new one here."))))
        for each in fields:
            name = connector.text(each.label, texts.language)
            entry = Gtk.PasswordEntry(show_peek_icon=True, hexpand=True)
            widgets.name_it(entry, name)
            entry.connect("activate", lambda _entry: self._sent())
            entry.connect("changed", lambda _entry: self._typed())
            self.secrets[each.name] = entry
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

    def _show_certificates(self, infos: Sequence[CertificateInfo]) -> None:
        about = [notices.certificate(self._texts, info) for info in infos]

        def make() -> Gtk.Widget:
            parts = []
            for title, lines in about:
                parts.append(widgets.label(title))
                parts += [widgets.label(Fixer.to_printable(line), "pc-help", selectable=True) for line in lines]
            return widgets.box(*parts, vertical=True)

        self._certificates.set_visible(bool(about))
        self._put(self._certificates, about, self._texts.text(N_("Certificate")), make)

    def _put(self, place: Gtk.Box, what: object, title: str, make: Callable[[], Gtk.Widget]) -> None:
        """Show a section, unless it is there already: the text that somebody is reading or selecting has to stay."""
        if place in self._shown and self._shown[place] == what:
            return
        self._shown[place] = what
        widgets.clear(place)
        place.append(widgets.section(title, make()))


def file_name(texts: Texts, value: object) -> str:
    """What to call a file: pardus-connector's own copy of one has no name that anybody knows."""
    if isinstance(value, bytes):
        return texts.text(N_("from Active Directory"))
    if str(value).startswith(f"{root_utils.FILES_DIR}/"):
        return texts.text(N_("stored by pardus-connector"))
    return str(value)
