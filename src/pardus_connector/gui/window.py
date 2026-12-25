"""The window: a header bar with icon buttons, the list at the side, and the chosen profile or a form (Q21)."""

from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from gi.repository import Gdk, Gtk

from pardus_connector.client import CertificateInfo, Client, ConnectorInfo, ProfileInfo
from pardus_connector.errors import AccessDenied, AuthenticationFailed, InvalidProfile, PardusConnectorError
from pardus_connector.frontends import notices
from pardus_connector.frontends.form import Form, Result, first_to_show, save, with_secrets
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.gui import dialogs, utils, widgets
from pardus_connector.gui.details import Details, Known
from pardus_connector.gui.editor import Editor
from pardus_connector.gui.sidebar import Sidebar
from pardus_connector.gui.work import Worker
from pardus_connector.i18n import N_
from pardus_connector.profiles import Profile


class Window(Gtk.ApplicationWindow):
    """The program's window.

    ``quiet`` is a client that never has anybody asked for a password, for what
    the window asks by itself. ``me`` is the account of whoever uses it, and
    ``warnings`` is what they should hear at once.
    """

    def __init__(
        self, client: Client, quiet: Client, texts: Texts, me: str, *, warnings: Iterable[str] = (),
        application: Gtk.Application | None = None,
        choose_file: Callable[[Gtk.Window, str, Callable[[str], None]], None] = dialogs.choose_file,
        confirm: Callable[[Gtk.Window, str, str, str, Callable[[], None]], None] = dialogs.confirm,
    ) -> None:  # fmt: skip
        super().__init__(application=application, title=utils.APP_NAME, icon_name=utils.APP_ID)
        self.set_default_size(*utils.WINDOW_SIZE)
        self._client, self._quiet, self._texts, self._me = client, quiet, texts, me
        self._choose_file, self._confirm = choose_file, confirm
        self.worker = Worker()
        self.connectors: dict[str, ConnectorInfo] = {}
        self.profiles: dict[str, ProfileInfo] = {}
        self.certificates: Sequence[CertificateInfo] = ()
        self.chosen: str | None = None  # the profile that is shown
        self.known: dict[str, Known] = {}  # the settings that were read, of the chosen profile only
        self.editor: Editor | None = None
        self._loaded = False
        self._loading = self._load_again = False
        self._busy = False
        self._refused = False  # the network refused what was just asked for, so its new password comes next (Q70)
        self._used: Gtk.Widget | None = None  # what had the keyboard when the daemon began to do something
        self._make(texts)
        for warning in warnings:
            self.notice.tell(warning, problem=True)
        self._stop: Callable[[], None] | None = None
        self.connect("close-request", self._closed)
        self.load()

    def _make(self, texts: Texts) -> None:
        _ = texts.text
        self.new_button = widgets.icon_button(utils.NEW_ICON, _(N_("New profile")), self.create)
        self.connect_button = widgets.icon_button(utils.CONNECT_ICON, _(N_("Connect now")), self.connect_profile)
        self.apply_button = widgets.icon_button(utils.APPLY_ICON, _(N_("Apply again")), self.apply_profile)
        self.change_button = widgets.icon_button(utils.CHANGE_ICON, _(N_("Change")), self.change_profile)
        self.delete_button = widgets.icon_button(utils.DELETE_ICON, _(N_("Delete")), self.delete_profile)
        header = Gtk.HeaderBar()
        header.pack_start(self.new_button)
        for button in (self.delete_button, self.change_button, self.apply_button, self.connect_button):  # from the right
            header.pack_end(button)
        self.set_titlebar(header)

        self.notice = widgets.Notice(_(N_("Close the message")))
        self.spinner = Gtk.Spinner()
        self.working = widgets.box(self.spinner, widgets.label(_(N_("Working; a login can take a minute or two…"))), spacing=utils.SPACE)
        self.working.add_css_class("pc-notice")
        self.working.set_visible(False)

        self.sidebar = Sidebar(texts, self.choose)
        self.details = Details(texts, self.show_settings, self.give_again)
        self.empty = widgets.label("", wrap=True)
        self.empty_button = widgets.text_button("", self._empty_pressed, "suggested-action")
        self._empty_clicked: Callable[[], None] | None = None
        empty = widgets.box(self.empty, self.empty_button, vertical=True, spacing=utils.SPACE)
        self.empty.set_justify(Gtk.Justification.CENTER)
        self.empty_button.set_halign(Gtk.Align.CENTER)
        empty.set_halign(Gtk.Align.CENTER)
        empty.set_valign(Gtk.Align.CENTER)
        self.pages = Gtk.Stack(hexpand=True, vexpand=True)
        self.pages.add_named(widgets.page(empty), "empty")
        self.pages.add_named(widgets.page(self.details), "details")
        panes = Gtk.Paned(start_child=self.sidebar, end_child=self.pages, resize_start_child=False, shrink_start_child=False, shrink_end_child=False)
        panes.set_vexpand(True)
        self.set_child(widgets.box(self.notice, self.working, panes, vertical=True, spacing=0))

        shortcuts = Gtk.ShortcutController(scope=Gtk.ShortcutScope.GLOBAL)
        for keys, press in (("<Control>n", self.create), ("<Control>w", self.close)):
            action = Gtk.CallbackAction.new(lambda *_args, press=press: press() is None)
            shortcuts.add_shortcut(Gtk.Shortcut(trigger=Gtk.ShortcutTrigger.parse_string(keys), action=action))
        self.add_controller(shortcuts)
        self._say_empty(_(N_("Reading…")))
        self._update_buttons()

    # --- the profiles ----------------------------------------------------------------------------------

    def listen(self) -> None:
        """Show what changes by itself or from outside, as long as the window is open. This thread has to run GTK's loop."""
        self._stop = self._client.on_changed(self.load)

    def load(self) -> None:
        """Ask for the profiles. If that is going on already, ask again afterwards, as something may have changed meanwhile."""
        if self._loading:
            self._load_again = True
            return
        self._loading, self._load_again = True, False
        self.worker.start(self._read, self.chosen, done=self._show, failed=self._not_read)

    def _read(self, name: str | None) -> tuple[dict[str, ConnectorInfo], list[ProfileInfo], list[CertificateInfo], dict[str, Known]]:
        """Everything that the window shows. ``name`` is the profile that is shown now."""
        connectors = self.connectors or {info.name: info for info in self._quiet.connectors()}
        profiles = self._quiet.profiles()
        try:
            certificates = self._quiet.certificates()
        except PardusConnectorError:
            certificates = []
        info = next((info for info in profiles if info.name == name), None)
        if info is None and not self._loaded:
            info = first_to_show(profiles, connectors)
        known = {}
        # Somebody else's settings are only read again if they were shown: each refusal is written to the log.
        if info is not None and (info.own or self._was_read(info.name)):
            known[info.name] = _settings(self._quiet, info.name)
        return connectors, profiles, certificates, known

    def _was_read(self, name: str) -> bool:
        known = self.known.get(name)
        return known is not None and known.profile is not None

    def _show(self, answer: tuple[dict[str, ConnectorInfo], list[ProfileInfo], list[CertificateInfo], dict[str, Known]]) -> None:
        self.connectors, profiles, self.certificates, known = answer
        self.profiles = {info.name: info for info in profiles}
        first, self._loaded, self._loading = not self._loaded, True, False
        if self.chosen not in self.profiles and not self._load_again:  # or it may be a new one, which this answer is too old for
            chosen = first_to_show(profiles, self.connectors)
            self.chosen = chosen.name if chosen is not None else None
        self.known = {name: each for name, each in (self.known | known).items() if name == self.chosen}
        self.sidebar.fill(profiles, self.chosen)
        self._show_chosen()
        if self._load_again:
            self.load()
        elif self.editor is None:
            if first or not self._has_focus() or (self._refused and self.details.secrets):
                self._place_focus()
            self._refused = False

    def _has_focus(self) -> bool:
        """Whether the keyboard gets to something. It doesn't once what had it is gone, hidden or can't be used."""
        focus = self.get_focus()
        return focus is not None and focus.get_mapped() and focus.is_sensitive()

    def _place_focus(self) -> None:
        """Let the keyboard get to what comes next: a password that the network refused (Q70), or else the list."""
        if self.details.secrets and self.pages.get_visible_child_name() == "details":
            next(iter(self.details.secrets.values())).grab_focus()
        elif not self.sidebar.focus():
            self.new_button.grab_focus()

    def _not_read(self, error: PardusConnectorError) -> None:
        self._loading = False
        if self._loaded:
            self.notice.tell(self._texts.error(error), problem=True)
        else:
            self._say_empty(self._texts.error(error), self._texts.text(N_("Try again")), self.load)
        if self._load_again:
            self.load()

    def choose(self, name: str) -> None:
        """Show a profile."""
        if name == self.chosen:
            return
        self.chosen, self.known = name, {}
        self._show_chosen()

    def _show_chosen(self) -> None:
        """Show the chosen profile, and read its settings if that needs no password."""
        self._update_buttons()
        if self.editor is not None:
            return
        info = self.profiles.get(self.chosen or "")
        if info is None and self.chosen is not None:  # one that was just created
            self._say_empty(self._texts.text(N_("Reading…")))
            return
        if info is None:
            text = N_("There are no profiles yet. A profile tells this PC how to log in to a network.")
            self._say_empty(self._texts.text(text), self._texts.text(N_("New profile")), self.create)
            return
        connector = self.connectors.get(info.connector or "")
        self.details.show_profile(info, connector, self.certificates)
        known = self.known.get(info.name)
        if known is None and info.own:
            self.details.show_settings(info, connector, None)
            self.worker.start(_settings, self._quiet, info.name, done=lambda known: self._settings_read(info.name, known), failed=self._failed)
        else:
            self.details.show_settings(info, connector, known or Known())
        self.pages.set_visible_child_name("details")

    def _settings_read(self, name: str, known: Known) -> None:
        if name != self.chosen or name not in self.profiles:
            return
        self.known = {name: known}
        info = self.profiles[name]
        self.details.show_settings(info, self.connectors.get(info.connector or ""), known)

    def _say_empty(self, text: str, button: str = "", clicked: Callable[[], None] | None = None) -> None:
        """Show a text in place of a profile, with a button that does something about it."""
        self.empty.set_label(text)
        self.empty_button.set_label(button)
        self.empty_button.set_visible(bool(button))
        self._empty_clicked = clicked
        self.pages.set_visible_child_name("empty")

    def _empty_pressed(self) -> None:
        if self._empty_clicked is not None:
            self._empty_clicked()

    # --- waiting for an answer -----------------------------------------------------------------------------

    def _work(self, function: Callable[..., Any], *arguments: object, done: Callable[[Any], None]) -> None:
        """Have the daemon do something that can take a while. Meanwhile the window stays usable, but nothing else can be changed."""
        self.notice.dismiss()
        self._set_busy(True)

        def finished(answer: object) -> None:
            self._set_busy(False)
            done(answer)
            self.load()

        def failed(error: PardusConnectorError) -> None:
            self._refused = isinstance(error, AuthenticationFailed)
            self._set_busy(False)
            self._failed(error)
            self.load()

        self.worker.start(function, *arguments, done=finished, failed=failed)

    def _set_busy(self, busy: bool) -> None:
        if busy:
            self._used = self.get_focus()
        self._busy = busy
        self.working.set_visible(busy)
        self.spinner.set_spinning(busy)
        self._update_buttons()
        if not busy and self._used is not None and not self._has_focus():
            self._used.grab_focus()  # the button that was pressed couldn't be used meanwhile

    def _failed(self, error: PardusConnectorError) -> None:
        self.notice.tell(self._explain(error, self._texts.error(error)), problem=True)

    def _explain(self, error: PardusConnectorError, text: str) -> str:
        """The ``text`` of an error, with everything that is wrong with a profile."""
        language = self._texts.language
        problems = error.problems if isinstance(error, InvalidProfile) else ()
        return "\n".join([text, *(f"{problem.field}: {problem.message(language)}" for problem in problems)])

    def _update_buttons(self) -> None:
        free = not self._busy and self.editor is None and self._loaded
        info = self.profiles.get(self.chosen or "")
        self.new_button.set_sensitive(free)
        for button in (self.connect_button, self.apply_button, self.change_button, self.delete_button):
            button.set_sensitive(free and info is not None)
        self.sidebar.set_sensitive(self.editor is None)
        self.details.set_free(free)

    # --- what the buttons do ---------------------------------------------------------------------------------

    def connect_profile(self) -> None:
        name = self.chosen

        def done(connected: bool) -> None:
            if connected:
                self._tell(N_("Connected with profile {name}."), name=name)
            else:
                self._tell(N_("The network of profile {name} isn't there: the cable is out, or the Wi-Fi network is out of range."), problem=True, name=name)  # fmt: skip

        self._work(self._client.connect, name, done=done)

    def apply_profile(self) -> None:
        name = self.chosen
        self._work(
            self._client.apply, name,
            done=lambda changed: self._tell(N_("Applied profile {name}.") if changed else N_("Profile {name} is up to date."), name=name),
        )  # fmt: skip

    def delete_profile(self) -> None:
        info = self.profiles[self.chosen or ""]
        question = self._texts.text(N_("Delete profile {name}, {network}, for {owner}?"), name=info.name, network=self._texts.network(info.target), owner=self._texts.owner(info))  # fmt: skip

        def confirmed() -> None:
            self._work(self._client.delete, info.name, done=lambda _deleted: self._tell(N_("Deleted profile {name}."), name=info.name))

        self._confirm(self, Fixer.to_printable(question), self._texts.text(N_("Delete")), self._texts.text(N_("Cancel")), confirmed)

    def show_settings(self) -> None:
        """Read the settings of a profile that isn't one's own, which an administrator's password is needed for."""
        name = self.chosen
        self._work(_settings, self._client, name, True, done=lambda known: self._settings_read(str(name), known))

    def give_again(self, secrets: Mapping[str, str]) -> None:
        """Save new secrets after the network refused the old ones, and connect with them (Q70)."""
        name = self.chosen

        def send() -> Result:
            profile = self._client.read(str(name))
            info = self.connectors[profile.connector]
            form = Form(self._texts, self.connectors, self._me, self.profiles.values(), profile)
            form.open(info, self._client.defaults(info.name, profile.target.kind))
            return save(self._client, with_secrets(form, secrets))

        def done(result: Result) -> None:
            if result.stored:
                self.details.forget_secrets()
                self._tell(N_("Changed profile {name}."), name=name)
            elif result.error is not None and not result.marks:
                self._failed(result.error)
            else:
                self._failed(InvalidProfile(result.marks.values(), name=name))

        self._work(send, done=done)

    # --- the form ----------------------------------------------------------------------------------------------

    def create(self) -> None:
        """Open the form for a new profile."""
        if self.new_button.get_sensitive():
            self._edit(None)

    def change_profile(self) -> None:
        """Open the form for the chosen profile, once its settings are read."""
        self._work(self._client.read, self.chosen, done=self._edit)

    def _edit(self, profile: Profile | None) -> None:
        self.notice.dismiss()
        form = Form(self._texts, self.connectors, self._me, self.profiles.values(), profile)
        self.editor = Editor(
            self._texts, self._client, self.worker, form, self._me, lambda title, chosen: self._choose_file(self, title, chosen),
            self._saved, self._cancelled,
        )  # fmt: skip
        self.pages.add_named(self.editor, "form")
        self.pages.set_visible_child_name("form")
        self.set_default_widget(self.editor.save)
        self.editor.network.grab_focus()
        self._update_buttons()

    def _saved(self, result: Result) -> None:
        assert self.editor is not None
        form = self.editor.form
        profile = form.profile()
        self.chosen, self.known = form.name, {}
        self._close_form()
        if result.error is not None:
            reason = self._explain(result.error, result.error.message(self._texts.language))
            self._tell(N_("Profile {name} is stored, but it doesn't work yet: {reason}"), problem=True, name=form.name, reason=reason)
        elif form.old is None:
            self._tell(N_("Created profile {name} for {owner}."), name=form.name, owner=self._texts.owner(profile))
        else:
            self._tell(N_("Changed profile {name}."), name=form.name)
        self.load()

    def _close_form(self) -> None:
        if self.editor is not None:
            self.pages.remove(self.editor)
            self.editor = None
        self.set_default_widget(None)
        self._show_chosen()

    def _cancelled(self) -> None:
        self._close_form()
        self._place_focus()

    # --- the rest ------------------------------------------------------------------------------------------------

    def _tell(self, text: str, problem: bool = False, **values: object) -> None:
        self.notice.tell(self._texts.text(text, **values), problem)

    def _closed(self, _window: Gtk.Window) -> bool:
        """Nothing hears from the daemon any more. What it does already goes on."""
        self.worker.stop()
        if self._stop is not None:
            self._stop()
        return False


def _settings(client: Client, name: str, asked: bool = False) -> Known:
    """A profile's settings, and where they differ from what an administrator locked (#128).

    If they may not be read, there are none, unless somebody ``asked`` for them.
    """
    try:
        profile = client.read(name)
        return Known(profile, [problem for problem in client.check(profile) if problem.locked])
    except InvalidProfile as error:
        return Known(problems=error.problems)
    except AccessDenied:
        if asked:
            raise
        return Known()


def load_style() -> None:
    """Add the program's own few rules to the theme."""
    provider = Gtk.CssProvider()
    provider.load_from_string(utils.STYLE)
    display = Gdk.Display.get_default()
    if display is not None:
        Gtk.StyleContext.add_provider_for_display(display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
