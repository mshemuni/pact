"""The window: a header bar with icon buttons, the list at the side, and the chosen profile or a form (Q21)."""

from collections.abc import Callable, Iterable, Sequence

from gi.repository import Gdk, Gtk

from pardus_connector.client import Client, ProfileInfo
from pardus_connector.frontends.desk import Desk
from pardus_connector.frontends.form import Form
from pardus_connector.frontends.pages import Page
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import APP_NAME
from pardus_connector.frontends.work import Worker
from pardus_connector.gui import dialogs, utils, widgets
from pardus_connector.gui.details import Details
from pardus_connector.gui.editor import Editor
from pardus_connector.gui.sidebar import Sidebar
from pardus_connector.gui.work import hand_over, tidy_up_only_here
from pardus_connector.i18n import N_


class Window(Gtk.ApplicationWindow):
    """The program's window. ``desk`` knows what it shows, and does what its buttons say.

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
        super().__init__(application=application, title=APP_NAME, icon_name=utils.APP_ID)
        self.set_default_size(*utils.WINDOW_SIZE)
        self._client = client
        self._choose_file, self._confirm = choose_file, confirm
        tidy_up_only_here()
        self.worker = Worker(hand_over)
        self.desk = Desk(client, quiet, texts, me, self, self.worker)
        self.editor: Editor | None = None
        self._was_busy = False
        self._used: Gtk.Widget | None = None  # what had the keyboard when the daemon began to do something
        self._make(texts)
        for warning in warnings:
            self.notice.tell(warning, problem=True)
        self._stop: Callable[[], None] | None = None
        self.connect("close-request", self._closed)
        self.desk.load()

    def _make(self, texts: Texts) -> None:
        _, desk = texts.text, self.desk
        self.new_button = widgets.icon_button(utils.NEW_ICON, _(N_("New profile")), desk.create)
        self.connect_button = widgets.icon_button(utils.CONNECT_ICON, _(N_("Connect now")), desk.connect)
        self.apply_button = widgets.icon_button(utils.APPLY_ICON, _(N_("Apply again")), desk.apply)
        self.change_button = widgets.icon_button(utils.CHANGE_ICON, _(N_("Change")), desk.change)
        self.delete_button = widgets.icon_button(utils.DELETE_ICON, _(N_("Delete")), desk.delete)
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

        self.sidebar = Sidebar(texts, desk.choose)
        self.details = Details(texts, desk.show_settings, desk.give_again)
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
        for keys, press in (("<Control>n", desk.create), ("<Control>w", self.close)):
            action = Gtk.CallbackAction.new(lambda *_args, press=press: press() is None)
            shortcuts.add_shortcut(Gtk.Shortcut(trigger=Gtk.ShortcutTrigger.parse_string(keys), action=action))
        self.add_controller(shortcuts)
        self.show_text(_(N_("Reading…")))
        self.show_state()

    def listen(self) -> None:
        """Show what changes by itself or from outside, as long as the window is open. This thread has to run GTK's loop."""
        self._stop = self._client.on_changed(self.desk.load)

    # --- what the desk shows ----------------------------------------------------------------------------------

    def show_list(self, infos: Sequence[ProfileInfo], chosen: str | None) -> None:
        self.sidebar.fill(infos, chosen)

    def show_page(self, page: Page) -> None:
        self.details.show_page(page)
        self.pages.set_visible_child_name("details")

    def show_text(self, text: str, button: str = "", pressed: Callable[[], None] | None = None) -> None:
        self.empty.set_label(text)
        self.empty_button.set_label(button)
        self.empty_button.set_visible(bool(button))
        self._empty_clicked = pressed
        self.pages.set_visible_child_name("empty")

    def _empty_pressed(self) -> None:
        if self._empty_clicked is not None:
            self._empty_clicked()

    def show_state(self) -> None:
        """Show which buttons can be used, and whether something is going on. Meanwhile the window stays usable."""
        desk = self.desk
        begins, ends = desk.busy and not self._was_busy, self._was_busy and not desk.busy
        self._was_busy = desk.busy
        if begins:
            self._used = self.get_focus()
        self.working.set_visible(desk.busy)
        self.spinner.set_spinning(desk.busy)
        self.new_button.set_sensitive(desk.is_free)
        for button in (self.connect_button, self.apply_button, self.change_button, self.delete_button):
            button.set_sensitive(desk.is_free and desk.info is not None)
        self.sidebar.set_sensitive(desk.form is None)
        self.details.set_free(desk.is_free)
        if ends and self._used is not None and not self._has_focus():
            self._used.grab_focus()  # the button that was pressed couldn't be used meanwhile

    def tell(self, text: str, problem: bool = False) -> None:
        if text:
            self.notice.tell(text, problem)
        else:
            self.notice.dismiss()

    def confirm(self, question: str, yes: str, no: str, confirmed: Callable[[], None]) -> None:
        self._confirm(self, question, yes, no, confirmed)

    def forget_secrets(self) -> None:
        self.details.forget_secrets()

    def open_form(self, form: Form) -> None:
        self.editor = Editor(self.desk, form, lambda title, chosen: self._choose_file(self, title, chosen))
        self.pages.add_named(self.editor, "form")
        self.pages.set_visible_child_name("form")
        self.set_default_widget(self.editor.save)
        self.editor.network.grab_focus()

    def close_form(self) -> None:
        if self.editor is not None:
            self.pages.remove(self.editor)
            self.editor = None
        self.set_default_widget(None)

    # --- the keyboard ------------------------------------------------------------------------------------------

    def _has_focus(self) -> bool:
        """Whether the keyboard gets to something. It doesn't once what had it is gone, hidden or can't be used."""
        focus = self.get_focus()
        return focus is not None and focus.get_mapped() and focus.is_sensitive()

    def place_keyboard(self, must: bool) -> None:
        if not must and self._has_focus():
            return
        if self.details.secrets and self.pages.get_visible_child_name() == "details":
            next(iter(self.details.secrets.values())).grab_focus()
        elif not self.sidebar.focus():
            self.new_button.grab_focus()

    def _closed(self, _window: Gtk.Window) -> bool:
        """Nothing hears from the daemon any more. What it does already goes on."""
        self.worker.stop()
        if self._stop is not None:
            self._stop()
        return False


def load_style() -> None:
    """Add the program's own few rules to the theme."""
    provider = Gtk.CssProvider()
    provider.load_from_string(utils.STYLE)
    display = Gdk.Display.get_default()
    if display is not None:
        Gtk.StyleContext.add_provider_for_display(display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
