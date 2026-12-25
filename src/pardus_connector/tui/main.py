"""The main screen: the list at the side, the chosen profile or a form, and at the bottom the keys that can be used."""

from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Input

from pardus_connector.client import Client, ProfileInfo
from pardus_connector.frontends.desk import Desk
from pardus_connector.frontends.form import Form
from pardus_connector.frontends.pages import Page
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import APP_NAME
from pardus_connector.frontends.work import Worker
from pardus_connector.i18n import N_
from pardus_connector.tui.details import Details
from pardus_connector.tui.dialogs import ChooseFile, Confirm
from pardus_connector.tui.editor import Editor
from pardus_connector.tui.sidebar import Sidebar
from pardus_connector.tui.widgets import Bar, Button, Label, Notice


class Main(Screen[None]):
    """The screen. ``desk`` knows what it shows, and does what its keys say.

    ``quiet`` is a client that never has anybody asked for a password, for what
    the screen asks by itself. ``me`` is the account of whoever uses it, and
    ``warnings`` is what they should hear at once.
    """

    BINDINGS = [
        ("n", "desk('create')"),
        ("c", "desk('connect')"),
        ("a", "desk('apply')"),
        ("e", "desk('change')"),
        ("d", "desk('delete')"),
        ("q", "desk('quit')"),
        ("escape", "to_the_list"),
    ]

    def __init__(self, client: Client, quiet: Client, texts: Texts, me: str, worker: Worker, warnings: Iterable[str] = ()) -> None:
        super().__init__()
        self._texts, self._warnings = texts, list(warnings)
        self.desk = Desk(client, quiet, texts, me, self, worker)
        self.editor: Editor | None = None
        self._pressed: Callable[[], None] | None = None
        _ = texts.text
        self.notice = Notice()
        self.working = Label(_(N_("Working; a login can take a minute or two…")), id="working")
        self.sidebar = Sidebar(texts, self.desk.choose)
        self.details = Details(texts, self.desk.show_settings, self.desk.give_again)
        self.nothing_text, self.nothing_button = Label(), Button("", self._nothing_pressed)
        self.nothing = Vertical(self.nothing_text, self.nothing_button, id="nothing")
        self.panes = Horizontal(self.sidebar, self.nothing, self.details, id="panes")
        self.bar = Bar(id="bar")

    def compose(self) -> ComposeResult:
        yield Label(APP_NAME, id="title")
        yield self.notice
        yield self.working
        yield self.panes
        yield self.bar

    def on_mount(self) -> None:
        self.tell("\n".join(self._warnings), problem=True)
        self.show_text(self._texts.text(N_("Reading…")))
        self.show_state()
        self.desk.load()

    # --- the keys ---------------------------------------------------------------------------------------------

    def show_keys(self) -> None:
        """Show the keys that can be used now. The letters are typed in where somebody types."""
        _, desk = self._texts.text, self.desk
        if self.editor is not None:
            keys = [("Ctrl+S", _(N_("Save")), "desk('save_form')"), ("Esc", _(N_("Cancel")), "desk('cancel_form')")]
        elif isinstance(self.focused, Input):
            keys = [("Enter", self.details.send.text, "desk('send')"), ("Esc", _(N_("Back to the list")), "to_the_list")]
        else:
            keys = []
            if desk.is_free:
                keys.append(("n", _(N_("New profile")), "desk('create')"))
            if desk.is_free and desk.info is not None:
                keys += [
                    ("c", _(N_("Connect now")), "desk('connect')"),
                    ("a", _(N_("Apply again")), "desk('apply')"),
                    ("e", _(N_("Change")), "desk('change')"),
                    ("d", _(N_("Delete")), "desk('delete')"),
                ]
            keys.append(("q", _(N_("Quit")), "desk('quit')"))
        self.bar.show(keys)

    def on_descendant_focus(self) -> None:
        self.show_keys()

    def on_descendant_blur(self) -> None:
        self.show_keys()

    def action_desk(self, what: str) -> None:
        """Do what a key says, if that is possible now."""
        desk = self.desk
        if self.editor is not None:
            if what == "save_form":
                self.editor.action_save()
            elif what == "cancel_form":
                self.editor.action_cancel()
        elif what == "quit":
            self.app.exit()
        elif what == "send":
            self.details.send.press()
        elif what == "create":
            desk.create()
        elif desk.is_free and desk.info is not None:
            {"connect": desk.connect, "apply": desk.apply, "change": desk.change, "delete": desk.delete}[what]()

    def action_to_the_list(self) -> None:
        if self.editor is None:
            self.notice.show("")
            self.sidebar.focus()

    # --- what the desk shows ----------------------------------------------------------------------------------

    def show_list(self, infos: Sequence[ProfileInfo], chosen: str | None) -> None:
        self.sidebar.fill(infos, chosen)

    def show_page(self, page: Page) -> None:
        self.details.show_page(page)
        self.details.display, self.nothing.display = True, False

    def show_text(self, text: str, button: str = "", pressed: Callable[[], None] | None = None) -> None:
        self.nothing_text.show(text)
        self.nothing_button.show(button)
        self.nothing_button.display = bool(button)
        self._pressed = pressed
        self.details.display, self.nothing.display = False, True

    def _nothing_pressed(self) -> None:
        if self._pressed is not None:
            self._pressed()

    def show_state(self) -> None:
        self.working.display = self.desk.busy
        self.details.set_free(self.desk.is_free)
        self.show_keys()

    def tell(self, text: str, problem: bool = False) -> None:
        self.notice.show(text, problem)

    def confirm(self, question: str, yes: str, no: str, confirmed: Callable[[], None]) -> None:
        self.app.push_screen(Confirm(question, yes, no, confirmed))

    def forget_secrets(self) -> None:
        self.details.forget_secrets()

    def open_form(self, form: Form) -> None:
        def choose_file(title: str, start: Path, chosen: Callable[[str], None]) -> None:
            self.app.push_screen(ChooseFile(self._texts, title, start, chosen))

        self.editor = Editor(self.desk, form, choose_file)
        self.panes.display = False
        self.mount(self.editor, before=self.bar)

    def close_form(self) -> None:
        if self.editor is not None:
            self.editor.remove()
            self.editor = None
        self.panes.display = True

    def place_keyboard(self, must: bool) -> None:
        if not must and self.focused in self.focus_chain:
            return
        if self.details.secrets and self.details.display:
            next(iter(self.details.secrets.values())).take_keyboard()
        elif self.sidebar.rows:
            self.sidebar.focus()
        elif self.nothing_button.display:
            self.nothing_button.focus()
