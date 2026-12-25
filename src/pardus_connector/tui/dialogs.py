"""What asks something over the screen: before deleting, for a file, and for a password."""

from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import DirectoryTree

from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.i18n import N_
from pardus_connector.tui import utils
from pardus_connector.tui.widgets import Button, Choice, Entry, Field, Label

if TYPE_CHECKING:  # it needs polkit's library, and without that the rest still works
    from pardus_connector.tui.agent import Request


class Dialog(ModalScreen[None]):
    """A question. Escape gives up. The program's own keys don't get past it, so it has them too."""

    BINDINGS = [("escape", "give_up"), ("ctrl+q", "app.quit"), ("ctrl+c", "app.quit")]

    def action_give_up(self) -> None:
        self.dismiss()


class Confirm(Dialog):
    """Asks before something that can't be undone. Escape means ``no``, which also has the keyboard at first."""

    def __init__(self, question: str, yes: str, no: str, confirmed: Callable[[], None]) -> None:
        super().__init__()
        self._question, self._confirmed = question, confirmed
        self.no, self.yes = Button(no, self.action_give_up), Button(yes, self._agreed)

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(self._question, classes="question")
            with Horizontal(classes="answers"):
                yield self.no
                yield self.yes

    def on_mount(self) -> None:
        self.no.focus()

    def _agreed(self) -> None:
        self.dismiss()
        self._confirmed()


class Files(DirectoryTree):
    """A tree of folders. Its names are only shown, whatever is in them, and hidden files are left out."""

    ICON_NODE, ICON_NODE_EXPANDED, ICON_FILE = "+ ", "- ", ""  # a text console has no others

    def filter_paths(self, paths: Iterable[Path]) -> Iterable[Path]:
        return [path for path in paths if not path.name.startswith(".")]

    def process_label(self, label: object) -> Text:
        return Text(Fixer.to_printable(label))


class ChooseFile(Dialog):
    """Has a file chosen. ``chosen`` gets its path."""

    def __init__(self, texts: Texts, title: str, start: Path, chosen: Callable[[str], None]) -> None:
        super().__init__()
        self._title, self._chosen = title, chosen
        self.place = Label(str(start))
        self.files = Files(start)
        self.up = Button(texts.text(N_("Folder above")), self._go_up)
        self.cancel = Button(texts.text(N_("Cancel")), self.action_give_up)

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(self._title)
            yield self.place
            yield self.files
            with Horizontal(classes="answers"):
                yield self.up
                yield self.cancel

    def on_mount(self) -> None:
        self.files.focus()

    def _go_up(self) -> None:
        self.files.path = Path(self.files.path).parent
        self.place.show(str(self.files.path))

    def on_directory_tree_file_selected(self, event: DirectoryTree.FileSelected) -> None:
        event.stop()
        self.dismiss()
        self._chosen(str(event.path))


class Password(Dialog):
    """Shows one of polkit's questions, and gives it what somebody types."""

    def __init__(self, texts: Texts, request: "Request") -> None:
        super().__init__()
        self._texts, self._request = texts, request
        self._over = False
        self.entry = Entry("", lambda _text: None, self._answer, secret=True)
        self.entry.disabled = True  # until it is known what is asked for
        self.users = Choice([(user, user) for user in request.users], None, lambda user: request.begin(str(user), self))
        self.prompt, self.text = Label(), Label()
        self.ok = Button(texts.text(N_("OK")), self._answer)
        self.cancel = Button(texts.text(N_("Cancel")), self.action_give_up)

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Label(self._request.message, classes="question")
            if len(self._request.users) > 1:
                yield Label(self._texts.text(N_("Whose password")))
                yield Field(self.users)
            else:
                yield Label(self._texts.text(N_("Password of {user}"), user=self._request.users[0]))
            yield self.prompt
            yield Field(self.entry)
            yield self.text
            with Horizontal(classes="answers"):
                yield self.ok
                yield self.cancel

    def on_mount(self) -> None:
        self._request.begin(self._request.users[0], self)

    def action_give_up(self) -> None:
        self._request.cancel()  # which closes it

    def _answer(self) -> None:
        if self.entry.disabled:
            return
        self.entry.disabled = True
        self.text.show(self._texts.text(N_("Checking…")))
        self._request.answer(self.entry.value)
        self.entry.show("")

    # --- what polkit says ------------------------------------------------------------------------------

    def show_prompt(self, text: str, secret: bool) -> None:
        usual = text.strip() == utils.PASSWORD_PROMPT  # which needs no words of its own, and is always in English
        self.prompt.show(text)
        self.prompt.display = not usual
        self.entry.password = secret
        self.entry.disabled = False
        self.entry.focus()
        if self.text.text == self._texts.text(N_("Checking…")):
            self.text.show("")

    def show_text(self, text: str) -> None:
        self.text.show(text)

    def show_wrong(self) -> None:
        self.text.show(self._texts.text(N_("That wasn't right. Try again.")))

    def close(self) -> None:
        self._over = True
        if self.is_active:
            self.dismiss()

    def on_screen_resume(self) -> None:
        if self._over:  # while another question was over it
            self.dismiss()
