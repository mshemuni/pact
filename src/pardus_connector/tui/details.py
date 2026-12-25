"""The main area for the chosen profile: how it does, whom it is for, its settings, and its certificate."""

from collections.abc import Callable, Mapping

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.widgets import Static

from pardus_connector.frontends.pages import Page, Rows
from pardus_connector.frontends.texts import Texts
from pardus_connector.i18n import N_
from pardus_connector.tui import utils
from pardus_connector.tui.widgets import Button, Entry, Field, Label, Row, plain


class Details(VerticalScroll):
    """A profile's page.

    ``show_settings`` is called when somebody wants to see the settings of a
    profile that isn't theirs, for which an administrator's password is
    needed, and ``give_again`` with the new secrets after the network refused
    the old ones.
    """

    def __init__(self, texts: Texts, show_settings: Callable[[], None], give_again: Callable[[Mapping[str, str]], None]) -> None:
        super().__init__(id="details")
        self._texts, self._give_again = texts, give_again
        self.page: Page | None = None
        self.secrets: dict[str, Entry] = {}
        self._asked: object = None  # the profile and the secrets that are asked for
        self._free = True  # whether something can be sent now
        self._head, self._body, self._certificates = Static(markup=False), Static(markup=False), Static(markup=False)
        self._ask = Vertical(id="ask")
        self.settings_button = Button(texts.text(N_("Show the settings")), show_settings)
        self.send = Button(texts.text(N_("Save and connect")), self._sent)

    def compose(self) -> ComposeResult:
        yield self._head
        yield self._ask
        yield self._body
        yield self.settings_button
        yield self._certificates

    # --- showing ----------------------------------------------------------------------------------

    def show_page(self, page: Page) -> None:
        """Show a profile. A new password that is being typed stays."""
        if page == self.page:
            return
        if self.page is None or self.page.name != page.name:
            self.scroll_home(animate=False)
        self.page = page
        _ = self._texts.text
        head = [Text(page.name, style="bold"), Text(page.status, style=utils.STATE_STYLES[page.state] if page.state is not None else "")]
        if page.advice:
            head.append(Text(page.advice))
        self._head.update(Group(*head))
        self._show_question(page)
        body = [*_section(_(N_("Profile"))), _facts(page.about), *_section(_(N_("Settings")))]
        if page.settings.question:
            body.append(Text(page.settings.question))
        if page.settings.rows:
            body.append(_facts(page.settings.rows))
        body += [Text(each) for each in page.settings.lines]
        self._body.update(Group(*body))
        self.settings_button.display = bool(page.settings.question)
        certificates: list[RenderableType] = []
        for title, lines in page.certificates:
            certificates += [Text(title), *(Text(f"  {each}") for each in lines)]
        if certificates:
            certificates = [*_section(_(N_("Certificate"))), *certificates]
        self._certificates.update(Group(*certificates))

    def _show_question(self, page: Page) -> None:
        """Ask for a new password after the network refused the old one (Q70)."""
        asked = (page.name, tuple(page.secrets)) if page.secrets else None
        if asked == self._asked:
            return
        self._asked = asked
        if self._ask.has_focus_within:
            self.screen.set_focus(None)  # Textual would give the keyboard to whatever is beside it
        self._ask.remove_children()
        self._ask.display = bool(page.secrets)
        self.secrets = {key: Entry("", lambda _text: self._typed(), self._sent, secret=True) for key, _name in page.secrets}
        if not page.secrets:
            return
        rows = [Row(name, Field(self.secrets[key]), focus_on=self.secrets[key]) for key, name in page.secrets]
        text = self._texts.text(N_("The network refused the login. If your password changed, enter the new one here."))
        self.send = Button(self.send.text, self._sent)
        self._ask.mount_all([Label(text), *rows, self.send])
        self._typed()

    def _typed(self) -> None:
        self.send.disabled = not (self._free and any(entry.value for entry in self.secrets.values()))

    def set_free(self, free: bool) -> None:
        """Whether new secrets can be sent now, or something else is going on."""
        self._free = free
        self.settings_button.disabled = not free
        self._typed()

    def _sent(self) -> None:
        typed = {name: entry.value for name, entry in self.secrets.items()}
        if self._free and any(typed.values()):
            self._give_again(typed)

    def forget_secrets(self) -> None:
        """Empty the fields for new passwords."""
        for entry in self.secrets.values():
            entry.show("")


def _section(title: str) -> list[RenderableType]:
    return [Text(""), plain(title, "bold underline")]


def _facts(rows: Rows) -> Table:
    """What there is to know about something, a line each: what it is, and its value."""
    table = Table.grid(padding=(0, 1))
    table.add_column(max_width=utils.NAMES_WIDTH, overflow="fold")
    table.add_column(overflow="fold")
    for name, value in rows:
        table.add_row(plain(name, "dim"), plain(value))
    return table
