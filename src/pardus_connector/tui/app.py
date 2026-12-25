"""The program: the main screen, the daemon's signals, and polkit's questions."""

import logging
from collections.abc import Callable, Sequence
from typing import Any

from textual.app import App as _App

from pardus_connector.client import Client
from pardus_connector.errors import PardusConnectorError
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import APP_NAME
from pardus_connector.frontends.work import HandOver, Worker
from pardus_connector.tui import utils
from pardus_connector.tui.main import Main

log = logging.getLogger(__name__)

# Begins to listen for what comes by itself, and returns how to stop that.
Listen = Callable[["App"], Callable[[], None]]


class App(_App[None]):
    """The full-screen view. Without ``listen``, it hears neither the daemon's signals nor polkit's questions."""

    CSS = utils.STYLE
    TITLE = APP_NAME
    ENABLE_COMMAND_PALETTE = False  # it is in English
    AUTO_FOCUS = None  # the screens say themselves what gets the keyboard
    BINDINGS = [("ctrl+q", "quit"), ("ctrl+c", "quit")]

    def __init__(
        self, client: Client, quiet: Client, texts: Texts, me: str, *, warnings: Sequence[str] = (), listen: Listen | None = None
    ) -> None:  # fmt: skip
        super().__init__()
        self.texts = texts
        self.worker = Worker(self.hand_over)
        self.main = Main(client, quiet, texts, me, self.worker, warnings)
        self._listen, self._stop = listen, None

    def on_mount(self) -> None:
        self.push_screen(self.main)
        if self._listen is not None:
            self._stop = self._listen(self)

    def on_unmount(self) -> None:
        """Nothing hears from the daemon any more. What it does already goes on."""
        self.worker.stop()
        if self._stop is not None:
            self._stop()

    def hand_over(self, take: Callable[[Any], None], what: Any) -> None:
        """Have ``take`` called with ``what`` in the view's thread, from any other one."""
        self.call_later(take, what)


def listen(client: Client) -> Listen:
    """Hear the daemon's signals and polkit's questions, in a thread of its own."""
    from pardus_connector.tui.listening import Listening

    def begin(app: App) -> Callable[[], None]:
        listening = Listening()
        listening.start()
        listening.call(_hear_changes, client, app.hand_over, app.main.desk.load)
        listening.call(_answer_polkit, listening, app)
        return listening.stop

    return begin


def _hear_changes(client: Client, hand_over: HandOver, load: Callable[[], None]) -> None:
    try:
        client.on_changed(lambda: hand_over(lambda _none: load(), None))
    except PardusConnectorError:
        pass  # there is no system bus. The view says so itself


def _answer_polkit(listening: Any, app: App) -> None:
    """Ask for passwords in the view. Without this, polkit refuses what needs one, and the view says that."""
    try:
        from gi.repository import Gio, GLib

        from pardus_connector.tui.agent import Agent
        from pardus_connector.tui.dialogs import Password
    except (ImportError, ValueError) as error:  # polkit's library isn't there
        log.warning("can't ask for passwords: %s", error)
        return
    try:
        connection = Gio.bus_get_sync(Gio.BusType.SYSTEM)
    except GLib.Error:
        return
    Agent(listening, app.hand_over, lambda request: app.push_screen(Password(app.texts, request)), app.texts.language, connection).start()
