"""The program: one window, however often it is started."""

from collections.abc import Sequence

from gi.repository import Gio, Gtk

from pardus_connector.client import Client
from pardus_connector.errors import PardusConnectorError
from pardus_connector.frontends.texts import Texts
from pardus_connector.gui import utils
from pardus_connector.gui.window import Window, load_style


class App(Gtk.Application):
    """Starting it again brings the window to the front."""

    def __init__(self, client: Client, quiet: Client, texts: Texts, me: str, warnings: Sequence[str] = ()) -> None:
        super().__init__(application_id=utils.APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self._client, self._quiet, self._texts, self._me, self._warnings = client, quiet, texts, me, warnings

    def do_activate(self) -> None:
        window = self.get_active_window()
        if window is None:
            load_style()
            window = Window(self._client, self._quiet, self._texts, self._me, warnings=self._warnings, application=self)
            try:
                window.listen()
            except PardusConnectorError:
                pass  # there is no system bus. The window says so itself
        window.present()
