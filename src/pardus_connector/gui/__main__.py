"""Run ``pardus-connector-gui``: ``python3 -m pardus_connector.gui`` or the installed command."""

import logging
import os
import pwd
import sys

from pardus_connector import settings
from pardus_connector.client import Client
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import APP_NAME
from pardus_connector.gui import utils
from pardus_connector.i18n import N_


def main() -> None:
    """The installed command ``pardus-connector-gui``."""
    logging.basicConfig(format="%(name)s: %(message)s")
    language, problems = settings.choose_language()
    os.environ["LANGUAGE"] = language  # for GTK's own texts, such as in its file dialog
    texts = Texts(language)
    try:
        import gi

        gi.require_version("Gdk", "4.0")
        gi.require_version("Gtk", "4.0")
        from gi.repository import Gdk, GLib, Gtk  # noqa: F401 - loading Gtk opens the display
    except (ImportError, ValueError) as error:  # not installed, or only another version
        sys.exit(texts.text(N_("The window needs GTK 4 for Python, from the packages python3-gi and gir1.2-gtk-4.0: {reason}"), reason=error))
    if Gdk.Display.get_default() is None:  # Gtk.init_check() only says so the first time, which is while it is loaded
        sys.exit(texts.text(N_("There is no screen here to show the window on. In a terminal, use `pardus-connector`.")))
    from pardus_connector.gui.app import App

    GLib.set_prgname(utils.APP_ID)  # so that the desktop finds its icon and its name in the menu entry
    GLib.set_application_name(APP_NAME)
    warnings = [texts.text(N_("Warning: {file}: {problem}"), file=each.field, problem=each.message(language)) for each in problems]
    app = App(Client(), Client(interactive=False), texts, pwd.getpwuid(os.getuid()).pw_name, warnings)
    sys.exit(app.run())


if __name__ == "__main__":
    main()
