"""Run ``pardus-connector-tui``: ``python3 -m pardus_connector.tui`` or the installed command."""

import logging
import os
import pwd
import shutil
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager

from pardus_connector import settings
from pardus_connector.client import Client
from pardus_connector.frontends.texts import Texts
from pardus_connector.i18n import N_
from pardus_connector.tui import utils
from pardus_connector.tui.utils import Checker


def main() -> None:
    """The installed command ``pardus-connector-tui``."""
    language, problems = settings.choose_language()
    texts = Texts(language)
    if not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        sys.exit(texts.text(N_("There is no terminal here to show the view in. For scripts, use `pardus-connector`.")))
    if not Checker.has_colours():
        os.environ["NO_COLOR"] = "1"  # which Textual obeys
    try:
        from pardus_connector.tui.app import App, listen
    except ImportError as error:
        sys.exit(texts.text(N_("The view needs Textual and GLib for Python, from the packages python3-textual and python3-gi: {reason}"), reason=error))
    warnings = [texts.text(N_("Warning: {file}: {problem}"), file=each.field, problem=each.message(language)) for each in problems]
    client = Client()
    with errors_kept():
        logging.basicConfig(format="%(name)s: %(message)s")
        app = App(client, Client(interactive=False), texts, pwd.getpwuid(os.getuid()).pw_name, warnings=warnings, listen=listen(client))
        app.run()
        if not Checker.has_second_screen():
            sys.stdout.write(utils.EMPTY_SCREEN)
            sys.stdout.flush()
    sys.exit(app.return_code or 0)


@contextmanager
def errors_kept() -> Iterator[None]:
    """Keep what is written to standard error away from the view, and write it once the view is gone.

    Textual draws the view on standard error, where polkit's helper and GLib
    would write across it. So the view gets a descriptor of its own.
    """
    before, shown = sys.__stderr__, os.dup(2)
    with tempfile.TemporaryFile() as kept, open(shown, "w", encoding="utf-8", errors="backslashreplace") as view:
        os.dup2(kept.fileno(), 2)
        sys.__stderr__ = view  # type: ignore[misc]
        try:
            yield
        finally:
            sys.__stderr__ = before  # type: ignore[misc]
            if sys.stderr is not None:
                sys.stderr.flush()
            view.flush()
            os.dup2(shown, 2)
            kept.seek(0)
            with open(2, "wb", closefd=False) as errors:
                shutil.copyfileobj(kept, errors)


if __name__ == "__main__":
    main()
