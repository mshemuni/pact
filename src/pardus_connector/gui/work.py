"""Asking the daemon without making the window wait.

An answer can take minutes: somebody may have to type an administrator's
password, and a login that nobody answers takes 75 seconds. Each call runs in
a thread of its own, and what comes of it is given back in GTK's.
"""

import logging
import threading
from collections.abc import Callable
from typing import Any

from gi.repository import GLib

from pardus_connector.errors import InternalError, PardusConnectorError

log = logging.getLogger(__name__)


class Worker:
    """Runs a window's calls. After ``stop``, nobody hears what came of them."""

    def __init__(self) -> None:
        self._stopped = False

    def start(
        self, function: Callable[..., Any], *arguments: object,
        done: Callable[[Any], None], failed: Callable[[PardusConnectorError], None],
    ) -> None:  # fmt: skip
        """Call ``function`` in a thread, and then ``done`` with its answer, or ``failed`` with its error, in this one."""

        def work() -> None:
            try:
                answer = function(*arguments)
            except PardusConnectorError as error:
                GLib.idle_add(self._give, failed, error)
            except Exception:  # a mistake of this program's: the window must not wait for ever
                log.exception("%s failed", getattr(function, "__name__", function))
                GLib.idle_add(self._give, failed, InternalError())
            else:
                GLib.idle_add(self._give, done, answer)

        threading.Thread(target=work, daemon=True).start()

    def stop(self) -> None:
        self._stopped = True

    def _give(self, take: Callable[[Any], None], what: object) -> bool:
        if not self._stopped:
            take(what)
        return GLib.SOURCE_REMOVE
