"""Asking the daemon without making the GUI or the TUI wait.

An answer can take minutes: somebody may have to type an administrator's
password, and a login that nobody answers takes 75 seconds. Each call runs in
a thread of its own, and what comes of it is given back in the thread that
shows things. Python doesn't wait for these threads when the program ends.
"""

import logging
import threading
from collections.abc import Callable
from typing import Any

from pardus_connector.errors import InternalError, PardusConnectorError

log = logging.getLogger(__name__)

# Has a function called with something in the thread that shows things, from any other one.
HandOver = Callable[[Callable[[Any], None], Any], None]


class Worker:
    """Runs a front end's calls. After ``stop``, nobody hears what came of them."""

    def __init__(self, hand_over: HandOver) -> None:
        self._hand_over = hand_over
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
                take, what = failed, error
            except Exception:  # a mistake of this program's: nobody must wait for ever
                log.exception("%s failed", getattr(function, "__name__", function))
                take, what = failed, InternalError()
            else:
                take, what = done, answer
            if not self._stopped:
                self._hand_over(lambda given: None if self._stopped else take(given), what)

        threading.Thread(target=work, daemon=True).start()

    def stop(self) -> None:
        self._stopped = True
