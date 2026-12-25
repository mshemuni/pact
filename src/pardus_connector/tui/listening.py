"""GLib's main loop in a thread of its own.

The daemon's signals and polkit's questions come through one, and Textual has
another kind.
"""

import threading
from collections.abc import Callable

from gi.repository import GLib


class Listening:
    """The thread. What is called in it hears signals there."""

    def __init__(self) -> None:
        self._context = GLib.MainContext()
        self._loop = GLib.MainLoop.new(self._context, False)
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        self._context.push_thread_default()
        try:
            self._loop.run()
        finally:
            self._context.pop_thread_default()

    def call(self, function: Callable[..., None], *arguments: object) -> None:
        """Have ``function`` called in the thread. This doesn't wait for it."""

        def run(*_data: object) -> bool:
            function(*arguments)
            return GLib.SOURCE_REMOVE

        source = GLib.idle_source_new()
        source.set_callback(run)
        source.attach(self._context)

    def stop(self) -> None:
        self.call(self._loop.quit)
        self._thread.join(5)
