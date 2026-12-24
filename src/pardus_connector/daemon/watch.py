"""Being told when a file changes, such as when the machine's password does (#108)."""

import logging
from collections.abc import Callable
from pathlib import Path

from gi.repository import Gio, GLib

log = logging.getLogger(__name__)


def watch_file(path: Path, changed: Callable[[], None]) -> Gio.FileMonitor | None:
    """Call ``changed`` whenever the file is changed, made or deleted, for as long as the result is kept.

    Samba writes its database through memory, which nobody is told about, but
    it also sets the file's time afterwards. Without a watch, which is logged,
    the daily run still finds the change.
    """
    try:
        monitor = Gio.File.new_for_path(str(path)).monitor_file(Gio.FileMonitorFlags.NONE, None)
    except GLib.Error as error:
        log.error("can't watch %s: %s", path, error.message)
        return None
    monitor.connect("changed", lambda *_event: changed())
    return monitor
