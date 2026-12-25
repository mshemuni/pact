"""What the window's threads have to leave to GTK's: showing an answer, and ending widgets."""

import gc
from collections.abc import Callable
from typing import Any

from gi.repository import GLib

from pardus_connector.gui import utils


def hand_over(take: Callable[[Any], None], what: Any) -> None:
    """Have ``take`` called with ``what`` in GTK's thread, from any other one."""

    def give() -> bool:
        take(what)
        if gc.get_count()[0] >= utils.OBJECTS_MAX:
            gc.collect()
        return GLib.SOURCE_REMOVE

    GLib.idle_add(give)


def tidy_up_only_here() -> None:
    """Have Python end what nobody needs any more only in GTK's thread, whenever there was an answer (``hand_over``).

    By itself it does that in whichever thread makes the next object. In one that asks the daemon, it would end the
    widgets of a closed form while GTK uses others, and GTK then ends the whole program (found with #119).
    """
    gc.disable()
