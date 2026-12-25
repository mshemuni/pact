"""Whether the PC's clock can be trusted, from systemd's time and date service, timedated (#130)."""

import logging

from pardus_connector import utils as root_utils
from pardus_connector.daemon import utils

log = logging.getLogger(__name__)


def is_set_from_network(connection) -> bool:  # type: ignore[no-untyped-def]
    """Whether the clock follows a time server, whichever program does that. ``False`` if it can't be told.

    ``connection`` is a ``Gio.DBusConnection``.
    """
    from gi.repository import Gio, GLib

    path, interface = utils.TIMEDATE
    try:
        (value,) = connection.call_sync(
            interface, path, root_utils.DBUS_PROPERTIES, "Get", GLib.Variant("(ss)", (interface, "NTPSynchronized")),
            GLib.VariantType("(v)"), Gio.DBusCallFlags.NONE, utils.TIMEDATE_TIMEOUT * 1000, None,
        ).unpack()  # fmt: skip
    except GLib.Error as error:
        log.error("can't ask whether the clock is set from the network: %s", error.message)
        return False
    return value is True
