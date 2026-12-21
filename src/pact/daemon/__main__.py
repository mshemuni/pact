"""Runs pact's daemon: ``python3 -m pact.daemon``. systemd does that at boot (``system/pact.service``)."""

import logging
import os
import signal
import sys

from gi.repository import Gio, GLib

from pact import settings
from pact.backends.logins import Logins, LoginWatcher
from pact.backends.networkmanager import NetworkManager
from pact.daemon import utils
from pact.daemon.access import Access
from pact.daemon.bus import Polkit, Server
from pact.daemon.journal import JournalFormatter
from pact.daemon.service import Service
from pact.profiles import Profiles

log = logging.getLogger("pact.daemon")


def main() -> int:
    handler = logging.StreamHandler()
    if "JOURNAL_STREAM" in os.environ:
        handler.setFormatter(JournalFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler])

    loop, status = GLib.MainLoop(), 0

    def stop(code: int = 0) -> bool:
        nonlocal status
        status = code
        loop.quit()
        return GLib.SOURCE_CONTINUE

    try:
        connection = Gio.bus_get_sync(Gio.BusType.SYSTEM)
    except GLib.Error as error:
        log.error("can't connect to the system bus: %s", error.message)
        return 1
    connection.set_exit_on_close(False)
    connection.connect("closed", lambda *_args: stop(1))

    logins = Logins()
    LoginWatcher(logins).start(connection)
    backend = NetworkManager(cable_prefix=settings.load().cable_prefix, logins=logins)
    service = Service(Profiles(backend), Access(Polkit(connection)))
    Server(connection, service).start()

    def lost(_connection, name: str) -> None:  # type: ignore[no-untyped-def]
        log.error("can't have the name %s on the system bus: another daemon has it, or its policy file is missing", name)
        stop(1)

    Gio.bus_own_name_on_connection(
        connection, utils.BUS_NAME, Gio.BusNameOwnerFlags.DO_NOT_QUEUE, lambda *_args: log.info("ready"), lost
    )
    for number in (signal.SIGTERM, signal.SIGINT):
        GLib.unix_signal_add(GLib.PRIORITY_HIGH, number, stop)
    loop.run()
    if not service.close():
        log.warning("stopped in the middle of a change")
    return status


if __name__ == "__main__":
    sys.exit(main())
