"""Runs pardus-connector's daemon: ``python3 -m pardus_connector.daemon``.

systemd does that at boot (``system/pardus-connector.service``).
"""

import logging
import os
import signal
import sys

from gi.repository import Gio, GLib

from pardus_connector import settings
from pardus_connector import utils as root_utils
from pardus_connector.backends.logins import Logins, LoginWatcher
from pardus_connector.backends.networkmanager import NetworkManager
from pardus_connector.daemon import utils
from pardus_connector.daemon.access import Access
from pardus_connector.daemon.bus import Polkit, Server
from pardus_connector.daemon.clock import is_set_from_network
from pardus_connector.daemon.journal import JournalFormatter
from pardus_connector.daemon.screen import Logind, Screen
from pardus_connector.daemon.service import Service
from pardus_connector.daemon.switching import Switcher, Worker
from pardus_connector.daemon.watch import watch_file
from pardus_connector.profiles import Profiles

log = logging.getLogger("pardus_connector.daemon")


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

    server, logind = Server(connection), Logind(connection)
    logins = Logins(server.announce_change)
    backend = NetworkManager(cable_prefix=settings.load().cable_prefix, logins=logins)
    profiles = Profiles(backend)
    switcher = Switcher(profiles, backend, Screen(logind.sessions), server.announce)
    profiles.connects = switcher.connects
    # The worker first runs once NetworkManager is there: the watcher sees that, and every change after it.
    worker = Worker(lambda: service.settle())
    service = Service(
        profiles, Access(Polkit(connection)), switcher, worker.wake, announce=server.announce_change,
        clock_is_set=lambda: is_set_from_network(connection),
    )  # fmt: skip
    LoginWatcher(logins, changed=worker.wake, status_changed=server.announce_change).start(connection)
    logind.start(worker.wake)
    watch = watch_file(root_utils.SAMBA_SECRETS, worker.wake)  # noqa: F841 - it ends when nothing refers to it
    worker.start()
    server.start(service)

    def ready(_connection, _name: str) -> None:  # type: ignore[no-untyped-def]
        service.clean_up()  # nobody can call the daemon before this, and no other daemon is running
        log.info("ready")
        server.announce_change()  # to a front end that was open while the daemon was restarted

    def lost(_connection, name: str) -> None:  # type: ignore[no-untyped-def]
        log.error("can't have the name %s on the system bus: another daemon has it, or its policy file is missing", name)
        stop(1)

    Gio.bus_own_name_on_connection(
        connection, utils.BUS_NAME, Gio.BusNameOwnerFlags.DO_NOT_QUEUE, ready, lost
    )
    for number in (signal.SIGTERM, signal.SIGINT):
        GLib.unix_signal_add(GLib.PRIORITY_HIGH, number, stop)
    loop.run()
    if not service.close():
        log.warning("stopped in the middle of a change")
    return status


if __name__ == "__main__":
    sys.exit(main())
