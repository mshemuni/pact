"""Finding the domain controllers: they are in DNS, as Windows and SSSD find them too."""

import logging
import socket
from collections.abc import Iterable

from pardus_connector import utils

log = logging.getLogger(__name__)


def find_controllers(domain: str) -> list[str]:
    """The names of the domain's controllers in DNS, in the order to try them."""
    from gi.repository import Gio, GLib

    try:
        found = Gio.Resolver.get_default().lookup_service(
            "ldap", "tcp", utils.CONTROLLER_SERVICE.format(domain=domain), None
        )
    except GLib.Error as error:
        log.error("can't find the domain controllers of %s: %s", domain, error.message)
        return []
    return [target.get_hostname().rstrip(".") for target in found]


def answers(host: str, ports: Iterable[int] = utils.CONTROLLER_PORTS) -> bool:
    """Whether the controller takes connections. Some tools, such as adcli, would wait minutes for one that doesn't."""
    for port in ports:
        try:
            socket.create_connection((host, port), utils.CONTROLLER_TIMEOUT).close()
        except OSError as error:
            log.info("%s doesn't answer on port %d: %s", host, port, error)
            return False
    return True
