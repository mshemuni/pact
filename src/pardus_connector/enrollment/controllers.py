"""Finding the domain controllers: they are in DNS, as Windows and SSSD find them too. And asking one of them."""

import logging
import socket
import time
from collections.abc import Callable, Iterable
from typing import TypeVar

from pardus_connector import utils
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.enrollment.kerberos import Account, Runner, machine_account, ticket
from pardus_connector.errors import CommandFailed, DirectoryNotRead, NoControllerAnswers

Answer = TypeVar("Answer")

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


def can_be_read(host: str) -> bool:
    """Whether the controller takes connections for LDAP and Kerberos."""
    return answers(host, utils.LDAP_PORTS)


def ask(
    controller: str, read: Callable[[str, Account, str], Answer], run: Runner,
    find: Callable[[str], Iterable[str]] = find_controllers, is_there: Callable[[str], bool] = can_be_read,
) -> Answer:  # fmt: skip
    """Give ``read`` the host name of a controller, the machine's account and a cache with its ticket.

    It is ``controller``, or else the first domain controller in DNS that can
    tell. Every tool has a time limit, and no other controller is tried once
    ``enrollment.utils.LOOKUP_TIMEOUT`` has passed. Raises ``MachineAccountMissing``,
    ``NoControllerAnswers`` or ``DirectoryNotRead``.
    """
    account = machine_account(run)
    end = time.monotonic() + enrollment_utils.LOOKUP_TIMEOUT
    problem = None
    for host in [controller] if controller else find(account.domain):
        if time.monotonic() > end:
            break
        if not is_there(host):
            if controller:  # not the domain's fault
                raise DirectoryNotRead(controller=controller, reason="it doesn't answer")
            continue
        try:
            with ticket(account, run) as cache:
                return read(host, account, cache)
        except (CommandFailed, DirectoryNotRead) as error:
            log.warning("can't read Active Directory at %s: %s", host, error)
            if isinstance(error, CommandFailed):
                error = DirectoryNotRead(controller=host, reason=error.values["output"] or str(error))
            problem = problem or error
    raise problem or NoControllerAnswers(domain=account.domain)
