"""Correcting the machine's DNS name in Active Directory: ``pardus-connector fix dns-hostname`` (#72, todo.md 1.4).

AD CS builds the certificate's DNS name from the computer account's
``dNSHostName``. If that is only the short name, pardus-connector requests no certificate
(``DnsHostNameWrong``). AD lets every computer account change its own
``dNSHostName``, so the machine corrects it with its own ticket, with
``ldapmodify`` (Q79). ``adcli update --host-fqdn`` leaves the name alone on a PC
that was joined under its short name. It never happens by itself, only when an
administrator asks (Q31).
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from pardus_connector.backup import backup
from pardus_connector.enrollment import utils
from pardus_connector.enrollment.kerberos import (
    Account,
    Computer,
    Runner,
    change_computer,
    full_name,
    machine_account,
    read_computer,
    run_tool,
    ticket,
)
from pardus_connector.errors import (
    CommandFailed,
    ComputerAccountNotFound,
    ComputerNameMismatch,
    DnsHostNameNotChanged,
    DnsHostNameStillWrong,
    DnsHostNameUnexpected,
    ServiceNamesNotKept,
)

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class DnsName:
    """The machine's DNS name in Active Directory, and the one it must be."""

    account: str  # the computer account, such as PC1$
    found: str  # what Active Directory has; empty if nothing
    expected: str  # the machine's full name

    @property
    def is_right(self) -> bool:
        return self.found.lower() == self.expected.lower()


class DnsHostName:
    """The machine's ``dNSHostName``, read and changed at ``controller``."""

    def __init__(self, controller: str, run: Runner = run_tool, wait: Callable[[float], None] = time.sleep) -> None:
        self.controller = controller
        self._run = run
        self._wait = wait

    def look(self) -> DnsName:
        """What Active Directory has. Raises ``ComputerAccountNotFound`` if it has no such account."""
        account = machine_account(self._run)
        with ticket(account, self._run) as cache:
            return self._read(account, cache)

    def fix(self) -> bool:
        """Give the account the machine's full name. Return whether it was changed: ``False`` if it was right.

        Only a missing or a short name is changed. The keytab is backed up
        first (todo.md 1.10), although nothing here writes to it. Afterwards the
        name is read again until it is right, and the service principal names
        that the controller dropped with the short name are added again.
        """
        account = machine_account(self._run)
        with ticket(account, self._run) as cache:
            computer = self._computer(account, cache)
            name = DnsName(account.name, computer.dns_host_name, full_name(account))
            if name.is_right:
                return False
            short = name.expected.partition(".")[0]
            if account.name.removesuffix("$").lower() != short[: utils.COMPUTER_NAME_MAX].lower():
                raise ComputerNameMismatch(account=account.name, name=short)
            if name.found and name.found.lower() != short.lower():
                raise DnsHostNameUnexpected(account=account.name, found=name.found, expected=name.expected)
            backup(utils.KEYTAB)
            log.info(
                "changing the DNS name of %s in Active Directory from %r to %s; its service principal names: %s",
                account, name.found, name.expected, ", ".join(computer.service_names) or "-",
            )  # fmt: skip
            try:
                change_computer(computer, "replace", "dNSHostName", [name.expected], self.controller, cache, self._run)
            except CommandFailed as error:
                raise DnsHostNameNotChanged(
                    account=account.name, expected=name.expected, reason=_reason(error)
                ) from error
            for attempt in range(utils.REREAD_TRIES):
                if attempt:
                    self._wait(utils.REREAD_WAIT)
                changed = self._computer(account, cache)
                if changed.dns_host_name.lower() == name.expected.lower():
                    log.info("Active Directory has %s as the DNS name of %s", name.expected, account)
                    self._keep_service_names(account, computer, changed, name.expected, cache)
                    return True
            raise DnsHostNameStillWrong(
                account=account.name, found=changed.dns_host_name or "-", expected=name.expected
            )

    def _keep_service_names(
        self, account: Account, before: Computer, after: Computer, full: str, cache: str
    ) -> None:
        """Give the account every service principal name it had, and ``host/`` with its full name.

        With the DNS name, a controller also changes the service principal
        names that have the old one: ``host/PC1`` becomes ``host/pc1.example.org``
        (seen with Samba). The keytab has a key for ``host/PC1``, so others must
        still be able to log in to the machine under that name. Adding them in
        the same request as the DNS name doesn't help: they are changed too.
        """
        wanted = {name.lower(): name for name in (f"host/{full}", *before.service_names)}
        there = {name.lower() for name in after.service_names}
        missing = [name for key, name in wanted.items() if key not in there]
        refused: dict[str, CommandFailed] = {}
        for name in missing:  # one at a time: a request is refused as a whole
            try:
                change_computer(after, "add", "servicePrincipalName", [name], self.controller, cache, self._run)
                log.info("added to the service principal names of %s: %s", account, name)
            except CommandFailed as error:
                refused[name] = error
        if refused:
            error = next(iter(refused.values()))
            raise ServiceNamesNotKept(
                account=account.name, expected=full, names=", ".join(refused), reason=_reason(error)
            ) from error

    def _read(self, account: Account, cache: str) -> DnsName:
        return DnsName(account.name, self._computer(account, cache).dns_host_name, full_name(account))

    def _computer(self, account: Account, cache: str) -> Computer:
        computer = read_computer(account, self.controller, cache, self._run)
        if computer is None:
            raise ComputerAccountNotFound(account=account.name, controller=self.controller)
        return computer


def _reason(error: CommandFailed) -> str:
    return str(error.values.get("output", "")) or str(error)
