"""Correcting the machine's DNS name in Active Directory: ``pardus-connector fix dns-hostname`` (#72, todo.md 1.4).

AD CS builds the certificate's DNS name from the computer account's
``dNSHostName``. If that is only the short name, pardus-connector requests no certificate
(``DnsHostNameWrong``). AD lets every computer account change its own
``dNSHostName``, so the machine corrects it with its own ticket:
``adcli update --login-ccache --host-fqdn`` (Q30). It never happens by itself,
only when an administrator asks (Q31).
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from pardus_connector.backup import backup
from pardus_connector.enrollment import utils
from pardus_connector.enrollment.kerberos import (
    Account,
    Runner,
    full_name,
    machine_account,
    read_dns_host_name,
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
        first (todo.md 1.10), as adcli writes to it if it changes the password.
        Afterwards the name is read again until it is right.
        """
        account = machine_account(self._run)
        with ticket(account, self._run) as cache:
            name = self._read(account, cache)
            if name.is_right:
                return False
            short = name.expected.partition(".")[0]
            if account.name.removesuffix("$").lower() != short[: utils.COMPUTER_NAME_MAX].lower():
                raise ComputerNameMismatch(account=account.name, name=short)
            if name.found and name.found.lower() != short.lower():
                raise DnsHostNameUnexpected(account=account.name, found=name.found, expected=name.expected)
            backup(utils.KEYTAB)
            log.info("changing the DNS name of %s in Active Directory from %r to %s", account, name.found, name.expected)
            try:
                self._run(
                    ["adcli", "update", f"--domain={account.domain}", f"--domain-controller={self.controller}",
                     f"--login-ccache={cache}", f"--host-fqdn={name.expected}",
                     f"--computer-password-lifetime={utils.ADCLI_PASSWORD_LIFETIME}"],
                    {"KRB5CCNAME": cache},
                )  # fmt: skip
            except CommandFailed as error:
                reason = str(error.values.get("output", "")) or str(error)
                raise DnsHostNameNotChanged(account=account.name, expected=name.expected, reason=reason) from error
            for attempt in range(utils.REREAD_TRIES):
                if attempt:
                    self._wait(utils.REREAD_WAIT)
                name = self._read(account, cache)
                if name.is_right:
                    log.info("Active Directory has %s as the DNS name of %s", name.expected, account)
                    return True
            raise DnsHostNameStillWrong(account=account.name, found=name.found or "-", expected=name.expected)

    def _read(self, account: Account, cache: str) -> DnsName:
        found = read_dns_host_name(account, self.controller, cache, self._run)
        if found is None:
            raise ComputerAccountNotFound(account=account.name, controller=self.controller)
        return DnsName(account.name, found, full_name(account))
