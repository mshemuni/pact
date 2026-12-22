"""The machine's computer account in Active Directory: its name, its ticket and its DNS name there.

Everything goes through the packaged tools: ``klist``, ``kinit`` and ``kvno``
(``krb5-user``), and ``ldapsearch`` (``ldap-utils`` with
``libsasl2-modules-gssapi-mit``). The account's keys are in the machine's keytab,
so no password is needed.
"""

import base64
import contextlib
import os
import re
import socket
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from pact.enrollment import utils
from pact.enrollment.utils import Fixer
from pact.errors import CommandFailed, DnsHostNameWrong, MachineAccountMissing

# Runs a command with extra environment variables and returns its output. Raises ``CommandFailed``.
Runner = Callable[[list[str], Mapping[str, str]], str]

# "   3 PC1$@EXAMPLE.ORG", in what klist prints about a keytab.
_ENTRY = re.compile(r"\s*\d+\s+([^\s/@]+\$)@(\S+)\s*")

# The exit statuses a shell gives for a command that took too long or couldn't be started.
_TIMED_OUT = 124
_NOT_STARTED = 127

# RFC 4515: the characters with a meaning in an LDAP filter.
_FILTER = str.maketrans({c: f"\\{ord(c):02x}" for c in "\\*()\0"})


@dataclass(frozen=True)
class Account:
    """The machine's computer account."""

    name: str  # with the $ at the end, such as PC1$
    realm: str  # the domain in capitals, such as EXAMPLE.ORG

    @property
    def domain(self) -> str:
        return self.realm.lower()

    def __str__(self) -> str:
        return f"{self.name}@{self.realm}"


def run_tool(command: list[str], variables: Mapping[str, str]) -> str:
    """Run a command without a shell, in English and for a limited time."""
    environment = {name: value for name, value in os.environ.items() if name != "LANGUAGE"}
    try:
        process = subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", errors="replace",
            env=environment | {"LC_ALL": "C.UTF-8"} | dict(variables), timeout=utils.TOOL_TIMEOUT, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise CommandFailed(
            command=" ".join(command), status=_TIMED_OUT, output=f"no answer within {utils.TOOL_TIMEOUT} seconds"
        ) from None
    except OSError as error:
        raise CommandFailed(command=" ".join(command), status=_NOT_STARTED, output=error.strerror or str(error)) from None
    if process.returncode != 0:
        output = Fixer.to_line(process.stderr) or Fixer.to_line(process.stdout)
        raise CommandFailed(command=" ".join(command), status=process.returncode, output=output)
    return process.stdout


def machine_account(run: Runner = run_tool) -> Account:
    """The computer account whose keys the keytab holds.

    With several, it is the one named after the machine. Raises
    ``MachineAccountMissing`` if there is none, or no telling which one it is.
    """
    if not Path(utils.KEYTAB).exists():
        raise MachineAccountMissing(path=str(utils.KEYTAB))
    entries = map(_ENTRY.fullmatch, run(["klist", "-k", str(utils.KEYTAB)], {}).splitlines())
    accounts = sorted({(entry[1], entry[2]) for entry in entries if entry})
    if len(accounts) > 1:
        # adcli and Samba cut the name to what Active Directory allows.
        name = _host_name().partition(".")[0][: utils.COMPUTER_NAME_MAX]
        accounts = [account for account in accounts if account[0].lower() == f"{name}$".lower()]
    if len(accounts) != 1:
        raise MachineAccountMissing(path=str(utils.KEYTAB))
    return Account(*accounts[0])


def full_name(account: Account) -> str:
    """The machine's full DNS name: its host name, in the account's domain unless it has one of its own."""
    name = _host_name()
    return (name if "." in name else f"{name}.{account.domain}").lower()


@contextlib.contextmanager
def ticket(account: Account, run: Runner = run_tool) -> Iterator[str]:
    """Log the machine in with its keytab. Gives the ticket cache's path, which is deleted with the ``with`` block."""
    with tempfile.TemporaryDirectory(prefix="pact-ticket-") as directory:  # only for root
        cache = f"{directory}/cache"  # without "FILE:", which impacket 0.12 doesn't know
        run(["kinit", "-c", cache, "-k", "-t", str(utils.KEYTAB), str(account)], {})
        yield cache


def add_service_ticket(host: str, cache: str, run: Runner = run_tool) -> None:
    """Get the ticket for logging in to ``host``, and keep it in the cache.

    impacket could do this too, but not every Kerberos server accepts how it asks (Samba's doesn't).
    """
    run(["kvno", "-c", cache, f"host/{host}"], {})


def check_dns_host_name(
    account: Account, expected: str, controller: str, cache: str, run: Runner = run_tool
) -> None:
    """Raise ``DnsHostNameWrong`` if Active Directory doesn't have the machine's full name.

    The CA copies ``dNSHostName`` into the certificate, so with another name
    the certificate couldn't be used. pact never changes it here (Q31): only
    ``pact fix dns-hostname`` does (``pact.enrollment.dns_name``).
    """
    found = read_dns_host_name(account, controller, cache, run)
    if (found or "").lower() != expected.lower():
        raise DnsHostNameWrong(account=account.name, found=found or "-", expected=expected)


def read_dns_host_name(account: Account, controller: str, cache: str, run: Runner = run_tool) -> str | None:
    """The account's ``dNSHostName`` in Active Directory: empty if it has none, ``None`` if there is no such account."""
    base = ",".join(f"DC={part}" for part in account.domain.split("."))
    # -N: use the controller's name as it is, not what reverse DNS makes of it. minssf: only over an encrypted connection.
    output = run(
        ["ldapsearch", "-Q", "-Y", "GSSAPI", "-N", "-O", "minssf=56", "-H", f"ldap://{controller}",
         "-LLL", "-o", "ldif-wrap=no", "-b", base,
         f"(&(objectClass=computer)(sAMAccountName={account.name.translate(_FILTER)}))", "dNSHostName"],
        {"KRB5CCNAME": cache},
    )  # fmt: skip
    if not _ldif_value(output, "dn") and not _ldif_value(output, "dNSHostName"):
        return None
    return _ldif_value(output, "dNSHostName")


def _ldif_value(output: str, attribute: str) -> str:
    """The attribute's value in what ldapsearch printed; empty if it isn't there."""
    for line in output.splitlines():
        name, _, value = line.partition(":")
        if name.lower() != attribute.lower():
            continue
        if value.startswith(":"):  # base64, for a value that isn't plain ASCII
            value = base64.b64decode(value[1:]).decode(errors="replace")
        return Fixer.to_line(value)
    return ""


def _host_name() -> str:
    return socket.gethostname().rstrip(".")
