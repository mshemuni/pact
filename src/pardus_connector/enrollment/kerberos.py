"""Accounts in Active Directory: the machine's computer account with its ticket and its DNS name there, and the user's.

Everything goes through the packaged tools: ``klist``, ``kinit`` and ``kvno``
(``krb5-user``), and ``ldapsearch`` and ``ldapmodify`` (``ldap-utils`` with
``libsasl2-modules-gssapi-mit``). The computer account's keys are in the
machine's keytab, and a user got a ticket when they logged in to the PC, so no
password is needed.
"""

import base64
import contextlib
import os
import socket
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from pardus_connector.enrollment import utils
from pardus_connector.enrollment.utils import Fixer
from pardus_connector.errors import CommandFailed, DnsHostNameWrong, MachineAccountMissing

# Runs a command with extra environment variables and returns its output. Raises ``CommandFailed``.
Runner = Callable[[list[str], Mapping[str, str]], str]


@dataclass(frozen=True)
class Account:
    """The machine's computer account, or a user's."""

    name: str  # such as alice, or for a computer PC1$, with the $ at the end
    realm: str  # the domain in capitals, such as EXAMPLE.ORG

    @property
    def domain(self) -> str:
        return self.realm.lower()

    def __str__(self) -> str:
        return f"{self.name}@{self.realm}"


@dataclass(frozen=True)
class Computer:
    """What Active Directory has about the computer account."""

    dn: str  # where the account is, such as CN=PC1,CN=Computers,DC=example,DC=org
    dns_host_name: str  # empty if it has none
    service_names: tuple[str, ...]  # its service principal names, such as host/PC1


def run_tool(
    command: list[str], variables: Mapping[str, str], stdin: str = "", timeout: float | None = None
) -> str:
    """Run a command without a shell, in English and for a limited time. ``stdin`` is for what must not be an argument."""
    timeout = utils.TOOL_TIMEOUT if timeout is None else timeout
    environment = {name: value for name, value in os.environ.items() if name != "LANGUAGE"}
    try:
        process = subprocess.run(
            command, input=stdin, capture_output=True, encoding="utf-8", errors="replace",
            env=environment | {"LC_ALL": "C.UTF-8"} | dict(variables), timeout=timeout, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise CommandFailed(
            command=" ".join(command), status=utils.SHELL_TIMED_OUT, output=f"no answer within {timeout:g} seconds"
        ) from None
    except OSError as error:
        raise CommandFailed(command=" ".join(command), status=utils.SHELL_NOT_STARTED, output=error.strerror or str(error)) from None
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
    entries = map(utils.KEYTAB_ENTRY.fullmatch, run(["klist", "-k", str(utils.KEYTAB)], {}).splitlines())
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


def machine_name(run: Runner = run_tool) -> str:
    """The machine's full name for a CA that needs no domain (#120): its host name, with the domain's if it joined one."""
    name = _host_name().lower()
    if "." in name:
        return name
    try:
        return full_name(machine_account(run))
    except MachineAccountMissing:
        return name


@contextlib.contextmanager
def ticket(account: Account, run: Runner = run_tool) -> Iterator[str]:
    """Log the machine in with its keytab. Gives the ticket cache's path, which is deleted with the ``with`` block."""
    with tempfile.TemporaryDirectory(prefix="pardus-connector-ticket-") as directory:  # only for root
        cache = f"{directory}/cache"  # without "FILE:", which impacket 0.12 doesn't know
        run(["kinit", "-c", cache, "-k", "-t", str(utils.KEYTAB), str(account)], {})
        yield cache


def user_account(run: Runner = run_tool) -> Account | None:
    """The account whose valid ticket this session has, or ``None`` without one, such as after a login without the domain."""
    try:
        run(["klist", "-s"], {})
    except CommandFailed as error:
        if error.values["status"] == utils.KLIST_NO_TICKET:
            return None
        raise
    owner = next(filter(None, map(utils.CACHE_OWNER.fullmatch, run(["klist"], {}).splitlines())), None)
    return Account(owner[1], owner[2]) if owner is not None else None


@contextlib.contextmanager
def service_tickets(services: Iterable[str], run: Runner = run_tool) -> Iterator[str]:
    """Get the user's tickets for these services, such as ``host/ca.example.org``.

    Gives the path of a cache with nothing but them, which is deleted with the
    ``with`` block. The session's own cache may be of any kind, but impacket
    0.12 only reads files. It stays as it is.
    """
    # systemd deletes its directory for the program even if it is killed (system/pardus-connector-user.service).
    parent = os.environ.get("RUNTIME_DIRECTORY")
    with tempfile.TemporaryDirectory(prefix="pardus-connector-ticket-", dir=parent) as directory:  # only for the user
        cache = f"{directory}/cache"
        run(["kvno", "--out-cache", cache, *services], {})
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
    the certificate couldn't be used. pardus-connector never changes it here (Q31): only
    ``pardus-connector fix dns-hostname`` does (``pardus_connector.enrollment.dns_name``).
    """
    found = read_dns_host_name(account, controller, cache, run)
    if (found or "").lower() != expected.lower():
        raise DnsHostNameWrong(account=account.name, found=found or "-", expected=expected)


def read_dns_host_name(account: Account, controller: str, cache: str, run: Runner = run_tool) -> str | None:
    """The account's ``dNSHostName`` in Active Directory: empty if it has none, ``None`` if there is no such account."""
    computer = read_computer(account, controller, cache, run)
    return None if computer is None else computer.dns_host_name


def read_computer(account: Account, controller: str, cache: str, run: Runner = run_tool) -> Computer | None:
    """What Active Directory has about the account; ``None`` if there is no such account."""
    output = _read_account(account, "computer", ["dNSHostName", "servicePrincipalName"], controller, cache, run)
    entries, names = _ldif_values(output, "dn"), _ldif_values(output, "dNSHostName")
    if not entries and not names:
        return None
    return Computer("".join(entries[:1]), "".join(names[:1]), tuple(_ldif_values(output, "servicePrincipalName")))


def read_principal_name(account: Account, controller: str, cache: str, run: Runner = run_tool) -> str:
    """The user's principal name (UPN) in Active Directory. Empty if it has none, or no such account.

    It may differ from ``str(account)``: administrators can set any, such as the mail address.
    """
    output = _read_account(account, "user", ["userPrincipalName"], controller, cache, run)
    return "".join(_ldif_values(output, "userPrincipalName")[:1])


def _read_account(
    account: Account, kind: str, attributes: Iterable[str], controller: str, cache: str, run: Runner
) -> str:
    """What ldapsearch prints about these attributes of the account in its own domain."""
    base = ",".join(f"DC={part}" for part in account.domain.split("."))
    return run(
        ["ldapsearch", *_ldap_options(controller), "-LLL", "-o", "ldif-wrap=no", "-b", base,
         f"(&(objectClass={kind})(sAMAccountName={account.name.translate(utils.LDAP_FILTER_ESCAPES)}))", *attributes],
        {"KRB5CCNAME": cache},
    )  # fmt: skip


@dataclass(frozen=True)
class Entry:
    """An entry in Active Directory: the values of its attributes, whose names are in lower case here."""

    attributes: Mapping[str, tuple[bytes, ...]]

    def values(self, attribute: str) -> tuple[bytes, ...]:
        return self.attributes.get(attribute.lower(), ())

    def texts(self, attribute: str) -> list[str]:
        return [Fixer.to_line(value.decode(errors="replace")) for value in self.values(attribute)]

    def text(self, attribute: str) -> str:
        """Its first value. Empty if there is none."""
        return "".join(self.texts(attribute)[:1])

    def number(self, attribute: str) -> int:
        """Its first value as an unsigned number: Active Directory's have 32 bits and a sign. 0 if there is none."""
        try:
            return int(self.text(attribute)) & 0xFFFFFFFF
        except ValueError:
            return 0


def read_entries(
    base: str, condition: str, attributes: Iterable[str], controller: str, cache: str, run: Runner = run_tool,
    scope: str = "sub", options: Iterable[str] = (),
) -> list[Entry]:  # fmt: skip
    """The entries under ``base`` that meet the LDAP filter ``condition``. ``options`` are ldapsearch's.

    Raises ``CommandFailed``.
    """
    output = run(
        ["ldapsearch", *_ldap_options(controller), "-LLL", "-o", "ldif-wrap=no", *options, "-s", scope, "-b", base, condition, *attributes],
        {"KRB5CCNAME": cache},
    )  # fmt: skip
    entries = []
    for block in output.split("\n\n"):
        found: dict[str, tuple[bytes, ...]] = {}
        for line in block.splitlines():
            name, colon, value = line.partition(":")
            if not colon or line.startswith("#"):
                continue
            name = name.partition(";")[0].lower()  # without an option, such as cACertificate;binary
            data = base64.b64decode(value[1:]) if value.startswith(":") else value.removeprefix(" ").encode()
            found[name] = (*found.get(name, ()), data)
        if "dn" in found:
            entries.append(Entry(found))
    return entries


def change_computer(
    computer: Computer, change: str, attribute: str, values: Iterable[str], controller: str, cache: str,
    run: Runner = run_tool,
) -> None:  # fmt: skip
    """``change`` (``add`` or ``replace``) an attribute of the account in Active Directory. Raises ``CommandFailed``.

    The change is written next to the ticket, so it is deleted together with it.
    """
    lines = [_ldif_line("dn", computer.dn), "changetype: modify", f"{change}: {attribute}"]
    lines += [_ldif_line(attribute, value) for value in values]
    file = Path(cache).with_name("change.ldif")
    file.write_text("\n".join(lines) + "\n", encoding="ascii")
    run(["ldapmodify", *_ldap_options(controller), "-f", str(file)], {"KRB5CCNAME": cache})


def _ldap_options(controller: str) -> list[str]:
    """How ldapsearch and ldapmodify log in with the ticket.

    -N: use the controller's name as it is, not what reverse DNS makes of it. minssf: only over an encrypted connection.
    """
    return ["-Q", "-Y", "GSSAPI", "-N", "-O", "minssf=56", "-H", f"ldap://{controller}"]


def _ldif_line(attribute: str, value: str) -> str:
    """The value in base64, which LDIF allows for every value, so that nothing in it can have a meaning there."""
    return f"{attribute}:: {base64.b64encode(value.encode()).decode()}"


def _ldif_values(output: str, attribute: str) -> list[str]:
    """The attribute's values in what ldapsearch printed."""
    values = []
    for line in output.splitlines():
        name, _, value = line.partition(":")
        if name.lower() != attribute.lower():
            continue
        if value.startswith(":"):  # base64, for a value that isn't plain ASCII
            value = base64.b64decode(value[1:]).decode(errors="replace")
        values.append(Fixer.to_line(value))
    return values


def _host_name() -> str:
    return socket.gethostname().rstrip(".")
