"""The password of the machine's computer account, from Samba's database (todo.md 1.5, #108).

PEAP and TTLS need the password itself. Samba keeps it in ``secrets.tdb`` for a
PC that joined the domain with winbind. On an SSSD join there are normally only
Kerberos keys, in the keytab; Samba has a copy only if someone put it there, and
it stays right only if SSSD is told to update it.

Everything here works without the network: the login that needs the password may
be what gives the PC its network.
"""

import configparser
import logging
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from pardus_connector import utils
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.enrollment.kerberos import Account, Runner, full_name, machine_account, run_tool
from pardus_connector.errors import (
    CommandFailed,
    MachinePasswordMissing,
    MachinePasswordNotKept,
    MachinePasswordNotShared,
    MachinePasswordOutdated,
    SambaSecretsUnreadable,
    TdbMissing,
)

log = logging.getLogger(__name__)

Database = Mapping[bytes, bytes]


@dataclass(frozen=True)
class MachinePassword:
    """The computer account's password, and the name the machine logs in with."""

    identity: str  # host/ and the machine's full name
    password: str = field(repr=False)


@dataclass(frozen=True)
class _Key:
    """A key of the computer account in the keytab."""

    version: int
    written: datetime
    kind: str  # such as aes256-cts-hmac-sha1-96
    value: bytes = field(repr=False)


def read_database(path: Path) -> dict[bytes, bytes]:
    """Every entry of a Samba database. Raises ``TdbMissing``, ``FileNotFoundError`` or ``SambaSecretsUnreadable``."""
    try:
        import tdb  # only for this, so everything else works without the package
    except ImportError as error:
        raise TdbMissing(reason=str(error)) from None
    if not path.exists():
        raise FileNotFoundError(path)
    try:
        database = tdb.open(str(path), flags=os.O_RDONLY)
        try:
            return {key: database[key] for key in database.keys()}
        finally:
            database.close()
    except (OSError, RuntimeError, KeyError) as error:
        raise SambaSecretsUnreadable(path=str(path), reason=type(error).__name__) from None


def state() -> tuple[object, ...]:
    """Something that differs whenever ``machine_password`` may give another answer. Cheap, and never raises."""
    return tuple(_file_state(Path(path)) for path in (utils.SAMBA_SECRETS, enrollment_utils.KEYTAB, utils.SSSD_CONFIG))


def machine_password(
    run: Runner = run_tool, read: Callable[[Path], Database] = read_database
) -> MachinePassword:
    """The computer account's current password. Raises a ``PardusConnectorError`` that says what is wrong.

    On an SSSD join, Samba's copy must exist, be the password the keytab was
    made from, and be kept that way by SSSD. On any other join, Samba itself
    changes the password, so what it has is right.
    """
    path = Path(utils.SAMBA_SECRETS)
    sssd = sssd_domain()
    try:
        database = read(path)
    except FileNotFoundError:
        database = {}
    domain = _joined_domain(database, run)
    if domain is None:
        raise (MachinePasswordNotShared if sssd is not None else MachinePasswordMissing)(path=str(path))
    raw = entry(database, utils.SECRETS_PASSWORD, domain).rstrip(b"\0")
    try:
        password = raw.decode()
    except UnicodeDecodeError:
        raise SambaSecretsUnreadable(path=str(path), reason="not UTF-8 text") from None

    if sssd is None:
        return MachinePassword(f"host/{full_name(Account('', samba_setting('realm', run)))}", password)
    account = machine_account(run)
    if _is_outdated(raw, _changed(database, domain), account, run):
        raise MachinePasswordOutdated(path=str(path), account=account.name)
    name, options = sssd
    if options.get(utils.SSSD_UPDATE_SAMBA, "").strip().lower() != "true":
        raise MachinePasswordNotKept(option=utils.SSSD_UPDATE_SAMBA, section=f"domain/{name}", path=str(utils.SSSD_CONFIG))
    return MachinePassword(f"host/{full_name(account)}", password)


# --- Samba --------------------------------------------------------------------------------------------


def entry(database: Database, kind: str, domain: str) -> bytes:
    """An entry of Samba's database about a domain, by its short name; empty if there is none."""
    return database.get(f"{kind}/{domain}".encode(), b"")


def _joined_domain(database: Database, run: Runner) -> str | None:
    """The short name of the domain whose password the database has. With several, it is the one Samba is set to."""
    start = f"{utils.SECRETS_PASSWORD}/".encode()
    domains = [key.removeprefix(start).decode(errors="replace") for key, value in database.items() if key.startswith(start) and value.rstrip(b"\0")]  # fmt: skip
    if len(domains) > 1:
        workgroup = samba_setting("workgroup", run).upper()
        domains = [domain for domain in domains if domain == workgroup]
    return domains[0] if len(domains) == 1 else None


def samba_setting(name: str, run: Runner, config: Path | None = None) -> str:
    """One of Samba's settings as Samba reads it, from ``config`` or else from its own file."""
    file = [] if config is None else [str(config)]
    return run(["testparm", "--suppress-prompt", f"--parameter-name={name}", *file], {}).strip()


def _changed(database: Database, domain: str) -> datetime | None:
    """When Samba's password was last changed."""
    value = entry(database, utils.SECRETS_CHANGED, domain)
    return datetime.fromtimestamp(int.from_bytes(value, "little"), UTC) if len(value) == 4 else None


# --- SSSD ---------------------------------------------------------------------------------------------


def sssd_domain() -> tuple[str, Mapping[str, str]] | None:
    """The name and options of the Active Directory domain that SSSD uses, or ``None`` if it uses none.

    Files in ``conf.d`` add to ``sssd.conf`` and override it, in the order of
    their names, as SSSD reads them.
    """
    parser = configparser.ConfigParser(interpolation=None, default_section="\0", strict=False)
    config = Path(utils.SSSD_CONFIG)
    try:
        more = [path for path in sorted((config.parent / "conf.d").glob("*.conf")) if not path.name.startswith(".")]
    except OSError:
        more = []
    for path in (config, *more):
        try:
            parser.read_string(path.read_text(encoding="utf-8"), source=str(path))
        except FileNotFoundError:
            continue
        except (OSError, UnicodeDecodeError, configparser.Error) as error:
            log.error("can't read %s: %s", path, type(error).__name__)  # not its content: it may hold a password
    listed = [name.strip() for name in parser.get("sssd", "domains", fallback="").split(",")]
    for section in parser.sections():
        name = section.removeprefix("domain/")
        if name == section or parser.get(section, "id_provider", fallback="").strip().lower() != "ad":
            continue
        if name in listed or parser.get(section, "enabled", fallback="").strip().lower() == "true":
            return name, dict(parser[section])
    return None


def joined_domain(run: Runner = run_tool) -> str | None:
    """The name of the Active Directory domain that the PC has joined, such as ``example.org``, or ``None``."""
    sssd = sssd_domain()
    if sssd is not None:
        name, options = sssd
        return (options.get("krb5_realm", "").strip() or options.get("ad_domain", "").strip() or name).lower()
    try:
        return samba_setting("realm", run).lower() or None
    except CommandFailed as error:
        log.warning("can't tell which domain this PC has joined: %s", error)
        return None


# --- the keytab -----------------------------------------------------------------------------------------


def _is_outdated(password: bytes, changed: datetime | None, account: Account, run: Runner) -> bool:
    """Whether the computer account has had another password since Samba's copy was made.

    The keytab's keys are made from the password, so they are compared. When
    none fits, the keys may also be made in an unusual way, so then the copy
    counts as outdated only if it is also older than the newest key. The time
    alone says too little: adcli also writes a key anew when it adds a service
    name.
    """
    keys = _keytab_keys(account, run)
    if not keys:
        return False
    newest = max(key.version for key in keys)
    try:
        made = {kind: _make_key(kind, password, account) for kind in {key.kind for key in keys}}
    except ImportError:
        log.warning("can't tell whether Samba's copy of the machine's password is current: python3-impacket isn't installed")
        return False
    versions = {key.version for key in keys if made[key.kind] == key.value}
    if versions:
        return newest not in versions
    written = max(key.written for key in keys if key.version == newest)
    if changed is not None and written > changed + utils.PASSWORD_COPY_DELAY:
        return True
    log.warning("can't tell whether Samba's copy of the machine's password is current: it fits no key in the keytab")
    return False


def _keytab_keys(account: Account, run: Runner) -> list[_Key]:
    """The account's AES keys in the keytab."""
    try:
        output = run(["klist", "-k", "-t", "-e", "-K", str(enrollment_utils.KEYTAB)], {"TZ": "UTC"})
    except CommandFailed as error:
        log.warning("can't read the keys in %s: %s", enrollment_utils.KEYTAB, error)
        return []
    keys = []
    for entry in filter(None, map(utils.KEYTAB_KEY.fullmatch, output.splitlines())):
        if entry["principal"] == str(account) and entry["kind"] in utils.AES_KINDS:
            written = datetime.strptime(entry["written"], utils.KLIST_TIME).replace(tzinfo=UTC)
            keys.append(_Key(int(entry["version"]), written, entry["kind"], bytes.fromhex(entry["key"])))
    return keys


def _make_key(kind: str, password: bytes, account: Account) -> bytes:
    """The key that a computer account in Active Directory has with this password. Raises ``ImportError``."""
    from impacket.krb5.crypto import string_to_key

    host = f"{account.name.removesuffix('$')}.{account.realm}".lower()
    return string_to_key(utils.AES_KINDS[kind], password, f"{account.realm}host{host}".encode()).contents


def _file_state(path: Path) -> tuple[int, ...] | None:
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_ino, info.st_size, info.st_mtime_ns
