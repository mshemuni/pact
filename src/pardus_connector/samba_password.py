"""Giving Samba a current copy of the machine's password: ``pardus-connector fix samba-password`` (#109, todo.md 1.5).

On an SSSD join, only Kerberos keys are kept, while PEAP and TTLS need the
password itself. adcli can give it to Samba, but only while it sets a new one,
so this changes the computer account's password in Active Directory. SSSD is
told to keep the copy current afterwards. It never happens by itself, only when
an administrator asks (Q25).

``SambaPassword.look()`` runs in the daemon and changes nothing. The daemon can't
write the system's files, so ``fix()`` runs in a service of its own (Q84), which
``run_service()`` starts and waits for: ``python3 -m pardus_connector.samba_password``.
"""

import contextlib
import functools
import json
import logging
import os
import secrets
import shutil
import signal
import socket
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from pardus_connector import utils
from pardus_connector.backup import backup
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.enrollment.kerberos import Account, Runner, machine_account, run_tool, ticket
from pardus_connector.errors import (
    CommandFailed,
    InternalError,
    MachineKeytabNotWorking,
    MachinePasswordNotChanged,
    MachinePasswordNotCopied,
    MachinePasswordNotKept,
    MachinePasswordNotShared,
    MachinePasswordOutdated,
    NoControllerAnswers,
    NotJoinedWithSssd,
    PardusConnectorError,
    SambaIsController,
    SambaSettingNotChanged,
    SssdConfigRefused,
    SssdNotRestarted,
    TdbMissing,
    ToolMissing,
)
from pardus_connector.files import replace_file, write_file
from pardus_connector.ini import set_options
from pardus_connector.machine_password import Database, entry, machine_password, read_database, samba_setting, sssd_domain

log = logging.getLogger("pardus_connector.samba_password")  # also when it is run as the service


@dataclass(frozen=True)
class SambaSetting:
    """A setting in ``smb.conf`` that has to be changed."""

    name: str  # such as workgroup
    found: str  # empty if it has none
    expected: str


@dataclass(frozen=True)
class SambaCopy:
    """What has to be changed so that Samba has the machine's password, and keeps it."""

    account: str  # the computer account, such as PC1$
    password: bool  # whether Samba has no current copy, so the password has to be changed
    section: str  # the domain's section in sssd.conf, where SSSD isn't told to keep the copy current; empty if it is
    settings: tuple[SambaSetting, ...]

    @property
    def is_right(self) -> bool:
        return not (self.password or self.section or self.settings)


@dataclass(frozen=True)
class _Controller:
    """A domain controller that answers."""

    host: str
    short_name: str  # the domain's, such as EXAMPLE


class _Undo:
    """Puts files back as they were, until ``forget()``."""

    def __init__(self) -> None:
        self._files: dict[Path, bytes | None] = {}

    def remember(self, path: Path) -> None:
        if path not in self._files:
            self._files[path] = path.read_bytes() if path.exists() else None

    def forget(self) -> None:
        self._files.clear()

    def restore(self) -> None:
        for path, data in self._files.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                replace_file(path, data)
            log.info("put %s back as it was", path)
        self._files.clear()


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


def answers(host: str) -> bool:
    """Whether the controller takes connections. adcli would wait minutes for one that doesn't."""
    for port in utils.CONTROLLER_PORTS:
        try:
            socket.create_connection((host, port), utils.CONTROLLER_TIMEOUT).close()
        except OSError as error:
            log.info("%s doesn't answer on port %d: %s", host, port, error)
            return False
    return True


def make_entry(path: Path, domain: str) -> None:
    """Make sure that Samba's database has a password for the domain, which ``net`` can then replace."""
    try:
        import tdb
    except ImportError as error:
        raise TdbMissing(reason=str(error)) from None
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    database = tdb.open(str(path), flags=os.O_RDWR | os.O_CREAT, mode=0o600)
    try:
        database.transaction_start()
        for kind, value in (
            (utils.SECRETS_PASSWORD, utils.PLACEHOLDER_PASSWORD),
            (utils.SECRETS_CHANGED, utils.PLACEHOLDER_CHANGED),
        ):
            key = f"{kind}/{domain}".encode()
            if not (database.get(key) or b"").rstrip(b"\0"):
                database[key] = value
        database.transaction_commit()
    finally:
        database.close()


class SambaPassword:
    """Samba's copy of the machine's password, looked at and corrected."""

    def __init__(
        self,
        run: Runner = run_tool,
        read: Callable[[Path], Database] = read_database,
        prepare: Callable[[Path, str], None] = make_entry,
        find: Callable[[str], Iterable[str]] = find_controllers,
        answers: Callable[[str], bool] = answers,
        wait: Callable[[float], None] = time.sleep,
    ) -> None:
        self._run = run
        self._read = read
        self._prepare = prepare
        self._find = find
        self._answers = answers
        self._wait = wait

    def look(self) -> SambaCopy:
        """What has to be changed. Raises a ``PardusConnectorError`` if this can't correct it."""
        return self._look()[2]

    def fix(self) -> bool:
        """Change what has to be. Return whether anything was: ``False`` if everything was right.

        Until adcli runs, whatever goes wrong puts every file back. Once the
        password has changed, nothing is put back: the old files hold the old
        password.
        """
        account, controller, copy = self._look()
        if copy.is_right:
            return False
        backup(utils.SSSD_CONFIG, utils.SAMBA_CONFIG, utils.SAMBA_SECRETS, enrollment_utils.KEYTAB)
        undo = _Undo()
        try:
            if copy.section:
                self._tell_sssd(copy.section, undo)
            if copy.settings:
                self._set_up_samba(copy.settings, undo)
            if copy.password:
                self._rehearse(account, controller)
                self._change_password(account, controller, undo)
        except BaseException:
            undo.restore()
            raise
        problem = self._problem_with_copy(account, controller) if copy.password else None
        try:
            if copy.password or copy.section:
                self._run(["systemctl", "restart", "sssd.service"], {})
        except CommandFailed as error:
            if problem is None:
                raise SssdNotRestarted(reason=str(error)) from error
            log.error("SSSD couldn't be restarted: %s", error)
        if problem is not None:
            raise MachinePasswordNotCopied(account=account.name, path=str(utils.SAMBA_SECRETS), reason=problem)
        return True

    # --- looking --------------------------------------------------------------------------------------

    def _look(self) -> tuple[Account, _Controller, SambaCopy]:
        domain = sssd_domain()
        if domain is None:
            raise NotJoinedWithSssd(path=str(utils.SSSD_CONFIG))
        name, options = domain
        for tool, package in utils.SAMBA_PASSWORD_TOOLS.items():
            if shutil.which(tool) is None:
                raise ToolMissing(tool=tool, package=package)
        account = machine_account(self._run)
        password = self._password_is_missing()
        controller = self._controller(account.domain)
        kept = options.get(utils.SSSD_UPDATE_SAMBA, "").strip().lower() == "true"
        return account, controller, SambaCopy(
            account.name,
            password or not self._has_entry(controller.short_name),
            "" if kept else f"domain/{name}",
            self._wrong_settings(account, controller),
        )

    def _password_is_missing(self) -> bool:
        """Whether Samba has no password of the computer account, or an earlier one."""
        try:
            machine_password(self._run, self._read)
        except (MachinePasswordNotShared, MachinePasswordOutdated):
            return True
        except MachinePasswordNotKept:
            pass
        return False

    def _has_entry(self, domain: str) -> bool:
        """Whether the copy is under the domain's name, where Samba will look for it once ``workgroup`` is right."""
        try:
            return bool(entry(self._read(Path(utils.SAMBA_SECRETS)), utils.SECRETS_PASSWORD, domain).rstrip(b"\0"))
        except FileNotFoundError:
            return False

    def _controller(self, domain: str) -> _Controller:
        """The first domain controller that answers and can change a password."""
        for host in self._find(domain):
            if not self._answers(host):
                continue
            try:
                output = self._run(["adcli", "info", f"--domain-controller={host}"], {})
            except CommandFailed as error:
                log.warning("%s can't be used: %s", host, error)
                continue
            found = {key.strip(): value.strip() for key, _, value in (line.partition("=") for line in output.splitlines())}
            short_name = found.get("domain-short", "").upper()
            if found.get("domain-name", "").lower() != domain or not short_name:
                log.warning("%s isn't a domain controller of %s", host, domain)
            elif "writable" not in found.get("domain-controller-flags", "").split():
                log.info("%s is read-only", host)
            else:
                return _Controller(host, short_name)
        raise NoControllerAnswers(domain=domain)

    def _wrong_settings(self, account: Account, controller: _Controller) -> tuple[SambaSetting, ...]:
        """The settings without which ``net`` doesn't write the password, now or when SSSD changes it."""
        path = Path(utils.SAMBA_CONFIG)

        def found(name: str) -> str:
            return samba_setting(name, self._run) if path.exists() else ""

        role = found("server role")
        if role.lower().endswith(utils.SAMBA_CONTROLLER_ROLE):
            raise SambaIsController(path=str(path), role=role)
        wrong = [
            SambaSetting(name, value, expected)
            for name, expected in (("workgroup", controller.short_name), ("realm", account.realm), ("security", "ads"))
            if (value := found(name)).lower() != expected.lower()
        ]
        if role.lower() not in utils.SAMBA_MEMBER_ROLES:
            wrong.append(SambaSetting("server role", role, utils.SAMBA_MEMBER_ROLES[0]))
        return tuple(wrong)

    # --- changing ---------------------------------------------------------------------------------------

    def _tell_sssd(self, section: str, undo: _Undo) -> None:
        """Make SSSD update Samba's copy whenever it changes the password (no tool sets this)."""
        path = Path(utils.SSSD_CONFIG)
        before = self._issues()
        undo.remember(path)
        text = path.read_text(encoding="utf-8")
        replace_file(path, set_options(text, section, {utils.SSSD_UPDATE_SAMBA: "true"}).encode())
        after = self._issues()
        if after != before:
            raise SssdConfigRefused(path=str(path), reason=after or before)
        if before:
            log.warning("sssctl already found issues in %s before it was changed: %s", path, before)
        domain = sssd_domain()
        if domain is None or domain[1].get(utils.SSSD_UPDATE_SAMBA, "").strip().lower() != "true":
            raise SssdConfigRefused(path=str(path), reason=f"a file in conf.d sets {utils.SSSD_UPDATE_SAMBA} to another value")
        log.info("set %s = true in [%s] of %s", utils.SSSD_UPDATE_SAMBA, section, path)

    def _issues(self) -> str:
        """What ``sssctl config-check`` finds wrong. A file that works may have issues too, so only new ones count."""
        try:
            self._run(["sssctl", "config-check"], {})
        except CommandFailed as error:
            if error.values["status"] in (enrollment_utils.SHELL_TIMED_OUT, enrollment_utils.SHELL_NOT_STARTED):
                raise
            return str(error.values["output"]) or str(error)
        return ""

    def _set_up_samba(self, settings: Iterable[SambaSetting], undo: _Undo) -> None:
        """Make this PC a member of the domain for Samba, after checking the new file next to the old one."""
        path = Path(utils.SAMBA_CONFIG)
        undo.remember(path)
        # surrogateescape: a comment may be in any encoding, and stays as it is
        text = path.read_text(encoding="utf-8", errors="surrogateescape") if path.exists() else ""
        new = set_options(text, utils.SAMBA_GLOBAL_SECTION, {each.name: each.expected for each in settings})
        data = new.encode(errors="surrogateescape")
        with tempfile.TemporaryDirectory(prefix="pardus-connector-samba-") as directory:
            candidate = Path(directory) / path.name
            candidate.write_bytes(data)
            for each in settings:
                found = samba_setting(each.name, self._run, candidate)
                if found.lower() != each.expected.lower():
                    raise SambaSettingNotChanged(path=str(path), name=each.name, found=found or "-", expected=each.expected)
        replace_file(path, data)
        for each in settings:
            log.info("set %s = %s in %s; it was %r", each.name, each.expected, path, each.found)

    def _rehearse(self, account: Account, controller: _Controller) -> None:
        """Let ``net`` write some password into a copy of its database, before the real one changes.

        adcli goes on, and reports no error, when ``net`` can't write it.
        """
        real = Path(utils.SAMBA_SECRETS)
        with tempfile.TemporaryDirectory(prefix="pardus-connector-samba-") as directory:  # only for root
            copy = Path(directory) / real.name
            if real.exists():
                shutil.copyfile(real, copy)
            self._prepare(copy, controller.short_name)
            net = ["net", f"--option=private dir={directory}"]
            try:
                if not entry(self._read(copy), utils.SECRETS_SID, controller.short_name):
                    self._run([*net, "setdomainsid", utils.PLACEHOLDER_SID], {})
                self._run([*net, "changesecretpw", "--stdin", "--force"], {}, f"{secrets.token_urlsafe(32)}\n")  # type: ignore[call-arg]
            except CommandFailed as error:
                raise MachinePasswordNotChanged(account=account.name, reason=str(error)) from error

    def _change_password(self, account: Account, controller: _Controller, undo: _Undo) -> None:
        """Let adcli change the password in Active Directory, then in Samba's database and in the keytab.

        Only ``MachinePasswordNotChanged`` leaves something to undo: after any
        other error, the password may be the new one.
        """
        database = Path(utils.SAMBA_SECRETS)
        undo.remember(database)
        self._prepare(database, controller.short_name)
        try:
            self._run_adcli(account, controller)
        except MachinePasswordNotChanged:
            raise
        except BaseException:
            undo.forget()
            raise
        undo.forget()

    def _run_adcli(self, account: Account, controller: _Controller) -> None:
        keytab = Path(enrollment_utils.KEYTAB)
        before = keytab.read_bytes()
        log.info("changing the password of %s at %s", account, controller.host)
        failure: str | None = None
        try:
            self._run(
                ["adcli", "update", f"--domain={account.domain}", f"--domain-controller={controller.host}",
                 "--computer-password-lifetime=0", "--add-samba-data"],
                {},
            )  # fmt: skip
        except CommandFailed as error:
            failure = str(error)
        refused = self._keytab_refused(account, controller)
        if refused is not None:
            raise MachineKeytabNotWorking(
                account=account.name, path=str(keytab), controller=controller.host, reason=failure or refused
            )
        if keytab.read_bytes() == before:  # and it still works, so the password is the old one
            raise MachinePasswordNotChanged(account=account.name, reason=failure or "adcli changed nothing")
        log.info("the password of %s was changed, and %s has its new keys", account, keytab)
        if failure is not None:
            log.warning("adcli reported an error after changing the password: %s", failure)

    def _keytab_refused(self, account: Account, controller: _Controller) -> str | None:
        """Why the machine can't log in with its keytab, or ``None`` if it can."""
        with _only(controller, account) as variables:

            def run(command: list[str], more: Mapping[str, str]) -> str:
                return self._run(command, {**variables, **more})

            refused = ""
            for attempt in range(enrollment_utils.REREAD_TRIES):
                if attempt:
                    self._wait(enrollment_utils.REREAD_WAIT)
                try:
                    with ticket(account, run):
                        return None
                except CommandFailed as error:
                    refused = str(error)
            return refused

    def _problem_with_copy(self, account: Account, controller: _Controller) -> str | None:
        """Why Samba's copy isn't the new password, or ``None`` if the domain accepts it."""
        try:
            machine_password(self._run, self._read)
            self._run(["net", "ads", "testjoin", "-S", controller.host], {})
        except (MachinePasswordNotShared, MachinePasswordOutdated):
            return "Samba's `net` didn't store it"
        except PardusConnectorError as error:
            return str(error)
        log.info("Samba's copy of the password of %s works", account)
        return None


@contextlib.contextmanager
def _only(controller: _Controller, account: Account) -> Iterator[dict[str, str]]:
    """The variables that make Kerberos ask this controller and no other."""
    with tempfile.TemporaryDirectory(prefix="pardus-connector-krb5-") as directory:
        config = Path(directory) / "krb5.conf"
        config.write_text(utils.KRB5_ONE_CONTROLLER.format(realm=account.realm, host=controller.host))
        yield {"KRB5_CONFIG": f"{config}:{utils.KRB5_CONFIG}", "SSSD_KRB5_LOCATOR_DISABLE": "1"}


# --- the one-time service (Q84) -------------------------------------------------------------------------


def run_service(run: Runner | None = None) -> bool:
    """Let the service do ``SambaPassword.fix()``. Returns what it returned, or raises the error it raised.

    Only one at a time: they would share the answer's file.
    """
    from pardus_connector.daemon import wire

    path = Path(utils.RUNTIME_DIR) / utils.SAMBA_PASSWORD_ANSWER
    path.unlink(missing_ok=True)
    run = run or functools.partial(run_tool, timeout=utils.SAMBA_PASSWORD_TIMEOUT)
    run(["systemctl", "start", utils.SAMBA_PASSWORD_UNIT], {})
    try:
        answer = json.loads(path.read_bytes())
        path.unlink()
    except (OSError, ValueError) as error:
        log.error("%s left no answer: %s", utils.SAMBA_PASSWORD_UNIT, error)
        raise InternalError from None
    if "error" in answer:
        raise wire.unpack_error(answer["error"], answer["details"])
    return bool(answer["changed"])


def main() -> int:
    """What the service runs. The answer goes to a file, so an error that is told there isn't a failure of the service."""
    from pardus_connector.daemon import wire
    from pardus_connector.daemon.journal import JournalFormatter

    handler = logging.StreamHandler()
    if "JOURNAL_STREAM" in os.environ:
        handler.setFormatter(JournalFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    # Neither this nor adcli may be stopped between changing the password and writing the keytab.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)

    answer: dict[str, object]
    try:
        answer = {"changed": SambaPassword(functools.partial(run_tool, timeout=utils.SAMBA_TOOL_TIMEOUT)).fix()}
    except Exception as error:
        if isinstance(error, PardusConnectorError):
            log.error("%s", error)
        else:
            log.exception("could not correct Samba's copy of the machine's password")
            error = InternalError()
        name, _text, details = wire.pack_error(error)
        answer = {"error": name, "details": details}
    write_file(Path(utils.RUNTIME_DIR) / utils.SAMBA_PASSWORD_ANSWER, json.dumps(answer).encode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
