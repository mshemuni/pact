"""The NetworkManager backend. Every change goes through ``nmcli`` (todo.md 1.10).

- One profile per target and owner (Q45). Its UUID is derived from the machine
  ID, the target and the owner, as in the pilot, so repeated runs find the same
  profile. pardus-connector only ever changes or deletes these profiles.
- Profiles are named for people (Q50, Q52, Q55): the SSID, or ``<prefix>-eno1``
  for cable, and who it is for. That is the machine's name for the machine,
  ``Corp (pc1)``, the user's for a user, ``Corp (alice)``, and ``Corp (users)``
  for any user. Another profile may have the same name, so pardus-connector never looks one
  up by name.
- A named user's profile is limited to that user (``connection.permissions``):
  otherwise anyone logged in could connect with it and be on the network as
  them. NetworkManager then also lets that user read and change it directly.
- The machine's profile connects automatically. A user profile doesn't: the
  daemon connects it while that user is at the screen (#41).
- NetworkManager doesn't tell when a login is refused: it waits for its own time
  limit. So pardus-connector follows wpa_supplicant's messages during a user's login and
  ends it at the first refusal (Q61). The user is soon back on the machine's
  connection, and their password isn't sent again, which could lock their account.
- A profile's file is backed up before it is changed or deleted (#16).
- Secrets are stored in the profile, NetworkManager's root-only file, and
  are written through ``nmcli connection edit`` on standard input (Q38). They
  never appear in ``nmcli`` arguments, which every local user can read. The
  editor doesn't report every problem, so pardus-connector reads the secrets back.
- When a changed profile fails to connect, the previous settings are put
  back, then the error is logged and raised (Q39).

What ``nmcli`` does was checked with NetworkManager 1.52 on Pardus 25 (#29).
"""

import logging
import socket
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from pardus_connector import utils as root_utils
from pardus_connector.backends import utils
from pardus_connector.backends.base import Backend, Network, Owner, Status, Target
from pardus_connector.backends.logins import Logins
from pardus_connector.backends.supplicant import (
    checks_private_files,
    Result,
    SupplicantFeed,
    SupplicantLog,
    follow_supplicant_log,
    read_supplicant_log,
    refusal,
    refuses_us,
    run_command,
)
from pardus_connector.backends.utils import Checker, State, TargetKind
from pardus_connector.backup import backup
from pardus_connector.connectors import EapSettings, Login
from pardus_connector.connectors.utils import Scope
from pardus_connector.errors import AuthenticationFailed, AuthenticationTimeout, CommandFailed, PardusConnectorError

log = logging.getLogger(__name__)

Runner = Callable[[list[str], str | None], Result]


def run_nmcli(args: list[str], stdin: str | None = None) -> Result:
    """Run nmcli without a shell, in English."""
    return run_command(["nmcli", *args], stdin)


def _split(line: str) -> list[str]:
    """Split one line of nmcli's terse output on unescaped colons."""
    fields, current, chars = [], [], iter(line)
    for char in chars:
        if char == "\\":
            current.append(next(chars, ""))
        elif char == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    fields.append("".join(current))
    return fields


def _unescape(value: str) -> str:
    """Undo the backslash escapes (``\\:`` and ``\\\\``) of terse mode's tables, leaving bare colons as they are."""
    result, chars = [], iter(value)
    for char in chars:
        result.append(next(chars, "") if char == "\\" else char)
    return "".join(result)


def _properties(output: str) -> dict[str, str]:
    """Parse ``name:value`` lines, e.g. from ``nmcli --terse connection show <id>``.

    nmcli escapes values only in tables, such as ``connection show`` without an
    ID. Here a backslash is part of the value.
    """
    properties = {}
    for line in output.split("\n"):  # splitlines() would also split at e.g. U+2028 inside a value
        name, _, value = line.partition(":")
        if name:
            properties[name] = value
    return properties


def _code(value: str) -> int | None:
    """The number at the start of e.g. ``"100 (connected)"``."""
    first = value.split(" ", 1)[0]
    return int(first) if first.lstrip("-").isdigit() else None


def _reason_text(value: str) -> str:
    """The text in brackets of e.g. ``"11 (802.1X supplicant took too long to authenticate)"``."""
    start, end = value.find("("), value.rfind(")")
    return value[start + 1 : end] if 0 <= start < end else value


def _normalize(name: str, value: str) -> str:
    """Make a value as nmcli shows it comparable with the value pardus-connector sets."""
    value = value.strip()
    if name.endswith("-flags"):
        return value.split(" ", 1)[0]
    if name in utils.CERTIFICATE_PROPERTIES:
        return value.removeprefix("file://")
    return value


def _short_name(host_name: str) -> str:
    """``pc1`` for ``pc1.example.org``, or ``machine`` when there is no usable host name (Q55)."""
    name = host_name.strip().split(".", 1)[0]
    return name if name not in utils.NO_HOST_NAME and name.isprintable() else "machine"


def _pairs(properties: dict[str, str]) -> list[str]:
    return [item for pair in properties.items() for item in pair]


def _auth_timeout(owner: Owner) -> int:
    return utils.AUTH_TIMEOUT if owner.scope is Scope.MACHINE else utils.USER_AUTH_TIMEOUT


def _from_bytes(value: str) -> str:
    """A password that was stored as bytes, in hexadecimal. Empty if that isn't what it is."""
    try:
        return bytes.fromhex(value).decode()
    except ValueError:
        return ""


def _check_secret(name: str, value: str) -> None:
    # A line break would end the editor command and start another one. The editor takes other
    # control characters as editing keys: a tab is dropped, Ctrl-U deletes what is before it.
    if not Checker.is_secret(value):
        raise ValueError(f"{name} can't be stored: it has a control character or leading or trailing spaces")


class NetworkManager(Backend):
    """Applies EAP settings as NetworkManager profiles, through ``nmcli``.

    ``run`` runs nmcli, ``supplicant_log`` reads wpa_supplicant's messages and
    ``supplicant_feed`` follows them; tests pass fakes. ``machine_id`` defaults
    to ``/etc/machine-id``. ``cable_prefix`` starts the names of cable profiles;
    it comes from pardus-connector's settings (``pardus_connector.settings.load()``). ``host_name``
    returns the machine's name, and is asked each time, as it may change.
    ``logins`` holds the last 802.1X results, which the daemon notes there
    (``LoginWatcher``).
    """

    def __init__(
        self,
        run: Runner = run_nmcli,
        machine_id: str | None = None,
        cable_prefix: str = root_utils.CABLE_PREFIX,
        host_name: Callable[[], str] = socket.gethostname,
        supplicant_log: SupplicantLog = read_supplicant_log,
        supplicant_feed: SupplicantFeed = follow_supplicant_log,
        logins: Logins | None = None,
        private_files: Callable[[], bool | None] = checks_private_files,
    ) -> None:
        if not Checker.is_cable_prefix(cable_prefix):
            raise ValueError(f"not a valid cable prefix: {cable_prefix!r}")
        self._run = run
        self._machine_id = machine_id
        self._cable_prefix = cable_prefix
        self._host_name = host_name
        self._supplicant_log = supplicant_log
        self._supplicant_feed = supplicant_feed
        self._logins = logins if logins is not None else Logins()
        self._private_files = private_files

    def checks_private_files(self) -> bool | None:
        return self._private_files()

    # --- names ---------------------------------------------------------------

    def profile_uuid(self, target: Target, owner: Owner) -> str:
        if self._machine_id is None:
            self._machine_id = utils.MACHINE_ID_FILE.read_text().strip()
        # "pact" was this program's name (#100). It stays here: with another text, every PC would get new
        # connections next to its old ones. debian/pardus-connector.postrm has the same text.
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"pact/{self._machine_id}/{target}/{owner}"))

    def profile_name(self, target: Target, owner: Owner) -> str:
        """The name people see (Q50, Q52, Q55); profiles are found by their UUID, never by name."""
        network = target.name if target.kind is TargetKind.WIFI else f"{self._cable_prefix}-{target.name}"
        who = _short_name(self._host_name()) if owner.scope is Scope.MACHINE else owner.user or "users"
        return f"{network} ({who})"

    # --- Backend ---------------------------------------------------------------

    def apply(self, target: Target, owner: Owner, settings: EapSettings, connect: bool = True) -> bool:
        uid, name = self.profile_uuid(target, owner), self.profile_name(target, owner)
        properties, secrets = self._desired(target, owner, settings)
        for key, value in secrets.items():
            if value:
                _check_secret(key, value)  # before anything changes
        current = self._read(uid)
        raw = bool(secrets[utils.RAW_PASSWORD])
        if raw or (current or {}).get(utils.RAW_PASSWORD):  # other profiles don't get a new property
            properties[utils.RAW_PASSWORD_FLAGS] = utils.FLAG_STORED if raw else utils.FLAG_NOT_NEEDED
        was_in_use = current is not None and self._active_device(uid) is not None

        if current is None:
            self._add(target, uid, name, properties)
            self._set_secrets(uid, {key: value for key, value in secrets.items() if value})
            log.info("created profile %s for %s", name, target)
        else:
            changed = any(
                _normalize(key, current.get(key, "")) != _normalize(key, value) for key, value in properties.items()
            )
            changed_secrets = {key: value for key, value in secrets.items() if current.get(key, "") != value}
            old_name = current.get(utils.CONNECTION_NAME, "")
            renamed = _normalize(utils.CONNECTION_NAME, old_name) != _normalize(utils.CONNECTION_NAME, name)
            if not changed and not changed_secrets and not renamed:
                log.debug("profile %s for %s is up to date", name, target)
                return False
            if settings.person is None:  # what is from a login to the PC is gone when they log out (Q86)
                backup(*self._files(uid))
            if renamed:
                self._nmcli("connection", "modify", "uuid", uid, utils.CONNECTION_NAME, name)
                log.info("renamed profile %s for %s to %s", old_name, target, name)
                if not changed and not changed_secrets:
                    return True  # the connection itself is as it was, so it stays up
            self._logins.forget(uid)  # the last result was with other settings
            try:
                if changed:
                    self._nmcli("connection", "modify", "uuid", uid, *_pairs(properties))
                self._set_secrets(uid, changed_secrets)
            except PardusConnectorError as error:
                log.error("could not change profile %s for %s: %s", name, target, error)
                self._restore(uid, name, properties, secrets, current)  # it wasn't reconnected yet
                raise
            log.info("updated profile %s for %s", name, target)

        if not connect:
            log.info("profile %s for %s will be used the next time it is its turn", name, target)
            return True
        try:
            self._activate(target, owner, uid, name)
        except PardusConnectorError:
            if current is not None and self._restore(uid, name, properties, secrets, current):
                # A user's old settings are tried again only if they worked: the old password may have expired.
                if owner.scope is Scope.MACHINE or was_in_use:
                    self._reconnect(target, owner, uid, name)
            raise
        return True

    def remove(self, target: Target, owner: Owner, back_up: bool = True) -> bool:
        uid, name = self.profile_uuid(target, owner), self.profile_name(target, owner)
        if uid not in self._uuids():
            return False
        if back_up:
            backup(*self._files(uid))
        self._nmcli("connection", "delete", "uuid", uid)
        self._logins.forget(uid)
        log.info("deleted profile %s for %s", name, target)
        return True

    def move_files(self, target: Target, owner: Owner, moved: Mapping[Path, Path]) -> bool:
        """Tell the profile that its files are in another directory now, and rename it as ``apply`` would.

        ``moved`` has the new place of each directory. Return whether anything
        changed. The files are the same, so a connection in use stays up. Only
        for upgrading (``pardus_connector.upgrade``).
        """
        uid, name = self.profile_uuid(target, owner), self.profile_name(target, owner)
        current = self._read(uid)
        if current is None:
            return False
        changes = {}
        for key in utils.CERTIFICATE_PROPERTIES:
            path = Path(_normalize(key, current.get(key, "")))
            new = next((new / path.relative_to(old) for old, new in moved.items() if path.is_relative_to(old)), path)
            if new != path:
                changes[key] = str(new)
        if _normalize(utils.CONNECTION_NAME, current.get(utils.CONNECTION_NAME, "")) != name:
            changes[utils.CONNECTION_NAME] = name
        if not changes:
            return False
        backup(*self._files(uid))
        self._nmcli("connection", "modify", "uuid", uid, *_pairs(changes))
        log.info("updated the names in profile %s for %s", name, target)
        return True

    def connect(self, target: Target, owner: Owner) -> bool:
        return self._activate(target, owner, self.profile_uuid(target, owner), self.profile_name(target, owner))

    def disconnect(self, target: Target, owner: Owner) -> None:
        uid = self.profile_uuid(target, owner)
        if self._active_device(uid) is not None:
            self._nmcli("connection", "down", "uuid", uid)
            log.info("disconnected profile %s for %s", self.profile_name(target, owner), target)

    def can_connect(self, target: Target) -> bool:
        device = self._available_device(target)
        if device is None or target.kind is TargetKind.WIRED:
            return device is not None
        return any(name == device and state == "disconnected" for name, _, state, _ in self._devices())

    def status(self, target: Target, owner: Owner) -> Status:
        """``FAILED`` when the profile's last login failed and it isn't in use, even if another profile is.

        While it is connecting again, the reason and ``refused`` still say how the last login failed.
        Connected and ``refused`` means that the network asked again since, and NetworkManager didn't notice (#108).
        """
        uid = self.profile_uuid(target, owner)
        if uid not in self._uuids():
            return Status(State.NOT_CONFIGURED)
        failure, refused = self._logins.failure(uid), self._logins.refused(uid)
        device = self._active_device(uid) or (target.name if target.kind is TargetKind.WIRED else None)
        if device is None:
            return Status(State.DISCONNECTED) if failure is None else Status(State.FAILED, failure, refused)
        info = self._device_info(device)
        if info is None:
            return Status(State.DISCONNECTED, "the device doesn't exist")
        state = _code(info.get("GENERAL.STATE", "")) or 0
        if info.get("GENERAL.CON-UUID", "") == uid:
            if state == 100:
                return Status(State.CONNECTED, refused=self._logins.refused_again(uid))
            if 40 <= state < 100:
                return Status(State.CONNECTING, failure or "", refused)
        if failure is not None and state >= utils.DEVICE_DISCONNECTED:
            return Status(State.FAILED, failure, refused)
        reason = info.get("GENERAL.REASON", "")
        return Status(State.DISCONNECTED, _reason_text(reason) if _code(reason) else "")

    def networks(self) -> list[Network]:
        """The interfaces that NetworkManager leaves alone aren't in it: a profile for one would never be used.

        Docker's virtual cables are such, and nmcli shows them like real ones.
        """
        devices = [(name, kind, state) for name, kind, state, _ in self._devices() if not state.startswith(utils.UNMANAGED)]
        found = [
            Network(Target.wired(name), available=not state.startswith(utils.UNAVAILABLE))
            for name, kind, state in sorted(devices) if kind == "ethernet"
        ]  # fmt: skip
        if any(kind == "wifi" and not state.startswith(utils.UNAVAILABLE) for _, kind, state in devices):
            found += self._wifi_networks()
        return found

    def _wifi_networks(self) -> list[Network]:
        """The Wi-Fi networks in range, one for all access points of the same name.

        nmcli looks for them again if the list is older than 30 seconds. While a
        network is in use, NetworkManager itself hardly ever does. The names
        are taken as bytes: one can hold a line break, which would look like
        another network.
        """
        fields = "SSID-HEX,SECURITY,SIGNAL"
        output = self._nmcli("--terse", "--fields", fields, "device", "wifi", "list", "--rescan", "auto").stdout
        seen: dict[Target, tuple[int, bool]] = {}
        for line in map(_split, output.splitlines()):
            if len(line) != 3:  # nmcli prints an empty line between two Wi-Fi cards
                continue
            name, security, signal = line
            try:
                target = Target.wifi(bytes.fromhex(name).decode())
            except ValueError:  # hidden, or a name that a profile can't have, such as one that isn't UTF-8
                continue
            strength, is_8021x = seen.get(target, (0, False))
            seen[target] = (max(strength, _code(signal) or 0), is_8021x or utils.WIFI_8021X in security)
        ordered = sorted(seen.items(), key=lambda item: (-item[1][0], item[0].name))
        return [Network(target, available=True, is_8021x=is_8021x) for target, (_, is_8021x) in ordered]

    def stored_secrets(self, target: Target, owner: Owner) -> dict[str, str]:
        current = self._read(self.profile_uuid(target, owner)) or {}
        return {field: current[key] for key, field in utils.SECRET_FIELDS.items() if current.get(key)}

    def stored_login(self, target: Target, owner: Owner) -> Login | None:
        current = self._read(self.profile_uuid(target, owner))
        if current is None:
            return None
        person = current.get(utils.PERMISSIONS, "").strip().removeprefix("user:").removesuffix(":")
        name = current.get("802-1x.identity", "")
        certificate, key = (_normalize(each, current.get(each, "")) for each in ("802-1x.client-cert", "802-1x.private-key"))
        if certificate:
            return Login(person, name, client_cert=Path(certificate), private_key=Path(key))
        return Login(person, name, current.get("802-1x.password", "") or _from_bytes(current.get(utils.RAW_PASSWORD, "")))

    # --- profile settings ----------------------------------------------------

    @staticmethod
    def _desired(target: Target, owner: Owner, settings: EapSettings) -> tuple[dict[str, str], dict[str, str]]:
        """The profile's properties and its secrets, as nmcli takes them."""
        s = settings
        check = s.check_server
        # A control character isn't refused here but stored as bytes: people can't type one, so it is from a
        # computer account. Connectors refuse one in a password that was given.
        raw = s.password is not None and not Checker.is_secret(s.password)
        only_for = s.person or owner.user
        password = "" if raw or s.password is None else s.password
        properties = {
            # The daemon connects a user's profile while that user is at the screen.
            "connection.autoconnect": "yes" if owner.scope is Scope.MACHINE else "no",
            "connection.autoconnect-priority": str(utils.AUTOCONNECT_PRIORITY),
            # A named user's profile is for that user alone, and so is one with the password somebody logged in
            # to the PC with, or with their certificate (Q88). The others are for every user.
            utils.PERMISSIONS: f"user:{only_for}" if only_for is not None else "",
        }
        if target.kind is TargetKind.WIFI:
            properties |= {
                "802-11-wireless.ssid": target.name,
                "802-11-wireless-security.key-mgmt": "wpa-eap",
                "802-11-wireless-security.proto": "rsn",
            }
        properties |= {
            "802-1x.eap": str(s.method),
            "802-1x.identity": s.identity,
            "802-1x.anonymous-identity": s.anonymous_identity or "",
            "802-1x.phase2-auth": str(s.inner_method) if s.inner_method else "",
            "802-1x.ca-cert": str(s.ca_cert) if check and s.ca_cert else "",
            "802-1x.domain-match": s.server_name if check and s.server_name else "",
            "802-1x.client-cert": str(s.client_cert) if s.client_cert else "",
            "802-1x.private-key": str(s.private_key) if s.private_key else "",
            # 0: stored in the profile (Q38); 4: not needed.
            "802-1x.password-flags": "0" if password else "4",
            "802-1x.private-key-password-flags": "0" if s.private_key_password else "4",
            "802-1x.auth-timeout": str(_auth_timeout(owner)),
        }
        if owner.scope is Scope.USER:
            properties["connection.auth-retries"] = "1"  # the lowest; NetworkManager's default is 3
        secrets = {
            "802-1x.password": password,
            utils.RAW_PASSWORD: s.password.encode().hex().upper() if raw and s.password else "",
            "802-1x.private-key-password": s.private_key_password or "",
        }
        return properties, secrets

    def _add(self, target: Target, uid: str, name: str, properties: dict[str, str]) -> None:
        if target.kind is TargetKind.WIRED:
            kind = ["type", "ethernet", "ifname", target.name]
        else:
            kind = ["type", "wifi", "ifname", "*"]
        self._nmcli(
            "connection", "add", *kind, "con-name", name, "connection.uuid", uid,
            "ipv4.method", "auto", "ipv6.method", "auto",  # automatic IP settings, only when created (1.7)
            *_pairs(properties),
        )  # fmt: skip

    def _set_secrets(self, uid: str, secrets: dict[str, str]) -> None:
        """Store secrets through nmcli's editor on standard input, never as arguments (Q38).

        An empty value clears that secret; clearing needs no secret in the arguments.
        """
        empty = [key for key, value in secrets.items() if not value]
        given = {key: value for key, value in secrets.items() if value}
        if empty:
            self._nmcli("connection", "modify", "uuid", uid, *[item for key in empty for item in (key, "")])
        if not given:
            return
        for key, value in given.items():
            _check_secret(key, value)
        script = "nmcli save-confirmation no\n"
        script += "".join(f"set {key} {value}\n" for key, value in given.items())
        script += "save persistent\nquit\n"
        result = self._run(["connection", "edit", "uuid", uid], script)
        # The editor exits with 0 after a refused command, and echoes every command, secrets included.
        lines = [*result.stdout.splitlines(), *result.stderr.splitlines()]
        output = "\n".join(line for line in lines if line.startswith("Error:"))
        if not output and result.returncode == 0:
            # It says nothing about a wrong password for the private key. NetworkManager stores that one,
            # but doesn't give it back while a secret agent runs, as one does in every GNOME session.
            stored = self._read(uid) or {}
            wrong = [key for key, value in given.items() if stored.get(key) != value]
            if not wrong:
                return
            output = f"NetworkManager doesn't give back what was set for {', '.join(wrong)}"
        for value in given.values():
            output = output.replace(value, "***")
        raise CommandFailed(command=f"nmcli connection edit uuid {uid}", status=result.returncode, output=output)

    def _restore(
        self,
        uid: str,
        name: str,
        properties: dict[str, str],
        secrets: dict[str, str],
        previous: dict[str, str],
    ) -> bool:
        """Put the settings from before a failed change back (Q39). Return whether it worked; never raises.

        A new name stays: it has no part in the failure.
        """
        log.warning("putting the previous settings of profile %s back", name)
        try:
            old = {key: _normalize(key, previous.get(key, "")) for key in properties}
            if utils.RAW_PASSWORD_FLAGS in old and not previous.get(utils.RAW_PASSWORD):
                old[utils.RAW_PASSWORD_FLAGS] = utils.FLAG_NOT_NEEDED  # the only way to clear the new one
            self._nmcli("connection", "modify", "uuid", uid, *_pairs(old))
            old_secrets = {key: previous.get(key, "") for key in secrets}
            self._set_secrets(uid, {key: value for key, value in old_secrets.items() if value != secrets[key]})
        except (PardusConnectorError, ValueError) as error:
            log.error("could not put the previous settings of profile %s back: %s", name, error)
            return False
        return True

    def _reconnect(self, target: Target, owner: Owner, uid: str, name: str) -> None:
        """Connect with the settings ``_restore`` put back. Never raises."""
        try:
            self._activate(target, owner, uid, name)
        except PardusConnectorError:
            log.error("profile %s doesn't connect with its previous settings either", name)

    # --- reading ---------------------------------------------------------------

    def _nmcli(self, *args: str, allowed: Iterable[int] = (0,)) -> Result:
        result = self._run(list(args), None)
        if result.returncode not in tuple(allowed):
            output = result.stderr.strip() or result.stdout.strip()
            raise CommandFailed(command=" ".join(["nmcli", *args]), status=result.returncode, output=output)
        return result

    def _read(self, uid: str) -> dict[str, str] | None:
        """The profile's properties, secrets included, or ``None`` if there is no such profile."""
        result = self._nmcli("--terse", "--show-secrets", "connection", "show", "uuid", uid, allowed=(0, utils.NOT_FOUND))
        return None if result.returncode == utils.NOT_FOUND else _properties(result.stdout)

    def _uuids(self) -> list[str]:
        return self._nmcli("--terse", "--fields", "UUID", "connection", "show").stdout.split()

    def _files(self, uid: str) -> list[Path]:
        """The file NetworkManager keeps the profile in, to back it up."""
        for line in self._nmcli("--terse", "--fields", "UUID,FILENAME", "connection", "show").stdout.splitlines():
            fields = _split(line)
            if len(fields) == 2 and fields[0] == uid and fields[1]:
                return [Path(fields[1])]
        return []

    def _devices(self) -> list[list[str]]:
        output = self._nmcli("--terse", "--fields", "DEVICE,TYPE,STATE,CONNECTION", "device").stdout
        return [fields for fields in map(_split, output.splitlines()) if len(fields) == 4]

    def _active_device(self, uid: str) -> str | None:
        """The device the profile is active on, if any."""
        output = self._nmcli("--terse", "--fields", "UUID,DEVICE", "connection", "show", "--active").stdout
        for fields in map(_split, output.splitlines()):
            if len(fields) == 2 and fields[0] == uid and fields[1]:
                return fields[1]
        return None

    def _device_info(self, device: str) -> dict[str, str] | None:
        result = self._nmcli(
            "--terse", "--fields", "GENERAL.STATE,GENERAL.REASON,GENERAL.CON-UUID", "device", "show", device,
            allowed=(0, utils.NOT_FOUND),
        )  # fmt: skip
        return None if result.returncode == utils.NOT_FOUND else _properties(result.stdout)

    def _available_device(self, target: Target) -> str | None:
        """The device to connect ``target`` on now, or ``None`` if it isn't available (cable out, out of range)."""
        usable = [
            (device, kind)
            for device, kind, state, _ in self._devices()
            if not state.startswith((utils.UNAVAILABLE, utils.UNMANAGED))
        ]
        if target.kind is TargetKind.WIRED:
            return target.name if any(device == target.name for device, _ in usable) else None
        output = self._nmcli("--terse", "--fields", "SSID", "device", "wifi", "list", "--rescan", "no").stdout
        if target.name not in (_unescape(line) for line in output.splitlines()):
            return None
        return next((device for device, kind in usable if kind == "wifi"), None)

    # --- connecting ----------------------------------------------------------------

    def _activate(self, target: Target, owner: Owner, uid: str, name: str) -> bool:
        """Connect with the profile, if its target is available. Return whether it is. Raise the 802.1X error if it fails."""
        device = self._available_device(target)
        if device is None:
            log.info("%s isn't available now; profile %s will be used when it is", target, name)
            return False
        command = ["--wait", str(utils.UP_WAIT), "connection", "up", "uuid", uid, "ifname", device]
        start, started = time.time(), time.monotonic()
        refused = None
        if owner.scope is Scope.USER:
            result, refused = self._run_until_refused(command, uid, device, start)
        else:
            result = self._run(command, None)
        seconds, ended = time.monotonic() - started, time.time()
        if refused is not None:
            self._logins.failed(uid, refused, refused=refuses_us(refused))  # to NetworkManager, it was only disconnected
            log.error("802.1X on %s with profile %s failed: %s", device, name, refused)
            raise AuthenticationFailed(interface=device, reason=refused)
        if result.returncode == 0:
            log.info("connected %s with profile %s", device, name)
            return True
        info = self._device_info(device) or {}
        reason = info.get("GENERAL.REASON", "")
        code = _code(reason)
        timeout = AuthenticationTimeout(interface=device, seconds=_auth_timeout(owner))
        if utils.NO_SECRETS in result.stderr:
            refused = refusal(self._supplicant_log(start, ended).split("\n"), device, ended=True)
            if refused is None and Checker.is_full_timeout(seconds, _auth_timeout(owner)):
                error: PardusConnectorError = timeout
            else:
                error = AuthenticationFailed(interface=device, reason=refused or utils.NO_SECRETS)
        elif code == utils.REASON_AUTH_TIMEOUT:
            error = timeout
        elif code in utils.REASON_AUTH_FAILED:
            error = AuthenticationFailed(interface=device, reason=_reason_text(reason))
        elif self._available_device(target) is None:  # e.g. the cable was pulled out, which says nothing about the login
            log.info("%s went away; profile %s will be used when it is back", target, name)
            return False
        else:
            error = CommandFailed(command=" ".join(["nmcli", *command]), status=result.returncode,
                                  output=result.stderr.strip())  # fmt: skip
        log.error("802.1X on %s with profile %s failed: %s", device, name, error)
        raise error

    def _run_until_refused(self, command: list[str], uid: str, device: str, since: float) -> tuple[Result, str | None]:
        """Run ``command``, which connects a user's profile, but end that login at the first refusal.

        Return its result, and why the login was refused if it was ended for that.
        """
        ending, over, refused = threading.Lock(), False, None

        def watch(messages: Iterable[str]) -> None:
            nonlocal refused
            reason = refusal(messages, device)
            with ending:
                # It may be over by now, and then the next connection must be left alone.
                if reason is not None and not over:
                    if self._run(["connection", "down", "uuid", uid], None).returncode == 0:
                        refused = reason

        with self._supplicant_feed(since) as messages:
            watcher = threading.Thread(target=watch, args=(messages,), name="refusal", daemon=True)
            watcher.start()
            try:
                result = self._run(command, None)
            finally:
                with ending:
                    over = True
        watcher.join()  # the messages have ended with the block
        return result, refused
