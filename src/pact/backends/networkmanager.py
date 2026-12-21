"""The NetworkManager backend. Every change goes through ``nmcli`` (todo.md 1.10).

- One profile per target and owner (Q45). Its UUID is derived from the machine
  ID, the target and the owner, as in the pilot, so repeated runs find the same
  profile. pact only ever changes or deletes these profiles.
- Profiles are named for people (Q50, Q52, Q55): the SSID, or ``<prefix>-eno1``
  for cable, and who it is for. That is the machine's name for the machine,
  ``Corp (pc1)``, the user's for a user, ``Corp (alice)``, and ``Corp (users)``
  for any user. Another profile may have the same name, so pact never looks one
  up by name.
- The machine's profile connects automatically. Until switching between
  machine and user at login exists, a user profile is created with
  autoconnect off and isn't connected, so the machine's stays in use.
- A profile's file is backed up before it is changed or deleted (#16).
- Secrets are stored in the profile, NetworkManager's root-only file, and
  are written through ``nmcli connection edit`` on standard input (Q38). They
  never appear in ``nmcli`` arguments, which every local user can read.
- When a changed profile fails to connect, the previous settings are put
  back, then the error is logged and raised (Q39).
"""

import logging
import os
import socket
import subprocess
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from pact import utils as root_utils
from pact.backends import utils
from pact.backends.base import Backend, Owner, State, Status, Target, TargetKind
from pact.backends.utils import Checker
from pact.connectors import Scope
from pact.backup import backup
from pact.connectors import EapSettings
from pact.errors import AuthenticationFailed, AuthenticationTimeout, CommandFailed, PactError

log = logging.getLogger(__name__)

# nmcli's exit status when a connection or device doesn't exist.
NOT_FOUND = 10

# NetworkManager device-state reasons (NMDeviceStateReason) that mean 802.1X failed:
# 7 no secrets, 8 supplicant disconnected, 9 supplicant config failed, 10 supplicant failed.
_AUTH_FAILED = {7, 8, 9, 10}
_AUTH_TIMEOUT = 11  # the supplicant took too long

_NAME = "connection.id"  # the name people see

# What the system calls itself when nobody has named it.
_NO_HOST_NAME = {"", "localhost", "(none)"}

_CERTIFICATES = ("802-1x.ca-cert", "802-1x.client-cert", "802-1x.private-key")

# NetworkManager's secret properties, and the EapSettings fields they hold.
_SECRET_FIELDS = {"802-1x.password": "password", "802-1x.private-key-password": "private_key_password"}


@dataclass(frozen=True)
class Result:
    returncode: int
    stdout: str
    stderr: str


Runner = Callable[[list[str], str | None], Result]


def run_nmcli(args: list[str], stdin: str | None = None) -> Result:
    """Run nmcli without a shell, in the C locale so its output can be parsed."""
    process = subprocess.run(
        ["nmcli", *args],
        input=stdin,
        capture_output=True,
        text=True,
        env={**os.environ, "LC_ALL": "C"},
        check=False,
    )
    return Result(process.returncode, process.stdout, process.stderr)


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
    """Undo terse mode's backslash escapes (``\\:`` and ``\\\\``), leaving bare colons as they are."""
    result, chars = [], iter(value)
    for char in chars:
        result.append(next(chars, "") if char == "\\" else char)
    return "".join(result)


def _properties(output: str) -> dict[str, str]:
    """Parse ``name:value`` lines, e.g. from ``nmcli --terse connection show <id>``."""
    properties = {}
    for line in output.splitlines():
        name, _, value = line.partition(":")
        if name:
            properties[name] = _unescape(value)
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
    """Make a value as nmcli shows it comparable with the value pact sets."""
    value = value.strip()
    if name.endswith("-flags"):
        return value.split(" ", 1)[0]
    if name in _CERTIFICATES:
        return value.removeprefix("file://")
    return value


def _short_name(host_name: str) -> str:
    """``pc1`` for ``pc1.example.org``, or ``machine`` when there is no usable host name (Q55)."""
    name = host_name.strip().split(".", 1)[0]
    return name if name not in _NO_HOST_NAME and name.isprintable() else "machine"


def _pairs(properties: dict[str, str]) -> list[str]:
    return [item for pair in properties.items() for item in pair]


def _check_secret(name: str, value: str) -> None:
    # A line break would end the editor command and start another one.
    if any(c in value for c in "\n\r\0") or value != value.strip():
        raise ValueError(f"{name} can't be stored: it has a line break or leading or trailing spaces")


class NetworkManager(Backend):
    """Applies EAP settings as NetworkManager profiles, through ``nmcli``.

    ``run`` runs nmcli; tests pass a fake. ``machine_id`` defaults to
    ``/etc/machine-id``. ``cable_prefix`` starts the names of cable profiles;
    it comes from pact's settings (``pact.settings.load()``). ``host_name``
    returns the machine's name, and is asked each time, as it may change.
    """

    def __init__(
        self,
        run: Runner = run_nmcli,
        machine_id: str | None = None,
        cable_prefix: str = root_utils.CABLE_PREFIX,
        host_name: Callable[[], str] = socket.gethostname,
    ) -> None:
        if not Checker.is_cable_prefix(cable_prefix):
            raise ValueError(f"not a valid cable prefix: {cable_prefix!r}")
        self._run = run
        self._machine_id = machine_id
        self._cable_prefix = cable_prefix
        self._host_name = host_name

    # --- names ---------------------------------------------------------------

    def profile_uuid(self, target: Target, owner: Owner) -> str:
        if self._machine_id is None:
            self._machine_id = utils.MACHINE_ID_FILE.read_text().strip()
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"pact/{self._machine_id}/{target}/{owner}"))

    def profile_name(self, target: Target, owner: Owner) -> str:
        """The name people see (Q50, Q52, Q55); profiles are found by their UUID, never by name."""
        network = target.name if target.kind is TargetKind.WIFI else f"{self._cable_prefix}-{target.name}"
        who = _short_name(self._host_name()) if owner.scope is Scope.MACHINE else owner.user or "users"
        return f"{network} ({who})"

    # --- Backend ---------------------------------------------------------------

    def apply(self, target: Target, owner: Owner, settings: EapSettings) -> bool:
        uid, name = self.profile_uuid(target, owner), self.profile_name(target, owner)
        properties, secrets = self._desired(target, owner, settings)
        for key, value in secrets.items():
            if value:
                _check_secret(key, value)  # before anything changes
        current = self._read(uid)

        if current is None:
            self._add(target, uid, name, properties)
            self._set_secrets(uid, {key: value for key, value in secrets.items() if value})
            log.info("created profile %s for %s", name, target)
        else:
            changed = any(
                _normalize(key, current.get(key, "")) != _normalize(key, value) for key, value in properties.items()
            )
            changed_secrets = {key: value for key, value in secrets.items() if current.get(key, "") != value}
            old_name = current.get(_NAME, "")
            renamed = _normalize(_NAME, old_name) != _normalize(_NAME, name)
            if not changed and not changed_secrets and not renamed:
                log.debug("profile %s for %s is up to date", name, target)
                return False
            backup(*self._files(uid))
            if renamed:
                self._nmcli("connection", "modify", "uuid", uid, _NAME, name)
                log.info("renamed profile %s for %s to %s", old_name, target, name)
                if not changed and not changed_secrets:
                    return True  # the connection itself is as it was, so it stays up
            if changed:
                self._nmcli("connection", "modify", "uuid", uid, *_pairs(properties))
            self._set_secrets(uid, changed_secrets)
            log.info("updated profile %s for %s", name, target)

        if owner.scope is not Scope.MACHINE:
            return True  # a user profile isn't connected until switching at login exists
        try:
            self._activate(target, uid, name)
        except PactError:
            if current is not None:
                self._restore(target, uid, name, properties, secrets, current)
            raise
        return True

    def remove(self, target: Target, owner: Owner) -> bool:
        uid, name = self.profile_uuid(target, owner), self.profile_name(target, owner)
        if uid not in self._uuids():
            return False
        backup(*self._files(uid))
        self._nmcli("connection", "delete", "uuid", uid)
        log.info("deleted profile %s for %s", name, target)
        return True

    def status(self, target: Target, owner: Owner) -> Status:
        """``FAILED`` only for the profile in use: one that connects automatically, on a device left unconnected."""
        uid = self.profile_uuid(target, owner)
        if uid not in self._uuids():
            return Status(State.NOT_CONFIGURED)
        device = self._active_device(uid) or (target.name if target.kind is TargetKind.WIRED else None)
        if device is None:
            return Status(State.DISCONNECTED)
        info = self._device_info(device)
        if info is None:
            return Status(State.DISCONNECTED, "the device doesn't exist")
        state = _code(info.get("GENERAL.STATE", ""))
        reason = info.get("GENERAL.REASON", "")
        active = info.get("GENERAL.CON-UUID", "")
        if active == uid and state is not None:
            if state == 100:
                return Status(State.CONNECTED)
            if 40 <= state < 100:
                return Status(State.CONNECTING)
        code = _code(reason)
        if not active and (code == _AUTH_TIMEOUT or code in _AUTH_FAILED) and self._autoconnects(uid):
            return Status(State.FAILED, _reason_text(reason))
        return Status(State.DISCONNECTED, _reason_text(reason) if code else "")

    def stored_secrets(self, target: Target, owner: Owner) -> dict[str, str]:
        current = self._read(self.profile_uuid(target, owner)) or {}
        return {field: current[key] for key, field in _SECRET_FIELDS.items() if current.get(key)}

    # --- profile settings ----------------------------------------------------

    @staticmethod
    def _desired(target: Target, owner: Owner, settings: EapSettings) -> tuple[dict[str, str], dict[str, str]]:
        """The profile's properties and its secrets, as nmcli takes them."""
        s = settings
        check = s.check_server
        properties = {
            # Only the machine's profile connects by itself until switching at login exists.
            "connection.autoconnect": "yes" if owner.scope is Scope.MACHINE else "no",
            "connection.autoconnect-priority": str(utils.AUTOCONNECT_PRIORITY),
            "connection.permissions": "",  # a system profile, for every user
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
            "802-1x.password-flags": "0" if s.password else "4",
            "802-1x.private-key-password-flags": "0" if s.private_key_password else "4",
            "802-1x.auth-timeout": str(utils.AUTH_TIMEOUT),
        }
        secrets = {
            "802-1x.password": s.password or "",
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
        result = self._nmcli("connection", "edit", "uuid", uid, stdin=script, secrets=given.values())
        if "Error" in result.stdout or "Error" in result.stderr:
            output = result.stderr.strip() or result.stdout.strip()
            for value in given.values():
                output = output.replace(value, "***")
            raise CommandFailed(command=f"nmcli connection edit uuid {uid}", status=result.returncode, output=output)

    def _restore(
        self,
        target: Target,
        uid: str,
        name: str,
        properties: dict[str, str],
        secrets: dict[str, str],
        previous: dict[str, str],
    ) -> None:
        """Put the settings from before a failed change back, and reconnect (Q39). Never raises.

        A new name stays: it has no part in the failure.
        """
        log.warning("putting the previous settings of profile %s back", name)
        try:
            old = {key: _normalize(key, previous.get(key, "")) for key in properties}
            self._nmcli("connection", "modify", "uuid", uid, *_pairs(old))
            old_secrets = {key: previous.get(key, "") for key in secrets}
            self._set_secrets(uid, {key: value for key, value in old_secrets.items() if value != secrets[key]})
            self._activate(target, uid, name)
        except (PactError, ValueError) as error:
            log.error("could not put the previous settings of profile %s back: %s", name, error)

    # --- reading ---------------------------------------------------------------

    def _nmcli(
        self, *args: str, stdin: str | None = None, allowed: Iterable[int] = (0,), secrets: Iterable[str] = ()
    ) -> Result:
        result = self._run(list(args), stdin)
        if result.returncode not in tuple(allowed):
            output = result.stderr.strip() or result.stdout.strip()
            for value in secrets:
                output = output.replace(value, "***")
            raise CommandFailed(command=" ".join(["nmcli", *args]), status=result.returncode, output=output)
        return result

    def _read(self, uid: str) -> dict[str, str] | None:
        """The profile's properties, secrets included, or ``None`` if there is no such profile."""
        result = self._nmcli("--terse", "--show-secrets", "connection", "show", "uuid", uid, allowed=(0, NOT_FOUND))
        return None if result.returncode == NOT_FOUND else _properties(result.stdout)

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

    def _autoconnects(self, uid: str) -> bool:
        output = self._nmcli("--terse", "--fields", "connection.autoconnect", "connection", "show", "uuid", uid).stdout
        return _properties(output).get("connection.autoconnect") == "yes"

    def _device_info(self, device: str) -> dict[str, str] | None:
        result = self._nmcli(
            "--terse", "--fields", "GENERAL.STATE,GENERAL.REASON,GENERAL.CON-UUID", "device", "show", device,
            allowed=(0, NOT_FOUND),
        )  # fmt: skip
        return None if result.returncode == NOT_FOUND else _properties(result.stdout)

    def _available_device(self, target: Target) -> str | None:
        """The device to connect ``target`` on now, or ``None`` if it isn't available (cable out, out of range)."""
        usable = [
            (device, kind)
            for device, kind, state, _ in self._devices()
            if not state.startswith(("unavailable", "unmanaged"))
        ]
        if target.kind is TargetKind.WIRED:
            return target.name if any(device == target.name for device, _ in usable) else None
        output = self._nmcli("--terse", "--fields", "SSID", "device", "wifi", "list", "--rescan", "no").stdout
        if target.name not in (_unescape(line) for line in output.splitlines()):
            return None
        return next((device for device, kind in usable if kind == "wifi"), None)

    # --- connecting ----------------------------------------------------------------

    def _activate(self, target: Target, uid: str, name: str) -> None:
        """Connect with the profile, if its target is available. Raise the 802.1X error if it fails."""
        device = self._available_device(target)
        if device is None:
            log.info("%s isn't available now; profile %s will be used when it is", target, name)
            return
        command = ["--wait", str(utils.UP_WAIT), "connection", "up", "uuid", uid, "ifname", device]
        result = self._run(command, None)
        if result.returncode == 0:
            log.info("connected %s with profile %s", device, name)
            return
        info = self._device_info(device) or {}
        reason = info.get("GENERAL.REASON", "")
        code = _code(reason)
        if code == _AUTH_TIMEOUT:
            error: PactError = AuthenticationTimeout(interface=device, seconds=utils.AUTH_TIMEOUT)
        elif code in _AUTH_FAILED:
            error = AuthenticationFailed(interface=device, reason=_reason_text(reason))
        else:
            error = CommandFailed(command=" ".join(["nmcli", *command]), status=result.returncode,
                                  output=result.stderr.strip())  # fmt: skip
        log.error("802.1X on %s with profile %s failed: %s", device, name, error)
        raise error
