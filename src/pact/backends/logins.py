"""The last 802.1X result of each NetworkManager profile (Q58).

NetworkManager clears the reason as soon as a connection fails, so asking it
afterwards is too late (#29). Its D-Bus signals do carry the reason. The daemon
listens to them with ``LoginWatcher``, which notes each result in ``Logins``,
and the NetworkManager backend's ``status()`` reads it from there. Logins that
NetworkManager starts by itself count too, not only those from ``apply``. A
login that the backend ends itself, because the network refused it, is no
failure to NetworkManager, so the backend notes that one.

Results are kept in memory: after a restart, a profile has none until its next login.
"""

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from pact.backends import utils
from pact.backends.supplicant import SupplicantLog, read_supplicant_log, refusal, refuses_us

log = logging.getLogger(__name__)

_NM = "org.freedesktop.NetworkManager"
_DEVICE = f"{_NM}.Device"
_ACTIVE = f"{_NM}.Connection.Active"
_OBJECT_MANAGER = "org.freedesktop.DBus.ObjectManager"
_PROPERTIES = "org.freedesktop.DBus.Properties"
_NM_ROOT = "/org/freedesktop"  # where NetworkManager's object manager is

# NMDeviceState: from here to "activated", 802.1X is done and only the address is missing.
_IP_CONFIG = 70
_ACTIVATED = 100
_FAILED = 120
# Where a device stays until something happens: unmanaged, unavailable, disconnected, activated or failed.
_AT_REST = {10, 20, 30, _ACTIVATED, _FAILED}

# NMDeviceStateReason values that mean 802.1X failed.
_NO_SECRETS = 7  # refused, no answer, or a stored secret is wrong
_REASONS = {
    8: "802.1X supplicant disconnected",
    9: "802.1X supplicant configuration failed",
    10: "802.1X supplicant failed",
    11: "802.1X supplicant took too long to authenticate",
}


class _Failure:
    """One failed login. Its reason, and whether the network refused it, may be filled in a moment later."""

    def __init__(self, reason: str, refused: bool = False) -> None:
        self.reason = reason
        self.refused = refused


class Logins:
    """The last result by profile UUID. Any thread may use it."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, _Failure] = {}

    def failed(self, uid: str, reason: str, refused: bool = False) -> _Failure:
        failure = _Failure(reason, refused)
        with self._lock:
            self._failures[uid] = failure
        return failure

    def worked(self, uid: str) -> None:
        with self._lock:
            self._failures.pop(uid, None)

    def forget(self, uid: str) -> None:
        """Drop a result that no longer counts, because the profile changed or is gone."""
        self.worked(uid)

    def failure(self, uid: str) -> str | None:
        """Why the last login failed, or ``None`` if it worked or isn't known."""
        with self._lock:
            failure = self._failures.get(uid)
            return failure.reason if failure is not None else None

    def refused(self, uid: str) -> bool:
        """Whether the last login failed because the network refused it (#73)."""
        with self._lock:
            failure = self._failures.get(uid)
            return failure is not None and failure.refused


@dataclass(frozen=True)
class _Attempt:
    uid: str
    since: float  # time.time()
    started: float  # time.monotonic()


def _in_background(work: Callable[[], None]) -> None:
    threading.Thread(target=work, daemon=True).start()


class LoginWatcher:
    """Follows NetworkManager's signals and notes each login's result in ``logins``.

    Everything comes from the signals themselves and in their order. Looking a
    device up after a signal could find its next connection instead.

    ``changed`` is called whenever a device has connected or disconnected,
    looked for Wi-Fi networks, or NetworkManager has started.
    """

    def __init__(
        self,
        logins: Logins,
        supplicant_log: SupplicantLog = read_supplicant_log,
        in_background: Callable[[Callable[[], None]], None] = _in_background,
        changed: Callable[[], None] = lambda: None,
    ) -> None:
        self._changed = changed
        self._logins = logins
        self._supplicant_log = supplicant_log
        self._in_background = in_background
        self._interfaces: dict[str, str] = {}  # device path -> interface name
        self._uuids: dict[str, str] = {}  # active connection path -> profile UUID
        self._attempts: dict[str, _Attempt] = {}  # device path -> what it is connecting with

    # --- listening ---------------------------------------------------------------

    def start(self, connection) -> None:  # type: ignore[no-untyped-def]
        """Listen on ``connection``, a ``Gio.DBusConnection``. NetworkManager may start, stop or restart at any time."""
        from gi.repository import Gio, GLib

        def subscribe(interface: str, signal: str, path: str | None, handler: Callable[..., None]) -> None:
            def receive(_connection, _sender, object_path, _interface, _signal, parameters, *_data):  # type: ignore[no-untyped-def]
                handler(object_path, *parameters.unpack())

            connection.signal_subscribe(_NM, interface, signal, path, None, Gio.DBusSignalFlags.NONE, receive)

        subscribe(_OBJECT_MANAGER, "InterfacesAdded", _NM_ROOT, lambda _path, *args: self.added(*args))
        subscribe(_OBJECT_MANAGER, "InterfacesRemoved", _NM_ROOT, lambda _path, *args: self.removed(*args))
        subscribe(_PROPERTIES, "PropertiesChanged", None, self.properties_changed)
        subscribe(_DEVICE, "StateChanged", None, self.state_changed)

        def received(source, result):  # type: ignore[no-untyped-def]
            try:
                (objects,) = source.call_finish(result).unpack()
            except GLib.Error as error:
                log.error("can't read NetworkManager's connections: %s", error.message)
                return
            self.snapshot(objects)

        def appeared(*_args):  # type: ignore[no-untyped-def]
            self.reset()
            connection.call(
                _NM, _NM_ROOT, _OBJECT_MANAGER, "GetManagedObjects", None, None,
                Gio.DBusCallFlags.NONE, -1, None, received,
            )  # fmt: skip

        Gio.bus_watch_name_on_connection(
            connection, _NM, Gio.BusNameWatcherFlags.NONE, appeared, lambda *_args: self.reset()
        )

    # --- what the signals say ------------------------------------------------------

    def reset(self) -> None:
        """NetworkManager started or stopped: its objects are new. Past results still count."""
        self._interfaces.clear()
        self._uuids.clear()
        self._attempts.clear()

    def snapshot(self, objects: dict[str, dict[str, dict[str, object]]]) -> None:
        """What was there before the first signal, connections already starting included."""
        for path, interfaces in objects.items():
            self.added(path, interfaces)
        for path, interfaces in objects.items():
            active = interfaces.get(_DEVICE, {}).get("ActiveConnection")
            if active is not None:
                # Its start wasn't seen. It can't be older than the timeout.
                self._connecting(path, str(active), age=utils.AUTH_TIMEOUT)
        self._changed()

    def added(self, path: str, interfaces: dict[str, dict[str, object]]) -> None:
        if _DEVICE in interfaces:
            self._interfaces[path] = str(interfaces[_DEVICE].get("Interface", ""))
        if _ACTIVE in interfaces:
            self._uuids[path] = str(interfaces[_ACTIVE].get("Uuid", ""))

    def removed(self, path: str, interfaces: list[str]) -> None:
        if _DEVICE in interfaces:
            self._interfaces.pop(path, None)
            self._attempts.pop(path, None)
        if _ACTIVE in interfaces:
            self._uuids.pop(path, None)

    def properties_changed(self, path: str, interface: str, changed: dict[str, object], _invalidated: object = None) -> None:
        if interface == _DEVICE:
            if "Interface" in changed:
                self._interfaces[path] = str(changed["Interface"])
            if "ActiveConnection" in changed:
                self._connecting(path, str(changed["ActiveConnection"]))
        elif interface == f"{_DEVICE}.Wireless" and "LastScan" in changed:
            self._changed()  # a network may have come into range
        elif interface == _ACTIVE and changed.get("Uuid"):
            self._uuids[path] = str(changed["Uuid"])

    def _connecting(self, device: str, active: str, age: float = 0) -> None:
        uid = self._uuids.get(active)
        if uid:
            self._attempts[device] = _Attempt(uid, time.time() - age, time.monotonic() - age)
        else:
            self._attempts.pop(device, None)

    def state_changed(self, device: str, new: int, _old: int, reason: int) -> None:
        if new in _AT_REST:
            self._changed()
        attempt = self._attempts.get(device)
        if attempt is None:
            return
        if _IP_CONFIG <= new <= _ACTIVATED:
            self._logins.worked(attempt.uid)
        elif new == _FAILED and (reason == _NO_SECRETS or reason in _REASONS):
            interface = self._interfaces.get(device, "")
            failure = self._logins.failed(attempt.uid, _REASONS.get(reason, ""))
            seconds = time.monotonic() - attempt.started

            def explain() -> None:  # reading the journal takes a moment, and signals must not wait
                if reason == _NO_SECRETS:
                    refused = refusal(self._supplicant_log(attempt.since).split("\n"), interface)
                    failure.reason, failure.refused = _explanation(refused, seconds), refuses_us(refused)
                log.warning("802.1X on %s with profile %s failed: %s", interface, attempt.uid, failure.reason)
                if failure.refused:
                    self._changed()  # the daemon may put an older certificate back (#73)

            self._in_background(explain)


def _explanation(refused: str | None, seconds: float) -> str:
    if refused:
        return refused
    for timeout in (utils.AUTH_TIMEOUT, utils.USER_AUTH_TIMEOUT):
        if utils.Checker.is_full_timeout(seconds, timeout):
            return f"no answer within {timeout} seconds"
    return utils.NO_SECRETS
