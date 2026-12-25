"""The last 802.1X result of each NetworkManager profile (Q58).

NetworkManager clears the reason as soon as a connection fails, so asking it
afterwards is too late (#29). Its D-Bus signals do carry the reason. The daemon
listens to them with ``LoginWatcher``, which notes each result in ``Logins``,
and the NetworkManager backend's ``status()`` reads it from there. Logins that
NetworkManager starts by itself count too, not only those from ``apply``. A
login that the backend ends itself, because the network refused it, is no
failure to NetworkManager, so the backend notes that one.

A switch may ask a PC that is connected to log in again. If it refuses that, NetworkManager doesn't notice and
says "connected" for ever (seen on 1.52, #108). Only wpa_supplicant's signal tells, so ``LoginWatcher`` follows
that too.

Results are kept in memory: after a restart, a profile has none until its next login.
"""

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from pardus_connector import utils as root_utils
from pardus_connector.backends import utils
from pardus_connector.backends.supplicant import SupplicantLog, read_supplicant_log, refusal, refuses_us

log = logging.getLogger(__name__)

class _Failure:
    """One failed login. Its reason, and whether the network refused it, may be filled in a moment later."""

    def __init__(self, reason: str, refused: bool = False) -> None:
        self.reason = reason
        self.refused = refused


class Logins:
    """The last result by profile UUID. Any thread may use it.

    ``changed`` is called after each result that is another one than before: a status has it (#117).
    """

    def __init__(self, changed: Callable[[], None] = lambda: None) -> None:
        self._changed = changed
        self._lock = threading.Lock()
        self._failures: dict[str, _Failure] = {}
        self._refused_again: set[str] = set()

    def failed(self, uid: str, reason: str, refused: bool = False) -> _Failure:
        failure = _Failure(reason, refused)
        with self._lock:
            self._failures[uid] = failure
        self._changed()
        return failure

    def explain(self, failure: _Failure, reason: str, refused: bool) -> None:
        """Fill in why a login failed."""
        with self._lock:
            failure.reason, failure.refused = reason, refused
        self._changed()

    def worked(self, uid: str) -> None:
        with self._lock:
            is_news = self._failures.pop(uid, None) is not None or uid in self._refused_again
            self._refused_again.discard(uid)
        if is_news:
            self._changed()

    def asked_again(self, uid: str, refused: bool) -> None:
        """A login of a profile ended that NetworkManager may not know of."""
        with self._lock:
            is_news = refused is not (uid in self._refused_again)
            (self._refused_again.add if refused else self._refused_again.discard)(uid)
        if is_news:
            self._changed()

    def refused_again(self, uid: str) -> bool:
        """Whether the network refused the profile's last login, even if NetworkManager says it is connected."""
        with self._lock:
            return uid in self._refused_again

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

    ``status_changed`` is called whenever the status of a profile may be
    another one (#117), also in the middle of a login: a device has another
    state or connection, a connection was added or deleted, or NetworkManager
    has started or stopped. Looking which profile it is would take nmcli.
    """

    def __init__(
        self,
        logins: Logins,
        supplicant_log: SupplicantLog = read_supplicant_log,
        in_background: Callable[[Callable[[], None]], None] = _in_background,
        changed: Callable[[], None] = lambda: None,
        status_changed: Callable[[], None] = lambda: None,
    ) -> None:
        self._changed = changed
        self._status_changed = status_changed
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

            connection.signal_subscribe(utils.NM, interface, signal, path, None, Gio.DBusSignalFlags.NONE, receive)

        subscribe(utils.DBUS_OBJECT_MANAGER, "InterfacesAdded", utils.NM_ROOT, lambda _path, *args: self.added(*args))
        subscribe(utils.DBUS_OBJECT_MANAGER, "InterfacesRemoved", utils.NM_ROOT, lambda _path, *args: self.removed(*args))
        subscribe(root_utils.DBUS_PROPERTIES, "PropertiesChanged", None, self.properties_changed)
        subscribe(utils.NM_DEVICE, "StateChanged", None, self.state_changed)

        def eap(_connection, _sender, path, _interface, _signal, parameters, *_data):  # type: ignore[no-untyped-def]
            step, result = parameters.unpack()
            if step != utils.EAP_ENDED:
                return

            def named(source, reply):  # type: ignore[no-untyped-def]
                try:
                    (name,) = source.call_finish(reply).unpack()
                except GLib.Error as error:
                    log.debug("the interface of a login is gone: %s", error.message)
                    return
                self.login_ended(name, refused=result == utils.EAP_REFUSED)

            connection.call(
                utils.SUPPLICANT, path, root_utils.DBUS_PROPERTIES, "Get",
                GLib.Variant("(ss)", (utils.SUPPLICANT_INTERFACE, "Ifname")), None,
                Gio.DBusCallFlags.NO_AUTO_START, -1, None, named,
            )  # fmt: skip

        connection.signal_subscribe(
            utils.SUPPLICANT, utils.SUPPLICANT_INTERFACE, "EAP", None, None, Gio.DBusSignalFlags.NONE, eap
        )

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
                utils.NM, utils.NM_ROOT, utils.DBUS_OBJECT_MANAGER, "GetManagedObjects", None, None,
                Gio.DBusCallFlags.NONE, -1, None, received,
            )  # fmt: skip

        Gio.bus_watch_name_on_connection(
            connection, utils.NM, Gio.BusNameWatcherFlags.NONE, appeared, lambda *_args: self.reset()
        )

    # --- what the signals say ------------------------------------------------------

    def reset(self) -> None:
        """NetworkManager started or stopped: its objects are new. Past results still count."""
        self._interfaces.clear()
        self._uuids.clear()
        self._attempts.clear()
        self._status_changed()

    def snapshot(self, objects: dict[str, dict[str, dict[str, object]]]) -> None:
        """What was there before the first signal, connections already starting included."""
        for path, interfaces in objects.items():
            self.added(path, interfaces)
        for path, interfaces in objects.items():
            active = interfaces.get(utils.NM_DEVICE, {}).get("ActiveConnection")
            if active is not None:
                # Its start wasn't seen. It can't be older than the timeout.
                self._connecting(path, str(active), age=utils.AUTH_TIMEOUT)
        self._changed()
        self._status_changed()

    def added(self, path: str, interfaces: dict[str, dict[str, object]]) -> None:
        if utils.NM_DEVICE in interfaces:
            self._interfaces[path] = str(interfaces[utils.NM_DEVICE].get("Interface", ""))
        if utils.NM_ACTIVE in interfaces:
            self._uuids[path] = str(interfaces[utils.NM_ACTIVE].get("Uuid", ""))
        if utils.NM_CONNECTION in interfaces:
            self._status_changed()

    def removed(self, path: str, interfaces: list[str]) -> None:
        if utils.NM_DEVICE in interfaces:
            self._interfaces.pop(path, None)
            self._attempts.pop(path, None)
        if utils.NM_DEVICE in interfaces or utils.NM_CONNECTION in interfaces:
            self._status_changed()
        if utils.NM_ACTIVE in interfaces:
            self._uuids.pop(path, None)

    def properties_changed(self, path: str, interface: str, changed: dict[str, object], _invalidated: object = None) -> None:
        if interface == utils.NM_DEVICE:
            if "Interface" in changed:
                self._interfaces[path] = str(changed["Interface"])
            if "ActiveConnection" in changed:
                self._connecting(path, str(changed["ActiveConnection"]))
                self._status_changed()
        elif interface == f"{utils.NM_DEVICE}.Wireless" and "LastScan" in changed:
            self._changed()  # a network may have come into range
        elif interface == utils.NM_ACTIVE and changed.get("Uuid"):
            self._uuids[path] = str(changed["Uuid"])

    def login_ended(self, interface: str, refused: bool) -> None:
        """wpa_supplicant's word on a login, which NetworkManager may not have started."""
        for device, attempt in self._attempts.items():
            if self._interfaces.get(device) == interface:
                self._logins.asked_again(attempt.uid, refused)
                if refused:
                    self._changed()

    def _connecting(self, device: str, active: str, age: float = 0) -> None:
        uid = self._uuids.get(active)
        if uid:
            self._attempts[device] = _Attempt(uid, time.time() - age, time.monotonic() - age)
        else:
            self._attempts.pop(device, None)

    def state_changed(self, device: str, new: int, old: int, reason: int) -> None:
        if new in utils.DEVICE_AT_REST:
            self._changed()
        if max(new, old) > utils.DEVICE_UNMANAGED:  # otherwise a new device that NetworkManager leaves alone
            self._status_changed()
        attempt = self._attempts.get(device)
        if attempt is None:
            return
        if utils.DEVICE_IP_CONFIG <= new <= utils.DEVICE_ACTIVATED:
            self._logins.worked(attempt.uid)
        elif new == utils.DEVICE_FAILED and (reason == utils.REASON_NO_SECRETS or reason in utils.REASON_TEXTS):
            interface = self._interfaces.get(device, "")
            failure = self._logins.failed(attempt.uid, utils.REASON_TEXTS.get(reason, ""))
            seconds, ended = time.monotonic() - attempt.started, time.time()

            def explain() -> None:  # reading the journal takes a moment, and signals must not wait
                if reason == utils.REASON_NO_SECRETS:
                    # Only until it ended: NetworkManager may be at the next login already.
                    refused = refusal(self._supplicant_log(attempt.since, ended).split("\n"), interface, ended=True)
                    self._logins.explain(failure, _explanation(refused, seconds), refuses_us(refused))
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
