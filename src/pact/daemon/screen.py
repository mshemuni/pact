"""Who is at the PC's own screen, from systemd's login service, logind (#41, Q57)."""

import logging
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass

log = logging.getLogger(__name__)

_LOGIND = "org.freedesktop.login1"
_MANAGER = ("/org/freedesktop/login1", "org.freedesktop.login1.Manager")
_SESSION = "org.freedesktop.login1.Session"
_PROPERTIES = "org.freedesktop.DBus.Properties"

# The PC's own screen and keyboard. Other seats have their own, but not their own network.
_SEAT = "seat0"
# Sessions of people. Others are the login screen, screen lockers and background services.
_CLASSES = {"user", "user-early", "user-light", "user-early-light"}


@dataclass(frozen=True)
class Session:
    """One of logind's sessions."""

    id: str
    uid: int
    kind: str = "user"  # logind's class
    seat: str = _SEAT  # empty for a login over the network
    remote: bool = False
    active: bool = False  # in the foreground of its seat
    state: str = "online"  # "closing" when the user has logged out but some program of theirs still runs
    since: int = 0


@dataclass(frozen=True)
class Person:
    """Whoever the network should be used as. Each login is another ``session``."""

    uid: int
    session: str


def person_at(sessions: Iterable[Session], before: Person | None, first: bool = False) -> tuple[Person | None, bool]:
    """Who is at the screen, and whether they are really in the foreground.

    While the login screen or an empty console is shown, the person who was
    there before still counts as long as they are logged in: some desktops lock
    the screen that way. When the daemon has just started, nobody was there
    before, and the latest login counts.
    """
    people = [
        s for s in sessions if s.seat == _SEAT and s.kind in _CLASSES and not s.remote and s.state != "closing"
    ]
    for s in people:
        if s.active:
            return Person(s.uid, s.id), True
    for s in people:
        if before is not None and s.id == before.session:
            return before, False
    if first and people:
        latest = max(people, key=lambda s: s.since)
        return Person(latest.uid, latest.id), False
    return None, False


class Screen:
    """Asks logind who is at the screen, and calls ``changed`` when that may be someone else.

    ``sessions`` lists the sessions; tests pass a fake. Any thread may ask.
    """

    def __init__(self, sessions: Callable[[], Iterable[Session]]) -> None:
        self._sessions = sessions
        self._lock = threading.Lock()
        self._before: Person | None = None
        self._first = True
        self.in_front = True  # False while whoever was there before still counts

    def person(self) -> Person | None:
        with self._lock:
            try:
                sessions = list(self._sessions())
            except OSError as error:
                log.error("can't ask who is logged in: %s", error)
                return self._before
            person, in_front = person_at(sessions, self._before, self._first)
            if person != self._before:
                log.info("at the screen now: %s", f"user ID {person.uid}" if person is not None else "nobody")
            self._before, self._first, self.in_front = person, False, in_front or person is None
            return person


class Logind:
    """logind's sessions, over D-Bus. ``connection`` is a ``Gio.DBusConnection``."""

    def __init__(self, connection) -> None:  # type: ignore[no-untyped-def]
        self._connection = connection

    def start(self, changed: Callable[[], None]) -> None:
        """Call ``changed`` when a session starts, ends, or moves to the foreground or away from it."""
        from gi.repository import Gio

        def receive(_connection, _sender, _path, _interface, _signal, _parameters, *_data):  # type: ignore[no-untyped-def]
            changed()

        for interface, signal in ((_MANAGER[1], "SessionNew"), (_MANAGER[1], "SessionRemoved"), (_PROPERTIES, "PropertiesChanged")):  # fmt: skip
            self._connection.signal_subscribe(
                _LOGIND, interface, signal, None, None, Gio.DBusSignalFlags.NONE, receive
            )

    def sessions(self) -> list[Session]:
        """Raises ``OSError`` if logind doesn't answer."""
        from gi.repository import GLib

        found = []
        try:
            (listed,) = self._call(*_MANAGER, "ListSessions")
        except GLib.Error as error:
            raise OSError(error.message) from None
        for name, _uid, _user, _seat, path in listed:
            try:
                (values,) = self._call(path, _PROPERTIES, "GetAll", GLib.Variant("(s)", (_SESSION,)))
            except GLib.Error:
                continue  # it ended meanwhile
            found.append(
                Session(
                    id=name,
                    uid=values["User"][0],
                    kind=values["Class"],
                    seat=values["Seat"][0],
                    remote=values["Remote"],
                    active=values["Active"],
                    state=values["State"],
                    since=values["Timestamp"],
                )
            )
        return found

    def _call(self, path: str, interface: str, method: str, arguments=None):  # type: ignore[no-untyped-def]
        from gi.repository import Gio

        return self._connection.call_sync(
            _LOGIND, path, interface, method, arguments, None, Gio.DBusCallFlags.NONE, -1, None
        ).unpack()
