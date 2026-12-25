"""polkit's questions for a password, inside the view.

On a desktop, polkit's own window asks. In a text console and over SSH nobody
would. The CLI starts polkit's terminal agent there, which writes to the
terminal itself and would do so across the full-screen view. So this program
is an agent itself, only for what it asks the daemon: polkit calls it over
D-Bus, the view shows the question, and polkit's own library, which runs
polkit's helper with root's rights, checks the answer. A desktop's agent goes
first, because this one registers as a fallback.

polkit's D-Bus rules let only polkit's own account call an agent, so it doesn't check who
calls.
"""

import logging
import os
import pwd
from collections.abc import Callable, Sequence
from typing import Any, Protocol

import gi

gi.require_version("Polkit", "1.0")
gi.require_version("PolkitAgent", "1.0")

from gi.repository import Gio, GLib, Polkit, PolkitAgent  # noqa: E402

from pardus_connector.frontends.work import HandOver  # noqa: E402
from pardus_connector.tui import utils  # noqa: E402
from pardus_connector.tui.listening import Listening  # noqa: E402

log = logging.getLogger(__name__)


class RequestView(Protocol):
    """What shows one of polkit's questions."""

    def show_prompt(self, text: str, secret: bool) -> None:
        """Ask for this, such as ``Password:``."""

    def show_text(self, text: str) -> None: ...

    def show_wrong(self) -> None:
        """Say that it wasn't right. The next prompt follows."""

    def close(self) -> None:
        """It is over, whatever came of it."""


class Request:
    """One of polkit's questions: ``message`` says what for, and ``users`` whose password will do.

    The view can call these methods in its own thread, and is called in it.
    """

    def __init__(
        self, listening: Listening, hand_over: HandOver, invocation: Gio.DBusMethodInvocation, message: str, cookie: str, users: Sequence[str]
    ) -> None:  # fmt: skip
        self.message, self.cookie, self.users = message, cookie, users
        self._listening, self._hand_over = listening, hand_over
        self._invocation: Gio.DBusMethodInvocation | None = invocation  # polkit waits for its answer
        self._view: RequestView | None = None
        self._session: Any = None

    @property
    def is_open(self) -> bool:
        return self._invocation is not None

    # --- for the view --------------------------------------------------------------------------------

    def begin(self, user: str, view: RequestView) -> None:
        """Ask ``user``. Calling it again with another one starts afresh."""
        self._view = view
        self._listening.call(self._begin, user, 1)

    def answer(self, text: str) -> None:
        self._listening.call(self._answer, text)

    def cancel(self) -> None:
        """Nobody answers."""
        self._listening.call(self.end, False)

    # --- in the thread that listens -------------------------------------------------------------------

    def _begin(self, user: str, attempt: int) -> None:
        if self._invocation is None:  # polkit gave up before the view was there
            self._tell(None, "close")
            return
        self._drop_session()
        session = self._session = PolkitAgent.Session.new(Polkit.UnixUser.new_for_name(user), self.cookie)
        session.connect("request", lambda session, text, echo: self._tell(session, "show_prompt", text, not echo))
        session.connect("show-info", lambda session, text: self._tell(session, "show_text", text))
        session.connect("show-error", lambda session, text: self._tell(session, "show_text", text))
        session.connect("completed", lambda session, gained: self._completed(session, user, attempt, gained))
        session.initiate()

    def _answer(self, text: str) -> None:
        if self._session is not None:
            self._session.response(text)

    def _completed(self, session: Any, user: str, attempt: int, gained: bool) -> None:
        if session is not self._session:  # one that was given up
            return
        self._session = None
        if gained or attempt >= utils.ATTEMPTS:
            self.end(True)
        else:
            self._tell(None, "show_wrong")
            self._begin(user, attempt + 1)

    def _tell(self, session: Any, what: str, *arguments: object) -> None:
        if session is self._session and self._view is not None:
            view = self._view
            self._hand_over(lambda given: getattr(view, what)(*given), arguments)

    def _drop_session(self) -> None:
        session, self._session = self._session, None
        if session is not None:
            session.cancel()

    def end(self, answered: bool) -> None:
        """Let polkit go on. It knows from its helper whether the password was right."""
        invocation, self._invocation = self._invocation, None
        self._drop_session()
        if invocation is None:
            return
        self._tell(None, "close")
        if answered:
            invocation.return_value(None)
        else:
            invocation.return_dbus_error(utils.CANCELLED_ERROR, "nobody answered")


class Agent:
    """Hears polkit's questions, and gives each to ``ask`` in the view's thread. ``connection`` is the system bus."""

    def __init__(
        self, listening: Listening, hand_over: HandOver, ask: Callable[[Request], None], language: str, connection: Gio.DBusConnection
    ) -> None:  # fmt: skip
        self._listening, self._hand_over, self._ask, self._language = listening, hand_over, ask, language
        self._connection = connection
        self._requests: dict[str, Request] = {}

    def start(self) -> None:
        """Offer to ask. This has to be called in the thread that listens, and again whenever polkit was started again: it does so itself."""
        interface = Gio.DBusNodeInfo.new_for_xml(utils.AGENT_INTERFACE).interfaces[0]
        self._connection.register_object(utils.AGENT_PATH, interface, self._called, None, None)
        Gio.bus_watch_name_on_connection(
            self._connection, utils.POLKIT_NAME, Gio.BusNameWatcherFlags.AUTO_START, lambda *_: self._register(), None
        )  # fmt: skip

    def _register(self) -> None:
        """Without it, polkit refuses what needs a password, and the view says so."""
        process = {"pid": GLib.Variant("u", os.getpid()), "start-time": GLib.Variant("t", 0), "uid": GLib.Variant("i", os.getuid())}
        arguments = (("unix-process", process), self._language, utils.AGENT_PATH, {"fallback": GLib.Variant("b", True)})
        try:
            self._connection.call_sync(
                utils.POLKIT_NAME, utils.POLKIT_PATH, utils.POLKIT_INTERFACE, "RegisterAuthenticationAgentWithOptions",
                GLib.Variant("((sa{sv})ssa{sv})", arguments), None, Gio.DBusCallFlags.NONE, utils.POLKIT_TIMEOUT * 1000, None,
            )  # fmt: skip
        except GLib.Error as error:
            log.warning("polkit can't ask for a password here: %s", error.message)

    def _called(
        self, _connection: object, _sender: str, _path: str, _interface: str, method: str, parameters: GLib.Variant,
        invocation: Gio.DBusMethodInvocation,
    ) -> None:  # fmt: skip
        if method == "CancelAuthentication":
            (cookie,) = parameters.unpack()
            request = self._requests.pop(cookie, None)
            if request is not None:
                request.end(False)
            invocation.return_value(None)
            return
        _action, message, _icon, _details, cookie, identities = parameters.unpack()
        users = _names(identities)
        if not users:
            invocation.return_dbus_error(utils.CANCELLED_ERROR, "there is nobody to ask")
            return
        self._requests = {cookie: request for cookie, request in self._requests.items() if request.is_open}
        self._requests[cookie] = request = Request(self._listening, self._hand_over, invocation, message, cookie, users)
        self._hand_over(self._ask, request)


def _names(identities: Sequence[tuple[str, dict[str, object]]]) -> list[str]:
    """The accounts whose password will do. Whoever uses the program comes first if theirs does."""
    found = []
    for kind, details in identities:
        if kind == "unix-user":
            try:
                found.append((details["uid"] != os.getuid(), pwd.getpwuid(int(str(details["uid"]))).pw_name))
            except KeyError:  # there is no such account any more
                pass
    return [name for _others, name in sorted(found, key=lambda each: each[0])]
