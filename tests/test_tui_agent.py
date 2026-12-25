"""polkit's questions in the terminal view (#119), with a fake polkit on a private bus, and a fake of its helper."""

import logging
import os
import pwd
import queue
import threading
import time
from types import SimpleNamespace

import pytest
from private_bus import address, connect, own  # noqa: F401 - two are fixtures

gi = pytest.importorskip("gi")
try:
    gi.require_version("PolkitAgent", "1.0")
except ValueError:
    pytest.skip("needs gir1.2-polkit-1.0", allow_module_level=True)

from gi.repository import Gio, GLib  # noqa: E402

from pardus_connector.tui import agent as tui_agent  # noqa: E402
from pardus_connector.tui import utils  # noqa: E402
from pardus_connector.tui.agent import Agent  # noqa: E402
from pardus_connector.tui.listening import Listening  # noqa: E402

ME = pwd.getpwuid(os.getuid()).pw_name
PASSWORD = "s3cret-pass"
AGENT_INTERFACE = "org.freedesktop.PolicyKit1.AuthenticationAgent"
AUTHORITY = """<node><interface name="org.freedesktop.PolicyKit1.Authority">
  <method name="RegisterAuthenticationAgentWithOptions">
    <arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/>
  </method>
</interface></node>"""


def until(condition, seconds=10):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.002)


class FakeSession:
    """polkit's helper, which checks passwords. It ends each session, also one that is given up."""

    made = []

    def __init__(self, identity, cookie):
        self.user, self.cookie, self.handlers, self.answers, self.cancelled = identity.get_name(), cookie, {}, [], False
        self.thread = threading.current_thread()
        self.made.append(self)

    @classmethod
    def new(cls, identity, cookie):
        return cls(identity, cookie)

    def connect(self, signal, handler):
        self.handlers[signal] = handler

    def initiate(self):
        self.handlers["show-info"](self, "Hello")
        self.handlers["request"](self, "Password: ", False)

    def response(self, text):
        self.answers.append(text)
        self.handlers["completed"](self, text == PASSWORD)

    def cancel(self):
        self.cancelled = True
        self.handlers["completed"](self, False)


class View:
    """What shows the question. It keeps what it was told."""

    def __init__(self):
        self.told = queue.Queue()

    def __getattr__(self, name):
        return lambda *given: self.told.put((name, *given))

    def expect(self, *told):
        assert self.told.get(timeout=10) == told

    def expect_prompt(self):
        self.expect("show_text", "Hello")
        self.expect("show_prompt", "Password: ", True)

    def expect_nothing(self):
        time.sleep(0.05)
        assert self.told.empty()


@pytest.fixture
def listening():
    threads = []

    def new():
        threads.append(Listening())
        threads[-1].start()
        return threads[-1]

    yield new
    for each in threads:
        each.stop()


@pytest.fixture
def polkit(connect, listening, monkeypatch):  # noqa: F811
    """polkit's side: which agents it knows, and how it asks them."""
    monkeypatch.setattr(FakeSession, "made", [])
    monkeypatch.setattr(tui_agent, "PolkitAgent", SimpleNamespace(Session=FakeSession))
    side = SimpleNamespace(registered=[], refuses=False, connection=connect(), thread=listening())

    def called(_connection, sender, _path, _interface, _method, parameters, invocation):
        if side.refuses:
            invocation.return_dbus_error("org.freedesktop.PolicyKit1.Error.Failed", "no session")
            return
        side.registered.append((sender, *parameters.unpack()))
        invocation.return_value(None)

    interface = Gio.DBusNodeInfo.new_for_xml(AUTHORITY).interfaces[0]
    ready = threading.Event()
    side.thread.call(lambda: (side.connection.register_object(utils.POLKIT_PATH, interface, called, None, None), ready.set()))
    assert ready.wait(10)

    def call(method, arguments):
        """Call the agent, which answers once somebody did. The answer goes into a queue."""
        answers = queue.Queue()

        def answered(connection, result):
            try:
                answers.put(connection.call_finish(result).unpack())
            except GLib.Error as error:
                answers.put(Gio.DBusError.get_remote_error(error))

        side.thread.call(
            lambda: side.connection.call(
                side.registered[-1][0], side.registered[-1][3], AGENT_INTERFACE, method, arguments, None, Gio.DBusCallFlags.NONE, -1, None, answered
            )
        )
        return answers

    def ask(users, cookie="cookie-1"):
        identities = [("unix-user", {"uid": GLib.Variant("u", pwd.getpwnam(user).pw_uid if isinstance(user, str) else user)}) for user in users]
        identities.append(("unix-group", {"gid": GLib.Variant("u", 0)}))
        return call("BeginAuthentication", GLib.Variant("(sssa{ss}sa(sa{sv}))", ("the.action", "May it?", "", {}, cookie, identities)))

    side.ask, side.cancel = ask, lambda cookie: call("CancelAuthentication", GLib.Variant("(s)", (cookie,)))
    return side


@pytest.fixture
def agent(connect, listening, polkit):  # noqa: F811
    """The program's side: ``requests`` gets each question."""
    program = SimpleNamespace(requests=queue.Queue(), thread=listening())
    program.start = lambda: program.thread.call(
        Agent(program.thread, lambda take, what: take(what), program.requests.put, "tr", connect()).start
    )
    return program


@pytest.fixture
def ready(agent, polkit):
    """Both know each other."""
    own(polkit.connection, utils.POLKIT_NAME)
    agent.start()
    until(lambda: polkit.registered)
    return agent


def test_it_only_asks_for_this_program_and_lets_a_desktop_go_first(ready, polkit):
    (_sender, (kind, subject), language, path, options), = polkit.registered
    assert (kind, subject["pid"], subject["uid"]) == ("unix-process", os.getpid(), os.getuid())
    assert (language, path, options) == ("tr", utils.AGENT_PATH, {"fallback": True})


def test_polkit_was_started_again(ready, polkit):
    release = GLib.Variant("(s)", (utils.POLKIT_NAME,))
    bus = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")
    polkit.connection.call_sync(*bus, "ReleaseName", release, None, Gio.DBusCallFlags.NONE, -1, None)
    own(polkit.connection, utils.POLKIT_NAME)
    until(lambda: len(polkit.registered) == 2)


def test_polkit_does_not_want_it(agent, polkit, caplog):
    polkit.refuses = True
    own(polkit.connection, utils.POLKIT_NAME)
    with caplog.at_level(logging.WARNING):
        agent.start()
        until(lambda: "can't ask for a password" in caplog.text)


def test_the_right_password_after_a_wrong_one(ready, polkit):
    answer, view = polkit.ask(["root", ME]), View()
    request = ready.requests.get(timeout=10)
    assert (request.message, request.users) == ("May it?", [ME, "root"])  # one's own first
    request.begin(ME, view)
    view.expect_prompt()
    request.answer("wrong")
    view.expect("show_wrong")
    view.expect_prompt()
    assert answer.empty()
    request.answer(PASSWORD)
    view.expect("close")
    assert answer.get(timeout=10) == ()
    assert [(each.user, each.cookie, each.answers) for each in FakeSession.made] == [(ME, "cookie-1", ["wrong"]), (ME, "cookie-1", [PASSWORD])]
    assert all(each.thread is not threading.current_thread() for each in FakeSession.made)


def test_three_wrong_passwords(ready, polkit):
    """polkit then refuses, as its helper never told it about a right one."""
    answer, view = polkit.ask([ME]), View()
    request = ready.requests.get(timeout=10)
    request.begin(ME, view)
    for _ in range(2):
        view.expect_prompt()
        request.answer("wrong")
        view.expect("show_wrong")
    view.expect_prompt()
    request.answer("wrong")
    view.expect("close")
    assert answer.get(timeout=10) == () and len(FakeSession.made) == 3


def test_nobody_answers(ready, polkit):
    answer, view = polkit.ask([ME]), View()
    request = ready.requests.get(timeout=10)
    request.begin(ME, view)
    view.expect_prompt()
    request.cancel()
    view.expect("close")
    assert answer.get(timeout=10) == utils.CANCELLED_ERROR and FakeSession.made[0].cancelled
    request.answer(PASSWORD)  # too late
    view.expect_nothing()
    assert FakeSession.made[0].answers == []


def test_another_administrator_starts_afresh(ready, polkit):
    """Choosing one isn't a wrong password, and what comes of the first no longer matters."""
    answer, view = polkit.ask([ME, "root"]), View()
    request = ready.requests.get(timeout=10)
    for user in (ME, "root", ME, "root"):
        request.begin(user, view)
        view.expect_prompt()
    assert [each.cancelled for each in FakeSession.made] == [True, True, True, False]
    request.answer("wrong")
    view.expect("show_wrong")
    view.expect_prompt()
    request.answer(PASSWORD)
    view.expect("close")
    assert answer.get(timeout=10) == ()


def test_polkit_gives_up(ready, polkit):
    """Such as when the program that waited for it is gone."""
    answer, view = polkit.ask([ME]), View()
    request = ready.requests.get(timeout=10)
    request.begin(ME, view)
    view.expect_prompt()
    assert polkit.cancel("cookie-1").get(timeout=10) == ()
    view.expect("close")
    assert answer.get(timeout=10) == utils.CANCELLED_ERROR
    assert polkit.cancel("unknown").get(timeout=10) == ()


def test_polkit_gives_up_before_the_question_is_shown(ready, polkit):
    polkit.ask([ME])
    request, view = ready.requests.get(timeout=10), View()
    assert polkit.cancel("cookie-1").get(timeout=10) == ()
    request.begin(ME, view)
    view.expect("close")
    assert FakeSession.made == []


def test_nobody_can_be_asked(ready, polkit):
    """No administrator has an account here, only a group."""
    missing = next(uid for uid in range(60000, 65000) if uid not in {each.pw_uid for each in pwd.getpwall()})
    assert polkit.ask([missing]).get(timeout=10) == utils.CANCELLED_ERROR and ready.requests.empty()


def test_two_questions(ready, polkit):
    """Each has its own answer."""
    first, second, one, two = polkit.ask([ME], "a"), polkit.ask([ME], "b"), View(), View()
    requests = {each.cookie: each for each in (ready.requests.get(timeout=10), ready.requests.get(timeout=10))}
    requests["a"].begin(ME, one)
    requests["b"].begin(ME, two)
    one.expect_prompt()
    two.expect_prompt()
    requests["b"].answer(PASSWORD)
    two.expect("close")
    assert second.get(timeout=10) == () and first.empty()
    requests["a"].cancel()
    assert first.get(timeout=10) == utils.CANCELLED_ERROR
