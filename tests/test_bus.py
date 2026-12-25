"""Tests for the daemon and its client on a private bus (#37). They need PyGObject, as Pardus 25 has it."""

import gc
import io
import logging
import os
import pwd
import shutil
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fakes import Dummy, FakeBackend, MachineOnly

from pardus_connector import login_hook, utils
from pardus_connector.backends import Network, State, Status, Target, TargetKind
from pardus_connector.backends.logins import Logins, LoginWatcher
from pardus_connector.client import Client
from pardus_connector.connectors import FieldKind, Problem, Scope
from pardus_connector.connectors.none import NoAuth
from pardus_connector.daemon import utils as daemon_utils
from pardus_connector.daemon.access import Access, Caller, Right
from pardus_connector.daemon.screen import Logind, Screen, Session
from pardus_connector.daemon.service import Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.daemon.wire import CertificateInfo, CertificateTask
from pardus_connector.enrollment.utils import Outcome, Trouble
from pardus_connector.errors import (
    AccessDenied,
    AuthenticationFailed,
    InternalError,
    InvalidProfile,
    NoCertificateRequest,
    NoDomainController,
    NoTicket,
    ProfileNotFound,
    ServiceUnavailable,
    TooManyRequests,
)
from pardus_connector.presets import Defaults
from pardus_connector.profiles import Profile, Profiles

gi = pytest.importorskip("gi")
if shutil.which("dbus-daemon") is None:
    pytest.skip("needs dbus-daemon", allow_module_level=True)

from gi.repository import Gio, GLib  # noqa: E402

from pardus_connector.daemon.bus import Pacer, Polkit, Server  # noqa: E402

PASSWORD = "s3cret-pass"
ME = pwd.getpwuid(os.getuid()).pw_name
NM = "org.freedesktop.NetworkManager"

CONFIG = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <listen>unix:dir={directory}</listen>
  <policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>
"""


@pytest.fixture(scope="module")
def address(tmp_path_factory):
    directory = tmp_path_factory.mktemp("bus")
    config = directory / "bus.conf"
    config.write_text(CONFIG.format(directory=directory))
    command = ["dbus-daemon", f"--config-file={config}", "--nofork", "--nopidfile", "--print-address=1"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        yield process.stdout.readline().strip()
        process.terminate()


@pytest.fixture(scope="module", autouse=True)
def main_loop():
    loop = GLib.MainLoop()
    thread = threading.Thread(target=loop.run)
    thread.start()
    yield
    loop.quit()
    thread.join()


@pytest.fixture
def connect(address):
    connections = []

    def new(hold=True):
        flags = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
        connection = Gio.DBusConnection.new_for_address_sync(address, flags, None, None)
        if hold:
            connections.append(connection)
        return connection

    yield new
    for connection in connections:
        connection.close_sync(None)


def own(connection, name):
    answer = connection.call_sync(
        "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
        GLib.Variant("(su)", (name, 4)), None, Gio.DBusCallFlags.NONE, -1, None,
    )  # fmt: skip
    assert answer.unpack() == (1,)


def wait_for(condition):
    end = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.005)


@pytest.fixture(autouse=True)
def directories(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "PROFILE_DIR", tmp_path / "etc" / "profiles")
    monkeypatch.setattr(utils, "FILES_DIR", tmp_path / "lib" / "files")
    monkeypatch.setattr(utils, "RUNTIME_DIR", tmp_path / "run")
    monkeypatch.setattr(utils, "USER_TASKS_DIR", tmp_path / "run-users")
    monkeypatch.setattr(utils, "CERTIFICATES_DIR", tmp_path / "lib" / "certificates")
    monkeypatch.setattr(utils, "BACKUP_DIR", tmp_path / "backups")
    monkeypatch.setattr(utils, "SETTINGS_FILE", tmp_path / "etc" / "pardus-connector.ini")
    (tmp_path / "etc").mkdir(mode=0o755)  # as the package has it: group-writable, the settings file would be refused


@pytest.fixture
def backend():
    return FakeBackend()


@pytest.fixture
def allowed():
    return {Right.OWN}


@pytest.fixture
def callers():
    return []


@pytest.fixture
def sessions():
    """Who is logged in. I am at the screen."""
    return [Session("1", os.getuid(), active=True)]


@pytest.fixture
def daemon(connect, backend, allowed, callers, sessions, monkeypatch):
    monkeypatch.setattr(daemon_utils, "CHANGED_PAUSE", 0.05)  # so that the tests don't wait long

    def authorize(caller, right):
        callers.append(caller)
        return right in allowed

    connection = connect()
    profiles, server = Profiles(backend, {"dummy": Dummy, "machine-only": MachineOnly, "none": NoAuth}), Server(connection)
    switcher = Switcher(profiles, backend, Screen(lambda: sessions), server.announce)
    profiles.connects = switcher.connects
    service = Service(profiles, Access(authorize), switcher, announce=server.announce_change)
    server.start(service)
    own(connection, daemon_utils.BUS_NAME)
    return SimpleNamespace(connection=connection, service=service, server=server)


@pytest.fixture
def client(daemon, connect):
    return Client(connect())


def make(name="office", target=Target.wired("eno1"), scope=Scope.USER, user=ME, **settings):
    values = {"identity": "alice@example.org", "password": PASSWORD, "check_server": False}
    return Profile(name=name, target=target, scope=scope, user=user, connector="dummy", settings=values | settings)


@pytest.fixture
def ca_cert(tmp_path):
    path = tmp_path / "My CA.pem"
    path.write_bytes(b"a certificate")
    return path


# --- the service -----------------------------------------------------------------------------


def test_connectors(client):
    connectors = {info.name: info for info in client.connectors()}
    assert list(connectors) == ["dummy", "machine-only", "none"]
    assert connectors["dummy"].fields == Dummy.fields
    assert connectors["machine-only"].scopes == {Scope.MACHINE}
    assert connectors["none"].fields == ()


def test_a_profile_from_beginning_to_end(client, backend, ca_cert, callers):
    assert client.profiles() == []
    assert client.check(make(ca_cert=ca_cert)) == []
    assert client.save(make(ca_cert=ca_cert, retries=3)) is True

    profile = client.read("office")
    copy = Path(profile.settings["ca_cert"])
    assert copy.read_bytes() == b"a certificate"
    assert copy.is_relative_to(utils.FILES_DIR)
    assert profile.settings == {"identity": "alice@example.org", "check_server": False, "retries": 3, "ca_cert": str(copy)}

    assert client.save(profile) is False  # as read: nothing changes, and the password stays
    (info,) = client.profiles()
    assert (info.name, info.own, info.broken, info.user) == ("office", True, False, ME)
    assert info.status == client.status("office") == Status(State.CONNECTED)
    assert client.apply("office") is False
    assert client.delete("office") is True
    assert backend.profiles == {}
    assert {caller.uid for caller in callers} == {os.getuid()}


def test_a_refusal_and_what_to_do_about_it_arrive(client, backend, monkeypatch):
    """#81: the client tells a refusal from no answer, and gets the connector's text for it."""
    monkeypatch.setattr(Dummy, "after_refusal", "Give {profile} a new password.")
    client.save(make())
    refused = Status(State.FAILED, "rejected", refused=True)
    backend.status = lambda target, owner: refused
    assert client.status("office") == refused
    assert client.profiles()[0].status == refused
    (dummy,) = [info for info in client.connectors() if info.name == "dummy"]
    assert dummy.after_refusal == "Give {profile} a new password."


def test_errors_arrive_as_they_were_raised(client, backend):
    with pytest.raises(ProfileNotFound) as caught:
        client.read("nope")
    assert caught.value.values == {"name": "nope"}
    with pytest.raises(AccessDenied):
        client.save(make(scope=Scope.MACHINE, user=None))
    with pytest.raises(InvalidProfile) as caught:
        client.save(make(identity="", retries="many"))
    assert [(p.field, p.message()) for p in caught.value.problems] == [("identity", "required"), ("retries", "must be a number")]
    backend.fail = True
    with pytest.raises(AuthenticationFailed) as caught:
        client.save(make())
    assert caught.value.values == {"interface": "eno1", "reason": "rejected"}
    assert caught.value.message("en") == "802.1X authentication failed on eno1: rejected"


def test_an_unexpected_error_is_logged_in_full_and_the_client_gets_no_details(client, backend, caplog):
    def status(target, owner):
        raise RuntimeError("something private")

    client.save(make())
    backend.status = status
    with pytest.raises(InternalError) as caught:
        client.status("office")
    assert "private" not in str(caught.value) + repr(caught.value.values)
    assert "RuntimeError: something private" in caplog.text


def test_no_secret_in_any_answer_error_or_log(client, daemon, backend, caplog):
    """Everything the daemon sends is looked at, whatever the client makes of it."""
    caplog.set_level(logging.DEBUG)
    sent = []

    def keep(_connection, message, incoming):
        if not incoming:
            sent.append(message.print_(0))
        return message

    daemon.connection.add_filter(keep)
    client.save(make())
    client.read("office"), client.profiles(), client.status("office"), client.check(make(retries="many"))
    backend.fail = True
    for profile in (make(identity="x"), make(password=PASSWORD + "\n"), make(extra=PASSWORD)):
        with pytest.raises((AuthenticationFailed, InvalidProfile)):
            client.save(profile)
    assert len(sent) >= 8
    assert "rejected" in "".join(sent)
    assert PASSWORD not in "".join(sent) + caplog.text


def test_connecting_and_a_failed_login_that_every_client_hears_of(client, connect, daemon, backend, sessions):
    heard = []
    listener = Client(connect())
    stop = listener.on_login_failed(lambda *args: heard.append(args))
    listener.profiles()  # by now the bus knows that it listens
    assert client.save(make()) is True
    assert client.connect("office") is True

    backend.fail = True
    sessions[0] = Session("2", os.getuid(), active=True)  # logged in again
    backend.in_use.clear()
    daemon.service.settle()
    wait_for(lambda: heard)
    ((name, error, machine_connected),) = heard
    assert (name, machine_connected) == ("office", False)
    assert isinstance(error, AuthenticationFailed)
    assert error.values == {"interface": "eno1", "reason": "rejected"}

    stop()
    with pytest.raises(AuthenticationFailed):
        client.connect("office")
    backend.away.add(Target.wired("eno1"))
    assert client.connect("office") is False
    sessions.clear()
    with pytest.raises(AccessDenied):
        client.connect("office")
    assert len(heard) == 1


def test_listening_goes_on_without_the_client_object(daemon, connect):
    """GLib closes a connection that nobody holds, and then nothing would be heard, without any error."""
    heard, error = [], AuthenticationFailed(interface="eno1", reason="rejected")
    client = Client(connect(hold=False))
    client.on_login_failed(lambda *args: heard.append(args))
    client.profiles()  # by now the bus knows that it listens
    del client
    gc.collect()
    daemon.server.announce("office", error, True)
    wait_for(lambda: heard)
    assert heard[0][0] == "office"


def test_listening_can_be_stopped_twice(client):
    stop = client.on_login_failed(print)
    stop()
    stop()


# --- what an administrator set (#128) -----------------------------------------------------------------


def write_settings(text):
    utils.SETTINGS_FILE.parent.mkdir(mode=0o755, exist_ok=True)
    utils.SETTINGS_FILE.write_text(text)
    utils.SETTINGS_FILE.chmod(0o644)


def test_defaults_and_locks_arrive_as_they_are(client, callers):
    assert client.defaults("dummy", TargetKind.WIRED) == Defaults()
    write_settings("[defaults]\nidentity = pc\nretries = 3\n[defaults wifi]\nretries = 2.5\n[locked]\nsettings = check_server\n")
    wired = Defaults({"identity": "pc", "retries": 3, "check_server": True}, frozenset({"check_server"}))
    assert client.defaults("dummy", TargetKind.WIRED) == wired
    assert client.defaults("dummy", "wifi").values["retries"] == 2.5
    assert client.defaults("none", TargetKind.WIRED) == client.defaults("not-installed", TargetKind.WIRED) == Defaults()
    assert callers == []  # nobody is asked for a password
    write_settings("[defaults\n")
    (problem,) = client.defaults("dummy", TargetKind.WIRED).problems
    assert problem.field == str(utils.SETTINGS_FILE)


def test_a_network_that_doesnt_exist_is_a_mistake_in_a_program(daemon, connect):
    with pytest.raises(GLib.Error, match="wired or wifi"):
        connect().call_sync(
            daemon_utils.BUS_NAME, daemon_utils.OBJECT_PATH, daemon_utils.INTERFACE, "GetDefaults",
            GLib.Variant("(ss)", ("dummy", "bluetooth")), None, Gio.DBusCallFlags.NONE, -1, None,
        )  # fmt: skip


def test_a_locked_setting_cant_be_changed_over_dbus(client, ca_cert, tmp_path):
    """Whatever front end is used, or none: the client sends what it is told to."""
    write_settings(f"[defaults]\nca_cert = {ca_cert}\n[locked]\nsettings = check_server, ca_cert\n")
    own = tmp_path / "mine.pem"
    own.write_bytes(b"my own CA")
    with pytest.raises(InvalidProfile) as caught:
        client.save(make(check_server=False, ca_cert=own))
    assert [(problem.field, problem.locked) for problem in caught.value.problems] == [("ca_cert", True), ("check_server", True)]
    assert client.profiles() == []
    assert client.save(make(check_server=True, ca_cert=ca_cert)) is True
    assert client.check(client.read("office")) == []  # with the profile's own copy of the file


# --- what both the GUI and the TUI need (#117) -------------------------------------------------------


def test_networks_arrive_as_they_are(client, backend, callers):
    assert client.networks() == []  # no network card at all
    backend.around = [
        Network(Target.wired("eno1"), available=True),
        Network(Target.wired("eno2"), available=False),
        Network(Target.wifi("Corp"), available=True, is_8021x=True),
        Network(Target.wifi("Çalışma \x1b[2J"), available=True, is_8021x=False),
    ]
    assert client.networks() == backend.around
    assert callers == []  # nobody is asked for a password


def test_every_change_is_announced(client, connect, daemon, backend):
    """Whoever listens isn't the one who makes the change."""
    heard, listener = [], Client(connect())
    stop = listener.on_changed(lambda: heard.append(1))
    listener.profiles()  # by now the bus knows that it listens

    def is_heard(work, *arguments):
        heard.clear()
        work(*arguments)
        wait_for(lambda: heard)
        time.sleep(3 * daemon_utils.CHANGED_PAUSE)  # one that comes late isn't taken for that of the next change

    is_heard(client.save, make())
    is_heard(client.save, make(identity="alice2@example.org"))
    is_heard(daemon.server.announce_change)  # as when a cable is pulled out
    is_heard(client.delete, "office")

    heard.clear()
    listener.profiles(), listener.connectors()
    time.sleep(3 * daemon_utils.CHANGED_PAUSE)
    assert heard == []  # asking for the list is no change, or it would never end
    stop()
    client.save(make())
    client.profiles()
    time.sleep(3 * daemon_utils.CHANGED_PAUSE)
    assert heard == []


def test_the_signal_says_nothing_about_the_change(client, connect, daemon):
    """Everyone on the PC gets it."""
    signals, listener = [], connect()
    listener.signal_subscribe(
        daemon_utils.BUS_NAME, None, None, None, None, Gio.DBusSignalFlags.NONE,
        lambda _connection, _sender, path, interface, signal, parameters, *_: signals.append((path, interface, signal, parameters.unpack())),
    )  # fmt: skip
    Client(listener).profiles()
    client.save(make())
    wait_for(lambda: signals)
    assert set(signals) == {(daemon_utils.OBJECT_PATH, daemon_utils.INTERFACE, "Changed", ())}


def test_many_changes_at_once_give_one_signal_a_second(connect):
    """The first comes at once. The one after the last change is never left out."""
    server, times = Server(connect()), []
    listener = connect()
    own(server._connection, daemon_utils.BUS_NAME)
    stop = Client(listener).on_changed(lambda: times.append(time.monotonic()))
    listener.call_sync(*daemon_utils.DBUS, "GetId", None, None, Gio.DBusCallFlags.NONE, -1, None)  # the bus knows it listens
    started = time.monotonic()
    threads = [threading.Thread(target=lambda: [server.announce_change() for _ in range(50)]) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    wait_for(lambda: len(times) == 2)
    time.sleep(0.2)
    stop()
    assert len(times) == 2
    assert times[0] - started < 0.5
    assert times[1] - times[0] > 0.95


def test_a_change_after_a_pause_is_told_at_once():
    times = []
    pacer = Pacer(lambda: times.append(time.monotonic()), pause=0.5)
    for number in (1, 2):
        woken = time.monotonic()
        pacer.wake()
        wait_for(lambda number=number: len(times) == number)
        assert times[-1] - woken < 0.4
        time.sleep(0.55)
    assert len(times) == 2


def test_the_interactive_flag_reaches_polkit(daemon, connect, callers):
    Client(connect()).save(make())
    Client(connect(), interactive=False).save(make())
    assert [caller.interactive for caller in callers] == [True, False]
    assert all(caller.bus_name.startswith(":") for caller in callers)


def test_no_daemon(connect):
    with pytest.raises(ServiceUnavailable) as caught:
        Client(connect()).profiles()
    assert caught.value.values["reason"]


# --- files -------------------------------------------------------------------------------------------


def raw(connection, method, arguments, descriptors=None):
    """Call the daemon as a client that isn't pardus-connector's."""
    message = Gio.DBusMessage.new_method_call(daemon_utils.BUS_NAME, daemon_utils.OBJECT_PATH, daemon_utils.INTERFACE, method)
    message.set_body(arguments)
    if descriptors:
        message.set_unix_fd_list(Gio.UnixFDList.new_from_array(descriptors))
    answer, _ = connection.send_message_with_reply_sync(message, Gio.DBusSendMessageFlags.NONE, 10000, None)
    return answer.get_error_name(), answer.get_body().unpack()


def plain(**settings):
    text = {key: GLib.Variant("s", value) for key, value in {"identity": "x", "password": PASSWORD, **settings}.items()}
    values = {"name": "office", "wired": "eno1", "scope": "user", "user": ME, "connector": "dummy"}
    return {key: GLib.Variant("s", value) for key, value in values.items()} | {"settings": GLib.Variant("a{sv}", text)}


def test_a_path_instead_of_an_open_file(daemon, connect, ca_cert):
    arguments = GLib.Variant("(a{sv}a{s(sh)})", (plain(ca_cert=str(ca_cert)), {}))
    _, (problems,) = raw(connect(), "CheckProfile", arguments)
    assert [(p["field"], p["template"]) for p in problems] == [("ca_cert", "must be a readable file")]
    name, _ = raw(connect(), "SaveProfile", arguments)
    assert name == "tr.org.pardus.connector.Error.InvalidProfile"


@pytest.mark.parametrize("index", [0, 1, -1, 5])
def test_an_open_file_that_wasnt_sent(daemon, connect, ca_cert, index):
    fds = [os.open(ca_cert, os.O_RDONLY)] if index else []
    arguments = GLib.Variant("(a{sv}a{s(sh)})", (plain(), {"ca_cert": ("ca.pem", index)}))
    name, _ = raw(connect(), "CheckProfile", arguments, fds)
    assert name == daemon_utils.INVALID_ARGS


def test_a_request_that_makes_no_sense(daemon, connect):
    arguments = GLib.Variant("(a{sv}a{s(sh)})", ({"nmae": GLib.Variant("s", "x")}, {}))
    assert raw(connect(), "SaveProfile", arguments) == (daemon_utils.INVALID_ARGS, ("unknown keys: nmae",))
    name, _ = raw(connect(), "SaveProfile", GLib.Variant("(s)", ("x",)))
    assert name == daemon_utils.INVALID_ARGS


def test_files_that_cant_be_used(client, tmp_path, monkeypatch):
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "large").write_bytes(b"x" * (daemon_utils.FILE_MAX + 1))
    expected = {
        tmp_path: "must be a regular file",
        tmp_path / "pipe": "must be a regular file",
        tmp_path / "large": "must be at most 1024 KiB",
        tmp_path / "missing": "must be a readable file",
    }
    for path, message in expected.items():
        assert [p.message() for p in client.check(make(ca_cert=path))] == [message]


def test_no_file_stays_open(client, daemon, ca_cert):
    def open_files():
        return len(os.listdir("/proc/self/fd"))

    client.save(make(ca_cert=ca_cert))
    wait_for(lambda: threading.active_count() < 10)
    before = open_files()
    for _ in range(20):
        client.check(make(ca_cert=ca_cert))
        with pytest.raises(AccessDenied):
            client.save(make(user=None, ca_cert=ca_cert))
    wait_for(lambda: open_files() <= before)


# --- several requests at once --------------------------------------------------------------------------


def test_status_answers_during_a_change_and_nobody_can_fill_the_daemon(client, connect, backend, monkeypatch):
    if os.getuid() == 0:
        pytest.skip("root has no limit")
    monkeypatch.setattr(daemon_utils, "REQUESTS_MAX", 3)
    client.save(make())
    started, go_on, results = threading.Event(), threading.Event(), []
    real_apply = backend.apply

    def slow_apply(*args, **options):
        started.set()
        assert go_on.wait(10)
        return real_apply(*args, **options)

    def apply():
        try:
            results.append(Client(connection).apply("office"))
        except TooManyRequests:
            results.append("too many")

    backend.apply = slow_apply
    connection = connect()
    threads = [threading.Thread(target=apply) for _ in range(6)]
    for thread in threads[:1]:
        thread.start()
    assert started.wait(10)
    assert client.status("office").state is State.CONNECTED
    for thread in threads[1:]:
        thread.start()
    wait_for(lambda: results.count("too many") == 3)
    go_on.set()
    for thread in threads:
        thread.join(10)
    assert sorted(results, key=str) == [False, False, False, "too many", "too many", "too many"]
    assert client.status("office").state is State.CONNECTED  # and the others count no more


# --- polkit ----------------------------------------------------------------------------------------------

POLKIT_XML = """
<node><interface name="org.freedesktop.PolicyKit1.Authority">
  <method name="CheckAuthorization">
    <arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/><arg type="a{ss}" direction="in"/>
    <arg type="u" direction="in"/><arg type="s" direction="in"/><arg type="(bba{ss})" direction="out"/>
  </method>
  <method name="CancelCheckAuthorization"><arg type="s" direction="in"/></method>
</interface></node>
"""
ALICE = Caller(1000, ":1.42")


@pytest.fixture
def polkit(connect):
    """polkit's side: ``answer`` is what it says, ``None`` keeps the prompt open."""

    class Fake:
        answer: "tuple | None" = (True, False, {})
        requests: list = []
        cancelled: list = []

    fake, connection = Fake(), connect()
    fake.requests, fake.cancelled, fake.waiting = [], [], []

    def called(_connection, _sender, _path, _interface, method, parameters, invocation):
        if method == "CancelCheckAuthorization":
            fake.cancelled.append(parameters.unpack()[0])
            invocation.return_value(None)
            return
        fake.requests.append(parameters.unpack())
        if fake.answer is None:
            fake.waiting.append(invocation)
        else:
            invocation.return_value(GLib.Variant("((bba{ss}))", (fake.answer,)))

    interface = Gio.DBusNodeInfo.new_for_xml(POLKIT_XML).interfaces[0]
    connection.register_object("/org/freedesktop/PolicyKit1/Authority", interface, called, None, None)
    own(connection, "org.freedesktop.PolicyKit1")
    return fake


def test_polkit_is_asked_about_the_connection_that_called(polkit, connect):
    ask = Polkit(connect())
    assert ask(ALICE, Right.OWN) is True
    polkit.answer = (False, True, {"polkit.retains_authorization_after_challenge": "true"})
    assert ask(Caller(1000, ":1.42", interactive=False), Right.ALL) is False
    first, second = polkit.requests
    assert first[:4] == (("system-bus-name", {"name": ":1.42"}), "tr.org.pardus.connector.own-profiles", {}, 1)
    assert second[1:4] == ("tr.org.pardus.connector.all-profiles", {}, 0)


def test_root_needs_no_polkit(polkit, connect):
    assert Polkit(connect())(Caller(0, ":1.1"), Right.ALL) is True
    assert polkit.requests == []


def test_a_prompt_nobody_answers_is_closed(polkit, connect, monkeypatch):
    monkeypatch.setattr(daemon_utils, "PROMPT_TIMEOUT", 0.1)
    polkit.answer = None
    assert Polkit(connect())(ALICE, Right.ALL) is False
    wait_for(lambda: polkit.cancelled == [polkit.requests[0][4]])


def test_without_polkit_everything_is_refused(connect, caplog):
    assert Polkit(connect())(ALICE, Right.OWN) is False
    assert "can't ask polkit" in caplog.text


# --- NetworkManager's signals ----------------------------------------------------------------------------------

NM_XML = """
<node><interface name="org.freedesktop.DBus.ObjectManager">
  <method name="GetManagedObjects"><arg type="a{oa{sa{sv}}}" direction="out"/></method>
</interface></node>
"""
UUID = "4b215f7f-5041-561c-9faf-f2c0b004f83f"
DEVICE = f"/{NM.replace('.', '/')}/Devices/2"


def test_logins_are_followed_across_a_restart_of_networkmanager(connect):
    logins, listener, nm = Logins(), connect(), connect()
    LoginWatcher(logins, supplicant_log=lambda since, until: "eno1: CTRL-EVENT-EAP-STARTED x\neno1: CTRL-EVENT-EAP-FAILURE x").start(listener)

    def active(number):
        return f"/{NM.replace('.', '/')}/ActiveConnection/{number}"

    asked = []

    def called(_connection, _sender, _path, _interface, _method, _parameters, invocation):
        device = {"Interface": GLib.Variant("s", "eno1"), "ActiveConnection": GLib.Variant("o", active(1))}
        objects = {DEVICE: {f"{NM}.Device": device}, active(1): {f"{NM}.Connection.Active": {"Uuid": GLib.Variant("s", UUID)}}}
        invocation.return_value(GLib.Variant("(a{oa{sa{sv}}})", (objects,)))
        asked.append(True)

    def emit(path, interface, signal, signature, *values):
        nm.emit_signal(None, path, interface, signal, GLib.Variant(signature, values))

    def state(new, old, reason):
        emit(DEVICE, f"{NM}.Device", "StateChanged", "(uuu)", new, old, reason)

    interface = Gio.DBusNodeInfo.new_for_xml(NM_XML).interfaces[0]
    nm.register_object("/org/freedesktop", interface, called, None, None)
    own(nm, NM)
    wait_for(lambda: asked)
    time.sleep(0.05)  # the answer is on its way

    state(120, 60, 7)
    wait_for(lambda: logins.failure(UUID) == "the login was refused")
    emit("/org/freedesktop", "org.freedesktop.DBus.ObjectManager", "InterfacesAdded", "(oa{sa{sv}})",
         active(2), {f"{NM}.Connection.Active": {"Uuid": GLib.Variant("s", UUID)}})  # fmt: skip
    emit(DEVICE, "org.freedesktop.DBus.Properties", "PropertiesChanged", "(sa{sv}as)",
         f"{NM}.Device", {"ActiveConnection": GLib.Variant("o", active(2))}, [])  # fmt: skip
    state(70, 50, 0)
    wait_for(lambda: logins.failure(UUID) is None)


LOGIND_XML = """
<node><interface name="org.freedesktop.login1.Manager">
  <method name="ListSessions"><arg type="a(susso)" direction="out"/></method>
</interface></node>
"""
SESSION_XML = """
<node><interface name="org.freedesktop.DBus.Properties">
  <method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method>
</interface></node>
"""


def test_logind(connect):
    """The answers are what systemd 257 gave on Pardus 25."""
    changes, server = [], connect()
    logind = Logind(connect())
    logind.start(lambda: changes.append(1))
    with pytest.raises(OSError):
        logind.sessions()

    paths = {"10": "/org/freedesktop/login1/session/_310", "gone": "/org/freedesktop/login1/session/gone"}

    def listed(_connection, _sender, _path, _interface, _method, _parameters, invocation):
        rows = [(name, 1001, "alice", "seat0", path) for name, path in paths.items()]
        invocation.return_value(GLib.Variant("(a(susso))", (rows,)))

    def values(_connection, _sender, _path, _interface, _method, parameters, invocation):
        assert parameters.unpack() == ("org.freedesktop.login1.Session",)
        texts = {"Class": "user", "State": "active", "Type": "tty", "Id": "10"}
        answer = {key: GLib.Variant("s", value) for key, value in texts.items()}
        answer |= {"User": GLib.Variant("(uo)", (1001, "/org/freedesktop/login1/user/_1001"))}
        answer |= {"Seat": GLib.Variant("(so)", ("seat0", "/org/freedesktop/login1/seat/seat0"))}
        answer |= {"Active": GLib.Variant("b", True), "Remote": GLib.Variant("b", False), "Timestamp": GLib.Variant("t", 5)}
        invocation.return_value(GLib.Variant("(a{sv})", (answer,)))

    manager = Gio.DBusNodeInfo.new_for_xml(LOGIND_XML).interfaces[0]
    server.register_object("/org/freedesktop/login1", manager, listed, None, None)
    raw_values = Gio.DBusNodeInfo.new_for_xml(SESSION_XML).interfaces[0]
    server.register_object(paths["10"], raw_values, values, None, None)
    own(server, "org.freedesktop.login1")
    assert logind.sessions() == [Session("10", 1001, "user", "seat0", False, True, "active", 5)]

    server.emit_signal(None, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "SessionNew",
                       GLib.Variant("(so)", ("10", paths["10"])))  # fmt: skip
    wait_for(lambda: changes)


TIMEDATE_XML = """
<node><interface name="org.freedesktop.DBus.Properties">
  <method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
</interface></node>
"""


def test_whether_the_clock_is_set_from_the_network(connect, caplog):
    from pardus_connector.daemon.clock import is_set_from_network

    server, mine, answers = connect(), connect(), [True, False]
    assert is_set_from_network(mine) is False and "can't ask whether the clock" in caplog.text  # nobody answers

    def get(_connection, _sender, _path, _interface, _method, parameters, invocation):
        assert parameters.unpack() == ("org.freedesktop.timedate1", "NTPSynchronized")
        invocation.return_value(GLib.Variant("(v)", (GLib.Variant("b", answers.pop(0)),)))

    interface = Gio.DBusNodeInfo.new_for_xml(TIMEDATE_XML).interfaces[0]
    server.register_object("/org/freedesktop/timedate1", interface, get, None, None)
    own(server, "org.freedesktop.timedate1")
    assert [is_set_from_network(mine), is_set_from_network(mine)] == [True, False]


def test_a_file_field_is_what_the_client_opens(client):
    assert client._file_fields("dummy") == [f.name for f in Dummy.fields if f.kind is FieldKind.FILE]
    assert client._file_fields("gone") == []


# --- the command `pardus-connector` (#58) ----------------------------------------------------------------


def test_the_command_from_beginning_to_end(daemon, connect, ca_cert, capsys, monkeypatch):
    pytest.importorskip("click")
    from pardus_connector.cli.__main__ import run

    monkeypatch.setenv("LANGUAGE", "en")  # run() sets it; this puts it back

    def cli(*arguments):
        code = run(["--language", "en", *arguments], Client(connect(), interactive=False), False)
        return code, capsys.readouterr()

    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=io.BytesIO(f"password={PASSWORD}\n".encode())))
    code, output = cli(
        "create", "office", "--wired", "eno1", "--connector", "dummy", "--identity", "alice",
        "--check-server", "no", "--ca-cert", str(ca_cert), "--secrets-stdin",
    )  # fmt: skip
    assert (code, output.err) == (0, "")
    assert output.out == f"Created profile office for {ME}.\nStatus: connected\n"

    code, output = cli("show", "office")
    assert "Identity (identity): alice" in output.out and str(utils.FILES_DIR) in output.out
    assert PASSWORD not in output.out
    assert cli("change", "office", "--identity", "bob")[0] == 0  # keeps the copied file and the password
    assert cli("check")[0] == 0
    assert "office" in cli("list")[1].out

    code, output = cli("change", "office", "--machine")
    assert code == 1 and "you are not allowed to do this" in output.err
    code, output = cli("change", "office", "--ca-cert", str(ca_cert) + "-missing", "--retries", "2")
    assert code == 1 and "ca_cert: must be a readable file" in output.err
    assert cli("delete", "office", "--yes")[0] == 0
    assert daemon.service.profiles(None) == []


# --- certificates that pardus-connector requests itself (#63) ---------------------------------------------------


def test_certificates_arrive_as_they_are(client, daemon, monkeypatch):
    infos = [
        CertificateInfo(source="CA", profiles=("cable",)),
        CertificateInfo(
            source="CA", profiles=("cable", "wifi"), expires="2027-01-20T12:00:00+00:00", expired=True, overdue=True,
            problem=Problem("wifi", "failed: {reason}", {"reason": "no"}), request_id="42", refused=("wifi",),
            untested=("cable",),
        ),
        CertificateInfo(source="CA", profiles=("wired-users",), user="alice", wanted=True),
    ]  # fmt: skip
    monkeypatch.setattr(daemon.service, "certificates", lambda caller: infos)
    assert client.certificates() == infos


def test_renewing_and_clearing_need_an_administrator(client, allowed):
    assert client.certificates() == []
    for call in (client.renew, lambda: client.clear_request("office"), lambda: client.clear_request("office", ME)):
        with pytest.raises(AccessDenied):
            call()
    allowed.add(Right.ALL)
    assert client.renew(only_due=True) is False
    with pytest.raises(NoCertificateRequest):
        client.clear_request("office")


# --- the certificates of users (#116) -----------------------------------------------------------------------------


def test_a_users_program_works_with_the_daemon(client, daemon, monkeypatch, callers):
    """Without polkit: everybody may do it for themselves."""
    task, heard = CertificateTask("0123", ME, "dc1", "ca1", "Example CA", "User8021X"), []
    request, certificate = bytes(range(256)) * 8, bytes(reversed(range(256))) * 8

    def begin(caller, task, user_name):
        heard.append((caller.uid, task, user_name))
        return request

    def end(caller, *answer):
        heard.append((caller.uid, *answer))
        if answer[1] is Trouble.NO_TICKET:
            raise NoTicket(user=ME)

    monkeypatch.setattr(daemon.service, "certificate_tasks", lambda caller: [task])
    monkeypatch.setattr(daemon.service, "begin_certificate_request", begin)
    monkeypatch.setattr(daemon.service, "end_certificate_request", end)
    assert client.certificate_tasks() == [task]
    assert client.begin_certificate_request("0123", "alice@example.org") == request
    client.end_certificate_request("0123", Outcome.ISSUED, certificate, "42")
    client.end_certificate_request("0123", Outcome.UNCLEAR, reason="x" * 5000)
    with pytest.raises(NoTicket):
        client.end_certificate_request("0123", Trouble.NO_TICKET)
    me = os.getuid()
    assert heard == [
        (me, "0123", "alice@example.org"),
        (me, "0123", Outcome.ISSUED, certificate, "42", ""),
        (me, "0123", Outcome.UNCLEAR, b"", "", "x" * daemon_utils.REASON_MAX),
        (me, "0123", Trouble.NO_TICKET, b"", "", ""),
    ]
    assert callers == []


def test_nobody_has_anything_to_request_here(client):
    assert client.certificate_tasks() == []
    for call in (
        lambda: client.begin_certificate_request("0123", "alice@example.org"),
        lambda: client.end_certificate_request("0123", Outcome.REFUSED),
    ):
        with pytest.raises(NoCertificateRequest):
            call()


@pytest.mark.parametrize(
    ("method", "signature", "arguments"),
    [
        ("BeginCertificateRequest", "(ss)", ("0123", "alice")),
        ("BeginCertificateRequest", "(ss)", ("0123", "alice@example.org\n")),
        ("EndCertificateRequest", "(ssayss)", ("0123", "excellent", b"", "", "")),
        ("EndCertificateRequest", "(ssayss)", ("0123", "issued", b"x" * (daemon_utils.CERTIFICATE_MAX + 1), "", "")),
        ("EndCertificateRequest", "(ssayss)", ("0123", "waiting", b"", "4 2", "")),
        ("EndCertificateRequest", "(ssayss)", ("0123", "waiting", b"", "1" * (daemon_utils.REQUEST_ID_MAX + 1), "")),
        ("EndCertificateRequest", "(ssayss)", ("0123", "unclear", b"", "", "x" * (daemon_utils.REASON_MAX + 1))),
    ],
)
def test_another_program_says_something_strange(daemon, connect, method, signature, arguments):
    name, _ = raw(connect(), method, GLib.Variant(signature, arguments))
    assert name == daemon_utils.INVALID_ARGS


# --- the machine's DNS name in Active Directory (#72) -----------------------------------------------


def test_the_dns_name_arrives_as_it_is(client, daemon, allowed, monkeypatch):
    from pardus_connector.enrollment.dns_name import DnsName

    with pytest.raises(AccessDenied):
        client.dns_name()
    with pytest.raises(AccessDenied):
        client.fix_dns_name()
    allowed.add(Right.ALL)
    with pytest.raises(NoDomainController):
        client.dns_name()
    name = DnsName("PC1$", "", "pc1.example.org")
    monkeypatch.setattr(daemon.service, "dns_name", lambda caller: name)
    monkeypatch.setattr(daemon.service, "fix_dns_name", lambda caller: True)
    assert client.dns_name() == name
    assert client.fix_dns_name() is True


# --- the certification authorities in Active Directory (#124) -----------------------------------------


def test_the_authorities_arrive_as_they_are(client, daemon, allowed, monkeypatch):
    from pardus_connector.enrollment.authorities import Authority, CaCertificate, Directory, Template
    from pardus_connector.enrollment.utils import Obstacle

    templates = (Template("Machine8021X", "Kablolu ağ"), Template("Web", obstacles=(Obstacle.NO_DNS_NAME, Obstacle.UNKNOWN)))
    certificate = CaCertificate("CN=Örnek CA", "2030-01-01T00:00:00+00:00", "AB:CD", "-----BEGIN CERTIFICATE-----\n")
    found = Directory("dc1.example.org", (Authority("ca1.example.org", "Örnek CA", "", (certificate,), templates), Authority("ca2", "B")))
    asked = []
    monkeypatch.setattr(daemon.service, "_look_up", lambda controller: asked.append(controller) or found)
    with pytest.raises(AccessDenied):
        client.authorities()
    assert asked == []
    allowed.add(Right.ALL)
    assert client.authorities() == client.authorities("dc1.example.org") == found
    assert asked == ["", "dc1.example.org"]
    monkeypatch.setattr(daemon.service, "_look_up", lambda controller: Directory("dc1.example.org"))
    assert client.authorities() == Directory("dc1.example.org")


@pytest.mark.parametrize("controller", ["dc1 -x", "-H", "ldap://dc1", "dc1\n", "x" * 300])
def test_a_strange_controller_is_never_asked(daemon, allowed, connect, monkeypatch, controller):
    allowed.add(Right.ALL)
    monkeypatch.setattr(daemon.service, "_look_up", lambda controller: pytest.fail("asked"))
    name, _ = raw(connect(), "GetAuthorities", GLib.Variant("(s)", (controller,)))
    assert name == daemon_utils.INVALID_ARGS


# --- what Group Policy says (#125) -----------------------------------------------------------------------


def test_what_group_policy_says_arrives_as_it_is(client, daemon, allowed, monkeypatch):
    from pardus_connector.connectors import Problem
    from pardus_connector.connectors.utils import EapMethod
    from pardus_connector.enrollment.authorities import CaCertificate
    from pardus_connector.group_policy.networks import NetworkSettings
    from pardus_connector.group_policy.reader import PlannedProfile, PolicyNetwork, PolicyReport
    from pardus_connector.group_policy.scope import GroupPolicy
    from pardus_connector.group_policy.utils import Reason

    problem = Problem("server", "no name for {what}", {"what": "Öğrenci"})
    certificate = CaCertificate("CN=Örnek CA", "2030-01-01T00:00:00+00:00", "AB:CD", "-----BEGIN CERTIFICATE-----\n")
    policy = GroupPolicy("{AB}", "Kablosuz", "DC=example,DC=org", True, True, None, (TargetKind.WIRED, TargetKind.WIFI))
    settings = NetworkSettings(
        TargetKind.WIFI, "Ağ", ("Öğrenci",), EapMethod.PEAP, (Scope.MACHINE, Scope.USER), ("r1", "r2"), ("AB",), "kim", (problem,), ("x: 1",)
    )
    profile = PlannedProfile(Scope.USER, "domain-login", {"check_server": True, "server_name": "r1;r2"}, {"ca_cert": (certificate,)}, (problem,))
    network = PolicyNetwork(policy, settings, "Ağlar", (profile, PlannedProfile(Scope.MACHINE, "x")))
    others = (policy, GroupPolicy("{CD}", "{CD}", "DC=example,DC=org", reason=Reason.UNREADABLE))
    bare = PolicyNetwork(policy, NetworkSettings(TargetKind.WIRED))
    found = PolicyReport("dc1.example.org", "CN=PC1,DC=example,DC=org", "Merkez", (network, bare), others, False, "Kablosuz", (problem,))
    asked = []
    monkeypatch.setattr(daemon.service, "_look_up_policies", lambda controller, defaults: asked.append(controller) or found)
    with pytest.raises(AccessDenied):
        client.policies()
    assert asked == []
    allowed.add(Right.ALL)
    assert (client.policies("dc1.example.org"), asked) == (found, ["dc1.example.org"])
    empty = PolicyReport("dc1.example.org", "CN=PC1,DC=example,DC=org", None)
    monkeypatch.setattr(daemon.service, "_look_up_policies", lambda controller, defaults: empty)
    assert client.policies() == empty


@pytest.mark.parametrize("controller", ["dc1 -x", "-H", "ldap://dc1", "dc1\n"])
def test_a_strange_controller_is_never_asked_for_policies(daemon, allowed, connect, monkeypatch, controller):
    allowed.add(Right.ALL)
    monkeypatch.setattr(daemon.service, "_look_up_policies", lambda *_: pytest.fail("asked"))
    name, _ = raw(connect(), "GetPolicies", GLib.Variant("(s)", (controller,)))
    assert name == daemon_utils.INVALID_ARGS


def test_the_policies_get_an_administrators_defaults(daemon, allowed, client, monkeypatch, tmp_path):
    from pardus_connector.group_policy.reader import PolicyReport

    given = {}

    def look_up(controller, defaults):
        (connector, *_) = daemon.service._profiles.connectors
        given.update(known=defaults(connector, TargetKind.WIRED), unknown=defaults("no-such", TargetKind.WIFI))
        return PolicyReport("dc1", "CN=PC1", "")

    allowed.add(Right.ALL)
    monkeypatch.setattr(daemon.service, "_look_up_policies", look_up)
    client.policies()
    assert given["unknown"] == {} and isinstance(given["known"], dict)


def test_a_file_can_be_given_by_its_content(client, daemon):
    """The CA's certificate from Active Directory isn't a file of the user's (#124)."""
    client.save(make(ca_cert=b"from the directory" * 1000))
    copy = Path(client.read("office").settings["ca_cert"])
    assert copy.read_bytes() == b"from the directory" * 1000
    assert (copy.suffix, copy.is_relative_to(utils.FILES_DIR)) == (".pem", True)


# --- Samba's copy of the machine's password (#109) ----------------------------------------------------


@pytest.mark.parametrize("settings", [(), (("workgroup", "WORKGROUP", "EXAMPLE"), ("realm", "", "EXAMPLE.ORG"))])
def test_what_samba_needs_arrives_as_it_is(client, daemon, allowed, monkeypatch, settings):
    from pardus_connector.samba_password import SambaCopy, SambaSetting

    for call in (client.samba_password, client.fix_samba_password):
        with pytest.raises(AccessDenied):
            call()
    allowed.add(Right.ALL)
    copy = SambaCopy("PC1$", True, "domain/example.org", tuple(SambaSetting(*each) for each in settings))
    monkeypatch.setattr(daemon.service, "samba_password", lambda caller: copy)
    monkeypatch.setattr("pardus_connector.daemon.service.run_service", lambda: True)
    assert client.samba_password() == copy
    assert client.fix_samba_password() is True


# --- the login to the PC (#113) ----------------------------------------------------------------------


def test_only_root_passes_on_a_login(daemon, connect, caplog):
    """These tests aren't root, so the daemon refuses the hook."""
    if os.getuid() == 0:
        pytest.skip("needs a user other than root")
    name, body = raw(connect(), "LogIn", GLib.Variant("(ss)", ("alice@example.org", PASSWORD)))
    assert name == "tr.org.pardus.connector.Error.AccessDenied"
    assert PASSWORD not in str(body) + caplog.text
    assert daemon.service._logins == {}


@pytest.fixture
def hook_bus(connect, monkeypatch):
    connection = connect()
    monkeypatch.setattr(Gio, "bus_get_sync", lambda *_: connection)
    return connection


def test_the_hook_reaches_the_daemon(daemon, hook_bus, monkeypatch):
    logins = []
    monkeypatch.setattr(daemon.service, "log_in", lambda caller, *login: logins.append((caller.uid, *login)) or True)
    login_hook.pass_on("DOMAIN\\alice", PASSWORD)
    assert logins == [(os.getuid(), "DOMAIN\\alice", PASSWORD)]


def test_the_hook_without_a_daemon(hook_bus):
    with pytest.raises(GLib.Error) as caught:
        login_hook.pass_on("alice@example.org", PASSWORD)
    assert "org.freedesktop.DBus.Error" in login_hook.describe(caught.value)
    assert PASSWORD not in login_hook.describe(caught.value)


def test_the_hook_doesnt_wait_for_a_slow_daemon(daemon, hook_bus, monkeypatch):
    released = threading.Event()
    monkeypatch.setattr(daemon.service, "log_in", lambda *_: released.wait(10))
    monkeypatch.setattr(utils, "LOGIN_HOOK_ANSWER", 0.1)
    start = time.monotonic()
    try:
        with pytest.raises(GLib.Error) as caught:
            login_hook.pass_on("alice@example.org", PASSWORD)
        assert time.monotonic() - start < 5
        assert login_hook.describe(caught.value)
    finally:
        released.set()
