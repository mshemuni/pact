"""Tests for the daemon and its client on a private bus (#37). They need PyGObject, as Pardus 25 has it."""

import logging
import os
import pwd
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fakes import Dummy, FakeBackend, MachineOnly

from pact import utils
from pact.backends import State, Status, Target
from pact.backends.logins import Logins, LoginWatcher
from pact.client import Client
from pact.connectors import FieldKind, Scope
from pact.connectors.none import NoAuth
from pact.daemon import utils as daemon_utils
from pact.daemon.access import Access, Caller, Right
from pact.daemon.service import Service
from pact.errors import (
    AccessDenied,
    AuthenticationFailed,
    InternalError,
    InvalidProfile,
    ProfileNotFound,
    ServiceUnavailable,
    TooManyRequests,
)
from pact.profiles import Profile, Profiles

gi = pytest.importorskip("gi")
if shutil.which("dbus-daemon") is None:
    pytest.skip("needs dbus-daemon", allow_module_level=True)

from gi.repository import Gio, GLib  # noqa: E402

from pact.daemon.bus import Polkit, Server  # noqa: E402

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

    def new():
        flags = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
        connections.append(Gio.DBusConnection.new_for_address_sync(address, flags, None, None))
        return connections[-1]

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
    monkeypatch.setattr(utils, "BACKUP_DIR", tmp_path / "backups")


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
def daemon(connect, backend, allowed, callers):
    def authorize(caller, right):
        callers.append(caller)
        return right in allowed

    connection = connect()
    profiles = Profiles(backend, {"dummy": Dummy, "machine-only": MachineOnly, "none": NoAuth})
    Server(connection, Service(profiles, Access(authorize))).start()
    own(connection, daemon_utils.BUS_NAME)
    return connection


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
    assert info.status == client.status("office") == Status(State.DISCONNECTED)
    assert client.apply("office") is False
    assert client.delete("office") is True
    assert backend.profiles == {}
    assert {caller.uid for caller in callers} == {os.getuid()}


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

    daemon.add_filter(keep)
    client.save(make())
    client.read("office"), client.profiles(), client.status("office"), client.check(make(retries="many"))
    backend.fail = True
    for profile in (make(identity="x"), make(password=PASSWORD + "\n"), make(extra=PASSWORD)):
        with pytest.raises((AuthenticationFailed, InvalidProfile)):
            client.save(profile)
    assert len(sent) >= 8
    assert "rejected" in "".join(sent)
    assert PASSWORD not in "".join(sent) + caplog.text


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
    """Call the daemon as a client that isn't pact's."""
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
    assert name == "tr.org.pardus.pact.Error.InvalidProfile"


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

    def slow_apply(*args):
        started.set()
        assert go_on.wait(10)
        return real_apply(*args)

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
    assert client.status("office").state is State.DISCONNECTED
    for thread in threads[1:]:
        thread.start()
    wait_for(lambda: results.count("too many") == 3)
    go_on.set()
    for thread in threads:
        thread.join(10)
    assert sorted(results, key=str) == [False, False, False, "too many", "too many", "too many"]
    assert client.status("office").state is State.DISCONNECTED  # and the others count no more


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
    assert first[:4] == (("system-bus-name", {"name": ":1.42"}), "tr.org.pardus.pact.own-profiles", {}, 1)
    assert second[1:4] == ("tr.org.pardus.pact.all-profiles", {}, 0)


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
    LoginWatcher(logins, supplicant_log=lambda since: "eno1: CTRL-EVENT-EAP-STARTED x\neno1: CTRL-EVENT-EAP-FAILURE x").start(listener)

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


def test_a_file_field_is_what_the_client_opens(client):
    assert client._file_fields("dummy") == [f.name for f in Dummy.fields if f.kind is FieldKind.FILE]
    assert client._file_fields("gone") == []
