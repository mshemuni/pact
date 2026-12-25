"""Tests for the NetworkManager backend. nmcli is replaced by a fake, so nothing touches the real network."""

import logging
import queue
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

import pardus_connector.backends.networkmanager as nm_module
from pardus_connector import utils
from pardus_connector.backends import Network, Owner, State, Status, Target, supplicant
from pardus_connector.backends.logins import Logins
from pardus_connector.backends.networkmanager import NetworkManager
from pardus_connector.backends.supplicant import Result, run_command
from pardus_connector.connectors import EapMethod, EapSettings, Login
from pardus_connector.errors import AuthenticationFailed, AuthenticationTimeout, CommandFailed

PASSWORD = "s3cret-pass"
NEW_PASSWORD = "n3w-s3cret"
MACHINE_ID = "0123456789abcdef0123456789abcdef"
HOST_NAME = "pc1.example.org"
KEY_PASSWORD = "key-s3cret"
REAL_POPEN = subprocess.Popen
RAW = "802-1x.password-raw"
_FLAG_NAMES = {"0": "none", "4": "not-required"}
_CERTS = ("802-1x.ca-cert", "802-1x.client-cert", "802-1x.private-key")


def escape(value):
    return value.replace("\\", "\\\\").replace(":", "\\:")


# What wpa_supplicant 2.10 logged on Pardus 25 (#29).
REFUSED = """\
eno1: Associated with 01:80:c2:00:00:03
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-PROPOSED-METHOD vendor=0 method=21
eno1: CTRL-EVENT-EAP-METHOD EAP vendor 0 method 21 (TTLS) selected
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
WRONG_SERVER = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-TLS-CERT-ERROR reason=10 depth=0 subject='/CN=radius.example.org' err='Domain mismatch'
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
# With no switch, it gives up after a minute and calls that a failure too.
NO_ANSWER = """\
eno1: Associated with 01:80:c2:00:00:03
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
# A RADIUS policy refused the certificate after the TLS handshake, which it doesn't say (#73).
REFUSED_BY_POLICY = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-METHOD EAP vendor 0 method 13 (TLS) selected
eno1: CTRL-EVENT-EAP-PEER-CERT depth=1 subject='/CN=Example Issuing CA' hash=6cc03cfb955901d8
eno1: CTRL-EVENT-EAP-PEER-CERT depth=0 subject='' hash=291bd089e23859ff
eno1: CTRL-EVENT-EAP-PEER-ALT depth=0 DNS:radius.example.org
"""
NO_SECRETS = """\
Warning: password for '802-1x.identity' not given in 'passwd-file' and nmcli cannot ask without '--ask' option.
Error: Connection activation failed: Secrets were required, but not provided
"""


class FakeNmcli:
    """Answers the nmcli commands the backend runs as nmcli 1.52 on Pardus 25 does (#29), and records them."""

    def __init__(self, tmp_path):
        self.directory = tmp_path / "system-connections"
        self.directory.mkdir()
        self.profiles = {}  # uuid -> {"props": {...}, "file": Path}
        self.devices = {"eno1": ["ethernet", "disconnected", ""], "wlp2s0": ["wifi", "disconnected", ""]}
        self.device_info = {}  # device -> {"GENERAL.STATE": ..., "GENERAL.REASON": ...}
        self.active = {}  # device -> uuid of the profile active on it
        self.ssids = ["Corp"]
        self.access_points = [[]]  # for each Wi-Fi card: (the network's name in bytes, its security, the signal)
        self.up_results = []  # exit statuses for the next `connection up` calls; 0 when empty
        self.fail_reason = "9 (802.1X supplicant failed)"
        self.fail_error = "Error: Connection activation failed."
        self.supplicant_log = ""
        self.withheld = set()  # secrets NetworkManager stores but doesn't give back
        self.clock = 1797834000.0
        self.up_seconds = 0  # how long the next `connection up` calls take
        self.live = []  # what wpa_supplicant writes while the next `connection up` runs, which then waits for its end
        self.live_ending = None  # what else happens then: None, "success" or "timeout"
        self.feed = None  # the messages as pardus-connector follows them, while it does
        self.down = threading.Event()
        self.reacted = threading.Event()  # pardus-connector has read every message, or has ended the login
        self.calls = []

    # helpers for tests
    def commands(self, *start):
        return [args for args, _ in self.calls if args[: len(start)] == list(start)]

    def all_arguments(self):
        return [item for args, _ in self.calls for item in args]

    def profile(self, uid):
        return self.profiles[uid]["props"]

    def add_foreign_profile(self, uid, name):
        self.profiles[uid] = {"props": {"connection.id": name, "connection.uuid": uid}, "file": None}

    def activate(self, device, uid, state="100 (connected)"):
        """Make a profile active on a device, as if NetworkManager had connected it."""
        self.active[device] = uid
        self.devices[device][1:] = ["connected" if state.startswith("100") else "connecting", self.profile(uid)["connection.id"]]
        self.device_info[device] = {"GENERAL.STATE": state, "GENERAL.REASON": "0 (No reason given)"}

    def fail_like_nm_1_52(self, supplicant_log, seconds=75):
        """Make the next connection fail as on Pardus 25, where the device's reason is already reset."""
        self.up_results, self.up_seconds = [4], seconds
        self.fail_reason, self.fail_error = "0 (No reason given)", NO_SECRETS
        self.supplicant_log = supplicant_log

    @contextmanager
    def follow(self, since):
        """wpa_supplicant's messages as they come, like ``journalctl --follow``."""
        self.feed = messages = queue.SimpleQueue()

        def lines():
            while (line := messages.get()) is not None:
                yield line
                if messages.empty():
                    self.reacted.set()

        try:
            yield lines()
        finally:
            self.feed = None
            messages.put(None)

    def write(self, text):
        for line in text.splitlines(keepends=True):
            self.feed.put(line)

    def _run_live(self, uid, dev):
        """A login that is still running while its messages come in. Return nmcli's exit status."""
        self.activate(dev, uid, "60 (connecting (need authentication))")
        self.down.clear()
        self.reacted.clear()
        text = self.live.pop(0)
        if self.feed is not None and text:
            self.write(text)
            assert self.reacted.wait(5), "pardus-connector stopped reading"
        if self.live_ending is None:
            assert self.down.wait(5), "pardus-connector didn't end the login"
            return 4
        return 0 if self.live_ending == "success" else 4

    # nmcli
    def __call__(self, args, stdin=None):
        self.calls.append((list(args), stdin))
        ok = Result(0, "", "")
        match args:
            case ["--terse", "--show-secrets", "connection", "show", "uuid", uid]:
                if uid not in self.profiles:
                    return Result(10, "", f"Error: {uid} - no such connection profile.")
                return Result(0, "".join(f"{k}:{self._shown(k, v)}\n" for k, v in self.profile(uid).items()), "")
            case ["--terse", "--fields", "UUID,DEVICE", "connection", "show", "--active"]:
                return Result(0, "".join(f"{uid}:{escape(dev)}\n" for dev, uid in self.active.items()), "")
            case ["--terse", "--fields", "UUID", "connection", "show"]:
                return Result(0, "".join(f"{uid}\n" for uid in self.profiles), "")
            case ["--terse", "--fields", "UUID,FILENAME", "connection", "show"]:
                lines = [f"{uid}:{escape(str(p['file']) if p['file'] else '')}\n" for uid, p in self.profiles.items()]
                return Result(0, "".join(lines), "")
            case ["--terse", "--fields", "DEVICE,TYPE,STATE,CONNECTION", "device"]:
                return Result(0, "".join(f"{d}:{t}:{s}:{escape(c)}\n" for d, (t, s, c) in self.devices.items()), "")
            case ["--terse", "--fields", "SSID", "device", "wifi", "list", "--rescan", "no"]:
                return Result(0, "".join(f"{escape(s)}\n" for s in self.ssids), "")
            case ["--terse", "--fields", "SSID-HEX,SECURITY,SIGNAL", "device", "wifi", "list", "--rescan", "auto"]:
                cards = ["".join(f"{n.hex().upper()}:{security}:{signal}\n" for n, security, signal in card) for card in self.access_points]  # fmt: skip
                return Result(0, "\n".join(cards), "")  # with an empty line between two cards
            case ["--terse", "--fields", "GENERAL.STATE,GENERAL.REASON,GENERAL.CON-UUID", "device", "show", dev]:
                if dev not in self.devices:
                    return Result(10, "", f"Error: Device '{dev}' not found.")
                info = {"GENERAL.STATE": "30 (disconnected)", "GENERAL.REASON": "0 (No reason given)"}
                info |= self.device_info.get(dev, {})
                info["GENERAL.CON-UUID"] = self.active.get(dev, "")
                return Result(0, "".join(f"{k}:{v}\n" for k, v in info.items()), "")
            case ["connection", "add", *rest]:
                props = dict(zip(rest[::2], rest[1::2]))
                uid, name = props.pop("connection.uuid"), props.pop("con-name")
                self.profiles[uid] = {"props": {"connection.id": name, "connection.uuid": uid}, "file": None}
                self.profile(uid).update({k: v for k, v in props.items() if k not in ("type", "ifname")})
                self._save(uid)
                return ok
            case ["connection", "modify", "uuid", uid, *rest]:
                changes = dict(zip(rest[::2], rest[1::2]))
                if changes.get(RAW) == "":
                    del changes[RAW]  # nmcli says nothing, but the bytes stay (seen on 1.52, #108)
                if changes.get(f"{RAW}-flags") == "4":
                    changes[RAW] = ""  # only this clears them
                self.profile(uid).update(changes)
                self._save(uid)
                return ok
            case ["connection", "edit", "uuid", uid]:
                lines = stdin.removesuffix("\n").split("\n")
                assert lines[0] == "nmcli save-confirmation no"
                assert lines[-2:] == ["save persistent", "quit"]
                for line in lines[1:-2]:
                    _, key, value = line.split(" ", 2)
                    self.profile(uid)[key] = value
                self._save(uid)
                return Result(0, "".join(f"nmcli> {line}\n" for line in lines), "")
            case ["connection", "delete", "uuid", uid]:
                self.profiles.pop(uid)["file"].unlink()
                for dev in [dev for dev, active in self.active.items() if active == uid]:
                    del self.active[dev]
                    self.devices[dev][1:] = ["disconnected", ""]
                return ok
            case ["connection", "down", "uuid", uid]:
                found = [dev for dev, active in self.active.items() if active == uid]
                for dev in found:
                    del self.active[dev]
                    self.devices[dev][1:] = ["disconnected", ""]
                self.down.set()
                self.reacted.set()
                return ok if found else Result(10, "", f"Error: '{uid}' is not an active connection.")
            case ["--wait", "100", "connection", "up", "uuid", uid, "ifname", dev]:
                if self.live:
                    status = self._run_live(uid, dev)
                else:
                    status = self.up_results.pop(0) if self.up_results else 0
                self.clock += self.up_seconds
                if status == 0:
                    self.activate(dev, uid)
                    return ok
                self.active.pop(dev, None)
                self.devices[dev][1:] = ["disconnected", ""]
                self.device_info[dev] = {"GENERAL.STATE": "30 (disconnected)", "GENERAL.REASON": self.fail_reason}
                return Result(status, "", self.fail_error)
        raise AssertionError(f"unexpected nmcli call: {args}")

    def _shown(self, key, value):
        """Show a value the way nmcli does: flags with their name, certificates as file:// URLs."""
        if key.endswith("-flags") and value in _FLAG_NAMES:
            return f"{value} ({_FLAG_NAMES[value]})"
        if key in _CERTS and value:
            return "file://" + value
        return "" if value in self.withheld else value

    def _save(self, uid):
        profile = self.profiles[uid]
        profile["file"] = self.directory / f"{profile['props']['connection.id']}.nmconnection"
        profile["file"].write_text("".join(f"{k}={v}\n" for k, v in sorted(profile["props"].items())))


@pytest.fixture(autouse=True)
def backup_dir(tmp_path, monkeypatch):
    directory = tmp_path / "backups"
    monkeypatch.setattr(utils, "BACKUP_DIR", directory)
    return directory


@pytest.fixture
def fake(tmp_path):
    return FakeNmcli(tmp_path)


@pytest.fixture(autouse=True)
def no_real_journal(monkeypatch):
    def popen(*args, **kwargs):
        raise AssertionError("a test follows the real journal")

    monkeypatch.setattr(supplicant.subprocess, "Popen", popen)


@pytest.fixture(autouse=True)
def clock(fake, monkeypatch):
    now = lambda: fake.clock  # noqa: E731
    monkeypatch.setattr(nm_module, "time", SimpleNamespace(time=now, monotonic=now))


@pytest.fixture
def logins():
    return Logins()


@pytest.fixture
def backend(fake, logins):
    return NetworkManager(
        run=fake,
        machine_id=MACHINE_ID,
        host_name=lambda: HOST_NAME,
        supplicant_log=lambda since, until: fake.supplicant_log,
        supplicant_feed=fake.follow,
        logins=logins,
    )


WIRED = Target.wired("eno1")
WIFI = Target.wifi("Corp")
MACHINE = Owner.machine()
ALICE = Owner.for_user("alice")
ANY_USER = Owner.for_user()


def ttls(**overrides):
    values = {
        "method": "ttls",
        "inner_method": "pap",
        "identity": "alice@example.org",
        "password": PASSWORD,
        "ca_cert": "/etc/pardus-connector/ca.pem",
        "server_name": "radius.example.org",
    }
    return EapSettings(**(values | overrides))


def tls(**overrides):
    values = {
        "method": "tls",
        "identity": "host/pc1.example.org",
        "client_cert": "/var/lib/pardus-connector/cert.pem",
        "private_key": "/var/lib/pardus-connector/key.pem",
        "ca_cert": "/etc/pardus-connector/ca.pem",
        "server_name": "radius.example.org",
    }
    return EapSettings(**(values | overrides))


EXPECTED_8021X_TTLS = [
    "802-1x.eap", "ttls",
    "802-1x.identity", "alice@example.org",
    "802-1x.anonymous-identity", "",
    "802-1x.phase2-auth", "pap",
    "802-1x.ca-cert", "/etc/pardus-connector/ca.pem",
    "802-1x.domain-match", "radius.example.org",
    "802-1x.client-cert", "",
    "802-1x.private-key", "",
    "802-1x.password-flags", "0",
    "802-1x.private-key-password-flags", "4",
    "802-1x.auth-timeout", "75",
]  # fmt: skip


# --- creating a profile --------------------------------------------------------


def test_creates_a_wired_profile_with_exact_commands(fake, backend):
    assert backend.apply(WIRED, MACHINE, ttls()) is True

    uid = backend.profile_uuid(WIRED, MACHINE)
    assert fake.commands("connection", "add") == [
        [
            "connection", "add", "type", "ethernet", "ifname", "eno1",
            "con-name", "pardus-connector-eno1 (pc1)", "connection.uuid", uid,
            "ipv4.method", "auto", "ipv6.method", "auto",
            "connection.autoconnect", "yes",
            "connection.autoconnect-priority", "50",
            "connection.permissions", "",
            *EXPECTED_8021X_TTLS,
        ]
    ]  # fmt: skip
    edits = [stdin for args, stdin in fake.calls if args[:2] == ["connection", "edit"]]
    assert edits == [f"nmcli save-confirmation no\nset 802-1x.password {PASSWORD}\nsave persistent\nquit\n"]
    assert fake.commands("--wait") == [["--wait", "100", "connection", "up", "uuid", uid, "ifname", "eno1"]]
    assert fake.profile(uid)["802-1x.password"] == PASSWORD


def test_creates_a_wifi_profile(fake, backend):
    backend.apply(WIFI, MACHINE, tls())

    (add,) = fake.commands("connection", "add")
    assert add[:7] == ["connection", "add", "type", "wifi", "ifname", "*", "con-name"]
    assert add[7] == "Corp (pc1)"
    pairs = dict(zip(add[8::2], add[9::2]))
    assert pairs["802-11-wireless.ssid"] == "Corp"
    assert pairs["802-11-wireless-security.key-mgmt"] == "wpa-eap"
    assert pairs["802-11-wireless-security.proto"] == "rsn"
    assert pairs["802-1x.eap"] == "tls"
    assert pairs["802-1x.client-cert"] == "/var/lib/pardus-connector/cert.pem"
    assert pairs["802-1x.private-key-password-flags"] == "4"  # unencrypted key, as in the pilot
    assert fake.commands("connection", "edit") == []  # no secrets to store
    assert fake.commands("--wait")[0][-2:] == ["ifname", "wlp2s0"]


def test_server_check_off_leaves_ca_and_server_name_empty(fake, backend):
    backend.apply(WIRED, MACHINE, ttls(check_server=False))
    props = fake.profile(backend.profile_uuid(WIRED, MACHINE))
    assert props["802-1x.ca-cert"] == "" and props["802-1x.domain-match"] == ""


# --- running again ----------------------------------------------------------------


def test_applying_again_changes_nothing(fake, backend, backup_dir):
    backend.apply(WIRED, MACHINE, ttls())
    calls = len(fake.calls)

    assert backend.apply(WIRED, MACHINE, ttls()) is False

    changes = [args for args, _ in fake.calls[calls:] if args[0] in ("connection", "--wait")]
    assert changes == []
    assert not backup_dir.exists()  # nothing changed, so nothing was backed up


def test_changed_settings_are_backed_up_then_modified(fake, backend, backup_dir):
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    old_file = fake.profiles[uid]["file"]
    old_content = old_file.read_text()

    assert backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org")) is True

    (directory,) = backup_dir.iterdir()
    assert (directory / old_file.relative_to(old_file.anchor)).read_text() == old_content
    (modify,) = fake.commands("connection", "modify")
    assert modify[:4] == ["connection", "modify", "uuid", uid]
    assert dict(zip(modify[4::2], modify[5::2]))["802-1x.identity"] == "bob@example.org"
    assert fake.profile(uid)["802-1x.identity"] == "bob@example.org"


def test_a_changed_secret_alone_goes_through_the_editor(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, MACHINE, ttls(password=NEW_PASSWORD))

    assert fake.commands("connection", "modify") == []
    assert fake.profile(backend.profile_uuid(WIRED, MACHINE))["802-1x.password"] == NEW_PASSWORD


def test_switching_to_tls_clears_the_old_password(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, MACHINE, tls(private_key_password=KEY_PASSWORD))
    props = fake.profile(backend.profile_uuid(WIRED, MACHINE))
    assert props.get("802-1x.password", "") == ""
    assert props["802-1x.private-key-password"] == KEY_PASSWORD
    assert props["802-1x.private-key-password-flags"] == "0"


# --- secrets ------------------------------------------------------------------------


def test_no_secret_ever_appears_in_nmcli_arguments(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, MACHINE, ttls(password=NEW_PASSWORD))
    backend.apply(WIFI, MACHINE, tls(private_key_password=KEY_PASSWORD))
    fake.up_results = [4, 0]
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org", password=PASSWORD))  # rolls back to NEW_PASSWORD

    arguments = " ".join(fake.all_arguments())
    for secret in (PASSWORD, NEW_PASSWORD, KEY_PASSWORD):
        assert secret not in arguments


@pytest.mark.parametrize(
    "password",
    ["back\\slash \\: \\\\", "a:b", "MyErrorPw", "Error: x", "Şifreğüıİ€", "two  spaces", "line\u2028separator", "quit"],
)
def test_unusual_secrets_are_stored_and_read_back_as_they_are(fake, backend, password):
    backend.apply(WIRED, MACHINE, ttls(password=password))
    assert backend.stored_secrets(WIRED, MACHINE) == {"password": password}
    assert backend.apply(WIRED, MACHINE, ttls(password=password)) is False


def test_a_secret_the_editor_refuses_raises_command_failed_without_showing_it(fake, backend):
    def refusing(args, stdin=None):
        if args[:2] == ["connection", "edit"]:
            echo = "".join(f"nmcli> {line}\n" for line in stdin.splitlines())
            return Result(0, f"{echo}Error: failed to set 'password' property: '{PASSWORD}' is not valid.\n", "")
        return fake(args, stdin)

    backend._run = refusing
    with pytest.raises(CommandFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values["output"] == "Error: failed to set 'password' property: '***' is not valid."
    assert fake.commands("--wait") == []


def test_a_secret_that_isnt_given_back_raises_command_failed(fake, backend):
    fake.withheld = {KEY_PASSWORD}  # a wrong password for the private key, while a secret agent runs
    with pytest.raises(CommandFailed) as raised:
        backend.apply(WIRED, MACHINE, tls(private_key_password=KEY_PASSWORD))
    assert raised.value.values["output"] == (
        "NetworkManager doesn't give back what was set for 802-1x.private-key-password"
    )
    assert fake.commands("--wait") == []


def test_a_secret_that_isnt_given_back_puts_the_previous_settings_back_without_reconnecting(fake, backend, caplog):
    backend.apply(WIRED, MACHINE, ttls())
    before = dict(fake.profile(backend.profile_uuid(WIRED, MACHINE)))
    fake.withheld = {NEW_PASSWORD}

    with caplog.at_level(logging.ERROR), pytest.raises(CommandFailed):
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org", password=NEW_PASSWORD))

    assert fake.profile(backend.profile_uuid(WIRED, MACHINE)) == before
    assert len(fake.commands("--wait")) == 1  # only the first apply connected
    assert "could not change profile pardus-connector-eno1 (pc1)" in caplog.text
    assert NEW_PASSWORD not in caplog.text


ODD_PASSWORDS = ["line\nbreak", "carriage\rreturn", " leading", "trailing ", "a\ttab", "ctrl\x15u", "esc\x1bape", "\x7f", "\u0085漢\ue017"]


@pytest.mark.parametrize("password", ODD_PASSWORDS)
def test_a_password_that_could_break_the_editor_is_stored_as_bytes(fake, backend, password):
    """A computer account's password can hold any character (#108)."""
    assert backend.apply(WIRED, MACHINE, ttls(password=password)) is True
    props = fake.profile(backend.profile_uuid(WIRED, MACHINE))
    assert bytes.fromhex(props[RAW]).decode() == password
    assert props.get("802-1x.password", "") == ""
    assert (props["802-1x.password-flags"], props[f"{RAW}-flags"]) == ("4", "0")
    assert backend.apply(WIRED, MACHINE, ttls(password=password)) is False
    assert props[RAW] not in fake.all_arguments()


@pytest.mark.parametrize("password", ODD_PASSWORDS)
def test_a_key_password_that_could_break_the_editor_is_refused_before_any_change(fake, backend, password):
    with pytest.raises(ValueError):
        backend.apply(WIRED, MACHINE, tls(private_key_password=password))
    assert fake.profiles == {}


def test_from_a_password_as_bytes_to_one_as_text_and_back(fake, backend):
    uid = backend.profile_uuid(WIRED, MACHINE)
    backend.apply(WIRED, MACHINE, ttls(password="odd\x14"))
    assert backend.apply(WIRED, MACHINE, ttls()) is True
    assert (fake.profile(uid)["802-1x.password"], fake.profile(uid)[RAW]) == (PASSWORD, "")
    assert backend.apply(WIRED, MACHINE, ttls()) is False
    assert backend.apply(WIRED, MACHINE, ttls(password="odd\x14")) is True
    assert (fake.profile(uid)["802-1x.password"], fake.profile(uid)[RAW]) == ("", "6F646414")


@pytest.mark.parametrize("old, new", [(PASSWORD, "odd\x14"), ("odd\x14", PASSWORD), ("odd\x14", "odd\x15")])
def test_the_previous_password_is_put_back_in_either_form(fake, backend, old, new):
    backend.apply(WIRED, MACHINE, ttls(password=old))
    uid = backend.profile_uuid(WIRED, MACHINE)
    before = {key: fake.profile(uid).get(key, "") for key in ("802-1x.password", RAW)}
    fake.up_results = [4, 0]
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls(password=new))
    assert {key: fake.profile(uid).get(key, "") for key in before} == before
    assert backend.apply(WIRED, MACHINE, ttls(password=old)) is False


def test_a_profile_without_bytes_gets_no_new_property(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    assert RAW not in " ".join(fake.all_arguments())


def test_storing_a_new_password_leaves_the_connection_alone(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    assert backend.apply(WIRED, MACHINE, ttls(password=NEW_PASSWORD), connect=False) is True
    assert len(fake.commands("--wait")) == 1
    assert fake.commands("connection", "down") == []


# --- failures -------------------------------------------------------------------------


def test_failed_change_puts_the_previous_settings_back(fake, backend, caplog):
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    before = dict(fake.profile(uid))
    fake.up_results = [4, 0]  # the changed profile fails, the restored one connects

    with caplog.at_level(logging.INFO), pytest.raises(AuthenticationFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org", password=NEW_PASSWORD))

    assert fake.profile(uid) == before
    assert len(fake.commands("--wait")) == 3  # first apply, the failed change, the restored profile
    assert raised.value.values == {"interface": "eno1", "reason": "802.1X supplicant failed"}
    assert "putting the previous settings of profile pardus-connector-eno1 (pc1) back" in caplog.text


def test_failure_on_first_apply_keeps_the_new_profile(fake, backend):
    fake.up_results = [4]
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls())
    assert backend.profile_uuid(WIRED, MACHINE) in fake.profiles
    assert fake.commands("connection", "modify") == []  # nothing to go back to


def test_timeout_raises_authentication_timeout(fake, backend):
    fake.up_results = [4]
    fake.fail_reason = "11 (802.1X supplicant took too long to authenticate)"
    with pytest.raises(AuthenticationTimeout) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values == {"interface": "eno1", "seconds": 75}


@pytest.mark.parametrize("log", [NO_ANSWER, "", REFUSED.replace("eno1:", "eno10:")])
def test_no_answer_raises_authentication_timeout_on_pardus_25(fake, backend, log):
    fake.fail_like_nm_1_52(log)
    with pytest.raises(AuthenticationTimeout) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values == {"interface": "eno1", "seconds": 75}


@pytest.mark.parametrize(
    ("log", "reason"),
    [
        (REFUSED, "the login was refused"),
        (WRONG_SERVER, "the server's certificate was not accepted (Domain mismatch)"),
        (REFUSED_BY_POLICY, "the login was refused: no success after the server's certificate was accepted"),
    ],
)
def test_a_refusal_raises_authentication_failed_on_pardus_25(fake, backend, log, reason):
    fake.fail_like_nm_1_52(log)
    with pytest.raises(AuthenticationFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values == {"interface": "eno1", "reason": reason}


def test_the_timer_may_end_a_little_early(fake, backend):
    fake.fail_like_nm_1_52(NO_ANSWER, seconds=74.8)
    with pytest.raises(AuthenticationTimeout):
        backend.apply(WIRED, MACHINE, ttls())


def test_a_quick_failure_isnt_called_a_timeout(fake, backend):
    fake.fail_like_nm_1_52("", seconds=0.3)  # a wrong password for the private key
    with pytest.raises(AuthenticationFailed) as raised:
        backend.apply(WIRED, MACHINE, tls(private_key_password=KEY_PASSWORD))
    assert raised.value.values == {"interface": "eno1", "reason": "Secrets were required, but not provided"}


def test_only_messages_of_this_login_count(fake, backend):
    """NetworkManager may be at the next login by the time they are read."""
    asked = []
    backend._supplicant_log = lambda since, until: asked.append((since, until)) or NO_ANSWER
    fake.fail_like_nm_1_52("")
    start = fake.clock
    with pytest.raises(AuthenticationTimeout):
        backend.apply(WIRED, MACHINE, ttls())
    assert asked == [(start, start + 75)]


def test_previous_settings_that_dont_connect_either_are_kept_and_logged(fake, backend, caplog):
    backend.apply(WIRED, MACHINE, ttls())
    before = dict(fake.profile(backend.profile_uuid(WIRED, MACHINE)))
    fake.up_results = [4, 4]
    with caplog.at_level(logging.ERROR), pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls(identity="bob@example.org"))
    assert fake.profile(backend.profile_uuid(WIRED, MACHINE)) == before
    assert "pardus-connector-eno1 (pc1) doesn't connect with its previous settings either" in caplog.text


def test_failure_is_logged_with_interface_profile_and_reason(fake, backend, caplog):
    fake.up_results = [4]
    with caplog.at_level(logging.ERROR), pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls())
    assert "802.1X on eno1 with profile pardus-connector-eno1 (pc1) failed" in caplog.text
    assert "802.1X supplicant failed" in caplog.text


def test_other_activation_failures_raise_command_failed(fake, backend):
    fake.up_results = [4]
    fake.fail_reason = "5 (IP configuration could not be reserved)"
    with pytest.raises(CommandFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values["command"].startswith("nmcli --wait 100 connection up uuid ")


def test_failing_nmcli_raises_command_failed(fake, backend):
    def broken(args, stdin=None):
        if args[:2] == ["connection", "add"]:
            return Result(2, "", "Error: invalid property 'foo'.")
        return fake(args, stdin)

    backend._run = broken
    with pytest.raises(CommandFailed) as raised:
        backend.apply(WIRED, MACHINE, ttls())
    assert raised.value.values["status"] == 2
    assert raised.value.values["output"] == "Error: invalid property 'foo'."


# --- targets that aren't available ------------------------------------------------


def test_unplugged_cable_skips_connecting(fake, backend):
    fake.devices["eno1"][1] = "unavailable"
    assert backend.apply(WIRED, MACHINE, ttls()) is True
    assert fake.commands("--wait") == []


def test_wifi_out_of_range_skips_connecting(fake, backend):
    fake.ssids = ["Other"]
    backend.apply(WIFI, MACHINE, ttls())
    assert fake.commands("--wait") == []


# --- networks to choose from (#117) ---------------------------------------------------------


def wifi(name, is_8021x):
    return Network(Target.wifi(name), available=True, is_8021x=is_8021x)


def test_networks(fake, backend):
    """Virtual cables have the type of real ones, as on Pardus 25. NetworkManager leaves Docker's alone."""
    fake.devices = {
        "lo": ["loopback", "connected (externally)", "lo"],
        "wlp2s0": ["wifi", "connected", "Corp (pc1)"],
        "p2p-dev-wlp2s0": ["wifi-p2p", "disconnected", ""],
        "eno2": ["ethernet", "unavailable", ""],
        "eno1": ["ethernet", "connected", "Corp-eno1 (pc1)"],
        "vethf3a1": ["ethernet", "unmanaged", ""],
        "docker0": ["bridge", "connected (externally)", "docker0"],
    }
    fake.access_points = [[(b"Guest", "", 40), (b"Corp", "WPA2 802.1X", 71), (b"Home", "WPA2 WPA3", 90)]]
    assert backend.networks() == [
        Network(Target.wired("eno1"), available=True),
        Network(Target.wired("eno2"), available=False),
        wifi("Home", False),
        wifi("Corp", True),
        wifi("Guest", False),
    ]


def test_a_wifi_network_with_several_access_points_is_one(fake, backend):
    """A foreign one with the same name doesn't hide that the real one uses 802.1X. The strongest signal counts."""
    del fake.devices["eno1"]
    fake.access_points = [[(b"Corp", "", 99), (b"Home", "WPA2", 80)], [], [(b"Corp", "WPA2 802.1X", 30)]]
    assert backend.networks() == [wifi("Corp", True), wifi("Home", False)]


def test_names_that_a_profile_cant_have_are_left_out(fake, backend):
    del fake.devices["eno1"]
    names = [b"", bytes(4), b"Caf\xe9", b"two\nlines", b"C:\\x: y", "Çalışma".encode(), b"\x1b[2J"]
    fake.access_points = [[(name, "WPA2 802.1X", 50) for name in names]]
    # Control characters stay: whoever shows the name makes it safe for a terminal.
    assert backend.networks() == [wifi("\x1b[2J", True), wifi("C:\\x: y", True), wifi("Çalışma", True)]


def test_no_network_card_at_all(fake, backend):
    fake.devices = {"lo": ["loopback", "connected (externally)", "lo"]}
    assert backend.networks() == []


@pytest.mark.parametrize("state", ["unavailable", "unmanaged"])
def test_wifi_that_is_switched_off(fake, backend, state):
    fake.devices["wlp2s0"][1] = state
    fake.access_points = [[(b"Corp", "WPA2 802.1X", 71)]]
    assert backend.networks() == [Network(Target.wired("eno1"), available=True)]
    assert not fake.commands("--terse", "--fields", "SSID-HEX,SECURITY,SIGNAL")  # nobody waits for a scan


def test_networks_without_networkmanager():
    stopped = NetworkManager(run=lambda args, stdin: Result(8, "", "Error: NetworkManager is not running."), machine_id=MACHINE_ID)
    with pytest.raises(CommandFailed):
        stopped.networks()


# --- remove ------------------------------------------------------------------------------


def test_remove_deletes_only_our_profile_after_a_backup(fake, backend, backup_dir):
    fake.add_foreign_profile("11111111-2222-3333-4444-555555555555", "Wired connection 1")
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    profile_file = fake.profiles[uid]["file"]

    assert backend.remove(WIRED, MACHINE) is True

    assert fake.commands("connection", "delete") == [["connection", "delete", "uuid", uid]]
    assert list(fake.profiles) == ["11111111-2222-3333-4444-555555555555"]
    (directory,) = backup_dir.iterdir()
    assert (directory / profile_file.relative_to(profile_file.anchor)).is_file()
    assert backend.remove(WIRED, MACHINE) is False


# --- status ----------------------------------------------------------------------------------


def test_status_not_configured(backend):
    assert backend.status(WIRED, MACHINE).state is State.NOT_CONFIGURED


def test_status_connected(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    assert backend.status(WIRED, MACHINE).state is State.CONNECTED


def test_status_connecting(fake, backend):
    fake.devices["eno1"][1] = "unavailable"
    backend.apply(WIRED, MACHINE, ttls())
    fake.activate("eno1", backend.profile_uuid(WIRED, MACHINE), "60 (need-auth)")
    assert backend.status(WIRED, MACHINE).state is State.CONNECTING


def test_status_after_a_failed_login_and_after_one_that_works(fake, backend, logins):
    """NetworkManager itself no longer knows about the failure, so the daemon's record of it is used (Q58)."""
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    del fake.active["eno1"]
    fake.device_info["eno1"] = {"GENERAL.STATE": "30 (disconnected)", "GENERAL.REASON": "0 (No reason given)"}
    assert backend.status(WIRED, MACHINE) == Status(State.DISCONNECTED)

    logins.failed(uid, "the login was refused", refused=True)
    assert backend.status(WIRED, MACHINE) == Status(State.FAILED, "the login was refused", refused=True)
    fake.activate("eno1", uid, "50 (connecting (configuring))")  # NetworkManager tries again
    assert backend.status(WIRED, MACHINE) == Status(State.CONNECTING, "the login was refused", refused=True)
    fake.activate("eno1", uid)
    logins.worked(uid)
    assert backend.status(WIRED, MACHINE) == Status(State.CONNECTED)


def test_status_when_networkmanager_missed_a_refusal(fake, backend, logins):
    backend.apply(WIRED, MACHINE, ttls())
    logins.asked_again(backend.profile_uuid(WIRED, MACHINE), refused=True)
    status = backend.status(WIRED, MACHINE)
    assert (status.state, status.refused) == (State.CONNECTED, True)


def test_status_failed_while_another_profile_is_in_use(fake, backend, logins):
    """On Pardus, the default cable profile takes over after a failure (#29)."""
    backend.apply(WIRED, MACHINE, ttls())
    logins.failed(backend.profile_uuid(WIRED, MACHINE), "no answer within 75 seconds")
    fake.add_foreign_profile("11111111-2222-3333-4444-555555555555", "Wired connection 1")
    fake.activate("eno1", "11111111-2222-3333-4444-555555555555")
    assert backend.status(WIRED, MACHINE) == Status(State.FAILED, "no answer within 75 seconds")


def test_status_is_disconnected_with_the_cable_out_even_after_a_failure(fake, backend, logins):
    backend.apply(WIRED, MACHINE, ttls())
    logins.failed(backend.profile_uuid(WIRED, MACHINE), "the login was refused")
    del fake.active["eno1"]
    fake.device_info["eno1"] = {"GENERAL.STATE": "20 (unavailable)", "GENERAL.REASON": "40 (Carrier/link changed)"}
    assert backend.status(WIRED, MACHINE) == Status(State.DISCONNECTED, "Carrier/link changed")


def test_status_wifi_failed(fake, backend, logins):
    fake.ssids = []
    backend.apply(WIFI, MACHINE, ttls())
    logins.failed(backend.profile_uuid(WIFI, MACHINE), "the login was refused")
    assert backend.status(WIFI, MACHINE) == Status(State.FAILED, "the login was refused")


def test_a_changed_or_deleted_profile_forgets_its_failure(fake, backend, logins):
    fake.ssids = []
    backend.apply(WIFI, MACHINE, ttls())
    uid = backend.profile_uuid(WIFI, MACHINE)
    logins.failed(uid, "the login was refused")
    backend.apply(WIFI, MACHINE, ttls())  # the same settings: it still counts
    assert backend.status(WIFI, MACHINE).state is State.FAILED
    backend.apply(WIFI, MACHINE, ttls(password=NEW_PASSWORD))
    assert backend.status(WIFI, MACHINE).state is State.DISCONNECTED
    logins.failed(uid, "the login was refused")
    backend.remove(WIFI, MACHINE)
    assert logins.failure(uid) is None


def test_status_disconnected_when_another_profile_is_active(fake, backend):
    fake.devices["eno1"][1] = "unavailable"
    backend.apply(WIRED, MACHINE, ttls())
    fake.add_foreign_profile("11111111-2222-3333-4444-555555555555", "Wired connection 1")
    fake.activate("eno1", "11111111-2222-3333-4444-555555555555")
    assert backend.status(WIRED, MACHINE).state is State.DISCONNECTED


def test_status_wifi_not_in_use(fake, backend):
    fake.ssids = []
    backend.apply(WIFI, MACHINE, ttls())
    assert backend.status(WIFI, MACHINE).state is State.DISCONNECTED


def test_status_wifi_connected(fake, backend):
    backend.apply(WIFI, MACHINE, ttls())
    assert backend.status(WIFI, MACHINE).state is State.CONNECTED


# --- owners: one profile each (Q45) -----------------------------------------------------------


def test_each_owner_gets_its_own_profile_and_secrets(fake, backend):
    backend.apply(WIRED, MACHINE, tls(private_key_password=KEY_PASSWORD))
    backend.apply(WIRED, ALICE, ttls())
    backend.apply(WIRED, ANY_USER, ttls(identity="guest@example.org", password=NEW_PASSWORD))

    machine, alice, anyone = (backend.profile_uuid(WIRED, owner) for owner in (MACHINE, ALICE, ANY_USER))
    assert len({machine, alice, anyone}) == 3
    assert fake.profile(machine)["connection.id"] == "pardus-connector-eno1 (pc1)"
    assert fake.profile(alice)["connection.id"] == "pardus-connector-eno1 (alice)"
    assert fake.profile(anyone)["connection.id"] == "pardus-connector-eno1 (users)"
    # the user profiles didn't touch the machine's secret
    assert fake.profile(machine)["802-1x.private-key-password"] == KEY_PASSWORD
    assert fake.profile(alice)["802-1x.password"] == PASSWORD
    assert fake.profile(anyone)["802-1x.password"] == NEW_PASSWORD


def test_user_profiles_dont_connect_by_themselves(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, ALICE, ttls(identity="alice2@example.org"), connect=False)

    assert fake.profile(backend.profile_uuid(WIRED, MACHINE))["connection.autoconnect"] == "yes"
    assert fake.profile(backend.profile_uuid(WIRED, ALICE))["connection.autoconnect"] == "no"
    assert len(fake.commands("--wait")) == 1  # only the machine's was connected
    assert fake.active["eno1"] == backend.profile_uuid(WIRED, MACHINE)


def test_removing_a_user_profile_keeps_the_machine_one(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, ALICE, ttls(), connect=False)

    assert backend.remove(WIRED, ALICE) is True
    assert list(fake.profiles) == [backend.profile_uuid(WIRED, MACHINE)]
    assert backend.status(WIRED, MACHINE).state is State.CONNECTED


def test_status_of_a_user_profile_while_the_machine_one_is_in_use(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    assert backend.status(WIRED, ALICE).state is State.NOT_CONFIGURED
    backend.apply(WIRED, ALICE, ttls(), connect=False)
    assert backend.status(WIRED, ALICE).state is State.DISCONNECTED
    assert backend.status(WIRED, MACHINE).state is State.CONNECTED


def test_a_named_users_profile_is_limited_to_that_user(fake, backend):
    for owner in (MACHINE, ALICE, ANY_USER, Owner.for_user("bob@corp.example")):
        backend.apply(WIRED, owner, ttls())
    permissions = {o: fake.profile(backend.profile_uuid(WIRED, o))["connection.permissions"] for o in (MACHINE, ALICE, ANY_USER)}
    assert permissions == {MACHINE: "", ALICE: "user:alice", ANY_USER: ""}
    bob = fake.profile(backend.profile_uuid(WIRED, Owner.for_user("bob@corp.example")))
    assert bob["connection.permissions"] == "user:bob@corp.example"
    assert backend.apply(WIRED, ALICE, ttls()) is False


def test_a_profile_from_before_the_limit_gets_it(fake, backend):
    backend.apply(WIRED, ALICE, ttls())
    uid = backend.profile_uuid(WIRED, ALICE)
    fake.profile(uid)["connection.permissions"] = ""
    assert backend.apply(WIRED, ALICE, ttls()) is True
    assert fake.profile(uid)["connection.permissions"] == "user:alice"


def test_a_failed_machine_profile_doesnt_mark_user_profiles_failed(fake, backend, logins):
    backend.apply(WIRED, ALICE, ttls())
    fake.up_results = [4]
    with pytest.raises(AuthenticationFailed):
        backend.apply(WIRED, MACHINE, ttls())
    logins.failed(backend.profile_uuid(WIRED, MACHINE), "the login was refused")

    assert backend.status(WIRED, MACHINE).state is State.FAILED
    assert backend.status(WIRED, ALICE).state is State.DISCONNECTED


def test_stored_secrets(fake, backend):
    assert backend.stored_secrets(WIRED, MACHINE) == {}
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIFI, MACHINE, tls(private_key_password=KEY_PASSWORD))
    backend.apply(WIFI, ALICE, tls())

    assert backend.stored_secrets(WIRED, MACHINE) == {"password": PASSWORD}
    assert backend.stored_secrets(WIFI, MACHINE) == {"private_key_password": KEY_PASSWORD}
    assert backend.stored_secrets(WIFI, ALICE) == {}  # an unencrypted key: nothing stored


def test_stored_secrets_reapplied_change_nothing(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    secrets = backend.stored_secrets(WIRED, MACHINE)
    assert backend.apply(WIRED, MACHINE, ttls(password=secrets["password"])) is False


def test_owner():
    assert str(MACHINE) == "machine"
    assert str(ALICE) == "user:alice"
    assert str(ANY_USER) == "user:*"
    assert Owner("user", "alice") == ALICE  # the scope may be given as text
    with pytest.raises(ValueError):
        Owner("machine", "alice")
    with pytest.raises(ValueError):
        Owner("nobody")
    for bad in ("", "a:b", "a/b", "a b", "..", "a\nb"):
        with pytest.raises(ValueError):
            Owner.for_user(bad)


# --- names (Q50, Q52, Q55) -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "owner", "name"),
    [
        (WIFI, MACHINE, "Corp (pc1)"),
        (WIFI, ALICE, "Corp (alice)"),
        (WIFI, ANY_USER, "Corp (users)"),
        (WIRED, MACHINE, "CORP-eno1 (pc1)"),
        (WIRED, ALICE, "CORP-eno1 (alice)"),
        (WIRED, Owner.for_user("alice@corp.example"), "CORP-eno1 (alice@corp.example)"),
        (WIRED, ANY_USER, "CORP-eno1 (users)"),
    ],
)
def test_names(fake, target, owner, name):
    backend = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, cable_prefix="CORP", host_name=lambda: HOST_NAME)
    backend.apply(target, owner, ttls())
    assert fake.profile(backend.profile_uuid(target, owner))["connection.id"] == name


@pytest.mark.parametrize(
    ("host_name", "name"),
    [
        ("pc1", "Corp (pc1)"),
        ("pc1.example.org", "Corp (pc1)"),
        ("PC-1.example.org\n", "Corp (PC-1)"),
        # no usable name: never a reason to stay off the network
        ("", "Corp (machine)"),
        (".example.org", "Corp (machine)"),
        ("localhost", "Corp (machine)"),
        ("localhost.localdomain", "Corp (machine)"),
        ("(none)", "Corp (machine)"),
        ("pc\x1b1", "Corp (machine)"),
        ("pc\udcff", "Corp (machine)"),  # not UTF-8, as Python reads it
    ],
)
def test_the_machine_name_is_the_short_host_name(fake, host_name, name):
    backend = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, host_name=lambda: host_name)
    assert backend.apply(WIFI, MACHINE, ttls()) is True
    assert fake.profile(backend.profile_uuid(WIFI, MACHINE))["connection.id"] == name


def test_a_machine_profiles_name_never_holds_a_user_name(fake, backend):
    for owner in (MACHINE, ALICE, ANY_USER):
        backend.apply(WIRED, owner, ttls(identity="alice"))
    assert fake.profile(backend.profile_uuid(WIRED, MACHINE))["connection.id"] == "pardus-connector-eno1 (pc1)"


def test_renaming_the_machine_renames_only_its_profiles_without_reconnecting(fake, backup_dir):
    names = ["pc1"]
    backend = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, host_name=lambda: names[-1])
    for owner in (MACHINE, ALICE, ANY_USER):
        backend.apply(WIRED, owner, ttls(), connect=owner is MACHINE)
    names.append("pc2")

    assert backend.apply(WIRED, MACHINE, ttls()) is True
    assert backend.apply(WIRED, ALICE, ttls(), connect=False) is False
    assert backend.apply(WIRED, ANY_USER, ttls(), connect=False) is False

    shown = [fake.profile(backend.profile_uuid(WIRED, owner))["connection.id"] for owner in (MACHINE, ALICE, ANY_USER)]
    assert shown == ["pardus-connector-eno1 (pc2)", "pardus-connector-eno1 (alice)", "pardus-connector-eno1 (users)"]
    assert len(fake.commands("--wait")) == 1  # only the first apply connected
    assert len(list(backup_dir.iterdir())) == 1


def test_the_host_name_comes_from_the_system_by_default(fake):
    backend = NetworkManager(run=fake, machine_id=MACHINE_ID)
    assert backend._host_name is nm_module.socket.gethostname


@pytest.mark.parametrize("prefix", ["", "a b", "a/b", None])
def test_a_wrong_cable_prefix_is_refused(fake, prefix):
    with pytest.raises(ValueError):
        NetworkManager(run=fake, cable_prefix=prefix)


def test_a_new_prefix_renames_the_profile_without_reconnecting(fake, backend, backup_dir):
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    old_file, before = fake.profiles[uid]["file"], dict(fake.profile(uid))
    old_content = old_file.read_text()
    renamed = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, cable_prefix="CORP", host_name=lambda: HOST_NAME)

    assert renamed.apply(WIRED, MACHINE, ttls()) is True

    assert fake.profile(uid) == before | {"connection.id": "CORP-eno1 (pc1)"}
    assert fake.commands("connection", "modify") == [["connection", "modify", "uuid", uid, "connection.id", "CORP-eno1 (pc1)"]]
    assert len(fake.commands("--wait")) == 1  # only the first apply connected
    assert renamed.status(WIRED, MACHINE).state is State.CONNECTED
    (directory,) = backup_dir.iterdir()
    assert (directory / old_file.relative_to(old_file.anchor)).read_text() == old_content
    assert renamed.apply(WIRED, MACHINE, ttls()) is False  # and nothing more to do


def test_a_new_prefix_with_a_failed_change_keeps_the_new_name_and_the_old_settings(fake, backend):
    backend.apply(WIRED, MACHINE, ttls())
    uid = backend.profile_uuid(WIRED, MACHINE)
    before = dict(fake.profile(uid))
    renamed = NetworkManager(run=fake, supplicant_feed=fake.follow, machine_id=MACHINE_ID, cable_prefix="CORP", host_name=lambda: HOST_NAME)
    fake.up_results = [4, 0]

    with pytest.raises(AuthenticationFailed):
        renamed.apply(WIRED, MACHINE, ttls(identity="bob@example.org"))
    assert fake.profile(uid) == before | {"connection.id": "CORP-eno1 (pc1)"}


def test_an_ssid_with_edge_spaces_isnt_renamed_every_time(fake, backend):
    fake.ssids = [" Corp "]
    backend.apply(Target.wifi(" Corp "), MACHINE, ttls())
    assert backend.apply(Target.wifi(" Corp "), MACHINE, ttls()) is False


def test_another_connection_with_the_same_name_is_left_alone(fake, backend):
    foreign = "11111111-2222-3333-4444-555555555555"
    fake.add_foreign_profile(foreign, "Corp (pc1)")
    before = dict(fake.profile(foreign))

    backend.apply(WIFI, MACHINE, ttls())
    backend.apply(WIFI, MACHINE, ttls(identity="bob@example.org"))
    assert fake.profile(foreign) == before
    assert fake.profile(backend.profile_uuid(WIFI, MACHINE))["connection.id"] == "Corp (pc1)"

    assert backend.remove(WIFI, MACHINE) is True
    assert list(fake.profiles) == [foreign]
    assert backend.remove(WIFI, MACHINE) is False


# --- switching (#41) ------------------------------------------------------------------------------


@pytest.fixture
def both(fake, backend):
    """A machine and a user profile for the cable, with the machine's in use."""
    backend.apply(WIRED, MACHINE, ttls())
    backend.apply(WIRED, ALICE, ttls(identity="alice2@example.org"), connect=False)
    return backend


def test_connecting_a_user_and_the_machine_again(fake, both):
    assert both.connect(WIRED, ALICE) is True
    assert both.status(WIRED, ALICE).state is State.CONNECTED
    assert both.status(WIRED, MACHINE).state is State.DISCONNECTED
    assert both.connect(WIRED, MACHINE) is True
    assert both.status(WIRED, MACHINE).state is State.CONNECTED


def test_connecting_where_there_is_no_network(fake, both):
    fake.devices["eno1"][1] = "unavailable"
    fake.ssids = []
    both.apply(WIFI, ALICE, ttls(), connect=False)
    assert both.connect(WIRED, ALICE) is False
    assert both.connect(WIFI, ALICE) is False


@pytest.mark.parametrize(
    ("log", "seconds", "error"),
    [
        (REFUSED, 45, AuthenticationFailed(interface="eno1", reason="the login was refused")),
        (NO_ANSWER, 45, AuthenticationTimeout(interface="eno1", seconds=45)),
        (NO_ANSWER, 44.7, AuthenticationTimeout(interface="eno1", seconds=45)),
    ],
)
def test_a_users_login_that_fails(fake, both, log, seconds, error):
    fake.fail_like_nm_1_52(log, seconds)
    with pytest.raises(type(error)) as caught:
        both.connect(WIRED, ALICE)
    assert caught.value.values == error.values


def test_a_cable_pulled_out_during_a_login_isnt_a_failed_login(fake, both, backup_dir):
    def pull(args, stdin=None):
        if args[0] == "--wait":
            fake.devices["eno1"][1:] = ["unavailable", ""]
            return Result(4, "", "Error: Connection activation failed: The base network connection was interrupted\n")
        return fake(args, stdin)

    both._run = pull
    assert both.connect(WIRED, ALICE) is False
    fake.devices["eno1"][1:] = ["disconnected", ""]
    assert both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD)) is True  # nothing speaks against the new settings
    assert fake.profile(both.profile_uuid(WIRED, ALICE))["802-1x.password"] == NEW_PASSWORD


def test_a_users_password_is_sent_only_once(fake, both):
    """wpa_supplicant sends a refused password again after 60 seconds, and NetworkManager tries 3 times by default."""
    alice = fake.profile(both.profile_uuid(WIRED, ALICE))
    assert alice["connection.auth-retries"] == "1"
    assert int(alice["802-1x.auth-timeout"]) < 60
    machine = fake.profile(both.profile_uuid(WIRED, MACHINE))
    assert "connection.auth-retries" not in machine
    assert machine["802-1x.auth-timeout"] == "75"


# --- a user's login ends at the first refusal (Q61, #48) ---


@pytest.fixture
def wifi_too(both):
    both.apply(WIFI, MACHINE, ttls())
    both.apply(WIFI, ALICE, ttls(), connect=False)
    return both


@pytest.mark.parametrize(("target", "device"), [(WIRED, "eno1"), (WIFI, "wlp2s0")])
@pytest.mark.parametrize(
    ("log", "reason"),
    [
        (REFUSED, "the login was refused"),
        (WRONG_SERVER, "the server's certificate was not accepted (Domain mismatch)"),
    ],
)
def test_a_refusal_ends_a_users_login_at_once(fake, wifi_too, logins, caplog, target, device, log, reason):
    fake.live = [log.replace("eno1", device)]
    with pytest.raises(AuthenticationFailed) as caught:
        wifi_too.connect(target, ALICE)
    assert caught.value.values == {"interface": device, "reason": reason}
    alice = wifi_too.profile_uuid(target, ALICE)
    assert fake.commands("connection", "down") == [["connection", "down", "uuid", alice]]
    assert device not in fake.active
    assert wifi_too.status(target, ALICE) == Status(State.FAILED, reason, refused=log == REFUSED)
    assert f"802.1X on {device} with profile" in caplog.text
    assert wifi_too.connect(target, ALICE) is True


def test_a_refused_change_ends_at_once_and_goes_back(fake, both):
    both.connect(WIRED, ALICE)
    fake.live = [REFUSED]
    with pytest.raises(AuthenticationFailed):
        both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD))
    assert len(fake.commands("connection", "down")) == 1
    assert fake.profile(both.profile_uuid(WIRED, ALICE))["802-1x.password"] == PASSWORD
    assert both.status(WIRED, ALICE).state is State.CONNECTED


def test_old_settings_that_are_refused_too_end_at_once(fake, both):
    both.connect(WIRED, ALICE)
    fake.live = [REFUSED, REFUSED]
    with pytest.raises(AuthenticationFailed):
        both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD))
    assert len(fake.commands("connection", "down")) == 2


ANOTHER_DEVICE = REFUSED.replace("eno1", "eno2")
STILL_RUNNING = REFUSED.replace("eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed\n", "")


@pytest.mark.parametrize("log", [NO_ANSWER, ANOTHER_DEVICE, STILL_RUNNING, REFUSED_BY_POLICY, "", "x\n: \neno1\neno1: \n"])
def test_nothing_else_ends_a_users_login(fake, both, log):
    """A failure without a start is from an earlier login, or wpa_supplicant only gave up waiting.

    While the login runs, its success may still come after the server's certificate.
    """
    fake.live, fake.live_ending = [log], "timeout"
    fake.up_seconds, fake.fail_reason, fake.fail_error = 45, "0 (No reason given)", NO_SECRETS
    fake.supplicant_log = NO_ANSWER
    with pytest.raises(AuthenticationTimeout) as caught:
        both.connect(WIRED, ALICE)
    assert caught.value.values == {"interface": "eno1", "seconds": 45}
    assert fake.commands("connection", "down") == []


def test_the_machines_login_isnt_cut_short(fake, both):
    """Nothing better is there to go back to, so NetworkManager goes on trying."""

    def follow(since):
        raise AssertionError("pardus-connector follows the machine's login")

    both._supplicant_feed = follow
    fake.live, fake.live_ending = [REFUSED], "success"
    assert both.connect(WIRED, MACHINE) is True
    assert fake.commands("connection", "down") == []


def test_a_message_that_comes_when_the_login_is_over_ends_nothing(fake, both):
    """It must not take down the connection that is in use by then."""
    real = fake.follow

    @contextmanager
    def late(since):
        with real(since) as messages:
            feed = fake.feed
            yield messages
            for line in REFUSED.splitlines(keepends=True):
                feed.put(line)

    both._supplicant_feed = late
    assert both.connect(WIRED, ALICE) is True
    assert fake.commands("connection", "down") == []
    assert both.status(WIRED, ALICE).state is State.CONNECTED


def test_a_login_that_ends_by_itself_while_we_end_it(fake, both):
    """nmcli says that it isn't active any more, and why it failed is found out as always."""

    def run(args, stdin=None):
        if args[:2] == ["connection", "down"]:
            fake.active.clear()
        return fake(args, stdin)

    both._run = run
    fake.live = [REFUSED]
    fake.fail_reason, fake.fail_error, fake.supplicant_log = "0 (No reason given)", NO_SECRETS, REFUSED
    with pytest.raises(AuthenticationFailed) as caught:
        both.connect(WIRED, ALICE)
    assert caught.value.values["reason"] == "the login was refused"


def test_a_login_that_cant_be_ended_goes_on(fake, both):
    """Whatever comes of it then is the result, here a server that accepts the user after all."""
    attempts = []

    def run(args, stdin=None):
        if args[:2] == ["connection", "down"]:
            attempts.append(args)
            fake.reacted.set()
            return Result(1, "", "Error: timeout expired")
        return fake(args, stdin)

    both._run = run
    fake.live, fake.live_ending = [REFUSED], "success"
    assert both.connect(WIRED, ALICE) is True
    assert len(attempts) == 1
    assert both.status(WIRED, ALICE).state is State.CONNECTED


@pytest.mark.parametrize("broken", ["not installed", "ends at once"])
def test_without_the_journal_a_users_login_works_as_before(fake, both, monkeypatch, caplog, broken):
    class Ended:
        stdout = ()
        terminate = wait = lambda self: None

    def popen(*args, **kwargs):
        if broken == "not installed":
            raise FileNotFoundError("journalctl")
        return Ended()

    monkeypatch.setattr(supplicant.subprocess, "Popen", popen)
    both._supplicant_feed = supplicant.follow_supplicant_log
    assert both.connect(WIRED, ALICE) is True
    fake.fail_like_nm_1_52(REFUSED, 45)
    with pytest.raises(AuthenticationFailed):
        both.connect(WIRED, ALICE)
    assert ("can't follow wpa_supplicant's messages" in caplog.text) is (broken == "not installed")


def test_changing_the_machines_profile_without_connecting(fake, both):
    both.connect(WIRED, ALICE)
    connected = len(fake.commands("--wait"))
    assert both.apply(WIRED, MACHINE, ttls(identity="new@example.org"), connect=False) is True
    assert fake.profile(both.profile_uuid(WIRED, MACHINE))["802-1x.identity"] == "new@example.org"
    assert len(fake.commands("--wait")) == connected
    assert both.status(WIRED, ALICE).state is State.CONNECTED


def test_a_users_failed_change_goes_back_to_settings_that_worked(fake, both):
    both.connect(WIRED, ALICE)
    before = dict(fake.profile(both.profile_uuid(WIRED, ALICE)))
    fake.up_results = [4, 0]
    with pytest.raises(AuthenticationFailed):
        both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD))
    assert fake.profile(both.profile_uuid(WIRED, ALICE)) == before
    assert both.status(WIRED, ALICE).state is State.CONNECTED


def test_a_users_old_password_isnt_tried_again_if_it_didnt_work(fake, both):
    """She mistyped the new one, and the old one has expired."""
    fake.up_results = [4]
    with pytest.raises(AuthenticationFailed):
        both.apply(WIRED, ALICE, ttls(password=NEW_PASSWORD))
    alice = both.profile_uuid(WIRED, ALICE)
    assert len([args for args in fake.commands("--wait") if alice in args]) == 1
    assert fake.profile(alice)["802-1x.password"] == PASSWORD


def test_disconnecting(fake, both):
    both.disconnect(WIRED, ALICE)  # not in use
    assert fake.commands("connection", "down") == []
    both.connect(WIRED, ALICE)
    both.disconnect(WIRED, ALICE)
    assert both.status(WIRED, ALICE).state is State.DISCONNECTED


def test_where_a_connection_can_be_made(fake, backend):
    assert backend.can_connect(WIRED) is True
    assert backend.can_connect(WIFI) is True
    fake.add_foreign_profile("11111111-2222-3333-4444-555555555555", "Home")
    fake.activate("eno1", "11111111-2222-3333-4444-555555555555")
    fake.activate("wlp2s0", "11111111-2222-3333-4444-555555555555")
    assert backend.can_connect(WIRED) is True  # a cable leads to one network
    assert backend.can_connect(WIFI) is False  # the user chose another one
    fake.devices["eno1"][1] = "unavailable"
    fake.devices["wlp2s0"][1:] = ["disconnected", ""]
    fake.ssids = ["Home"]
    assert backend.can_connect(WIRED) is False
    assert backend.can_connect(WIFI) is False


# --- nmcli ------------------------------------------------------------------------------------


def test_profile_uuid_is_stable_and_per_target_owner_and_machine(fake):
    one = NetworkManager(run=fake, machine_id="a" * 32)
    again = NetworkManager(run=fake, machine_id="a" * 32)
    other_machine = NetworkManager(run=fake, machine_id="b" * 32)
    assert one.profile_uuid(WIRED, MACHINE) == again.profile_uuid(WIRED, MACHINE)
    assert one.profile_uuid(WIRED, MACHINE) != one.profile_uuid(WIFI, MACHINE)
    assert one.profile_uuid(WIRED, MACHINE) != other_machine.profile_uuid(WIRED, MACHINE)
    owners = {one.profile_uuid(WIRED, owner) for owner in (MACHINE, ALICE, ANY_USER, Owner.for_user("bob"))}
    assert len(owners) == 4


def test_machine_id_is_read_from_the_system_file(fake, tmp_path, monkeypatch):
    machine_id = tmp_path / "machine-id"
    machine_id.write_text("c" * 32 + "\n")
    monkeypatch.setattr(nm_module.utils, "MACHINE_ID_FILE", machine_id)
    from_file = NetworkManager(run=fake).profile_uuid(WIRED, MACHINE)
    assert from_file == NetworkManager(run=fake, machine_id="c" * 32).profile_uuid(WIRED, MACHINE)


def test_nmcli_runs_without_a_shell_in_the_c_utf8_locale(monkeypatch):
    seen = {}
    monkeypatch.setenv("LANGUAGE", "tr")

    def fake_run(command, **kwargs):
        seen.update(command=command, **kwargs)
        return subprocess.CompletedProcess(command, 0, b"out", b"")

    monkeypatch.setattr(supplicant.subprocess, "run", fake_run)
    result = nm_module.run_nmcli(["--terse", "device"], "input")

    assert seen["command"] == ["nmcli", "--terse", "device"]
    assert seen.get("shell", False) is False
    assert seen["env"]["LC_ALL"] == "C.UTF-8"  # in plain "C", nmcli prints "?" for every non-ASCII character
    assert "LANGUAGE" not in seen["env"]
    assert seen["input"] == b"input"
    assert result == Result(0, "out", "")


def test_the_supplicant_log_is_read_from_the_journal(monkeypatch):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, REFUSED.encode() if "--unit" in command else b"", b"")

    monkeypatch.setattr(supplicant.subprocess, "run", fake_run)
    assert supplicant.read_supplicant_log(1797834000.25, 1797834075.5) == REFUSED
    assert commands[0] == ["journalctl", "--sync"]
    assert commands[1][0] == "journalctl"
    assert commands[1][-6:-2] == ["--unit", "wpa_supplicant", "--since", "@1797834000.250000"]
    assert commands[1][-2:] == ["--until", "@1797834075.600000"]  # its last messages may take a moment to get there


def test_the_supplicant_log_is_followed_until_the_login_is_over(monkeypatch):
    """With a stand-in for journalctl that goes on for ever."""
    commands, processes, real = [], [], REAL_POPEN

    def popen(command, **kwargs):
        commands.append(command)
        script = "printf 'eno1: CTRL-EVENT-EAP-STARTED x\\neno1: \\377\\neno1: CTRL-EVENT-EAP-FAILURE x\\n'; exec sleep 60"
        processes.append(real(["sh", "-c", script], **kwargs))
        return processes[-1]

    monkeypatch.setattr(supplicant.subprocess, "Popen", popen)
    with supplicant.follow_supplicant_log(1797834000.25) as messages:
        assert supplicant.refusal(messages, "eno1") == "the login was refused"
        assert processes[0].poll() is None
    assert processes[0].returncode is not None
    assert list(messages) == []
    assert commands[0][0] == "journalctl"
    assert commands[0][-6:] == ["--unit", "wpa_supplicant", "--since", "@1797834000.250000", "--no-tail", "--follow"]


@pytest.mark.parametrize(
    ("line", "fields"),
    [
        ("eno1:ethernet:connected:pardus-connector-eno1", ["eno1", "ethernet", "connected", "pardus-connector-eno1"]),
        ("uuid:/etc/NetworkManager/system-connections/a\\:b.nmconnection", ["uuid", "/etc/NetworkManager/system-connections/a:b.nmconnection"]),
        ("back\\\\slash:x", ["back\\slash", "x"]),
    ],
)  # fmt: skip
def test_terse_lines_are_split_on_unescaped_colons(line, fields):
    assert nm_module._split(line) == fields


def test_only_a_refusal_of_this_machine_counts_for_its_certificate():
    from pardus_connector.backends.supplicant import refuses_us

    assert refuses_us("the login was refused") is True
    assert refuses_us("the server's certificate was not accepted (Domain mismatch)") is False
    assert refuses_us(None) is False and refuses_us("") is False


def test_the_backend_asks_the_helper(fake):
    backend = NetworkManager(run=fake, machine_id=MACHINE_ID, private_files=lambda: True)
    assert backend.checks_private_files() is True


# --- files that were moved (#100) ---------------------------------------------------------------


def test_moved_files_are_found_without_reconnecting(fake, backend, backup_dir):
    backend.apply(WIFI, MACHINE, tls())
    uid = backend.profile_uuid(WIFI, MACHINE)
    fake.calls.clear()
    moved = {Path("/var/lib/pardus-connector"): Path("/srv/new"), Path("/etc/pardus"): Path("/srv/wrong")}

    assert backend.move_files(WIFI, MACHINE, moved) is True
    changed = fake.commands("connection", "modify")
    assert changed == [
        ["connection", "modify", "uuid", uid, "802-1x.client-cert", "/srv/new/cert.pem", "802-1x.private-key", "/srv/new/key.pem"]
    ]  # and not the CA certificate, whose directory only starts with the same letters
    assert not fake.commands("--wait") and not fake.commands("connection", "down")
    assert len(list(backup_dir.iterdir())) == 1
    assert backend.move_files(WIFI, MACHINE, moved) is False
    assert len(list(backup_dir.iterdir())) == 1


def test_a_profile_without_a_connection_has_no_files_to_move(fake, backend):
    assert backend.move_files(WIFI, MACHINE, {Path("/var/lib/pardus-connector"): Path("/srv/new")}) is False
    assert not fake.commands("connection", "modify")


# --- running commands ----------------------------------------------------------------------------------


def test_output_with_half_a_character_is_no_error(monkeypatch):
    """nmcli's editor cuts a long password anywhere when it echoes it (seen in the lab, #108)."""
    monkeypatch.setattr(subprocess, "Popen", REAL_POPEN)
    result = run_command([sys.executable, "-c", r"import sys; sys.stdout.buffer.write(b'\x9b x\r\nError: \xc5\x9f\n')"])
    assert (result.returncode, result.stdout) == (0, "\ufffd x\nError: ş\n")


def test_input_and_output_are_utf_8(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", REAL_POPEN)
    result = run_command([sys.executable, "-c", "import sys; b = sys.stdin.buffer.read(); sys.stderr.buffer.write(b)"], "ş漢\n")
    assert (result.stdout, result.stderr) == ("", "ş漢\n")
    assert run_command([sys.executable, "-c", "pass"]).stdout == ""


# --- the login to the PC (#113) -------------------------------------------------------------------


@pytest.mark.parametrize("password", ["logins-s3cret", " şifre with spaces ", "tab\there"])
def test_a_login_is_stored_for_that_person_alone_and_never_backed_up(fake, backend, backup_dir, password):
    assert backend.stored_login(WIRED, ANY_USER) is None
    settings = ttls(identity="alice@example.org", password=password, person="alice")
    assert backend.apply(WIRED, ANY_USER, settings, connect=False) is True
    assert fake.profile(backend.profile_uuid(WIRED, ANY_USER))["connection.permissions"] == "user:alice"  # Q88
    assert backend.stored_login(WIRED, ANY_USER) == Login("alice", "alice@example.org", password)
    assert backend.apply(WIRED, ANY_USER, settings, connect=False) is False

    assert backend.apply(WIRED, ANY_USER, ttls(password="another", person="alice"), connect=False) is True
    assert backend.remove(WIRED, ANY_USER, back_up=False) is True
    assert backend.stored_login(WIRED, ANY_USER) is None
    assert not backup_dir.exists()
    assert password not in " ".join(fake.all_arguments())


def test_a_named_users_login_is_stored_for_the_account_that_logged_in(fake, backend):
    backend.apply(WIRED, ALICE, ttls(person="alice@example.org"), connect=False)
    assert fake.profile(backend.profile_uuid(WIRED, ALICE))["connection.permissions"] == "user:alice@example.org"


def test_a_login_with_a_certificate_is_stored_for_that_person_alone(fake, backend, backup_dir, pki):
    """#116: its files stay where they are, and no copy of the connection is kept."""
    key = pki.key()
    certificate, private = pki.cert_file(pki.certificate(key)), pki.key_file(key)
    settings = EapSettings(
        method=EapMethod.TLS, identity="alice@example.org", client_cert=certificate, private_key=private,
        check_server=False, person="alice",
    )  # fmt: skip
    assert backend.apply(WIRED, ANY_USER, settings, connect=False) is True
    assert fake.profile(backend.profile_uuid(WIRED, ANY_USER))["connection.permissions"] == "user:alice"
    login = Login("alice", "alice@example.org", client_cert=certificate, private_key=private)
    assert backend.stored_login(WIRED, ANY_USER) == login
    assert backend.apply(WIRED, ANY_USER, settings, connect=False) is False
    assert backend.apply(WIRED, ANY_USER, ttls(password="the-password", person="alice"), connect=False) is True
    assert backend.stored_login(WIRED, ANY_USER).client_cert is None and not backup_dir.exists()
