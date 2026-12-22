"""The command ``pact`` (#58), with a fake client that keeps its profiles in a temporary directory."""

import dataclasses
import gettext
import grp
import os
import pwd
import subprocess
import sys
from types import SimpleNamespace

import click
import pytest
from click.testing import CliRunner
from fakes import Dummy, FakeBackend, MachineOnly
from test_i18n import TR_PO, compile_po

from pact import utils as root_utils
from pact.backends import State, Status, Target
from pact.cli import commands, utils
from pact.cli.__main__ import run
from pact.cli.agent import Agent
from pact.cli.utils import Checker, Fixer
from pact.client import CertificateInfo, Client, ConnectorInfo, DnsName, ProfileInfo
from pact.connectors import Field, FieldKind, Problem, Scope
from pact.errors import (
    AccessDenied,
    AuthenticationFailed,
    CertificateRequestWaiting,
    DnsHostNameNotChanged,
    OnlyTheirOwn,
    ProfileNotFound,
    ServiceUnavailable,
)
from pact.profiles import Profile, Profiles

SECRET = "s3cret-pass"
ME = pwd.getpwuid(os.getuid()).pw_name


class Colourful(Dummy):
    """A connector the CLI knows nothing about, with field names that pact's own options have too."""

    name = "colourful"
    label = "Colourful"
    fields = (
        Field("colour", FieldKind.CHOICE, "Colour", choices=("red", "blue")),
        Field("user", FieldKind.TEXT, "Remote user", required=False),
        Field("pin", FieldKind.TEXT, "PIN", required=False, secret=True),
    )

    def build(self, settings, scope):
        return None


class FakeClient:
    """Does what the daemon does, without a bus. ``own`` tells which profiles are the caller's."""

    def __init__(self, own=lambda profile: profile.user == ME):
        self.backend = FakeBackend()
        self.store = Profiles(self.backend, {c.name: c for c in (Colourful, Dummy, MachineOnly)}, lambda *_: True)
        self.own = own
        self.sent = []
        self.calls = []
        self.fail = None  # raised by every method
        self.enrolled = []  # CertificateInfo
        self.renewed = True
        self.renewals = []
        self.cleared = []
        self.dns = DnsName("PC1$", "pc1", "pc1.example.org")
        self.dns_fixes = 0

    def _called(self, what):
        self.calls.append(what)
        if self.fail:
            raise self.fail

    def connectors(self):
        self._called("connectors")
        return [ConnectorInfo(c.name, c.label, c.scopes, c.fields, c.domain, c.after_refusal) for c in self.store.connectors.values()]

    def profiles(self):
        self._called("profiles")
        return [
            ProfileInfo(p.name, self.own(p), False, p.target, p.scope, p.user, p.connector, self.store.status(p))
            for p in self.store.all()
        ]

    def status(self, name):
        self._called("status")
        return self.store.status(name)

    def read(self, name):
        self._called("read")
        return self.store.load(name)

    def check(self, profile):
        self._called("check")
        return self.store.check(profile)

    def save(self, profile):
        self._called("save")
        self.sent.append(profile)
        return self.store.save(profile)

    def apply(self, name):
        self._called("apply")
        return self.store.apply(name)

    def delete(self, name):
        self._called("delete")
        return self.store.delete(name)

    def connect(self, name):
        self._called("connect")
        profile = self.store.load(name)
        return self.backend.connect(profile.target, profile.owner)

    def certificates(self):
        self._called("certificates")
        return self.enrolled

    def renew(self, only_due=False):
        self._called("renew")
        self.renewals.append(only_due)
        return self.renewed

    def clear_request(self, profile):
        self._called("clear_request")
        self.cleared.append(profile)

    def dns_name(self):
        self._called("dns_name")
        return self.dns

    def fix_dns_name(self):
        self._called("fix_dns_name")
        self.dns_fixes += 1
        changed = not self.dns.is_right
        self.dns = dataclasses.replace(self.dns, found=self.dns.expected)
        return changed


@pytest.fixture(autouse=True)
def system(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "BACKUP_DIR", "LOCALE_DIR"):
        monkeypatch.setattr(root_utils, name, tmp_path / name)
    monkeypatch.setattr("pact.ini.read_safely", lambda path: path.read_text())  # the test's user isn't root
    monkeypatch.setattr(commands, "outsiders", list)
    for name in ("LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    monkeypatch.setenv("LANGUAGE", "en")  # run() sets it; this puts it back
    domain = gettext.textdomain()
    yield
    gettext.textdomain(domain)


@pytest.fixture
def client():
    return FakeClient()


@pytest.fixture
def pact(client):
    """Run ``pact`` and return its exit code, output and errors. ``typed`` makes it a terminal."""

    @click.command(context_settings={"ignore_unknown_options": True, "help_option_names": []})
    @click.argument("arguments", nargs=-1, type=click.UNPROCESSED)
    @click.pass_context
    def program(ctx, arguments):
        ctx.exit(run(arguments, client, ctx.obj))

    def call(*arguments, typed=None, stdin=None):
        text = "".join(f"{line}\n" for line in typed) if typed is not None else stdin
        language = os.environ["LANGUAGE"]
        result = CliRunner(mix_stderr=False).invoke(program, ["--", *arguments], input=text, obj=typed is not None)
        os.environ["LANGUAGE"] = language  # run() sets it for its own process
        assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
        assert SECRET not in result.stdout + result.stderr
        return SimpleNamespace(code=result.exit_code, out=result.stdout, err=result.stderr)

    return call


def store(client, name="office", target=None, user=ME, scope=Scope.USER, **settings):
    settings = {"identity": "alice", "password": SECRET, **settings}
    client.store.save(Profile(name=name, target=target or Target.wired("eno1"), scope=scope, user=user, connector="dummy", settings=settings))  # fmt: skip
    client.calls.clear()


CREATE = ("create", "office", "--wired", "eno1", "--connector", "dummy", "--identity", "alice")


# --- looking ----------------------------------------------------------------------------------


def test_list(pact, client):
    assert pact("list").out == "There are no profiles.\n"
    store(client)
    store(client, "pc", Target.wifi("Corp"), None, Scope.MACHINE)
    store(client, "all", Target.wifi("Corp"), None)
    lines = pact("list").out.splitlines()
    assert lines[0].split() == ["NAME", "NETWORK", "FOR", "CONNECTOR", "STATUS"]
    assert lines[1].split() == ["all", "Corp", "(Wi-Fi)", "any", "user", "dummy", "connected"]
    assert lines[2].split() == ["office", "eno1", "(cable)", ME, "dummy", "connected"]
    assert lines[3].split() == ["pc", "Corp", "(Wi-Fi)", "the", "machine", "dummy", "disconnected"]


def test_list_shows_a_broken_profile(pact, client, monkeypatch):
    monkeypatch.setattr(client, "profiles", lambda: [ProfileInfo("bad", own=False, broken=True)])
    assert pact("list").out.splitlines()[1].split() == ["bad", "?", "?", "?", "unknown", "(broken", "file)"]


def test_status(pact, client, monkeypatch):
    store(client)
    monkeypatch.setattr(client.store, "status", lambda profile: Status(State.FAILED, "rejected"))
    assert pact("status", "office").out == "failed: rejected\n"
    assert pact("status").out.splitlines()[1].split() == ["office", "failed", "rejected"]


WHAT_TO_DO = "If your password changed, enter the new one with `pact change {profile} --ask-password`."


@pytest.fixture
def refused(client, monkeypatch):
    """Alice's ``office`` and the machine's ``pc`` were refused, and ``quiet`` got no answer (#81)."""
    monkeypatch.setattr(Dummy, "after_refusal", WHAT_TO_DO)
    store(client)
    store(client, "pc", Target.wifi("Corp"), None, Scope.MACHINE)
    store(client, "quiet", Target.wifi("Guest"))
    statuses = {
        "office": Status(State.FAILED, "rejected", refused=True),
        "pc": Status(State.FAILED, "rejected", refused=True),
        "quiet": Status(State.FAILED, "no answer"),
    }
    monkeypatch.setattr(client.store, "status", lambda profile: statuses[getattr(profile, "name", profile)])


def test_status_says_what_to_do_after_a_refusal(pact, refused):
    assert pact("status", "office").out == "failed: rejected\nIf your password changed, enter the new one with `pact change office --ask-password`.\n"  # fmt: skip
    assert pact("status", "pc").out == "failed: rejected\n"  # a machine profile
    assert pact("status", "quiet").out == "failed: no answer\n"  # nobody answered
    lines = pact("status").out.splitlines()
    assert lines[-1] == "office: If your password changed, enter the new one with `pact change office --ask-password`."
    assert len(lines) == 5


def test_check_warns_about_a_refusal(pact, refused):
    result = pact("check")
    assert result.code == 0  # a warning is no problem with a profile
    warning = "Warning: the network refused the last login with office. If your password changed, enter the new one with `pact change office --ask-password`."  # fmt: skip
    assert result.err.splitlines() == [warning]
    assert pact("check", "office").err == warning + "\n"
    assert pact("check", "quiet").err == ""


def test_what_to_do_in_turkish(pact, refused, tmp_path, monkeypatch):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    monkeypatch.setenv("LANGUAGE", "tr")
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    assert pact("status", "office").out.splitlines()[1] == "Parolanız değiştiyse yenisini `pact change office --ask-password` ile girin."  # fmt: skip


def test_show_leaves_out_secrets(pact, client):
    store(client, check_server=False)
    monkey = client.store.load
    client.store.load = lambda name: dataclasses.replace(
        monkey(name), settings={**monkey(name).settings, "password": SECRET}
    )  # even if the daemon sent one
    result = pact("show", "office")
    assert result.out.splitlines() == [
        "Name: office",
        "Network: eno1 (cable)",
        f"For: {ME}",
        "Connector: Dummy (dummy)",
        "Identity (identity): alice",
        "Check the server (check_server): no",
    ]


def test_connectors(pact):
    assert "machine-only" in pact("connectors").out
    out = pact("connectors", "colourful").out
    assert "colour (red, blue): Colour. [required]" in out
    assert "pin (secret): PIN." in out
    assert pact("connectors", "nope").code == 2


def test_a_network_name_cannot_control_the_terminal(pact, client):
    store(client, target=Target.wifi("\x1b[2J\u202eevil"))
    for command in (("list",), ("show", "office")):
        out = pact(*command).out
        assert "\x1b" not in out and "\u202e" not in out
        assert r"\x1b[2J\u202eevil" in out


# --- creating ------------------------------------------------------------------------------------


def test_create_for_the_caller_with_the_secret_on_standard_input(pact, client):
    result = pact(*CREATE, "--check-server", "no", "--retries", "3", "--secrets-stdin", stdin=f"password={SECRET}\n")
    assert (result.code, result.err) == (0, "")
    assert result.out == f"Created profile office for {ME}.\nStatus: connected\n"
    (sent,) = client.sent
    assert (sent.target, sent.scope, sent.user) == (Target.wired("eno1"), Scope.USER, ME)
    assert sent.settings == {"identity": "alice", "check_server": False, "retries": 3, "password": SECRET}


@pytest.mark.parametrize(
    ("option", "scope", "user"),
    [(["--machine"], Scope.MACHINE, None), (["--any-user"], Scope.USER, None), (["--user", "bob"], Scope.USER, "bob")],
)
def test_create_for_someone_else(pact, client, option, scope, user):
    assert pact(*CREATE, *option, "--secrets-stdin", stdin=f"password={SECRET}").code == 0
    assert (client.sent[0].scope, client.sent[0].user) == (scope, user)


def test_create_asks_for_what_is_missing(pact, client):
    result = pact("create", "office", "--wifi", "Corp", "--connector", "dummy", typed=["alice", SECRET])
    assert result.code == 0
    assert "Identity:" in result.err and "Password:" in result.err
    assert client.sent[0].settings == {"identity": "alice", "password": SECRET}


def test_create_asks_again_until_the_answer_fits(pact, client):
    result = pact("create", "x", "--wired", "eno1", "--connector", "colourful", typed=["green", "red"])
    assert result.code == 0
    assert "must be one of: red, blue" in result.err
    assert client.sent[0].settings == {"colour": "red"}


def test_create_asks_for_what_the_daemon_finds_missing(pact, client, monkeypatch):
    from pact.connectors import Problem

    check = client.store.check
    missing = [Problem("retries", "required with this network")]
    monkeypatch.setattr(client.store, "check", lambda p: check(p) or ([] if "retries" in p.settings else missing))
    result = pact(*CREATE, typed=[SECRET, "many", "4"])
    assert result.code == 0
    assert "retries: required with this network" in result.err and "must be a number" in result.err
    assert client.sent[0].settings["retries"] == 4


def test_a_wrong_setting_is_an_error_not_a_question(pact, client, tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_bytes(b"bad")
    result = pact(*CREATE, "--ca-cert", str(bad), typed=[SECRET])
    assert result.code == 1
    assert "ca_cert: not a CA certificate" in result.err
    assert client.sent == []


def test_without_a_terminal_every_problem_is_listed_and_nothing_asked(pact, client):
    result = pact("create", "office", "--wired", "eno1", "--connector", "dummy")
    assert result.code == 1 and result.out == ""
    assert "Error: profile office can't be used as it is" in result.err
    assert "  identity: required" in result.err and "  password: required" in result.err


def test_wrong_types_and_other_connectors_settings_are_refused(pact, client):
    result = pact(*CREATE, "--retries", "many", "--check-server", "perhaps", "--colour", "red")
    assert result.code == 1
    for line in ("retries: must be a number", "check_server: must be yes or no", "colour: unknown setting"):
        assert line in result.err
    assert client.sent == []


def test_a_refused_login_says_the_profile_is_stored(pact, client):
    client.backend.fail = True
    result = pact(*CREATE, "--secrets-stdin", stdin=f"password={SECRET}")
    assert result.code == 1
    assert "802.1X authentication failed on eno1: rejected" in result.err
    assert "pact change" in result.err
    assert client.store.names() == ["office"]


@pytest.mark.parametrize(
    "arguments",
    [
        ("create", "office"),
        ("create", "office", "--wired", "eno1"),
        ("create", "office", "--connector", "dummy"),
        (*CREATE, "--wifi", "Corp"),
        (*CREATE, "--machine", "--any-user"),
        (*CREATE, "--user", ""),
        ("create", "office", "--wifi", "x" * 33, "--connector", "dummy"),
        ("change", "office"),
        ("nonsense",),
        ("--language", "de", "list"),
    ],
)
def test_wrong_usage(pact, client, arguments):
    result = pact(*arguments)
    assert result.code == 2 and "Error: " in result.err
    assert client.sent == []


@pytest.mark.parametrize("command", [(*CREATE, "--user", "bob"), ("change", "mine", "--user", "bob")], ids=["create", "change"])  # fmt: skip
def test_only_bob_can_create_a_profile_for_bob(pact, client, monkeypatch, command):
    """The daemon refuses it (Q69), and the error says who can."""
    store(client, "mine")
    before = client.store.load("mine")

    def refuse(profile):
        if profile.user == "bob":
            raise OnlyTheirOwn(user="bob")
        return []

    monkeypatch.setattr(client, "check", refuse)
    monkeypatch.setattr(client, "save", refuse)
    result = pact(*command, "--secrets-stdin", stdin=f"password={SECRET}\n")
    assert result.code == 1
    assert result.err == "Error: only bob can create a profile for bob\n"
    assert client.store.names() == ["mine"]
    assert client.store.load("mine") == before


def test_create_does_not_replace_a_profile(pact, client):
    store(client)
    assert pact(*CREATE, "--secrets-stdin", stdin=f"password={SECRET}").code == 2
    assert client.sent == []


# --- secrets (an argument is visible to every local user) ----------------------------------------


@pytest.mark.parametrize("option", [("--password", SECRET), (f"--password={SECRET}",), ("--ask-password", SECRET), (f"--ask-password={SECRET}",), ("--pin", SECRET)])  # fmt: skip
@pytest.mark.parametrize("command", ["create", "change"])
def test_a_secret_is_not_accepted_as_an_argument(pact, client, command, option):
    result = pact(command, "office", "--wired", "eno1", "--connector", "dummy", *option, typed=[])
    assert result.code == 2  # and the fixture checks that the secret isn't repeated
    assert client.sent == []


@pytest.mark.parametrize("text", [SECRET, f"pasword={SECRET}", f"password={SECRET}\npassword={SECRET}", "password="])
def test_wrong_standard_input_is_refused_without_repeating_it(pact, client, text):
    result = pact(*CREATE, "--secrets-stdin", stdin=text)
    assert result.code == 2 and "of standard input must be SETTING=VALUE" in result.err
    assert client.sent == []


def test_a_secret_on_standard_input_may_hold_an_equals_sign(pact, client):
    assert pact(*CREATE, "--secrets-stdin", stdin="password=a=b\r\n").code == 0
    assert client.sent[0].settings["password"] == "a=b"


def test_nobody_is_asked_for_a_secret_without_a_terminal(pact, client):
    result = pact(*CREATE, "--ask-password")
    assert result.code == 2 and "--secrets-stdin" in result.err


def test_secrets_on_standard_input_are_not_typed_in_view(pact):
    assert pact(*CREATE, "--secrets-stdin", typed=[]).code == 2


# --- changing --------------------------------------------------------------------------------------


def test_change_keeps_the_rest(pact, client):
    store(client, retries=2)
    result = pact("change", "office", "--identity", "bob")
    assert result.out.splitlines()[0] == "Changed profile office."
    assert client.sent[0].settings == {"identity": "bob", "retries": 2}  # the daemon has the password
    assert client.backend.profiles[(Target.wired("eno1"), client.sent[0].owner)].password == SECRET
    assert pact("change", "office", "--identity", "bob").out.splitlines()[0] == "Profile office was already like this."


def test_change_replaces_a_secret(pact, client):
    store(client)
    assert pact("change", "office", "--ask-password", typed=["another"]).code == 0
    assert client.sent[0].settings["password"] == "another"


def test_change_clears_optional_settings_only(pact, client):
    store(client, retries=2)
    assert pact("change", "office", "--clear", "retries").code == 0
    assert "retries" not in client.sent[0].settings
    assert pact("change", "office", "--clear", "password").code == 2
    assert "identity: required" in pact("change", "office", "--clear", "identity").err
    assert "size: unknown setting" in pact("change", "office", "--clear", "size").err


def test_change_to_another_network_asks_for_the_password_again(pact, client):
    store(client)
    result = pact("change", "office", "--wifi", "Corp", "--any-user", typed=[SECRET])
    assert result.code == 0, result.err
    assert (client.sent[0].target, client.sent[0].user) == (Target.wifi("Corp"), None)


def test_change_to_another_connector_drops_its_settings(pact, client):
    store(client, retries=2)
    assert pact("change", "office", "--connector", "colourful", "--colour", "red", "--setting-user", "eve").code == 0
    assert client.sent[0].settings == {"colour": "red", "user": "eve"}


def test_apply(pact, client):
    store(client)
    assert pact("apply", "office").out.splitlines()[0] == "Profile office is up to date."
    result = pact("apply", "nope")
    assert result.code == 1 and "there is no profile named nope" in result.err


def test_connect(pact, client):
    store(client)
    assert pact("connect", "office").code == 0
    client.backend.away.add(Target.wired("eno1"))
    result = pact("connect", "office")
    assert result.code == 1 and "isn't there" in result.err


@pytest.mark.parametrize(("typed", "deleted"), [(["y"], True), (["yes"], True), (["what", "no"], False), ([""], False)])
def test_delete_asks_first(pact, client, typed, deleted):
    store(client)
    result = pact("delete", "office", typed=typed)
    assert f"Delete profile office, eno1 (cable), for {ME}?" in result.err
    assert (result.code == 0) is deleted
    assert (client.store.names() == []) is deleted


def test_delete_without_a_terminal_needs_yes(pact, client):
    store(client)
    assert pact("delete", "office").code == 2
    assert client.store.names() == ["office"]
    assert pact("delete", "office", "--yes").code == 0
    assert client.store.names() == []
    assert pact("delete", "office", "--yes").code == 1


# --- checking ----------------------------------------------------------------------------------------


def test_check_looks_only_at_the_callers_own_profiles(pact, client, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    store(client)
    store(client, "pc", user=None, scope=Scope.MACHINE)
    result = pact("check")
    assert result.code == 0
    assert result.out.splitlines() == ["office: no problems found", "Not checked, because that needs an administrator: pc"]  # fmt: skip
    assert client.calls.count("read") == 1
    assert pact("check", "pc").out == "pc: no problems found\n"


def test_check_finds_problems_and_changes_nothing(pact, client):
    store(client)
    client.backend.profiles.clear()  # its stored password is gone
    result = pact("check", "office")
    assert result.code == 1
    assert result.out.splitlines() == ["office: has problems", "  password: required"]
    assert client.sent == []


def test_check_goes_on_after_a_refusal(pact, client, monkeypatch):
    store(client)
    monkeypatch.setattr(client, "read", lambda name: (_ for _ in ()).throw(AccessDenied()))
    result = pact("check")
    assert result.code == 1 and "office: could not be checked" in result.out


def test_check_warns_about_the_network_group(pact, monkeypatch):
    monkeypatch.setattr(commands, "outsiders", lambda: ["eve"])
    result = pact("check")
    assert result.code == 0  # a warning is no problem with a profile
    assert "Warning: eve is in the group netdev" in result.err


@pytest.fixture
def accounts(monkeypatch):
    """eve and adam are in netdev, and so is ivy through her primary group; adam is in sudo as well."""
    groups = {"netdev": SimpleNamespace(gr_gid=50, gr_mem=["eve", "adam", "root"]), "sudo": SimpleNamespace(gr_gid=27)}
    users = {"root": (0, 0), "eve": (1001, 1001), "adam": (1002, 1002), "ivy": (1003, 50)}
    accounts = {n: SimpleNamespace(pw_name=n, pw_uid=u, pw_gid=g) for n, (u, g) in users.items()}
    monkeypatch.setattr(grp, "getgrnam", groups.__getitem__)
    monkeypatch.setattr(pwd, "getpwnam", accounts.__getitem__)
    monkeypatch.setattr(pwd, "getpwall", lambda: list(accounts.values()))
    monkeypatch.setattr(os, "getgrouplist", lambda name, gid: [gid, 27] if name == "adam" else [gid])
    return groups


def test_outsiders_are_the_members_who_are_no_administrators(accounts):
    from importlib import reload

    outsiders = reload(commands).outsiders
    assert outsiders() == ["eve", "ivy"]
    del accounts["netdev"]
    assert outsiders() == []


@pytest.mark.parametrize("value", [None, 5, "", "nobody-has-this-name", "a\0b"])
def test_is_administrator_never_raises(value):
    assert Checker.is_administrator(value) is False


def test_to_printable():
    assert Fixer.to_printable("Çalışma\n\x07") == r"Çalışma\n\x07"


# --- errors, language and the rest ----------------------------------------------------------------------


@pytest.mark.parametrize("command", [("list",), ("status",), ("show", "x"), CREATE, ("change", "x", "--identity", "a"), ("apply", "x"), ("connect", "x"), ("delete", "x", "--yes"), ("check",), ("connectors",)])  # fmt: skip
def test_no_command_shows_a_traceback(pact, client, command):
    client.fail = ServiceUnavailable(reason="no such service")
    result = pact(*command)
    assert (result.code, result.out) == (1, "")
    assert result.err == "Error: pact's service can't be reached: no such service\n"


@pytest.mark.parametrize(
    ("language", "message"),
    [("en", "Error: PyGObject can't be loaded ("), ("tr", "Hata: PyGObject yüklenemiyor (")],
)
def test_missing_pygobject_gives_a_message(capsys, monkeypatch, language, message):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    for module in ("gi", "gi.repository"):
        monkeypatch.setitem(sys.modules, module, None)  # importing it fails
    assert run(["--language", language, "connectors"], Client(), terminal=False) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert err.startswith(message) and "python3-gi" in err and len(err.splitlines()) == 1


def test_help_works_without_the_daemon(pact, client):
    client.fail = ServiceUnavailable(reason="no such service")
    result = pact("create", "--help")
    assert result.code == 0
    assert "--wired" in result.out and "options are missing here" in " ".join(result.out.split())


def test_help_lists_each_connectors_settings(pact):
    out = pact("create", "--help").out
    assert "Settings of colourful:" in out and "--colour red|blue" in out
    assert "--ask-password" in out and "--password" not in out
    assert "--setting-user TEXT" in out  # --user is pact's own


def test_turkish(pact, client, monkeypatch):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    store(client)
    assert "bağlı" in pact("--language", "tr", "list").out
    assert "bağlı" not in pact("list").out
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    monkeypatch.setenv("LANGUAGE", "")
    assert "bağlı" in pact("list").out
    out = pact("--language=tr", "create", "--help").out
    for english in ("Usage", "Options", "Show this", "Settings of", "[OPTIONS]", "NAME"):
        assert english not in out
    result = pact("--language", "tr", "create", "x", "--wired", "eno2", "--connector", "dummy")
    assert "identity: zorunlu" in result.err
    result = pact("--language", "tr", "nonsense")
    assert "No such" not in result.err and "Error" not in result.err and "Try" not in result.err
    assert pact("--language", "tr", "delete", "office", typed=["e"]).code == 0


def test_the_installed_command_runs():
    result = subprocess.run([sys.executable, "-m", "pact.cli", "--help"], capture_output=True, text=True, check=True)
    assert "connectors" in result.stdout


def test_ctrl_c_ends_the_wait(pact, client, monkeypatch):
    store(client)
    monkeypatch.setattr(client, "apply", lambda name: (_ for _ in ()).throw(KeyboardInterrupt()))
    result = pact("apply", "office", typed=[])
    assert result.code == 1 and "may still finish" in result.err and "Aborted." in result.err


def test_the_agent_is_started_only_in_a_terminal(client):
    started = []
    agent = SimpleNamespace(start=lambda: started.append(1), stop=lambda: None)
    store(client)
    assert run(["show", "office"], client, False, agent) == 0 and started == []
    assert run(["list"], client, True, agent) == 0 and started == []
    assert run(["show", "office"], client, True, agent) == 0 and started == [1]


def test_the_agent_may_be_missing(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(utils, "AGENT", "/nonexistent/agent")
    agent = Agent()
    agent.start()
    agent.stop()


def test_the_agent_is_told_whom_it_serves_and_stopped(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    script = tmp_path / "agent"
    script.write_text(f'#!/bin/sh\necho "$@" > {tmp_path}/arguments\neval "exec $5>&-"\nexec sleep 60\n')
    script.chmod(0o755)
    monkeypatch.setattr(utils, "AGENT", str(script))
    agent = Agent()
    agent.start()
    process = agent._process
    agent.start()
    assert agent._process is process
    assert (tmp_path / "arguments").read_text().startswith(f"--fallback --process {os.getpid()} --notify-fd ")
    agent.stop()
    assert process.returncode is not None


# --- certificates that pact requests itself (#63) ------------------------------------------------

ENROLLED = CertificateInfo(
    source="ca1.example.org\\Example CA",
    profiles=("cable", "wifi"),
    expires="2027-01-20T12:00:00+00:00",
    renewal="2026-12-21T12:00:00+00:00",
    attempted="2026-12-01T12:00:00+00:00",
)


def test_certificate_shows_the_certificates(pact, client):
    client.enrolled = [ENROLLED]
    result = pact("certificate")
    assert result.code == 0
    assert "Certificate from ca1.example.org\\Example CA, for cable, wifi" in result.out
    assert "Expires: 2027-01-20" in result.out
    assert "Renewal: from 2026-12-21" in result.out
    assert "Last attempt: 2026-12-01" in result.out and "it worked" in result.out
    assert "Request" not in result.out
    assert "Not logged in with yet" not in result.out


def test_certificate_shows_profiles_that_havent_logged_in_with_it(pact, client):
    client.enrolled = [dataclasses.replace(ENROLLED, untested=("cable",))]
    assert "Not logged in with yet, as they weren't in use: cable" in pact("certificate").out


def test_certificate_without_any(pact, client):
    for command in (["certificate"], ["certificate", "renew"]):
        result = pact(*command)
        assert (result.code, result.out) == (0, "No profile uses a certificate that pact requests itself.\n")
    assert client.renewals == []


def test_certificate_shows_what_is_wrong(pact, client):
    problem = Problem("wifi", "802.1X authentication failed on {interface}: {reason}", {"interface": "wlan0", "reason": "no"})
    client.enrolled = [
        dataclasses.replace(ENROLLED, problem=problem, refused=("wifi",), requested="2026-12-01T12:00:00+00:00"),
        dataclasses.replace(ENROLLED, expires="", renewal="", requested="2026-12-01T12:00:00+00:00", request_id="42"),
        dataclasses.replace(ENROLLED, expired=True, overdue=True),
    ]
    first, second, third = pact("certificate").out.split("\n\n")
    assert "wifi: 802.1X authentication failed on wlan0: no" in first
    assert "Still using the certificate before it: wifi" in first
    assert "pact certificate clear" in first
    assert "There is no certificate yet" in second and "as number 42" in second
    assert "Expired: 2027-01-20" in third and "another network" in third


def test_certificate_renew(pact, client):
    client.enrolled = [ENROLLED]
    assert "was renewed" in pact("certificate", "renew").out
    client.renewed = False
    assert "needs to be renewed yet" in pact("certificate", "renew", "--due").out
    assert client.renewals == [False, True]


def test_the_timer_is_quiet_without_certificates(pact, client):
    client.renewed = False
    result = pact("certificate", "renew", "--due")
    assert (result.code, result.err) == (0, "")


def test_a_failed_renewal_fails_the_command(pact, client):
    client.fail = CertificateRequestWaiting(source="CA", request="42")
    result = pact("certificate", "renew", "--due")
    assert result.code == 1
    assert "waiting for approval at CA, as number 42" in result.err


def test_certificate_clear(pact, client):
    assert pact("certificate", "clear").code == 1  # nothing is pending
    pending = dataclasses.replace(ENROLLED, requested="2026-12-01T12:00:00+00:00")
    client.enrolled = [ENROLLED, pending]
    assert pact("certificate", "clear").code == 0
    client.enrolled = [pending, dataclasses.replace(pending, profiles=("lab",))]
    result = pact("certificate", "clear")
    assert result.code == 2 and "cable, lab" in result.err
    assert pact("certificate", "clear", "lab").code == 0
    assert client.cleared == ["cable", "lab"]


# --- pact fix dns-hostname (#72) ----------------------------------------------------------------------


@pytest.mark.parametrize(("typed", "fixed"), [(["yes"], True), (["y"], True), (["no"], False), ([""], False)])
def test_fix_dns_hostname_asks_first(pact, client, typed, fixed):
    result = pact("fix", "dns-hostname", typed=typed)
    assert "The DNS name of PC1$ in Active Directory is pc1, but must be pc1.example.org." in result.out
    assert "Change it in Active Directory to pc1.example.org?" in result.err
    assert (result.code == 0) is fixed
    assert client.dns_fixes == int(fixed)
    assert ("now has pc1.example.org" in result.out) is fixed


def test_fix_dns_hostname_without_a_terminal_needs_yes(pact, client):
    assert pact("fix", "dns-hostname").code == 2
    assert client.dns_fixes == 0
    result = pact("fix", "dns-hostname", "--yes")
    assert result.code == 0 and "pact certificate renew" in result.out
    assert client.dns_fixes == 1


def test_fix_dns_hostname_with_a_missing_name(pact, client):
    client.dns = dataclasses.replace(client.dns, found="")
    assert "is -, but must be pc1.example.org" in pact("fix", "dns-hostname", "--yes").out


def test_fix_dns_hostname_changes_nothing_that_is_right(pact, client):
    client.dns = dataclasses.replace(client.dns, found="PC1.example.org")
    result = pact("fix", "dns-hostname")
    assert result.code == 0 and "already has PC1.example.org" in result.out
    assert client.dns_fixes == 0


def test_fix_dns_hostname_that_fails(pact, client):
    def failing():
        raise DnsHostNameNotChanged(account="PC1$", expected="pc1.example.org", reason="Insufficient access")

    client.fix_dns_name = failing
    result = pact("fix", "dns-hostname", "--yes")
    assert result.code == 1 and "couldn't be changed to pc1.example.org: Insufficient access" in result.err


def test_fix_refuses_what_it_does_not_know(pact):
    assert pact("fix", "nonsense").code == 2
    assert "dns-hostname" in pact("fix", "--help").out


def test_certificate_refuses_what_it_does_not_know(pact):
    assert pact("certificate", "nonsense").code == 2
    assert pact("certificate", "renew", "nonsense").code == 2
    assert "renew" in pact("certificate", "--help").out


@pytest.mark.parametrize(
    ("changes", "text"),
    [
        ({"overdue": True}, "is overdue"),
        ({"overdue": True, "expired": True}, "wasn't renewed"),
        ({"refused": ("wifi",), "previous_expires": "2026-12-30T12:00:00+00:00"}, "didn't work for wifi"),
    ],
)
def test_check_warns_about_certificates(pact, client, changes, text):
    client.enrolled = [ENROLLED]
    assert "Warning" not in pact("check").err
    client.enrolled = [dataclasses.replace(ENROLLED, **changes)]
    result = pact("check")
    assert result.code == 0
    assert result.err.count("Warning") == 1 and text in result.err


def test_a_new_profile_that_waits_for_its_certificate_is_stored(pact, client, monkeypatch):
    def prepare(self, settings):
        raise CertificateRequestWaiting(source="CA", request="42")

    monkeypatch.setattr(Dummy, "prepare", prepare)
    result = pact("create", "office", "--wired", "eno1", "--connector", "dummy", "--identity", "alice", "--secrets-stdin", stdin=f"password={SECRET}\n")  # fmt: skip
    assert result.code == 1
    assert "as number 42" in result.err and "every day" in result.err
    assert client.store.names() == ["office"]
