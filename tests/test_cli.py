"""The command ``pardus-connector`` (#58), with a fake client that keeps its profiles in a temporary directory."""

import dataclasses
import gettext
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

from pardus_connector import utils as root_utils
from pardus_connector.backends import State, Status, Target, TargetKind
from pardus_connector.cli import utils
from pardus_connector.cli.__main__ import run
from pardus_connector.cli.agent import Agent
from pardus_connector.cli.utils import Checker
from pardus_connector.client import CertificateInfo, Client, Directory, DnsName, ProfileInfo
from pardus_connector.connectors import Field, FieldKind, Problem, Scope
from pardus_connector.connectors.ca import CA_FIELDS
from pardus_connector.connectors.utils import EapMethod
from pardus_connector.daemon import wire
from pardus_connector.enrollment.authorities import Authority, CaCertificate, Template
from pardus_connector.enrollment.utils import Obstacle
from pardus_connector.errors import (
    AccessDenied,
    AuthenticationFailed,
    CertificateRequestWaiting,
    DirectoryNotRead,
    DnsHostNameNotChanged,
    InvalidProfile,
    MachinePasswordNotChanged,
    NoControllerAnswers,
    OnlyTheirOwn,
    ProfileNotFound,
    ServiceUnavailable,
)
from pardus_connector.frontends import notices
from pardus_connector.group_policy.networks import NetworkSettings
from pardus_connector.group_policy.reader import PlannedProfile, PolicyNetwork, PolicyReport
from pardus_connector.group_policy.scope import GroupPolicy
from pardus_connector.group_policy.utils import Reason
from pardus_connector.presets import Presets
from pardus_connector.profiles import Profile, Profiles, one_per_field
from pardus_connector.samba_password import SambaCopy, SambaSetting

SECRET = "s3cret-pass"
ME = pwd.getpwuid(os.getuid()).pw_name


class Colourful(Dummy):
    """A connector the CLI knows nothing about, with field names that pardus-connector's own options have too."""

    name = "colourful"
    label = "Colourful"
    fields = (
        Field("colour", FieldKind.CHOICE, "Colour", choices=("red", "blue")),
        Field("user", FieldKind.TEXT, "Remote user", required=False),
        Field("pin", FieldKind.TEXT, "PIN", required=False, secret=True),
    )

    def build(self, settings, scope):
        return None


class FromCa(MachineOnly):
    """Like the real connector whose certificate comes from the organization's CA, but it asks no CA."""

    name = "from-ca"
    fields = (*CA_FIELDS, Field("server_name", FieldKind.TEXT, "Server name"))
    from_directory = tuple(field.name for field in CA_FIELDS)

    def validate(self, settings):  # the issuer's certificate can be its content, for the daemon to store
        return [p for p in super().validate(settings) if not (p.field == "issuer" and isinstance(settings.get("issuer"), bytes))]

    def build(self, settings, scope):
        return None


class FakeClient:
    """Does what the daemon does, without a bus. ``own`` tells which profiles are the caller's."""

    def __init__(self, own=lambda profile: profile.user == ME):
        self.backend = FakeBackend()
        self.store = Profiles(self.backend, {c.name: c for c in (Colourful, Dummy, FromCa, MachineOnly)}, lambda *_: True)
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
        self.samba = SambaCopy("PC1$", True, "domain/example.org", (SambaSetting("workgroup", "", "EXAMPLE"),))
        self.samba_fixes = 0
        self.directory = Directory("dc1.example.org")  # what Active Directory has (#124)
        self.asked = []  # the controllers that were asked for it
        self.report = PolicyReport("dc1.example.org", "CN=PC1,DC=example,DC=org", "")  # what Group Policy says (#125)
        self.presets = Presets(lambda: self.store.connectors)  # what an administrator set in SETTINGS_FILE (#128)

    def _called(self, what):
        self.calls.append(what)
        if self.fail:
            raise self.fail

    def connectors(self):
        self._called("connectors")
        return [wire.unpack_connector(wire.pack_connector(c)) for c in self.store.connectors.values()]

    def profiles(self):
        self._called("profiles")
        return [
            ProfileInfo(p.name, self.own(p), False, p.target, p.scope, p.user, p.connector, self.store.status(p))
            for p in self.store.all()
        ]

    def status(self, name):
        self._called("status")
        return self.store.status(name)

    def defaults(self, connector, kind):
        self._called("defaults")
        return self.presets.get(self.store.connectors[connector], kind)

    def _locks(self, profile):
        return self.presets.problems(self.store.connectors[profile.connector], profile.target.kind, profile.settings)

    def read(self, name):
        self._called("read")
        return self.store.load(name)

    def check(self, profile):
        self._called("check")
        return one_per_field([*self.store.check(profile), *self._locks(profile)])

    def save(self, profile):
        self._called("save")
        self.sent.append(profile)
        if self._locks(profile):
            raise InvalidProfile(self._locks(profile), name=profile.name)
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

    def clear_request(self, profile, user=""):
        self._called("clear_request")
        self.cleared.append((profile, user))

    def authorities(self, controller=""):
        self._called("authorities")
        self.asked.append(controller)
        if isinstance(self.directory, Exception):
            raise self.directory
        return self.directory

    def policies(self, controller=""):
        self._called("policies")
        self.asked.append(controller)
        if isinstance(self.report, Exception):
            raise self.report
        return self.report

    def dns_name(self):
        self._called("dns_name")
        return self.dns

    def fix_dns_name(self):
        self._called("fix_dns_name")
        self.dns_fixes += 1
        changed = not self.dns.is_right
        self.dns = dataclasses.replace(self.dns, found=self.dns.expected)
        return changed

    def samba_password(self):
        self._called("samba_password")
        return self.samba

    def fix_samba_password(self):
        self._called("fix_samba_password")
        self.samba_fixes += 1
        return True


@pytest.fixture(autouse=True)
def system(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "BACKUP_DIR", "LOCALE_DIR", "SETTINGS_FILE"):
        monkeypatch.setattr(root_utils, name, tmp_path / name)
    monkeypatch.setattr("pardus_connector.ini.read_safely", lambda path, **options: path.read_text())  # the test's user isn't root
    monkeypatch.setattr(notices, "outsiders", list)
    for name in ("LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    monkeypatch.setenv("LANGUAGE", "en")  # run() sets it; this puts it back
    domain = gettext.textdomain()
    yield
    gettext.textdomain(domain)


@pytest.fixture
def client():
    return FakeClient()


@pytest.fixture
def cli(client):
    """Run ``pardus-connector`` and return its exit code, output and errors. ``typed`` makes it a terminal."""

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


def test_list(cli, client):
    assert cli("list").out == "There are no profiles.\n"
    store(client)
    store(client, "pc", Target.wifi("Corp"), None, Scope.MACHINE)
    store(client, "all", Target.wifi("Corp"), None)
    lines = cli("list").out.splitlines()
    assert lines[0].split() == ["NAME", "NETWORK", "FOR", "CONNECTOR", "STATUS"]
    assert lines[1].split() == ["all", "Corp", "(Wi-Fi)", "any", "user", "dummy", "connected"]
    assert lines[2].split() == ["office", "eno1", "(cable)", ME, "dummy", "connected"]
    assert lines[3].split() == ["pc", "Corp", "(Wi-Fi)", "the", "machine", "dummy", "disconnected"]


def test_list_shows_a_broken_profile(cli, client, monkeypatch):
    monkeypatch.setattr(client, "profiles", lambda: [ProfileInfo("bad", own=False, broken=True)])
    assert cli("list").out.splitlines()[1].split() == ["bad", "?", "?", "?", "unknown", "(broken", "file)"]


def test_status(cli, client, monkeypatch):
    store(client)
    monkeypatch.setattr(client.store, "status", lambda profile: Status(State.FAILED, "rejected"))
    assert cli("status", "office").out == "failed: rejected\n"
    assert cli("status").out.splitlines()[1].split() == ["office", "failed", "rejected"]


WHAT_TO_DO = "If your password changed, enter the new one with `pardus-connector change {profile} --ask-password`."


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


def test_status_says_what_to_do_after_a_refusal(cli, refused):
    assert cli("status", "office").out == "failed: rejected\nIf your password changed, enter the new one with `pardus-connector change office --ask-password`.\n"  # fmt: skip
    assert cli("status", "pc").out == "failed: rejected\n"  # a machine profile
    assert cli("status", "quiet").out == "failed: no answer\n"  # nobody answered
    lines = cli("status").out.splitlines()
    assert lines[-1] == "office: If your password changed, enter the new one with `pardus-connector change office --ask-password`."
    assert len(lines) == 5


def test_check_warns_about_a_refusal(cli, refused):
    result = cli("check")
    assert result.code == 0  # a warning is no problem with a profile
    warning = "Warning: the network refused the last login with office. If your password changed, enter the new one with `pardus-connector change office --ask-password`."  # fmt: skip
    assert result.err.splitlines() == [warning]
    assert cli("check", "office").err == warning + "\n"
    assert cli("check", "quiet").err == ""


def test_what_to_do_in_turkish(cli, refused, tmp_path, monkeypatch):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    monkeypatch.setenv("LANGUAGE", "tr")
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    assert cli("status", "office").out.splitlines()[1] == "Parolanız değiştiyse yenisini `pardus-connector change office --ask-password` ile girin."  # fmt: skip


def test_show_leaves_out_secrets(cli, client):
    store(client, check_server=False)
    monkey = client.store.load
    client.store.load = lambda name: dataclasses.replace(
        monkey(name), settings={**monkey(name).settings, "password": SECRET}
    )  # even if the daemon sent one
    result = cli("show", "office")
    assert result.out.splitlines() == [
        "Name: office",
        "Network: eno1 (cable)",
        f"For: {ME}",
        "Connector: Dummy (dummy)",
        "Identity (identity): alice",
        "Check the server (check_server): no",
    ]


def test_connectors(cli):
    assert "machine-only" in cli("connectors").out
    out = cli("connectors", "colourful").out
    assert "colour (red, blue): Colour. [required]" in out
    assert "pin (secret): PIN." in out
    assert cli("connectors", "nope").code == 2


def test_a_network_name_cannot_control_the_terminal(cli, client):
    store(client, target=Target.wifi("\x1b[2J\u202eevil"))
    for command in (("list",), ("show", "office")):
        out = cli(*command).out
        assert "\x1b" not in out and "\u202e" not in out
        assert r"\x1b[2J\u202eevil" in out


# --- creating ------------------------------------------------------------------------------------


def test_create_for_the_caller_with_the_secret_on_standard_input(cli, client):
    result = cli(*CREATE, "--check-server", "no", "--retries", "3", "--secrets-stdin", stdin=f"password={SECRET}\n")
    assert (result.code, result.err) == (0, "")
    assert result.out == f"Created profile office for {ME}.\nStatus: connected\n"
    (sent,) = client.sent
    assert (sent.target, sent.scope, sent.user) == (Target.wired("eno1"), Scope.USER, ME)
    assert sent.settings == {"identity": "alice", "check_server": False, "retries": 3, "password": SECRET}


@pytest.mark.parametrize(
    ("option", "scope", "user"),
    [(["--machine"], Scope.MACHINE, None), (["--any-user"], Scope.USER, None), (["--user", "bob"], Scope.USER, "bob")],
)
def test_create_for_someone_else(cli, client, option, scope, user):
    assert cli(*CREATE, *option, "--secrets-stdin", stdin=f"password={SECRET}").code == 0
    assert (client.sent[0].scope, client.sent[0].user) == (scope, user)


def test_create_asks_for_what_is_missing(cli, client):
    result = cli("create", "office", "--wifi", "Corp", "--connector", "dummy", typed=["alice", SECRET])
    assert result.code == 0
    assert "Identity:" in result.err and "Password:" in result.err
    assert client.sent[0].settings == {"identity": "alice", "password": SECRET}


def test_create_asks_again_until_the_answer_fits(cli, client):
    result = cli("create", "x", "--wired", "eno1", "--connector", "colourful", typed=["green", "red"])
    assert result.code == 0
    assert "must be one of: red, blue" in result.err
    assert client.sent[0].settings == {"colour": "red"}


def test_create_asks_for_what_the_daemon_finds_missing(cli, client, monkeypatch):
    from pardus_connector.connectors import Problem

    check = client.store.check
    missing = [Problem("retries", "required with this network")]
    monkeypatch.setattr(client.store, "check", lambda p: check(p) or ([] if "retries" in p.settings else missing))
    result = cli(*CREATE, typed=[SECRET, "many", "4"])
    assert result.code == 0
    assert "retries: required with this network" in result.err and "must be a number" in result.err
    assert client.sent[0].settings["retries"] == 4


def test_a_wrong_setting_is_an_error_not_a_question(cli, client, tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_bytes(b"bad")
    result = cli(*CREATE, "--ca-cert", str(bad), typed=[SECRET])
    assert result.code == 1
    assert "ca_cert: not a CA certificate" in result.err
    assert client.sent == []


def test_without_a_terminal_every_problem_is_listed_and_nothing_asked(cli, client):
    result = cli("create", "office", "--wired", "eno1", "--connector", "dummy")
    assert result.code == 1 and result.out == ""
    assert "Error: profile office can't be used as it is" in result.err
    assert "  identity: required" in result.err and "  password: required" in result.err


def test_wrong_types_and_other_connectors_settings_are_refused(cli, client):
    result = cli(*CREATE, "--retries", "many", "--check-server", "perhaps", "--colour", "red")
    assert result.code == 1
    for line in ("retries: must be a number", "check_server: must be yes or no", "colour: unknown setting"):
        assert line in result.err
    assert client.sent == []


def test_a_refused_login_says_the_profile_is_stored(cli, client):
    client.backend.fail = True
    result = cli(*CREATE, "--secrets-stdin", stdin=f"password={SECRET}")
    assert result.code == 1
    assert "802.1X authentication failed on eno1: rejected" in result.err
    assert "pardus-connector change" in result.err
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
def test_wrong_usage(cli, client, arguments):
    result = cli(*arguments)
    assert result.code == 2 and "Error: " in result.err
    assert client.sent == []


@pytest.mark.parametrize("command", [(*CREATE, "--user", "bob"), ("change", "mine", "--user", "bob")], ids=["create", "change"])  # fmt: skip
def test_only_bob_can_create_a_profile_for_bob(cli, client, monkeypatch, command):
    """The daemon refuses it (Q69), and the error says who can."""
    store(client, "mine")
    before = client.store.load("mine")

    def refuse(profile):
        if profile.user == "bob":
            raise OnlyTheirOwn(user="bob")
        return []

    monkeypatch.setattr(client, "check", refuse)
    monkeypatch.setattr(client, "save", refuse)
    result = cli(*command, "--secrets-stdin", stdin=f"password={SECRET}\n")
    assert result.code == 1
    assert result.err == "Error: only bob can create a profile for bob\n"
    assert client.store.names() == ["mine"]
    assert client.store.load("mine") == before


def test_create_does_not_replace_a_profile(cli, client):
    store(client)
    assert cli(*CREATE, "--secrets-stdin", stdin=f"password={SECRET}").code == 2
    assert client.sent == []


# --- secrets (an argument is visible to every local user) ----------------------------------------


@pytest.mark.parametrize("option", [("--password", SECRET), (f"--password={SECRET}",), ("--ask-password", SECRET), (f"--ask-password={SECRET}",), ("--pin", SECRET)])  # fmt: skip
@pytest.mark.parametrize("command", ["create", "change"])
def test_a_secret_is_not_accepted_as_an_argument(cli, client, command, option):
    result = cli(command, "office", "--wired", "eno1", "--connector", "dummy", *option, typed=[])
    assert result.code == 2  # and the fixture checks that the secret isn't repeated
    assert client.sent == []


@pytest.mark.parametrize("text", [SECRET, f"pasword={SECRET}", f"password={SECRET}\npassword={SECRET}", "password="])
def test_wrong_standard_input_is_refused_without_repeating_it(cli, client, text):
    result = cli(*CREATE, "--secrets-stdin", stdin=text)
    assert result.code == 2 and "of standard input must be SETTING=VALUE" in result.err
    assert client.sent == []


def test_a_secret_on_standard_input_may_hold_an_equals_sign(cli, client):
    assert cli(*CREATE, "--secrets-stdin", stdin="password=a=b\r\n").code == 0
    assert client.sent[0].settings["password"] == "a=b"


def test_nobody_is_asked_for_a_secret_without_a_terminal(cli, client):
    result = cli(*CREATE, "--ask-password")
    assert result.code == 2 and "--secrets-stdin" in result.err


def test_secrets_on_standard_input_are_not_typed_in_view(cli):
    assert cli(*CREATE, "--secrets-stdin", typed=[]).code == 2


# --- changing --------------------------------------------------------------------------------------


def test_change_keeps_the_rest(cli, client):
    store(client, retries=2)
    result = cli("change", "office", "--identity", "bob")
    assert result.out.splitlines()[0] == "Changed profile office."
    assert client.sent[0].settings == {"identity": "bob", "retries": 2}  # the daemon has the password
    assert client.backend.profiles[(Target.wired("eno1"), client.sent[0].owner)].password == SECRET
    assert cli("change", "office", "--identity", "bob").out.splitlines()[0] == "Profile office was already like this."


def test_change_replaces_a_secret(cli, client):
    store(client)
    assert cli("change", "office", "--ask-password", typed=["another"]).code == 0
    assert client.sent[0].settings["password"] == "another"


def test_change_clears_optional_settings_only(cli, client):
    store(client, retries=2)
    assert cli("change", "office", "--clear", "retries").code == 0
    assert "retries" not in client.sent[0].settings
    assert cli("change", "office", "--clear", "password").code == 2
    assert "identity: required" in cli("change", "office", "--clear", "identity").err
    assert "size: unknown setting" in cli("change", "office", "--clear", "size").err


def test_change_to_another_network_asks_for_the_password_again(cli, client):
    store(client)
    result = cli("change", "office", "--wifi", "Corp", "--any-user", typed=[SECRET])
    assert result.code == 0, result.err
    assert (client.sent[0].target, client.sent[0].user) == (Target.wifi("Corp"), None)


def test_change_to_another_connector_drops_its_settings(cli, client):
    store(client, retries=2)
    assert cli("change", "office", "--connector", "colourful", "--colour", "red", "--setting-user", "eve").code == 0
    assert client.sent[0].settings == {"colour": "red", "user": "eve"}


def test_apply(cli, client):
    store(client)
    assert cli("apply", "office").out.splitlines()[0] == "Profile office is up to date."
    result = cli("apply", "nope")
    assert result.code == 1 and "there is no profile named nope" in result.err


def test_connect(cli, client):
    store(client)
    assert cli("connect", "office").code == 0
    client.backend.away.add(Target.wired("eno1"))
    result = cli("connect", "office")
    assert result.code == 1 and "isn't there" in result.err


@pytest.mark.parametrize(("typed", "deleted"), [(["y"], True), (["yes"], True), (["what", "no"], False), ([""], False)])
def test_delete_asks_first(cli, client, typed, deleted):
    store(client)
    result = cli("delete", "office", typed=typed)
    assert f"Delete profile office, eno1 (cable), for {ME}?" in result.err
    assert (result.code == 0) is deleted
    assert (client.store.names() == []) is deleted


def test_delete_without_a_terminal_needs_yes(cli, client):
    store(client)
    assert cli("delete", "office").code == 2
    assert client.store.names() == ["office"]
    assert cli("delete", "office", "--yes").code == 0
    assert client.store.names() == []
    assert cli("delete", "office", "--yes").code == 1


# --- checking ----------------------------------------------------------------------------------------


def test_check_looks_only_at_the_callers_own_profiles(cli, client, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    store(client)
    store(client, "pc", user=None, scope=Scope.MACHINE)
    result = cli("check")
    assert result.code == 0
    assert result.out.splitlines() == ["office: no problems found", "Not checked, because that needs an administrator: pc"]  # fmt: skip
    assert client.calls.count("read") == 1
    assert cli("check", "pc").out == "pc: no problems found\n"


def test_check_finds_problems_and_changes_nothing(cli, client):
    store(client)
    client.backend.profiles.clear()  # its stored password is gone
    result = cli("check", "office")
    assert result.code == 1
    assert result.out.splitlines() == ["office: has problems", "  password: required"]
    assert client.sent == []


def test_check_goes_on_after_a_refusal(cli, client, monkeypatch):
    store(client)
    monkeypatch.setattr(client, "read", lambda name: (_ for _ in ()).throw(AccessDenied()))
    result = cli("check")
    assert result.code == 1 and "office: could not be checked" in result.out


def test_check_warns_about_the_network_group(cli, monkeypatch):
    monkeypatch.setattr(notices, "outsiders", lambda: ["eve"])
    result = cli("check")
    assert result.code == 0  # a warning is no problem with a profile
    assert "Warning: eve is in the group netdev" in result.err


@pytest.mark.parametrize("value", [None, 5, "", "nobody-has-this-name", "a\0b"])
def test_is_administrator_never_raises(value):
    assert Checker.is_administrator(value) is False


# --- errors, language and the rest ----------------------------------------------------------------------


@pytest.mark.parametrize("command", [("list",), ("status",), ("show", "x"), CREATE, ("change", "x", "--identity", "a"), ("apply", "x"), ("connect", "x"), ("delete", "x", "--yes"), ("check",), ("connectors",)])  # fmt: skip
def test_no_command_shows_a_traceback(cli, client, command):
    client.fail = ServiceUnavailable(reason="no such service")
    result = cli(*command)
    assert (result.code, result.out) == (1, "")
    assert result.err == "Error: pardus-connector's service can't be reached: no such service\n"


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


def test_help_works_without_the_daemon(cli, client):
    client.fail = ServiceUnavailable(reason="no such service")
    result = cli("create", "--help")
    assert result.code == 0
    assert "--wired" in result.out and "options are missing here" in " ".join(result.out.split())


def test_help_lists_each_connectors_settings(cli):
    out = cli("create", "--help").out
    assert "Settings of colourful:" in out and "--colour red|blue" in out
    assert "--ask-password" in out and "--password" not in out
    assert "--setting-user TEXT" in out  # --user is pardus-connector's own


def test_turkish(cli, client, monkeypatch):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    store(client)
    assert "bağlı" in cli("--language", "tr", "list").out
    assert "bağlı" not in cli("list").out
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    monkeypatch.setenv("LANGUAGE", "")
    assert "bağlı" in cli("list").out
    out = cli("--language=tr", "create", "--help").out
    for english in ("Usage", "Options", "Show this", "Settings of", "[OPTIONS]", "NAME"):
        assert english not in out
    result = cli("--language", "tr", "create", "x", "--wired", "eno2", "--connector", "dummy")
    assert "identity: zorunlu" in result.err
    result = cli("--language", "tr", "nonsense")
    assert "No such" not in result.err and "Error" not in result.err and "Try" not in result.err
    assert cli("--language", "tr", "delete", "office", typed=["e"]).code == 0


@pytest.fixture
def own_file(tmp_path):
    path = tmp_path / "config" / root_utils.USER_SETTINGS_FILE
    path.parent.mkdir(parents=True)
    return path


def test_the_language_in_the_settings_files(cli, client, own_file):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    store(client)
    root_utils.SETTINGS_FILE.write_text("[general]\nlanguage = tr\n")
    assert "bağlı" in cli("list").out
    assert "Kullanım" in cli("--help").out  # Click's texts too
    own_file.write_text("[general]\nlanguage = en\n")
    assert "connected" in cli("list").out
    result = cli("--language", "tr", "list")
    assert "bağlı" in result.out and result.err == ""


def test_a_wrong_language_setting_is_a_warning_in_the_language_that_is_used(cli, own_file, monkeypatch):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    own_file.write_text("[general]\nlanguage = de\n")
    result = cli("list")
    assert (result.code, result.out) == (0, "There are no profiles.\n")
    assert result.err == f"Warning: {own_file}: language must be auto, en or tr\n"
    root_utils.SETTINGS_FILE.write_text("[general]\nlanguage = tr\n")
    assert cli("list").err == f"Uyarı: {own_file}: language auto, en veya tr olmalı\n"

    result = cli("--language", "de", "list")  # wrong as an option too
    assert result.code == 2 and len(result.err.splitlines()) == 2 and result.err.count("Uyarı") == 1


def test_completion_prints_no_warnings(cli, own_file, monkeypatch):
    own_file.write_text("[general]\nlanguage = de\n")
    monkeypatch.setenv("_PARDUS_CONNECTOR_COMPLETE", "bash_source")
    result = cli()
    assert "_PARDUS_CONNECTOR_COMPLETE=bash_complete" in result.out and result.err == ""


def test_the_installed_command_runs():
    result = subprocess.run([sys.executable, "-m", "pardus_connector.cli", "--help"], capture_output=True, text=True, check=True)
    assert "connectors" in result.stdout


def test_ctrl_c_ends_the_wait(cli, client, monkeypatch):
    store(client)
    monkeypatch.setattr(client, "apply", lambda name: (_ for _ in ()).throw(KeyboardInterrupt()))
    result = cli("apply", "office", typed=[])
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


# --- certificates that pardus-connector requests itself (#63) ------------------------------------------------

ENROLLED = CertificateInfo(
    source="ca1.example.org\\Example CA",
    profiles=("cable", "wifi"),
    expires="2027-01-20T12:00:00+00:00",
    renewal="2026-12-21T12:00:00+00:00",
    attempted="2026-12-01T12:00:00+00:00",
)


def test_certificate_shows_the_certificates(cli, client):
    client.enrolled = [ENROLLED]
    result = cli("certificate")
    assert result.code == 0
    assert "Certificate from ca1.example.org\\Example CA, for cable, wifi" in result.out
    assert "Expires: 2027-01-20" in result.out
    assert "Renewal: from 2026-12-21" in result.out
    assert "Last attempt: 2026-12-01" in result.out and "it worked" in result.out
    assert "Request" not in result.out
    assert "Not logged in with yet" not in result.out


def test_certificate_shows_profiles_that_havent_logged_in_with_it(cli, client):
    client.enrolled = [dataclasses.replace(ENROLLED, untested=("cable",))]
    assert "Not logged in with yet, as they weren't in use: cable" in cli("certificate").out


def test_certificate_without_any(cli, client):
    for command in (["certificate"], ["certificate", "renew"]):
        result = cli(*command)
        assert (result.code, result.out) == (0, "No profile uses a certificate that pardus-connector requests itself.\n")
    assert client.renewals == []


def test_certificate_shows_what_is_wrong(cli, client):
    problem = Problem("wifi", "802.1X authentication failed on {interface}: {reason}", {"interface": "wlan0", "reason": "no"})
    client.enrolled = [
        dataclasses.replace(ENROLLED, problem=problem, refused=("wifi",), requested="2026-12-01T12:00:00+00:00"),
        dataclasses.replace(ENROLLED, expires="", renewal="", requested="2026-12-01T12:00:00+00:00", request_id="42"),
        dataclasses.replace(ENROLLED, expired=True, overdue=True),
    ]
    first, second, third = cli("certificate").out.split("\n\n")
    assert "wifi: 802.1X authentication failed on wlan0: no" in first
    assert "Still using the certificate before it: wifi" in first
    assert "pardus-connector certificate clear" in first
    assert "There is no certificate yet" in second and "as number 42" in second
    assert "Expired: 2027-01-20" in third and "another network" in third


def test_certificate_renew(cli, client):
    client.enrolled = [ENROLLED]
    assert "was renewed" in cli("certificate", "renew").out
    client.renewed = False
    assert "needs to be renewed yet" in cli("certificate", "renew", "--due").out
    assert client.renewals == [False, True]


def test_the_timer_is_quiet_without_certificates(cli, client):
    client.renewed = False
    result = cli("certificate", "renew", "--due")
    assert (result.code, result.err) == (0, "")


def test_a_failed_renewal_fails_the_command(cli, client):
    client.fail = CertificateRequestWaiting(source="CA", request="42")
    result = cli("certificate", "renew", "--due")
    assert result.code == 1
    assert "waiting for approval at CA, as number 42" in result.err


def test_certificate_clear(cli, client):
    assert cli("certificate", "clear").code == 1  # nothing is pending
    pending = dataclasses.replace(ENROLLED, requested="2026-12-01T12:00:00+00:00")
    client.enrolled = [ENROLLED, pending]
    assert cli("certificate", "clear").code == 0
    client.enrolled = [pending, dataclasses.replace(pending, profiles=("lab",))]
    result = cli("certificate", "clear")
    assert result.code == 2 and "cable, lab" in result.err
    assert cli("certificate", "clear", "lab").code == 0
    assert client.cleared == [("cable", ""), ("lab", "")]


# --- the certificates of users (#116) --------------------------------------------------------------------------------

ALICES = dataclasses.replace(ENROLLED, profiles=("wired-users",), user="alice")


def test_certificate_shows_the_certificates_of_users(cli, client):
    client.enrolled = [ENROLLED, ALICES, dataclasses.replace(ALICES, user="bob", expires="", renewal="", attempted="", wanted=True)]
    machines, alices, bobs = cli("certificate").out.split("\n\n")
    assert "Certificate from ca1.example.org\\Example CA, for cable, wifi" in machines
    assert "Certificate of alice from ca1.example.org\\Example CA, for wired-users" in alices
    assert "Expires: 2027-01-20" in alices and "requests one while" not in alices
    assert "There is no certificate yet" in bobs
    assert "requests one while bob is at the screen and the domain can be reached" in bobs


def test_certificate_shows_what_is_wrong_with_a_users(cli, client):
    client.enrolled = [
        dataclasses.replace(ALICES, requested="2026-12-01T12:00:00+00:00"),
        dataclasses.replace(ALICES, expired=True, wanted=True),
    ]
    first, second = cli("certificate").out.split("\n\n")
    assert "`pardus-connector certificate clear --user alice`" in first
    assert "Expired: 2027-01-20" in second and "another network" not in second


def test_certificate_renew_with_the_certificates_of_users(cli, client):
    """Whether there will be new ones isn't known before they are at the screen."""
    client.enrolled, client.renewed = [ALICES], False
    result = cli("certificate", "renew")
    assert result.code == 0 and client.renewals == [False]
    assert result.out == (
        "The certificates of users are renewed while their user is at the screen and the domain can be reached.\n"
    )
    client.enrolled, client.renewed = [ENROLLED, ALICES], True
    result = cli("certificate", "renew")
    assert "was renewed" in result.out and "certificates of users" in result.out
    assert "certificates of users" not in cli("certificate", "renew", "--due").out


def test_certificate_clear_with_a_user(cli, client):
    machines, alices, bobs = (
        dataclasses.replace(info, profiles=("office",), requested="2026-12-01T12:00:00+00:00")
        for info in (ENROLLED, ALICES, dataclasses.replace(ALICES, user="bob"))
    )
    client.enrolled = [ENROLLED, alices]
    result = cli("certificate", "clear")
    assert result.code == 0 and "makes another while alice is at the screen" in result.out
    client.enrolled = [machines, alices, bobs]
    result = cli("certificate", "clear", "office")
    assert result.code == 2 and "office, office --user alice, office --user bob" in result.err
    assert cli("certificate", "clear", "--user", "bob").code == 0
    assert cli("certificate", "clear", "office", "--user", "alice").code == 0
    assert client.cleared == [("office", "alice"), ("office", "bob"), ("office", "alice")]
    result = cli("certificate", "clear", "--user", "carol")
    assert result.code == 1 and len(client.cleared) == 3


@pytest.mark.parametrize(
    ("changes", "text"),
    [
        ({"overdue": True}, "the certificate of alice for wired-users is overdue"),
        ({"refused": ("wired-users",), "previous_expires": "2026-12-30T12:00:00+00:00"}, "of alice didn't work for wired-users"),
        ({"expired": True, "wanted": True}, ""),  # she isn't here
    ],
)
def test_check_warns_about_the_certificates_of_users(cli, client, changes, text):
    client.enrolled = [dataclasses.replace(ALICES, **changes)]
    result = cli("check")
    assert result.code == 0 and result.err.count("Warning") == bool(text) and text in result.err


# --- pardus-connector fix dns-hostname (#72) ----------------------------------------------------------------------


@pytest.mark.parametrize(("typed", "fixed"), [(["yes"], True), (["y"], True), (["no"], False), ([""], False)])
def test_fix_dns_hostname_asks_first(cli, client, typed, fixed):
    result = cli("fix", "dns-hostname", typed=typed)
    assert "The DNS name of PC1$ in Active Directory is pc1, but must be pc1.example.org." in result.out
    assert "Change it in Active Directory to pc1.example.org?" in result.err
    assert (result.code == 0) is fixed
    assert client.dns_fixes == int(fixed)
    assert ("now has pc1.example.org" in result.out) is fixed


def test_fix_dns_hostname_without_a_terminal_needs_yes(cli, client):
    assert cli("fix", "dns-hostname").code == 2
    assert client.dns_fixes == 0
    result = cli("fix", "dns-hostname", "--yes")
    assert result.code == 0 and "pardus-connector certificate renew" in result.out
    assert client.dns_fixes == 1


def test_fix_dns_hostname_with_a_missing_name(cli, client):
    client.dns = dataclasses.replace(client.dns, found="")
    assert "is -, but must be pc1.example.org" in cli("fix", "dns-hostname", "--yes").out


def test_fix_dns_hostname_changes_nothing_that_is_right(cli, client):
    client.dns = dataclasses.replace(client.dns, found="PC1.example.org")
    result = cli("fix", "dns-hostname")
    assert result.code == 0 and "already has PC1.example.org" in result.out
    assert client.dns_fixes == 0


def test_fix_dns_hostname_that_fails(cli, client):
    def failing():
        raise DnsHostNameNotChanged(account="PC1$", expected="pc1.example.org", reason="Insufficient access")

    client.fix_dns_name = failing
    result = cli("fix", "dns-hostname", "--yes")
    assert result.code == 1 and "couldn't be changed to pc1.example.org: Insufficient access" in result.err


# --- pardus-connector fix samba-password (#109) -------------------------------------------------------------------


@pytest.mark.parametrize(("typed", "fixed"), [(["yes"], True), (["no"], False), ([""], False)])
def test_fix_samba_password_lists_everything_and_asks_first(cli, client, typed, fixed):
    result = cli("fix", "samba-password", typed=typed)
    assert "- the password of PC1$ in Active Directory" in result.out
    assert "ad_update_samba_machine_account_password = true in [domain/example.org]" in result.out
    assert "smb.conf: workgroup = EXAMPLE (now: -)" in result.out
    assert "SSSD is restarted" in result.out
    assert "Change all of this?" in result.err
    assert (result.code == 0, client.samba_fixes) == (fixed, int(fixed))
    assert ("Nothing was changed." in result.err) is not fixed


def test_fix_samba_password_without_a_terminal_needs_yes(cli, client):
    assert cli("fix", "samba-password").code == 2
    assert client.samba_fixes == 0
    assert cli("fix", "samba-password", "--yes").code == 0
    assert client.samba_fixes == 1


def test_fix_samba_password_names_only_what_changes(cli, client):
    client.samba = SambaCopy("PC1$", False, "", (SambaSetting("workgroup", "WORKGROUP", "EXAMPLE"),))
    out = cli("fix", "samba-password", "--yes").out
    assert "in Active Directory" not in out and "sssd.conf" not in out and "SSSD is restarted" not in out
    assert "(now: WORKGROUP)" in out


def test_fix_samba_password_changes_nothing_that_is_right(cli, client):
    client.samba = SambaCopy("PC1$", False, "", ())
    result = cli("fix", "samba-password")
    assert result.code == 0 and "Nothing was changed." in result.out
    assert client.samba_fixes == 0


def test_fix_samba_password_that_fails(cli, client):
    client.fail = MachinePasswordNotChanged(account="PC1$", reason="refused")
    result = cli("fix", "samba-password", "--yes")
    assert result.code == 1 and "everything is as it was: refused" in result.err


def test_fix_refuses_what_it_does_not_know(cli):
    assert cli("fix", "nonsense").code == 2
    assert "dns-hostname" in cli("fix", "--help").out


def test_certificate_refuses_what_it_does_not_know(cli):
    assert cli("certificate", "nonsense").code == 2
    assert cli("certificate", "renew", "nonsense").code == 2
    assert "renew" in cli("certificate", "--help").out


@pytest.mark.parametrize(
    ("changes", "text"),
    [
        ({"overdue": True}, "is overdue"),
        ({"overdue": True, "expired": True}, "wasn't renewed"),
        ({"refused": ("wifi",), "previous_expires": "2026-12-30T12:00:00+00:00"}, "didn't work for wifi"),
    ],
)
def test_check_warns_about_certificates(cli, client, changes, text):
    client.enrolled = [ENROLLED]
    assert "Warning" not in cli("check").err
    client.enrolled = [dataclasses.replace(ENROLLED, **changes)]
    result = cli("check")
    assert result.code == 0
    assert result.err.count("Warning") == 1 and text in result.err


def test_a_new_profile_that_waits_for_its_certificate_is_stored(cli, client, monkeypatch):
    def prepare(self, settings):
        raise CertificateRequestWaiting(source="CA", request="42")

    monkeypatch.setattr(Dummy, "prepare", prepare)
    result = cli("create", "office", "--wired", "eno1", "--connector", "dummy", "--identity", "alice", "--secrets-stdin", stdin=f"password={SECRET}\n")  # fmt: skip
    assert result.code == 1
    assert "as number 42" in result.err and "every day" in result.err
    assert client.store.names() == ["office"]


# --- what an administrator set (#128) --------------------------------------------------------------------------


@pytest.fixture
def administrator(tmp_path):
    """Write the settings file. ``{ca}`` in it is the CA certificate's path."""
    (tmp_path / "ca.pem").write_bytes(b"the CA")

    def write(text):
        root_utils.SETTINGS_FILE.write_text(text.format(ca=tmp_path / "ca.pem"))

    return write


DEFAULTS = "[defaults]\nca_cert = {ca}\nretries = 3\n[defaults wifi]\nretries = 5\n"
LOCKS = DEFAULTS + "[locked]\nsettings = ca_cert, check_server\n"
WITH_SECRET = {"stdin": f"password={SECRET}\n"}


def test_create_uses_the_defaults_and_shows_them(cli, client, administrator, tmp_path):
    administrator(DEFAULTS)
    result = cli(*CREATE, "--secrets-stdin", **WITH_SECRET)
    assert (result.code, result.err) == (0, "")
    assert result.out.splitlines() == [
        "Set by an administrator, for new profiles:",
        f"  CA certificate (ca_cert): {tmp_path / 'ca.pem'}",
        "  Retries (retries): 3",
        f"Created profile office for {ME}.",
        "Status: connected",
    ]
    assert client.sent[0].settings == {"identity": "alice", "password": SECRET, "ca_cert": str(tmp_path / "ca.pem"), "retries": 3}


def test_what_is_given_comes_before_a_default(cli, client, administrator):
    administrator(DEFAULTS)
    result = cli(*CREATE, "--retries", "7", "--ca-cert", "", "--secrets-stdin", **WITH_SECRET)
    assert result.code == 0 and "Set by an administrator" not in result.out
    assert client.sent[0].settings["retries"] == 7 and not client.sent[0].settings["ca_cert"]


def test_defaults_for_wifi(cli, client, administrator):
    administrator(DEFAULTS)
    assert cli("create", "w", "--wifi", "Corp", *CREATE[4:], "--secrets-stdin", **WITH_SECRET).code == 0
    assert client.sent[0].settings["retries"] == 5


def test_nobody_is_asked_for_what_has_a_default(cli, client, administrator):
    administrator("[defaults]\nidentity = pc\n")
    result = cli("create", "office", "--wired", "eno1", "--connector", "dummy", typed=[SECRET])
    assert result.code == 0 and "Identity:" not in result.err
    assert client.sent[0].settings == {"identity": "pc", "password": SECRET}


@pytest.mark.parametrize("terminal", [True, False])
def test_an_option_for_a_locked_setting_is_refused_unless_it_is_the_locked_value(cli, client, administrator, terminal):
    administrator(LOCKS)
    how = {"typed": [SECRET]} if terminal else WITH_SECRET
    secret = ("--ask-password",) if terminal else ("--secrets-stdin",)
    result = cli(*CREATE, "--check-server", "no", *secret, **how)
    assert result.code == 1
    assert "  check_server: an administrator locked this setting, and it must have the locked value\n" in result.err
    assert client.store.names() == []
    result = cli(*CREATE, "--check-server", "yes", *secret, **how)
    assert result.code == 0 and "(ca_cert): " in result.out and " (locked)\n" in result.out


def test_a_change_brings_the_locked_values(cli, client, administrator, tmp_path):
    """A stored profile that differs stays as it is until then (Q104)."""
    store(client, check_server=False)
    administrator(LOCKS)
    assert cli("apply", "office").code == 0
    result = cli("change", "office", "--retries", "4")
    assert result.code == 0
    assert result.out.splitlines() == [
        "An administrator locked these settings, so the profile gets their values:",
        f"  CA certificate (ca_cert): {tmp_path / 'ca.pem'} (locked)",
        "  Check the server (check_server): yes (locked)",
        "Changed profile office.",
        "Status: connected",
    ]
    settings = client.store.load("office").settings
    assert (settings["check_server"], settings["retries"]) == (True, 4)
    result = cli("change", "office", "--retries", "6")  # now it has them, in a copy of its own
    assert result.out.splitlines() == ["Changed profile office.", "Status: connected"]


@pytest.mark.parametrize("option", [("--check-server", "no"), ("--ca-cert", ""), ("--clear", "ca_cert")])
def test_a_change_of_a_locked_setting_is_refused(cli, client, administrator, tmp_path, option):
    store(client, check_server=True, ca_cert=str(tmp_path / "ca.pem"))
    administrator(LOCKS)
    before = client.store.load("office")
    result = cli("change", "office", *option)
    assert result.code == 1 and "an administrator locked this setting" in result.err
    assert client.store.load("office") == before


def test_a_change_uses_no_new_default(cli, client, administrator):
    store(client)
    administrator(DEFAULTS)
    assert cli("change", "office", "--identity", "bob").code == 0
    assert set(client.store.load("office").settings) == {"identity"}
    assert client.calls.count("check") == 0  # nothing is locked, so nothing more is asked


def test_check_names_a_profile_that_differs_from_a_lock(cli, client, administrator):
    store(client, check_server=False)
    administrator(LOCKS)
    result = cli("check", "office")
    assert (result.code, result.out) == (0, "office: no problems found\n")  # it keeps working
    assert result.err == "Warning: office differs from what an administrator locked: ca_cert, check_server. It keeps working, and gets the locked values the next time it is changed.\n"  # fmt: skip


def test_a_damaged_settings_file_stops_changes_but_not_stored_profiles(cli, client, administrator):
    store(client)
    administrator("[locked\n")
    reason = f"  {root_utils.SETTINGS_FILE}: can't be read: line 1 comes before the first [section]\n"
    for command in (("change", "office", "--retries", "4"), ("create", "w", "--wifi", "Corp", *CREATE[4:])):
        result = cli(*command)
        assert result.code == 1 and reason in result.err
    assert cli("apply", "office").code == cli("status", "office").code == cli("connect", "office").code == 0
    result = cli("check", "office")
    assert result.code == 1 and reason in result.out


def test_the_defaults_in_turkish(cli, client, administrator, monkeypatch):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    monkeypatch.setenv("LANGUAGE", "tr")
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    administrator(LOCKS)
    result = cli(*CREATE, "--secrets-stdin", **WITH_SECRET)
    assert result.code == 0 and "Sunucuyu doğrula (check_server): evet (kilitli)" in result.out
    assert "Set by" not in result.out


# --- the CA from Active Directory (#124) -----------------------------------------------------------------------

CREATE_FROM_CA = ("create", "pc", "--wired", "eno1", "--machine", "--connector", "from-ca", "--server-name", "radius")
FOUND = """\
Found in Active Directory, at dc1.example.org:
  CA host (ca_host): ca1.example.org
  CA name (ca_name): Example CA
  Certificate template (template): Machine8021X
  Domain controller (controller): dc1.example.org
  Issuing CA's certificate (issuer): CN=Example CA, valid until 2030-01-01, SHA-256 AB:CD
Whether this PC may use the template is only known for sure when it asks the CA.
"""
FROM_AD = {
    "ca_host": "ca1.example.org", "ca_name": "Example CA", "template": "Machine8021X", "controller": "dc1.example.org",
    "issuer": b"PEM\n",
}  # fmt: skip


def listed(host="ca1.example.org", name="Example CA", templates=("Machine8021X",)):
    certificate = CaCertificate("CN=Example CA", "2030-01-01T12:00:00+00:00", "AB:CD", "PEM\n")
    web = Template("Web", "Web Server", (Obstacle.NOT_FOR_COMPUTERS, Obstacle.NO_DNS_NAME))
    return Authority(host, name, "", (certificate,), (*map(Template, templates), web))


@pytest.fixture
def forest(client, monkeypatch):
    """Give Active Directory these CAs. A profile is checked and then only kept in ``client.sent``."""

    def save(profile):
        client._called("save")
        if problems := client.store.check(profile):
            raise InvalidProfile(problems, name=profile.name)
        client.sent.append(profile)
        return True

    monkeypatch.setattr(client, "save", save)

    def forest(*authorities):
        client.directory = Directory("dc1.example.org", authorities)

    return forest


def test_create_takes_the_ca_from_active_directory(cli, client, forest):
    forest(listed())
    result = cli(*CREATE_FROM_CA, typed=["y"])
    assert (result.code, result.out.startswith(FOUND)) == (0, True), result.err
    assert "Use these settings?" in result.err
    assert client.sent[0].settings == FROM_AD | {"server_name": "radius"}
    assert client.asked == [""]


def test_create_without_anybody_to_ask(cli, client, forest):
    forest(listed())
    result = cli(*CREATE_FROM_CA)
    assert result.code == 2 and "use --yes" in result.err and result.out == FOUND
    assert client.sent == []
    assert cli(*CREATE_FROM_CA, "--yes").code == 0
    assert client.sent[0].settings == FROM_AD | {"server_name": "radius"}


def test_create_and_the_answer_is_no(cli, client, forest):
    forest(listed())
    result = cli(*CREATE_FROM_CA, typed=["n"])
    assert result.code == 1 and "Nothing was stored" in result.err and client.sent == []


def test_create_with_two_cas_and_two_templates(cli, client, forest):
    forest(listed(), listed("ca2.example.org", "Örnek CA", ("Machine8021X", "Other")))
    result = cli(*CREATE_FROM_CA, "--yes")
    assert result.code == 2 and "choose with --ca-name: 'Example CA', 'Örnek CA'." in result.err
    result = cli(*CREATE_FROM_CA, "--yes", "--ca-name", "Örnek CA")
    assert result.code == 2 and "choose with --template: Machine8021X, Other." in result.err
    assert client.sent == []
    assert cli(*CREATE_FROM_CA, "--yes", "--ca-name", "Örnek CA", "--template", "Other").code == 0
    assert (client.sent[0].settings["ca_host"], client.sent[0].settings["template"]) == ("ca2.example.org", "Other")


def test_nothing_is_looked_up_when_all_is_given(cli, client, forest, administrator, tmp_path):
    options = ["--ca-host", "h", "--ca-name", "n", "--template", "t", "--controller", "dc7", "--issuer", str(tmp_path / "ca.pem")]
    assert cli(*CREATE_FROM_CA, *options).code == 0
    administrator("[defaults from-ca]\nca_host = h\nca_name = n\ntemplate = t\ncontroller = dc7\nissuer = {ca}\n")
    assert cli("create", "pc2", *CREATE_FROM_CA[2:]).code == 0
    assert client.asked == [] and client.sent[0].settings == client.sent[1].settings


def test_a_default_comes_before_active_directory(cli, client, forest, administrator):
    forest(listed(), listed("ca2.example.org", "Second CA"))
    administrator("[defaults]\nca_name = Second CA\ncontroller = dc7.example.org\n[locked]\nsettings = ca_name\n")
    result = cli(*CREATE_FROM_CA, "--yes")
    assert result.code == 0 and "(ca_name)" not in result.out.partition("Found in Active Directory")[2]
    assert client.asked == ["dc7.example.org"]
    assert (client.sent[0].settings["ca_host"], client.sent[0].settings["ca_name"]) == ("ca2.example.org", "Second CA")


def test_the_settings_can_still_be_typed_in(cli, client, forest, tmp_path):
    (tmp_path / "ca.pem").write_bytes(b"the CA")
    typed = ["ca9", "My CA", "Mine", "dc9", str(tmp_path / "ca.pem")]
    client.directory = NoControllerAnswers(domain="example.org")
    result = cli(*CREATE_FROM_CA, typed=typed)
    assert result.code == 0 and "couldn't be looked up: " in result.err
    assert (client.sent[0].settings["ca_host"], client.sent[0].settings["template"]) == ("ca9", "Mine")
    forest(listed(templates=()))  # none that fits
    result = cli(*CREATE_FROM_CA, typed=typed)
    assert result.code == 0 and "lists no CA that fits" in result.err
    result = cli(*CREATE_FROM_CA)
    assert result.code == 1 and "ca_host: required" in result.err and len(client.sent) == 2  # the daemon says what is missing


def test_a_controller_that_is_no_host_name(cli, client, forest):
    for command in ((*CREATE_FROM_CA, "--controller", "dc 1"), ("certificate", "authorities", "--controller", "dc 1")):
        result = cli(*command)
        assert result.code == 2 and "must be a host name" in result.err
    assert client.asked == []


def test_change_looks_up_only_what_is_missing(cli, client, forest, monkeypatch, tmp_path):
    forest(listed())
    (tmp_path / "copy.pem").write_bytes(b"the CA")
    settings = FROM_AD | {"issuer": str(tmp_path / "copy.pem"), "server_name": "radius"}
    stored = Profile(name="pc", target=Target.wired("eno1"), scope=Scope.MACHINE, user=None, connector="from-ca", settings=settings)  # fmt: skip
    monkeypatch.setattr(client, "read", lambda name: stored)
    assert cli("change", "pc", "--server-name", "other").code == 0
    assert client.asked == [] and client.sent[0].settings == {**stored.settings, "server_name": "other"}
    assert cli("change", "pc", "--clear", "ca_host", "--clear", "issuer", "--yes").code == 0
    assert client.asked == ["dc1.example.org"] and client.sent[1].settings == FROM_AD | {"server_name": "radius"}


def test_certificate_authorities(cli, client, forest):
    result = cli("certificate", "authorities")
    assert (result.code, result.out.splitlines()[1]) == (0, "Active Directory lists no certification authority, or this PC may not see it.")  # fmt: skip
    forest(listed(), listed("ca2.example.org", "Örnek CA", ()))
    lines = cli("certificate", "authorities", "--controller", "dc1").out.splitlines()
    assert client.asked == ["", "dc1"]
    assert lines == [
        "Domain controller: dc1.example.org",
        "",
        "Example CA",
        "  Host: ca1.example.org",
        "  Certificate: CN=Example CA, valid until 2030-01-01, SHA-256 AB:CD",
        "  Template: Machine8021X",
        "",
        "Örnek CA",
        "  Host: ca2.example.org",
        "  Certificate: CN=Example CA, valid until 2030-01-01, SHA-256 AB:CD",
        "  Template: none is for logging a computer in to a network",
        "",
        "Whether this PC may use a template is only known for sure when it asks the CA.",
    ]
    assert "  Doesn't fit: Web (Web Server): it isn't for computers; the certificate doesn't get this PC's DNS name from Active Directory" in cli("certificate", "authorities", "--all").out  # fmt: skip


def test_certificate_authorities_that_cant_be_read(cli, client):
    client.directory = NoControllerAnswers(domain="example.org")
    result = cli("certificate", "authorities")
    assert result.code == 1 and "example.org" in result.err


# --- Group Policy (#125) ------------------------------------------------------------------------------


@pytest.fixture
def report(client):
    """A cable with a certificate, and a hidden Wi-Fi network whose trusted CA isn't found."""
    ou, domain = "OU=Lab,DC=example,DC=org", "DC=example,DC=org"
    cable = GroupPolicy("{1}", "Cable\x1b[31m", ou, enforced=True, kinds=(TargetKind.WIRED,))
    wifi = GroupPolicy("{2}", "Kablosuz", domain, kinds=(TargetKind.WIFI,))
    certificate = CaCertificate("CN=Example Root", "2030-01-01T12:00:00+00:00", "AB:CD", "-----BEGIN CERTIFICATE-----")
    hidden = Problem("network", "it is a hidden network, which pardus-connector doesn't support")
    lost = Problem("ca_cert", "no certificate: {fingerprint}", {"fingerprint": "00FF"})
    networks = (
        PolicyNetwork(
            cable, NetworkSettings(TargetKind.WIRED, "", (), EapMethod.TLS, (Scope.MACHINE,), ("r1.example.org",), ("0A1B",), unused=("maxStart: 3",)),
            "Kablolu ağ", (PlannedProfile(Scope.MACHINE, "from-ca", {"ca_host": "ca1", "server_name": "r1.example.org"}, {"issuer": (certificate,)}),),
        ),
        PolicyNetwork(
            wifi, NetworkSettings(TargetKind.WIFI, "Kurum", ("Kurum", "Kurum 5G"), EapMethod.PEAP, (Scope.USER,), (), (), "kim", (hidden,)),
            "", (PlannedProfile(Scope.USER, "no-such-connector", {"credentials": "password"}, {}, (lost,)),),
        ),
    )  # fmt: skip
    others = [
        GroupPolicy("{3}", "Limited", ou, reason=Reason.NOT_ALLOWED, kinds=(TargetKind.WIRED,)),
        GroupPolicy("{4}", "Screen saver", ou, reason=Reason.EMPTY),
        GroupPolicy("{5}", "Printers", ou),
        GroupPolicy("{6}", "{6}", ou, reason=Reason.UNREADABLE),
    ]
    client.report = PolicyReport("dc1.example.org", f"CN=PC1,{ou}", "Merkez", networks, (cable, wifi, *others), True, "Enroll", (lost,))
    return client.report


def test_policy(cli, client, report):
    result = cli("policy", "--controller", "dc1.example.org")
    assert (result.code, client.asked) == (0, ["dc1.example.org"])
    assert result.out.splitlines() == [
        "Domain controller: dc1.example.org",
        "This PC in Active Directory: CN=PC1,OU=Lab,DC=example,DC=org",
        "Site: Merkez",
        "PCs request certificates by themselves: yes, says the policy Enroll",
        "Not known: no certificate: 00FF",
        "",
        "Cable",
        r"  Policy: Cable\x1b[31m (linked to OU=Lab,DC=example,DC=org, enforced)",
        "  Login with: a certificate (EAP-TLS)",
        "  Names of the RADIUS server: r1.example.org",
        "  Trusted CA for it, SHA-1: 0A1B",
        "  Settings that pardus-connector doesn't use: maxStart: 3",
        "  Profile for the machine, connector from-ca",
        "    CA host (ca_host): ca1",
        "    Server name (server_name): r1.example.org",
        "    Issuing CA's certificate (issuer): CN=Example Root, valid until 2030-01-01, SHA-256 AB:CD",
        "",
        "Wi-Fi: Kurum, Kurum 5G",
        "  Policy: Kablosuz (linked to DC=example,DC=org)",
        "  Login with: a password (PEAP with MSCHAPv2)",
        "  Name before the encryption: kim",
        "  Can't be used as it is: it is a hidden network, which pardus-connector doesn't support",
        "  Profile for any user, connector no-such-connector",
        "    credentials: password",
        "    Missing: no certificate: 00FF",
        "",
        "Policies that aren't used:",
        "  Limited (linked to OU=Lab,DC=example,DC=org): it isn't meant for this PC, because of the groups it is limited to",
        "  {6} (linked to OU=Lab,DC=example,DC=org): this PC may not read it, or it doesn't exist any more",
        "This only shows the policies. No profile was made or changed.",
    ]
    assert client.store.names() == []


def test_policy_with_every_other_policy(cli, report):
    out = cli("policy", "--all").out
    assert "  Screen saver (linked to OU=Lab,DC=example,DC=org): it has no settings for computers\n" in out
    assert "  Printers (linked to OU=Lab,DC=example,DC=org): it has no settings for cable or Wi-Fi\n" in out


def test_policy_without_any(cli, client):
    out = cli("policy").out
    assert "Site: it has none\n" in out and "No policy for this PC is about cable or Wi-Fi.\n" in out
    assert "aren't used" not in out and "by themselves" not in out
    client.report = dataclasses.replace(client.report, site=None, enrollment=False, enrollment_policy="Off")
    out = cli("policy").out
    assert "Site: unknown\n" in out and "by themselves: no, says the policy Off\n" in out


def test_policy_that_cant_be_read(cli, client):
    client.report = DirectoryNotRead(controller="dc1.example.org", reason="refused")
    result = cli("policy")
    assert (result.code, result.out) == (1, "") and "refused" in result.err
    client.asked.clear()
    assert cli("policy", "--controller", "-x y").code == 2 and client.asked == []


def test_every_reason_has_its_text():
    from pardus_connector.frontends import policies

    assert set(policies._REASONS) == set(Reason)
    assert set(policies._METHODS) >= {EapMethod.TLS, EapMethod.PEAP}
