"""Tests for the administrator's defaults and locks (#128). The settings file is written to a temporary directory."""

import logging
import os

import pytest
from fakes import Dummy, Keyed, MachineOnly

from pardus_connector import utils
from pardus_connector.backends import TargetKind
from pardus_connector.connectors import Field, FieldKind, discover
from pardus_connector.connectors.none import NoAuth
from pardus_connector.presets import Defaults, Presets

WIRED, WIFI = TargetKind.WIRED, TargetKind.WIFI

# The file in the issue. {directory} is where the CA's certificate is.
FILE = """\
[defaults]
ca_host = ca1.example.org
ca_name = Example Issuing CA
template = PardusMachine
controller = dc1.example.org
server_name = radius.example.org
ca_cert = {directory}/radius-ca.pem

[defaults wifi]
server_name = wifi-radius.example.org

[locked]
settings = server_name, ca_cert, check_server
"""


class Colourful(Dummy):
    """A connector with a field of every kind, whose names others have for something else."""

    name = "colourful"
    fields = (
        Field("colour", FieldKind.CHOICE, "Colour", choices=("red", "blue")),
        Field("retries", FieldKind.CHOICE, "Retries", choices=("few", "many")),
        Field("identity", FieldKind.TEXT, "Identity", secret=True),
    )


@pytest.fixture(autouse=True)
def settings_file(tmp_path, monkeypatch):
    path = tmp_path / "etc" / "pardus-connector.ini"
    path.parent.mkdir(mode=0o755)
    (path.parent / "radius-ca.pem").write_bytes(b"the CA")
    monkeypatch.setattr(utils, "SETTINGS_FILE", path)
    return path


@pytest.fixture
def write(settings_file):
    def write(text, mode=0o644):
        settings_file.write_text(text, encoding="utf-8")
        settings_file.chmod(mode)

    return write


@pytest.fixture
def presets():
    return Presets(lambda: {cls.name: cls for cls in (Dummy, Keyed, Colourful, NoAuth)})


def logged(caplog):
    return [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING]


# --- defaults ------------------------------------------------------------------------------------


def test_the_file_in_the_issue_with_the_real_connectors(settings_file, write, caplog):
    write(FILE.format(directory=settings_file.parent))
    connectors, ca_cert = discover(), str(settings_file.parent / "radius-ca.pem")
    presets = Presets(lambda: connectors)
    locked = {"server_name", "ca_cert", "check_server"}
    checked = {"server_name": "radius.example.org", "ca_cert": ca_cert, "check_server": True}
    assert presets.get(connectors["user-password"], WIRED) == Defaults(checked, locked)
    assert presets.get(connectors["user-password"], WIFI).values == checked | {"server_name": "wifi-radius.example.org"}
    authority = {"ca_host": "ca1.example.org", "ca_name": "Example Issuing CA", "template": "PardusMachine", "controller": "dc1.example.org"}  # fmt: skip
    assert presets.get(connectors["enrolled-certificate"], WIRED) == Defaults(authority | checked, locked)
    assert presets.get(connectors["none"], WIRED) == Defaults()
    assert logged(caplog) == []


def test_domain_login_with_the_file_in_the_issue(settings_file, write):
    """It names a CA but not its issuer, so whoever wants only the password says so, also with a default (README)."""
    connectors, text = discover(), FILE.format(directory=settings_file.parent)
    presets, connector = Presets(lambda: connectors), connectors["domain-login"]
    write(text)
    assert [problem.field for problem in connector().validate(presets.get(connector, WIRED).values)] == ["issuer"]
    write(text.replace("[defaults]\n", "[defaults]\ncredentials = password\n"))
    assert connector().validate(presets.get(connector, WIRED).values) == []


def test_without_a_file_there_is_nothing(presets, settings_file, caplog):
    assert presets.get(Dummy, WIRED) == Defaults()
    assert presets.problems(Dummy, WIRED, {"check_server": False}) == []
    (settings_file.parent / "radius-ca.pem").unlink()
    settings_file.parent.rmdir()
    assert presets.get(Dummy, WIRED) == Defaults()
    assert logged(caplog) == []


def test_every_kind_of_field(presets, write, caplog):
    """Each connector gets the default as its own field takes it."""
    write("[defaults]\nidentity = %user%\ncheck_server = No\nretries = 3\ncolour = blue\nca_cert = /etc/hostname\n")
    values = {"identity": "%user%", "check_server": False, "retries": 3, "ca_cert": "/etc/hostname"}
    assert presets.get(Dummy, WIRED) == Defaults(values)
    assert presets.get(Colourful, WIRED) == Defaults({"colour": "blue"})  # its identity is a secret, and 3 is no choice
    assert logged(caplog) == []  # each line counts for some connector


def test_a_default_for_one_connector_comes_first(presets, write, caplog):
    """Q107: then the one for the kind of network, then the one for all."""
    write("[defaults keyed]\nidentity = key\n[defaults wifi]\nidentity = wifi\nretries = 5\n[defaults]\nidentity = pc\n")
    assert presets.get(Keyed, WIRED).values == {"identity": "key"}
    assert presets.get(Keyed, WIFI).values == {"identity": "key", "retries": 5}
    assert presets.get(Dummy, WIFI).values == {"identity": "wifi", "retries": 5}
    assert presets.get(Dummy, WIRED).values == {"identity": "pc"}
    assert logged(caplog) == []


def test_a_section_for_a_connector_that_isnt_there(presets, write, caplog):
    write("[defaults bluetooth]\nidentity = pc\n[defaults keyed]\ncolour = red\nidentity = key\n")
    assert presets.get(Dummy, WIRED) == Defaults()
    assert presets.get(Keyed, WIRED).values == {"identity": "key"}
    first, second = logged(caplog)
    assert "ignoring the section [defaults bluetooth]: no connector named bluetooth is installed" in first
    assert "ignoring colour in [defaults keyed]: this connector has no such setting" in second


def test_a_blank_default_is_none(presets, write, caplog):
    write("[defaults]\nidentity = pc\nretries =\n[defaults wifi]\nidentity =\n")
    assert presets.get(Dummy, WIFI) == presets.get(Dummy, WIRED) == Defaults({"identity": "pc"})
    assert logged(caplog) == []


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("sever_name = radius", "ignoring sever_name in [defaults]: no installed connector has this setting"),
        ("password = hunter2-hunter2", "ignoring password in [defaults]: a secret or a private key can't have a default"),
        ("key = /hunter2-hunter2", "ignoring key in [defaults]: a secret or a private key can't have a default"),
        ("check_server = hunter2-hunter2", "check_server in [defaults] is wrong: it must be yes or no"),
        ("retries = hunter2-hunter2", "retries in [defaults] is wrong: it must be a number"),
        ("colour = hunter2-hunter2", "colour in [defaults] is wrong: it must be one of: red, blue"),
        ("ca_cert = hunter2-hunter2.pem", "ca_cert in [defaults] is wrong: it must be the file's whole path"),
    ],
)
def test_a_line_that_doesnt_count_is_logged_without_its_value(presets, write, caplog, line, message):
    write(f"[defaults]\nidentity = pc\n{line}\n")
    assert presets.get(Keyed, WIRED) == Defaults({"identity": "pc"})
    (found,) = logged(caplog)
    assert message in found and "hunter2" not in found


def test_a_file_that_is_missing_is_logged_and_shown_all_the_same(presets, write, caplog):
    """Whoever creates a profile sees which file is missing, instead of a profile without the check."""
    write("[defaults]\nca_cert = /nowhere/ca.pem\n")
    assert presets.get(Dummy, WIRED) == Defaults({"ca_cert": "/nowhere/ca.pem"})
    assert "ca_cert in [defaults]: there is no such file" in logged(caplog)[0]


def test_the_file_is_read_each_time_and_logged_when_it_is_new(presets, write, caplog):
    write("[defaults]\nidentity = one\nnonsense = 1\n")
    assert [presets.get(Dummy, kind).values["identity"] for kind in (WIRED, WIFI, WIRED)] == ["one"] * 3
    assert len(logged(caplog)) == 1
    write("[defaults]\nidentity = two\n")
    assert presets.get(Dummy, WIRED).values["identity"] == "two"
    write("[defaults]\nidentity = two\nnonsense = 1\n")
    presets.get(Dummy, WIRED)
    assert len(logged(caplog)) == 2


# --- locks -----------------------------------------------------------------------------------------------


def locked(presets, given, kind=WIRED, connector=Dummy):
    """The settings that a lock refuses."""
    problems = presets.problems(connector, kind, given)
    assert all(problem.locked for problem in problems)
    return [problem.field for problem in problems]


def test_a_lock_takes_only_the_default(presets, write):
    write("[defaults]\nidentity = pc\n[defaults wifi]\nidentity = laptop\n[locked]\nsettings = identity\n")
    assert presets.get(Dummy, WIRED) == Defaults({"identity": "pc"}, {"identity"})
    assert locked(presets, {"identity": "pc", "retries": 3}) == []
    assert locked(presets, {"identity": "laptop"}) == ["identity"]
    assert locked(presets, {"identity": "laptop"}, WIFI) == []
    assert locked(presets, {}) == locked(presets, {"identity": " "}) == ["identity"]  # leaving it out is no way around it
    assert locked(presets, {}, connector=NoAuth) == []


def test_a_lock_without_a_default_takes_the_connectors_own(presets, write, caplog):
    write("[locked]\nsettings = check_server\n")
    assert presets.get(Dummy, WIRED) == Defaults({"check_server": True}, {"check_server"})
    assert locked(presets, {"check_server": True}) == locked(presets, {}) == []  # left out, it is on
    assert locked(presets, {"check_server": False}) == ["check_server"]
    assert locked(presets, {"check_server": "yes"}) == ["check_server"]  # what only a program would send
    assert logged(caplog) == []


@pytest.mark.parametrize("names", ["check_server,identity", " check_server ,, identity,", "check_server,\n  identity", "check_server\n  identity"])  # fmt: skip
def test_several_locks(presets, write, names):
    write(f"[defaults]\nidentity = pc\n[locked]\nsettings = {names}\n")
    assert presets.get(Dummy, WIRED).locked == {"check_server", "identity"}


def test_a_locked_file_goes_by_its_content(presets, settings_file, write, tmp_path):
    """A profile has a copy of the file, and the client sends it opened."""
    original, copy = settings_file.parent / "radius-ca.pem", tmp_path / "ca_cert-1234.pem"
    write(f"[defaults]\nca_cert = {original}\n[locked]\nsettings = ca_cert\n")
    copy.write_bytes(b"the CA")
    assert locked(presets, {"ca_cert": str(copy)}) == []
    copy.write_bytes(b"my own CA")
    assert locked(presets, {"ca_cert": str(copy)}) == ["ca_cert"]
    assert locked(presets, {}) == locked(presets, {"ca_cert": "/nowhere"}) == ["ca_cert"]
    original.unlink()
    (problem,) = presets.problems(Dummy, WIRED, {"ca_cert": str(copy)})
    assert (problem.field, problem.locked) == ("ca_cert", False)  # it isn't known whether the profile differs
    assert str(original) in problem.message()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[locked]\nsettings = identity\n", "identity isn't locked for {kind} networks: it has no default there"),
        ("[defaults]\nidentity =\n[locked]\nsettings = identity\n", "identity isn't locked for {kind} networks"),
        ("[locked]\nsettings = password\n", "password isn't locked for {kind} networks"),
        ("[locked]\nsettings = key\n", "key isn't locked for {kind} networks"),
    ],
)
def test_a_lock_without_any_value_is_logged_and_ignored(presets, write, caplog, text, message):
    write(text)
    assert presets.get(Keyed, WIRED) == Defaults()
    assert locked(presets, {"identity": "pc"}, connector=Keyed) == []
    assert [message.format(kind=kind) in line for kind, line in zip(("wired", "wifi"), logged(caplog), strict=True)] == [True] * 2


def test_a_lock_for_one_kind_of_network_only(presets, write, caplog):
    write("[defaults wifi]\nidentity = laptop\n[locked]\nsettings = identity\n")
    assert locked(presets, {"identity": "x"}, WIRED) == []
    assert locked(presets, {"identity": "x"}, WIFI) == ["identity"]
    assert ["isn't locked for wired networks" in line for line in logged(caplog)] == [True]


def test_a_lock_with_a_default_for_one_connector_only(presets, write, caplog):
    write("[defaults keyed]\nidentity = key\n[locked]\nsettings = identity\n")
    assert locked(presets, {"identity": "x"}, connector=Keyed) == ["identity"]
    assert locked(presets, {"identity": "x"}, connector=Dummy) == []
    names = "networks with dummy: it has no default there"
    messages = [line for line in logged(caplog) if "isn't locked" in line]
    assert [names in line for line in messages] == [True, True]  # cable and Wi-Fi


def test_a_lock_of_something_unknown(presets, write, caplog):
    write("[locked]\nsettings = check_sever\n")
    assert presets.get(Dummy, WIRED) == Defaults()
    assert "can't lock check_sever: no installed connector has this setting" in logged(caplog)[0]


@pytest.mark.parametrize("line", ["check_server = perhaps", "ca_cert = radius-ca.pem", "retries = many"])
def test_a_wrong_default_doesnt_lift_the_lock(presets, write, caplog, line):
    """Otherwise a typo would. Connectors without the setting aren't concerned."""
    name = line.partition(" ")[0]
    write(f"[defaults]\n{line}\n[locked]\nsettings = {name}\n")
    (problem,) = presets.get(Dummy, WIRED).problems
    assert problem.message() == f"the default of the locked setting {name} is wrong"
    assert presets.problems(Dummy, WIRED, {}) == [problem]
    assert (problem.field, problem.locked) == (str(utils.SETTINGS_FILE), False)
    assert presets.get(NoAuth, WIRED) == Defaults()


@pytest.mark.parametrize(
    ("text", "mode", "message"),
    [
        ("[defaults]\nidentity\n", 0o644, "can't be read: line 2 isn't 'name = value'"),
        ("[locked]\nsettings = identity\n[locked]\n", 0o644, "can't be read: section [locked] appears twice"),
        ("[locked]\nsettings = check_server\n", 0o666, "must be a regular file that only root can change"),
    ],
)
def test_a_file_that_cant_be_used_stops_every_change(presets, write, caplog, text, mode, message):
    write(text, mode)
    for connector in (Dummy, NoAuth):
        (problem,) = presets.get(connector, WIRED).problems
        assert (problem.field, problem.message(), problem.locked) == (str(utils.SETTINGS_FILE), message, False)
        assert presets.problems(connector, WIRED, {}) == [problem]
    assert len(logged(caplog)) == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_a_file_that_isnt_readable_stops_every_change_too(presets, write):
    write("[locked]\nsettings = check_server\n", 0o000)
    (problem,) = presets.get(MachineOnly, WIRED).problems
    assert problem.message() == "can't be read: Permission denied"
