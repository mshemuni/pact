"""What the CLI, the TUI and the GUI share (#117). The CLI's own tests show that its output has it all."""

import grp
import os
import pwd
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_i18n import TR_PO, compile_po

from pardus_connector import utils as root_utils
from pardus_connector.backends import State, Status, Target
from pardus_connector.client import CertificateInfo, ConnectorInfo, ProfileInfo
from pardus_connector.connectors import Field, FieldKind, Problem, Scope
from pardus_connector.errors import AccessDenied, AuthenticationFailed, OnlyTheirOwn, PardusConnectorError, ProfileNotFound
from pardus_connector.frontends import fields, notices
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer

SOURCES = Path(fields.__file__).parent
ENGLISH = Texts("en")


@pytest.fixture
def turkish(tmp_path, monkeypatch):
    monkeypatch.setattr(root_utils, "LOCALE_DIR", tmp_path / "locale")
    compile_po(TR_PO, tmp_path / "locale", "tr")
    return Texts("tr")


def connector(*its_fields, name="office-login", after_refusal=""):
    return ConnectorInfo(name, "Office login", frozenset(Scope), its_fields, root_utils.TEXT_DOMAIN, after_refusal)


# --- no command line in it ---------------------------------------------------------------------------


def test_it_needs_no_click():
    """The GUI's and the TUI's packages don't bring Click, and the CLI isn't theirs to import."""
    names = ", ".join(f"pardus_connector.frontends.{path.stem}" for path in SOURCES.glob("*.py") if path.stem != "__init__")
    code = f"import sys, {names}; sys.exit(bool({{'click', 'pardus_connector.cli'}} & set(sys.modules)))"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


# --- texts ---------------------------------------------------------------------------------------------------


def test_networks_and_owners(turkish):
    office = ProfileInfo("office", True, target=Target.wired("eno1"), scope=Scope.USER, user="alice")
    assert (ENGLISH.network(office.target), ENGLISH.owner(office)) == ("eno1 (cable)", "alice")
    machine = ProfileInfo("pc", False, target=Target.wifi("Corp"), scope=Scope.MACHINE)
    assert (ENGLISH.network(machine.target), ENGLISH.owner(machine)) == ("Corp (Wi-Fi)", "the machine")
    assert (turkish.network(office.target), turkish.owner(machine)) == ("eno1 (kablo)", "makine")
    assert ENGLISH.owner(ProfileInfo("all", False, scope=Scope.USER)) == "any user"
    unreadable = ProfileInfo("bad", False, broken=True)
    assert (ENGLISH.network(unreadable.target), ENGLISH.owner(unreadable)) == ("?", "?")
    assert ENGLISH.scopes(connector()) == "the machine, users"


def test_statuses(turkish):
    refused = Status(State.FAILED, "the login was refused", refused=True)
    assert ENGLISH.status(refused) == "failed: the login was refused"
    assert (ENGLISH.state(refused), ENGLISH.reason(refused)) == ("failed", "the login was refused")
    assert ENGLISH.status(Status(State.CONNECTED)) == "connected"
    assert ENGLISH.status(None) == "unknown"
    assert turkish.status(Status(State.CONNECTED)) == "bağlı"


@pytest.mark.parametrize(
    ("status", "scope", "says"),
    [
        (Status(State.FAILED, "x", refused=True), Scope.USER, True),
        (Status(State.FAILED, "x", refused=True), Scope.MACHINE, False),
        (Status(State.FAILED, "x"), Scope.USER, False),  # nobody answered
        (Status(State.CONNECTED, refused=True), Scope.USER, False),
        (None, Scope.USER, False),
        (Status(State.FAILED, "x", refused=True), None, False),
    ],
)
def test_what_to_do_after_a_refusal(status, scope, says):
    info = ProfileInfo("office", True, scope=scope, status=status)
    assert info.is_refused is says
    asks = connector(after_refusal="Give {profile} a new password.")
    assert ENGLISH.what_to_do(info, asks) == ("Give office a new password." if says else None)
    assert ENGLISH.what_to_do(info, connector()) is None
    assert ENGLISH.what_to_do(info, None) is None  # its connector isn't installed


def test_to_printable():
    assert Fixer.to_printable("Çalışma\n\x07") == r"Çalışma\n\x07"


# --- fields ----------------------------------------------------------------------------------------------------


NUMBER = Field("retries", FieldKind.NUMBER, "Retries")
YES_NO = Field("check_server", FieldKind.BOOLEAN, "Check the server")
CHOICE = Field("colour", FieldKind.CHOICE, "Colour", choices=("red", "blue"))
FILE = Field("ca_cert", FieldKind.FILE, "CA certificate")
TEXT = Field("identity", FieldKind.TEXT, "Identity")
SECRET = Field("password", FieldKind.TEXT, "Password", secret=True)


@pytest.mark.parametrize(
    ("field", "text", "value"),
    [
        (NUMBER, " 3 ", 3),
        (YES_NO, "Yes", True),
        (YES_NO, "0", False),
        (CHOICE, "red", "red"),
        (FILE, "/etc/ca.pem", "/etc/ca.pem"),
        (TEXT, " alice", " alice"),  # the connector's own checks say whether that is right
        (SECRET, "p ass", "p ass"),
    ],
)
def test_typed(field, text, value):
    assert fields.typed(ENGLISH, field, text) == value


@pytest.mark.parametrize(
    ("field", "text", "message"),
    [
        (NUMBER, "many", "must be a number"),
        (YES_NO, "perhaps", "must be yes or no"),
        (CHOICE, "green", "must be one of: red, blue"),
        (SECRET, " s3cret", "can't hold control characters, or start or end with a space"),
        (SECRET, "s3\tcret", "can't hold control characters, or start or end with a space"),
    ],
)
def test_typed_wrong(field, text, message):
    with pytest.raises(ValueError) as caught:
        fields.typed(ENGLISH, field, text)
    problem = fields.wrong(field)
    assert (problem.field, problem.message()) == (field.name, message)
    if field.secret:
        assert text not in str(caught.value) + repr(problem)


def test_yes_and_no_in_turkish(turkish):
    assert [turkish.value(value) for value in (True, False, 3)] == ["evet", "hayır", "3"]
    assert (fields.typed(turkish, YES_NO, "Evet"), fields.typed(turkish, YES_NO, "no")) == (True, False)


def test_a_path_in_ones_home(monkeypatch):
    monkeypatch.setenv("HOME", "/home/alice")
    assert fields.typed(ENGLISH, FILE, "~/ca.pem") == "/home/alice/ca.pem"


def test_what_another_connector_keeps():
    before = connector(TEXT, NUMBER, Field("colour", FieldKind.TEXT, "Colour"), FILE)
    after = connector(TEXT, Field("retries", FieldKind.TEXT, "Retries"), Field("ca_cert", FieldKind.FILE, "CA"))
    settings = {"identity": "alice", "retries": 3, "colour": "red", "ca_cert": "/x", "unknown": 1}
    assert fields.kept(settings, before, after) == {"identity": "alice", "ca_cert": "/x"}
    one, two = connector(CHOICE), connector(Field("colour", FieldKind.CHOICE, "Colour", choices=("red", "green")))
    assert fields.kept({"colour": "red"}, one, two) == {"colour": "red"}
    assert fields.kept({"colour": "blue"}, one, two) == {}


# --- certificates and the group netdev ------------------------------------------------------------------


TIME = "2027-01-20T12:05:00+00:00"
HERE = Fixer.to_local_time(TIME)
MACHINES = CertificateInfo("CA1", ("pc", "lab"), expires=TIME, renewal=TIME)


def test_a_certificate(turkish):
    assert notices.certificate(ENGLISH, MACHINES) == ("Certificate from CA1, for pc, lab", [f"Expires: {HERE}", f"Renewal: from {HERE}"])  # fmt: skip
    assert notices.certificate(turkish, MACHINES)[1][0].endswith(HERE)
    info = CertificateInfo("CA1", ("office",), user="alice", wanted=True, attempted=TIME, problem=Problem("office", "required"))
    assert notices.certificate(ENGLISH, info) == (
        "Certificate of alice from CA1, for office",
        [
            "There is no certificate yet.",
            "pardus-connector requests one while alice is at the screen and the domain can be reached.",
            f"Last attempt: {HERE}: office: required",
        ],
    )


def test_certificate_warnings():
    def warnings(**values):
        info = CertificateInfo("CA1", ("pc", "lab"), **{"expires": TIME, "renewal": TIME, **values})
        return notices.certificate_warnings(ENGLISH, [MACHINES, info])

    assert warnings() == []
    assert warnings(expired=True, overdue=True) == [f"Warning: the certificate for pc, lab expired on {HERE} and wasn't renewed; see `pardus-connector certificate`."]  # fmt: skip
    overdue, refused = warnings(overdue=True, refused=("lab",))
    assert overdue.startswith("Warning: renewing the certificate for pc, lab is overdue")
    assert refused == "Warning: the new certificate didn't work for lab, so the old one is still used there; it expires on ?."
    assert warnings(user="alice", expired=True) == []  # she may be away
    overdue, refused = warnings(user="alice", overdue=True, refused=("lab",), previous_expires=TIME)
    assert "of alice for pc, lab is overdue" in overdue
    assert refused.startswith("Warning: the new certificate of alice didn't work for lab") and HERE in refused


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
    assert notices.outsiders() == ["eve", "ivy"]
    del accounts["netdev"]
    assert notices.outsiders() == []


def test_group_warnings(accounts):
    warnings = notices.group_warnings(ENGLISH)
    assert [warning.split(" is in the group netdev ")[0] for warning in warnings] == ["Warning: eve", "Warning: ivy"]


@pytest.mark.parametrize(
    ("error", "text"),
    [
        (ProfileNotFound(name="office"), "There is no profile named office"),
        (AuthenticationFailed(interface="eno1", reason="rejected"), "802.1X authentication failed on eno1: rejected"),
        (AccessDenied(), "This needs a password that wasn't given, or you aren't allowed to do it."),
        (OnlyTheirOwn(user="bob"), "Only bob can create a profile for bob"),
    ],
)
def test_errors_as_sentences(error, text):
    assert ENGLISH.error(error) == text


def test_errors_that_begin_with_a_name_keep_it_as_it_is():
    class Odd(PardusConnectorError):
        code, template = "odd", "{name} is odd"

    assert ENGLISH.error(Odd(name="office")) == "office is odd"
    assert Fixer.to_capital("ilke okunamadı", "tr") == "İlke okunamadı"
    assert Fixer.to_capital("it", "en") == "It" and Fixer.to_capital("", "tr") == ""
