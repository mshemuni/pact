"""Tests for what travels between the daemon and its clients (#37)."""

import dataclasses

import pytest

from pardus_connector import errors
from pardus_connector.backends import State, Status, Target
from pardus_connector.connectors import FieldKind, Problem, Scope
from pardus_connector.connectors.certificate import Certificate
from pardus_connector.connectors.none import NoAuth
from pardus_connector.connectors.password import UserPassword
from pardus_connector.daemon import wire
from pardus_connector.enrollment.utils import Outcome, Trouble
from pardus_connector.errors import InvalidProfile, PardusConnectorError
from pardus_connector.profiles import Profile


def is_plain(value):
    if isinstance(value, dict):
        return all(type(key) is str and is_plain(item) for key, item in value.items())
    if type(value) is list:
        return all(is_plain(item) for item in value)
    return type(value) in (str, int, float, bool)


@pytest.mark.parametrize("connector", [Certificate, NoAuth, UserPassword])
def test_connectors_keep_everything_a_form_needs(connector):
    plain = wire.pack_connector(connector)
    assert is_plain(plain)
    info = wire.unpack_connector(plain)
    assert info.fields == connector.fields
    assert (info.name, info.label, info.scopes) == (connector.name, connector.label, connector.scopes)
    assert info.domain == "pardus-connector"
    assert info.after_refusal == connector.after_refusal
    assert info.from_directory == connector.from_directory
    assert info.text(info.label) == connector.label
    assert info.text("") == ""  # gettext would give the catalog's header


@pytest.mark.parametrize(
    "profile",
    [
        Profile(name="a", target=Target.wired("eno1"), scope=Scope.MACHINE, connector="none"),
        Profile(name="b", target=Target.wifi("Ağ :\\ x"), scope=Scope.USER, connector="user-password",
                settings={"identity": "ş", "check_server": False, "retries": 3, "wait": 2.5}),
        Profile(name="c", target=Target.wifi("Corp"), scope=Scope.USER, user="alice", connector="gone"),
    ],
)  # fmt: skip
def test_profiles(profile):
    plain = wire.pack_profile(profile)
    assert is_plain(plain)
    assert wire.unpack_profile(plain) == profile


def test_settings_that_arent_given_are_left_out():
    profile = Profile(name="a", target=Target.wired("eno1"), scope="machine", connector="x", settings={"ca_cert": None})
    assert wire.pack_profile(profile)["settings"] == {}


@pytest.mark.parametrize(
    "info",
    [
        wire.ProfileInfo("broken", own=False, broken=True),
        wire.ProfileInfo("office", True, False, Target.wired("eno1"), Scope.USER, "alice", "certificate",
                         Status(State.FAILED, "the login was refused", refused=True)),
        wire.ProfileInfo("wifi", False, True, Target.wifi("Corp"), Scope.MACHINE, None, "none", None),
    ],
)  # fmt: skip
def test_the_list(info):
    plain = wire.pack_info(info)
    assert is_plain(plain)
    assert wire.unpack_info(plain) == info


# --- the certificates of users (#116) ----------------------------------------------------------------------------


def test_what_a_users_program_is_to_do():
    task = wire.CertificateTask("0123", "alice", "dc1.example.org", "ca1.example.org", "Example CA", "User8021X", "42")
    for each in (task, dataclasses.replace(task, request_id="")):
        plain = wire.pack_task(each)
        assert is_plain(plain) and wire.unpack_task(plain) == each


def test_what_came_of_it():
    for outcome in (*Outcome, *Trouble):
        assert wire.unpack_outcome(outcome.value) is outcome
    for text in ("", "ISSUED", "something else"):
        with pytest.raises(wire.BadRequest):
            wire.unpack_outcome(text)
    assert not set(Outcome) & set(Trouble)


GOOD = {"name": "office", "wired": "eno1", "scope": "machine", "connector": "none", "settings": {}}


@pytest.mark.parametrize(
    ("change", "fields"),
    [
        ({"wired": ""}, ["target"]),
        ({"wifi": "Corp"}, ["target"]),
        ({"wired": "", "wifi": "x" * 33}, ["wifi"]),
        ({"wired": "eno1\nx"}, ["wired"]),
        ({"scope": "everyone"}, ["scope"]),
        ({"scope": "", "connector": "", "wired": ""}, ["target", "scope", "connector"]),
    ],
)
def test_what_a_user_can_get_wrong_is_a_problem_with_the_profile(change, fields):
    with pytest.raises(InvalidProfile) as caught:
        wire.unpack_profile(GOOD | change)
    assert [problem.field for problem in caught.value.problems] == fields


@pytest.mark.parametrize("change", [{"nmae": "x"}, {"settings": 1}, {"name": 1}, {"user": ["x"]}, {"wired": 5}])
def test_what_only_a_program_can_get_wrong(change):
    with pytest.raises(wire.BadRequest):
        wire.unpack_profile(GOOD | change)


# --- errors --------------------------------------------------------------------------------

VALUES = {
    "interface": "eno1", "reason": "the login was refused", "seconds": 75, "command": "nmcli device",
    "status": 4, "output": "Error: ş", "path": "/etc/x", "name": "office",
}  # fmt: skip
CLASSES = [cls for cls in vars(errors).values() if isinstance(cls, type) and issubclass(cls, PardusConnectorError)]


@pytest.mark.parametrize("cls", CLASSES)
def test_every_error_arrives_as_itself(cls):
    error = cls(**VALUES)
    name, text, plain = wire.pack_error(error)
    assert name == f"tr.org.pardus.connector.Error.{cls.__name__}"
    assert text == str(error)
    assert is_plain(plain)
    received = wire.unpack_error(name, plain)
    assert isinstance(received, cls)
    assert (received.code, received.values) == (cls.code, VALUES)
    assert [received.message(language) for language in (None, "tr")] == [error.message(None), error.message("tr")]


def test_problems_arrive_with_their_values_and_domain():
    problems = (Problem("ca_cert", "expired on {date}", {"date": FieldKind.TEXT, "n": 2**70}, "other-domain"),)
    received = wire.unpack_error(*wire.pack_error(InvalidProfile(problems, name="office"))[::2])
    assert received.problems == (Problem("ca_cert", "expired on {date}", {"date": "text", "n": str(2**70)}, "other-domain"),)
    assert received.values == {"name": "office"}


def test_an_error_class_the_client_doesnt_have():
    class CardMissing(PardusConnectorError):
        code = "card-missing"
        template = "no smart card in {reader}"
        domain = "pardus-connector-smartcard"

    received = wire.unpack_error(*wire.pack_error(CardMissing(reader="slot 1"))[::2])
    assert (received.code, received.domain, str(received)) == ("card-missing", "pardus-connector-smartcard", "no smart card in slot 1")


@pytest.mark.parametrize("name", ["Problem", "utils", "annotations", "N_", "PardusConnectorError", "x.y"])
def test_an_error_name_is_only_ever_an_error(name):
    received = wire.unpack_error(f"tr.org.pardus.connector.Error.{name}", {"template": "text", "values": {}})
    assert isinstance(received, PardusConnectorError)
    assert str(received) == "text"


def test_a_class_name_that_dbus_cant_carry():
    cls = type("Hata\u015f", (PardusConnectorError,), {})
    assert wire.pack_error(cls())[0] == "tr.org.pardus.connector.Error.PardusConnectorError"
