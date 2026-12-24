from pathlib import Path

import pytest

from pardus_connector.connectors import EapMethod, InnerMethod, Scope, discover
from pardus_connector.connectors.password import UserPassword

PASSWORD = "s3cret-pass"


@pytest.fixture
def ca_cert(tmp_path):
    path = tmp_path / "ca.pem"
    path.write_text("not a real certificate\n")
    return path


@pytest.fixture
def settings(ca_cert):
    return {
        "identity": "alice@example.org",
        "password": PASSWORD,
        "ca_cert": str(ca_cert),
        "server_name": "radius.example.org",
    }


def messages(problems):
    return {p.field: p.message() for p in problems}


# --- what it declares -------------------------------------------------------------


def test_identity():
    assert UserPassword.name == "user-password"
    assert UserPassword.label == "Username and password"
    assert UserPassword.scopes == {Scope.MACHINE, Scope.USER}


def test_fields():
    fields = {f.name: f for f in UserPassword.fields}
    assert list(fields) == [
        "method", "identity", "password", "anonymous_identity", "ca_cert", "server_name", "check_server",
    ]  # fmt: skip
    assert fields["method"].choices == ("peap-mschapv2", "ttls-pap", "ttls-mschapv2")
    assert fields["method"].default == "peap-mschapv2"
    assert fields["check_server"].default is True
    assert [f.name for f in UserPassword.fields if f.secret] == ["password"]
    assert [f.name for f in UserPassword.fields if f.required] == ["identity", "password"]


def test_discover_finds_it():
    assert discover()["user-password"] is UserPassword


# --- validate ----------------------------------------------------------------------


def test_valid_settings(settings):
    assert UserPassword().validate(settings) == []


def test_missing_ca_cert_and_server_name_are_reported_per_field(settings):
    del settings["ca_cert"]
    settings["server_name"] = "  "
    assert messages(UserPassword().validate(settings)) == {
        "ca_cert": "required to check the RADIUS server's certificate",
        "server_name": "required to check the RADIUS server's certificate",
    }


def test_at_most_one_problem_per_field(settings, tmp_path):
    settings["ca_cert"] = str(tmp_path / "missing.pem")
    del settings["server_name"]
    assert messages(UserPassword().validate(settings)) == {
        "ca_cert": "must be an existing file",
        "server_name": "required to check the RADIUS server's certificate",
    }


def test_check_server_off_needs_no_ca_cert_or_server_name():
    settings = {"identity": "alice@example.org", "password": PASSWORD, "check_server": False}
    assert UserPassword().validate(settings) == []


def test_a_check_server_that_isnt_yes_or_no_keeps_the_check(settings):
    del settings["ca_cert"]
    settings["check_server"] = "no"  # text, not a yes/no value
    assert messages(UserPassword().validate(settings)) == {
        "check_server": "must be yes or no",
        "ca_cert": "required to check the RADIUS server's certificate",
    }


def test_missing_identity_and_password(settings):
    del settings["identity"]
    settings["password"] = ""
    assert messages(UserPassword().validate(settings)) == {"identity": "required", "password": "required"}


def test_unknown_method(settings):
    settings["method"] = "peap-gtc"
    assert messages(UserPassword().validate(settings)) == {
        "method": "must be one of: peap-mschapv2, ttls-pap, ttls-mschapv2",
    }


def test_the_password_is_never_in_a_problem(settings):
    settings["password"] = 12345  # wrong type, so it gets a problem
    problems = UserPassword().validate(settings)
    assert messages(problems) == {"password": "must be text"}
    assert "12345" not in repr(problems) and "12345" not in problems[0].message()


# --- build ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "eap", "inner"),
    [
        ("peap-mschapv2", EapMethod.PEAP, InnerMethod.MSCHAPV2),
        ("ttls-pap", EapMethod.TTLS, InnerMethod.PAP),
        ("ttls-mschapv2", EapMethod.TTLS, InnerMethod.MSCHAPV2),
    ],
)
@pytest.mark.parametrize("scope", list(Scope))
def test_build_each_method(settings, ca_cert, method, eap, inner, scope):
    settings["method"] = method
    result = UserPassword().build(settings, scope)
    assert (result.method, result.inner_method) == (eap, inner)
    assert result.identity == "alice@example.org"
    assert result.password == PASSWORD
    assert result.ca_cert == Path(ca_cert)
    assert result.server_name == "radius.example.org"
    assert result.check_server is True


def test_build_defaults(settings):
    result = UserPassword().build(settings, Scope.USER)
    assert (result.method, result.inner_method) == (EapMethod.PEAP, InnerMethod.MSCHAPV2)
    assert result.check_server is True
    assert result.anonymous_identity is None


def test_build_with_anonymous_identity(settings):
    settings["anonymous_identity"] = "anonymous@example.org"
    assert UserPassword().build(settings, Scope.USER).anonymous_identity == "anonymous@example.org"


def test_build_with_check_server_off():
    settings = {"identity": "alice@example.org", "password": PASSWORD, "check_server": False}
    result = UserPassword().build(settings, Scope.MACHINE)
    assert result.check_server is False
    assert result.ca_cert is None and result.server_name is None


def test_the_password_is_never_in_repr(settings):
    assert PASSWORD not in repr(UserPassword().build(settings, Scope.USER))
