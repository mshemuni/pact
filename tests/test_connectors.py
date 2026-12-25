import logging
from pathlib import Path

import pytest

import pardus_connector.connectors.base as base
from pardus_connector.connectors import (
    Connector,
    EapMethod,
    EapSettings,
    Field,
    FieldKind,
    InnerMethod,
    Problem,
    Scope,
    discover,
)
from pardus_connector.connectors import utils as connector_utils
from pardus_connector.utils import Checker as RootChecker
from pardus_connector.utils import Fixer as RootFixer


class Dummy(Connector):
    """A small password connector, only for tests."""

    name = "dummy"
    label = "Dummy"
    scopes = frozenset({Scope.MACHINE, Scope.USER})
    fields = (
        Field("identity", FieldKind.TEXT, "Identity"),
        Field("password", FieldKind.TEXT, "Password", secret=True),
        Field("inner", FieldKind.CHOICE, "Inner method", choices=("mschapv2", "pap")),
        Field("ca_cert", FieldKind.FILE, "CA certificate"),
        Field("server_name", FieldKind.TEXT, "Server name"),
        Field("timeout", FieldKind.NUMBER, "Timeout", required=False, default=75),
        Field("anonymous", FieldKind.BOOLEAN, "Hide identity", required=False, default=False),
    )

    def build(self, settings, scope):
        return EapSettings(
            method=EapMethod.TTLS,
            inner_method=settings["inner"],
            identity=settings["identity"],
            anonymous_identity="anonymous" if settings.get("anonymous") else None,
            password=settings["password"],
            ca_cert=settings["ca_cert"],
            server_name=settings["server_name"],
        )


@pytest.fixture
def ca_cert(tmp_path):
    path = tmp_path / "ca.pem"
    path.write_text("not a real certificate\n")
    return path


@pytest.fixture
def settings(ca_cert):
    return {
        "identity": "host/pc1.example.org",
        "password": "s3cret-value",
        "inner": "pap",
        "ca_cert": str(ca_cert),
        "server_name": "radius.example.org",
    }


# --- utils.py follows the convention ---------------------------------------


def test_connector_utils_subclass_the_root_ones():
    assert issubclass(connector_utils.Fixer, RootFixer)
    assert issubclass(connector_utils.Checker, RootChecker)
    assert connector_utils.ENTRY_POINT_GROUP == "pardus_connector.connectors"


# --- Field --------------------------------------------------------------------


def test_field_defaults():
    f = Field("identity", "text", "Identity")
    assert f.kind is FieldKind.TEXT
    assert f.required and not f.secret
    assert f.help == "" and f.default is None and f.choices == ()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"kind": FieldKind.CHOICE},  # a choice without choices
        {"kind": FieldKind.TEXT, "choices": ("a", "b")},  # choices on a non-choice field
    ],
)
def test_field_choices_only_with_choice_kind(kwargs):
    with pytest.raises(ValueError):
        Field("x", label="X", **kwargs)


# --- Connector definition -------------------------------------------------------


def test_connector_must_set_name_label_and_scopes():
    class Nameless(Dummy):
        name = ""

    with pytest.raises(TypeError, match="name"):
        Nameless()


def test_connector_field_names_must_be_unique():
    class Twice(Dummy):
        fields = (Field("a", "text", "A"), Field("a", "text", "A again"))

    with pytest.raises(TypeError, match="twice"):
        Twice()


def test_connector_is_abstract():
    with pytest.raises(TypeError):
        Connector()


# --- validate -------------------------------------------------------------------


def test_validate_accepts_valid_settings(settings):
    assert Dummy().validate(settings) == []


def test_validate_lists_every_problem_one_per_field(settings, tmp_path):
    settings.update(
        identity="   ",  # blank counts as missing
        inner="gtc",  # not one of the choices
        ca_cert=str(tmp_path / "missing.pem"),  # no such file
        timeout="75",  # text, not a number
        anonymous="yes",  # text, not yes/no
        colour="blue",  # not a declared setting
    )
    del settings["server_name"]

    problems = Dummy().validate(settings)

    assert {p.field: p.message() for p in problems} == {
        "colour": "unknown setting",
        "identity": "required",
        "inner": "must be one of: mschapv2, pap",
        "ca_cert": "must be an existing file",
        "server_name": "required",
        "timeout": "must be a number",
        "anonymous": "must be yes or no",
    }
    assert len(problems) == len({p.field for p in problems})


def test_validate_allows_missing_optional_fields(settings):
    assert "timeout" not in settings and "anonymous" not in settings
    assert Dummy().validate(settings) == []


def test_validate_never_shows_a_secret(settings):
    settings["password"] = 12345  # wrong type, so it gets a problem
    problems = Dummy().validate(settings)
    assert problems == [Problem("password", "must be text")]
    assert "12345" not in repr(problems)


# --- build and EapSettings -----------------------------------------------------


def test_build(settings, ca_cert):
    eap = Dummy().build(settings, Scope.MACHINE)
    assert eap.method is EapMethod.TTLS
    assert eap.inner_method is InnerMethod.PAP
    assert eap.identity == "host/pc1.example.org"
    assert eap.ca_cert == ca_cert  # a str path becomes a Path
    assert isinstance(eap.ca_cert, Path)


def ttls(**overrides):
    values = {
        "method": "ttls",
        "inner_method": "pap",
        "identity": "alice",
        "password": "s3cret-value",
        "ca_cert": "/etc/pardus-connector/ca.pem",
        "server_name": "radius.example.org",
    }
    values.update(overrides)
    return EapSettings(**values)


def tls(**overrides):
    values = {
        "method": "tls",
        "identity": "host/pc1.example.org",
        "client_cert": "/var/lib/pardus-connector/cert.pem",
        "private_key": "/var/lib/pardus-connector/key.pem",
        "private_key_password": "key-s3cret",
        "ca_cert": "/etc/pardus-connector/ca.pem",
        "server_name": "radius.example.org",
    }
    values.update(overrides)
    return EapSettings(**values)


@pytest.mark.parametrize("missing", ["ca_cert", "server_name"])
def test_settings_that_dont_check_the_server_are_refused(missing):
    with pytest.raises(ValueError, match="check_server=False"):
        ttls(**{missing: None})


def test_not_checking_the_server_must_be_explicit():
    eap = ttls(ca_cert=None, server_name=None, check_server=False)
    assert eap.check_server is False
    assert "check_server=False" in repr(eap)  # visible in logs


@pytest.mark.parametrize(
    "build",
    [
        lambda: ttls(identity=""),
        lambda: ttls(inner_method=None),
        lambda: ttls(password=None),
        lambda: ttls(method="peap", inner_method="pap"),  # PEAP takes MSCHAPv2 only
        lambda: ttls(method="md5"),  # not a supported method
        lambda: tls(client_cert=None),
        lambda: tls(private_key=None),
        lambda: tls(password="s3cret-value"),
        lambda: tls(inner_method="pap"),
    ],
)
def test_invalid_eap_settings_are_refused(build):
    with pytest.raises(ValueError):
        build()


def test_valid_eap_settings():
    assert ttls(method="peap", inner_method="mschapv2").method is EapMethod.PEAP
    assert tls().private_key == Path("/var/lib/pardus-connector/key.pem")


def test_secrets_are_hidden_in_repr():
    text = repr(ttls()) + repr(tls())
    assert "s3cret-value" not in text
    assert "key-s3cret" not in text
    assert "alice" in text  # the rest is still shown


# --- discovery ---------------------------------------------------------------


class FakeEntryPoint:
    def __init__(self, name, obj):
        self.name = name
        self._obj = obj

    def load(self):
        if isinstance(self._obj, Exception):
            raise self._obj
        return self._obj


class Other(Dummy):
    name = "other"


class DummyCopy(Dummy):
    """Claims the name "dummy" too."""


class Unfinished(Connector):
    """Has no ``build`` yet."""

    name = "unfinished"
    label = "Unfinished"
    scopes = frozenset({Scope.USER})


class Nameless(Dummy):
    name = "nameless"
    label = ""


class ForgetfulPin(Dummy):
    """Nothing would keep this secret, so the profile would only work once."""

    name = "forgetful-pin"
    fields = (Field("pin", FieldKind.TEXT, "PIN", secret=True),)


class MachineLogin(Dummy):
    """Nobody logs in to the PC as the machine."""

    name = "machine-login"
    from_login = True


def test_discover(monkeypatch, caplog):
    entry_points = [
        FakeEntryPoint("dummy", Dummy),
        FakeEntryPoint("other", Other),
        FakeEntryPoint("broken", ImportError("no module named broken")),
        FakeEntryPoint("not-a-connector", dict),
        FakeEntryPoint("misnamed", Dummy),  # the class says its name is "dummy"
        FakeEntryPoint("dummy", DummyCopy),  # the name is already taken
        FakeEntryPoint("unfinished", Unfinished),
        FakeEntryPoint("nameless", Nameless),
        FakeEntryPoint("machine-login", MachineLogin),
        FakeEntryPoint("forgetful-pin", ForgetfulPin),
    ]
    groups = []

    def fake_entry_points(*, group):
        groups.append(group)
        return entry_points

    monkeypatch.setattr(base.importlib.metadata, "entry_points", fake_entry_points)

    with caplog.at_level(logging.ERROR):
        found = discover()

    assert groups == ["pardus_connector.connectors"]
    assert found == {"dummy": Dummy, "other": Other}
    skipped = " ".join(r.getMessage() for r in caplog.records)
    for name in ("broken", "not-a-connector", "misnamed", "unfinished", "nameless", "machine-login", "forgetful-pin"):
        assert repr(name) in skipped
    assert "already taken" in skipped


def test_discover_with_nothing_installed(monkeypatch):
    monkeypatch.setattr(base.importlib.metadata, "entry_points", lambda *, group: [])
    assert discover() == {}


def test_with_defaults_fills_in_missing_and_blank_values(settings):
    settings.update(timeout="  ", colour="blue")  # blank counts as missing; unknown keys are left out
    values = Dummy().with_defaults(settings)
    assert list(values) == [f.name for f in Dummy.fields]
    assert values["timeout"] == 75
    assert values["anonymous"] is False
    assert values["identity"] == settings["identity"]
    assert "colour" not in values
