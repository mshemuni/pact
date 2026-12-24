import pytest

from pardus_connector.connectors import Scope, discover
from pardus_connector.connectors.none import NoAuth


def test_identity():
    assert NoAuth.name == "none"
    assert NoAuth.label == "No authentication"
    assert NoAuth.scopes == {Scope.MACHINE, Scope.USER}


def test_has_no_fields():
    assert NoAuth.fields == ()


def test_validate_accepts_no_settings():
    assert NoAuth().validate({}) == []


def test_validate_reports_an_unknown_setting():
    (problem,) = NoAuth().validate({"identity": "alice"})
    assert problem.field == "identity"
    assert problem.message() == "unknown setting"


@pytest.mark.parametrize("scope", list(Scope))
def test_build_returns_none_so_the_profile_is_removed(scope):
    assert NoAuth().build({}, scope) is None


def test_discover_finds_it_once_installed():
    # Through the `pardus_connector.connectors` entry point in pyproject.toml, like a third-party connector.
    assert discover()["none"] is NoAuth
