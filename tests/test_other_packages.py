"""Connectors from other packages (#122): with a login to the PC, and what becomes of it when their package is removed."""

import configparser

import pytest
from test_domain_login import (  # noqa: F401 - fixtures
    FIRST, ROOT, SECOND, accounts, daemon, hook, profile_for,
)  # fmt: skip
from test_switching import ANYONE, CABLE, MACHINE, WIFI, system  # noqa: F401 - system is a fixture

from pardus_connector import login_hook, package_removal, utils
from pardus_connector.backends.utils import State
from pardus_connector.connectors import Connector, EapSettings, Scope
from pardus_connector.errors import InvalidProfile
from pardus_connector.profiles import Profile, Profiles


class CampusLogin(Connector):
    """Does only what it has to. It forgets to say whose login it uses."""

    name = "campus-login"
    label = "Campus login"
    scopes = frozenset({Scope.USER})
    from_login = True

    def build(self, settings, scope):
        return None

    def build_from_login(self, settings, login):
        return EapSettings("ttls", f"{login.person}@campus.example.edu", "pap", password=login.password, check_server=False)


class Mistaken(CampusLogin):
    name = "mistaken"

    def build_from_login(self, settings, login):
        raise KeyError("a mistake")


@pytest.fixture(autouse=True)
def installed(monkeypatch, daemon):  # noqa: F811
    """The connectors that the daemon finds when it starts. What it is given itself are pardus-connector's own."""
    found = {cls.name: cls for cls in (CampusLogin, Mistaken)}
    own = Profiles.__init__
    monkeypatch.setattr(Profiles, "__init__", lambda self, backend, connectors=None, *args: own(self, backend, (connectors or {}) | found, *args))  # fmt: skip
    daemon.restart()
    return found


def campus(target=CABLE, connector="campus-login"):
    return Profile(name=f"{target.kind}-users", target=target, scope=Scope.USER, connector=connector)


@pytest.fixture
def logged_in(daemon):  # noqa: F811
    daemon.service.save(ROOT, campus(), {})
    assert daemon.stored() is None
    assert daemon.log_in("alice") == ANYONE
    return daemon


def test_it_gets_the_login_until_the_logout(logged_in):
    assert logged_in.stored() == ("alice", "alice@campus.example.edu", FIRST)  # only alice may use it
    assert logged_in.log_out("alice") == MACHINE
    assert logged_in.stored() is None and FIRST not in logged_in.backend.backed_up


def test_the_hook_passes_the_login_on_for_it(hook, daemon):  # noqa: F811
    environ = dict(hook.environ)
    daemon.service.save(ROOT, profile_for(ANYONE, connector="user-password", identity="users", password="typed"), {})
    assert hook.run() == []
    daemon.service.save(ROOT, campus(), {})
    assert hook.run(**environ) == [("alice@example.org", FIRST)]


def test_its_profiles_file_says_so(logged_in):
    parser = configparser.ConfigParser()
    parser.read(utils.PROFILE_DIR / "wired-users.ini")
    assert parser["profile"]["uses_login"] == "yes"
    assert logged_in.profiles.inspect("wired-users") == (campus(), [])
    machine = configparser.ConfigParser()
    machine.read(next(path for path in utils.PROFILE_DIR.glob("*.ini") if path.stem != "wired-users"))
    assert "uses_login" not in machine["profile"]


def test_another_connector_never_gets_the_logins_password(logged_in):
    with pytest.raises(InvalidProfile, match="password: required"):
        logged_in.add(connector="user-password", identity="users")
    logged_in.add(connector="user-password", identity="users", password="typed")
    assert logged_in.stored() == (None, "users", "typed") and FIRST not in logged_in.backend.backed_up


def test_a_mistake_in_one_doesnt_keep_the_others_from_the_login(daemon, caplog):  # noqa: F811
    daemon.service.save(ROOT, campus(connector="mistaken"), {})
    daemon.service.save(ROOT, campus(WIFI), {})
    daemon.log_in("alice")
    assert daemon.stored(target=WIFI) == ("alice", "alice@campus.example.edu", FIRST)
    assert "profile wired-users can't use the login of alice" in caplog.text and FIRST not in caplog.text


# --- its package is removed ---------------------------------------------------------------------------------------------------


@pytest.fixture
def removed(logged_in, installed):
    """While alice is logged in. The daemon restarts, and doesn't find the connector any more."""
    installed.clear()
    logged_in.restart()
    return logged_in


def test_whoever_is_logged_in_stays_connected_until_the_logout(removed):
    assert removed.settle() == ANYONE and removed.stored() is not None
    assert removed.log_out("alice") == MACHINE
    assert removed.stored() is None and FIRST not in removed.backend.backed_up


def test_the_next_login_isnt_used(removed):
    removed.log_out("alice")
    assert removed.password("alice", SECOND) is False
    assert removed.log_in("alice", SECOND) != ANYONE
    assert removed.stored() is None
    assert removed.profiles.status(campus()).state is State.NOT_CONFIGURED


def test_deleting_or_changing_its_profile_keeps_no_copy_of_the_password(removed):
    with pytest.raises(InvalidProfile, match="password: required"):
        removed.add(connector="user-password", identity="users")
    removed.service.delete(ROOT, "wired-users")
    assert removed.stored() is None and FIRST not in removed.backend.backed_up


def test_removing_pardus_connector_with_it_deletes_the_password(removed):
    """apt removes the connector's package first, because it depends on pardus-connector."""
    package_removal.forget_logins(removed.profiles)
    assert removed.stored() is None and FIRST not in removed.backend.backed_up


def test_a_file_that_cant_be_read_doesnt_count(removed):
    assert removed.profiles.uses_login(campus())
    (utils.PROFILE_DIR / "wired-users.ini").write_bytes(b"\xff")
    assert not removed.profiles.uses_login(campus()) and not login_hook.is_used()
    assert not removed.profiles.uses_login(Profile(name="gone", target=WIFI, scope=Scope.USER, connector="campus-login"))
