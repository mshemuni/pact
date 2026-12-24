"""The directory service connector, and following the computer account's password (#108), with a fake account."""

import logging
from types import SimpleNamespace

import pytest
from fakes import Dummy, FakeBackend

from pardus_connector import machine_password as password_module
from pardus_connector import utils
from pardus_connector.backends import Owner, State, Target
from pardus_connector.connectors import EapMethod, InnerMethod, Scope, discover
from pardus_connector.connectors import directory as directory_module
from pardus_connector.connectors.directory import DirectoryService
from pardus_connector.connectors.password import UserPassword
from pardus_connector.connectors.utils import Checker
from pardus_connector.daemon.access import Access, Caller, Right
from pardus_connector.daemon.screen import Screen
from pardus_connector.daemon.service import Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.errors import AuthenticationFailed, CommandFailed, InvalidProfile, MachinePasswordNotShared, MachinePasswordOutdated
from pardus_connector.machine_password import MachinePassword
from pardus_connector.profiles import Profile, Profiles

ROOT = Caller(0)
CABLE = Target.wired("eno1")
MACHINE = Owner.machine()
IDENTITY = "host/pc1.example.org"
FIRST, SECOND = "f1rst-machine-password", "s3cond-machine-password"
ENTERED = {"identity": "alice@example.org", "password": "alices-s3cret", "check_server": False}
COMPUTER = {"credentials": "computer-account", "check_server": False}
connector = DirectoryService()


@pytest.fixture(autouse=True)
def account(tmp_path, monkeypatch):
    """The computer account. ``change`` gives it another password, as SSSD or winbind would."""
    for name in ("PROFILE_DIR", "FILES_DIR", "RUNTIME_DIR", "BACKUP_DIR"):
        monkeypatch.setattr(utils, name, tmp_path / name)
    world = SimpleNamespace(password=FIRST, version=1, error=None, reads=0)

    def read():
        world.reads += 1
        if world.error is not None:
            raise world.error
        return MachinePassword(IDENTITY, world.password)

    def change(password=SECOND, error=None):
        world.password, world.error, world.version = password, error, world.version + 1

    world.change = change
    monkeypatch.setattr(directory_module, "machine_password", read)
    monkeypatch.setattr(password_module, "state", lambda: (world.version,))
    return world


def messages(problems):
    return {p.field: p.message() for p in problems}


# --- the connector -----------------------------------------------------------------------------------


def test_what_it_declares():
    assert discover()["directory-service"] is DirectoryService
    assert DirectoryService.label == "Directory service (LDAP / Active Directory)"
    assert DirectoryService.scopes == {Scope.MACHINE, Scope.USER}
    fields = {f.name: f for f in DirectoryService.fields}
    assert list(fields) == ["credentials", *(f.name for f in UserPassword.fields)]
    assert fields["credentials"].choices == ("entered", "computer-account")
    assert fields["credentials"].default == "entered"
    assert [name for name, f in fields.items() if f.secret] == ["password"]
    assert [name for name, f in fields.items() if f.required] == []


@pytest.mark.parametrize("name", ["alice@example.org", "alice@EXAMPLE", "EXAMPLE\\alice", "EXAMPLE\\ayşe yılmaz", "host/pc1@example.org"])
def test_names_in_a_directory(name):
    assert Checker.is_directory_name(name)
    assert connector.validate(ENTERED | {"identity": name}) == []


@pytest.mark.parametrize("name", ["alice", "@example.org", "alice@", "EXAMPLE\\", "\\alice", "a@b@c", "EXAMPLE\\a@b", "a\\b\\c", " a@b", "a\n@b"])
def test_other_names_are_reported(name):
    assert not Checker.is_directory_name(name)
    assert messages(connector.validate(ENTERED | {"identity": name})) == {"identity": "must be like user@example.org or DOMAIN\\user"}


def test_an_entered_login_needs_a_name_and_a_password():
    assert messages(connector.validate({"check_server": False})) == {"identity": "required", "password": "required"}
    assert connector.validate(COMPUTER) == []


def test_the_server_is_checked_as_with_any_password():
    assert set(messages(connector.validate({"credentials": "computer-account"}))) == {"ca_cert", "server_name"}


@pytest.mark.parametrize("scope", list(Scope))
def test_building_an_entered_login(account, scope):
    assert connector.scope_problems(ENTERED, scope) == []
    eap = connector.build(ENTERED, scope)
    assert (eap.method, eap.inner_method) == (EapMethod.PEAP, InnerMethod.MSCHAPV2)
    assert (eap.identity, eap.password) == ("alice@example.org", "alices-s3cret")
    assert account.reads == 0


def test_building_with_the_computer_account():
    eap = connector.build(COMPUTER | {"method": "ttls-pap", "password": "ignored"}, Scope.MACHINE)
    assert (eap.method, eap.inner_method) == (EapMethod.TTLS, InnerMethod.PAP)
    assert (eap.identity, eap.password) == (IDENTITY, FIRST)
    assert FIRST not in repr(eap)
    assert connector.build(COMPUTER | {"identity": "PC1$@example.org"}, Scope.MACHINE).identity == "PC1$@example.org"


def test_a_user_profile_cant_use_the_computer_account(account):
    problems = connector.scope_problems(COMPUTER, Scope.USER)
    assert messages(problems) == {"credentials": "only a machine profile can use the computer account"}
    assert account.reads == 0


def test_a_problem_with_the_password_is_reported_with_its_fix(account):
    account.error = MachinePasswordOutdated(path="/x/secrets.tdb", account="PC1$")
    (problem,) = connector.scope_problems(COMPUTER, Scope.MACHINE)
    assert problem.field == "credentials"
    assert "`pardus-connector fix samba-password`" in problem.message()
    assert "PC1$" in problem.message()


# --- in the daemon --------------------------------------------------------------------------------------


@pytest.fixture
def daemon():
    backend = FakeBackend()
    profiles = Profiles(backend, {c.name: c for c in (DirectoryService, UserPassword, Dummy)})
    switcher = Switcher(profiles, backend, Screen(list), lambda *_: None)
    profiles.connects = switcher.connects

    def start():
        return Service(profiles, Access(lambda caller, right: True), switcher)

    service = start()

    def save(name="office", connector="directory-service", scope=Scope.MACHINE, target=CABLE, **settings):
        return service.save(ROOT, Profile(name=name, target=target, scope=scope, connector=connector, settings=settings), {})

    return SimpleNamespace(
        service=service, backend=backend, profiles=profiles, start=start, save=save,
        password=lambda: backend.profiles[CABLE, MACHINE].password, daily=lambda: service.renew(ROOT, due=True),
    )  # fmt: skip


@pytest.fixture
def office(daemon):
    """A machine profile that uses the computer account and is connected, in a daemon that has looked once."""
    daemon.save(**COMPUTER)
    daemon.service.settle()
    daemon.backend.logins.clear()
    return daemon


def refuse(daemon):
    """The network ends the session and refuses the next login."""
    daemon.backend.errors[CABLE, MACHINE] = AuthenticationFailed(interface="eno1", reason="rejected")
    daemon.backend.autoconnect(CABLE, MACHINE)
    daemon.backend.logins.clear()


def test_the_password_goes_only_to_the_backend(office):
    assert office.password() == FIRST
    assert FIRST not in (utils.PROFILE_DIR / "office.ini").read_text()


def test_saving_is_refused_while_the_password_cant_be_used(daemon, account):
    account.error = MachinePasswordNotShared(path="/x/secrets.tdb")
    with pytest.raises(InvalidProfile, match="fix samba-password"):
        daemon.save(**COMPUTER)
    assert daemon.backend.profiles == {} and daemon.profiles.names() == []


def test_a_new_password_is_stored_without_dropping_the_connection(office, account, caplog):
    account.change()
    with caplog.at_level(logging.INFO):
        office.service.settle()
    assert office.password() == SECOND
    assert office.backend.logins == [] and office.backend.in_use[CABLE] == MACHINE
    assert SECOND not in caplog.text and FIRST not in caplog.text


def test_the_database_is_read_only_when_it_is_new(office, account):
    reads = account.reads
    office.service.settle()
    assert account.reads == reads


def test_a_new_password_while_not_connected_is_used_at_once(office, account):
    refuse(office)
    office.backend.errors.clear()
    account.change()
    office.service.settle()
    assert office.password() == SECOND
    assert office.backend.logins == [(CABLE, MACHINE)] and office.backend.in_use[CABLE] == MACHINE


def test_with_the_cable_out_it_is_only_stored(office, account):
    office.backend.away.add(CABLE)
    del office.backend.in_use[CABLE]
    account.change()
    office.service.settle()
    assert office.password() == SECOND and office.backend.logins == []


def test_a_change_while_the_daemon_was_stopped_is_found_when_it_starts(office, account):
    account.change()
    office.start().settle()
    assert office.password() == SECOND


def test_a_change_isnt_forgotten_while_networkmanager_is_still_starting(office, account, monkeypatch):
    """At boot, the daemon starts first (seen in the lab)."""
    account.change()
    service, status = office.start(), office.backend.status

    def away(target, owner):
        raise CommandFailed(command="nmcli", status=8, output="NetworkManager is not running.")

    monkeypatch.setattr(office.backend, "status", away)
    service.settle()
    assert office.password() == FIRST
    monkeypatch.setattr(office.backend, "status", status)
    service.settle()
    assert office.password() == SECOND


def test_a_refusal_after_a_new_password_is_tried_once_more(office, account):
    account.change()
    office.service.settle()
    refuse(office)
    office.service.settle()
    assert office.backend.logins == [(CABLE, MACHINE)]
    office.service.settle()
    assert len(office.backend.logins) == 1  # and never again


@pytest.mark.parametrize("restarted", [False, True])
def test_the_switch_asks_again_and_refuses_the_old_password(office, account, restarted):
    """wpa_supplicant still has the old one, and NetworkManager says "connected" (seen in the lab)."""
    account.change()
    office.service.settle()
    service = office.start() if restarted else office.service
    service.settle()
    assert office.backend.logins == []
    office.backend.refused_again.add(CABLE)
    service.settle()
    assert office.backend.logins == [(CABLE, MACHINE)] and office.password() == SECOND
    office.backend.refused_again.add(CABLE)
    service.settle()
    office.start().settle()
    assert len(office.backend.logins) == 1  # only once for each new password


def test_a_connected_profile_without_a_new_password_is_left_alone_when_refused(office):
    office.backend.refused_again.add(CABLE)
    office.service.settle()
    assert office.backend.logins == []


def test_the_one_retry_can_work(office, account):
    account.change()
    office.service.settle()
    refuse(office)
    office.backend.errors.clear()  # another domain controller has caught up
    office.service.settle()
    assert office.backend.in_use[CABLE] == MACHINE


def test_a_refusal_without_a_new_password_isnt_tried_again(office):
    refuse(office)
    office.service.settle()
    assert office.backend.logins == []


def test_when_the_new_password_is_refused_the_old_one_comes_back_and_the_daily_run_tries_again(office, account):
    refuse(office)
    account.change()
    office.service.settle()
    assert office.password() == FIRST
    tried = len(office.backend.logins)
    for _ in range(3):
        office.service.settle()
    assert len(office.backend.logins) == tried  # no loop
    office.backend.errors.clear()
    assert office.daily() is False  # no new certificate
    assert office.password() == SECOND and office.backend.in_use[CABLE] == MACHINE


def test_the_daily_run_finds_a_change_that_wasnt_noticed(office, account):
    account.password = SECOND
    office.daily()
    assert office.password() == SECOND and office.backend.logins == []


def test_the_daily_run_reports_a_problem_and_changes_nothing(office, account):
    account.change(error=MachinePasswordOutdated(path="/x/secrets.tdb", account="PC1$"))
    with pytest.raises(InvalidProfile, match="fix samba-password"):
        office.daily()
    assert office.password() == FIRST and office.backend.in_use[CABLE] == MACHINE


def test_a_problem_is_logged_once(office, account, caplog):
    account.change(error=MachinePasswordNotShared(path="/x/secrets.tdb"))
    office.service.settle()
    office.service.settle()
    assert caplog.text.count("could not update the password of profile office") == 1


def test_a_persons_connection_isnt_interrupted(office, account):
    account.change()
    office.service.settle()
    refuse(office)
    office.profiles.connects = lambda target, owner: False
    office.service._switcher.connects = lambda target, owner: False
    office.service.settle()
    assert office.backend.logins == []


def test_other_profiles_are_left_alone(daemon, account):
    daemon.save(**ENTERED)
    account.change()
    daemon.service.settle()
    daemon.daily()
    assert daemon.password() == "alices-s3cret" and account.reads == 0


# --- the machine's password is never taken for one that was entered -----------------------------------------


@pytest.mark.parametrize("to", ["directory-service", "user-password"])
def test_changing_to_an_entered_login_needs_a_password(office, to):
    with pytest.raises(InvalidProfile, match="password: required"):
        office.save(connector=to, identity="pc1@example.org", check_server=False)
    office.save(connector=to, identity="pc1@example.org", password="given", check_server=False)
    assert office.password() == "given"
    office.save(connector=to, identity="pc2@example.org", check_server=False)  # this one was given
    assert office.password() == "given"


def test_changing_to_the_computer_account(daemon):
    daemon.save(**ENTERED)
    daemon.save(**COMPUTER)
    assert daemon.password() == FIRST
    assert daemon.profiles.status("office").state is State.CONNECTED
