"""Tests for switching between the machine's and the user's connection (#41), with a fake logind and backend."""

import logging
import pwd
import threading
from types import SimpleNamespace

import pytest
from fakes import Dummy, FakeBackend

from pardus_connector import utils
from pardus_connector.backends import Owner, State, Status, Target
from pardus_connector.connectors import Scope
from pardus_connector.connectors.none import NoAuth
from pardus_connector.daemon import utils as daemon_utils
from pardus_connector.daemon.access import Access, Caller, Right
from pardus_connector.daemon.screen import Person, Screen, Session, person_at
from pardus_connector.daemon.service import Service
from pardus_connector.daemon.switching import Switcher, Worker
from pardus_connector.errors import (
    AccessDenied,
    AuthenticationFailed,
    AuthenticationTimeout,
    CommandFailed,
    InvalidProfile,
)
from pardus_connector.profiles import Profile, Profiles

CABLE = Target.wired("eno1")
WIFI = Target.wifi("Corp")
BOTH = (CABLE, WIFI)
MACHINE = Owner.machine()
ALICE = Owner.for_user("alice")
BOB = Owner.for_user("bob")
ANYONE = Owner.for_user()
UIDS = {"root": 0, "alice": 1000, "bob": 1001, "carol": 1002}

REFUSED = AuthenticationFailed(interface="eno1", reason="the login was refused")
SILENT = AuthenticationTimeout(interface="eno1", seconds=45)


class Logind:
    """People logging in and out at the screen, and elsewhere."""

    def __init__(self):
        self.sessions, self.count = {}, 0
        self.show_login_screen()

    def _in_front(self, name):
        self.sessions = {
            key: SimpleNamespace(**vars(s) | {"active": key == name}) for key, s in self.sessions.items()
        }

    def _add(self, key, uid, **values):
        self.count += 1
        session = Session(f"c{self.count}", uid, since=self.count, **values)
        self.sessions[key] = SimpleNamespace(**{name: getattr(session, name) for name in session.__dataclass_fields__})

    def log_in(self, user):
        self._add(user, UIDS[user])
        self._in_front(user)

    def go_back_to(self, user):
        self._in_front(user)

    def show_login_screen(self):
        if "login screen" not in self.sessions:
            self._add("login screen", 120, kind="greeter")
        self._in_front("login screen")

    def log_out(self, user):
        del self.sessions[user]
        self.show_login_screen()

    def ssh(self, user):
        self._add(f"ssh {user}", UIDS[user], seat="", remote=True, active=True)

    def __call__(self):
        return list(self.sessions.values())


@pytest.fixture(autouse=True)
def system(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "PROFILE_DIR", tmp_path / "etc" / "profiles")
    monkeypatch.setattr(utils, "FILES_DIR", tmp_path / "lib" / "files")
    monkeypatch.setattr(utils, "RUNTIME_DIR", tmp_path / "run")
    monkeypatch.setattr(utils, "USER_TASKS_DIR", tmp_path / "run-users")
    monkeypatch.setattr(utils, "CERTIFICATES_DIR", tmp_path / "lib" / "certificates")
    monkeypatch.setattr(utils, "BACKUP_DIR", tmp_path / "backups")
    names = {uid: name for name, uid in UIDS.items()}
    monkeypatch.setattr(pwd, "getpwnam", lambda name: SimpleNamespace(pw_name=name, pw_uid=UIDS[name], pw_gid=UIDS[name]))
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name=names[uid], pw_uid=uid, pw_gid=uid))


class Daemon:
    """The daemon without D-Bus. ``restart`` keeps the profiles and connections, but nothing it remembered."""

    def __init__(self):
        self.backend, self.logind = FakeBackend(), Logind()
        self.announced, self.allowed = [], {Right.OWN}
        self.restart()

    def restart(self):
        self.profiles = Profiles(self.backend, {"dummy": Dummy, "none": NoAuth})
        switcher = Switcher(self.profiles, self.backend, Screen(self.logind), lambda *args: self.announced.append(args))
        self.profiles.connects = switcher.connects
        self.service = Service(self.profiles, Access(lambda caller, right: right in self.allowed), switcher)
        return self.service.settle()

    def add(self, *owners, targets=BOTH):
        """A user's profiles are created by that user, the others by root (Q69)."""
        for target in targets:
            for owner in owners:
                self.service.save(creator(owner), make(target, owner), {})

    def after(self, event, *args):
        """What is in use on each network once something has happened."""
        event(*args)
        self.backend.logins.clear()
        self.service.settle()
        return self.in_use()

    def in_use(self):
        return tuple(self.backend.in_use.get(target) for target in BOTH)


def creator(owner):
    """Who may create a profile for this owner: the named user, or else root."""
    return Caller(UIDS[owner.user]) if owner.user is not None else Caller(0)


def make(target, owner, **settings):
    values = {"identity": "someone", "password": "s3cret", "check_server": False} | settings
    name = f"{target.kind}-{owner.user or owner.scope}"
    return Profile(name=name, target=target, scope=owner.scope, user=owner.user, connector="dummy", settings=values)


@pytest.fixture
def daemon():
    daemon = Daemon()
    daemon.allowed = {Right.OWN, Right.ALL}
    return daemon


# --- the table in #41, for cable and Wi-Fi at the same time ------------------------------------------


def test_nobody_is_logged_in(daemon):
    daemon.add(MACHINE, ALICE, ANYONE)
    assert daemon.after(lambda: None) == (MACHINE, MACHINE)
    assert daemon.backend.logins == []


def test_alice_logs_in_and_out(daemon):
    daemon.add(MACHINE, ALICE, ANYONE)
    assert daemon.after(daemon.logind.log_in, "alice") == (ALICE, ALICE)
    assert daemon.after(lambda: None) == (ALICE, ALICE)
    assert daemon.backend.logins == []  # already right, so nothing is done
    assert daemon.after(daemon.logind.log_out, "alice") == (MACHINE, MACHINE)


def test_bob_has_no_profile_of_his_own(daemon):
    daemon.add(MACHINE, ALICE)
    assert daemon.after(daemon.logind.log_in, "bob") == (MACHINE, MACHINE)
    assert daemon.backend.logins == []
    daemon.add(ANYONE)
    assert daemon.after(lambda: None) == (ANYONE, ANYONE)
    assert daemon.after(daemon.logind.log_out, "bob") == (MACHINE, MACHINE)


def test_each_network_has_its_own_profiles(daemon):
    daemon.add(MACHINE)
    daemon.add(ALICE, targets=[WIFI])
    assert daemon.after(daemon.logind.log_in, "alice") == (MACHINE, ALICE)


def test_the_network_refuses_alice(daemon):
    daemon.add(MACHINE, ALICE)
    daemon.backend.errors[CABLE, ALICE] = REFUSED
    assert daemon.after(daemon.logind.log_in, "alice") == (MACHINE, ALICE)
    assert daemon.announced == [("wired-alice", REFUSED, True)]


WHAT_TO_DO = "Give {profile} a new password."


def test_a_refusal_logs_what_the_user_can_do(daemon, monkeypatch, caplog):
    """Q68, Q70, #81: pardus-connector has no window to ask with, so it says what to do."""
    monkeypatch.setattr(Dummy, "after_refusal", WHAT_TO_DO)
    daemon.add(MACHINE, ALICE)
    daemon.backend.errors[CABLE, ALICE] = REFUSED
    daemon.after(daemon.logind.log_in, "alice")
    assert "wired:eno1: the network refused profile wired-alice. Give wired-alice a new password." in caplog.text
    assert caplog.text.count("a new password") == 1  # only the network that refused


def test_no_answer_says_nothing_about_the_password(daemon, monkeypatch, caplog):
    monkeypatch.setattr(Dummy, "after_refusal", WHAT_TO_DO)
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.backend.errors[CABLE, ALICE] = SILENT
    daemon.after(daemon.logind.log_in, "alice")
    assert "could not log in" in caplog.text
    assert "new password" not in caplog.text


def test_a_refused_machine_profile_says_nothing_about_a_password(daemon, monkeypatch, caplog):
    monkeypatch.setattr(Dummy, "after_refusal", WHAT_TO_DO)
    daemon.add(MACHINE, targets=[CABLE])
    daemon.backend.errors[CABLE, MACHINE] = REFUSED
    with pytest.raises(AuthenticationFailed):
        daemon.service.connect(Caller(0), "wired-machine")
    assert "new password" not in caplog.text


def test_a_connector_with_nothing_to_tell(daemon, caplog):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.backend.errors[CABLE, ALICE] = REFUSED
    daemon.after(daemon.logind.log_in, "alice")
    assert "could not log in" in caplog.text
    assert "the network refused profile" not in caplog.text


def test_the_screen_is_locked_or_someone_logs_in_over_ssh(daemon):
    daemon.add(MACHINE, ALICE, BOB)
    daemon.after(daemon.logind.log_in, "alice")
    assert daemon.after(daemon.logind.ssh, "bob") == (ALICE, ALICE)
    assert daemon.after(daemon.logind.show_login_screen) == (ALICE, ALICE)  # how some desktops lock the screen
    assert daemon.after(daemon.logind.go_back_to, "alice") == (ALICE, ALICE)


def test_ssh_alone_changes_nothing(daemon):
    daemon.add(MACHINE, ALICE)
    assert daemon.after(daemon.logind.ssh, "alice") == (MACHINE, MACHINE)


def test_two_people(daemon):
    daemon.add(MACHINE, ALICE, BOB)
    daemon.after(daemon.logind.log_in, "alice")
    daemon.after(daemon.logind.show_login_screen)
    assert daemon.after(daemon.logind.log_in, "bob") == (BOB, BOB)
    assert daemon.after(daemon.logind.go_back_to, "alice") == (ALICE, ALICE)
    assert daemon.after(daemon.logind.go_back_to, "bob") == (BOB, BOB)
    # Bob logs out. Alice is still logged in, but she isn't back at the screen yet.
    assert daemon.after(daemon.logind.log_out, "bob") == (MACHINE, MACHINE)
    assert daemon.after(daemon.logind.go_back_to, "alice") == (ALICE, ALICE)


# --- a refused user ---------------------------------------------------------------------------------------


@pytest.fixture
def refused(daemon):
    """Alice is at the screen and was refused. The machine's connection is in use."""
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.backend.errors[CABLE, ALICE] = REFUSED
    assert daemon.after(daemon.logind.log_in, "alice") == (MACHINE, None)
    assert daemon.backend.logins == [(CABLE, ALICE), (CABLE, MACHINE)]
    return daemon


def test_a_refused_user_is_tried_only_once(refused):
    for event in (
        lambda: None,
        refused.logind.show_login_screen,
        lambda: refused.logind.go_back_to("alice"),
        lambda: (refused.backend.away.add(CABLE), refused.backend.in_use.clear()),
        lambda: refused.backend.away.clear(),
        lambda: refused.logind.log_in("bob"),
        lambda: refused.logind.go_back_to("alice"),
    ):
        assert refused.after(event)[0] is not ALICE
        assert (CABLE, ALICE) not in refused.backend.logins
    assert len(refused.announced) == 1


def test_a_refused_user_is_tried_again_after_logging_in_again(refused):
    del refused.backend.errors[CABLE, ALICE]
    refused.after(refused.logind.log_out, "alice")
    assert refused.after(refused.logind.log_in, "alice") == (ALICE, None)


def test_a_refused_user_is_tried_again_when_their_profile_changes(refused):
    refused.service.save(Caller(1000), make(CABLE, ALICE), {})  # the same settings
    assert refused.after(lambda: None) == (MACHINE, None)
    assert refused.backend.logins == []
    del refused.backend.errors[CABLE, ALICE]
    assert refused.service.save(Caller(1000), make(CABLE, ALICE, password="n3w"), {}) is True
    assert refused.after(lambda: None) == (ALICE, None)
    refused.after(refused.logind.show_login_screen)
    assert refused.after(refused.logind.go_back_to, "alice") == (ALICE, None)


def test_a_refused_user_changes_their_password_with_the_cable_out(refused):
    refused.after(lambda: (refused.backend.away.add(CABLE), refused.backend.in_use.clear()))
    assert refused.service.save(Caller(1000), make(CABLE, ALICE, password="n3w"), {}) is True
    del refused.backend.errors[CABLE, ALICE]
    assert refused.after(refused.backend.away.clear) == (ALICE, None)


def test_a_refused_user_is_tried_again_when_they_ask(refused):
    with pytest.raises(AuthenticationFailed):
        refused.service.connect(Caller(1000), "wired-alice")
    assert refused.in_use() == (MACHINE, None)
    refused.after(lambda: None)
    assert refused.backend.logins == []
    del refused.backend.errors[CABLE, ALICE]
    assert refused.service.connect(Caller(1000), "wired-alice") is True
    assert refused.after(lambda: None) == (ALICE, None)


def test_a_refused_user_isnt_tried_again_by_a_restarted_daemon(refused):
    """It may be restarting because it crashes, again and again."""
    refused.backend.logins.clear()
    refused.restart()
    assert refused.in_use() == (MACHINE, None)
    assert refused.backend.logins == []
    refused.service.connect(Caller(0), "wired-machine")
    with pytest.raises(AuthenticationFailed):
        refused.service.connect(Caller(1000), "wired-alice")
    del refused.backend.errors[CABLE, ALICE]
    refused.service.connect(Caller(1000), "wired-alice")  # that is forgotten in the file too
    refused.backend.in_use[CABLE] = MACHINE
    refused.restart()
    assert refused.in_use() == (ALICE, None)


class Killed(BaseException):
    pass


def killed_during_a_try(daemon, state):
    """The daemon goes away while NetworkManager is still connecting Alice. Return the new one's backend."""
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.logind.log_in("alice")
    real_connect, real_status = daemon.backend.connect, daemon.backend.status

    def connect(target, owner):
        raise Killed

    def status(target, owner):
        return Status(state) if owner == ALICE else Status(State.DISCONNECTED)

    daemon.backend.connect = connect
    with pytest.raises(Killed):
        daemon.service.settle()
    daemon.backend.connect, daemon.backend.status = real_connect, status
    daemon.backend.logins.clear()
    daemon.restart()
    daemon.backend.status = real_status
    return daemon


def test_a_daemon_that_is_stopped_during_a_try_doesnt_repeat_it(daemon):
    killed_during_a_try(daemon, State.CONNECTING)
    assert daemon.backend.logins == []  # and doesn't interrupt it
    assert daemon.after(lambda: daemon.backend.in_use.update({CABLE: MACHINE})) == (MACHINE, None)  # it was refused
    assert daemon.backend.logins == []


def test_a_try_that_worked_while_the_daemon_was_stopped(daemon):
    killed_during_a_try(daemon, State.CONNECTED)
    assert daemon.backend.logins == []
    assert daemon.after(lambda: daemon.backend.in_use.update({CABLE: MACHINE})) == (ALICE, None)  # unplugged for a moment


def test_a_cable_that_is_pulled_out_during_a_try(daemon):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    real = daemon.backend.connect

    def connect(target, owner):
        daemon.backend.away.add(CABLE)
        daemon.backend.in_use.clear()
        return False

    daemon.backend.connect = connect
    assert daemon.after(daemon.logind.log_in, "alice") == (None, None)
    assert daemon.announced == []
    daemon.backend.connect = real
    assert daemon.after(daemon.backend.away.clear) == (ALICE, None)


@pytest.mark.parametrize("text", ["", "[", "{}", "[1]", '[["1", "radio", "x", null, true]]', '[["1", "wired", "x", "a:b", true]]'])  # fmt: skip
def test_a_damaged_list_of_failed_logins_is_only_reported(refused, text, caplog):
    path = utils.RUNTIME_DIR / daemon_utils.FAILED_LOGINS
    assert path.stat().st_mode & 0o777 == 0o600
    path.write_text(text)
    refused.restart()
    assert ("can't read which logins failed before" in caplog.text) is (text != "{}")


def test_a_list_of_failed_logins_that_cant_be_stored(daemon, monkeypatch, caplog):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    (utils.RUNTIME_DIR / daemon_utils.FAILED_LOGINS).mkdir(parents=True)
    daemon.backend.errors[CABLE, ALICE] = REFUSED
    assert daemon.after(daemon.logind.log_in, "alice") == (MACHINE, None)
    daemon.after(lambda: None)
    assert daemon.backend.logins == []
    assert "can't store which logins failed" in caplog.text


@pytest.mark.parametrize("error", [REFUSED, SILENT])
def test_a_failure_counts_for_whoever_was_tried(daemon, error):
    """Bob comes to the screen while Alice's login is still being tried."""
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.backend.errors[CABLE, ALICE] = error
    real = daemon.backend.connect

    def connect(target, owner):
        if owner == ALICE:
            daemon.logind.log_in("bob")
        return real(target, owner)

    daemon.backend.connect = connect
    daemon.logind.log_in("alice")
    assert daemon.service.settle() == 0  # look again at once
    daemon.backend.connect = real
    daemon.service.settle()
    assert daemon.after(daemon.logind.go_back_to, "alice") == (MACHINE, None)
    assert daemon.backend.logins == []
    # With another cable, only the login that nobody answered is worth another try.
    daemon.after(lambda: (daemon.backend.away.add(CABLE), daemon.backend.in_use.clear()))
    del daemon.backend.errors[CABLE, ALICE]
    assert daemon.after(daemon.backend.away.clear) == (None if error is REFUSED else ALICE, None)


def test_a_new_password_that_is_wrong_too(refused):
    """She gets the error at once, the PC stays on the network, and nothing repeats it."""
    with pytest.raises(AuthenticationFailed):
        refused.service.save(Caller(1000), make(CABLE, ALICE, password="n3w"), {})
    assert refused.in_use() == (MACHINE, None)
    assert len(refused.announced) == 1  # only the first time, when nobody was waiting for an answer
    refused.after(lambda: None)
    assert refused.backend.logins == []


def test_a_wrong_new_password_while_the_old_one_works(daemon):
    """The backend puts the old settings back and connects with them (Q39), so she keeps her own connection."""
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.after(daemon.logind.log_in, "alice")
    daemon.backend.errors[CABLE, ALICE] = REFUSED
    with pytest.raises(AuthenticationFailed):
        daemon.service.save(Caller(1000), make(CABLE, ALICE, password="n3w"), {})
    assert daemon.in_use() == (ALICE, None)
    del daemon.backend.errors[CABLE, ALICE]
    daemon.after(lambda: daemon.backend.in_use.update({CABLE: MACHINE}))  # the cable was unplugged for a moment
    assert daemon.in_use() == (ALICE, None)


def test_no_answer_is_tried_again_with_another_cable(daemon):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.backend.errors[CABLE, ALICE] = SILENT
    assert daemon.after(daemon.logind.log_in, "alice") == (MACHINE, None)
    daemon.after(lambda: None)
    assert daemon.backend.logins == []
    daemon.backend.in_use.clear()
    daemon.after(daemon.backend.away.add, CABLE)
    del daemon.backend.errors[CABLE, ALICE]
    assert daemon.after(daemon.backend.away.clear) == (ALICE, None)


def test_a_connection_that_fails_for_another_reason(daemon):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.backend.errors[CABLE, ALICE] = CommandFailed(command="nmcli", status=4, output="no address")
    assert daemon.after(daemon.logind.log_in, "alice") == (MACHINE, None)
    daemon.after(lambda: None)
    assert daemon.backend.logins == []


def test_nobody_waits_for_a_login_that_fails_to_get_the_machine_back(daemon):
    """Bob's login on Wi-Fi can take long. He has no profile for the cable, which is still connected as Alice."""
    daemon.add(MACHINE, ALICE)
    daemon.add(ANYONE, targets=[WIFI])
    daemon.after(daemon.logind.log_in, "alice")
    assert daemon.after(daemon.logind.log_in, "bob") == (MACHINE, ANYONE)
    assert daemon.backend.logins == [(CABLE, MACHINE), (WIFI, ANYONE)]


def test_whoever_comes_during_a_try_isnt_kept_waiting_for_the_next_one(daemon):
    daemon.add(MACHINE, ALICE)
    real = daemon.backend.connect

    def connect(target, owner):
        daemon.logind.log_out("alice")
        daemon.backend.connect = real
        return real(target, owner)

    daemon.logind.log_in("alice")
    daemon.backend.connect = connect
    daemon.backend.logins.clear()
    assert daemon.service.settle() == 0
    assert daemon.backend.logins == [(WIFI, ALICE)]
    assert daemon.after(lambda: None) == (MACHINE, MACHINE)


# --- networks that come and go --------------------------------------------------------------------------------


def test_networkmanager_connects_the_machine_first_when_a_cable_is_plugged_in_again(daemon):
    daemon.add(MACHINE, ALICE)
    daemon.after(daemon.logind.log_in, "alice")

    def replug():
        daemon.backend.in_use = {CABLE: MACHINE, WIFI: MACHINE}

    assert daemon.after(replug) == (ALICE, ALICE)


def test_alice_logs_in_with_the_cable_out(daemon):
    daemon.add(MACHINE, ALICE)
    daemon.backend.away.add(CABLE)
    daemon.backend.in_use.clear()
    assert daemon.after(daemon.logind.log_in, "alice") == (None, ALICE)
    assert (CABLE, ALICE) not in daemon.backend.logins


def test_a_user_on_another_wifi_network_is_left_alone(daemon):
    daemon.add(MACHINE, ALICE, targets=[WIFI])
    daemon.backend.in_use.clear()
    daemon.backend.busy.add(WIFI)
    assert daemon.after(daemon.logind.log_in, "alice") == (None, None)
    assert daemon.backend.logins == []


def test_a_profile_that_isnt_ours_is_replaced_on_a_cable(daemon):
    """Pardus's default profile takes a cable over when nothing else works."""
    daemon.add(ALICE, targets=[CABLE])
    daemon.backend.in_use[CABLE] = "other"
    assert daemon.after(daemon.logind.log_in, "alice") == (ALICE, None)


def test_the_machines_own_failures_are_left_to_networkmanager(daemon):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    assert daemon.after(lambda: daemon.backend.in_use.update({CABLE: "other"})) == ("other", None)
    assert daemon.backend.logins == []


# --- no machine profile ------------------------------------------------------------------------------------------


def test_no_machine_profile_to_go_back_to_at_logout(daemon, caplog):
    daemon.add(ALICE)
    daemon.after(daemon.logind.log_in, "alice")
    assert daemon.after(daemon.logind.log_out, "alice") == (None, None)
    assert "wired:eno1: there is no machine profile to go back to" in caplog.text


def test_no_machine_profile_when_the_user_is_refused(daemon, caplog):
    daemon.add(ALICE, targets=[CABLE])
    daemon.backend.errors[CABLE, ALICE] = REFUSED
    assert daemon.after(daemon.logind.log_in, "alice") == (None, None)
    assert daemon.announced == [("wired-alice", REFUSED, False)]
    assert "alice could not log in, so there is no connection" in caplog.text


def test_nobody_uses_someone_elses_connection(daemon):
    """There is no machine profile, and Bob has none either."""
    daemon.add(ALICE)
    daemon.after(daemon.logind.log_in, "alice")
    assert daemon.after(daemon.logind.log_in, "bob") == (None, None)


def test_the_machines_connection_fails_too(daemon, caplog):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.backend.errors |= {(CABLE, ALICE): REFUSED, (CABLE, MACHINE): SILENT}
    assert daemon.after(daemon.logind.log_in, "alice") == (None, None)
    assert daemon.announced == [("wired-alice", REFUSED, False)]
    assert "the machine's connection failed too" in caplog.text


# --- a restart of the daemon -------------------------------------------------------------------------------------------


def test_a_restart_while_alice_is_logged_in(daemon):
    daemon.add(MACHINE, ALICE)
    daemon.after(daemon.logind.log_in, "alice")
    daemon.backend.logins.clear()
    daemon.restart()
    assert daemon.in_use() == (ALICE, ALICE)
    assert daemon.backend.logins == []


def test_a_restart_after_alice_logged_in_or_out(daemon):
    daemon.add(MACHINE, ALICE)
    daemon.logind.log_in("alice")
    daemon.restart()
    assert daemon.in_use() == (ALICE, ALICE)
    daemon.logind.log_out("alice")
    daemon.restart()
    assert daemon.in_use() == (MACHINE, MACHINE)


def test_a_restart_while_alices_screen_is_locked(daemon):
    daemon.add(MACHINE, ALICE)
    daemon.after(daemon.logind.log_in, "alice")
    daemon.logind.show_login_screen()
    assert daemon.restart() == daemon_utils.LOCKED_CHECK
    assert daemon.in_use() == (ALICE, ALICE)


# --- changing profiles meanwhile -------------------------------------------------------------------------------------------


def test_a_changed_machine_profile_leaves_a_connected_user_alone(daemon):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.after(daemon.logind.log_in, "alice")
    daemon.backend.errors[CABLE, MACHINE] = REFUSED  # nobody would notice yet
    daemon.backend.logins.clear()
    assert daemon.service.save(Caller(0), make(CABLE, MACHINE, identity="new"), {}) is True
    assert daemon.in_use() == (ALICE, None)
    assert daemon.backend.logins == []
    assert daemon.backend.profiles[CABLE, MACHINE].identity == "new"
    del daemon.backend.errors[CABLE, MACHINE]
    assert daemon.after(daemon.logind.log_out, "alice") == (MACHINE, None)


def test_a_changed_machine_profile_connects_when_the_machines_is_in_use(refused):
    """Alice is at the screen, but was refused."""
    refused.backend.logins.clear()
    refused.service.save(Caller(0), make(CABLE, MACHINE, identity="new"), {})
    assert refused.backend.logins == [(CABLE, MACHINE)]


def test_saving_a_profile_connects_only_whoever_is_at_the_screen(daemon):
    daemon.add(MACHINE, targets=[CABLE])
    daemon.after(daemon.logind.log_in, "alice")
    daemon.service.save(Caller(1001), make(CABLE, BOB), {})
    daemon.service.save(Caller(0), make(CABLE, ANYONE), {})
    assert daemon.in_use() == (ANYONE, None)
    daemon.service.save(Caller(1000), make(CABLE, ALICE), {})
    assert daemon.in_use() == (ALICE, None)
    daemon.service.save(Caller(0), make(CABLE, ANYONE, identity="new"), {})
    assert daemon.in_use() == (ALICE, None)


def test_a_failed_change_to_someone_elses_profile_doesnt_disturb_alice(daemon):
    daemon.add(MACHINE, ALICE, BOB, targets=[CABLE])
    daemon.after(daemon.logind.log_in, "alice")

    def apply(target, owner, settings, connect):
        raise CommandFailed(command="nmcli", status=1, output="x")

    daemon.backend.apply = apply
    daemon.backend.logins.clear()
    with pytest.raises(CommandFailed):
        daemon.service.save(Caller(0), make(CABLE, BOB, identity="new"), {})
    assert daemon.in_use() == (ALICE, None)
    assert daemon.backend.logins == []


def test_alice_deletes_her_profile(daemon):
    """NetworkManager connects the machine's by itself then."""
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.after(daemon.logind.log_in, "alice")
    daemon.service.delete(Caller(1000), "wired-alice")
    daemon.after(lambda: None)
    assert daemon.backend.logins == []


def test_a_profile_file_with_a_mistake_still_has_its_connection(daemon):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.after(daemon.logind.log_in, "alice")
    path = utils.PROFILE_DIR / "wired-alice.ini"
    path.write_text(path.read_text() + "password = x\n")
    with pytest.raises(InvalidProfile):
        daemon.profiles.load("wired-alice")
    assert daemon.after(lambda: None) == (ALICE, None)
    assert daemon.after(daemon.logind.log_out, "alice") == (MACHINE, None)


def test_a_profile_without_authentication_has_no_connection_to_switch_to(daemon):
    daemon.add(MACHINE, targets=[CABLE])
    profile = Profile(name="none", target=CABLE, scope=Scope.USER, user="alice", connector="none")
    daemon.service.save(Caller(1000), profile, {})
    assert daemon.after(daemon.logind.log_in, "alice") == (MACHINE, None)


# --- Connect: who may try what (Q51) -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("profile", ["wired-alice", "wired-bob", "wired-user", "wired-machine"])
def test_only_your_own_profile_and_only_at_the_screen(daemon, profile):
    daemon.add(MACHINE, ALICE, BOB, ANYONE, targets=[CABLE])
    daemon.allowed = {Right.OWN}
    daemon.logind.ssh("alice")
    with pytest.raises(AccessDenied):
        daemon.service.connect(Caller(1000), profile)
    daemon.logind.log_in("alice")
    if profile == "wired-alice":
        assert daemon.service.connect(Caller(1000), profile) is True
    else:
        with pytest.raises(AccessDenied):
            daemon.service.connect(Caller(1000), profile)


def test_an_administrator_tries_a_profile_and_the_right_one_comes_back(daemon):
    daemon.add(MACHINE, ALICE, BOB, targets=[CABLE])
    daemon.after(daemon.logind.log_in, "alice")
    assert daemon.service.connect(Caller(1000), "wired-machine") is True
    assert daemon.in_use() == (MACHINE, None)
    assert daemon.after(lambda: None) == (ALICE, None)
    daemon.backend.errors[CABLE, BOB] = REFUSED
    with pytest.raises(AuthenticationFailed):
        daemon.service.connect(Caller(1000), "wired-bob")
    assert daemon.after(lambda: None) == (ALICE, None)


def test_connecting_where_there_is_no_network(daemon):
    daemon.add(MACHINE, ALICE, targets=[CABLE])
    daemon.logind.log_in("alice")
    daemon.backend.away.add(CABLE)
    assert daemon.service.connect(Caller(1000), "wired-alice") is False


# --- trouble ------------------------------------------------------------------------------------------------------------------------


def test_trouble_with_one_network_doesnt_stop_the_others(daemon, caplog):
    daemon.add(MACHINE, ALICE)
    real = daemon.backend.status

    def status(target, owner):
        if target == WIFI:
            raise CommandFailed(command="nmcli", status=1, output="x")
        return real(target, owner)

    daemon.backend.status = status
    assert daemon.after(daemon.logind.log_in, "alice")[0] == ALICE
    assert "wifi:Corp: can't put the right connection into use" in caplog.text


def test_logind_doesnt_answer(daemon, caplog):
    daemon.add(MACHINE, ALICE)
    daemon.after(daemon.logind.log_in, "alice")

    def fail():
        raise OSError("no answer")

    daemon.service._switcher._screen._sessions = fail
    assert daemon.after(lambda: None) == (ALICE, ALICE)  # whoever was there last
    assert "can't ask who is logged in: no answer" in caplog.text


def test_settling_waits_for_a_change_that_is_being_made(daemon):
    daemon.service._changing.acquire()
    settling = threading.Thread(target=daemon.service.settle)
    settling.start()
    settling.join(0.05)
    assert settling.is_alive()
    daemon.service._changing.release()
    settling.join(5)
    assert not settling.is_alive()


def test_the_worker_runs_when_woken_and_survives_an_error(caplog):
    runs, ran, proceed = [], threading.Semaphore(0), threading.Semaphore(0)

    def settle():
        runs.append(1)
        ran.release()
        assert proceed.acquire(timeout=5)
        if len(runs) == 1:
            raise RuntimeError("unexpected")
        return 0.01 if len(runs) == 2 else None

    worker = Worker(settle)
    worker.start()
    worker.wake()
    assert ran.acquire(timeout=5)
    for _ in range(5):
        worker.wake()  # they count as one
    proceed.release(2)
    assert ran.acquire(timeout=5)
    assert ran.acquire(timeout=5)  # by itself, after the pause it asked for
    proceed.release()
    assert not ran.acquire(timeout=0.1)
    assert len(runs) == 3
    assert "RuntimeError: unexpected" in caplog.text


# --- who is at the screen ----------------------------------------------------------------------------------------------------------------


def session(name, uid=1000, **values):
    return Session(name, uid, **values)


@pytest.mark.parametrize(
    "other",
    [
        {"kind": "greeter"}, {"kind": "manager"}, {"kind": "lock-screen"}, {"kind": "background"}, {"kind": "user-incomplete"},
        {"seat": ""}, {"seat": "seat1"}, {"remote": True}, {"state": "closing"},
    ],
)  # fmt: skip
def test_sessions_that_are_nobody_at_the_screen(other):
    assert person_at([session("1", active=True, **other)], None, first=True) == (None, False)


def test_the_person_in_front_and_the_one_before():
    alice, bob = Person(1000, "1"), Person(1001, "2")
    both = [session("1"), session("2", 1001, active=True)]
    assert person_at(both, alice) == (bob, True)
    nobody_in_front = [session("1"), session("2", 1001)]
    assert person_at(nobody_in_front, alice) == (alice, False)
    assert person_at(nobody_in_front, None) == (None, False)
    assert person_at(nobody_in_front, None, first=True)[0] in (alice, bob)
    assert person_at([session("1", since=5), session("2", 1001, since=9)], None, first=True) == (bob, False)
    assert person_at([session("3")], alice) == (None, False)  # another login of hers, not in front


def test_a_logout_that_logind_doesnt_announce(caplog):
    """The screen is locked, and Alice's session ends slowly. The daemon looks again by itself."""
    caplog.set_level(logging.INFO)
    sessions = [session("1", active=True)]
    screen = Screen(lambda: sessions)
    assert (screen.person(), screen.in_front) == (Person(1000, "1"), True)
    sessions[:] = [session("1"), session("9", 120, kind="greeter", active=True)]
    assert (screen.person(), screen.in_front) == (Person(1000, "1"), False)
    sessions[:] = [session("1", state="closing"), session("9", 120, kind="greeter", active=True)]
    assert (screen.person(), screen.in_front) == (None, True)
    assert [r.message for r in caplog.records] == ["at the screen now: user ID 1000", "at the screen now: nobody"]
