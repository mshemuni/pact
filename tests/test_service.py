"""Tests for what the daemon does and who may do it (#37), with a fake polkit and fake callers."""

import logging
import os
import pwd
import shutil
import stat
import threading
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest
from fakes import Dummy, FakeBackend, MachineOnly, extra_acl

from pardus_connector import utils
from pardus_connector.backends import Network, Owner, State, Status, Target
from pardus_connector.connectors import Problem, Scope
from pardus_connector.connectors.none import NoAuth
from pardus_connector.daemon import access
from pardus_connector.daemon import utils as daemon_utils
from pardus_connector.daemon.access import Access, Caller, Right
from pardus_connector.daemon.journal import JournalFormatter
from pardus_connector.daemon.screen import Screen, Session
from pardus_connector.daemon.service import OpenFile, Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.errors import AccessDenied, AuthenticationFailed, CommandFailed, InvalidProfile, OnlyTheirOwn, ProfileNotFound
from pardus_connector.profiles import Profile, Profiles

PASSWORD = "s3cret-pass"
STORED = "st0red-s3cret"
WIRED = Target.wired("eno1")
WIFI = Target.wifi("Corp")

ALICE = Caller(1000)
BOB = Caller(1001)
ROOT = Caller(0)

# Two names for Alice's account, as with a domain's short and full names. The system gives the first one.
ACCOUNTS = {"root": 0, "alice": 1000, "alice@corp.example": 1000, "bob": 1001}


class FakePolkit:
    """Allows what is in ``allowed`` and remembers what it was asked."""

    def __init__(self):
        self.allowed = {Right.OWN}
        self.asked = []
        self.meanwhile = lambda: None  # what happens while the password is being typed

    def __call__(self, caller, right):
        self.asked.append(right)
        self.meanwhile()
        return right in self.allowed


@pytest.fixture(autouse=True)
def directories(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "PROFILE_DIR", tmp_path / "etc" / "profiles")
    monkeypatch.setattr(utils, "FILES_DIR", tmp_path / "lib" / "files")
    monkeypatch.setattr(utils, "RUNTIME_DIR", tmp_path / "run")
    monkeypatch.setattr(utils, "BACKUP_DIR", tmp_path / "backups")
    monkeypatch.setattr(utils, "SETTINGS_FILE", tmp_path / "etc" / "pardus-connector.ini")
    (tmp_path / "etc").mkdir(mode=0o755)  # as the package has it: group-writable, the settings file would be refused


@pytest.fixture(autouse=True)
def accounts(monkeypatch):
    names = {}
    for name, uid in ACCOUNTS.items():
        names.setdefault(uid, name)

    def getpwnam(name):
        uid = ACCOUNTS[name]
        return SimpleNamespace(pw_name=names[uid], pw_uid=uid)

    monkeypatch.setattr(pwd, "getpwnam", getpwnam)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name=names[uid], pw_uid=uid))


@pytest.fixture
def backend():
    return FakeBackend()


@pytest.fixture
def profiles(backend):
    return Profiles(backend, {"dummy": Dummy, "machine-only": MachineOnly, "none": NoAuth})


@pytest.fixture
def polkit():
    return FakePolkit()


class FakeScreen(Screen):
    """``at`` is the user ID of whoever is at the screen. Each ``log_in`` is another session."""

    def __init__(self):
        super().__init__(lambda: self.sessions)
        self.sessions, self.count = [], 0

    def log_in(self, caller):
        self.count += 1
        self.sessions = [Session(str(self.count), caller.uid, active=True)]

    def log_out(self):
        self.sessions = []


@pytest.fixture
def screen():
    return FakeScreen()


@pytest.fixture
def announced():
    return []


@pytest.fixture
def news():
    """How often the front ends are told to ask for the list again."""
    return []


@pytest.fixture
def service(profiles, polkit, backend, screen, announced, news):
    switcher = Switcher(profiles, backend, screen, lambda *args: announced.append(args))
    profiles.connects = switcher.connects
    return Service(profiles, Access(polkit), switcher, announce=lambda: news.append(1))


@pytest.fixture
def opened(tmp_path):
    """Open a file as a client does."""
    fds = []

    def open_file(content=b"a certificate", name="ca.pem"):
        path = tmp_path / name
        path.write_bytes(content)
        fds.append(os.open(path, os.O_RDONLY))
        return OpenFile(name, fds[-1])

    yield open_file
    for fd in fds:
        os.close(fd)


def make(name="office", target=WIRED, scope=Scope.USER, user="alice", connector="dummy", **settings):
    values = {"identity": "alice@example.org", "password": PASSWORD, "check_server": False}
    return Profile(
        name=name, target=target, scope=scope, user=user, connector=connector, settings=values | settings
    )


# Whose profile it is, as Alice sees it.
OWN = {"scope": Scope.USER, "user": "alice"}
OTHERS = {
    "machine": {"scope": Scope.MACHINE, "user": None},
    "any user": {"scope": Scope.USER, "user": None},
    "bob": {"scope": Scope.USER, "user": "bob"},
}
each_other = pytest.mark.parametrize("whose", OTHERS.values(), ids=OTHERS)


def do(service, action, caller, profile):
    if action in ("check", "save"):
        return getattr(service, action)(caller, profile, {})
    return getattr(service, action)(caller, profile.name)


# --- the table in #37 -----------------------------------------------------------------------


@pytest.mark.parametrize("whose", [OWN, *OTHERS.values()], ids=["own", *OTHERS])
def test_everyone_sees_every_profile_and_its_status_without_being_asked(service, profiles, polkit, whose):
    profiles.save(make(**whose, target=WIFI))
    (info,) = service.profiles(ALICE)
    state = State.CONNECTED if whose["scope"] is Scope.MACHINE else State.DISCONNECTED
    assert (info.name, info.target, info.scope, info.user) == ("office", WIFI, whose["scope"], whose["user"])
    assert (info.connector, info.status, info.broken) == ("dummy", Status(state), False)
    assert info.own is (whose is OWN)
    assert service.status(ALICE, "office") == Status(state)
    assert polkit.asked == []


def test_reading_your_own_profile_needs_no_permission(service, profiles, polkit):
    profiles.save(make())
    polkit.allowed = set()
    assert service.read(ALICE, "office").settings == {"identity": "alice@example.org", "check_server": False}
    assert polkit.asked == []


@pytest.mark.parametrize("action", ["check", "save", "apply", "delete"])
def test_your_own_profile_needs_only_the_right_to_your_own(service, profiles, polkit, action):
    profiles.save(make())
    do(service, action, ALICE, make(identity="alice2@example.org"))
    assert polkit.asked == [Right.OWN]


@pytest.mark.parametrize("action", ["check", "save", "apply", "delete"])
def test_even_your_own_profile_can_be_refused(service, profiles, polkit, action):
    """polkit asks for your own password when you are logged in remotely."""
    profiles.save(make())
    before = profiles.load("office")
    polkit.allowed = set()
    with pytest.raises(AccessDenied):
        do(service, action, ALICE, make(identity="alice2@example.org"))
    assert profiles.load("office") == before


@each_other
@pytest.mark.parametrize("action", ["read", "check", "save", "apply", "delete"])
def test_any_other_profile_needs_an_administrator(service, profiles, backend, polkit, whose, action):
    profiles.save(make(**whose))
    before, calls = profiles.load("office"), list(backend.calls)
    changed = make(**whose, identity="mallory@example.org")

    with pytest.raises(AccessDenied):
        do(service, action, ALICE, changed)
    assert polkit.asked == [Right.ALL]
    assert profiles.load("office") == before
    assert backend.calls == calls

    polkit.allowed = {Right.ALL}
    do(service, action, ALICE, changed)
    assert Right.OWN not in polkit.asked


@pytest.mark.parametrize("whose", [OTHERS["machine"], OTHERS["any user"]], ids=["machine", "any user"])
def test_a_new_machine_or_any_user_profile_needs_an_administrator(service, polkit, whose):
    for action in ("check", "save"):
        with pytest.raises(AccessDenied):
            do(service, action, ALICE, make(**whose))
    assert polkit.asked == [Right.ALL, Right.ALL]
    assert service.profiles(ALICE) == []
    polkit.allowed = {Right.ALL}
    for caller in (ALICE, ROOT):
        assert service.save(caller, make(name=f"by-{caller.uid}", target=Target.wired(f"eno{caller.uid}"), **whose), {}) is True


# --- only a user creates a profile for themselves (Q69, #80) --------------------------------------------------------


@pytest.mark.parametrize("caller", [ROOT, ALICE], ids=["root", "an administrator"])
@pytest.mark.parametrize("user", ["bob", "nobody-knows-me"])
def test_nobody_creates_a_profile_for_someone_else(service, polkit, caller, user, caplog):
    """Not with an administrator's password either, and polkit isn't even asked for one."""
    polkit.allowed = {Right.OWN, Right.ALL}
    for action in ("check", "save"):
        with pytest.raises(OnlyTheirOwn) as caught:
            do(service, action, caller, make(user=user))
        assert caught.value.message() == f"only {user} can create a profile for {user}"
    assert polkit.asked == []
    assert service.profiles(caller) == []
    assert f"only {user} can create a profile for {user}" in caplog.text


def test_moving_a_profile_to_someone_else_is_creating(service, profiles, backend, polkit):
    profiles.save(make())
    before = profiles.load("office")
    polkit.allowed = {Right.OWN, Right.ALL}
    for caller in (ROOT, ALICE, BOB):
        with pytest.raises(OnlyTheirOwn):
            service.save(caller, make(user="bob" if caller is not BOB else "root"), {})
    assert profiles.load("office") == before
    assert list(backend.profiles) == [(WIRED, before.owner)]
    assert polkit.asked == []


@each_other
def test_moving_someone_elses_profile_to_yourself(service, profiles, backend, polkit, whose):
    """That is creating one for yourself, and it needs the right to change theirs."""
    profiles.save(make(**whose))
    with pytest.raises(AccessDenied) as caught:
        service.save(ALICE, make(), {})
    assert type(caught.value) is AccessDenied
    polkit.allowed = {Right.ALL}
    assert service.save(ALICE, make(), {}) is True
    assert profiles.load("office").user == "alice"


@pytest.mark.parametrize("name", ["alice", "alice@corp.example"])
def test_an_administrator_still_changes_and_deletes_a_users_profile(service, profiles, backend, polkit, name):
    profiles.save(make(user=name))
    polkit.allowed = {Right.ALL}
    assert service.save(ROOT, make(user=name, identity="new@example.org"), {}) is True
    assert profiles.load("office").settings["identity"] == "new@example.org"
    assert service.save(ROOT, make(scope=Scope.MACHINE, user=None), {}) is True  # or makes it the machine's
    assert service.save(ROOT, make(scope=Scope.MACHINE, user=None, identity="x"), {}) is True
    assert service.delete(ROOT, "office") is True


def test_the_profile_is_looked_at_again_when_it_is_the_changes_turn(service, profiles, polkit):
    """While root types a password to change Alice's profile, it is given to Bob."""
    profiles.save(make())

    def meanwhile():
        polkit.meanwhile = lambda: None
        profiles.save(make(user="bob"))

    polkit.meanwhile = meanwhile
    polkit.allowed = {Right.ALL}
    with pytest.raises(OnlyTheirOwn):
        service.save(ROOT, make(identity="new@example.org"), {})
    assert profiles.load("office").user == "bob"


def test_a_new_profile_of_your_own(service, profiles, backend, polkit):
    assert service.save(ALICE, make(), {}) is True
    assert profiles.load("office").user == "alice"
    assert backend.profiles[WIRED, Owner.for_user("alice")].password == PASSWORD
    assert service.save(ALICE, make(), {}) is False
    assert service.apply(ALICE, "office") is False
    assert service.delete(ALICE, "office") is True
    assert backend.profiles == {}


# --- whose profile it is ---------------------------------------------------------------------------


@each_other
def test_replacing_someone_elses_profile_by_name(service, profiles, backend, polkit, whose):
    """Saving your own profile under the name of theirs would delete theirs."""
    profiles.save(make(**whose))
    before = profiles.load("office")
    for action in ("check", "save"):
        with pytest.raises(AccessDenied):
            do(service, action, ALICE, make(target=WIFI))
    assert polkit.asked == [Right.ALL, Right.ALL]
    assert profiles.load("office") == before
    assert list(backend.profiles) == [(WIRED, before.owner)]


def test_claiming_another_users_name(service, polkit):
    """What the message says about the user never makes a profile the caller's own."""
    for user in ("alice", "alice@corp.example", "nobody-knows-me"):
        with pytest.raises(OnlyTheirOwn):
            service.save(BOB, make(user=user), {})
    assert polkit.asked == []


def test_two_names_of_one_account_are_the_same_person(service, profiles, backend, polkit):
    service.save(ALICE, make(user="alice@corp.example"), {})
    assert profiles.load("office").user == "alice"  # the name the system gives for the user ID
    assert polkit.asked == [Right.OWN]
    with pytest.raises(InvalidProfile):  # one profile per network and person
        service.save(ALICE, make(name="other", user="alice"), {})
    assert list(backend.profiles) == [(WIRED, Owner.for_user("alice"))]


def test_a_stored_full_name_is_still_the_same_person(service, profiles, polkit):
    profiles.save(make(user="alice@corp.example"))
    assert service.profiles(ALICE)[0].own is True
    service.delete(ALICE, "office")
    assert polkit.asked == [Right.OWN]


def test_an_account_the_system_doesnt_know_keeps_its_name(service, profiles, polkit):
    profiles.save(make(user="carol@corp.example"))
    polkit.allowed = {Right.ALL}
    service.save(ROOT, make(user="carol@corp.example", identity="new@example.org"), {})
    assert profiles.load("office").user == "carol@corp.example"


def test_a_profile_whose_file_cant_be_read_belongs_to_nobody(service, profiles, polkit):
    profiles.save(make())
    (Path(utils.PROFILE_DIR) / "office.ini").write_text("[profile]\nuser = alice\n")
    (info,) = service.profiles(ALICE)
    assert (info.own, info.broken, info.target, info.status) == (False, True, None, None)
    for action in ("read", "check", "save", "apply", "delete"):
        with pytest.raises(AccessDenied):
            do(service, action, ALICE, make())
    with pytest.raises(InvalidProfile):
        service.status(ALICE, "office")
    polkit.allowed = {Right.ALL}
    with pytest.raises(InvalidProfile):
        service.read(ALICE, "office")
    assert service.delete(ALICE, "office") is True


def test_the_right_is_looked_at_again_when_it_is_the_changes_turn(service, profiles, polkit):
    """While Alice types her password, an administrator gives the profile to Bob."""
    profiles.save(make())

    def meanwhile():
        polkit.meanwhile = lambda: None
        profiles.save(make(user="bob"))

    polkit.meanwhile = meanwhile
    with pytest.raises(AccessDenied):
        service.delete(ALICE, "office")
    assert polkit.asked == [Right.OWN, Right.ALL]
    assert profiles.load("office").user == "bob"


@pytest.mark.parametrize("action", ["read", "apply", "delete", "status", "connect"])
def test_a_missing_profile_is_reported_before_asking_for_a_password(service, polkit, action):
    with pytest.raises(ProfileNotFound):
        getattr(service, action)(ALICE, "nope")
    with pytest.raises(ProfileNotFound):
        getattr(service, action)(ALICE, "../../etc/passwd")
    assert polkit.asked == []


# --- how many a user can have (Q60, #51, #54) --------------------------------------------------------------

CABLE_LIMIT = "you can have only one cable profile, and you already have office"
WIFI_LIMIT = "you can have only one Wi-Fi profile, and you already have office"
CABLE_LIMIT_OF = "user {} can have only one cable profile, and already has {}"
WIFI_LIMIT_OF = "user {} can have only one Wi-Fi profile, and already has {}"
each_kind = pytest.mark.parametrize(
    "first, second, message",
    [(WIRED, Target.wired("eno2"), CABLE_LIMIT), (WIFI, Target.wifi("Guest"), WIFI_LIMIT)],
    ids=["cable", "Wi-Fi"],
)


def refused(service, caller, profile):
    """What ``check`` and ``save`` say is wrong with the profile's network, which must be the same."""
    problems = service.check(caller, profile, {})
    with pytest.raises(InvalidProfile) as caught:
        service.save(caller, profile, {})
    assert list(caught.value.problems) == problems
    return [problem.message() for problem in problems if problem.field == "target"]


@each_kind
def test_a_second_profile_of_a_kind_is_refused(service, profiles, backend, polkit, first, second, message):
    service.save(ALICE, make(target=first), {})
    before = dict(backend.profiles)
    assert refused(service, ALICE, make(name="second", target=second)) == [message]
    assert refused(service, ALICE, make(name="second", target=first)) == [message]  # the same network
    assert profiles.names() == ["office"]
    assert backend.profiles == before
    assert set(polkit.asked) == {Right.OWN}  # and no password helps


def test_the_limit_is_reported_with_the_other_problems(service):
    service.save(ALICE, make(), {})
    problems = service.check(ALICE, make(name="second", target=Target.wired("eno2"), identity=""), {})
    assert [problem.field for problem in problems] == ["target", "identity"]


def test_one_cable_and_one_wifi_profile(service, profiles):
    service.save(ALICE, make(), {})
    service.save(ALICE, make(name="wifi", target=WIFI), {})
    service.save(BOB, make(name="bobs", user="bob"), {})
    assert profiles.names() == ["bobs", "office", "wifi"]


@each_kind
def test_a_profile_can_be_changed_and_replaced(service, profiles, first, second, message):
    service.save(ALICE, make(target=first), {})
    assert service.save(ALICE, make(target=second), {}) is True
    other_connector = Profile(name="office", target=second, scope=Scope.USER, user="alice", connector="none")
    assert service.save(ALICE, other_connector, {}) is True
    service.delete(ALICE, "office")
    assert service.save(ALICE, make(name="new", target=first), {}) is True
    assert profiles.names() == ["new"]


def test_changing_a_profile_to_the_other_kind(service, profiles):
    service.save(ALICE, make(name="mine"), {})
    service.save(ALICE, make(name="mine", target=WIFI), {})
    service.save(ALICE, make(), {})
    assert refused(service, ALICE, make(name="mine", target=WIRED)) == [CABLE_LIMIT]
    assert refused(service, ALICE, make(target=Target.wifi("Guest"))) == [WIFI_LIMIT.replace("office", "mine")]
    assert (profiles.load("mine").target, profiles.load("office").target) == (WIFI, WIRED)


@pytest.mark.parametrize("name", ["alice", "alice@corp.example"])
def test_a_profile_from_an_administrator_counts_by_user_id(service, profiles, name):
    profiles.save(make(user=name))
    assert refused(service, ALICE, make(name="second", target=Target.wired("eno2"))) == [CABLE_LIMIT]
    assert refused(service, ALICE, make(name="second", target=Target.wired("eno2"), user="alice@corp.example")) == [CABLE_LIMIT]


@each_other
def test_other_peoples_profiles_dont_count(service, profiles, whose):
    profiles.save(make(name="theirs", **whose))
    assert service.save(ALICE, make(), {}) is True


def test_a_profile_with_a_broken_file_still_counts(service, profiles):
    profiles.save(make())
    path = Path(utils.PROFILE_DIR) / "office.ini"
    path.write_text(path.read_text().replace("dummy", "no-such-connector"))
    assert refused(service, ALICE, make(name="second", target=Target.wired("eno2"))) == [CABLE_LIMIT]


def test_someone_who_already_has_several_keeps_them(service, profiles, screen):
    for name in ("office", "second", "third"):
        profiles.save(make(name=name, target=Target.wired(name)))
    screen.log_in(ALICE)
    for name in ("office", "second", "third"):
        profile = make(name=name, target=Target.wired(name))
        assert service.check(ALICE, profile, {}) == []
        assert service.save(ALICE, make(name=name, target=Target.wired(name), identity="new"), {}) is True
        assert service.save(ALICE, make(name=name, target=Target.wired(f"{name}2")), {}) is True
        assert service.apply(ALICE, name) is False
        assert service.connect(ALICE, name) is True
    fourth = make(name="fourth", target=Target.wired("eno4"))
    assert refused(service, ALICE, fourth) == [CABLE_LIMIT]
    service.delete(ALICE, "third")
    assert refused(service, ALICE, fourth) == [CABLE_LIMIT]
    assert service.save(ALICE, make(name="wifi", target=WIFI), {}) is True


@pytest.mark.parametrize("target, second", [(WIRED, Target.wired("eno2")), (WIFI, Target.wifi("Guest"))], ids=["cable", "Wi-Fi"])  # fmt: skip
@pytest.mark.parametrize("name", ["alice", "alice@corp.example"])
def test_an_administrator_cant_give_a_user_a_second_one(service, profiles, backend, polkit, target, second, name):
    """Nor a first one (Q69)."""
    service.save(ALICE, make(target=target), {})
    before = dict(backend.profiles)
    polkit.allowed = {Right.ALL}
    for caller in (ROOT, BOB):
        for action in ("check", "save"):
            with pytest.raises(OnlyTheirOwn):
                do(service, action, caller, make(name="second", target=second, user=name))
    assert profiles.names() == ["office"]
    assert backend.profiles == before


@each_kind
def test_root_is_a_user_like_any_other(service, profiles, first, second, message):
    service.save(ROOT, make(target=first, user="root"), {})
    assert refused(service, ROOT, make(name="second", target=second, user="root")) == [message]


@each_other
def test_giving_a_user_a_second_one_by_changing_a_profile(service, profiles, polkit, whose):
    """Only Alice may move a profile to herself, with an administrator's password, and not as a second one."""
    profiles.save(make())
    profiles.save(make(name="shared", target=Target.wired("eno2"), **whose))
    polkit.allowed = {Right.ALL}
    given = make(name="shared", target=Target.wired("eno2"))
    with pytest.raises(OnlyTheirOwn):
        service.save(ROOT, given, {})
    assert refused(service, ALICE, given) == [CABLE_LIMIT]
    assert profiles.load("shared").user == whose["user"]
    assert service.save(ALICE, make(name="shared", target=WIFI), {}) is True  # her first one for Wi-Fi


def test_giving_away_one_of_your_own(service, profiles, polkit):
    """Only Bob can create a profile for Bob, also from one of Alice's (Q69)."""
    profiles.save(make())
    polkit.allowed = {Right.ALL}
    with pytest.raises(OnlyTheirOwn):
        service.save(ALICE, make(user="bob"), {})
    assert profiles.load("office").user == "alice"


@pytest.mark.parametrize("whose", [OTHERS["machine"], OTHERS["any user"]], ids=["machine", "any user"])
def test_machine_and_any_user_profiles_have_no_limit(service, profiles, polkit, whose):
    profiles.save(make())
    polkit.allowed = {Right.ALL}
    for number in (2, 3):
        assert service.save(ROOT, make(name=f"p{number}", target=Target.wired(f"eno{number}"), **whose), {}) is True


def test_an_administrator_can_change_each_of_several(service, profiles, polkit):
    for name in ("office", "second"):
        profiles.save(make(name=name, target=Target.wired(name)))
    polkit.allowed = {Right.ALL}
    for name in ("office", "second"):
        assert service.save(ROOT, make(name=name, target=Target.wired(f"{name}2")), {}) is True
        assert service.apply(ROOT, name) is False
    third = make(name="third", target=Target.wired("eno3"))
    polkit.allowed = {Right.OWN}
    assert refused(service, ALICE, third) == [CABLE_LIMIT]


def test_accounts_the_system_doesnt_know_are_compared_by_name(service, profiles, polkit):
    """Changing a profile for one keeps it theirs; giving it to another is creating one for them."""
    profiles.save(make(user="carol@corp.example"))
    polkit.allowed = {Right.ALL}
    assert service.save(ROOT, make(user="carol@corp.example", target=Target.wired("eno2")), {}) is True
    with pytest.raises(OnlyTheirOwn):
        service.save(ROOT, make(user="dave@corp.example"), {})
    assert profiles.load("office").user == "carol@corp.example"


def test_two_requests_at_once_cant_both_get_through(service, profiles, polkit):
    both_allowed = threading.Barrier(2)
    polkit.meanwhile = lambda: both_allowed.wait(10)
    results = []

    def save(number):
        try:
            results.append(service.save(ALICE, make(name=f"p{number}", target=Target.wired(f"eno{number}")), {}))
        except InvalidProfile as error:
            results.append([problem.field for problem in error.problems])

    threads = [threading.Thread(target=save, args=(number,)) for number in (1, 2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert sorted(results, key=str) == [True, ["target"]]
    assert len(profiles.names()) == 1


# --- files ---------------------------------------------------------------------------------------------


def test_an_open_file_is_copied_and_its_copy_used(service, profiles, backend, opened):
    file = opened(b"a certificate", "My CA.PEM")
    service.save(ALICE, make(), {"ca_cert": file})
    stored = Path(profiles.load("office").settings["ca_cert"])
    assert stored.parent == Path(utils.FILES_DIR) / "office"
    assert stored.suffix == ".pem"
    assert stored.read_bytes() == b"a certificate"
    assert stat.S_IMODE(stored.stat().st_mode) & 0o707 == 0o600  # the group bits are the ACL's mask now
    if shutil.which("setfacl"):
        assert extra_acl(stored) == ["user:1000:r--", "mask::r--"]  # Alice may read her CA certificate (#90)
    assert backend.profiles[WIRED, Owner.for_user("alice")].ca_cert == stored
    assert list(Path(utils.RUNTIME_DIR).iterdir()) == []


def test_a_file_is_read_from_its_start(service, profiles, opened):
    file = opened(b"a certificate")
    os.lseek(file.fd, 5, os.SEEK_SET)
    service.save(ALICE, make(), {"ca_cert": file})
    assert Path(profiles.load("office").settings["ca_cert"]).read_bytes() == b"a certificate"


def test_the_files_are_there_for_the_check_and_gone_afterwards(service, opened):
    assert service.check(ALICE, make(), {"ca_cert": opened(b"fine")}) == []
    (problem,) = service.check(ALICE, make(), {"ca_cert": opened(b"bad")})
    assert (problem.field, problem.template) == ("ca_cert", "not a CA certificate")
    with pytest.raises(InvalidProfile):
        service.save(ALICE, make(), {"ca_cert": opened(b"bad")})
    assert list(Path(utils.RUNTIME_DIR).iterdir()) == []
    assert not Path(utils.FILES_DIR, "office").exists()


@pytest.mark.parametrize("exists", [True, False])
def test_a_path_instead_of_an_open_file(service, tmp_path, exists):
    """The answer is the same whether the file exists or not, so it can't be used to look around as root."""
    path = tmp_path / "secret"
    if exists:
        path.write_bytes(b"bad")
    (problem,) = service.check(ALICE, make(ca_cert=str(path)), {})
    assert (problem.field, problem.template) == ("ca_cert", "must be a readable file")
    with pytest.raises(InvalidProfile) as caught:
        service.save(ALICE, make(ca_cert=str(path)), {})
    assert caught.value.problems == (problem,)
    assert service.profiles(ALICE) == []


def test_even_an_administrator_cant_give_a_path(service, polkit, tmp_path):
    polkit.allowed = {Right.ALL}
    (tmp_path / "file").write_bytes(b"x")
    with pytest.raises(InvalidProfile):
        service.save(ALICE, make(**OTHERS["machine"], ca_cert=str(tmp_path / "file")), {})


def test_a_path_that_is_already_in_the_stored_profile(service, profiles, opened):
    service.save(ALICE, make(), {"ca_cert": opened()})
    settings = dict(service.read(ALICE, "office").settings)
    assert settings["ca_cert"].startswith(str(utils.FILES_DIR))
    changed = make(**settings | {"identity": "alice2@example.org"})
    assert service.check(ALICE, changed, {}) == []
    assert service.save(ALICE, changed, {}) is True
    assert profiles.load("office").settings["ca_cert"] == settings["ca_cert"]


def test_the_path_of_another_profile_is_refused(service, opened):
    """Alice may not use the machine's key, even though its path looks like one of pardus-connector's."""
    service.save(ALICE, make(), {"ca_cert": opened()})
    path = service.read(ALICE, "office").settings["ca_cert"]
    (problem,) = service.check(ALICE, make(name="home", target=WIFI, ca_cert=path), {})
    assert problem.field == "ca_cert"


def test_a_file_that_is_too_large(service, opened, monkeypatch):
    monkeypatch.setattr(daemon_utils, "FILE_MAX", 2048)
    assert service.check(ALICE, make(), {"ca_cert": opened(b"x" * 2048)}) == []
    (problem,) = service.check(ALICE, make(), {"ca_cert": opened(b"x" * 2049)})
    assert problem.message() == "must be at most 2 KiB"


@pytest.mark.parametrize("kind", ["directory", "pipe", "device"])
def test_a_file_that_isnt_a_regular_one(service, tmp_path, kind):
    if kind == "pipe":
        fd, other = os.pipe()
        os.close(other)
    else:
        fd = os.open(tmp_path if kind == "directory" else "/dev/zero", os.O_RDONLY)
    try:
        (problem,) = service.check(ALICE, make(), {"ca_cert": OpenFile("ca.pem", fd)})
        assert (problem.field, problem.template) == ("ca_cert", "must be a regular file")
    finally:
        os.close(fd)


def test_a_file_that_was_opened_only_for_writing(service, tmp_path):
    fd = os.open(tmp_path / "file", os.O_WRONLY | os.O_CREAT)
    try:
        (problem,) = service.check(ALICE, make(), {"ca_cert": OpenFile("ca.pem", fd)})
        assert problem.template == "must be a readable file"
    finally:
        os.close(fd)


def test_a_file_for_a_setting_that_takes_none(service, opened):
    for name in ("identity", "../../etc/cron.d/x"):
        problems = service.check(ALICE, make(), {name: opened()})
        assert [p.message() for p in problems if p.field == name] == ["doesn't take a file"]


def test_no_file_is_read_for_someone_who_may_not_save(service, monkeypatch, opened):
    monkeypatch.setattr("pardus_connector.daemon.service._read", lambda fd: pytest.fail("read"))
    for action in (service.check, service.save):
        with pytest.raises(AccessDenied):
            action(ALICE, make(user="bob"), {"ca_cert": opened()})


# --- secrets --------------------------------------------------------------------------------------------------


def test_no_secret_in_any_answer_error_or_log(service, profiles, backend, polkit, screen, caplog):
    caplog.set_level(logging.DEBUG)
    answers = [service.save(ALICE, make(password=STORED), {})]
    answers += [service.read(ALICE, "office"), service.read(ALICE, "office").settings, service.profiles(ALICE)]
    answers += [service.status(ALICE, "office"), service.check(ALICE, make(password="", retries="many"), {})]
    backend.fail = True
    screen.log_in(ALICE)
    for profile in (make(password=PASSWORD), make(password=PASSWORD + "\n"), make(password=PASSWORD, extra=PASSWORD)):
        with pytest.raises((AuthenticationFailed, InvalidProfile)) as caught:
            service.save(ALICE, profile, {})
        answers += [caught.value, caught.value.values, getattr(caught.value, "problems", ())]
    text = repr(answers) + " ".join(str(answer) for answer in answers) + caplog.text
    assert "could not save profile" in text
    assert STORED not in text
    assert PASSWORD not in text


def test_settings_of_an_unknown_connector_are_not_shown(service, profiles, polkit):
    """Without the connector, nobody can tell whether a setting is a secret."""
    Path(utils.PROFILE_DIR).mkdir(parents=True, mode=0o700)  # not group-writable, whatever the umask
    path = Path(utils.PROFILE_DIR) / "office.ini"
    path.write_text(f"[profile]\nwired = eno1\nscope = user\nuser = alice\nconnector = gone\n[settings]\npin = {PASSWORD}\n")
    path.chmod(0o600)
    with pytest.raises(InvalidProfile) as caught:
        service.read(ALICE, "office")
    assert [p.field for p in caught.value.problems] == ["connector"]
    assert PASSWORD not in repr(caught.value.problems)


def test_a_stored_secret_need_not_be_given_again(service, backend):
    service.save(ALICE, make(password=STORED), {})
    assert service.check(ALICE, make(password=""), {}) == []
    service.save(ALICE, make(password="", identity="alice2@example.org"), {})
    assert backend.profiles[WIRED, Owner.for_user("alice")].password == STORED


# --- logs, order and trouble --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("action", "verb"), [("save", "save"), ("apply", "apply"), ("delete", "delete")])
def test_every_change_names_the_account_that_asked_for_it(service, profiles, caplog, action, verb):
    profiles.save(make())
    caplog.set_level(logging.INFO, logger="pardus_connector.daemon")
    do(service, action, ALICE, make())
    assert f"alice (user ID 1000): {verb} profile 'office'" in caplog.text


def test_a_refusal_is_logged_too(service, caplog):
    with pytest.raises(AccessDenied):
        service.save(BOB, make(scope=Scope.MACHINE, user=None), {})
    assert "refused bob (user ID 1001): tr.org.pardus.connector.all-profiles" in caplog.text


def test_changes_run_one_at_a_time_and_status_answers_meanwhile(service, profiles, backend):
    profiles.save(make())
    started, go_on, order = threading.Event(), threading.Event(), []
    real_apply = backend.apply

    def slow_apply(target, owner, settings, connect):
        order.append(f"start {target}")
        started.set()
        assert go_on.wait(10)
        order.append(f"end {target}")
        return real_apply(target, owner, settings, connect)

    backend.apply = slow_apply
    first = threading.Thread(target=service.apply, args=(ALICE, "office"))
    second = threading.Thread(target=service.save, args=(BOB, make(name="bobs", target=WIFI, user="bob"), {}))
    first.start()
    assert started.wait(10)
    second.start()
    assert service.status(BOB, "office").state is State.DISCONNECTED
    assert [info.name for info in service.profiles(BOB)] == ["office"]
    assert service.check(ALICE, make(), {}) == []
    go_on.set()
    first.join(10)
    second.join(10)
    assert order == ["start wired:eno1", "end wired:eno1", "start wifi:Corp", "end wifi:Corp"]


def test_a_password_prompt_holds_nobody_else_up(service, profiles, polkit):
    asked, answered = threading.Event(), threading.Event()

    def meanwhile():
        if polkit.asked[-1] is Right.ALL:
            asked.set()
            assert answered.wait(10)

    polkit.meanwhile = meanwhile
    machine = make(name="machine", scope=Scope.MACHINE, user=None)
    waiting = threading.Thread(target=lambda: pytest.raises(AccessDenied, service.save, BOB, machine, {}))
    waiting.start()
    assert asked.wait(10)
    assert service.save(ALICE, make(), {}) is True
    answered.set()
    waiting.join(10)


def test_the_list_survives_a_network_manager_that_isnt_running(service, profiles, backend):
    profiles.save(make())

    def status(target, owner):
        raise CommandFailed(command="nmcli", status=8, output="NetworkManager is not running.")

    backend.status = status
    (info,) = service.profiles(ALICE)
    assert (info.name, info.status) == ("office", None)


def test_a_stopping_daemon_starts_no_more_changes(service, profiles, monkeypatch):
    monkeypatch.setattr(daemon_utils, "STOP_TIMEOUT", 0.01)
    assert service.close() is True
    late = threading.Thread(target=service.save, args=(ALICE, make(), {}), daemon=True)
    late.start()
    late.join(0.2)
    assert late.is_alive()
    assert profiles.names() == []
    assert service.close() is False


def test_connectors_are_listed_by_name(service):
    assert service.connectors(BOB) == [Dummy, MachineOnly, NoAuth]


def test_a_client_cant_forge_a_log_line():
    record = logging.LogRecord("pardus-connector.x", logging.WARNING, "", 0, "refused %s", ("a\n<3>pardus-connector: ş\x1b[1m",), None)
    assert JournalFormatter().format(record) == "<4>pardus-connector.x: refused a\\n<3>pardus-connector: ş\\x1b[1m"


def test_every_line_of_a_traceback_has_its_priority():
    try:
        raise RuntimeError("x")
    except RuntimeError as error:
        info = (type(error), error, error.__traceback__)
    lines = JournalFormatter().format(logging.LogRecord("pardus-connector.x", logging.ERROR, "", 0, "failed", (), info)).split("\n")
    assert len(lines) > 3
    assert all(line.startswith("<3>") for line in lines)


def test_unknown_accounts(monkeypatch):
    assert access.user_id("nobody-knows-me") is None
    assert access.account_name(4242) is None
    assert str(Caller(4242)) == "? (user ID 4242)"


def test_the_daemon_module_is_packaged():
    """setuptools finds packages by their __init__.py."""
    root = Path(__file__).parents[1]
    assert (root / "src/pardus_connector/daemon/__init__.py").is_file()
    assert tomllib.loads((root / "pyproject.toml").read_text())["tool"]["setuptools"]["packages"]["find"]["where"] == ["src"]


def test_files_that_a_crashed_daemon_left_behind_are_deleted(service):
    left = utils.RUNTIME_DIR / "files-abc123"
    left.mkdir(parents=True)
    (left / "private_key.pem").write_text("key")
    (utils.RUNTIME_DIR / daemon_utils.FAILED_LOGINS).write_text("[]")
    service.clean_up()
    assert [path.name for path in utils.RUNTIME_DIR.iterdir()] == [daemon_utils.FAILED_LOGINS]


# --- what both the GUI and the TUI need (#117) ------------------------------------------------------------


def test_everyone_sees_the_networks_to_choose_from(service, backend, polkit):
    backend.around = [Network(WIRED, available=False), Network(WIFI, available=True, is_8021x=True)]
    polkit.allowed = set()
    assert service.networks(BOB) == backend.around
    assert polkit.asked == []


def test_a_slow_scan_holds_up_no_change(service, backend, monkeypatch):
    scanning, found = threading.Event(), threading.Event()

    def networks():
        scanning.set()
        assert found.wait(10)
        return []

    monkeypatch.setattr(backend, "networks", networks)
    thread = threading.Thread(target=service.networks, args=(BOB,))
    thread.start()
    assert scanning.wait(10)
    assert service.save(ALICE, make(), {}) is True
    found.set()
    thread.join()


def test_the_front_ends_are_told_of_every_change(service, news):
    def count(work, *arguments):
        news.clear()
        work(*arguments)
        return len(news)

    assert count(service.save, ALICE, make(), {}) == 1
    assert count(service.save, ALICE, make(), {}) == 0  # nothing to change
    assert count(service.save, ALICE, make(identity="alice2@example.org"), {}) == 1
    assert count(service.apply, ALICE, "office") == 0
    assert count(service.profiles, ALICE) == count(service.status, ALICE, "office") == count(service.read, ALICE, "office") == 0
    assert count(service.delete, ALICE, "office") == 1


def test_the_front_ends_are_told_of_a_new_profile_whose_login_failed(service, profiles, backend, screen, news):
    screen.log_in(ALICE)
    backend.fail = True
    with pytest.raises(AuthenticationFailed):
        service.save(ALICE, make(), {})
    assert profiles.names() == ["office"]  # it stays stored
    assert news


def test_the_front_ends_arent_told_of_what_was_refused(service, polkit, news):
    polkit.allowed = set()
    with pytest.raises(AccessDenied):
        service.save(ALICE, make(), {})
    assert news == []


# --- what an administrator set (#128) --------------------------------------------------------------------------


@pytest.fixture
def write_settings():
    def write(text, mode=0o644):
        utils.SETTINGS_FILE.parent.mkdir(mode=0o755, exist_ok=True)
        utils.SETTINGS_FILE.write_text(text)
        utils.SETTINGS_FILE.chmod(mode)

    return write


LOCKED = "[defaults]\nidentity = pc\n[locked]\nsettings = identity, check_server\n"
DIFFERS = [("identity", True), ("check_server", True)]


def found(problems):
    return [(problem.field, problem.locked) for problem in problems]


def test_everyone_sees_the_defaults(service, polkit, write_settings):
    write_settings(LOCKED)
    polkit.allowed = set()
    defaults = service.defaults(BOB, "dummy", WIRED.kind)
    assert (defaults.values, defaults.locked) == ({"identity": "pc", "check_server": True}, {"identity", "check_server"})
    assert polkit.asked == []


@pytest.mark.parametrize("caller", [ALICE, ROOT], ids=["the user", "an administrator"])
def test_a_lock_counts_for_everyone(service, profiles, backend, polkit, write_settings, caller):
    polkit.allowed = {Right.OWN, Right.ALL}
    write_settings(LOCKED)
    whose = {} if caller is ALICE else {"scope": Scope.MACHINE, "user": None}
    assert found(service.check(caller, make(**whose), {})) == DIFFERS
    with pytest.raises(InvalidProfile) as caught:
        service.save(caller, make(**whose), {})
    assert found(caught.value.problems) == DIFFERS
    assert profiles.names() == [] and backend.profiles == {}
    assert service.save(caller, make(**whose, identity="pc", check_server=True), {}) is True


def test_a_stored_profile_that_differs_keeps_working(service, profiles, backend, write_settings):
    """A lock never takes a PC off the network (Q104)."""
    profiles.save(make())
    write_settings(LOCKED)
    assert service.apply(ALICE, "office") is False
    backend.profiles.clear()  # as after somebody deleted the connection
    profiles.save(make())
    assert service.apply(ALICE, "office") is False
    assert found(service.check(ALICE, service.read(ALICE, "office"), {})) == DIFFERS  # and it can be told
    with pytest.raises(InvalidProfile):
        service.save(ALICE, make(retries=3), {})  # but whoever changes it takes the locked values
    assert service.save(ALICE, make(retries=3, identity="pc", check_server=True), {}) is True
    assert service.delete(ALICE, "office") is True


def test_a_real_problem_comes_before_the_lock(service, write_settings):
    write_settings("[defaults]\nretries = 3\n[locked]\nsettings = retries\n")
    assert found(service.check(ALICE, make(retries="many"), {})) == [("retries", False)]


@pytest.mark.parametrize(("text", "mode"), [("[locked\n", 0o644), (LOCKED, 0o666)], ids=["damaged", "others could change it"])
def test_without_a_usable_file_stored_profiles_work_and_nothing_changes(service, profiles, write_settings, text, mode):
    profiles.save(make())
    write_settings(text, mode)
    assert service.apply(ALICE, "office") is False
    assert found(service.check(ALICE, make(), {})) == [(str(utils.SETTINGS_FILE), False)]
    with pytest.raises(InvalidProfile):
        service.save(ALICE, make(retries=3), {})
    assert "retries" not in profiles.load("office").settings
    write_settings("")
    assert service.save(ALICE, make(retries=3), {}) is True


def test_a_new_default_changes_no_stored_profile(service, profiles, write_settings):
    write_settings("[defaults]\nidentity = pc\n")
    service.save(ALICE, make(identity="pc"), {})
    write_settings("[defaults]\nidentity = pc2\n")
    assert service.defaults(ALICE, "dummy", WIRED.kind).values == {"identity": "pc2"}
    assert service.apply(ALICE, "office") is False
    assert profiles.load("office").settings["identity"] == "pc"


def test_what_only_stops_saving_leaves_a_stored_profile_alone(service, profiles, monkeypatch):
    """Such as an IP address for the CA's host, which the daemon took until #128."""
    profiles.save(make())
    monkeypatch.setattr(Dummy, "save_problems", lambda self, settings: [Problem("identity", "must be a name")])
    assert service.apply(ALICE, "office") is False
    assert found(service.check(ALICE, make(), {})) == [("identity", False)]
    with pytest.raises(InvalidProfile):
        service.save(ALICE, make(retries=3), {})
