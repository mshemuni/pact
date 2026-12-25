"""Tests for how a failed login is noticed (Q58), with the signals NetworkManager 1.52 sent on Pardus 25."""

from types import SimpleNamespace

import pytest

from pardus_connector.backends import logins as logins_module
from pardus_connector.backends import utils
from pardus_connector.backends.logins import Logins, LoginWatcher

NM = "org.freedesktop.NetworkManager"
DEVICE = f"{NM}.Device"
ACTIVE = f"{NM}.Connection.Active"
ENO1 = "/org/freedesktop/NetworkManager/Devices/2"
OURS = "4b215f7f-5041-561c-9faf-f2c0b004f83f"
DEFAULT = "c06cdc02-49c1-3f48-86cc-6eca72bd5310"  # Pardus's own cable profile

REFUSED = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
NO_ANSWER = "eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed\n"
WRONG_SERVER = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-TLS-CERT-ERROR reason=10 depth=0 subject='/CN=radius.example.org' err='Domain mismatch'
eno1: CTRL-EVENT-EAP-FAILURE EAP authentication failed
"""
# What wpa_supplicant 2.10 logged on Pardus 25 when a RADIUS policy refused the certificate after the TLS handshake (#73).
# It says nothing about the refusal. After a minute, the switch asks again.
HANDSHAKE = """\
eno1: CTRL-EVENT-EAP-STARTED EAP authentication started
eno1: CTRL-EVENT-EAP-PROPOSED-METHOD vendor=0 method=13
eno1: CTRL-EVENT-EAP-METHOD EAP vendor 0 method 13 (TLS) selected
eno1: CTRL-EVENT-EAP-PEER-CERT depth=1 subject='/CN=Example Issuing CA' hash=6cc03cfb955901d8
eno1: CTRL-EVENT-EAP-PEER-CERT depth=0 subject='' hash=291bd089e23859ff
eno1: CTRL-EVENT-EAP-PEER-ALT depth=0 DNS:radius.example.org
"""
REFUSED_BY_POLICY = "eno1: Associated with 01:80:c2:00:00:03\n" + HANDSHAKE + HANDSHAKE
ACCEPTED = HANDSHAKE + "eno1: CTRL-EVENT-EAP-SUCCESS EAP authentication completed successfully\n"
ASKED_AGAIN = "eno1: CTRL-EVENT-EAP-STARTED EAP authentication started\n"
# The RADIUS server is down: the switch only asks who is there, again and again.
SERVER_DOWN = "eno1: Associated with 01:80:c2:00:00:03\n" + ASKED_AGAIN * 4


class NetworkManager:
    """Sends a watcher what NetworkManager sends."""

    def __init__(self, watcher, clock):
        self.watcher, self.clock, self.number = watcher, clock, 0
        watcher.added(ENO1, {DEVICE: {"Interface": "eno1"}})

    def active(self, uid):
        self.number += 1
        path = f"/org/freedesktop/NetworkManager/ActiveConnection/{self.number}"
        self.watcher.added(path, {ACTIVE: {"Id": "x", "Uuid": uid, "State": 1}})
        return path

    def connect(self, uid):
        """Start connecting, as far as 802.1X."""
        self.watcher.properties_changed(ENO1, DEVICE, {"ActiveConnection": self.active(uid)})
        for new, old in ((40, 30), (50, 40), (60, 50), (40, 60), (50, 40)):
            self.watcher.state_changed(ENO1, new, old, 0)

    def succeed(self):
        for new, old in ((70, 50), (80, 70), (90, 80), (100, 90)):
            self.watcher.state_changed(ENO1, new, old, 0)

    def fail(self, seconds=75, reason=7):
        self.clock.now += seconds
        self.watcher.state_changed(ENO1, 60, 50, 0)
        self.watcher.state_changed(ENO1, 120, 60, reason)
        self.watcher.removed(f"/org/freedesktop/NetworkManager/ActiveConnection/{self.number}", [ACTIVE])
        self.watcher.properties_changed(ENO1, DEVICE, {"ActiveConnection": "/"})
        self.watcher.state_changed(ENO1, 30, 120, 0)  # at once, and without the reason (#29)


@pytest.fixture
def clock(monkeypatch):
    clock = SimpleNamespace(now=1797834000.0)
    monkeypatch.setattr(logins_module, "time", SimpleNamespace(time=lambda: clock.now, monotonic=lambda: clock.now))
    return clock


@pytest.fixture
def logins():
    return Logins()


@pytest.fixture
def journal():
    return SimpleNamespace(text="", since=None, until=None)


@pytest.fixture
def watcher(logins, clock, journal):
    def read(since, until):
        journal.since, journal.until = since, until
        return journal.text

    return LoginWatcher(logins, supplicant_log=read, in_background=lambda work: work())


@pytest.fixture
def nm(watcher, clock):
    return NetworkManager(watcher, clock)


def test_no_answer(nm, logins, journal, clock):
    started = clock.now
    journal.text = NO_ANSWER
    nm.connect(OURS)
    assert logins.failure(OURS) is None
    nm.fail()
    assert logins.failure(OURS) == f"no answer within {utils.AUTH_TIMEOUT} seconds"
    assert (journal.since, journal.until) == (started, started + 75)  # only this login's messages count


def test_a_timer_that_ends_slightly_early_is_no_answer_too(nm, logins):
    nm.connect(OURS)
    nm.fail(seconds=74.8)
    assert logins.failure(OURS) == f"no answer within {utils.AUTH_TIMEOUT} seconds"


@pytest.mark.parametrize(
    ("text", "reason", "refused"),
    [
        (REFUSED, "the login was refused", True),
        (WRONG_SERVER, "the server's certificate was not accepted (Domain mismatch)", False),  # not of this machine
        (REFUSED.replace("eno1", "eno2"), f"no answer within {utils.AUTH_TIMEOUT} seconds", False),  # another cable's
        (REFUSED_BY_POLICY, utils.NO_SUCCESS, True),
        (REFUSED_BY_POLICY + ASKED_AGAIN, utils.NO_SUCCESS, True),
        (REFUSED_BY_POLICY.replace("eno1", "eno2"), f"no answer within {utils.AUTH_TIMEOUT} seconds", False),
        (SERVER_DOWN, f"no answer within {utils.AUTH_TIMEOUT} seconds", False),
        (ACCEPTED + ASKED_AGAIN, f"no answer within {utils.AUTH_TIMEOUT} seconds", False),  # it worked, and then nobody answered
        (ACCEPTED + HANDSHAKE, utils.NO_SUCCESS, True),  # it worked, until the switch asked again
        (HANDSHAKE + ACCEPTED, f"no answer within {utils.AUTH_TIMEOUT} seconds", False),  # the switch started anew halfway
        # The server's name is only checked after its certificate is announced. No failure came of it here.
        (HANDSHAKE + WRONG_SERVER.splitlines()[1], f"no answer within {utils.AUTH_TIMEOUT} seconds", False),
    ],
)
def test_a_refusal(nm, logins, journal, text, reason, refused):
    journal.text = text
    nm.connect(OURS)
    nm.fail()
    assert logins.failure(OURS) == reason
    assert logins.refused(OURS) is refused


def test_a_refusal_wakes_the_daemon_again_once_it_is_known(logins, clock, journal):
    woken = []
    watcher = LoginWatcher(logins, supplicant_log=lambda since, until: journal.text, in_background=lambda work: work(),
                           changed=lambda: woken.append(logins.refused(OURS)))  # fmt: skip
    nm = NetworkManager(watcher, clock)
    journal.text = REFUSED
    nm.connect(OURS)
    woken.clear()
    nm.fail()
    assert True in woken  # after the reason was read from the journal (#73)


def test_a_wrong_stored_secret_fails_at_once(nm, logins):
    nm.connect(OURS)
    nm.fail(seconds=0.3)
    assert logins.failure(OURS) == "Secrets were required, but not provided"


def test_the_supplicants_own_failures(nm, logins):
    nm.connect(OURS)
    nm.fail(reason=11)
    assert logins.failure(OURS) == "802.1X supplicant took too long to authenticate"


def test_a_login_that_works_clears_the_failure(nm, logins):
    nm.connect(OURS)
    nm.fail()
    nm.connect(OURS)
    assert logins.failure(OURS) is not None  # not yet
    nm.watcher.state_changed(ENO1, 70, 50, 0)  # 802.1X is done; only the address is missing
    assert logins.failure(OURS) is None


def test_the_profile_that_takes_over_doesnt_clear_it(nm, logins):
    """Pardus's default cable profile connects by itself after a failure (#29)."""
    nm.connect(OURS)
    nm.fail()
    nm.connect(DEFAULT)
    nm.succeed()
    assert logins.failure(OURS) is not None
    assert logins.failure(DEFAULT) is None


@pytest.mark.parametrize("reason", [40, 39, 5])  # the cable was pulled, the user disconnected, no address
def test_other_ends_of_a_connection_are_no_failed_login(nm, logins, reason):
    nm.connect(OURS)
    nm.watcher.state_changed(ENO1, 20 if reason == 40 else 120, 50, reason)
    assert logins.failure(OURS) is None


def test_a_failure_long_after_the_login_worked(nm, logins, journal):
    """The switch asks again after an hour, and the password has expired."""
    nm.connect(OURS)
    nm.succeed()
    nm.clock.now += 3600
    journal.text = REFUSED
    nm.watcher.state_changed(ENO1, 60, 100, 8)
    nm.watcher.state_changed(ENO1, 120, 60, 7)
    assert logins.failure(OURS) == "the login was refused"


def test_a_login_that_was_already_running_when_the_daemon_started(watcher, logins, journal, clock):
    active = "/org/freedesktop/NetworkManager/ActiveConnection/1"
    watcher.snapshot({
        ENO1: {DEVICE: {"Interface": "eno1", "ActiveConnection": active}},
        active: {ACTIVE: {"Uuid": OURS}},
    })  # fmt: skip
    journal.text = REFUSED
    watcher.state_changed(ENO1, 120, 60, 7)
    assert logins.failure(OURS) == "the login was refused"
    assert journal.since == clock.now - utils.AUTH_TIMEOUT


def test_a_new_network_manager_forgets_the_old_objects_but_not_the_results(nm, logins):
    nm.connect(OURS)
    nm.fail()
    nm.connect(DEFAULT)
    nm.watcher.reset()
    nm.watcher.state_changed(ENO1, 120, 60, 7)
    assert logins.failure(OURS) is not None
    assert logins.failure(DEFAULT) is None


def test_a_reason_that_comes_late_doesnt_replace_a_newer_result(logins, clock):
    """Reading the journal takes a moment. A login may work meanwhile."""
    later = []
    watcher = LoginWatcher(logins, supplicant_log=lambda since, until: REFUSED, in_background=later.append)
    nm = NetworkManager(watcher, clock)
    nm.connect(OURS)
    nm.fail()
    assert logins.failure(OURS) == ""  # failed, but why isn't known yet
    nm.connect(OURS)
    nm.succeed()
    for work in later:
        work()
    assert logins.failure(OURS) is None


def test_a_failure_is_logged_without_any_secret(nm, journal, caplog):
    journal.text = REFUSED
    nm.connect(OURS)
    nm.fail()
    assert f"802.1X on eno1 with profile {OURS} failed: the login was refused" in caplog.text


def test_unknown_objects_are_ignored(watcher, logins):
    watcher.state_changed("/unknown", 120, 60, 7)
    watcher.properties_changed(ENO1, DEVICE, {"ActiveConnection": "/unknown"})
    watcher.state_changed(ENO1, 120, 60, 7)
    watcher.removed("/unknown", [DEVICE, ACTIVE])
    watcher.properties_changed("/x", ACTIVE, {"Uuid": ""})
    assert logins.failure("") is None


def test_whoever_waits_for_a_change_is_told(logins, clock):
    """Only when a device comes to rest, looks for networks, or NetworkManager starts (#41)."""
    changes = []
    watcher = LoginWatcher(logins, supplicant_log=lambda since, until: "", in_background=lambda work: work(), changed=lambda: changes.append(1))
    nm = NetworkManager(watcher, clock)
    nm.connect(OURS)
    assert changes == []
    nm.succeed()
    assert len(changes) == 1
    watcher.state_changed(ENO1, 20, 100, 40)  # the cable is pulled, also from a connection that isn't followed
    watcher.properties_changed("/x", f"{DEVICE}.Wireless", {"LastScan": 5})
    watcher.properties_changed("/x", f"{DEVICE}.Wireless", {"Bitrate": 5})
    watcher.snapshot({})
    assert len(changes) == 4


def test_a_users_shorter_timeout_is_no_answer_too(nm, logins):
    nm.connect(OURS)
    nm.fail(seconds=45)
    assert logins.failure(OURS) == "no answer within 45 seconds"


def test_a_refusal_that_networkmanager_doesnt_notice(nm, logins):
    """The switch asks a connected PC to log in again (#108)."""
    woken = []
    nm.watcher._changed = lambda: woken.append(True)
    nm.connect(OURS)
    nm.succeed()
    woken.clear()
    nm.watcher.login_ended("wlan0", refused=True)  # another device
    assert not logins.refused_again(OURS) and woken == []
    nm.watcher.login_ended("eno1", refused=True)
    assert logins.refused_again(OURS) and woken == [True]
    assert logins.failure(OURS) is None  # NetworkManager still says "connected"
    nm.watcher.login_ended("eno1", refused=False)
    assert not logins.refused_again(OURS)


def test_a_new_connection_ends_such_a_refusal(nm, logins):
    nm.connect(OURS)
    nm.watcher.login_ended("eno1", refused=True)
    nm.succeed()
    assert not logins.refused_again(OURS)


# --- news for the front ends (#117) ---------------------------------------------------------------------------


@pytest.fixture
def news():
    """How often a front end is told that a status may be another one."""
    return []


@pytest.fixture
def told(news, clock, journal):
    note = lambda: news.append(1)  # noqa: E731
    logins = Logins(note)
    watcher = LoginWatcher(logins, supplicant_log=lambda *_: journal.text, in_background=lambda work: work(), status_changed=note)
    nm = NetworkManager(watcher, clock)
    news.clear()

    def count(work, *arguments):
        news.clear()
        work(*arguments)
        return len(news)

    return SimpleNamespace(watcher=watcher, logins=logins, nm=nm, count=count)


def test_every_step_of_a_login_is_news(told, journal):
    journal.text = REFUSED
    assert told.count(told.nm.connect, OURS) >= 1
    assert told.count(told.nm.fail) >= 1
    assert told.count(told.nm.connect, OURS) >= 1
    assert told.count(told.nm.succeed) >= 1
    assert told.count(told.watcher.state_changed, ENO1, 20, 100, 40) == 1  # the cable is out


def test_the_reason_is_news_when_it_is_known(clock, journal, news):
    """Reading the journal takes a moment. Whoever asked before has a status without the reason."""
    waiting, logins, journal.text = [], Logins(lambda: news.append(logins.failure(OURS))), REFUSED
    nm = NetworkManager(LoginWatcher(logins, lambda *_: journal.text, waiting.append), clock)
    nm.connect(OURS)
    nm.fail()
    assert news == [""]
    waiting.pop()()
    assert news == ["", "the login was refused"]


def test_a_result_is_news_only_once(told):
    assert told.count(told.logins.failed, OURS, "refused", True) == 1
    assert [told.count(told.logins.worked, OURS) for _ in range(2)] == [1, 0]
    assert [told.count(told.logins.asked_again, OURS, True) for _ in range(2)] == [1, 0]
    assert [told.count(told.logins.asked_again, OURS, False) for _ in range(2)] == [1, 0]
    told.logins.asked_again(OURS, True)
    assert [told.count(told.logins.forget, OURS) for _ in range(2)] == [1, 0]


def test_connections_devices_and_networkmanager_itself(told):
    path, connection = "/org/freedesktop/NetworkManager/Settings/9", f"{NM}.Settings.Connection"
    assert told.count(told.watcher.added, path, {connection: {}}) == 1
    assert told.count(told.watcher.removed, path, [connection]) == 1
    assert told.count(told.watcher.removed, ENO1, [DEVICE]) == 1  # such as a USB adapter
    assert told.count(told.watcher.reset) == 1
    assert told.count(told.watcher.snapshot, {}) == 1


def test_what_is_no_news(told):
    veth = "/org/freedesktop/NetworkManager/Devices/9"  # Docker makes one for each container
    assert told.count(told.watcher.added, veth, {DEVICE: {"Interface": "vethf3a1"}}) == 0
    assert told.count(told.watcher.state_changed, veth, 10, 0, 0) == 0
    assert told.count(told.watcher.properties_changed, ENO1, f"{DEVICE}.Wireless", {"LastScan": 5}) == 0
    assert told.count(told.watcher.properties_changed, ENO1, DEVICE, {"Mtu": 1500}) == 0
