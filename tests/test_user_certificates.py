"""Certificates for the people who log in to the PC (#116): the daemon with the real program, and a fake domain."""

import dataclasses
import logging
import os
import shutil
import stat
import threading
from datetime import datetime
from pathlib import Path

import pytest
from conftest import PEM
from cryptography import x509
from fake_domain import CA_HOST, CA_NAME, CONTROLLER, REALM, TEMPLATE, FakeDomain, Session, run_program
from test_domain_login import FIRST, ROOT, SECOND, Daemon, accounts, profile_for  # noqa: F401
from test_switching import ALICE, ANYONE, CABLE, MACHINE, REFUSED, SILENT, UIDS, WIFI, make, system  # noqa: F401

from pardus_connector import utils
from pardus_connector.backends import State
from pardus_connector.certificate_store import CertificateStore
from pardus_connector.connectors.domain_login import DomainLoginSSO
from pardus_connector.daemon import user_certificates
from pardus_connector.daemon import utils as daemon_utils
from pardus_connector.daemon.access import Caller
from pardus_connector.daemon.service import OpenFile
from pardus_connector.enrollment.adcs import Exchange
from pardus_connector.enrollment.user import people, stores
from pardus_connector.enrollment.utils import Outcome, Trouble
from pardus_connector.errors import (
    CertificateOutcomeUnknown,
    CertificateRejected,
    CertificateRequestRefused,
    CertificateRequestWaiting,
    CommandFailed,
    EnrollmentFailed,
    InvalidProfile,
    NoCertificateRequest,
    NoLogin,
    NoPrincipalName,
    NoTicket,
    NoUserCertificate,
    TicketOfAnother,
)

NAME = "wired-users"  # the profile for any user on the cable


class Pc(Daemon):
    """A PC in the domain: the daemon, and each user's own systemd, which starts the program."""

    def __init__(self, domain):
        self.domain = domain
        self.clock = 1000.0  # time.monotonic()
        self.runs = []  # how the program's requests ended, each time it was started
        super().__init__()

    def add_with_ca(self, owner=ANYONE, target=CABLE, credentials="certificate", **settings):
        ca = {"ca_host": CA_HOST, "ca_name": CA_NAME, "template": TEMPLATE, "controller": CONTROLLER}
        profile = profile_for(owner, target, credentials=credentials, **(ca | settings))
        with open(self.domain.ca.file, "rb") as issuer:
            files = {"issuer": OpenFile("issuer.pem", issuer.fileno())}
            self.service.save(Caller(UIDS[owner.user]) if owner.user else ROOT, profile, files)
        return profile

    def file(self, user):
        return utils.USER_TASKS_DIR / str(UIDS[user])

    def is_told(self, user):
        """Whether the daemon has changed the user's file since the last time, which starts their program."""
        file = self.file(user)
        if not file.exists() or not file.stat().st_mtime_ns:
            return False
        os.utime(file, ns=(0, 0))
        return True

    def session(self, user, ticket=...):
        """What happens in a user's session until nothing changes any more. Return the connection in use."""
        while self.is_told(user):
            ticket = f"{user}@{REALM}" if ticket is ... else ticket
            self.runs.append(run_program(self.service, UIDS[user], self.domain, ticket))
            self.settle()
        return self.backend.in_use.get(CABLE)

    def login(self, user, password=FIRST, ticket=...):
        """Log in at the screen, and let the program do its work."""
        self.log_in(user, password)
        return self.session(user, ticket)

    def later(self, seconds):
        self.clock += seconds
        return self.settle()

    def used(self, owner=ANYONE, target=CABLE):
        """Whose certificate the connection has, as the directory it is in, or ``None``."""
        eap = self.backend.profiles.get((target, owner))
        return (eap.person, eap.identity, eap.client_cert.parent.name) if eap is not None and eap.client_cert else None

    def info(self, user="alice", caller=ROOT):
        found = [info for info in self.service.certificates(caller) if info.user == user]
        assert len(found) <= 1
        return found[0] if found else None

    def problem(self, user="alice"):
        info = self.info(user)
        return info.problem.template if info is not None and info.problem is not None else None


@pytest.fixture
def domain(ca):
    return FakeDomain(ca)


@pytest.fixture
def pc(domain, monkeypatch):
    pc = Pc(domain)
    monkeypatch.setattr(user_certificates.time, "monotonic", lambda: pc.clock)
    pc.service.save(ROOT, make(CABLE, MACHINE), {})
    return pc


# --- the three ways -------------------------------------------------------------------------------------------


def test_the_first_certificate(pc, domain):
    """Until it is there, the machine's connection stays in use. The next login uses it at once."""
    pc.add_with_ca()
    assert pc.log_in("alice") == MACHINE
    status = pc.service.status(ROOT, NAME)
    assert (status.state, status.reason) == (State.DISCONNECTED, NoUserCertificate.template)
    assert pc.session("alice") == ANYONE and pc.runs == [[Outcome.ISSUED]]
    person, identity, directory = pc.used()
    assert (person, identity) == ("alice", "alice@example.org")
    assert not pc.file("alice").exists()  # there is nothing more to ask

    assert pc.log_out("alice") == MACHINE
    assert pc.used() is None and pc.info().expires  # Q93: it stays, but nothing uses it
    assert pc.log_in("alice") == ANYONE and pc.used()[2] == directory
    assert not pc.is_told("alice") and len(domain.asked) == 1


def test_no_password_is_kept_for_certificates_only(pc):
    pc.add_with_ca()
    assert pc.password("alice") is False
    pc.logind.log_in("alice")
    assert pc.settle() == MACHINE and pc.stored() is None
    assert pc.session("alice") == ANYONE
    assert not pc.backend.profiles[CABLE, ANYONE].password


def test_auto_uses_the_password_first_and_the_certificate_from_the_next_login_on(pc, domain):
    pc.add_with_ca(credentials="auto")
    assert pc.log_in("alice") == ANYONE and pc.stored() == ("alice", "alice@example.org", FIRST)
    assert domain.asked == []
    assert pc.session("alice") == ANYONE and pc.runs == [[Outcome.ISSUED]]
    assert pc.stored()[2] == FIRST and pc.backend.logins == []  # a connection that works isn't interrupted
    pc.password("alice")  # an unlock
    assert pc.settle() == ANYONE and pc.stored()[2] == FIRST and pc.backend.logins == []

    pc.log_out("alice")
    assert pc.log_in("alice") == ANYONE and pc.used()[:2] == ("alice", "alice@example.org")
    assert not pc.backend.profiles[CABLE, ANYONE].password


def test_auto_while_the_ca_cant_be_reached(pc, domain):
    pc.add_with_ca(credentials="auto")
    domain.away = True
    assert pc.login("alice") == ANYONE and pc.stored()[2] == FIRST
    assert pc.runs == [[Trouble.UNREACHABLE]] and pc.problem() == EnrollmentFailed.template
    pc.log_out("alice")
    domain.away = False
    assert pc.login("alice") == ANYONE and pc.stored()[2] == FIRST and pc.used() is None
    assert pc.runs[-1] == [Outcome.ISSUED] and pc.info().problem is None
    pc.log_out("alice")
    assert pc.login("alice") == ANYONE and pc.used() is not None


@pytest.mark.parametrize("credentials", ["password", "auto"])
def test_where_there_is_nothing_to_request(pc, domain, credentials):
    """``password`` never requests one, also with a CA. Without a CA, ``auto`` is the same."""
    pc.add_with_ca(credentials="password") if credentials == "password" else pc.add(credentials="auto")
    assert pc.login("alice") == ANYONE and pc.stored()[2] == FIRST
    assert not pc.file("alice").exists() and pc.service.certificates(ROOT) == []
    assert pc.service.certificate_tasks(Caller(UIDS["alice"])) == []


def test_auto_waits_for_a_login_too(pc):
    pc.add_with_ca(credentials="auto")
    pc.settle()
    assert pc.service.status(ROOT, NAME).reason == NoLogin.template


# --- people -------------------------------------------------------------------------------------------------------


def test_a_principal_name_that_differs_from_the_account(pc):
    pc.add_with_ca()
    assert pc.login("bob") == ANYONE and pc.used()[:2] == ("bob", "robert.brown@example.org")


def test_two_people_in_turn(pc, domain):
    pc.add_with_ca()
    pc.login("alice")
    alices = pc.used()
    pc.log_out("alice")
    assert pc.login("bob") == ANYONE and pc.used()[0] == "bob"
    pc.log_out("bob")
    assert pc.log_in("alice") == ANYONE and pc.used() == alices
    assert [ticket for ticket, _ in domain.asked] == [f"alice@{REALM}", f"bob@{REALM}"]
    assert len({info.source for info in pc.service.certificates(ROOT)}) == 1


def test_nobody_uses_the_certificate_of_somebody_else(pc):
    """alice stays logged in while bob is at the screen."""
    pc.add_with_ca()
    pc.login("alice")
    pc.domain.away = True
    assert pc.log_in("bob") == MACHINE
    assert pc.session("bob") == MACHINE and pc.used()[0] == "alice"
    pc.logind.go_back_to("alice")
    assert pc.settle() == ANYONE and pc.used()[0] == "alice"


def test_the_pcs_own_accounts_get_none(pc):
    pc.add_with_ca()
    assert pc.login("dave") == MACHINE
    assert not utils.USER_TASKS_DIR.exists() or list(utils.USER_TASKS_DIR.iterdir()) == []
    assert pc.service.certificate_tasks(Caller(UIDS["dave"])) == pc.service.certificates(ROOT) == []


def test_profiles_with_the_same_ca_share_a_certificate(pc, domain):
    pc.add_with_ca()
    pc.add_with_ca(target=WIFI, renew_at=50)
    assert pc.login("alice") == ANYONE and pc.backend.in_use[WIFI] == ANYONE
    assert pc.used() == pc.used(target=WIFI) and len(domain.asked) == 1
    assert pc.info().profiles == ("wifi-users", NAME) or pc.info().profiles == (NAME, "wifi-users")


def test_profiles_with_different_templates_dont(pc, domain):
    pc.add_with_ca()
    pc.add_with_ca(target=WIFI, template="UserWifi")
    pc.login("alice")
    assert pc.used()[2] != pc.used(target=WIFI)[2]
    assert [task["template"] for _, task in domain.asked] in ([TEMPLATE, "UserWifi"], ["UserWifi", TEMPLATE])


# --- what goes wrong before the CA is asked --------------------------------------------------------------------------


def test_without_a_ticket(pc, domain):
    """Right after the login, their systemd may only not have heard of it yet. So that isn't noted at first."""
    pc.add_with_ca()
    assert pc.login("alice", ticket=None) == MACHINE and pc.runs == [[Trouble.NO_TICKET]]
    for count, pause in enumerate(daemon_utils.ASK_AGAIN[: daemon_utils.EARLY_TRIES], start=1):
        assert len(pc.runs) == count and pc.problem() is None
        pc.later(pause)
        pc.session("alice", ticket=None)
    assert pc.runs == [[Trouble.NO_TICKET]] * 3 and pc.problem() == NoTicket.template
    assert domain.asked == []


def test_their_systemd_misses_the_first_start(pc):
    """It may not watch the file yet, as seen with LightDM. The next one comes soon."""
    pc.add_with_ca()
    pc.log_in("alice")
    assert pc.is_told("alice")  # and nothing happens
    assert pc.settle() == MACHINE and not pc.is_told("alice")
    pc.later(daemon_utils.ASK_AGAIN[0])
    assert pc.session("alice") == ANYONE and daemon_utils.ASK_AGAIN[0] <= 5


def test_with_the_ticket_of_somebody_else(pc, domain):
    """Such as after `kinit administrator`: it would be the administrator's certificate."""
    pc.add_with_ca()
    assert pc.login("alice", ticket=f"bob@{REALM}") == MACHINE
    assert pc.runs == [[Trouble.ANOTHERS_TICKET]] and pc.problem() == TicketOfAnother.template
    assert pc.info().problem.values == {"user": "alice", "other": f"bob@{REALM}"} and domain.asked == []


def test_without_a_principal_name_nothing_is_requested(pc, domain):
    pc.add_with_ca()
    assert pc.login("carol") == MACHINE
    assert pc.runs == [[Trouble.NO_PRINCIPAL_NAME]] and pc.problem("carol") == NoPrincipalName.template
    assert domain.asked == []


def test_it_is_asked_again_after_longer_and_longer_pauses(pc, domain):
    pc.add_with_ca()
    domain.away = True
    pc.login("alice")
    pauses = [*daemon_utils.ASK_AGAIN, daemon_utils.ASK_AGAIN[-1]]
    for count, pause in enumerate(pauses, start=1):
        assert len(pc.runs) == count
        pc.later(pause - 1)
        assert not pc.is_told("alice")
        assert pc.service.settle() == pytest.approx(1)  # when the daemon looks again by itself
        pc.later(1)
        pc.session("alice")
    domain.away = False
    pc.later(pauses[-1])
    assert pc.session("alice") == ANYONE


@pytest.mark.parametrize("event", ["unlock", "login", "daily run", "restart"])
def test_what_makes_it_ask_again_at_once(pc, domain, event):
    pc.add_with_ca()
    domain.away = True
    pc.login("alice")
    domain.away = False
    pc.settle()
    assert not pc.is_told("alice")
    if event == "unlock":
        pc.password("alice")
    elif event == "login":
        pc.log_out("alice")
        pc.logind.log_in("alice")
    elif event == "daily run":
        pc.service.renew(ROOT, due=True)
    else:
        pc.restart()
    pc.settle()
    assert pc.session("alice") == ANYONE


# --- what the CA says --------------------------------------------------------------------------------------------------


def test_the_ca_refuses(pc, domain):
    """It isn't asked again and again, but at the next login or unlock."""
    pc.add_with_ca()
    domain.disposition = 2
    assert pc.login("alice") == MACHINE
    assert pc.runs == [[Outcome.REFUSED]] and pc.problem() == CertificateRequestRefused.template
    pc.later(100_000)
    assert not pc.is_told("alice") and pc.service.settle() is None
    domain.disposition = 3
    pc.password("alice")
    pc.settle()
    assert pc.session("alice") == ANYONE


def test_somebody_has_to_approve_it(pc, domain):
    pc.add_with_ca()
    domain.disposition = 5
    assert pc.login("alice") == MACHINE
    assert pc.runs == [[Outcome.WAITING]] and pc.problem() == CertificateRequestWaiting.template
    assert pc.info().request_id == "42" and not pc.info().wanted
    pc.password("alice")
    pc.settle()
    pc.session("alice")
    assert [task.get("request_id") for _, task in domain.asked] == [None, "42"]  # the same request
    domain.disposition = 3
    pc.log_out("alice")
    assert pc.login("alice") == ANYONE and pc.info().request_id == ""
    assert [task.get("request_id") for _, task in domain.asked] == [None, "42", "42"]


def test_nobody_answers_about_a_request_that_waits(pc, domain):
    """It still waits, and asking again is safe."""
    pc.add_with_ca()
    domain.disposition = 5
    pc.login("alice")
    domain.exchange = Exchange(sent=True, reason="no answer")
    pc.password("alice")
    pc.settle()
    pc.session("alice")
    assert pc.runs[-1] == [Trouble.UNREACHABLE] and pc.info().request_id == "42"
    domain.exchange, domain.disposition = None, 3
    pc.later(daemon_utils.ASK_AGAIN[0])
    assert pc.session("alice") == ANYONE


def test_an_unclear_answer_stops_every_request_until_an_administrator_had_a_look(pc, domain, caplog):
    pc.add_with_ca()
    domain.exchange = Exchange(sent=True, reason="the connection broke")
    assert pc.login("alice") == MACHINE
    assert pc.runs == [[Outcome.UNCLEAR]] and pc.problem() == CertificateOutcomeUnknown.template
    info = pc.info()
    assert info.requested and not info.request_id and not info.wanted
    domain.exchange = None
    pc.log_out("alice")
    assert pc.login("alice") == MACHINE and len(pc.runs) == 1  # nothing may be requested

    with pytest.raises(NoCertificateRequest):
        pc.service.clear_request(ROOT, NAME, "bob")
    with pytest.raises(NoCertificateRequest):
        pc.service.clear_request(ROOT, NAME)  # the machine has none
    pc.service.clear_request(ROOT, NAME, "alice@example.org")  # either name
    pc.settle()
    assert pc.session("alice") == ANYONE


def test_a_request_that_never_reached_the_ca_is_over(pc, domain):
    pc.add_with_ca()
    domain.exchange = Exchange(sent=False, reason="no route to host")
    pc.login("alice")
    assert pc.runs == [[Trouble.UNREACHABLE]] and not pc.info().requested
    assert pc.info().problem.values["reason"] == "no route to host"
    domain.exchange = None
    pc.later(daemon_utils.ASK_AGAIN[0])
    assert pc.session("alice") == ANYONE


@pytest.mark.parametrize("name", ["bob@example.org", "alice@example.com", "alice", "pc1.example.org"])
def test_a_certificate_with_another_name_is_never_used(pc, domain, name):
    pc.add_with_ca()
    domain.issue = {"user": name}
    assert pc.login("alice") == MACHINE and pc.used() is None
    assert pc.problem() == CertificateRejected.template
    domain.issue = {}
    pc.log_out("alice")
    assert pc.login("alice") == MACHINE and len(pc.runs) == 1  # the next would be the same, until somebody has a look
    pc.service.renew(ROOT, due=False)
    pc.settle()
    assert pc.session("alice") == ANYONE


def test_a_machines_certificate_isnt_a_users(pc, domain):
    pc.add_with_ca()
    domain.issue = {"user": None}  # it has the DNS name instead
    assert pc.login("alice") == MACHINE and pc.problem() == CertificateRejected.template


# --- the network, and renewing -----------------------------------------------------------------------------------------


def directories(pc, *names):
    """The directories of alice's certificates that these links in her store name."""
    (person,) = utils.CERTIFICATES_DIR.glob("*/person")
    return [os.readlink(person.parent / name) for name in names]


@pytest.fixture
def renewed(pc, domain):
    """alice has a new certificate. She logged in to the network with the one before it, and still uses that."""
    pc.add_with_ca(credentials="auto")
    domain.issue = {"days_before": 95, "days_after": 5}  # 95 % of its lifetime has passed
    pc.login("alice")
    pc.log_out("alice")
    domain.issue = {}
    assert pc.login("alice") == ANYONE and len(domain.asked) == 2  # it is due at once
    pc.new, pc.old = directories(pc, "current", "previous")
    assert pc.used()[2] == pc.old and pc.backend.logins == []
    return pc


def test_a_new_certificate_is_used_from_the_next_login_on(renewed):
    renewed.password("alice")
    assert renewed.settle() == ANYONE and renewed.used()[2] == renewed.old and renewed.backend.logins == []
    renewed.log_out("alice")
    assert renewed.log_in("alice") == ANYONE and renewed.used()[2] == renewed.new
    assert renewed.info().untested == () and renewed.info().refused == ()


def test_the_network_refuses_the_new_certificate(renewed, caplog):
    """The one before it is used again, and the new one is tried after the next daily run."""
    new = next(utils.CERTIFICATES_DIR.glob(f"*/{renewed.new}")) / "certificate.pem"
    renewed.log_out("alice")
    renewed.backend.refused_files.add(new)
    renewed.log_in("alice")
    assert renewed.settle() == ANYONE and renewed.used()[2] == renewed.old
    assert renewed.info().refused == (NAME,) and renewed.problem() == REFUSED.template
    assert "goes back to the one it used before" in caplog.text
    for _ in range(3):
        renewed.password("alice")
        assert renewed.settle() == ANYONE and renewed.backend.logins == []

    renewed.log_out("alice")
    assert renewed.log_in("alice") == ANYONE and renewed.used()[2] == renewed.old  # without asking for the new one
    renewed.backend.refused_files.clear()
    renewed.service.renew(ROOT, due=True)
    assert renewed.settle() == ANYONE and renewed.used()[2] == renewed.old and renewed.backend.logins == []
    renewed.log_out("alice")
    assert renewed.log_in("alice") == ANYONE and renewed.used()[2] == renewed.new
    assert renewed.info().refused == () and renewed.info().problem is None


def test_the_network_refuses_both(renewed):
    """The machine's connection stays, without trying the two in turn, and without the password."""
    for certificate in utils.CERTIFICATES_DIR.glob("*/cert-*/certificate.pem"):
        renewed.backend.refused_files.add(certificate)
    renewed.log_out("alice")
    renewed.log_in("alice")
    assert renewed.settle() == MACHINE and renewed.used()[2] == renewed.old
    for _ in range(3):
        renewed.password("alice")
        assert renewed.settle() == MACHINE and renewed.backend.logins == []


def test_the_network_doesnt_answer(renewed):
    """That says nothing about the new certificate."""
    renewed.log_out("alice")
    renewed.backend.errors[CABLE, ANYONE] = SILENT
    assert renewed.log_in("alice") == MACHINE and renewed.used()[2] == renewed.new
    assert renewed.info().untested == (NAME,) and renewed.info().refused == ()


def test_the_network_accepts_it_after_all(pc):
    """An administrator has corrected the RADIUS server meanwhile, so the refusal isn't shown any more."""
    pc.add_with_ca()
    pc.backend.errors[CABLE, ANYONE] = REFUSED
    assert pc.login("alice") == MACHINE and pc.problem() == REFUSED.template
    pc.log_out("alice")
    pc.backend.errors.clear()
    assert pc.log_in("alice") == ANYONE
    assert pc.info().problem is None and pc.info().attempted


def test_the_network_refuses_the_first_certificate(pc):
    """There is no older one, and ``auto`` doesn't try the password then."""
    pc.add_with_ca(credentials="auto")
    pc.login("alice")
    pc.log_out("alice")
    pc.backend.errors[CABLE, ANYONE] = REFUSED
    assert pc.log_in("alice") == MACHINE
    assert pc.backend.logins == [(CABLE, ANYONE), (CABLE, MACHINE)]
    assert pc.used() is not None and pc.service.status(ROOT, NAME).refused
    for _ in range(3):
        pc.password("alice")
        assert pc.settle() == MACHINE and pc.backend.logins == []
    assert pc.problem() == REFUSED.template


def test_the_switch_asks_again_and_refuses_the_certificate_in_use(renewed):
    """Such as when it has expired, for somebody who never logs out. The new one is used at once then."""
    renewed.backend.refused_again.add(CABLE)
    assert renewed.settle() == ANYONE and renewed.used()[2] == renewed.new
    assert renewed.backend.logins == [(CABLE, ANYONE)]


def test_the_connection_ends_while_there_is_a_new_certificate(renewed):
    """Such as when the cable was out: the next login uses the new one."""
    renewed.backend.in_use.pop(CABLE)
    assert renewed.settle() == ANYONE and renewed.used()[2] == renewed.new


def expire(pc):
    """Put a certificate into alice's store that is past its end, in the place of the current one."""
    (store,) = [person.parent for person in utils.CERTIFICATES_DIR.glob("*/person")]
    current = store / os.readlink(store / "current")
    number = max(pc.domain.csr)
    old = pc.domain.ca.issue(pc.domain.csr[number], user="alice@example.org", days_before=30, days_after=-1)
    (current / "certificate.pem").write_bytes(old.public_bytes(PEM))


@pytest.mark.parametrize(("credentials", "used"), [("auto", ANYONE), ("certificate", MACHINE)])
def test_an_expired_certificate_isnt_used(pc, domain, credentials, used):
    pc.add_with_ca(credentials=credentials)
    pc.login("alice")
    pc.log_out("alice")
    expire(pc)
    info = pc.info()
    assert info.expired and info.wanted and not info.overdue  # she isn't here, so nothing is wrong
    domain.away = True
    assert pc.log_in("alice") == used and pc.used() is None
    assert pc.info().overdue
    domain.away = False
    pc.session("alice")
    assert not pc.info().expired


def test_an_administrator_has_everybodys_certificates_renewed(pc, domain):
    """They are requested when their user is at the screen: only their ticket gets them."""
    pc.add_with_ca()
    for user in ("alice", "bob"):
        pc.login(user)
        pc.log_out(user)
    assert not pc.info("alice").wanted
    assert pc.service.renew(ROOT, due=False) is False
    assert pc.info("alice").wanted and pc.info("bob").wanted and len(domain.asked) == 2
    assert pc.log_in("alice") == ANYONE
    pc.session("alice")
    assert len(domain.asked) == 3 and not pc.info("alice").wanted and pc.info("bob").wanted


def test_the_daily_run_has_only_those_renewed_that_are_due(pc, domain):
    pc.add_with_ca(renew_at=90)
    domain.issue = {"days_before": 80, "days_after": 20}
    pc.login("alice")
    pc.service.renew(ROOT, due=True)
    pc.settle()
    assert not pc.is_told("alice")
    pc.service.save(ROOT, dataclasses.replace(pc.service.read(ROOT, NAME), settings=pc.service.read(ROOT, NAME).settings | {"renew_at": 70}), {})  # fmt: skip
    pc.service.renew(ROOT, due=True)
    pc.settle()
    pc.session("alice")
    assert len(domain.asked) == 2 and pc.backend.in_use[CABLE] == ANYONE


# --- where NetworkManager reads a user's files as that user (#83) ----------------------------------------------------


def test_with_the_file_check_auto_uses_the_password_and_a_certificate_is_an_error(pc, domain):
    pc.backend.checked_files = True
    with pytest.raises(InvalidProfile) as caught:
        pc.add_with_ca()
    assert [problem.field for problem in caught.value.problems] == ["credentials"]
    pc.add_with_ca(credentials="auto")
    for _ in range(2):
        assert pc.login("alice") == ANYONE and pc.stored()[2] == FIRST
        pc.log_out("alice")
    assert pc.runs == [] and pc.service.certificates(ROOT) == []


def test_networkmanager_gets_the_file_check_later(pc):
    """With an update. There is a certificate then, which can't be used any more."""
    pc.add_with_ca(credentials="auto")
    pc.login("alice")
    pc.log_out("alice")
    pc.backend.checked_files = True
    assert pc.log_in("alice") == ANYONE and pc.stored()[2] == FIRST and pc.used() is None


# --- the settings change --------------------------------------------------------------------------------------------------


def save(pc, **changes):
    profile = pc.service.read(ROOT, NAME)
    pc.service.save(ROOT, dataclasses.replace(profile, settings=profile.settings | changes), {})


def test_another_ca_or_template(pc, domain):
    """The certificate in use isn't what the profile asks for any more."""
    pc.add_with_ca()
    pc.login("alice")
    first = pc.used()
    save(pc, template="Other")
    assert pc.settle() is None and pc.used() is None  # so NetworkManager connects the machine's by itself
    assert pc.session("alice") == ANYONE and pc.used()[2] != first[2]
    assert domain.asked[-1][1]["template"] == "Other"


def test_from_certificates_back_to_passwords(pc):
    pc.add_with_ca()
    pc.login("alice")
    save(pc, credentials="password")
    assert pc.settle() is None and pc.used() is None  # her password isn't known
    pc.password("alice")
    assert pc.settle() == ANYONE and pc.stored()[2] == FIRST


def test_other_settings_keep_the_certificate(pc):
    pc.add_with_ca()
    pc.login("alice")
    used = pc.used()
    save(pc, renew_at=50, credentials="auto")
    assert pc.settle() == ANYONE and pc.used() == used and pc.backend.logins == []


# --- who may do what, and what is never handed out ------------------------------------------------------------------------


def test_everybody_sees_their_own_and_administrators_all(pc):
    pc.add_with_ca()
    for user in ("alice", "bob"):
        pc.login(user)
        pc.log_out(user)

    def seen(uid):
        return [info.user for info in pc.service.certificates(Caller(uid))]

    assert seen(UIDS["alice"]) == ["alice"] and seen(UIDS["bob"]) == ["bob"]
    assert seen(UIDS["carol"]) == ["carol"]  # it is still to be requested
    assert seen(UIDS["dave"]) == []
    assert seen(0) == ["alice", "bob"]


def test_somebody_who_isnt_at_the_pc_has_nothing_to_request(pc):
    pc.add_with_ca()
    alice = Session(pc.service, UIDS["alice"])
    assert alice.certificate_tasks() == []
    pc.logind.ssh("alice")
    pc.settle()
    assert alice.certificate_tasks() == []
    pc.log_in("alice")
    (task,) = alice.certificate_tasks()
    pc.log_out("alice")
    with pytest.raises(NoCertificateRequest):
        alice.begin_certificate_request(task.id, "alice@example.org")


def test_nobody_can_touch_the_requests_of_others(pc):
    pc.add_with_ca()
    pc.log_in("alice")
    alice, bob = Session(pc.service, UIDS["alice"]), Session(pc.service, UIDS["bob"])
    (task,) = alice.certificate_tasks()
    assert (task.account, task.controller, task.ca_host, task.ca_name, task.template) == ("alice", CONTROLLER, CA_HOST, CA_NAME, TEMPLATE)  # fmt: skip
    alice.begin_certificate_request(task.id, "alice@example.org")
    for call in (
        lambda: bob.begin_certificate_request(task.id, "bob@example.org"),
        lambda: bob.end_certificate_request(task.id, Outcome.REFUSED),
        lambda: Session(pc.service, 0).end_certificate_request(task.id, Outcome.REFUSED),
        lambda: alice.begin_certificate_request("0123456789abcdef", "alice@example.org"),
    ):
        with pytest.raises(NoCertificateRequest):
            call()
    with pytest.raises(NoCertificateRequest):
        alice.begin_certificate_request(task.id, "alice@example.org")  # it was begun already


def test_an_answer_that_nobody_asked_for(pc, ca, pki):
    """She can only harm herself: a certificate that isn't for the key here is never used."""
    pc.add_with_ca()
    pc.log_in("alice")
    alice = Session(pc.service, UIDS["alice"])
    (task,) = alice.certificate_tasks()
    foreign = ca.issue(pki.key(), user="alice@example.org").public_bytes(PEM)
    with pytest.raises(NoCertificateRequest):
        alice.end_certificate_request(task.id, Outcome.ISSUED, foreign)
    alice.begin_certificate_request(task.id, "alice@example.org")
    with pytest.raises(CertificateRejected):
        alice.end_certificate_request(task.id, Outcome.ISSUED, foreign)
    assert pc.settle() == MACHINE and pc.used() is None


def test_the_key_stays_with_root(pc, domain, caplog):
    caplog.set_level(logging.DEBUG)
    pc.add_with_ca()
    pc.login("alice")
    key = pc.backend.profiles[CABLE, ANYONE].private_key
    for path in (key.parent.parent, key.parent):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700, path
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    secret = key.read_text().splitlines()[1]
    assert secret not in caplog.text and secret not in str(domain.asked)
    assert "PRIVATE KEY" not in caplog.text + str(domain.asked)


def test_a_reason_with_line_breaks_stays_one_line(pc):
    pc.add_with_ca()
    pc.log_in("alice")
    alice = Session(pc.service, UIDS["alice"])
    (task,) = alice.certificate_tasks()
    with pytest.raises(EnrollmentFailed) as caught:
        alice.end_certificate_request(task.id, Trouble.UNREACHABLE, reason="one\ntwo\r\n<3>three")
    assert "\n" not in str(caught.value) and caught.value.values["reason"].startswith("one two")


# --- the file that starts the program ----------------------------------------------------------------------------------------


def test_only_the_person_at_the_screen_has_a_file(pc, domain):
    pc.add_with_ca()
    domain.away = True
    utils.USER_TASKS_DIR.mkdir()
    (utils.USER_TASKS_DIR / "4711").touch()  # from before a power cut, or from a daemon that was stopped
    pc.log_in("alice")
    assert [path.name for path in utils.USER_TASKS_DIR.iterdir()] == [str(UIDS["alice"])]
    assert stat.S_IMODE(utils.USER_TASKS_DIR.stat().st_mode) == 0o755
    assert stat.S_IMODE(pc.file("alice").stat().st_mode) == 0o644
    pc.log_in("bob")
    assert [path.name for path in utils.USER_TASKS_DIR.iterdir()] == [str(UIDS["bob"])]
    pc.log_out("bob")
    assert list(utils.USER_TASKS_DIR.iterdir()) == []


def test_the_directory_is_open_to_all_as_soon_as_the_daemon_runs(pc):
    utils.USER_TASKS_DIR.mkdir(mode=0o700)
    pc.service.clean_up()
    assert stat.S_IMODE(utils.USER_TASKS_DIR.stat().st_mode) == 0o755


def test_the_program_is_started_once_the_connections_are_right(pc, monkeypatch):
    """A connection that changes while the CA works could cut off its answer."""
    pc.add_with_ca(credentials="auto")
    connected = []
    connect = pc.backend.connect
    monkeypatch.setattr(pc.backend, "connect", lambda *args: connected.append(pc.file("alice").exists()) or connect(*args))
    pc.log_in("alice")
    assert connected and not any(connected) and pc.file("alice").exists()


def test_nothing_is_begun_while_a_connection_is_being_changed(pc):
    pc.add_with_ca()
    pc.log_in("alice")
    alice, requests = Session(pc.service, UIDS["alice"]), []
    (task,) = alice.certificate_tasks()  # this doesn't wait
    thread = threading.Thread(target=lambda: requests.append(alice.begin_certificate_request(task.id, "alice@example.org")))
    with pc.service._changing:
        thread.start()
        thread.join(0.3)
        assert thread.is_alive() and requests == []
    thread.join(10)
    assert len(requests) == 1


def test_the_answer_arrives_while_a_connection_is_being_changed(pc, domain, ca):
    """At a logout, for example. It isn't lost, and used at the next login."""
    pc.add_with_ca()
    pc.log_in("alice")
    alice = Session(pc.service, UIDS["alice"])
    (task,) = alice.certificate_tasks()
    csr = x509.load_der_x509_csr(alice.begin_certificate_request(task.id, "alice@example.org"))
    pc.log_out("alice")
    with pc.service._changing:
        alice.end_certificate_request(task.id, Outcome.ISSUED, ca.issue(csr, user="alice@example.org").public_bytes(PEM))
    assert pc.log_in("alice") == ANYONE


# --- the daemon stops in the middle -----------------------------------------------------------------------------------------


def test_a_certificate_that_arrived_right_before_the_daemon_stopped(pc, domain, ca):
    pc.add_with_ca()
    pc.log_in("alice")
    alice = Session(pc.service, UIDS["alice"])
    (task,) = alice.certificate_tasks()
    csr = x509.load_der_x509_csr(alice.begin_certificate_request(task.id, "alice@example.org"))
    (pending,) = utils.CERTIFICATES_DIR.glob("*/cert-*")
    (pending / "certificate.pem").write_bytes(ca.issue(csr, user="alice@example.org").public_bytes(PEM))
    pc.restart()
    assert pc.service.settle() == 0  # look again at once
    assert pc.settle() == ANYONE and domain.asked == []


def test_the_daemon_is_restarted_while_the_ca_works(pc, ca):
    pc.add_with_ca()
    pc.log_in("alice")
    alice = Session(pc.service, UIDS["alice"])
    (task,) = alice.certificate_tasks()
    csr = x509.load_der_x509_csr(alice.begin_certificate_request(task.id, "alice@example.org"))
    pc.restart()
    pc.settle()
    assert pc.file("alice").exists() and alice.certificate_tasks() == []
    alice = Session(pc.service, UIDS["alice"])
    alice.end_certificate_request(task.id, Outcome.ISSUED, ca.issue(csr, user="alice@example.org").public_bytes(PEM))
    assert pc.settle() == ANYONE


def test_a_certificate_cant_be_given_to_networkmanager(pc, monkeypatch, caplog):
    """The next event tries again."""
    pc.add_with_ca()
    apply = pc.backend.apply

    def fail(*args, **options):
        raise CommandFailed(command="nmcli", status=8, output="NetworkManager is not running")

    monkeypatch.setattr(pc.backend, "apply", fail)
    assert pc.login("alice") == MACHINE and "can't use the login of alice" in caplog.text
    monkeypatch.setattr(pc.backend, "apply", apply)
    assert pc.settle() == ANYONE


def test_the_issuers_certificate_is_gone(pc, domain):
    pc.add_with_ca()
    pc.log_in("alice")
    next(utils.FILES_DIR.glob("*/issuer*")).unlink()
    assert pc.session("alice") == MACHINE and domain.asked == []


def test_dates_in_the_information(pc):
    pc.add_with_ca()
    pc.login("alice")
    info = pc.info()
    assert datetime.fromisoformat(info.renewal) < datetime.fromisoformat(info.expires)
    assert info.source == f"{CA_HOST}\\{CA_NAME}" and info.attempted and not info.requested
    assert DomainLoginSSO.name == "domain-login" and pc.service.certificates(ROOT) == [info]


# --- expired certificates of people who aren't logged in are deleted (#130) ---------------------------------------


def end(pc, *users, days_after=-1):
    """All the certificates of these people are valid until then."""
    for person, store in stores():
        for path in store.directory.glob("cert-*/certificate.pem") if person in users else ():
            certificate = pc.domain.ca.issue(pc.domain.ca.key, user=f"{person}@example.org", days_before=30, days_after=days_after)
            path.write_bytes(certificate.public_bytes(PEM))


def kept(pc, due=True):
    """Whose certificates are left after the daily run."""
    pc.service.renew(ROOT, due=due)
    pc.settle()
    assert people() or not list(utils.CERTIFICATES_DIR.rglob("key.pem"))
    return people()


@pytest.fixture
def two(pc):
    """alice and bob had logged in, and are gone."""
    pc.add_with_ca()
    for user in ("alice", "bob"):
        pc.login(user)
        pc.log_out(user)
    assert people() == ["alice", "bob"]
    return pc


def test_expired_certificates_are_deleted_in_the_daily_run(two, domain, caplog):
    caplog.set_level(logging.INFO)
    assert kept(two) == ["alice", "bob"]
    end(two, "alice")
    assert kept(two, due=False) == ["alice", "bob"]  # by hand, nothing is deleted
    assert kept(two) == ["bob"]
    (line,) = [line for line in caplog.messages if line.startswith("deleted the certificate")]
    assert f"of alice from {CA_HOST}\\{CA_NAME}: it had expired at 20" in line
    assert two.info("alice") is None and two.info("bob")
    asked = len(domain.asked)
    assert two.login("alice") == ANYONE and len(domain.asked) == asked + 1  # her next login gets a new one


def test_nothing_is_deleted_from_somebody_who_is_logged_in(two, domain):
    domain.away = True  # so nobody gets a new one meanwhile
    two.log_in("alice")
    two.log_in("bob")  # alice's session is behind his
    end(two, "alice", "bob")
    assert kept(two) == ["alice", "bob"]
    two.log_out("bob")
    assert kept(two) == ["alice"]
    two.log_out("alice")
    two.logind.ssh("alice")
    assert kept(two) == ["alice"]
    del two.logind.sessions["ssh alice"]
    assert kept(two) == []


def test_logind_doesnt_answer(two, monkeypatch):
    end(two, "alice")
    screen = two.service._switcher._screen
    monkeypatch.setattr(screen, "_sessions", lambda: (_ for _ in ()).throw(OSError("no answer")))
    assert kept(two) == ["alice", "bob"]


@pytest.mark.parametrize("what", ["waits", "unclear"])
def test_an_open_request_keeps_the_store(pc, domain, what):
    pc.add_with_ca(renew_at=50)
    pc.login("alice")
    pc.log_out("alice")
    end(pc, "alice", days_after=1)  # it is due
    if what == "waits":
        domain.disposition = 5
    else:
        domain.exchange = Exchange(sent=True, reason="the connection broke")
    pc.login("alice")
    pc.log_out("alice")
    end(pc, "alice")
    assert pc.info().requested and kept(pc) == ["alice"]
    pc.service.clear_request(ROOT, NAME, "alice")
    assert kept(pc) == []


def test_a_certificate_that_failed_a_check_keeps_the_store(pc, domain):
    """Otherwise the CA would be asked again at the next login, for another one that fails."""
    pc.add_with_ca(renew_at=50)
    pc.login("alice")
    pc.log_out("alice")
    end(pc, "alice", days_after=1)
    domain.issue = {"user": "mallory@example.org"}
    pc.login("alice")
    pc.log_out("alice")
    end(pc, "alice")
    assert pc.problem() == CertificateRejected.template and kept(pc) == ["alice"]
    domain.issue, asked = {}, len(domain.asked)
    pc.login("alice")
    assert len(domain.asked) == asked
    pc.log_out("alice")
    pc.service.renew(ROOT, due=False)  # an administrator had a look
    assert pc.login("alice") == ANYONE and len(domain.asked) == asked + 1


@pytest.mark.parametrize("change", ["another template", "no profile"])
def test_a_store_that_no_profile_uses_is_found_too(two, change):
    save(two, template="Other") if change == "another template" else two.service.delete(ROOT, NAME)
    assert two.service.certificates(ROOT) == []
    end(two, "alice")
    assert kept(two) == ["bob"]


def test_somebody_who_isnt_in_the_domain_any_more(two, monkeypatch):
    import pwd

    by_name, by_id = pwd.getpwnam, pwd.getpwuid

    def without_alice(look, account):
        def looked(key):
            if key == account:
                raise KeyError(key)
            return look(key)

        return looked

    monkeypatch.setattr(pwd, "getpwnam", without_alice(by_name, "alice"))
    monkeypatch.setattr(pwd, "getpwuid", without_alice(by_id, UIDS["alice"]))
    end(two, "alice")
    assert kept(two) == ["bob"]


def test_nothing_is_deleted_by_a_clock_that_isnt_set(two, caplog):
    two.clock_is_set = False
    kept(two)
    assert "clock" not in caplog.text  # there was nothing to delete
    end(two, "alice")
    assert kept(two) == ["alice", "bob"] and "are kept (1), because this PC's clock isn't set from the network" in caplog.text
    two.clock_is_set = True
    assert kept(two) == ["bob"]


def test_one_that_cant_be_deleted_doesnt_stop_the_others(two, monkeypatch, caplog):
    end(two, "alice", "bob")
    rename = os.rename
    (theirs,) = [store.directory for person, store in stores() if person == "alice"]

    def fail(source, target):
        if source == theirs:
            raise OSError(30, "Read-only file system")
        rename(source, target)

    monkeypatch.setattr(os, "rename", fail)
    assert kept(two) == ["alice"]
    assert "can't delete the expired certificate of alice" in caplog.text and "Read-only" in caplog.text
    monkeypatch.setattr(os, "rename", rename)
    assert kept(two) == []


def test_one_that_cant_be_read_doesnt_stop_the_others(two, monkeypatch, caplog):
    end(two, "alice", "bob")
    (theirs,) = [store.directory for person, store in stores() if person == "alice"]
    current = CertificateStore.current

    def fail(store):
        if store.directory == theirs:
            raise OSError(5, "Input/output error")
        return current(store)

    monkeypatch.setattr(CertificateStore, "current", fail)
    two.service._users.delete_expired(lambda: True)
    assert people() == ["alice"] and "can't delete the expired certificate of alice from ?" in caplog.text


def test_what_is_left_after_a_power_cut_is_deleted_in_the_next_run(two):
    left = utils.CERTIFICATES_DIR / utils.STORE_TRASH / "alice-x1"
    left.mkdir(parents=True)
    (left / "person").write_text("alice\n")
    (left / "key.pem").write_text("a key")
    two.clock_is_set = False
    assert people() == ["alice", "bob"]
    kept(two)
    assert not left.parent.exists()


def test_a_login_at_the_same_moment_keeps_the_certificate(two, domain):
    """Whoever's login is being put to use has it until that is done."""
    end(two, "alice")
    domain.away = True
    run = threading.Thread(target=lambda: two.service.renew(ROOT, due=True))
    with two.service._changing:
        run.start()
        run.join(0.2)
        assert run.is_alive() and people() == ["alice", "bob"]
        two.logind.log_in("alice")
    run.join(10)
    assert not run.is_alive() and people() == ["alice", "bob"]


def test_the_machines_certificate_isnt_touched(two):
    """Its store has no person."""
    machine = utils.CERTIFICATES_DIR / "0123456789abcdef"
    (theirs, *_) = [store.directory for _, store in stores()]
    shutil.copytree(theirs, machine, symlinks=True)
    (machine / "person").unlink()
    end(two, "alice", "bob")
    for path in machine.glob("cert-*/certificate.pem"):
        path.write_bytes(next(theirs.glob("cert-*/certificate.pem")).read_bytes())
    two.service.renew(ROOT, due=True)
    assert people() == [] and len(list(machine.rglob("key.pem"))) == 1
