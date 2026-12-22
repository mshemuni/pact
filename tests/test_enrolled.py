"""The enrolled certificate connector and its renewal (#63), with a fake CA, a fake clock and a fake backend."""

import contextlib
import json
import logging
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fakes import FakeBackend

from pact import utils
from pact.backends import Owner, State, Target
from pact.connectors import EapMethod, Scope, discover
from pact.connectors.certificate import Certificate
from pact.connectors.enrolled import EnrolledCertificateSSO
from pact.daemon.access import Access, Caller, Right
from pact.daemon.screen import Screen
from pact.daemon.service import OpenFile, Service
from pact.daemon.switching import Switcher
from pact.enrollment import AdcsSource, Answer, Connection, EnrollmentSource, Outcome
from pact.enrollment.dns_name import DnsName
from pact.enrollment.machine import MachineCertificate, Validity
from pact.enrollment.utils import Checker
from pact.errors import (
    AccessDenied,
    AuthenticationFailed,
    AuthenticationTimeout,
    CertificateOutcomeUnknown,
    CertificateRejected,
    CertificateRequestPending,
    CertificateRequestRefused,
    CertificateRequestWaiting,
    EnrollmentFailed,
    InvalidProfile,
    NoCertificateRequest,
    NoDomainController,
    RenewalStopped,
)
from pact.profiles import Profile, Profiles

FQDN = "pc1.example.org"
ROOT = Caller(0)
USER = Caller(1000)
CABLE = Target.wired("eno1")
WIFI = Target.wifi("Corp")
MACHINE = Owner.machine()


class World:
    """The CA, the network to it and the time."""

    def __init__(self, ca):
        self.ca = ca
        self.day = 0  # days since the test started
        self.outcome = Outcome.ISSUED
        self.reachable = True
        self.names = (FQDN,)
        self.lifetime = 89  # days that are left of a new certificate
        self.requests = 0
        self.fetches = 0
        self.csr = None

    def now(self):
        return datetime.now(UTC) + timedelta(days=self.day)

    def answer(self):
        if self.outcome is not Outcome.ISSUED:
            return Answer(self.outcome, request_id="42", reason="because")
        # Valid from the real yesterday on, as the store's checks go by the real time.
        certificate = self.ca.issue(self.csr, names=self.names, days_after=self.day + self.lifetime)
        return Answer(Outcome.ISSUED, certificate.public_bytes(serialization.Encoding.PEM))


class FakeConnection(Connection):
    def __init__(self, world):
        self.world = world

    def check(self):
        pass

    def request(self, csr):
        self.world.requests += 1
        self.world.csr = x509.load_der_x509_csr(csr)
        return self.world.answer()

    def fetch(self, request_id):
        assert request_id == "42"
        self.world.fetches += 1
        return self.world.answer()


class FakeSource(EnrollmentSource):
    key_size = 2048

    def __init__(self, world, values):
        self.world = world
        self.issuer = values["issuer"]
        self._name = f"{values['ca_host']}\\{values['ca_name']}"

    @property
    def name(self):
        return self._name

    def dns_name(self):
        return FQDN

    @contextlib.contextmanager
    def connect(self):
        if not self.world.reachable:
            raise EnrollmentFailed(source=self.name, reason="no answer")
        yield FakeConnection(self.world)


@pytest.fixture(autouse=True)
def directories(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "RUNTIME_DIR", "BACKUP_DIR", "CERTIFICATES_DIR"):
        monkeypatch.setattr(utils, name, tmp_path / name)


@pytest.fixture
def world(ca):
    return World(ca)


@pytest.fixture
def pact(world, tmp_path):
    """The daemon's service, and what is around it."""

    class Enrolled(EnrolledCertificateSSO):
        def source(self, settings):
            return FakeSource(world, self.with_defaults(settings))

        def certificate(self, settings):
            return MachineCertificate(self.source(settings), str(settings["template"]), world.now)

    backend, allowed = FakeBackend(), {Right.OWN, Right.ALL}
    profiles = Profiles(backend, {Enrolled.name: Enrolled, Certificate.name: Certificate})
    switcher = Switcher(profiles, backend, Screen(list), lambda *_: None)
    profiles.connects = switcher.connects
    service = Service(profiles, Access(lambda caller, right: right in allowed), switcher)

    def save(name="cable", target=CABLE, **settings):
        with world.ca.file.open("rb") as issuer:
            values = {
                "controller": "dc1.example.org", "ca_host": "ca1.example.org", "ca_name": "Example CA",
                "template": "Machine", "check_server": False,
            }  # fmt: skip
            profile = Profile(name=name, target=target, scope=Scope.MACHINE, connector=Enrolled.name, settings=values | settings)
            return service.save(ROOT, profile, {"issuer": OpenFile("ca.pem", issuer.fileno())})

    def info():
        (found,) = service.certificates(USER)
        return found

    def used(target=CABLE):
        return backend.profiles[target, MACHINE].client_cert

    return SimpleNamespace(
        service=service, backend=backend, profiles=profiles, allowed=allowed, save=save, info=info, used=used,
        daily=lambda: service.renew(ROOT, due=True),
    )  # fmt: skip


# --- the connector ------------------------------------------------------------------------------


def settings_for(ca, **changes):
    return {
        "controller": "dc1.example.org", "ca_host": "ca1.example.org", "ca_name": "Example CA", "template": "Machine",
        "issuer": str(ca.file), "check_server": False,
    } | changes  # fmt: skip


def test_what_it_declares():
    assert issubclass(EnrolledCertificateSSO, Certificate)
    assert EnrolledCertificateSSO.scopes == {Scope.MACHINE}
    names = {f.name for f in EnrolledCertificateSSO.fields}
    assert not names & {"client_cert", "private_key", "private_key_password"}
    assert not any(f.secret for f in EnrolledCertificateSSO.fields)


def test_discover_finds_it():
    assert discover()["enrolled-certificate"] is EnrolledCertificateSSO


def test_good_settings_have_no_problems_and_need_no_network(ca):
    connector = EnrolledCertificateSSO()
    assert connector.validate(settings_for(ca)) == []
    source = connector.source(settings_for(ca, key_size=4096))
    assert isinstance(source, AdcsSource)
    assert (source.name, source.key_size) == ("ca1.example.org\\Example CA", 4096)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ca_host", "ca 1"), ("controller", "ldap://dc1"), ("ca_name", " Example CA"), ("template", "a\nb"),
        ("key_size", 1024), ("key_size", 2049), ("key_size", 2048.5), ("renew_at", 0), ("renew_at", 100),
        ("renew_at", -5), ("renew_at", 100.5), ("renew_at", True), ("renew_at", "x"), ("client_cert", "x"),
        ("template", ""),
    ],
)  # fmt: skip
def test_bad_settings_are_found(ca, field, value):
    assert [p.field for p in EnrolledCertificateSSO().validate(settings_for(ca, **{field: value}))] == [field]


def test_the_issuer_must_be_a_certificate(ca, tmp_path):
    (tmp_path / "no.pem").write_text("no")
    (problem,) = EnrolledCertificateSSO().validate(settings_for(ca, issuer=str(tmp_path / "no.pem")))
    assert (problem.field, problem.message()) == ("issuer", "not a certificate: use PEM or DER")


def test_is_renew_at():
    values = (0.5, 1, 90, 99.9, 0, 100, -1, True, "90", float("nan"), None)
    assert [v for v in values if Checker.is_renew_at(v)] == [0.5, 1, 90, 99.9]


def test_renew_days_is_refused_and_names_renew_at(ca):
    (problem,) = EnrolledCertificateSSO().validate(settings_for(ca, renew_days=30))
    assert (problem.field, problem.message()) == ("renew_days", "is no longer a setting: use renew_at instead")


def test_the_default_is_90_percent():
    assert EnrolledCertificateSSO().renew_at({}) == 90


def test_the_renewal_time_is_a_share_of_the_lifetime():
    start = datetime(2027, 1, 1, tzinfo=UTC)
    validity = Validity(start, start + timedelta(days=100))
    assert validity.renewal(90) == start + timedelta(days=90)
    assert validity.renewal(0.5) == start + timedelta(hours=12)


# --- the first time ----------------------------------------------------------------------------------


def test_saving_requests_a_certificate_and_connects(pact, world):
    assert pact.save() is True
    eap = pact.backend.profiles[CABLE, MACHINE]
    assert (eap.method, eap.identity) == (EapMethod.TLS, f"host/{FQDN}")
    assert eap.client_cert.is_file() and eap.private_key.parent == eap.client_cert.parent
    assert pact.backend.logins == [(CABLE, MACHINE)]
    info = pact.info()
    assert info.profiles == ("cable",)
    assert info.expires and info.attempted and info.problem is None
    assert not (info.expired or info.overdue or info.requested)


def test_the_identity_can_be_given(pact):
    pact.save(identity="PC1$")
    assert pact.backend.profiles[CABLE, MACHINE].identity == "PC1$"


def test_checking_a_profile_requests_nothing(pact, world):
    pact.save()
    assert pact.service.check(ROOT, pact.service.read(ROOT, "cable"), {}) == []
    assert world.requests == 1


def test_an_unreachable_ca_is_reported_and_asked_again_the_next_day(pact, world):
    world.reachable = False
    with pytest.raises(EnrollmentFailed):
        pact.save()
    assert pact.profiles.names() == ["cable"]  # kept, for the daily run
    assert pact.info().problem.message() == "ca1.example.org\\Example CA couldn't be asked for the certificate: no answer"
    with pytest.raises(EnrollmentFailed):
        pact.daily()
    assert pact.backend.profiles == {}
    world.reachable = True
    assert pact.daily() is True
    assert pact.backend.in_use == {CABLE: MACHINE}


def test_a_request_that_waits_for_approval_is_fetched_later(pact, world):
    world.outcome = Outcome.WAITING
    with pytest.raises(CertificateRequestWaiting):
        pact.save()
    assert pact.info().request_id == "42"
    with pytest.raises(CertificateRequestWaiting):
        pact.daily()
    world.outcome = Outcome.ISSUED
    assert pact.daily() is True
    assert (world.requests, world.fetches) == (1, 2)
    assert pact.backend.in_use == {CABLE: MACHINE}
    assert pact.info().request_id == ""


def test_changing_a_working_profile_to_a_ca_that_fails_keeps_the_old_one(pact, world):
    pact.save()
    before = pact.used()
    world.outcome = Outcome.REFUSED
    with pytest.raises(CertificateRequestRefused):
        pact.save(template="Other")
    assert pact.profiles.load("cable").settings["template"] == "Machine"
    assert pact.used() == before
    assert pact.daily() is False


# --- sharing ------------------------------------------------------------------------------------------


def test_profiles_with_the_same_ca_share_a_certificate(pact, world):
    pact.save()
    pact.save("wifi", WIFI, renew_at=50)
    assert world.requests == 1
    assert pact.used(CABLE) == pact.used(WIFI)
    assert pact.info().profiles == ("cable", "wifi")
    world.day = 43  # 44 of 90 days have passed: due for neither
    assert pact.daily() is False
    world.day = 45  # due at the smaller of the two shares, 50%
    assert pact.daily() is True
    assert world.requests == 2
    assert pact.used(CABLE) == pact.used(WIFI)


def test_another_template_has_its_own_certificate(pact, world):
    pact.save()
    pact.save("wifi", WIFI, template="Other")
    assert world.requests == 2
    assert pact.used(CABLE) != pact.used(WIFI)
    assert len(pact.service.certificates(USER)) == 2


# --- when ---------------------------------------------------------------------------------------------


def test_nothing_happens_before_it_is_due(pact, world):
    pact.save()
    before, calls = pact.used(), len(pact.backend.logins)
    world.day = 78  # 79 of 90 days have passed: less than 90%
    assert pact.daily() is False
    assert (world.requests, pact.used(), len(pact.backend.logins)) == (1, before, calls)


def test_a_due_certificate_is_renewed_with_a_new_key(pact, world):
    pact.save()
    before = pact.backend.profiles[CABLE, MACHINE]
    world.day = 80  # 81 of 90 days have passed: 90%
    assert pact.daily() is True
    after = pact.backend.profiles[CABLE, MACHINE]
    assert after.client_cert != before.client_cert
    assert after.private_key.read_bytes() != before.private_key.read_bytes()
    assert before.client_cert.is_file()  # nothing is deleted
    assert pact.backend.in_use == {CABLE: MACHINE}
    assert pact.daily() is False


def test_the_share_can_be_set(pact, world):
    pact.save(renew_at=50)
    world.day = 43  # 44 of 90 days have passed
    assert pact.daily() is False
    world.day = 44.1
    assert pact.daily() is True


def test_with_a_small_share_a_day_old_certificate_is_due(pact, world):
    pact.save(renew_at=0.5)  # issued a day ago: 1 of 90 days has passed
    assert world.requests == 1
    assert pact.daily() is True
    assert world.requests == 2


def test_after_a_month_off_the_certificate_has_expired_and_is_renewed(pact, world):
    pact.save()
    world.day = 120
    info = pact.info()
    assert info.expired and info.overdue
    assert pact.daily() is True
    info = pact.info()
    assert not (info.expired or info.overdue)
    assert pact.backend.in_use == {CABLE: MACHINE}


def test_saving_with_an_expired_certificate_requests_another(pact, world):
    pact.save()
    world.day = 120
    pact.save(renew_at=20)
    assert world.requests == 2


def test_an_administrator_can_renew_at_any_time(pact, world):
    pact.save()
    before = pact.used()
    assert pact.service.renew(ROOT, due=False) is True
    assert pact.used() != before


def test_renewing_and_clearing_take_an_administrator(pact, world):
    pact.save()
    pact.allowed.remove(Right.ALL)
    with pytest.raises(AccessDenied):
        pact.service.renew(USER, due=False)
    with pytest.raises(AccessDenied):
        pact.service.clear_request(USER, "cable")
    assert world.requests == 1


# --- when it fails ----------------------------------------------------------------------------------------


def test_a_failed_renewal_keeps_the_old_certificate(pact, world, caplog):
    pact.save()
    before = pact.used()
    world.day, world.outcome = 80, Outcome.REFUSED
    for _ in range(2):  # every day
        caplog.clear()
        with caplog.at_level(logging.ERROR), pytest.raises(CertificateRequestRefused):
            pact.daily()
        assert "refused the certificate request: because" in caplog.text
    assert pact.used() == before
    assert pact.backend.in_use == {CABLE: MACHINE}
    assert not pact.info().overdue
    world.day = 82.5  # more than 2 days after it was due
    assert pact.info().overdue


def test_an_expired_certificate_without_the_ca_is_explained(pact, world, caplog):
    pact.save()
    calls = len(pact.backend.calls)
    world.day, world.reachable = 120, False
    with caplog.at_level(logging.ERROR), pytest.raises(EnrollmentFailed):
        pact.daily()
    assert "has expired" in caplog.text and "another network" in caplog.text
    assert not [call for call in pact.backend.calls[calls:] if call[0] in ("apply", "connect")]


def test_the_network_refuses_the_new_certificate(pact, world):
    pact.save()
    pact.save("wifi", WIFI)
    before = pact.used()
    world.day = 80
    pact.backend.errors[CABLE, MACHINE] = AuthenticationFailed(interface="eno1", reason="rejected")
    with pytest.raises(AuthenticationFailed):
        pact.daily()
    assert pact.used(CABLE) == before  # put back
    assert pact.backend.in_use[CABLE] == MACHINE
    assert pact.used(WIFI) != before  # the other profile uses the new one
    info = pact.info()
    assert info.refused == ("cable",)
    assert info.problem.field == "cable" and "rejected" in info.problem.message()
    assert info.previous_expires < info.expires

    # The next day, the same certificate is tried again, and no other is requested.
    with pytest.raises(AuthenticationFailed):
        pact.daily()
    assert world.requests == 2
    pact.backend.errors.clear()
    assert pact.daily() is False
    assert pact.used(CABLE) == pact.used(WIFI)
    info = pact.info()
    assert info.refused == () and info.problem is None


def test_applying_by_hand_also_settles_a_refusal(pact, world):
    pact.save()
    world.day = 80
    pact.backend.fail = True
    with pytest.raises(AuthenticationFailed):
        pact.daily()
    pact.backend.fail = False
    assert pact.service.apply(ROOT, "cable") is True
    assert pact.info().refused == ()


def test_a_certificate_that_fails_the_checks_stops_the_daily_requests(pact, world):
    pact.save()
    before = pact.used()
    world.day, world.names = 80, ("other.example.org",)
    with pytest.raises(CertificateRejected):
        pact.daily()
    for _ in range(3):
        with pytest.raises(RenewalStopped):
            pact.daily()
    assert world.requests == 2
    assert pact.used() == before
    assert "can't be used" in pact.info().problem.message()  # still says why
    world.names = (FQDN,)
    assert pact.service.renew(ROOT, due=False) is True
    assert pact.used() != before


def test_an_unclear_answer_stops_every_request_until_it_is_cleared(pact, world):
    pact.save()
    world.day, world.outcome = 80, Outcome.UNCLEAR
    with pytest.raises(CertificateOutcomeUnknown):
        pact.daily()
    world.outcome = Outcome.ISSUED
    for due in (True, False):
        with pytest.raises(CertificateRequestPending):
            pact.service.renew(ROOT, due)
    info = pact.info()
    assert info.requested and not info.request_id
    assert "because" in info.problem.message()
    pact.service.clear_request(ROOT, "cable")
    assert pact.info().requested == ""
    assert pact.daily() is True
    with pytest.raises(NoCertificateRequest):
        pact.service.clear_request(ROOT, "cable")


def test_a_daemon_that_stopped_before_using_the_new_one_catches_up(pact, world, monkeypatch):
    pact.save()
    before = pact.used()
    world.day = 80
    with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(pact.profiles, "apply", lambda profile: (_ for _ in ()).throw(KeyboardInterrupt))
        pact.daily()
    assert pact.used() == before
    assert pact.daily() is False  # not due
    assert pact.used() != before


def test_one_failing_certificate_does_not_stop_the_others(pact, world):
    pact.save()
    pact.save("wifi", WIFI, template="Other")
    cable, wifi = pact.used(CABLE), pact.used(WIFI)
    world.day = 80
    real, first = world.answer, []

    def answer():
        if not first:
            first.append(True)
            return Answer(Outcome.REFUSED, reason="because")
        return real()

    world.answer = answer
    with pytest.raises(CertificateRequestRefused):
        pact.daily()
    assert pact.used(CABLE) == cable
    assert pact.used(WIFI) != wifi
    assert world.requests == 4


def test_a_damaged_note_does_not_stop_anything(pact, world):
    pact.save()
    (note,) = utils.CERTIFICATES_DIR.glob("*/renewal.json")
    for text in ("", "[]", '{"attempt": 1}', "{"):
        note.write_text(text)
        assert pact.info().attempted == ""
    world.day = 80
    assert pact.daily() is True


def test_other_profiles_are_left_alone(pact, pki, caplog):
    certificate, key = pki.pair()
    settings = {"identity": "host/pc1", "client_cert": str(certificate), "private_key": str(key), "check_server": False}
    pact.profiles.save(Profile(name="own", target=CABLE, scope=Scope.MACHINE, connector="certificate", settings=settings))
    calls = len(pact.backend.calls)
    assert pact.service.certificates(USER) == []
    assert pact.daily() is False
    assert len(pact.backend.calls) == calls


def test_a_profile_is_not_for_users(pact, ca):
    profile = Profile(name="me", target=CABLE, scope=Scope.USER, connector=EnrolledCertificateSSO.name, settings=settings_for(ca))
    with pytest.raises(InvalidProfile) as caught:
        pact.profiles.save(profile)
    assert "scope" in [p.field for p in caught.value.problems]
    assert pact.profiles.names() == []


def test_nothing_is_asked_while_a_change_is_made(pact, world):
    """The CA can take minutes, so other changes go on meanwhile."""
    pact.save()
    world.day = 80
    busy = []
    real = world.answer

    def answer():
        busy.append(pact.service._changing.locked())
        return real()

    world.answer = answer
    pact.daily()
    assert busy == [False]
    assert pact.profiles.status("cable").state is State.CONNECTED


# --- the machine's DNS name in Active Directory (#72) ---------------------------------------------------


class FakeDnsHostName:
    """What ``pact.enrollment.dns_name.DnsHostName`` would find and do."""

    def __init__(self, controller, found="pc1"):
        self.controller = controller
        self.found = found
        self.fixes = 0

    def look(self):
        return DnsName("PC1$", self.found, FQDN)

    def fix(self):
        self.fixes += 1
        changed, self.found = self.found != FQDN, FQDN
        return changed


@pytest.fixture
def dns(pact, monkeypatch):
    made = []

    def make(controller):
        made.append(FakeDnsHostName(controller))
        return made[-1]

    monkeypatch.setattr(pact.service, "_dns_host_name", make)
    return made


def test_the_dns_name_needs_a_profile_that_names_a_controller(pact, dns):
    with pytest.raises(NoDomainController):
        pact.service.dns_name(ROOT)
    with pytest.raises(NoDomainController):
        pact.service.fix_dns_name(ROOT)
    assert dns == []


def test_the_dns_name_is_asked_of_the_profiles_controller(pact, world, dns):
    pact.save()
    pact.save("wifi", WIFI, controller="dc2.example.org")
    assert pact.service.dns_name(ROOT) == DnsName("PC1$", "pc1", FQDN)
    assert pact.service.fix_dns_name(ROOT) is True
    assert dns[-1].fixes == 1
    assert {made.controller for made in dns} == {"dc1.example.org"}  # cable comes first by name


def test_the_dns_name_takes_an_administrator(pact, dns):
    pact.save()
    pact.allowed.remove(Right.ALL)
    for call in (pact.service.dns_name, pact.service.fix_dns_name):
        with pytest.raises(AccessDenied):
            call(USER)
    assert dns == []


# --- a network that refuses the new certificate later (#73) ------------------------------------------


@pytest.fixture(params=["cable out", "another connection in use"])
def untested(request, pact, world):
    """Renewed while the cable profile wasn't in use. Gives the certificate before and the new one."""
    pact.save()
    before = pact.used()
    world.day = 80
    if request.param == "cable out":
        pact.backend.away.add(CABLE)
        del pact.backend.in_use[CABLE]
    else:  # a user is logged in with their own connection
        pact.profiles.connects = lambda target, owner: False
        pact.backend.in_use[CABLE] = "other"
    assert pact.daily() is True
    pact.profiles.connects = lambda target, owner: True
    new = pact.used()
    assert new != before
    assert pact.info().untested == ("cable",)
    return SimpleNamespace(before=before, new=new)


def test_the_first_login_that_works_ends_it(pact, untested):
    pact.backend.autoconnect(CABLE, MACHINE)  # the cable is plugged in, or the user logs out
    pact.service.settle()
    info = pact.info()
    assert (info.untested, info.refused) == ((), ())
    assert pact.used() == untested.new


def test_a_later_refusal_puts_the_one_before_back(pact, world, untested, caplog):
    pact.backend.refused_files.add(untested.new)
    pact.backend.autoconnect(CABLE, MACHINE)
    with caplog.at_level(logging.WARNING):
        pact.service.settle()
    assert "refused the new certificate" in caplog.text and "goes back to the one it used before" in caplog.text
    assert pact.used() == untested.before
    assert pact.backend.in_use == {CABLE: MACHINE}
    info = pact.info()
    assert (info.untested, info.refused) == ((), ("cable",))
    assert info.problem.field == "cable" and "rejected" in info.problem.message()
    assert info.previous_expires < info.expires

    calls = len(pact.backend.calls)
    pact.service.settle()  # nothing more to do
    assert len(pact.backend.calls) == calls

    # As after a refusal during the renewal, the next daily run tries the new one again.
    world.day = 81
    with pytest.raises(AuthenticationFailed):
        pact.daily()
    assert pact.used() == untested.before
    pact.backend.refused_files.clear()
    assert pact.daily() is False
    assert pact.used() == untested.new
    assert pact.info().refused == ()


def test_no_answer_says_nothing_about_the_certificate(pact, untested):
    pact.backend.errors[CABLE, MACHINE] = AuthenticationTimeout(interface="eno1", seconds=75)
    pact.backend.autoconnect(CABLE, MACHINE)
    pact.service.settle()
    assert pact.used() == untested.new
    assert pact.info().untested == ("cable",)  # still waiting for a login that tells


def test_an_expired_certificate_isnt_put_back(pact, world, untested, caplog):
    world.day = 90  # the one before expired on day 89
    pact.backend.refused_files.add(untested.new)
    pact.backend.autoconnect(CABLE, MACHINE)
    with caplog.at_level(logging.ERROR):
        pact.service.settle()
    assert "there is no valid certificate it used before" in caplog.text
    assert pact.used() == untested.new
    info = pact.info()
    assert (info.untested, info.refused) == ((), ())
    assert "rejected" in info.problem.message()


def test_when_both_are_refused_nothing_is_tried_in_turn(pact, untested, caplog):
    pact.backend.refused_files |= {untested.new, untested.before}
    pact.backend.autoconnect(CABLE, MACHINE)
    with caplog.at_level(logging.ERROR):
        pact.service.settle()
    assert "doesn't log in with the certificate it used before either" in caplog.text
    assert pact.used() == untested.new  # where the backend went back to (Q39), and where it stays
    assert pact.info().untested == ()
    calls = len(pact.backend.calls)
    for _ in range(3):
        pact.service.settle()
    assert len(pact.backend.calls) == calls


def test_it_is_remembered_across_a_restart(pact, untested):
    restarted = Service(pact.profiles, Access(lambda caller, right: True), pact.service._switcher)
    pact.backend.refused_files.add(untested.new)
    pact.backend.autoconnect(CABLE, MACHINE)
    restarted.settle()
    assert pact.used() == untested.before


def test_a_profile_that_is_deleted_is_forgotten(pact, untested):
    pact.save("wifi", WIFI)  # shares the certificate
    pact.service.delete(ROOT, "cable")
    pact.service.settle()
    (enrolled,) = pact.service._enrolled()
    assert enrolled.certificate.untested() == ()


def test_a_profile_that_logged_in_with_it_before_isnt_untested(pact):
    pact.save()
    pact.backend.away.add(CABLE)
    del pact.backend.in_use[CABLE]
    assert pact.daily() is False  # applied again, with the same certificate
    assert pact.info().untested == ()


def test_without_a_note_the_one_before_is_put_back(pact, untested, monkeypatch):
    """As for a profile from a version before #73, which noted no certificate per profile."""
    (enrolled,) = pact.service._enrolled()
    path = enrolled.certificate.store.directory / "renewal.json"
    record = json.loads(path.read_text())
    del record["worked"]
    path.write_text(json.dumps(record))
    pact.backend.refused_files.add(untested.new)
    pact.backend.autoconnect(CABLE, MACHINE)
    pact.service.settle()
    assert pact.used() == untested.before
