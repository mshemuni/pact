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

from pardus_connector import utils
from pardus_connector.backends import Owner, State, Target
from pardus_connector.connectors import EapMethod, Scope, discover
from pardus_connector.connectors.certificate import Certificate
from pardus_connector.connectors.enrolled import EnrolledCertificateSSO
from pardus_connector.daemon.access import Access, Caller, Right
from pardus_connector.daemon.screen import Screen
from pardus_connector.daemon.service import OpenFile, Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.enrollment import AdcsSource, Answer, Connection, EnrollmentSource, Outcome
from pardus_connector.enrollment.dns_name import DnsName
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.enrollment.requested import Validity
from pardus_connector.enrollment.utils import Checker
from pardus_connector.errors import (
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
from pardus_connector.profiles import Profile, Profiles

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

    def request(self, csr, key):
        assert key.is_file()
        self.world.requests += 1
        self.world.csr = x509.load_der_x509_csr(csr)
        return self.world.answer()

    def ask_again(self, pending):
        assert pending.request_id == "42"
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
    def connect(self, current=None):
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
def daemon(world, tmp_path):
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


@pytest.mark.parametrize("field", ["ca_host", "controller"])
@pytest.mark.parametrize("value", ["10.0.0.5", "fd00::5"])
def test_an_ip_address_is_no_name(ca, field, value):
    """Kerberos goes by names (#128). A stored profile with one is applied, as it may work."""
    settings = settings_for(ca, **{field: value})
    (problem,) = EnrolledCertificateSSO().save_problems(settings)
    assert problem.field == field and problem.message().startswith("must be a name, not an IP address")
    assert EnrolledCertificateSSO().save_problems(settings_for(ca)) == []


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


def test_saving_requests_a_certificate_and_connects(daemon, world):
    assert daemon.save() is True
    eap = daemon.backend.profiles[CABLE, MACHINE]
    assert (eap.method, eap.identity) == (EapMethod.TLS, f"host/{FQDN}")
    assert eap.client_cert.is_file() and eap.private_key.parent == eap.client_cert.parent
    assert daemon.backend.logins == [(CABLE, MACHINE)]
    info = daemon.info()
    assert info.profiles == ("cable",)
    assert info.expires and info.attempted and info.problem is None
    assert not (info.expired or info.overdue or info.requested)


def test_the_identity_can_be_given(daemon):
    daemon.save(identity="PC1$")
    assert daemon.backend.profiles[CABLE, MACHINE].identity == "PC1$"


def test_checking_a_profile_requests_nothing(daemon, world):
    daemon.save()
    assert daemon.service.check(ROOT, daemon.service.read(ROOT, "cable"), {}) == []
    assert world.requests == 1


def test_an_unreachable_ca_is_reported_and_asked_again_the_next_day(daemon, world):
    world.reachable = False
    with pytest.raises(EnrollmentFailed):
        daemon.save()
    assert daemon.profiles.names() == ["cable"]  # kept, for the daily run
    assert daemon.info().problem.message() == "ca1.example.org\\Example CA couldn't be asked for the certificate: no answer"
    with pytest.raises(EnrollmentFailed):
        daemon.daily()
    assert daemon.backend.profiles == {}
    world.reachable = True
    assert daemon.daily() is True
    assert daemon.backend.in_use == {CABLE: MACHINE}


def test_a_request_that_waits_for_approval_is_fetched_later(daemon, world):
    world.outcome = Outcome.WAITING
    with pytest.raises(CertificateRequestWaiting):
        daemon.save()
    assert daemon.info().request_id == "42"
    with pytest.raises(CertificateRequestWaiting):
        daemon.daily()
    world.outcome = Outcome.ISSUED
    assert daemon.daily() is True
    assert (world.requests, world.fetches) == (1, 2)
    assert daemon.backend.in_use == {CABLE: MACHINE}
    assert daemon.info().request_id == ""


def test_changing_a_working_profile_to_a_ca_that_fails_keeps_the_old_one(daemon, world):
    daemon.save()
    before = daemon.used()
    world.outcome = Outcome.REFUSED
    with pytest.raises(CertificateRequestRefused):
        daemon.save(template="Other")
    assert daemon.profiles.load("cable").settings["template"] == "Machine"
    assert daemon.used() == before
    assert daemon.daily() is False


# --- sharing ------------------------------------------------------------------------------------------


def test_profiles_with_the_same_ca_share_a_certificate(daemon, world):
    daemon.save()
    daemon.save("wifi", WIFI, renew_at=50)
    assert world.requests == 1
    assert daemon.used(CABLE) == daemon.used(WIFI)
    assert daemon.info().profiles == ("cable", "wifi")
    world.day = 43  # 44 of 90 days have passed: due for neither
    assert daemon.daily() is False
    world.day = 45  # due at the smaller of the two shares, 50%
    assert daemon.daily() is True
    assert world.requests == 2
    assert daemon.used(CABLE) == daemon.used(WIFI)


def test_another_template_has_its_own_certificate(daemon, world):
    daemon.save()
    daemon.save("wifi", WIFI, template="Other")
    assert world.requests == 2
    assert daemon.used(CABLE) != daemon.used(WIFI)
    assert len(daemon.service.certificates(USER)) == 2


# --- when ---------------------------------------------------------------------------------------------


def test_nothing_happens_before_it_is_due(daemon, world):
    daemon.save()
    before, calls = daemon.used(), len(daemon.backend.logins)
    world.day = 78  # 79 of 90 days have passed: less than 90%
    assert daemon.daily() is False
    assert (world.requests, daemon.used(), len(daemon.backend.logins)) == (1, before, calls)


def test_a_due_certificate_is_renewed_with_a_new_key(daemon, world):
    daemon.save()
    before = daemon.backend.profiles[CABLE, MACHINE]
    world.day = 80  # 81 of 90 days have passed: 90%
    assert daemon.daily() is True
    after = daemon.backend.profiles[CABLE, MACHINE]
    assert after.client_cert != before.client_cert
    assert after.private_key.read_bytes() != before.private_key.read_bytes()
    assert before.client_cert.is_file()  # nothing is deleted
    assert daemon.backend.in_use == {CABLE: MACHINE}
    assert daemon.daily() is False


def test_the_share_can_be_set(daemon, world):
    daemon.save(renew_at=50)
    world.day = 43  # 44 of 90 days have passed
    assert daemon.daily() is False
    world.day = 44.1
    assert daemon.daily() is True


def test_with_a_small_share_a_day_old_certificate_is_due(daemon, world):
    daemon.save(renew_at=0.5)  # issued a day ago: 1 of 90 days has passed
    assert world.requests == 1
    assert daemon.daily() is True
    assert world.requests == 2


def test_after_a_month_off_the_certificate_has_expired_and_is_renewed(daemon, world):
    daemon.save()
    world.day = 120
    info = daemon.info()
    assert info.expired and info.overdue
    assert daemon.daily() is True
    info = daemon.info()
    assert not (info.expired or info.overdue)
    assert daemon.backend.in_use == {CABLE: MACHINE}


def test_saving_with_an_expired_certificate_requests_another(daemon, world):
    daemon.save()
    world.day = 120
    daemon.save(renew_at=20)
    assert world.requests == 2


def test_an_administrator_can_renew_at_any_time(daemon, world):
    daemon.save()
    before = daemon.used()
    assert daemon.service.renew(ROOT, due=False) is True
    assert daemon.used() != before


def test_renewing_and_clearing_take_an_administrator(daemon, world):
    daemon.save()
    daemon.allowed.remove(Right.ALL)
    with pytest.raises(AccessDenied):
        daemon.service.renew(USER, due=False)
    with pytest.raises(AccessDenied):
        daemon.service.clear_request(USER, "cable")
    assert world.requests == 1


# --- when it fails ----------------------------------------------------------------------------------------


def test_a_failed_renewal_keeps_the_old_certificate(daemon, world, caplog):
    daemon.save()
    before = daemon.used()
    world.day, world.outcome = 80, Outcome.REFUSED
    for _ in range(2):  # every day
        caplog.clear()
        with caplog.at_level(logging.ERROR), pytest.raises(CertificateRequestRefused):
            daemon.daily()
        assert "refused the certificate request: because" in caplog.text
    assert daemon.used() == before
    assert daemon.backend.in_use == {CABLE: MACHINE}
    assert not daemon.info().overdue
    world.day = 82.5  # more than 2 days after it was due
    assert daemon.info().overdue


def test_an_expired_certificate_without_the_ca_is_explained(daemon, world, caplog):
    daemon.save()
    calls = len(daemon.backend.calls)
    world.day, world.reachable = 120, False
    with caplog.at_level(logging.ERROR), pytest.raises(EnrollmentFailed):
        daemon.daily()
    assert "has expired" in caplog.text and "another network" in caplog.text
    assert not [call for call in daemon.backend.calls[calls:] if call[0] in ("apply", "connect")]


def test_the_network_refuses_the_new_certificate(daemon, world):
    daemon.save()
    daemon.save("wifi", WIFI)
    before = daemon.used()
    world.day = 80
    daemon.backend.errors[CABLE, MACHINE] = AuthenticationFailed(interface="eno1", reason="rejected")
    with pytest.raises(AuthenticationFailed):
        daemon.daily()
    assert daemon.used(CABLE) == before  # put back
    assert daemon.backend.in_use[CABLE] == MACHINE
    assert daemon.used(WIFI) != before  # the other profile uses the new one
    info = daemon.info()
    assert info.refused == ("cable",)
    assert info.problem.field == "cable" and "rejected" in info.problem.message()
    assert info.previous_expires < info.expires

    # The next day, the same certificate is tried again, and no other is requested.
    with pytest.raises(AuthenticationFailed):
        daemon.daily()
    assert world.requests == 2
    daemon.backend.errors.clear()
    assert daemon.daily() is False
    assert daemon.used(CABLE) == daemon.used(WIFI)
    info = daemon.info()
    assert info.refused == () and info.problem is None


def test_applying_by_hand_also_settles_a_refusal(daemon, world):
    daemon.save()
    world.day = 80
    daemon.backend.fail = True
    with pytest.raises(AuthenticationFailed):
        daemon.daily()
    daemon.backend.fail = False
    assert daemon.service.apply(ROOT, "cable") is True
    assert daemon.info().refused == ()


def test_a_certificate_that_fails_the_checks_stops_the_daily_requests(daemon, world):
    daemon.save()
    before = daemon.used()
    world.day, world.names = 80, ("other.example.org",)
    with pytest.raises(CertificateRejected):
        daemon.daily()
    for _ in range(3):
        with pytest.raises(RenewalStopped):
            daemon.daily()
    assert world.requests == 2
    assert daemon.used() == before
    assert "can't be used" in daemon.info().problem.message()  # still says why
    world.names = (FQDN,)
    assert daemon.service.renew(ROOT, due=False) is True
    assert daemon.used() != before


def test_an_unclear_answer_stops_every_request_until_it_is_cleared(daemon, world):
    daemon.save()
    world.day, world.outcome = 80, Outcome.UNCLEAR
    with pytest.raises(CertificateOutcomeUnknown):
        daemon.daily()
    world.outcome = Outcome.ISSUED
    for due in (True, False):
        with pytest.raises(CertificateRequestPending):
            daemon.service.renew(ROOT, due)
    info = daemon.info()
    assert info.requested and not info.request_id
    assert "because" in info.problem.message()
    daemon.service.clear_request(ROOT, "cable")
    assert daemon.info().requested == ""
    assert daemon.daily() is True
    with pytest.raises(NoCertificateRequest):
        daemon.service.clear_request(ROOT, "cable")


def test_a_daemon_that_stopped_before_using_the_new_one_catches_up(daemon, world, monkeypatch):
    daemon.save()
    before = daemon.used()
    world.day = 80
    with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(daemon.profiles, "apply", lambda profile: (_ for _ in ()).throw(KeyboardInterrupt))
        daemon.daily()
    assert daemon.used() == before
    assert daemon.daily() is False  # not due
    assert daemon.used() != before


def test_one_failing_certificate_does_not_stop_the_others(daemon, world):
    daemon.save()
    daemon.save("wifi", WIFI, template="Other")
    cable, wifi = daemon.used(CABLE), daemon.used(WIFI)
    world.day = 80
    real, first = world.answer, []

    def answer():
        if not first:
            first.append(True)
            return Answer(Outcome.REFUSED, reason="because")
        return real()

    world.answer = answer
    with pytest.raises(CertificateRequestRefused):
        daemon.daily()
    assert daemon.used(CABLE) == cable
    assert daemon.used(WIFI) != wifi
    assert world.requests == 4


def test_a_damaged_note_does_not_stop_anything(daemon, world):
    daemon.save()
    (note,) = utils.CERTIFICATES_DIR.glob("*/renewal.json")
    for text in ("", "[]", '{"attempt": 1}', "{"):
        note.write_text(text)
        assert daemon.info().attempted == ""
    world.day = 80
    assert daemon.daily() is True


def test_other_profiles_are_left_alone(daemon, pki, caplog):
    certificate, key = pki.pair()
    settings = {"identity": "host/pc1", "client_cert": str(certificate), "private_key": str(key), "check_server": False}
    daemon.profiles.save(Profile(name="own", target=CABLE, scope=Scope.MACHINE, connector="certificate", settings=settings))
    calls = len(daemon.backend.calls)
    assert daemon.service.certificates(USER) == []
    assert daemon.daily() is False
    assert len(daemon.backend.calls) == calls


def test_a_profile_is_not_for_users(daemon, ca):
    profile = Profile(name="me", target=CABLE, scope=Scope.USER, connector=EnrolledCertificateSSO.name, settings=settings_for(ca))
    with pytest.raises(InvalidProfile) as caught:
        daemon.profiles.save(profile)
    assert "scope" in [p.field for p in caught.value.problems]
    assert daemon.profiles.names() == []


def test_nothing_is_asked_while_a_change_is_made(daemon, world):
    """The CA can take minutes, so other changes go on meanwhile."""
    daemon.save()
    world.day = 80
    busy = []
    real = world.answer

    def answer():
        busy.append(daemon.service._changing.locked())
        return real()

    world.answer = answer
    daemon.daily()
    assert busy == [False]
    assert daemon.profiles.status("cable").state is State.CONNECTED


# --- the machine's DNS name in Active Directory (#72) ---------------------------------------------------


class FakeDnsHostName:
    """What ``pardus_connector.enrollment.dns_name.DnsHostName`` would find and do."""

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
def dns(daemon, monkeypatch):
    made = []

    def make(controller):
        made.append(FakeDnsHostName(controller))
        return made[-1]

    monkeypatch.setattr(daemon.service, "_dns_host_name", make)
    return made


def test_the_dns_name_needs_a_profile_that_names_a_controller(daemon, dns):
    with pytest.raises(NoDomainController):
        daemon.service.dns_name(ROOT)
    with pytest.raises(NoDomainController):
        daemon.service.fix_dns_name(ROOT)
    assert dns == []


def test_the_dns_name_is_asked_of_the_profiles_controller(daemon, world, dns):
    daemon.save()
    daemon.save("wifi", WIFI, controller="dc2.example.org")
    assert daemon.service.dns_name(ROOT) == DnsName("PC1$", "pc1", FQDN)
    assert daemon.service.fix_dns_name(ROOT) is True
    assert dns[-1].fixes == 1
    assert {made.controller for made in dns} == {"dc1.example.org"}  # cable comes first by name


def test_the_dns_name_takes_an_administrator(daemon, dns):
    daemon.save()
    daemon.allowed.remove(Right.ALL)
    for call in (daemon.service.dns_name, daemon.service.fix_dns_name):
        with pytest.raises(AccessDenied):
            call(USER)
    assert dns == []


# --- a network that refuses the new certificate later (#73) ------------------------------------------


@pytest.fixture(params=["cable out", "another connection in use"])
def untested(request, daemon, world):
    """Renewed while the cable profile wasn't in use. Gives the certificate before and the new one."""
    daemon.save()
    before = daemon.used()
    world.day = 80
    if request.param == "cable out":
        daemon.backend.away.add(CABLE)
        del daemon.backend.in_use[CABLE]
    else:  # a user is logged in with their own connection
        daemon.profiles.connects = lambda target, owner: False
        daemon.backend.in_use[CABLE] = "other"
    assert daemon.daily() is True
    daemon.profiles.connects = lambda target, owner: True
    new = daemon.used()
    assert new != before
    assert daemon.info().untested == ("cable",)
    return SimpleNamespace(before=before, new=new)


def test_the_first_login_that_works_ends_it(daemon, untested):
    daemon.backend.autoconnect(CABLE, MACHINE)  # the cable is plugged in, or the user logs out
    daemon.service.settle()
    info = daemon.info()
    assert (info.untested, info.refused) == ((), ())
    assert daemon.used() == untested.new


@pytest.mark.parametrize("retries", [False, True])  # NetworkManager may be connecting again, as after a logout
def test_a_later_refusal_puts_the_one_before_back(daemon, world, untested, caplog, retries):
    daemon.backend.retries = retries
    daemon.backend.refused_files.add(untested.new)
    daemon.backend.autoconnect(CABLE, MACHINE)
    with caplog.at_level(logging.WARNING):
        daemon.service.settle()
    assert "refused the new certificate" in caplog.text and "goes back to the one it used before" in caplog.text
    assert daemon.used() == untested.before
    assert daemon.backend.in_use == {CABLE: MACHINE}
    info = daemon.info()
    assert (info.untested, info.refused) == ((), ("cable",))
    assert info.problem.field == "cable" and "rejected" in info.problem.message()
    assert info.previous_expires < info.expires

    calls = len(daemon.backend.calls)
    daemon.service.settle()  # nothing more to do
    assert len(daemon.backend.calls) == calls

    # As after a refusal during the renewal, the next daily run tries the new one again.
    world.day = 81
    with pytest.raises(AuthenticationFailed):
        daemon.daily()
    assert daemon.used() == untested.before
    daemon.backend.refused_files.clear()
    assert daemon.daily() is False
    assert daemon.used() == untested.new
    assert daemon.info().refused == ()


@pytest.mark.parametrize("retries", [False, True])
def test_no_answer_says_nothing_about_the_certificate(daemon, untested, retries):
    daemon.backend.retries = retries
    daemon.backend.errors[CABLE, MACHINE] = AuthenticationTimeout(interface="eno1", seconds=75)
    daemon.backend.autoconnect(CABLE, MACHINE)
    daemon.service.settle()
    assert daemon.used() == untested.new
    assert daemon.info().untested == ("cable",)  # still waiting for a login that tells


def test_an_expired_certificate_isnt_put_back(daemon, world, untested, caplog):
    world.day = 90  # the one before expired on day 89
    daemon.backend.refused_files.add(untested.new)
    daemon.backend.autoconnect(CABLE, MACHINE)
    with caplog.at_level(logging.ERROR):
        daemon.service.settle()
    assert "there is no valid certificate it used before" in caplog.text
    assert daemon.used() == untested.new
    info = daemon.info()
    assert (info.untested, info.refused) == ((), ())
    assert "rejected" in info.problem.message()


@pytest.mark.parametrize("retries", [False, True])
def test_when_both_are_refused_nothing_is_tried_in_turn(daemon, untested, caplog, retries):
    daemon.backend.retries = retries
    daemon.backend.refused_files |= {untested.new, untested.before}
    daemon.backend.autoconnect(CABLE, MACHINE)
    with caplog.at_level(logging.ERROR):
        daemon.service.settle()
    assert "doesn't log in with the certificate it used before either" in caplog.text
    assert daemon.used() == untested.new  # where the backend went back to (Q39), and where it stays
    assert daemon.info().untested == ()
    calls = len(daemon.backend.calls)
    for _ in range(3):
        daemon.service.settle()
    assert len(daemon.backend.calls) == calls


def test_it_is_remembered_across_a_restart(daemon, untested):
    restarted = Service(daemon.profiles, Access(lambda caller, right: True), daemon.service._switcher)
    daemon.backend.refused_files.add(untested.new)
    daemon.backend.autoconnect(CABLE, MACHINE)
    restarted.settle()
    assert daemon.used() == untested.before


def test_a_profile_that_is_deleted_is_forgotten(daemon, untested):
    daemon.save("wifi", WIFI)  # shares the certificate
    daemon.service.delete(ROOT, "cable")
    daemon.service.settle()
    (enrolled,) = daemon.service._enrolled()
    assert enrolled.certificate.untested() == ()


def test_a_profile_that_logged_in_with_it_before_isnt_untested(daemon):
    daemon.save()
    daemon.backend.away.add(CABLE)
    del daemon.backend.in_use[CABLE]
    assert daemon.daily() is False  # applied again, with the same certificate
    assert daemon.info().untested == ()


def test_without_a_note_the_one_before_is_put_back(daemon, untested, monkeypatch):
    """As for a profile from a version before #73, which noted no certificate per profile."""
    (enrolled,) = daemon.service._enrolled()
    path = enrolled.certificate.store.directory / "renewal.json"
    record = json.loads(path.read_text())
    del record["worked"]
    path.write_text(json.dumps(record))
    daemon.backend.refused_files.add(untested.new)
    daemon.backend.autoconnect(CABLE, MACHINE)
    daemon.service.settle()
    assert daemon.used() == untested.before
