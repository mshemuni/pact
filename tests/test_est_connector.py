"""The connector ``est-certificate`` and the password it needs (#120): profiles, the daemon and what people see.

The EST server is ``fake_est``, NetworkManager a fake backend.
"""

import dataclasses
import logging
from types import SimpleNamespace

import click
import pytest
from click.testing import CliRunner
from conftest import Authority
from fake_client import FakeClient
from fake_est import PASSWORD, USER, EstServer
from fakes import Dummy, FakeBackend
from test_est import Clock, talk

from pardus_connector import errors, utils
from pardus_connector.backends import Owner, Target
from pardus_connector.cli.__main__ import run
from pardus_connector.client import CertificateInfo, Defaults
from pardus_connector.connectors import EapMethod, Scope, discover
from pardus_connector.connectors.enrolled import EnrolledCertificateSSO, RequestedCertificate
from pardus_connector.connectors.est import EstCertificate
from pardus_connector.daemon import wire
from pardus_connector.daemon.access import Access, Caller, Right
from pardus_connector.daemon.screen import Screen
from pardus_connector.daemon.service import OpenFile, Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.enrollment import EstSource, kerberos
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.errors import (
    CertificateRequestWaitingUnnumbered,
    EnrollmentFailed,
    EnrollmentPasswordRefused,
    InvalidProfile,
    NoDomainController,
)
from pardus_connector.frontends import notices
from pardus_connector.frontends.form import Form, save
from pardus_connector.frontends.texts import Texts
from pardus_connector.passwords import StoredPassword
from pardus_connector.profiles import Profile, Profiles

FQDN = "pc1.example.org"
ROOT = Caller(0)
CABLE, WIFI, MACHINE = Target.wired("eno1"), Target.wifi("Corp"), Owner.machine()
WAIT = (202, {"Retry-After": "3600"}, b"")


@pytest.fixture(autouse=True)
def directories(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "RUNTIME_DIR", "BACKUP_DIR", "CERTIFICATES_DIR", "PASSWORDS_DIR"):
        monkeypatch.setattr(utils, name, tmp_path / name)
    monkeypatch.setattr(enrollment_utils, "KEYTAB", tmp_path / "krb5.keytab")
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: FQDN)


@pytest.fixture
def server(pki, ca):
    server = EstServer(pki, ca, Authority(pki, "EST CA"))
    yield server
    server.close()


@pytest.fixture
def daemon(server, tmp_path):
    """The daemon's service with the EST server, and what is around it."""
    clock = Clock()

    class Est(EstCertificate):
        def source(self, settings):
            return EstSource(super().source(settings).settings, talk, now=clock)

        def certificate(self, settings):
            return MachineCertificate(self.source(settings), str(self.with_defaults(settings)["dns_name"] or ""), clock)

    backend = FakeBackend()
    profiles = Profiles(backend, {Est.name: Est, Dummy.name: Dummy})
    switcher = Switcher(profiles, backend, Screen(list), lambda *_: None)
    profiles.connects = switcher.connects
    service = Service(profiles, Access(lambda caller, right: right in {Right.OWN, Right.ALL}), switcher)

    def save(name="cable", target=CABLE, connector=Est.name, **changes):
        settings = {"est_server": server.address, "est_user": USER, "password": PASSWORD, "check_server": False} | changes
        settings = {key: value for key, value in settings.items() if value is not None}
        with server.ca.file.open("rb") as issuer, server.own_ca.file.open("rb") as own_ca:
            files = {"issuer": OpenFile("ca.pem", issuer.fileno()), "est_ca": OpenFile("est.pem", own_ca.fileno())}
            profile = Profile(name=name, target=target, scope=Scope.MACHINE, connector=connector, settings=settings)
            return service.save(ROOT, profile, files)

    return SimpleNamespace(
        service=service, backend=backend, profiles=profiles, save=save, clock=clock,
        info=lambda: service.certificates(ROOT)[0], daily=lambda: service.renew(ROOT, due=True),
        eap=lambda target=CABLE: backend.profiles[target, MACHINE],
        passwords=lambda: sorted(path.name for path in (tmp_path / "PASSWORDS_DIR").glob("*")),
        stored=lambda user=USER, at=server.address: StoredPassword(at, user),
    )  # fmt: skip


# --- the connector ----------------------------------------------------------------------------------


def settings_for(ca, **changes):
    return {
        "est_server": "est.example.org", "est_ca": str(ca.file), "issuer": str(ca.file), "est_user": USER,
        "check_server": False,
    } | changes  # fmt: skip


def test_what_it_declares():
    assert discover()["est-certificate"] is EstCertificate
    assert issubclass(EstCertificate, RequestedCertificate) and issubclass(EnrolledCertificateSSO, RequestedCertificate)
    assert EstCertificate.scopes == {Scope.MACHINE} and not EstCertificate.from_directory
    names = {f.name for f in EstCertificate.fields}
    assert not names & {"client_cert", "private_key", "controller", "ca_host", "ca_name", "template"}
    assert [f.name for f in EstCertificate.fields if f.secret] == ["password"]


def test_good_settings_have_no_problems_and_need_no_network(ca):
    connector = EstCertificate()
    assert connector.validate(settings_for(ca)) == []
    full = settings_for(ca, est_label="pcs", dns_name="PC7.example.org", key_size=4096, est_server="Est.example.org:443")
    assert connector.validate(full) == []
    source = connector.source(full)
    assert (source.name, source.key_size, source.dns_name()) == ("est.example.org/pcs", 4096, "pc7.example.org")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("est_server", None), ("est_server", "https://est.example.org"), ("est_server", "est:99999"), ("est_label", "a/b"),
        ("est_label", "cacerts"), ("est_ca", None), ("issuer", None), ("est_user", None), ("est_user", "a:b"),
        ("est_user", " a"), ("est_user", "a\nb"), ("dns_name", "pc 1"), ("key_size", 1024), ("renew_at", 0),
        ("password", " x"), ("template", "Machine"),
    ],
)  # fmt: skip
def test_bad_settings_are_found(ca, field, value):
    assert [p.field for p in EstCertificate().validate(settings_for(ca, **{field: value}))] == [field]


@pytest.mark.parametrize("field", ["est_ca", "issuer"])
def test_files_that_hold_no_certificate(ca, tmp_path, field):
    (tmp_path / "no.pem").write_text("no")
    (problem,) = EstCertificate().validate(settings_for(ca, **{field: str(tmp_path / "no.pem")}))
    assert (problem.field, problem.message()) == (field, "not a certificate: use PEM or DER")


def test_only_saving_needs_the_password(ca, tmp_path):
    connector = EstCertificate()
    assert [(p.field, p.message()) for p in connector.save_problems(settings_for(ca))] == [("password", "required")]
    assert connector.save_problems(settings_for(ca, password="x")) == []
    (tmp_path / "no.pem").write_text("no")
    wrong = settings_for(ca, password="x", ca_cert=str(tmp_path / "no.pem"), check_server=True, server_name="r")
    assert [p.field for p in connector.save_problems(wrong)] == ["ca_cert"]


@pytest.mark.parametrize("wrong", [{}, {"est_server": 5}, {"est_server": None, "est_user": None}])
def test_where_the_password_is_can_always_be_asked(wrong):
    assert EstCertificate().own_password(wrong).read() is None


# --- saving -----------------------------------------------------------------------------------------------


def test_saving_requests_a_certificate_and_connects(daemon, server):
    assert daemon.save() is True
    eap = daemon.eap()
    assert (eap.method, eap.identity) == (EapMethod.TLS, f"host/{FQDN}")
    assert eap.client_cert.is_file() and eap.private_key.parent == eap.client_cert.parent
    assert daemon.backend.logins == [(CABLE, MACHINE)]
    info = daemon.info()
    assert (info.source, info.profiles, info.problem, info.waiting) == (server.address, ("cable",), None, False)
    assert daemon.save(password=None) is False  # nothing has changed
    assert len(server.issued) == 1


def test_the_password_is_in_one_file_only(daemon, server, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    daemon.save()
    daemon.save(identity="PC1")  # with a backup of the first
    daemon.daily()
    holds = [path for path in tmp_path.rglob("*") if path.is_file() and PASSWORD.encode() in path.read_bytes()]
    assert holds == [daemon.stored().path]
    assert PASSWORD not in caplog.text + repr(daemon.eap()) + repr(daemon.profiles.load("cable"))
    assert "password" not in daemon.service.read(ROOT, "cable").settings
    assert daemon.eap().password is None  # NetworkManager doesn't get it


def test_without_a_password_nothing_is_saved(daemon, server):
    with pytest.raises(InvalidProfile) as error:
        daemon.save(password=None)
    assert [(p.field, p.message()) for p in error.value.problems] == [("password", "required")]
    assert daemon.profiles.names() == [] and server.seen == []


@pytest.mark.parametrize("change", [{"est_user": "other"}, {"est_label": "pcs"}, {"est_server": "est.example.org"}])
def test_a_password_goes_only_where_it_was_entered_for(daemon, server, change):
    daemon.save()
    server.seen.clear()
    with pytest.raises(InvalidProfile) as error:
        daemon.save(password=None, **change)
    assert [p.field for p in error.value.problems] == ["password"]
    assert server.seen == [] and daemon.stored().read() == PASSWORD


def test_a_new_password_alone_is_a_change(daemon, server):
    daemon.save()
    server.users = {USER: "n3w-pass"}
    assert daemon.save(password="n3w-pass") is True
    assert daemon.save(password="n3w-pass") is False
    daemon.clock.days = 31
    assert daemon.daily() is True
    assert daemon.stored().read() == "n3w-pass" and len(daemon.passwords()) == 1


def test_a_wrong_password_can_be_corrected(daemon, server):
    with pytest.raises(EnrollmentPasswordRefused):
        daemon.save(password="wrong-pass")
    assert daemon.profiles.names() == ["cable"]
    server.seen.clear()
    with pytest.raises(EnrollmentPasswordRefused):
        daemon.daily()
    assert server.seen == []
    assert "refused the password" in daemon.info().problem.message()
    assert daemon.save() is True
    assert daemon.info().problem is None and daemon.eap().client_cert.is_file()


def test_profiles_with_the_same_server_share_the_certificate_and_the_password(daemon, server):
    daemon.save()
    assert daemon.save("wifi", WIFI, password=None) is True
    assert len(server.issued) == 1 and daemon.eap(CABLE).client_cert == daemon.eap(WIFI).client_cert
    assert daemon.info().profiles == ("cable", "wifi")
    daemon.service.delete(ROOT, "cable")
    assert daemon.stored().read() == PASSWORD
    daemon.service.delete(ROOT, "wifi")
    assert daemon.passwords() == []


# --- when a password is deleted -------------------------------------------------------------------------------


def test_another_user_name_deletes_the_old_password(daemon, server):
    server.users["other"] = "0ther-pass"
    daemon.save()
    daemon.save(est_user="other", password="0ther-pass")
    assert daemon.passwords() == [daemon.stored("other").path.name]


def test_after_a_failed_change_only_the_old_password_is_left(daemon, server):
    daemon.save()
    with pytest.raises(EnrollmentFailed):
        daemon.save(est_server="localhost:9", password="0ther-pass")
    assert daemon.profiles.load("cable").settings["est_server"] == server.address
    assert daemon.passwords() == [daemon.stored().path.name]
    assert daemon.daily() is False


def test_another_connector_deletes_the_password(daemon):
    daemon.save()
    other = Profile(name="cable", target=CABLE, scope=Scope.MACHINE, connector="dummy", settings={"identity": "pc", "password": "x"})
    daemon.service.save(ROOT, other, {})
    assert daemon.passwords() == []


def test_the_daily_run_deletes_what_a_profile_deleted_by_hand_left(daemon):
    daemon.save()
    daemon.profiles._path("cable").unlink()
    assert daemon.passwords()
    daemon.daily()
    assert daemon.passwords() == []


@pytest.mark.parametrize("how", ["damaged", "not installed"])
def test_no_password_is_deleted_while_a_profile_cant_be_understood(daemon, how):
    daemon.save()
    if how == "damaged":
        daemon.profiles._path("cable").write_text("[profile")
    else:
        daemon.profiles._connectors = {Dummy.name: Dummy}
    daemon.daily()
    assert daemon.stored().read() == PASSWORD


# --- the daily run ---------------------------------------------------------------------------------------------------


def test_the_daily_run_renews_with_the_certificate(daemon, server):
    daemon.save()
    first = daemon.eap().client_cert
    assert daemon.daily() is False
    daemon.clock.days = 28  # of 31
    server.issue = {"days_after": 60}
    server.seen.clear()
    assert daemon.daily() is True
    assert server.requests() == ["simplereenroll"] and not any(each.login for each in server.seen)
    assert daemon.eap().client_cert != first


def test_after_the_certificate_has_expired_the_daily_run_gets_another_one(daemon, server):
    daemon.save()
    daemon.clock.days = 40
    assert daemon.info().expired
    server.issue = {"days_after": 60}
    assert daemon.daily() is True
    assert server.requests()[-1] == "simpleenroll" and not daemon.info().expired


def test_a_request_that_waits_is_shown_and_fetched_later(daemon, server):
    server.answers = [WAIT, WAIT]
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        daemon.save()
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        daemon.daily()
    info = daemon.info()
    assert info.waiting and info.requested and info.request_id == ""
    _, lines = notices.certificate(Texts("en"), info)
    assert lines[-1] == "Request: waiting for approval at the CA. pardus-connector asks for it again every day."
    assert daemon.daily() is True
    assert not daemon.info().waiting and len(server.issued) == 1 and daemon.eap().client_cert.is_file()


def test_a_domain_controller_is_only_looked_for_in_profiles_that_have_one(daemon):
    daemon.save()
    with pytest.raises(NoDomainController):
        daemon.service._controller()


# --- what travels, and what people see ----------------------------------------------------------------------------------


def test_waiting_travels():
    info = CertificateInfo("est.example.org", ("cable",), requested="2026-12-26T10:00:00+00:00", waiting=True)
    for each in (info, dataclasses.replace(info, waiting=False)):
        assert wire.unpack_certificate(wire.pack_certificate(each)) == each


@pytest.mark.parametrize("name", ["EnrollmentPasswordRefused", "EnrollmentPasswordMissing"])
def test_the_password_errors_travel(name):
    error = getattr(errors, name)(source="est.example.org", user=USER)
    same = wire.unpack_error(*(part for index, part in enumerate(wire.pack_error(error)) if index != 1))
    assert type(same) is type(error) and str(same) == str(error)
    assert "pardus-connector change PROFILE --ask-password" in str(error)


@pytest.fixture
def command(monkeypatch, ca):
    """Run ``pardus-connector`` in a terminal with a client that has this connector."""
    client = FakeClient()
    client.store._connectors = {**client.store.connectors, EstCertificate.name: EstCertificate}
    monkeypatch.setattr(MachineCertificate, "get", lambda self: None)
    monkeypatch.setattr(EstCertificate, "build", lambda self, settings, scope: None)
    monkeypatch.setattr(notices, "outsiders", list)

    def call(*arguments, typed=()):
        @click.command()
        def program():
            click.get_current_context().exit(run(arguments, client, True))

        return CliRunner(mix_stderr=False).invoke(program, input="".join(f"{line}\n" for line in typed))

    create = (
        "create", "cable", "--machine", "--wired", "eno1", "--connector", "est-certificate", "--est-server",
        "est.example.org", "--est-ca", str(ca.file), "--issuer", str(ca.file), "--est-user", USER, "--check-server", "no",
    )  # fmt: skip
    return SimpleNamespace(call=call, create=create, client=client)


def test_the_command_asks_for_the_password(command):
    result = command.call(*command.create, typed=[PASSWORD])
    assert result.exit_code == 0, result.stderr
    assert "Password at the EST server" in result.stderr
    assert PASSWORD not in result.stdout + result.stderr
    stored = StoredPassword("est.example.org", USER)
    assert stored.read() == PASSWORD
    stored.refuse(PASSWORD)
    assert command.call("change", "cable", "--ask-password", typed=["n3w-pass"]).exit_code == 0
    assert stored.read() == "n3w-pass" and not stored.is_refused()


def test_the_form_asks_for_the_password_again_for_another_server(command, ca):
    """What the window and the terminal view mark (#118, #119)."""
    client = command.client
    infos = {each.name: each for each in client.connectors()}

    def fill(profile=None, **values):
        form = Form(Texts("en"), infos, "alice", client.profiles(), profile)
        info = infos["est-certificate"]
        if profile is None:
            form.name, form.target = "cable", CABLE
            form.choose_owner(MACHINE)
        form.open(info, Defaults())
        for name, value in values.items():
            form.give(name, value)
        return form, {name: problem.message() for (_, name), problem in save(client, form, client).marks.items()}

    given = {"est_server": "est.example.org", "est_ca": str(ca.file), "issuer": str(ca.file), "est_user": USER, "check_server": False}
    assert fill(**given)[1] == {"password": "required"}
    assert client.store.names() == []
    assert fill(**given, password=PASSWORD)[1] == {}
    stored = client.store.load("cable")
    form, marks = fill(stored, renew_at="80")
    assert form.has_stored("password") and marks == {}
    assert fill(client.store.load("cable"), est_server="other.example.org")[1] == {"password": "required"}
    assert StoredPassword("est.example.org", USER).read() == PASSWORD
