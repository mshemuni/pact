"""The connector ``scep-certificate`` (#121): profiles, the daemon and what people see.

The SCEP server is ``fake_scep``, NetworkManager a fake backend.
"""

import logging
from types import SimpleNamespace

import click
import pytest
from click.testing import CliRunner
from fake_client import FakeClient
from fake_scep import AGENT, NO_FETCHER, PASSWORD, URL, ScepServer, scep_ca, server_certificate
from fakes import Dummy, FakeBackend
from test_scep import Clock

from pardus_connector import errors, utils
from pardus_connector.backends import Owner, Target
from pardus_connector.cli.__main__ import run
from pardus_connector.client import Defaults
from pardus_connector.connectors import EapMethod, Scope, discover
from pardus_connector.connectors.enrolled import RequestedCertificate
from pardus_connector.connectors.scep import ScepCertificate
from pardus_connector.daemon import wire
from pardus_connector.daemon.access import Access, Caller, Right
from pardus_connector.daemon.screen import Screen
from pardus_connector.daemon.service import OpenFile, Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.enrollment import ScepSource, kerberos
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.errors import (
    CertificateRequestWaitingUnnumbered,
    EnrollmentFailed,
    EnrollmentServerUntrusted,
    EnrollmentToolMissing,
    InvalidProfile,
    ScepRequestRefused,
)
from pardus_connector.frontends import notices
from pardus_connector.frontends.form import Form, save
from pardus_connector.frontends.texts import Texts
from pardus_connector.profiles import Profile, Profiles

FQDN = "pc1.example.org"
ROOT = Caller(0)
CABLE, WIFI, MACHINE = Target.wired("eno1"), Target.wifi("Corp"), Owner.machine()


@pytest.fixture(autouse=True)
def directories(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "RUNTIME_DIR", "BACKUP_DIR", "CERTIFICATES_DIR", "PASSWORDS_DIR"):
        monkeypatch.setattr(utils, name, tmp_path / name)
    monkeypatch.setattr(enrollment_utils, "KEYTAB", tmp_path / "krb5.keytab")
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: FQDN)


@pytest.fixture
def ca(pki):
    return scep_ca(pki)


@pytest.fixture
def server(ca):
    return ScepServer(ca)


@pytest.fixture
def daemon(server, tmp_path):
    """The daemon's service with the SCEP server, and what is around it."""
    clock = Clock()

    class Scep(ScepCertificate):
        def source(self, settings):
            return ScepSource(super().source(settings).settings, server, now=clock)

        def certificate(self, settings):
            return MachineCertificate(self.source(settings), str(self.with_defaults(settings)["dns_name"] or ""), clock)

    backend = FakeBackend()
    profiles = Profiles(backend, {Scep.name: Scep, Dummy.name: Dummy})
    switcher = Switcher(profiles, backend, Screen(list), lambda *_: None)
    profiles.connects = switcher.connects
    service = Service(profiles, Access(lambda caller, right: right in {Right.OWN, Right.ALL}), switcher)

    def save(name="cable", target=CABLE, files=None, **changes):
        settings = {"scep_url": URL, "password": PASSWORD, "check_server": False} | changes
        settings = {key: value for key, value in settings.items() if value is not None}
        given = {"issuer": server.ca.file} | (files or {})
        opened = {field: path.open("rb") for field, path in given.items()}
        try:
            profile = Profile(name=name, target=target, scope=Scope.MACHINE, connector=Scep.name, settings=settings)
            return service.save(ROOT, profile, {field: OpenFile("ca.pem", file.fileno()) for field, file in opened.items()})
        finally:
            for file in opened.values():
                file.close()

    return SimpleNamespace(
        service=service, backend=backend, profiles=profiles, save=save, clock=clock,
        info=lambda: service.certificates(ROOT)[0], daily=lambda: service.renew(ROOT, due=True),
        eap=lambda target=CABLE: backend.profiles[target, MACHINE],
        passwords=lambda: sorted(path.name for path in (tmp_path / "PASSWORDS_DIR").glob("*")),
        stored=lambda url=URL, name="": ScepSource.password_of(url, name),
    )  # fmt: skip


# --- the connector ----------------------------------------------------------------------------------


def settings_for(ca, **changes):
    return {"scep_url": URL, "issuer": str(ca.file), "check_server": False} | changes


def test_what_it_declares():
    assert discover()["scep-certificate"] is ScepCertificate
    assert issubclass(ScepCertificate, RequestedCertificate)
    assert ScepCertificate.scopes == {Scope.MACHINE} and not ScepCertificate.from_directory
    names = {f.name for f in ScepCertificate.fields}
    assert not names & {"client_cert", "private_key", "controller", "ca_host", "ca_name", "template"}
    assert [f.name for f in ScepCertificate.fields if f.secret] == ["password"]


def test_good_settings_have_no_problems_and_need_no_network(ca):
    connector = ScepCertificate()
    assert connector.validate(settings_for(ca)) == [] and connector.save_problems(settings_for(ca)) == []
    full = settings_for(
        ca, scep_url="HTTPS://Ca.example.org/a/", dns_name="PC7.example.org", key_size=4096, password="x", scep_cert=str(ca.file)
    )
    assert connector.validate(full) == []
    source = connector.source(full)
    assert (source.name, source.key_size, source.dns_name()) == ("https://ca.example.org/a", 4096, "pc7.example.org")
    assert source.settings.server_certificate == ca.file


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("scep_url", None), ("scep_url", "ca.example.org"), ("scep_url", "http://ca.example.org/?a=b"), ("issuer", None),
        ("dns_name", "pc 1"), ("key_size", 1024), ("renew_at", 0), ("password", " x"), ("password", "a'b\"c"),
        ("template", "Machine"),
    ],
)  # fmt: skip
def test_bad_settings_are_found(ca, field, value):
    assert [p.field for p in ScepCertificate().validate(settings_for(ca, **{field: value}))] == [field]


@pytest.mark.parametrize("field", ["scep_cert", "issuer"])
def test_files_that_hold_no_certificate(ca, tmp_path, field):
    (tmp_path / "no.pem").write_text("no")
    (problem,) = ScepCertificate().validate(settings_for(ca, **{field: str(tmp_path / "no.pem")}))
    assert (problem.field, problem.message()) == (field, "not a certificate: use PEM or DER")


def test_a_problem_never_shows_the_password(ca):
    (problem,) = ScepCertificate().validate(settings_for(ca, password="s3c'r\"et"))
    assert problem.message() == "can't have both ' and \" in it"


@pytest.mark.parametrize("wrong", [{}, {"scep_url": 5}, {"scep_url": None, "dns_name": None}])
def test_where_the_password_is_can_always_be_asked(wrong):
    assert ScepCertificate().own_password(wrong).read() is None


# --- saving -----------------------------------------------------------------------------------------------


def test_saving_requests_a_certificate_and_connects(daemon, server):
    assert daemon.save() is True
    eap = daemon.eap()
    assert (eap.method, eap.identity, eap.password) == (EapMethod.TLS, f"host/{FQDN}", None)
    assert daemon.backend.logins == [(CABLE, MACHINE)]
    info = daemon.info()
    assert (info.source, info.profiles, info.problem, info.waiting) == (URL, ("cable",), None, False)
    assert daemon.save(password=None) is False  # nothing has changed
    assert len(server.issued) == 1


def test_the_password_is_in_one_file_only(daemon, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    daemon.save()
    daemon.save(identity="PC1")  # with a backup of the first
    daemon.daily()
    holds = [path for path in tmp_path.rglob("*") if path.is_file() and PASSWORD.encode() in path.read_bytes()]
    assert holds == [daemon.stored().path]
    assert PASSWORD not in caplog.text + repr(daemon.eap()) + repr(daemon.profiles.load("cable"))
    assert "password" not in daemon.service.read(ROOT, "cable").settings
    daemon.service.delete(ROOT, "cable")
    assert daemon.passwords() == []


def test_a_server_that_needs_no_password(daemon, server):
    server.password = None
    assert daemon.save(password=None) is True
    assert daemon.passwords() == []


def test_a_password_goes_only_where_it_was_entered_for(daemon, server):
    daemon.save()
    with pytest.raises(ScepRequestRefused):
        daemon.save(password=None, scep_url="http://other.example.org/scep")
    assert server.seen[-1].password is None
    assert daemon.profiles.load("cable").settings["scep_url"] == URL and daemon.stored().read() == PASSWORD


def test_a_wrong_password_can_be_corrected(daemon, server):
    with pytest.raises(ScepRequestRefused):
        daemon.save(password="wr0ng")
    assert daemon.profiles.names() == ["cable"]
    assert "--ask-password" in daemon.info().problem.message()
    assert daemon.save() is True
    assert daemon.info().problem is None and daemon.eap().client_cert.is_file()


def test_a_new_password_alone_is_a_change(daemon, server):
    daemon.save()
    server.password = "n3w-pass"
    assert daemon.save(password="n3w-pass") is True
    assert daemon.save(password="n3w-pass") is False
    daemon.clock.days = 31
    server.issue = {"days_after": 60}
    assert daemon.daily() is True
    assert server.seen[-1].password == "n3w-pass" and len(daemon.passwords()) == 1


def test_profiles_with_the_same_server_and_name_share_the_certificate(daemon, server):
    daemon.save()
    assert daemon.save("wifi", WIFI, password=None) is True
    assert len(server.issued) == 1 and daemon.eap(CABLE).client_cert == daemon.eap(WIFI).client_cert
    daemon.save("wifi", WIFI, dns_name="pc1-wifi.example.org")
    assert len(server.issued) == 2 and daemon.eap(CABLE).client_cert != daemon.eap(WIFI).client_cert
    assert len(daemon.passwords()) == 2
    daemon.service.delete(ROOT, "wifi")
    assert daemon.passwords() == [daemon.stored().path.name]


def test_a_server_certificate_that_the_administrator_gives(daemon, server, pki):
    own = server_certificate(scep_ca(pki, "Other CA", 3), usage=AGENT)
    server.certificates = [own]
    with pytest.raises(EnrollmentServerUntrusted):
        daemon.save()
    assert server.seen == []
    assert daemon.save(files={"scep_cert": pki.cert_file(own, "own.pem")}) is True
    assert server.seen[0].encrypted_for == own


def test_without_strongswans_tool_the_profile_stays_and_can_be_used_later(daemon, server):
    server.look = (1, NO_FETCHER)
    with pytest.raises(EnrollmentToolMissing):
        daemon.save()
    assert daemon.profiles.names() == ["cable"] and daemon.stored().read() == PASSWORD
    server.look = None
    assert daemon.daily() is True


# --- the daily run ------------------------------------------------------------------------------------------


def test_the_daily_run_renews_with_the_certificate(daemon, server):
    daemon.save()
    first = daemon.eap().client_cert
    assert daemon.daily() is False
    daemon.clock.days = 28  # of 31
    server.issue = {"days_after": 60}
    assert daemon.daily() is True
    assert (server.seen[-1].kind, server.seen[-1].password) == ("renewal", None)
    assert daemon.eap().client_cert != first


def test_after_the_certificate_has_expired_the_daily_run_gets_another_one(daemon, server):
    daemon.save()
    daemon.clock.days = 40
    assert daemon.info().expired
    server.issue = {"days_after": 60}
    assert daemon.daily() is True
    assert (server.seen[-1].kind, server.seen[-1].password) == ("first", PASSWORD) and not daemon.info().expired


def test_a_password_that_works_only_once(daemon, server):
    """As NDES has them by default: renewing goes on, but after the certificate has expired somebody has to enter another."""
    daemon.save()
    server.password = "the next one"
    daemon.clock.days, server.issue = 28, {"days_after": 60}
    assert daemon.daily() is True
    daemon.clock.days = 70
    with pytest.raises(ScepRequestRefused, match="already used"):
        daemon.daily()
    server.issue = {"days_after": 90}
    assert daemon.save(password="the next one") is True


def test_a_request_that_waits_is_shown_and_fetched_later(daemon, server):
    server.approves = True
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        daemon.save()
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        daemon.daily()
    info = daemon.info()
    assert info.waiting and info.requested and info.request_id == ""
    _, lines = notices.certificate(Texts("en"), info)
    assert lines[-1] == "Request: waiting for approval at the CA. pardus-connector asks for it again every day."
    server.approved |= server.waiting
    assert daemon.daily() is True
    assert not daemon.info().waiting and len(server.issued) == 1 and daemon.eap().client_cert.is_file()


# --- what travels, and what people see ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "values"),
    [
        ("ScepRequestRefused", {"reason": "badRequest"}), ("EnrollmentServerUntrusted", {}),
        ("EnrollmentToolMissing", {"package": "strongswan-pki"}),
    ],
)  # fmt: skip
def test_the_errors_travel(name, values):
    error = getattr(errors, name)(source=URL, **values)
    same = wire.unpack_error(*(part for index, part in enumerate(wire.pack_error(error)) if index != 1))
    assert type(same) is type(error) and str(same) == str(error)
    assert isinstance(error, EnrollmentFailed | errors.CertificateRequestRefused)  # the profile stays stored after both


@pytest.fixture
def command(monkeypatch, ca):
    """Run ``pardus-connector`` in a terminal with a client that has this connector."""
    client = FakeClient()
    client.store._connectors = {**client.store.connectors, ScepCertificate.name: ScepCertificate}
    monkeypatch.setattr(MachineCertificate, "get", lambda self: None)
    monkeypatch.setattr(ScepCertificate, "build", lambda self, settings, scope: None)
    monkeypatch.setattr(notices, "outsiders", list)

    def call(*arguments, typed=()):
        @click.command()
        def program():
            click.get_current_context().exit(run(arguments, client, True))

        return CliRunner(mix_stderr=False).invoke(program, input="".join(f"{line}\n" for line in typed))

    create = (
        "create", "cable", "--machine", "--wired", "eno1", "--connector", "scep-certificate", "--scep-url", URL,
        "--issuer", str(ca.file), "--check-server", "no",
    )  # fmt: skip
    return SimpleNamespace(call=call, create=create, client=client)


def test_the_command_asks_for_the_password_only_if_it_is_told_to(command):
    result = command.call(*command.create)
    assert result.exit_code == 0, result.stderr
    assert ScepSource.password_of(URL, "").read() is None
    result = command.call("change", "cable", "--ask-password", typed=[PASSWORD])
    assert result.exit_code == 0, result.stderr
    assert "Password at the SCEP server" in result.stderr and PASSWORD not in result.stdout + result.stderr
    assert ScepSource.password_of(URL, "").read() == PASSWORD


def test_the_command_says_which_password_cant_be_used(command):
    result = command.call(*command.create, "--ask-password", typed=["a'b\"c"])
    assert result.exit_code != 0 and "can't have both ' and \" in it" in result.stderr
    assert command.client.store.names() == []
    with pytest.raises(InvalidProfile):
        command.client.store.apply(Profile(
            name="x", target=CABLE, scope=Scope.MACHINE, connector="scep-certificate", settings={"scep_url": "x"},
        ))  # fmt: skip


def test_the_form(command, ca):
    """What the window and the terminal view show (#118, #119)."""
    client = command.client
    infos = {each.name: each for each in client.connectors()}
    form = Form(Texts("en"), infos, "alice", client.profiles(), None)
    form.name, form.target = "cable", CABLE
    form.choose_owner(MACHINE)
    form.open(infos["scep-certificate"], Defaults())
    form.give("issuer", str(ca.file))
    form.give("check_server", False)
    form.give("scep_url", "ca.example.org")
    marks = save(client, form, client).marks
    assert {name: problem.message() for (_, name), problem in marks.items()} == {
        "scep_url": "must be a web address, such as http://ca.example.org/scep"
    }
    form.give("scep_url", URL)
    form.give("password", PASSWORD)
    assert save(client, form, client).marks == {}
    assert ScepSource.password_of(URL, "").read() == PASSWORD
