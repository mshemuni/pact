"""The RADIUS server's CA certificate, looked at before a profile is saved (#138).

What NetworkManager takes was tried with its own library, versions 1.42 and 1.52.
"""

import dataclasses

import pytest
from conftest import DER, PEM, Pki
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from fakes import FakeBackend
from test_i18n import TR_PO, compile_po

from pardus_connector import utils
from pardus_connector.backends import Target
from pardus_connector.connectors import Scope, discover
from pardus_connector.connectors.password import UserPassword
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems, server_save_problems
from pardus_connector.daemon.access import Access, Caller
from pardus_connector.daemon.screen import Screen
from pardus_connector.daemon.service import OpenFile, Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.errors import InvalidProfile
from pardus_connector.profiles import Profile, Profiles

ROOT = Caller(0)
WIRED = Target.wired("eno1")
TEXT = "not a certificate: use PEM or DER"
SETTINGS = {"identity": "pc1", "password": "s3cret-pass", "server_name": "radius.example.org"}
BROKEN = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"


def _files():
    """What people may choose as the CA's certificate, and whether NetworkManager takes it."""
    key = Pki.key()
    ca, other, expired = Pki.certificate(key), Pki.certificate(Pki.key()), Pki.certificate(key, days_before=9, days_after=-1)
    pem, der = ca.public_bytes(PEM), ca.public_bytes(DER)
    private = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    request = x509.CertificateSigningRequestBuilder().subject_name(ca.subject).sign(key, hashes.SHA256())
    return {
        "PEM": (pem, True),
        "DER": (der, True),
        "several in PEM": (pem + b"\n# the next one\n" + other.public_bytes(PEM), True),
        "text before it": (b"Certificate:\n    Data:\n" + pem, True),
        "Windows line ends": (pem.replace(b"\n", b"\r\n"), True),
        "a byte order mark": (b"\xef\xbb\xbf" + pem, True),
        "a broken one after it": (pem + BROKEN, True),
        "a key next to it": (private + pem, True),
        "expired": (expired.public_bytes(PEM), True),
        "a key only": (private, False),
        "a request": (request.public_bytes(PEM), False),
        "empty": (b"", False),
        "a web page": (b"<html>404 Not Found</html>\n", False),
        "cut off, PEM": (pem[:-60], False),
        "cut off, DER": (der[:-20], False),
        "broken": (BROKEN, False),
    }


FILES = _files()


@pytest.mark.parametrize(("content", "fine"), FILES.values(), ids=FILES)
def test_what_counts_as_a_certificate(tmp_path, content, fine):
    (tmp_path / "ca").write_bytes(content)
    found = [(problem.field, problem.message()) for problem in server_save_problems({"ca_cert": str(tmp_path / "ca")})]
    assert found == ([] if fine else [("ca_cert", TEXT)])


def test_the_text_in_turkish(tmp_path, monkeypatch):
    compile_po(TR_PO, tmp_path / "locale", "tr")
    monkeypatch.setattr(utils, "LOCALE_DIR", tmp_path / "locale")
    (tmp_path / "ca").write_bytes(b"")
    (problem,) = server_save_problems({"ca_cert": tmp_path / "ca"})
    assert problem.message("tr") == "sertifika değil: PEM ya da DER kullanın"


def test_a_file_that_is_not_used_can_be_anything(tmp_path):
    """NetworkManager doesn't get it while the server isn't checked."""
    (tmp_path / "ca").write_bytes(b"x")
    assert server_save_problems({"ca_cert": str(tmp_path / "ca"), "check_server": False}) == []
    assert len(server_save_problems({"ca_cert": str(tmp_path / "ca"), "check_server": None})) == 1


@pytest.mark.parametrize("value", [None, " ", 5, True, b"x", "/nowhere/ca.pem", "a\0b", "/etc"])
def test_what_is_no_file_at_all_is_left_to_validate(value):
    assert server_save_problems({"ca_cert": value}) == []


WITH_SERVER = {name: cls for name, cls in discover().items() if set(SERVER_FIELDS) <= set(cls.fields)}


def test_the_connectors_that_check_the_server():
    assert set(WITH_SERVER) >= {"user-password", "directory-service", "certificate", "domain-login", "enrolled-certificate"}


@pytest.mark.parametrize("cls", WITH_SERVER.values(), ids=WITH_SERVER)
def test_every_connector_only_stops_saving(cls, tmp_path):
    (tmp_path / "ca").write_bytes(b"x")
    settings = {"ca_cert": str(tmp_path / "ca"), "server_name": "radius.example.org", "password": "x"}  # est-certificate wants one
    assert server_problems(settings) == []
    assert "ca_cert" not in [problem.field for problem in cls().validate(settings)]
    assert [(problem.field, problem.message()) for problem in cls().save_problems(settings)] == [("ca_cert", TEXT)]


@pytest.fixture
def directories(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "RUNTIME_DIR", "BACKUP_DIR"):
        monkeypatch.setattr(utils, name, tmp_path / name)
    monkeypatch.setattr(utils, "SETTINGS_FILE", tmp_path / "pardus-connector.ini")


@pytest.fixture
def backend(directories):
    return FakeBackend()


@pytest.fixture
def profiles(backend):
    return Profiles(backend, {"user-password": UserPassword})


@pytest.fixture
def service(profiles, backend):
    return Service(profiles, Access(lambda caller, right: True), Switcher(profiles, backend, Screen(list), lambda *args: None))


def office(**settings):
    return Profile(name="office", target=WIRED, scope=Scope.MACHINE, user=None, connector="user-password", settings=SETTINGS | settings)


def test_the_service_stores_nothing(service, profiles, backend, pki, tmp_path):
    (tmp_path / "ca.pem").write_bytes(b"x")
    with open(tmp_path / "ca.pem", "rb") as wrong:
        files = {"ca_cert": OpenFile("ca.pem", wrong.fileno())}
        assert [(problem.field, problem.message()) for problem in service.check(ROOT, office(), files)] == [("ca_cert", TEXT)]
        with pytest.raises(InvalidProfile) as refused:
            service.save(ROOT, office(), files)
    assert [problem.field for problem in refused.value.problems] == ["ca_cert"]
    assert profiles.names() == [] and backend.profiles == {}

    with open(pki.cert_file(pki.certificate(pki.key())), "rb") as right:
        assert service.save(ROOT, office(), {"ca_cert": OpenFile("ca.pem", right.fileno())}) is True
    assert profiles.names() == ["office"]


def test_a_stored_profile_with_a_wrong_file_is_still_applied(service, profiles, backend, tmp_path):
    (tmp_path / "ca.pem").write_bytes(b"x")
    profiles.save(office(ca_cert=str(tmp_path / "ca.pem")))  # as a version before #138 stored it
    ((key, eap),) = backend.profiles.items()
    backend.profiles[key] = dataclasses.replace(eap, identity="changed by hand")
    assert service.apply(ROOT, "office") is True and backend.profiles == {key: eap}
    with pytest.raises(InvalidProfile):  # it is told once somebody changes the profile
        service.save(ROOT, office(server_name="radius2.example.org"), {})
    assert profiles.load("office").settings["server_name"] == "radius.example.org"
