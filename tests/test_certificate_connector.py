from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID

from pardus_connector.connectors import EapMethod, Scope, discover
from pardus_connector.connectors.certificate import Certificate

KEY_PASSWORD = "k3y-s3cret"


@pytest.fixture
def ca_cert(pki):
    return pki.cert_file(pki.certificate(pki.key()), "ca.pem")


@pytest.fixture
def server(ca_cert):
    return {"ca_cert": str(ca_cert), "server_name": "radius.example.org"}


def settings_for(server, client_cert, private_key=None, password=None, **extra):
    settings = {"identity": "host/pc1.example.org", "client_cert": str(client_cert), **server, **extra}
    if private_key is not None:
        settings["private_key"] = str(private_key)
    if password is not None:
        settings["private_key_password"] = password
    return settings


def messages(problems):
    return {p.field: p.message() for p in problems}


# --- what it declares -------------------------------------------------------------


def test_identity():
    assert Certificate.name == "certificate"
    assert Certificate.label == "Certificate"
    assert Certificate.scopes == {Scope.MACHINE, Scope.USER}


def test_fields():
    assert [f.name for f in Certificate.fields] == [
        "identity", "client_cert", "private_key", "private_key_password", "ca_cert", "server_name", "check_server",
    ]  # fmt: skip
    assert [f.name for f in Certificate.fields if f.secret] == ["private_key_password"]
    assert [f.name for f in Certificate.fields if f.required] == ["identity", "client_cert"]


def test_discover_finds_it():
    assert discover()["certificate"] is Certificate


# --- validate ----------------------------------------------------------------------


def test_pem_pair_is_valid(pki, server):
    cert, key = pki.pair()
    assert Certificate().validate(settings_for(server, cert, key)) == []


def test_pkcs12_needs_no_key_file(pki, server):
    key = pki.key()
    p12 = pki.pkcs12_file(key, pki.certificate(key), password=KEY_PASSWORD)
    assert Certificate().validate(settings_for(server, p12, password=KEY_PASSWORD)) == []


def test_problems_land_on_their_fields(pki, server):
    expired, _ = pki.pair(days_before=60, days_after=-2)
    _, other_key = pki.pair()
    date = (datetime.now(UTC) - timedelta(days=2)).date().isoformat()
    assert messages(Certificate().validate(settings_for(server, expired, other_key))) == {
        "client_cert": f"expired on {date}",
        "private_key": "doesn't match the certificate",
    }


def test_wrong_password_lands_on_the_password(pki, server):
    cert, key = pki.pair(password=KEY_PASSWORD)
    assert messages(Certificate().validate(settings_for(server, cert, key, "wrong"))) == {
        "private_key_password": "wrong password",
    }


def test_pem_certificate_without_a_key(pki, server):
    cert, _ = pki.pair()
    assert messages(Certificate().validate(settings_for(server, cert))) == {
        "private_key": "required, since the certificate file holds no key",
    }


def test_missing_files_are_reported_once_and_not_read(pki, server, tmp_path):
    settings = settings_for(server, tmp_path / "missing.pem", tmp_path / "missing.key")
    assert messages(Certificate().validate(settings)) == {
        "client_cert": "must be an existing file",
        "private_key": "must be an existing file",
    }


def test_the_server_check_is_shared_with_user_password(pki):
    cert, key = pki.pair()
    assert messages(Certificate().validate(settings_for({}, cert, key))) == {
        "ca_cert": "required to check the RADIUS server's certificate",
        "server_name": "required to check the RADIUS server's certificate",
    }
    assert Certificate().validate(settings_for({}, cert, key, check_server=False)) == []


def test_at_most_one_problem_per_field(pki, server):
    # Expired, and only for servers: both are about the certificate.
    cert, key = pki.pair(days_before=60, days_after=-2, usages=(ExtendedKeyUsageOID.SERVER_AUTH,))
    problems = Certificate().validate(settings_for(server, cert, key))
    assert [p.field for p in problems] == ["client_cert"]


def test_the_key_password_is_never_in_a_problem(pki, server):
    cert, key = pki.pair()
    problems = Certificate().validate(settings_for(server, cert, key, KEY_PASSWORD))
    assert messages(problems) == {"private_key_password": "leave it empty: the key isn't encrypted"}
    assert KEY_PASSWORD not in repr(problems) and KEY_PASSWORD not in problems[0].message()


def test_problems_translate(pki, server, monkeypatch, tmp_path):
    import shutil
    import subprocess

    from pardus_connector import utils

    if shutil.which("msgfmt") is None:
        pytest.skip("needs msgfmt (gettext)")
    mo = tmp_path / "locale" / "tr" / "LC_MESSAGES" / "pardus-connector.mo"
    mo.parent.mkdir(parents=True)
    subprocess.run(["msgfmt", "-o", str(mo), str(Path(__file__).parents[1] / "po" / "tr.po")], check=True)
    monkeypatch.setattr(utils, "LOCALE_DIR", tmp_path / "locale")
    cert, _ = pki.pair()
    (problem,) = Certificate().validate(settings_for(server, cert))
    assert problem.message("tr") == "zorunlu, çünkü sertifika dosyasında anahtar yok"


# --- build ----------------------------------------------------------------------------


@pytest.mark.parametrize("scope", list(Scope))
def test_build_pem_pair(pki, server, ca_cert, scope):
    cert, key = pki.pair(password=KEY_PASSWORD)
    result = Certificate().build(settings_for(server, cert, key, KEY_PASSWORD), scope)
    assert result.method is EapMethod.TLS
    assert result.identity == "host/pc1.example.org"
    assert (result.client_cert, result.private_key) == (Path(cert), Path(key))
    assert result.private_key_password == KEY_PASSWORD
    assert (result.ca_cert, result.server_name, result.check_server) == (Path(ca_cert), "radius.example.org", True)
    assert KEY_PASSWORD not in repr(result)


def test_build_pkcs12_uses_the_file_as_the_key_too(pki, server):
    key = pki.key()
    p12 = pki.pkcs12_file(key, pki.certificate(key))
    result = Certificate().build(settings_for(server, p12), Scope.MACHINE)
    assert result.client_cert == result.private_key == Path(p12)
    assert result.private_key_password is None


def test_build_with_the_server_check_off(pki):
    cert, key = pki.pair()
    result = Certificate().build(settings_for({}, cert, key, check_server=False), Scope.USER)
    assert result.check_server is False
    assert result.ca_cert is None and result.server_name is None
