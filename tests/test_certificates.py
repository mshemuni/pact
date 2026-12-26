import os
from datetime import UTC, datetime, timedelta

import pytest
from conftest import DER, PEM
from cryptography.x509.oid import ExtendedKeyUsageOID

from pardus_connector.certificates import Finding, Part, check_client_certificate, holds_key

KEY_PASSWORD = "k3y-s3cret"


def found(findings):
    """``{part: message}``, in English, with the values filled in."""
    return {f.part: f.template.format(**f.values) for f in findings}


# --- usable certificates ------------------------------------------------------------


def test_pem_certificate_and_key(pki):
    cert, key = pki.pair()
    assert check_client_certificate(cert, key) == []
    assert not holds_key(cert)


def test_der_certificate_and_key(pki):
    key = pki.key()
    cert = pki.cert_file(pki.certificate(key), "cert.der", DER)
    assert check_client_certificate(cert, pki.key_file(key, "key.der", encoding=DER)) == []


def test_one_pem_file_with_certificate_and_key(pki):
    key = pki.key()
    both = pki.write("both.pem", pki.cert_file(pki.certificate(key)).read_bytes() + pki.key_file(key).read_bytes())
    assert check_client_certificate(both) == []
    assert holds_key(both)


@pytest.mark.parametrize("traditional", [False, True])
def test_encrypted_key_with_the_right_password(pki, traditional):
    key = pki.key()
    cert = pki.cert_file(pki.certificate(key))
    encrypted = pki.key_file(key, password=KEY_PASSWORD, traditional=traditional)
    assert check_client_certificate(cert, encrypted, KEY_PASSWORD) == []


def test_pkcs12_with_the_right_password(pki):
    key = pki.key()
    p12 = pki.pkcs12_file(key, pki.certificate(key), password=KEY_PASSWORD)
    assert check_client_certificate(p12, password=KEY_PASSWORD) == []
    assert holds_key(p12)


def test_pkcs12_without_a_password(pki):
    key = pki.key()
    assert check_client_certificate(pki.pkcs12_file(key, pki.certificate(key))) == []


def test_any_use_allowed(pki):
    cert, key = pki.pair(usages=(ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE,))
    assert check_client_certificate(cert, key) == []


def test_no_list_of_uses_allows_every_use(pki):
    cert, key = pki.pair(usages=None)
    assert check_client_certificate(cert, key) == []


# --- passwords -------------------------------------------------------------------------


@pytest.mark.parametrize(("encoding", "traditional"), [("pem", False), ("pem", True), ("der", False)])
def test_encrypted_key_with_a_wrong_password(pki, encoding, traditional):
    key = pki.key()
    cert = pki.cert_file(pki.certificate(key))
    encrypted = pki.key_file(
        key, "key." + encoding, password=KEY_PASSWORD, encoding=DER if encoding == "der" else PEM, traditional=traditional
    )
    assert found(check_client_certificate(cert, encrypted, "wrong")) == {Part.PASSWORD: "wrong password"}


def test_encrypted_key_without_a_password(pki):
    cert, key = pki.pair(password=KEY_PASSWORD)
    assert found(check_client_certificate(cert, key)) == {Part.PASSWORD: "required, since the key is encrypted"}


def test_password_for_a_key_that_isnt_encrypted(pki):
    cert, key = pki.pair()
    assert found(check_client_certificate(cert, key, KEY_PASSWORD)) == {
        Part.PASSWORD: "leave it empty: the key isn't encrypted",
    }


def test_pkcs12_with_a_wrong_password(pki):
    key = pki.key()
    p12 = pki.pkcs12_file(key, pki.certificate(key), password=KEY_PASSWORD)
    assert found(check_client_certificate(p12, password="wrong")) == {Part.PASSWORD: "wrong password"}


def test_pkcs12_without_its_password(pki):
    key = pki.key()
    p12 = pki.pkcs12_file(key, pki.certificate(key), password=KEY_PASSWORD)
    assert found(check_client_certificate(p12)) == {Part.PASSWORD: "required, since the key is encrypted"}


def test_the_password_is_never_in_a_finding(pki):
    key = pki.key()
    cert = pki.cert_file(pki.certificate(key, days_after=-1, days_before=10))  # expired, to get a finding
    findings = check_client_certificate(cert, pki.key_file(key, password=KEY_PASSWORD), "wrong-" + KEY_PASSWORD)
    assert len(findings) == 2
    assert KEY_PASSWORD not in repr(findings)


# --- keys ---------------------------------------------------------------------------------


def test_key_that_doesnt_match(pki):
    cert, _ = pki.pair()
    _, other_key = pki.pair()
    assert found(check_client_certificate(cert, other_key)) == {Part.KEY: "doesn't match the certificate"}


def test_one_pem_file_whose_key_doesnt_match(pki):
    cert = pki.cert_file(pki.certificate(pki.key()))
    both = pki.write("both.pem", cert.read_bytes() + pki.key_file(pki.key()).read_bytes())
    assert found(check_client_certificate(both)) == {
        Part.CERTIFICATE: "the key in the certificate file doesn't match the certificate",
    }


def test_pem_certificate_without_a_key(pki):
    cert, _ = pki.pair()
    assert found(check_client_certificate(cert)) == {Part.KEY: "required, since the certificate file holds no key"}


def test_a_key_file_that_isnt_a_key(pki):
    cert, _ = pki.pair()
    junk = pki.write("junk.pem", b"-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n")
    assert found(check_client_certificate(cert, junk)) == {Part.KEY: "not a private key: use PEM or DER"}


def test_pkcs12_with_a_separate_key_file(pki):
    key = pki.key()
    p12 = pki.pkcs12_file(key, pki.certificate(key))
    assert found(check_client_certificate(p12, pki.key_file(key))) == {
        Part.KEY: "leave it empty: the certificate file holds the key",
    }


def test_pkcs12_without_a_key(pki):
    p12 = pki.pkcs12_file(None, pki.certificate(pki.key()))
    assert found(check_client_certificate(p12)) == {Part.CERTIFICATE: "the PKCS#12 file holds no private key"}


def test_pkcs12_without_a_certificate(pki):
    p12 = pki.pkcs12_file(pki.key(), None)
    assert found(check_client_certificate(p12)) == {Part.CERTIFICATE: "the PKCS#12 file holds no certificate"}


# --- certificates ------------------------------------------------------------------------


def test_expired(pki):
    cert, key = pki.pair(days_before=60, days_after=-2)
    expected = (datetime.now(UTC) - timedelta(days=2)).date().isoformat()
    (finding,) = check_client_certificate(cert, key)
    assert finding == Finding(Part.CERTIFICATE, "expired on {date}", {"date": expected})


def test_not_yet_valid(pki):
    cert, key = pki.pair(days_before=-3, days_after=30)
    expected = (datetime.now(UTC) + timedelta(days=3)).date().isoformat()
    assert found(check_client_certificate(cert, key)) == {Part.CERTIFICATE: f"not valid until {expected}"}
    cert, key = pki.pair(days_before=-0.01, days_after=30)  # from a person, who can look at the clock
    assert Part.CERTIFICATE in found(check_client_certificate(cert, key))


def test_validity_is_checked_at_the_given_time(pki):
    cert, key = pki.pair(days_after=30)
    later = datetime.now(UTC) + timedelta(days=31)
    assert list(found(check_client_certificate(cert, key, now=later))) == [Part.CERTIFICATE]


def test_not_for_client_authentication(pki):
    cert, key = pki.pair(usages=(ExtendedKeyUsageOID.SERVER_AUTH,))
    assert found(check_client_certificate(cert, key)) == {Part.CERTIFICATE: "not made for client authentication"}


def test_not_a_certificate(pki):
    junk = pki.write("junk.crt", b"hello, I am not a certificate\n")
    assert found(check_client_certificate(junk)) == {Part.CERTIFICATE: "not a certificate: use PEM, DER or PKCS#12"}
    assert not holds_key(junk)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
def test_unreadable_certificate(pki):
    cert, key = pki.pair()
    cert.chmod(0)
    try:
        assert found(check_client_certificate(cert, key)) == {Part.CERTIFICATE: "can't be read"}
        assert not holds_key(cert)
    finally:
        cert.chmod(0o600)


def test_at_most_one_finding_per_part(pki):
    # Expired, and its key in the same file doesn't match: both are about the certificate file.
    cert = pki.cert_file(pki.certificate(pki.key(), days_before=60, days_after=-2))
    both = pki.write("both.pem", cert.read_bytes() + pki.key_file(pki.key()).read_bytes())
    findings = check_client_certificate(both)
    assert [f.part for f in findings] == [Part.CERTIFICATE]
    assert findings[0].template == "expired on {date}"


def test_findings_on_different_parts_are_all_reported(pki):
    cert, _ = pki.pair(days_before=60, days_after=-2)
    _, other_key = pki.pair()
    assert set(found(check_client_certificate(cert, other_key))) == {Part.CERTIFICATE, Part.KEY}
