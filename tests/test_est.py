"""Certificates from an EST server (#120), which runs here with real TLS (``fake_est``).

How Debian's ``estserver`` answers was tried with it first.
"""

import base64
import http.client
import json
import logging
import ssl
import stat
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import DER, PEM, Authority
from cryptography import x509
from cryptography.x509.oid import NameOID
from fake_est import PASSWORD, USER, EstServer, pem

from pardus_connector import utils as root_utils
from pardus_connector.enrollment import EstSettings, EstSource, est_client, kerberos, utils
from pardus_connector.enrollment.exchange import Exchange, run_process
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.errors import (
    CertificateOutcomeUnknown,
    CertificateRejected,
    CertificateRequestPending,
    CertificateRequestRefused,
    CertificateRequestWaitingUnnumbered,
    EnrollmentFailed,
    EnrollmentPasswordMissing,
    EnrollmentPasswordRefused,
    IssuerUnreadable,
)
from pardus_connector.passwords import StoredPassword, delete_unused

FQDN = "pc1.example.org"
SOURCE = Path(__file__).parents[1] / "src"


@pytest.fixture(autouse=True)
def directories(tmp_path, monkeypatch):
    for name in ("CERTIFICATES_DIR", "PASSWORDS_DIR"):
        monkeypatch.setattr(root_utils, name, tmp_path / name)
    monkeypatch.setattr(utils, "KEYTAB", tmp_path / "krb5.keytab")
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: FQDN)


@pytest.fixture
def own_ca(pki):
    return Authority(pki, "EST CA")


@pytest.fixture
def servers():
    """Start servers, which end with the test."""
    started = []

    def start(*args, **options):
        started.append(EstServer(*args, **options))
        return started[-1]

    yield start
    for server in started:
        server.close()


@pytest.fixture
def server(servers, pki, ca, own_ca):
    return servers(pki, ca, own_ca)


class Clock:
    def __init__(self):
        self.days = 0

    def __call__(self):
        return datetime.now(UTC) + timedelta(days=self.days)


@pytest.fixture
def clock():
    return Clock()


def talk(task):
    """What the process would do, without starting one: its events, as ``run_process`` reads them."""
    events = []
    est_client.talk(json.loads(json.dumps(task)), events.append)
    sent = [event["sending"] for event in events if "sending" in event]
    answer = next((event["answer"] for event in events if "answer" in event), None)
    reason = next((event["failed"] for event in events if "failed" in event), "")
    return Exchange(bool(sent and sent[-1]), answer, reason)


@pytest.fixture
def certificate(server, clock):
    """The machine's certificate from the server."""
    return certificate_from(server, clock)


def certificate_from(server, clock=lambda: datetime.now(UTC), password=PASSWORD, talk=talk, **settings):
    values = {"server": server.address, "ca": server.own_ca.file, "issuer": server.ca.file, "user": USER} | settings
    source = EstSource(EstSettings(**values), talk, now=clock)
    if password:
        source.password.write(password)
    return MachineCertificate(source, now=clock)


# --- the first certificate -------------------------------------------------------------------------


def test_a_certificate_is_requested_and_used(server, certificate):
    enrollment = certificate.get()
    ((issued, request),) = server.issued
    assert x509.load_pem_x509_certificate(enrollment.certificate.read_bytes()) == issued
    assert request.subject.rfc4514_string() == f"CN={FQDN}"
    names = request.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert names.value.get_values_for_type(x509.DNSName) == [FQDN] and not names.critical
    assert enrollment.dns_name == FQDN and enrollment.source == server.address
    assert certificate.store.pending() is None
    assert certificate.attempt().code == ""


def test_the_password_is_sent_only_when_it_is_asked_for(server, certificate):
    certificate.get()
    look, first, second = server.seen
    assert (look.method, look.path, look.login) == ("GET", "/.well-known/est/cacerts", "")
    assert (first.method, first.path, first.login) == ("POST", "/.well-known/est/simpleenroll", "")
    assert second.login.startswith("Basic ") and second.csr == first.csr
    assert not any(each.certificate for each in server.seen)


def test_a_server_that_wants_no_login(server, certificate):
    server.challenges = []
    certificate.get()
    assert server.requests() == ["simpleenroll"] and not any(each.login for each in server.seen)


def test_the_label_is_part_of_the_address(server, clock):
    certificate = certificate_from(server, clock, label="machines")
    certificate.get()
    assert server.seen[-1].path == "/.well-known/est/machines/simpleenroll"
    assert certificate.source.name == f"{server.address}/machines"


@pytest.mark.parametrize(
    ("server", "label", "name"),
    [
        ("EST.example.org", "", "est.example.org"), ("est.example.org:443", "", "est.example.org"),
        ("est.example.org:8443", "", "est.example.org:8443"), ("est.example.org", "pcs", "est.example.org/pcs"),
    ],
)  # fmt: skip
def test_what_a_server_is_called(server, label, name):
    settings = EstSettings(server=server, ca="ca.pem", issuer="ca.pem", user=USER, label=label)
    assert settings.name == name
    assert settings.address == ("EST.example.org" if server[0] == "E" else "est.example.org", 8443 if "8443" in server else 443)


@pytest.mark.parametrize("changes", [
    {"server": "est example"}, {"server": "est:0"}, {"server": "est:65536"}, {"server": "est:x"}, {"server": "https://est"},
    {"server": "est:"}, {"label": "a/b"}, {"label": ".."}, {"label": "a b"}, {"label": "simpleenroll"}, {"label": "a?b"},
    {"dns_name": "a b"}, {"key_size": 1024},
])  # fmt: skip
def test_wrong_settings(changes):
    with pytest.raises(ValueError):
        EstSettings(**({"server": "est.example.org", "ca": "ca.pem", "issuer": "ca.pem", "user": USER} | changes))


# --- for whom ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "joined", "name"),
    [
        ("PC1.Example.org", False, "pc1.example.org"), ("pc1", False, "pc1"), ("pc1", True, "pc1.corp.example"),
        ("pc1.example.org", True, "pc1.example.org"),
    ],
)  # fmt: skip
def test_the_machines_name_with_and_without_a_domain(monkeypatch, host, joined, name):
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: host)
    if joined:
        utils.KEYTAB.write_text("keys")
    calls = []

    def run(command, variables):
        calls.append(command)
        return "   2 PC1$@CORP.EXAMPLE\n"

    assert kerberos.machine_name(run) == name
    assert bool(calls) == (joined and "." not in host)


def test_a_pc_without_a_domain_or_a_full_name(server, certificate, monkeypatch):
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc1")
    assert certificate.get().dns_name == "pc1"


def test_a_name_that_is_given(server, clock):
    assert certificate_from(server, clock, dns_name="PC7.example.org").get().dns_name == "pc7.example.org"


def test_a_name_too_long_for_the_subject(server, clock):
    long = f"{'a' * 60}.example.org"
    certificate_from(server, clock, dns_name=long).get()
    ((_, request),) = server.issued
    assert not list(request.subject)
    assert request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == [long]


# --- is it the right server? ---------------------------------------------------------------------------


def test_nothing_is_sent_to_a_server_of_another_ca(server, clock, pki):
    certificate = certificate_from(server, clock, ca=Authority(pki, "Another CA").file)
    with pytest.raises(EnrollmentFailed, match="the server's certificate can't be trusted: "):
        certificate.get()
    assert server.seen == [] and certificate.store.pending() is None


def test_nothing_is_sent_to_a_server_with_another_name(servers, pki, ca, own_ca, clock):
    server = servers(pki, ca, own_ca, name="other.example.org")
    with pytest.raises(EnrollmentFailed, match="not valid for 'localhost'"):
        certificate_from(server, clock).get()
    assert server.seen == []


def test_a_server_that_changes_after_the_look_gets_nothing_either(server, clock, pki, servers, ca):
    """The request makes a connection of its own, with the same check."""
    impostor = servers(pki, ca, Authority(pki, "Another CA"))

    def redirected(task):
        return talk(task if "csr" not in task else task | {"port": int(impostor.address.partition(":")[2])})

    certificate = certificate_from(server, clock, talk=redirected)
    with pytest.raises(EnrollmentFailed, match="can't be trusted"):
        certificate.get()
    assert impostor.seen == [] and certificate.store.pending() is None


def test_the_file_may_hold_an_intermediate_ca_only(servers, pki, ca, clock):
    root = Authority(pki, "Root")
    middle = Authority(pki, "Middle")
    now = datetime.now(UTC)
    middle.certificate = (
        x509.CertificateBuilder().subject_name(middle.name).issuer_name(root.name).public_key(middle.key.public_key())
        .serial_number(7).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=9))
        .add_extension(x509.BasicConstraints(True, None), True).sign(root.key, x509.base.hashes.SHA256())
    )  # fmt: skip
    middle.file = pki.cert_file(middle.certificate, "middle.der", DER)
    assert certificate_from(servers(pki, ca, middle), clock).get()


def test_nothing_turns_the_checks_off(own_ca):
    context = est_client.tls({"ca": own_ca.file.read_text()})
    assert context.verify_mode is ssl.CERT_REQUIRED and context.check_hostname
    assert context.minimum_version is ssl.TLSVersion.TLSv1_2


def test_a_server_that_isnt_there(server, clock):
    server.close()
    certificate = certificate_from(server, clock)
    with pytest.raises(EnrollmentFailed, match="Connection refused"):
        certificate.get()
    assert certificate.store.pending() is None and certificate.attempt().code == "enrollment-failed"


@pytest.mark.parametrize("name", ["ca", "issuer"])
def test_nothing_is_requested_without_the_cas_certificates(server, clock, tmp_path, name):
    (tmp_path / "no.pem").write_text("no")
    with pytest.raises(IssuerUnreadable):
        certificate_from(server, clock, **{name: tmp_path / "no.pem"}).get()
    assert server.seen == []


# --- logging in with the password ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("challenges", "used"),
    [
        (['Basic realm="r"'], "Basic "),
        (['basic realm="r"'], "Basic "),
        (['Digest qop="auth", realm="r", nonce="1"'], 'Digest username="'),
        (['Digest realm="r, with a comma", nonce="1", qop="auth,auth-int", algorithm=MD5, opaque="o"'], "algorithm=MD5"),
        (['Digest realm="r", nonce="1", qop="auth", algorithm=SHA-256'], "algorithm=SHA-256"),
        (['Digest realm="r", nonce="1"'], 'Digest username="'),
        (['Basic realm="r"', 'Digest realm="r", nonce="1", qop="auth"'], "Digest "),
        (['Digest realm="r", nonce="1", algorithm=MD5', 'Digest realm="r", nonce="2", algorithm=SHA-256'], 'nonce="2"'),
        (['Digest realm="r", nonce="1", algorithm=SHA-512-256', 'Basic realm="r"'], "Basic "),
        (["Negotiate", 'Basic realm="r"'], "Basic "),
    ],
)
@pytest.mark.parametrize("user", [USER, 'Ayşe "Öz"'])
def test_every_way_to_log_in(server, clock, challenges, used, user):
    server.challenges, server.users = challenges, {user: "şifre 1"}
    certificate_from(server, clock, password="şifre 1", user=user).get()
    login = server.seen[-1].login
    assert used in login and len(server.issued) == 1
    assert "şifre" not in login


def test_a_wrong_password_is_sent_once(server, clock, caplog):
    certificate = certificate_from(server, clock, password="wrong-pass")
    with pytest.raises(EnrollmentPasswordRefused) as error:
        certificate.get()
    assert [bool(each.login) for each in server.seen] == [False, False, True]
    assert certificate.store.pending() is None and server.issued == []
    server.seen.clear()
    for again in (certificate.get, lambda: certificate.renew(90), certificate.renew):
        with pytest.raises(EnrollmentPasswordRefused):
            again()
    assert server.seen == []  # not even after a restart of the daemon, as nothing of it is in memory
    assert certificate.attempt().problem.message() == str(error.value)
    assert "--ask-password" in str(error.value) and "wrong-pass" not in str(error.value) + caplog.text

    certificate.source.password.write(PASSWORD)
    assert certificate.get().dns_name == FQDN


def test_the_same_password_can_be_entered_again(server, clock):
    """Such as after the account was unlocked."""
    certificate = certificate_from(server, clock)
    server.users = {}
    with pytest.raises(EnrollmentPasswordRefused):
        certificate.get()
    server.users = {USER: PASSWORD}
    assert certificate.source.password.write(PASSWORD) is True
    assert certificate.get()


def test_a_login_that_took_too_long_isnt_a_refusal(server, certificate):
    """A digest's nonce can be too old by the time it is used."""
    server.challenges = ['Digest realm="r", nonce="1", qop="auth"']
    server.knows = lambda seen: False
    send = server.send
    server.send = lambda handler, status, headers, body=b"": send(
        handler, status, {"WWW-Authenticate": 'Digest realm="r", nonce="2", stale=true'} if status == 401 and not headers else headers, body)  # fmt: skip
    with pytest.raises(EnrollmentFailed) as error:
        certificate.get()
    assert type(error.value) is EnrollmentFailed and not certificate.source.password.is_refused()


def test_a_connection_that_fails_after_the_server_asked_for_a_login(server, certificate, monkeypatch):
    """The CA got no request, so nothing stands in the way of the next one."""
    calls, tls = [], est_client.tls

    def failing(task):
        calls.append(task)
        if len(calls) == 3:  # the look, the request, and the request with the password
            raise ConnectionRefusedError(111, "Connection refused")
        return tls(task)

    monkeypatch.setattr(est_client, "tls", failing)
    with pytest.raises(EnrollmentFailed, match="Connection refused"):
        certificate.get()
    assert certificate.store.pending() is None
    assert certificate.get() and len(server.issued) == 1


def test_a_server_that_takes_other_logins_only(server, certificate):
    server.challenges = ["Negotiate"]
    with pytest.raises(EnrollmentFailed, match="neither Basic nor Digest"):
        certificate.get()
    assert not any(each.login for each in server.seen) and not certificate.source.password.is_refused()


def test_without_a_password(server, clock):
    certificate = certificate_from(server, clock, password="")
    with pytest.raises(EnrollmentPasswordMissing):
        certificate.get()
    assert certificate.store.pending() is None


# --- the server's answers ----------------------------------------------------------------------------------


PLAIN = {"Content-Type": "text/plain"}


@pytest.mark.parametrize(
    ("status", "headers", "body", "reason"),
    [
        (400, PLAIN, b"Error 400: Bad Request\nno such\x07 template\n", "HTTP 400 Bad Request: Error 400: Bad Request no such template"),
        (403, {}, b"not you", "HTTP 403 Forbidden: not you"),
        (404, {"Content-Type": "text/html"}, b"<html>much</html>", "HTTP 404 Not Found"),
        (302, {"Location": "https://other.example.org/"}, b"", "HTTP 302 Found, to https://other.example.org/"),
        (501, {}, b"", "HTTP 501 Not Implemented"),
        (503, {"Retry-After": "60"}, b"", "HTTP 503 Service Unavailable"),
    ],
)
def test_a_refusal_ends_the_request(server, certificate, status, headers, body, reason):
    server.answers = [(status, headers, body)]
    with pytest.raises(CertificateRequestRefused) as error:
        certificate.get()
    assert error.value.values["reason"] == reason
    assert certificate.store.pending() is None
    assert certificate.get()  # the next one is a new request
    assert not certificate.source.password.is_refused()


@pytest.mark.parametrize(
    "answer",
    ["break", (500, {}, b""), (502, {}, b""), (504, {}, b""), (200, {}, b""), (200, {}, b"<html>"), (200, {}, b"AAAA"), (204, {}, b"")],
    ids=str,
)
def test_an_unclear_answer_stops_every_other_request(server, certificate, answer):
    server.answers = [answer]
    with pytest.raises(CertificateOutcomeUnknown):
        certificate.get()
    server.seen.clear()
    for again in (certificate.get, lambda: certificate.renew(90), certificate.renew):
        with pytest.raises(CertificateRequestPending):
            again()
    assert server.seen == []  # the server may issue another certificate for the same request
    certificate.clear()
    assert certificate.get()


def test_a_certificate_for_another_key_is_unclear(server, certificate, pki):
    server.answers = [(200, {}, pem(server.ca.issue(pki.key())))]
    with pytest.raises(CertificateOutcomeUnknown, match="no certificate for this request"):
        certificate.get()


@pytest.mark.parametrize("form", ["with the CA", "PEM", "DER"])
def test_answers_in_other_forms(server, certificate, form):
    send = server.send

    def changed(handler, status, headers, body=b""):
        if status == 200 and server.issued:
            body = {
                "with the CA": pem(server.ca.certificate, server.issued[-1][0]),
                "PEM": b"-----BEGIN PKCS7-----\r\n" + body + b"-----END PKCS7-----\r\n",
                "DER": base64.b64decode(body),
            }[form]
        send(handler, status, headers, body)

    server.send = changed
    certificate.get()
    assert x509.load_pem_x509_certificate(certificate.current().certificate.read_bytes()) == server.issued[-1][0]


def test_an_answer_without_an_end(server, certificate, monkeypatch):
    monkeypatch.setattr(utils, "EST_ANSWER_MAX", 1000)
    server.answers = [(200, {}, b"A" * 1001)]
    with pytest.raises(CertificateOutcomeUnknown, match="the answer is too long"):
        certificate.get()


def test_a_certificate_that_fails_a_check_is_not_used(server, certificate):
    server.issue = {"names": ("pc2.example.org",)}
    with pytest.raises(CertificateRejected):
        certificate.get()
    assert certificate.current() is None and len(certificate.store.rejected()) == 1


def test_a_certificate_from_a_server_whose_clock_is_ahead(server, certificate):
    server.issue = {"days_before": -0.01}  # a quarter of an hour
    first = certificate.get()
    assert certificate.get() == first and certificate.is_usable() and not certificate.is_due(90)
    assert certificate.source.renewable(first) == server.issued[0][0]  # by its own clock, the server takes it


# --- renewing ---------------------------------------------------------------------------------------------------


def test_a_renewal_logs_in_with_the_certificate(server, certificate):
    first = certificate.get()
    server.seen.clear()
    assert certificate.renew() is True
    assert server.requests() == ["simplereenroll"]
    assert not any(each.login for each in server.seen)
    assert {each.certificate for each in server.seen} == {server.issued[0][0]}
    assert certificate.current().directory != first.directory
    old, new = (request for _, request in server.issued)
    assert old.public_key() != new.public_key()


def test_a_renewal_asks_for_the_same_names(server, certificate, pki):
    """As EST wants it, also for what the CA added."""
    certificate.get()
    ((issued, request),) = server.issued
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example"), x509.NameAttribute(NameOID.COMMON_NAME, "PC 1")])
    names = x509.SubjectAlternativeName([x509.DNSName("alias.example.org"), x509.DNSName(FQDN.upper())])
    now = datetime.now(UTC)
    richer = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(server.ca.name).public_key(request.public_key())
        .serial_number(9).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=9))
        .add_extension(names, critical=True).sign(server.ca.key, x509.base.hashes.SHA256())
    )  # fmt: skip
    certificate.current().certificate.write_bytes(richer.public_bytes(PEM))
    server.issue = {"names": (FQDN,)}
    certificate.renew()
    request = server.issued[-1][1]
    found = request.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert request.subject == subject and found.value == names and found.critical


def test_a_server_that_wants_the_password_too(server, certificate):
    """Debian's estserver does, unless it is told otherwise."""
    certificate.get()
    server.lets_in_certificates = False
    server.seen.clear()
    certificate.renew()
    assert server.requests() == ["simplereenroll"] * 2
    assert [bool(each.login) for each in server.seen] == [False, False, True] and all(each.certificate for each in server.seen)


def test_a_refused_password_doesnt_stop_a_renewal_with_the_certificate(server, certificate):
    certificate.get()
    certificate.source.password.refuse(PASSWORD)
    assert certificate.renew() is True
    server.lets_in_certificates = False
    server.seen.clear()
    with pytest.raises(EnrollmentPasswordRefused):
        certificate.renew()
    assert not any(each.login for each in server.seen) and certificate.store.pending() is None


def test_after_the_certificate_has_expired_the_password_is_used(server, certificate, clock):
    certificate.get()
    server.seen.clear()
    clock.days = 31
    assert not certificate.is_usable()
    certificate.renew(90)
    assert server.requests() == ["simpleenroll"] * 2 and server.seen[-1].login
    assert not any(each.certificate for each in server.seen)


def test_a_machine_with_another_name_requests_a_first_certificate(server, certificate, monkeypatch):
    certificate.get()
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc2.example.org")
    server.seen.clear()
    certificate.renew()
    assert server.requests() == ["simpleenroll"] * 2 and not any(each.certificate for each in server.seen)
    assert certificate.current().dns_name == "pc2.example.org"


@pytest.mark.parametrize("damage", ["certificate", "key"])
def test_a_certificate_that_cant_be_used_isnt_a_login(server, certificate, damage):
    enrollment = certificate.get()
    if damage == "key":
        enrollment.private_key.unlink()
    else:
        enrollment.certificate.write_text("no")
    server.seen.clear()
    certificate.renew()
    assert set(server.requests()) == {"simpleenroll"}


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_a_server_that_doesnt_take_the_certificate(servers, pki, ca, own_ca, clock, version):
    """The look finds out, before a request is made."""
    certificate = certificate_from(servers(pki, ca, own_ca), clock)
    certificate.get()
    strict = servers(pki, ca, own_ca, tls=version, trusted=Authority(pki, "Another CA"))
    port = int(strict.address.partition(":")[2])
    certificate.source._talk = lambda task: talk(task | {"port": port})
    with pytest.raises(EnrollmentFailed):
        certificate.renew()
    assert strict.seen == [] and certificate.store.pending() is None
    assert certificate.is_usable()


@pytest.mark.parametrize(
    ("reason", "taken"),
    [
        ("TLSV1_ALERT_UNKNOWN_CA", False), ("SSLV3_ALERT_CERTIFICATE_EXPIRED", False), ("SSLV3_ALERT_CERTIFICATE_REVOKED", False),
        ("TLSV13_ALERT_CERTIFICATE_REQUIRED", False), ("SSLV3_ALERT_HANDSHAKE_FAILURE", False),
        ("TLSV1_ALERT_INTERNAL_ERROR", True), ("UNEXPECTED_EOF_WHILE_READING", True), (None, True),
    ],
)  # fmt: skip
def test_a_connection_that_the_server_ends_after_the_request_was_sent(server, certificate, monkeypatch, reason, taken):
    """With TLS 1.3, a server refuses the client's certificate only then. After anything else, it may have the request."""
    certificate.get()
    answer = http.client.HTTPSConnection.getresponse

    def ended(connection):
        if connection._method != "POST":
            return answer(connection)
        error = ssl.SSLError(1, "the connection ended")
        error.reason = reason
        raise error

    monkeypatch.setattr(http.client.HTTPSConnection, "getresponse", ended)
    with pytest.raises(CertificateOutcomeUnknown if taken else EnrollmentFailed):
        certificate.renew()
    assert (certificate.store.pending() is not None) == taken


# --- waiting for approval ---------------------------------------------------------------------------------------------


WAIT = (202, {"Retry-After": "3600"}, b"")


def test_the_same_request_is_sent_again_until_it_is_approved(server, certificate, clock):
    server.answers = [WAIT]
    with pytest.raises(CertificateRequestWaitingUnnumbered) as error:
        certificate.get()
    assert str(error.value) == f"the certificate request is waiting for approval at {server.address}"
    pending = certificate.store.pending()
    assert pending.waiting and pending.request_id == "" and pending.waiting_since
    server.answers = [WAIT]
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        certificate.renew(90)
    assert certificate.store.pending() == pending
    later = certificate_from(server, clock, password="")  # after a restart
    assert later.renew(90) is True
    assert len({each.csr for each in server.seen if each.csr}) == 1 and len(server.issued) == 1
    assert later.current().directory == pending.directory and later.store.pending() is None


def test_a_renewal_that_waits_logs_in_with_the_certificate_each_time(server, certificate):
    certificate.get()
    server.answers = [WAIT]
    server.seen.clear()
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        certificate.renew()
    assert certificate.renew(90) is True
    assert server.requests() == ["simplereenroll"] * 2 and not any(each.login for each in server.seen)
    assert len(server.issued) == 2


def test_a_renewal_that_waits_until_the_certificate_has_expired(server, certificate, clock):
    certificate.get()
    server.answers = [WAIT]
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        certificate.renew()
    clock.days = 31
    server.seen.clear()
    certificate.renew(90)
    assert server.requests() == ["simpleenroll"] * 2 and len(server.issued) == 2


def test_a_request_that_waited_is_refused(server, certificate):
    server.answers = [WAIT, (403, {}, b"no")]
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        certificate.get()
    with pytest.raises(CertificateRequestRefused):
        certificate.renew(90)
    assert certificate.store.pending() is None


@pytest.mark.parametrize("trouble", ["break", "password", "away"])
def test_a_request_goes_on_waiting(server, certificate, trouble):
    server.answers = [WAIT]
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        certificate.get()
    pending = certificate.store.pending()
    if trouble == "break":
        server.answers = ["break"]
    elif trouble == "password":
        server.users = {}
    else:
        server.close()
    with pytest.raises(EnrollmentPasswordRefused if trouble == "password" else EnrollmentFailed):
        certificate.renew(90)
    assert certificate.store.pending() == pending
    if trouble == "away":
        return
    server.users = {USER: PASSWORD}
    certificate.source.password.write(PASSWORD)
    assert certificate.renew(90) is True and len(server.issued) == 1


def test_a_request_whose_copy_is_gone_isnt_repeated(server, certificate):
    server.answers = [WAIT]
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        certificate.get()
    (certificate.store.pending().directory / root_utils.STORE_REQUEST).unlink()
    with pytest.raises(CertificateRequestPending):
        certificate.renew(90)


# --- the process ---------------------------------------------------------------------------------------------------------


@pytest.fixture
def process(monkeypatch):
    """Really start one, with the code from here."""
    code = f"import sys; sys.path.insert(0, {str(SOURCE)!r}); from pardus_connector.enrollment import est_client; est_client.main()"
    monkeypatch.setattr(utils, "EST_COMMAND", [sys.executable, "-I", "-c", code])
    return lambda task: run_process(utils.EST_COMMAND, task)


def test_the_whole_way_through_a_process(server, clock, process, monkeypatch):
    commands = []

    def watched(task):
        assert not any(PASSWORD in str(part) for part in utils.EST_COMMAND)
        commands.append(task)
        return process(task)

    certificate = certificate_from(server, clock, talk=watched)
    certificate.get()
    certificate.renew()
    assert [("password" in task, "certificate" in task) for task in commands] == [(False, False), (True, False), (False, True), (True, True)]
    assert not any("PRIVATE" in json.dumps(task) for task in commands)  # only where the key is


def test_the_command_is_what_the_package_has():
    assert utils.EST_COMMAND == [sys.executable, "-I", "-m", est_client.__name__]


def test_a_server_that_never_answers(server, clock, process, monkeypatch):
    monkeypatch.setattr(utils, "CA_TIMEOUT", 2)
    server.answer = lambda handler: time.sleep(5) if handler.command == "POST" else EstServer.answer(server, handler)
    certificate = certificate_from(server, clock, talk=process)
    with pytest.raises(CertificateOutcomeUnknown, match="no answer within 2 seconds"):
        certificate.get()


# --- the stored password --------------------------------------------------------------------------------------------------


def test_only_root_can_read_it(caplog):
    caplog.set_level(logging.DEBUG)
    stored = StoredPassword("est.example.org", USER)
    assert stored.read() is None and not stored.is_refused()
    assert stored.write(PASSWORD) is True and stored.write(PASSWORD) is False
    assert stored.read() == PASSWORD
    assert stat.S_IMODE(stored.path.stat().st_mode) == 0o600 and stat.S_IMODE(stored.path.parent.stat().st_mode) == 0o700
    assert PASSWORD not in repr(stored) + repr(vars(stored)) + caplog.text


def test_there_is_one_for_each_server_and_user():
    StoredPassword("a", "x").write("1")
    assert StoredPassword("a", "x").read() == "1"
    assert [StoredPassword(*each).read() for each in (("b", "x"), ("a", "y"), ("a\nx", ""))] == [None] * 3


def test_a_refusal_of_an_older_password_doesnt_count():
    stored = StoredPassword("a", "x")
    stored.write("new")
    stored.refuse("old")
    assert not stored.is_refused()


@pytest.mark.parametrize("content", ["", "{", "[]", "{}", '{"password": 5}', '{"password": ""}', '"s3cret-pass"', '{"password": "s3cret-pass"'])
def test_a_damaged_file_counts_as_none(content, caplog):
    stored = StoredPassword("a", "x")
    stored.write(PASSWORD)
    stored.path.write_text(content)
    assert stored.read() is None and not stored.is_refused()
    assert PASSWORD not in caplog.text
    assert stored.write(PASSWORD) is True and stored.read() == PASSWORD


def test_those_that_nobody_uses_are_deleted():
    kept, unused = StoredPassword("a", "x"), StoredPassword("b", "x")
    delete_unused(set())  # without a directory
    kept.write("1")
    unused.write("2")
    delete_unused({kept.id})
    assert kept.read() == "1" and list(Path(root_utils.PASSWORDS_DIR).iterdir()) == [kept.path]
