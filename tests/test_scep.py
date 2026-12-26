"""Certificates from a SCEP server (#121). strongSwan's ``pki`` and the server are ``fake_scep``."""

import logging
import signal
import stat
import sys
import textwrap
import time
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fake_scep import (
    ENOUGH, LOST, NO_FETCHER, PASSWORD, REFUSED, UNREACHABLE, URL, WAITS, ScepServer, rsa_key, scep_ca, server_certificate,
)  # fmt: skip

from pardus_connector import utils as root_utils
from pardus_connector.enrollment import ScepSettings, ScepSource, kerberos, scep, utils
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.enrollment.scep import Printed, run_pki
from pardus_connector.errors import (
    CertificateOutcomeUnknown,
    CertificateRejected,
    CertificateRequestPending,
    CertificateRequestWaitingUnnumbered,
    EnrollmentFailed,
    EnrollmentServerUntrusted,
    EnrollmentToolMissing,
    IssuerUnreadable,
    ScepRequestRefused,
)

FQDN = "pc1.example.org"


@pytest.fixture(autouse=True)
def directories(tmp_path, monkeypatch):
    for name in ("CERTIFICATES_DIR", "PASSWORDS_DIR"):
        monkeypatch.setattr(root_utils, name, tmp_path / name)
    monkeypatch.setattr(utils, "KEYTAB", tmp_path / "krb5.keytab")
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: FQDN)


class Clock:
    days = 0

    def __call__(self):
        return datetime.now(UTC) + timedelta(days=self.days)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def ca(pki):
    return scep_ca(pki)


@pytest.fixture
def server(ca):
    return ScepServer(ca)


def certificate_from(server, clock=lambda: datetime.now(UTC), password=PASSWORD, **settings):
    source = ScepSource(ScepSettings(**{"url": URL, "issuer": server.ca.file} | settings), server, now=clock)
    if password:
        source.password.write(password)
    return MachineCertificate(source, now=clock)


@pytest.fixture
def certificate(server, clock):
    """The machine's certificate from the server."""
    return certificate_from(server, clock)


def serial(enrollment):
    return x509.load_pem_x509_certificate(enrollment.certificate.read_bytes()).serial_number


# --- the first certificate -------------------------------------------------------------------------------


def test_a_certificate_is_requested_and_used(server, certificate):
    enrollment = certificate.get()
    (issued,) = server.issued.values()
    assert x509.load_pem_x509_certificate(enrollment.certificate.read_bytes()) == issued
    (seen,) = server.seen
    assert (seen.kind, seen.password, seen.subject, seen.names, seen.cipher) == ("first", PASSWORD, f"CN={FQDN}", (FQDN,), "aes")
    assert seen.encrypted_for == server.ca.certificate and seen.trusted == (server.ca.certificate,)
    assert (enrollment.dns_name, enrollment.source) == (FQDN, URL)
    assert certificate.store.pending() is None and certificate.attempt().code == ""


def test_the_password_is_in_no_argument_and_not_in_the_stored_request(server, certificate, tmp_path):
    server.approves = True
    with pytest.raises(CertificateRequestWaitingUnnumbered):
        certificate.get()
    assert not any(PASSWORD in argument for command in server.commands for argument in command)
    assert certificate.store.pending().request
    holds = [path for path in tmp_path.rglob("*") if path.is_file() and PASSWORD.encode() in path.read_bytes()]
    assert holds == [certificate.source.password.path]
    assert stat.S_IMODE(holds[0].stat().st_mode) == 0o600


def test_a_server_that_needs_no_password(server, clock):
    server.password = None
    certificate_from(server, clock, password=None).get()
    assert [each.password for each in server.seen] == [None]


def test_nothing_is_left_of_the_servers_files(server, certificate, tmp_path, monkeypatch):
    monkeypatch.setattr(scep.tempfile, "tempdir", str(tmp_path / "temporary"))
    (tmp_path / "temporary").mkdir()
    certificate.get()
    (look, _) = server.commands
    assert look[look.index("--caout") + 1].startswith(str(tmp_path / "temporary"))
    assert list((tmp_path / "temporary").iterdir()) == []


@pytest.mark.parametrize(
    ("url", "name"),
    [
        ("HTTP://CA.example.org:80/Scep/", "http://ca.example.org/Scep"),
        ("https://ca.example.org:443", "https://ca.example.org"),
        ("https://ca.example.org:80/a", "https://ca.example.org:80/a"),
        ("http://ca.example.org/certsrv/mscep/mscep.dll", "http://ca.example.org/certsrv/mscep/mscep.dll"),
        ("nonsense", "nonsense"),
    ],
)
def test_the_same_address_has_the_same_name(url, name):
    assert ScepSettings.name_of(url) == name


@pytest.mark.parametrize(
    "changes",
    [
        {"url": "ca.example.org/scep"}, {"url": "ftp://ca.example.org/"}, {"url": "http://a:b@ca.example.org/"},
        {"url": "http://ca.example.org/scep?x=1"}, {"url": "http://ca.example.org/a b"}, {"url": "http://"},
        {"url": "http://ca.example.org:0/"}, {"url": "http://ca.example.org/#x"}, {"dns_name": "pc 1"}, {"key_size": 1024},
    ],
)  # fmt: skip
def test_wrong_settings(changes):
    with pytest.raises(ValueError):
        ScepSettings(**{"url": URL, "issuer": "ca.pem"} | changes)


def test_a_name_that_is_given_has_a_password_of_its_own(server, clock):
    certificate = certificate_from(server, clock, dns_name="PC7.example.org")
    assert certificate.get().dns_name == "pc7.example.org"
    assert server.seen[0].names == ("pc7.example.org",) and server.seen[0].subject == "CN=pc7.example.org"
    assert ScepSource.password_of(URL, "").read() is None
    assert ScepSource.password_of(f"{URL}/", "pc7.EXAMPLE.org").read() == PASSWORD


def test_a_name_too_long_for_the_subject(server, clock):
    name = f"pc1.{'a' * 60}.example.org"
    assert certificate_from(server, clock, dns_name=name).get().dns_name == name
    assert (server.seen[0].subject, server.seen[0].names) == ("CN=pc1", (name,))


def test_a_certificate_that_fails_a_check_is_not_used(server, certificate):
    issue = server.ca.issue
    server.ca.issue = lambda key, names: issue(key, names=("other.example.org",))
    with pytest.raises(CertificateRejected):
        certificate.get()
    assert certificate.store.current() is None


# --- whom the request is encrypted for ------------------------------------------------------------------------


def test_a_server_with_certificates_of_its_own(server, certificate):
    """As NDES has them: one to sign with, and one to encrypt for."""
    signs, encrypts = (server_certificate(server.ca, rsa_key(n), encrypts=n == 2) for n in (1, 2))
    server.certificates = [signs, encrypts, server.ca.certificate]
    certificate.get()
    assert server.seen[0].encrypted_for == encrypts
    # pki has to know who signs the answer. Otherwise it may drop the certificate that is in it.
    assert server.seen[0].trusted == (server.ca.certificate, signs, encrypts)


def refused_without_a_word(server, certificate):
    with pytest.raises(EnrollmentServerUntrusted) as error:
        certificate.get()
    assert server.seen == [] and certificate.store.pending() is None and certificate.store.current() is None
    return str(error.value)


def test_a_certificate_of_another_pc_gets_no_password(server, certificate, caplog):
    """Somebody between the PC and the server could send the one of their own PC, whose key they have."""
    server.certificates = [server_certificate(server.ca, agent=False)]
    assert URL in refused_without_a_word(server, certificate)
    assert "pc9.example.org" in caplog.text
    server.certificates.append(server.ca.certificate)
    refused_without_a_word(server, certificate)


def test_an_unmarked_certificate_of_the_server_isnt_passed_over_for_the_cas(server, clock, pki):
    """The server couldn't read what is encrypted for the CA. An administrator can say that this one is right."""
    own = server_certificate(server.ca, agent=False)
    server.certificates = [server.ca.certificate, own]
    refused_without_a_word(server, certificate_from(server, clock))
    certificate_from(server, clock, server_certificate=pki.cert_file(own, "own.pem")).get()
    assert server.seen[0].encrypted_for == own and set(server.seen[0].trusted) == {server.ca.certificate, own}


def test_only_what_the_ca_signed_may_sign_an_answer(server, certificate, pki):
    good, other = server_certificate(server.ca), server_certificate(scep_ca(pki, "Other CA", 3), rsa_key(2))
    server.certificates = [good, other, scep_ca(pki, "Other CA", 3).certificate, server.ca.certificate]
    certificate.get()
    assert server.seen[0].trusted == (server.ca.certificate, good)


def test_the_cas_above_the_issuing_one_dont_matter(server, certificate, pki):
    server.certificates = [scep_ca(pki, "Root CA", 3).certificate, server.ca.certificate]
    certificate.get()
    assert server.seen[0].encrypted_for == server.ca.certificate


@pytest.mark.parametrize("which", ["another CA", "agent of another CA", "expired", "not yet valid", "signs only", "no RSA"])
def test_other_certificates_that_arent_trusted(server, certificate, pki, which):
    other = scep_ca(pki, "Other CA", 3)
    server.certificates = [{
        "another CA": lambda: other.certificate,
        "agent of another CA": lambda: server_certificate(other),
        "expired": lambda: server_certificate(server.ca, days_before=9, days_after=-1),
        "not yet valid": lambda: server_certificate(server.ca, days_before=-3),
        "signs only": lambda: server_certificate(server.ca, encrypts=False),
        "no RSA": lambda: server_certificate(server.ca, pki.key()),
    }[which]()]  # fmt: skip
    refused_without_a_word(server, certificate)


def test_the_clock_may_be_a_little_behind(server, certificate):
    """A server that was set up just now has a certificate that is valid from that second."""
    server.certificates = [server_certificate(server.ca, days_before=-0.5)]
    certificate.get()
    assert server.seen[0].encrypted_for == server.certificates[0]


def test_a_ca_with_the_same_name_isnt_the_same(server, certificate, pki):
    server.certificates = [scep_ca(pki, number=3).certificate]
    refused_without_a_word(server, certificate)


def test_a_server_certificate_that_is_given(server, clock, pki):
    own = server_certificate(scep_ca(pki, "Other CA", 3), agent=False)
    server.certificates = [own, server.ca.certificate]
    file = pki.cert_file(own, "own.pem")
    certificate = certificate_from(server, clock, server_certificate=file)
    certificate.get()
    assert server.seen[0].encrypted_for == own and server.seen[0].trusted == (server.ca.certificate, own)


def test_a_given_certificate_that_the_server_doesnt_have(server, clock, pki):
    given = pki.cert_file(server_certificate(server.ca, agent=False), "own.pem")
    server.certificates = [server_certificate(server.ca, rsa_key(2), agent=False)]
    refused_without_a_word(server, certificate_from(server, clock, server_certificate=given))


def test_nothing_is_requested_without_the_cas_certificate(server, clock, tmp_path):
    (tmp_path / "no.pem").write_text("no")
    certificate = certificate_from(server, clock, issuer=tmp_path / "no.pem")
    with pytest.raises(IssuerUnreadable):
        certificate.get()
    assert server.commands == []


# --- what can go wrong --------------------------------------------------------------------------------------


@pytest.mark.parametrize("how", ["wrong", "none"])
def test_a_refusal_ends_the_request_and_says_that_it_may_be_the_password(server, clock, how):
    certificate = certificate_from(server, clock, password="wr0ng" if how == "wrong" else None)
    with pytest.raises(ScepRequestRefused) as error:
        certificate.get()
    assert "badRequest - transaction not permitted or supported" in str(error.value)
    assert "pardus-connector change PROFILE --ask-password" in str(error.value)
    assert certificate.store.pending() is None and len(server.seen) == 1
    certificate.source.password.write(PASSWORD)
    certificate.get()


@pytest.mark.parametrize("status", [302, 403, 404, 501, 503])
def test_an_http_status_that_is_a_refusal(server, certificate, status):
    server.answers = [(1, f"did not receive a valid SCEP response: HTTP {status}")]
    with pytest.raises(ScepRequestRefused, match=f"HTTP {status}"):
        certificate.get()
    assert certificate.store.pending() is None


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ((1, "did not receive a valid SCEP response: HTTP 500"), "HTTP 500"),
        ((1, LOST), "Empty reply from server"),
        ((None, "no answer within 100 seconds"), "no answer within 100 seconds"),
        ((0, "Issued certificate"), "Issued certificate"),
        ((0, "Issued certificate", b"no certificate"), "Issued certificate"),
        ((1, "unable to verify PKCS#7 container"), "unable to verify PKCS#7 container"),
        ((-11, "something new"), "something new"),
    ],
)
def test_an_unclear_answer_stops_every_other_request(server, certificate, answer, reason):
    server.answers = [answer]
    with pytest.raises(CertificateOutcomeUnknown) as error:
        certificate.get()
    assert reason in str(error.value)
    with pytest.raises(CertificateRequestPending):
        certificate.get()
    assert len(server.seen) == 1


NOT_SENT = {
    "no connection": UNREACHABLE,
    "no TLS": "libcurl request failed [60]: SSL certificate problem: self-signed certificate\ndid not receive a valid SCEP response: HTTP 0",
    "no file": "could not load signature cacert file 'ca.der'",
    "no key": "building something\nloading client cert file 'c1.pem' failed",
}


@pytest.mark.parametrize("messages", NOT_SENT.values(), ids=NOT_SENT)
def test_a_request_that_was_never_sent_can_be_repeated(server, certificate, messages):
    server.answers = [(1, messages)]
    with pytest.raises(EnrollmentFailed):
        certificate.get()
    assert certificate.store.pending() is None
    certificate.get()


@pytest.mark.parametrize(
    ("look", "error", "words"),
    [
        ((1, UNREACHABLE), EnrollmentFailed, "Could not connect to server"),
        ((1, NO_FETCHER), EnrollmentToolMissing, "libstrongswan-extra-plugins"),
        ((1, "did not receive a valid SCEP response: HTTP 404"), EnrollmentFailed, "HTTP 404"),
        ((None, "no answer within 100 seconds"), EnrollmentFailed, "no answer within 100 seconds"),
        ((0, ""), EnrollmentFailed, "it ended without an answer"),
    ],
)
def test_a_server_that_gives_no_certificates(server, certificate, look, error, words):
    server.look = look
    with pytest.raises(error, match=words):
        certificate.get()
    assert server.seen == [] and certificate.store.pending() is None


def test_strongswans_tool_isnt_installed(server, clock, monkeypatch):
    monkeypatch.setattr(utils, "PKI_COMMAND", ["/nowhere/pki"])
    certificate = certificate_from(server, clock)
    certificate.source._pki = run_pki
    with pytest.raises(EnrollmentToolMissing, match="the package strongswan-pki"):
        certificate.get()
    assert certificate.store.pending() is None


def test_the_tool_goes_away_after_the_look(server, certificate):
    def pki(arguments, password):
        if arguments[0] == "--scep":
            raise FileNotFoundError(2, "No such file or directory")
        return server(arguments, password)

    certificate.source._pki = pki
    with pytest.raises(EnrollmentFailed, match="No such file or directory"):
        certificate.get()
    assert certificate.store.pending() is None


def test_a_server_without_aes(server, certificate):
    server.knows_aes = False
    certificate.get()
    assert [each.cipher for each in server.seen] == ["des3"]


def test_a_server_with_nothing_but_sha1_gets_nothing(server, certificate):
    def pki(arguments, password):
        if arguments[0] == "--scep":
            return Printed(1, messages="sha256 digest algorithm not supported by CA")
        return server(arguments, password)

    certificate.source._pki = pki
    with pytest.raises(EnrollmentFailed, match="sha256 digest algorithm not supported by CA"):
        certificate.get()


# --- renewing ------------------------------------------------------------------------------------------------------


def test_a_renewal_is_signed_with_the_certificate(server, certificate):
    first = certificate.get()
    assert certificate.renew() is True
    renewal = server.seen[1]
    assert (renewal.kind, renewal.password, renewal.names) == ("renewal", None, (FQDN,))
    command = server.commands[-1]
    assert command[command.index("--cert") + 1] == str(first.certificate)
    assert command[command.index("--key") + 1] == str(first.private_key) != command[command.index("--in") + 1]
    assert serial(certificate.store.current()) != serial(first)


def test_a_server_that_wants_the_password_too(server, certificate):
    """Such as Debian's scepserver."""
    certificate.get()
    server.renewal_needs_password = True
    certificate.renew()
    assert [(each.kind, each.password) for each in server.seen[1:]] == [("renewal", None), ("renewal", PASSWORD)]
    assert len(server.issued) == 2


@pytest.mark.parametrize("password", [PASSWORD, None])
def test_a_refused_renewal_keeps_the_certificate(server, certificate, password):
    first = certificate.get()
    server.answers = [(1, REFUSED)] * 2
    if password is None:
        certificate.source.password.path.unlink()
    with pytest.raises(ScepRequestRefused):
        certificate.renew()
    assert len(server.seen) == (2 if password is None else 3)
    assert certificate.store.current() == first and certificate.store.pending() is None


@pytest.mark.parametrize("answer", ["yes", "refused"])
def test_a_server_that_doesnt_renew(server, certificate, answer):
    certificate.get()
    server.renews = False
    if answer == "yes":
        certificate.renew()
    else:
        server.password = "an0ther"
        with pytest.raises(ScepRequestRefused):
            certificate.renew()
    assert [(each.kind, each.password, each.subject) for each in server.seen[1:]] == [("first", PASSWORD, f"CN={FQDN}")]


def test_after_the_certificate_has_expired_the_password_is_used(server, certificate, clock):
    certificate.get()
    clock.days = 31
    server.issue = {"days_after": 60}
    certificate.renew()
    assert (server.seen[1].kind, server.seen[1].password) == ("first", PASSWORD)


def test_a_machine_with_another_name_requests_a_first_certificate(server, certificate, monkeypatch):
    certificate.get()
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc2.example.org")
    assert certificate.renew() is True
    assert (server.seen[1].kind, server.seen[1].names) == ("first", ("pc2.example.org",))


def test_a_renewal_asks_for_the_same_names(server, certificate):
    issue = server.ca.issue
    server.ca.issue = lambda key, names: issue(key, names=(FQDN, "alias.example.org"))
    certificate.get()
    certificate.renew()
    assert server.seen[1].names == (FQDN, "alias.example.org")


# --- requests that wait for approval ------------------------------------------------------------------------------------


def wait_for(certificate, how="get"):
    with pytest.raises(CertificateRequestWaitingUnnumbered) as error:
        getattr(certificate, how)()
    assert URL in str(error.value)


def test_the_same_request_is_sent_again_until_it_is_approved(server, certificate):
    server.approves = True
    wait_for(certificate)
    key = certificate.store.pending().private_key.read_bytes()
    wait_for(certificate, "renew")
    server.approved |= server.waiting
    certificate.get()
    assert len({each.number for each in server.seen}) == 1 and len(server.seen) == 3
    assert len(server.issued) == 1 and certificate.store.current().private_key.read_bytes() == key


def test_a_renewal_that_waits(server, certificate):
    certificate.get()
    server.approves = True
    wait_for(certificate, "renew")
    server.approved |= server.waiting
    assert certificate.renew() is True
    assert [each.kind for each in server.seen] == ["first", "renewal", "renewal"]
    assert server.seen[1].number == server.seen[2].number and len(server.issued) == 2


def test_a_renewal_that_waits_until_the_certificate_has_expired(server, certificate, clock):
    certificate.get()
    server.approves, server.issue = True, {"days_after": 60}
    wait_for(certificate, "renew")
    server.approved |= server.waiting
    clock.days = 31
    assert certificate.renew() is True
    assert (server.seen[-1].kind, server.seen[-1].number, server.seen[-1].password) == ("first", server.seen[1].number, PASSWORD)


def test_a_request_that_waited_is_refused(server, certificate):
    server.approves = True
    wait_for(certificate)
    server.denied |= server.waiting
    with pytest.raises(ScepRequestRefused):
        certificate.get()
    assert certificate.store.pending() is None and len(server.seen) == 2


@pytest.mark.parametrize("then", [UNREACHABLE, LOST, "no answer within 100 seconds", "did not receive a valid SCEP response: HTTP 403"])
def test_the_server_has_a_request_even_if_asking_once_more_fails(server, certificate, then):
    server.answers = [(1, f"{WAITS}\n{then}")]
    wait_for(certificate)
    certificate.get()
    assert len({each.number for each in server.seen}) == 1


def test_a_refusal_right_after_it_waited(server, certificate):
    server.answers = [(1, f"{WAITS}\n{REFUSED}")]
    with pytest.raises(ScepRequestRefused):
        certificate.get()
    assert certificate.store.pending() is None


@pytest.mark.parametrize("trouble", ["no connection", "unclear", "other certificate", "tool"])
def test_a_request_goes_on_waiting(server, certificate, trouble):
    server.approves = True
    wait_for(certificate)
    if trouble == "no connection":
        server.look = (1, UNREACHABLE)
    elif trouble == "unclear":
        server.answers = [(1, LOST)]
    elif trouble == "other certificate":
        server.certificates = [server_certificate(server.ca, agent=False)]
    else:
        server.look = (1, NO_FETCHER)
    with pytest.raises(EnrollmentFailed):
        certificate.renew()
    assert certificate.store.pending().waiting
    server.look, server.certificates = None, [server.ca.certificate]
    server.approved |= server.waiting
    assert certificate.renew() is True and len(server.issued) == 1


# --- strongSwan's tool ---------------------------------------------------------------------------------------------------


@pytest.fixture
def tool(tmp_path, monkeypatch):
    """Put a program in the place of ``pki``. It runs with ``arguments`` and ``options``, the content of its options' file."""

    def make(code):
        program = tmp_path / "pki.py"
        program.write_text(
            "import os, sys, time\narguments = sys.argv[1:]\n"
            "options = open(arguments[-1], encoding='utf-8').read() if '--options' in arguments else None\n" + textwrap.dedent(code)
        )
        monkeypatch.setattr(utils, "PKI_COMMAND", [sys.executable, "-I", str(program)])

    return make


@pytest.mark.parametrize(
    "password",
    ["plain", "two words", "ha#sh", "#first", 'qu"ote', "apo's", "back\\slash", "end\\", "Çığöş€", "--dn", "$HOME `id`", "%s"],
)
def test_the_tool_gets_the_password_from_memory(tool, password, tmp_path):
    """Each of these was tried with the real tool."""
    tool("""
        name = os.readlink(arguments[-1])
        sys.stdout.write(repr((arguments[:-1], options, name, os.environ["LC_ALL"], "LANGUAGE" in os.environ)))
    """)
    printed = run_pki(["--scep", "--url", URL], password)
    arguments, options, name, language, other = eval(printed.output)
    assert arguments == ["--scep", "--url", URL, "--options"]
    quote = options.removeprefix("--password ")[0]
    assert options == f"--password {quote}{password}{quote}\n" and quote not in password
    assert name.startswith("/memfd:") and (language, other) == ("C.UTF-8", False)
    assert printed.status == 0


def test_without_a_password_there_is_no_file(tool):
    tool("sys.stdout.write(repr(arguments))")
    assert eval(run_pki(["--scepca"]).output) == ["--scepca"]


@pytest.mark.parametrize("password", ["bo\"th'", "a\nb", "a\0b"])
def test_a_password_that_the_tool_would_misread(tool, password):
    tool("sys.exit(5)")
    with pytest.raises(ValueError) as error:
        run_pki(["--scep"], password)
    assert password not in str(error.value)


def test_only_what_matters_is_kept_of_what_it_prints(tool):
    tool('''
        print("plugin 'tpm': failed to load - tpm_plugin_create returned NULL", file=sys.stderr)
        print("TPM 2.0 - could not load \\"libtss2-tcti-tabrmd.so.0\\"", file=sys.stderr)
        print("building CRED_CONTAINER - PKCS7 failed, tried 3 builders\\n", file=sys.stderr)
        print("transaction ID: 1\\n  using trusted certificate \\"CN=a\\"", file=sys.stderr)
        sys.exit(3)
    ''')
    printed = run_pki([])
    assert printed == Printed(3, b"", 'transaction ID: 1\n  using trusted certificate "CN=a"')


@pytest.mark.parametrize("sent", [True, False])
def test_the_tool_takes_too_long(server, clock, tool, monkeypatch, sent):
    monkeypatch.setattr(utils, "CA_TIMEOUT", 1)
    tool(f"""
        if {sent}:
            print("transaction ID: 1", file=sys.stderr, flush=True)
        time.sleep(60)
    """)
    certificate = certificate_from(server, clock)
    certificate.source._pki = lambda arguments, password: (server if arguments[0] == "--scepca" else run_pki)(arguments, password)
    started = time.monotonic()
    with pytest.raises(CertificateOutcomeUnknown if sent else EnrollmentFailed, match="no answer within 1 seconds"):
        certificate.get()
    assert time.monotonic() - started < 20
    assert (certificate.store.pending() is not None) is sent


def test_the_tool_is_stopped_if_the_daemon_is(tool, monkeypatch):
    """It would go on by itself otherwise."""
    tool("time.sleep(20)")
    started = []

    def stopped(process, *_, **__):
        started.append(process)
        raise KeyboardInterrupt

    monkeypatch.setattr(scep.subprocess.Popen, "communicate", stopped)
    with pytest.raises(KeyboardInterrupt):
        run_pki(["--scep"])
    assert started[0].wait(5) == -signal.SIGKILL


def test_a_certificate_from_a_run_that_failed_isnt_used(server, certificate, ca):
    pem = ca.issue(rsa_key(3), names=(FQDN,)).public_bytes(serialization.Encoding.PEM)
    server.answers = [(1, "transaction ID: 1\nsomething went wrong", pem)]
    with pytest.raises(CertificateOutcomeUnknown, match="something went wrong"):
        certificate.get()


def test_a_request_needs_its_key(server, certificate):
    """A user's program has none, and SCEP is for the machine only."""
    with certificate.source.connect() as connection:
        connection.check()
        with pytest.raises(ValueError, match="needs the key"):
            connection.request(b"", None)
    assert server.seen == []


def test_the_log_and_the_errors_hold_no_password(server, certificate, caplog):
    caplog.set_level(logging.DEBUG)
    certificate.get()
    server.renewal_needs_password = True
    certificate.renew()
    server.password = "0ther"
    with pytest.raises(ScepRequestRefused) as error:
        certificate.renew()
    assert "refused a renewal without the password" in caplog.text
    assert PASSWORD not in caplog.text + str(error.value) + repr(certificate.source.settings)


def test_the_reason_is_short():
    assert len(Printed(1, messages=f"failInfo:  {'x' * 9000}").reason) == utils.REASON_MAX
    assert Printed(1, messages=f"{WAITS}\n{ENOUGH}").reason == ENOUGH
