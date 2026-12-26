"""Requesting certificates (todo.md 1.6) with a fake CA. Nothing here needs a network or impacket."""

import base64
import contextlib
import json
import logging
import sys
import time

import pytest
from conftest import DER
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from pardus_connector.certificate_store import CertificateStore
from pardus_connector.enrollment import AdcsSettings, AdcsSource, adcs, kerberos, utils
from pardus_connector.enrollment.adcs import Exchange, talk_to_ca
from pardus_connector.enrollment.kerberos import Account
from pardus_connector.enrollment.utils import Checker, Fixer
from pardus_connector.errors import (
    CertificateOutcomeUnknown,
    CertificateRejected,
    CertificateRequestPending,
    CertificateRequestRefused,
    CertificateRequestWaiting,
    CertificateUnreadable,
    CommandFailed,
    DnsHostNameWrong,
    EnrollmentFailed,
    IssuerUnreadable,
    MachineAccountMissing,
)

FQDN = "pc1.example.org"
SOURCE = "ca1.example.org\\Example CA"
KEYTAB = """Keytab name: FILE:/etc/krb5.keytab
KVNO Principal
---- --------------------------------------------------------------------------
   2 PC1$@EXAMPLE.ORG
   2 PC1$@EXAMPLE.ORG
   2 host/pc1.example.org@EXAMPLE.ORG
   2 host/PC1@EXAMPLE.ORG
"""

ACCESS_DENIED = 0x80070005
WRONG_CA_NAME = 0x80070057
TEMPLATE_DENIED = 0x80094012
DENIED_BY_ADMIN = 0x80094014
OUT_OF_MEMORY = 0x8007000E


class Tools:
    """klist, kinit, kvno and ldapsearch."""

    def __init__(self):
        self.keytab = KEYTAB
        self.directory = f"dn: CN=PC1,CN=Computers,DC=example,DC=org\ndNSHostName: {FQDN}\n\n"
        self.failing = None
        self.calls = []

    def __call__(self, command, variables):
        self.calls.append((command, dict(variables)))
        if command[0] == self.failing:
            raise CommandFailed(command=command[0], status=1, output="no")
        if command[0] == "kinit":
            cache = kerberos.Path(command[command.index("-c") + 1])  # a plain path: impacket 0.12 doesn't know "FILE:"
            cache.write_text("ticket")
            self.cache = cache
        return {"klist": self.keytab, "kinit": "", "kvno": "", "ldapsearch": self.directory}[command[0]]

    def names(self):
        return [command[0] for command, _ in self.calls]


class FakeCa:
    """What the process that talks to the CA gives back."""

    def __init__(self, tools, ca):
        self.tools = tools
        self.ca = ca
        self.exchange = None  # given back as it is
        self.issue = {}  # options for the certificate
        self.number = 41
        self.tasks = []
        self.csr = None

    def __call__(self, task, cache):
        assert cache == str(self.tools.cache)
        assert self.tools.cache.exists()
        self.tasks.append(task)
        if "csr" in task:
            self.number += 1
            self.csr = x509.load_der_x509_csr(base64.b64decode(task["csr"]))
        return self.exchange or self.issued()

    def issued(self, **options):
        certificate = self.ca.issue(self.csr, **(self.issue | options)).public_bytes(DER)
        return self.answer(3, certificate=base64.b64encode(certificate).decode())

    def answer(self, disposition, status=0, **more):
        answer = {"request_id": self.number, "disposition": disposition, "status": status, "message": ""}
        return Exchange(sent=True, answer=answer | more)


@pytest.fixture(autouse=True)
def machine(tmp_path, monkeypatch):
    keytab = tmp_path / "krb5.keytab"
    keytab.write_text("keys")
    monkeypatch.setattr(utils, "KEYTAB", keytab)
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc1")


@pytest.fixture
def tools():
    return Tools()


@pytest.fixture
def fake(tools, ca):
    return FakeCa(tools, ca)


@pytest.fixture
def store(tmp_path):
    return CertificateStore(tmp_path / "certificates")


@pytest.fixture
def source(tools, fake, ca):
    return AdcsSource(settings(ca.file), tools, fake)


def settings(issuer, **changes):
    values = {
        "controller": "dc1.example.org",
        "ca_host": "ca1.example.org",
        "ca_name": "Example CA",
        "template": "Machine8021X",
        "issuer": issuer,
    }
    return AdcsSettings(**values | changes)


# --- a request that succeeds ------------------------------------------------------------------


def test_a_certificate_is_requested_and_used(source, store, tools, fake):
    enrollment = source.enroll(store)
    assert store.current() == enrollment
    assert store.pending() is None
    assert enrollment.source == SOURCE == source.name
    assert tools.names() == ["klist", "klist", "kinit", "kvno", "ldapsearch"]
    assert tools.calls[3][0] == ["kvno", "-c", str(tools.cache), "host/ca1.example.org"]
    assert not tools.cache.parent.exists()  # the ticket is gone

    [task] = fake.tasks
    assert {name: task[name] for name in task if name != "csr"} == {
        "host": "ca1.example.org",
        "authority": "Example CA",
        "controller": "dc1.example.org",
        "user": "PC1$",
        "realm": "EXAMPLE.ORG",
        "template": "Machine8021X",
    }
    assert fake.csr.is_signature_valid
    assert fake.csr.subject.rfc4514_string() == f"CN={FQDN}"
    assert list(fake.csr.extensions) == []  # the CA decides on the names
    assert fake.csr.public_key().key_size == 2048


def test_the_key_never_leaves_the_store(source, store, fake, caplog):
    caplog.set_level(logging.DEBUG)
    enrollment = source.enroll(store)
    key = serialization.load_pem_private_key(enrollment.private_key.read_bytes(), None)
    assert key.public_key() == fake.csr.public_key()
    assert "PRIVATE KEY" not in caplog.text + json.dumps(fake.tasks)


def test_every_request_has_a_new_key(source, store, fake):
    source.enroll(store)
    first = fake.csr
    source.enroll(store)
    assert first.public_key() != fake.csr.public_key()
    assert store.previous() is not None


def test_a_name_too_long_for_the_subject(source, store, fake, tools, monkeypatch):
    name = f"{'a' * 60}.example.org"
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: name)
    tools.directory = f"dNSHostName: {name}\n"
    fake.issue = {"names": (name,)}
    source.enroll(store)
    assert list(fake.csr.subject) == []


def test_a_failed_logout_doesnt_lose_the_certificate(source, store, monkeypatch):
    connect = source.connect

    @contextlib.contextmanager
    def failing(current):
        with connect(current) as connection:
            yield connection
        raise OSError("can't delete the ticket")

    monkeypatch.setattr(source, "connect", failing)
    with pytest.raises(OSError):
        source.enroll(store)
    assert store.current() is not None
    assert store.pending() is None


# --- before asking --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("directory", "found"),
    [
        ("dn: CN=PC1\ndNSHostName: pc1\n", "pc1"),
        ("dn: CN=PC1\n", "-"),
        ("", "-"),
        ("dNSHostName:: cGMyLmV4YW1wbGUub3Jn\n", "pc2.example.org"),
    ],
)
def test_nothing_is_requested_with_a_wrong_name_in_ad(source, store, tools, fake, directory, found):
    tools.directory = directory
    with pytest.raises(DnsHostNameWrong) as error:
        source.enroll(store)
    assert error.value.values == {"account": "PC1$", "found": found, "expected": FQDN}
    assert fake.tasks == []
    assert store.pending() is None
    assert not tools.cache.parent.exists()


def test_the_name_in_ad_may_have_capitals(source, store, tools):
    tools.directory = "dNSHostName: PC1.Example.ORG\n"
    assert source.enroll(store)


@pytest.mark.parametrize("tool", ["klist", "kinit", "kvno", "ldapsearch"])
def test_nothing_is_requested_when_a_tool_fails(source, store, tools, fake, tool):
    tools.failing = tool
    with pytest.raises(CommandFailed):
        source.enroll(store)
    assert (fake.tasks, store.pending()) == ([], None)


def test_nothing_is_requested_without_the_issuers_certificate(tmp_path, tools, fake, store):
    with pytest.raises(IssuerUnreadable):
        AdcsSource(settings(tmp_path / "missing.pem"), tools, fake).enroll(store)
    assert (tools.calls, fake.tasks, store.pending()) == ([], [], None)


# --- the CA's answers -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("disposition", "status"),
    [
        (2, 0),
        (TEMPLATE_DENIED, 0),
        (0, ACCESS_DENIED),
        (0, WRONG_CA_NAME),
        (0, TEMPLATE_DENIED),
    ],
)
def test_a_refusal_ends_the_request(source, store, fake, disposition, status):
    fake.exchange = fake.answer(disposition, status, message="Denied by\r\nPolicy Module\0")
    with pytest.raises(CertificateRequestRefused) as error:
        source.enroll(store)
    assert "Denied by Policy Module" in error.value.values["reason"]
    assert store.pending() is None
    assert not list(store.directory.glob("cert-*"))  # its key is deleted

    fake.exchange = None
    assert source.enroll(store)


def test_a_call_the_ca_doesnt_accept_is_a_refusal(source, store, fake):
    fake.exchange = Exchange(sent=True, reason="DCERPCException: rpc_s_access_denied")
    with pytest.raises(CertificateRequestRefused):
        source.enroll(store)
    assert store.pending() is None


def test_a_request_that_waits_is_fetched_later(source, store, fake, tools):
    fake.exchange = fake.answer(5)
    with pytest.raises(CertificateRequestWaiting) as error:
        source.enroll(store)
    number = error.value.values["request"]
    assert store.pending().waiting
    assert store.pending().request_id == number

    fake.number = int(number)
    fake.exchange = fake.answer(5)  # still waiting
    with pytest.raises(CertificateRequestWaiting):
        source.enroll(store)

    fake.exchange = Exchange(sent=False, reason="unreachable")  # asking may fail
    with pytest.raises(EnrollmentFailed):
        source.enroll(store)
    fake.exchange = Exchange(sent=True, reason="no answer")
    with pytest.raises(EnrollmentFailed):
        source.enroll(store)
    fake.exchange = fake.answer(0, ACCESS_DENIED)  # asking was refused, not the request
    with pytest.raises(EnrollmentFailed):
        source.enroll(store)
    assert store.pending().waiting

    fake.exchange = None
    enrollment = source.enroll(store)
    assert store.current() == enrollment
    assert ["csr" in task for task in fake.tasks] == [True] + [False] * 5  # one request
    assert {task["request_id"] for task in fake.tasks[1:]} == {number}


def test_a_request_that_waited_is_refused(source, store, fake):
    fake.exchange = fake.answer(5)
    with pytest.raises(CertificateRequestWaiting):
        source.enroll(store)
    fake.exchange = fake.answer(DENIED_BY_ADMIN)
    with pytest.raises(CertificateRequestRefused, match="0x80094014"):
        source.enroll(store)
    assert store.pending() is None


@pytest.mark.parametrize(
    "exchange",
    [
        Exchange(sent=True, reason="no answer within 100 seconds"),
        Exchange(sent=True, reason="error: a damaged answer"),
        Exchange(sent=True, answer={}),
        Exchange(sent=True, answer={"disposition": "3", "status": None}),
        Exchange(sent=True, answer={"disposition": 1, "status": 0, "request_id": 7}),
        Exchange(sent=True, answer={"disposition": 5, "status": 0, "request_id": 0}),
        Exchange(sent=True, answer={"disposition": 3, "status": OUT_OF_MEMORY, "request_id": 7}),
        Exchange(sent=True, answer={"disposition": 0, "status": OUT_OF_MEMORY}),
    ],
)
def test_an_unclear_answer_stops_every_other_request(source, store, fake, exchange):
    fake.exchange = exchange
    with pytest.raises(CertificateOutcomeUnknown):
        source.enroll(store)
    fake.exchange = None
    for _ in range(2):
        with pytest.raises(CertificateRequestPending):
            source.enroll(store)
    assert len(fake.tasks) == 1

    store.cancel()  # an administrator has looked
    assert source.enroll(store)


@pytest.mark.parametrize("certificate", ["", "AAAA", "not base64!"])
def test_a_damaged_certificate_leaves_the_request_pending(source, store, fake, certificate):
    fake.exchange = fake.answer(3, certificate=certificate)
    with pytest.raises(CertificateUnreadable):
        source.enroll(store)
    with pytest.raises(CertificateRequestPending):
        source.enroll(store)
    assert len(fake.tasks) == 1


def test_an_unexpected_error_leaves_the_request_pending(source, store, fake, monkeypatch):
    monkeypatch.setattr(source, "_talk", lambda task, cache: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        source.enroll(store)
    assert store.pending() is not None


def test_a_request_that_was_never_sent_is_over(source, store, fake):
    fake.exchange = Exchange(sent=False, reason="TimeoutError: timed out")
    with pytest.raises(EnrollmentFailed, match="timed out"):
        source.enroll(store)
    assert store.pending() is None
    fake.exchange = None
    assert source.enroll(store)


def test_a_certificate_that_fails_a_check_is_not_used(source, store, fake):
    old = source.enroll(store)
    fake.issue = {"names": ("pc1",)}
    with pytest.raises(CertificateRejected):
        source.enroll(store)
    assert store.current() == old
    assert store.pending() is None


def test_a_certificate_that_arrived_is_used_without_asking_again(source, store, fake, ca, tmp_path):
    fake.exchange = fake.answer(5)
    with pytest.raises(CertificateRequestWaiting):
        source.enroll(store)
    ca_file = ca.file.read_bytes()
    ca.file.unlink()
    fake.exchange = None
    with pytest.raises(IssuerUnreadable):
        source.enroll(store)
    assert store.pending().received
    ca.file.write_bytes(ca_file)
    asked = len(fake.tasks)
    assert source.enroll(store) == store.current()
    assert len(fake.tasks) == asked


def test_another_ca_isnt_asked_about_a_pending_request(source, store, fake, tools, ca):
    fake.exchange = fake.answer(5)
    with pytest.raises(CertificateRequestWaiting):
        source.enroll(store)
    other = AdcsSource(settings(ca.file, ca_name="Other CA"), tools, fake)
    with pytest.raises(CertificateRequestPending):
        other.enroll(store)
    assert len(fake.tasks) == 1


# --- the computer account ---------------------------------------------------------------------------


def keytab(*principals):
    return "Keytab name: FILE:x\nKVNO Principal\n" + "".join(f"   3 {p}\n" for p in principals)


@pytest.mark.parametrize(
    ("principals", "host", "account"),
    [
        (["PC1$@EXAMPLE.ORG"], "other", "PC1$@EXAMPLE.ORG"),
        (["OLD$@EXAMPLE.ORG", "PC1$@EXAMPLE.ORG"], "pc1.example.org", "PC1$@EXAMPLE.ORG"),
        (["OLD$@EXAMPLE.ORG", "A-VERY-LONG-NAM$@EXAMPLE.ORG"], "a-very-long-name", "A-VERY-LONG-NAM$@EXAMPLE.ORG"),
        (["OLD$@EXAMPLE.ORG", "OLDER$@EXAMPLE.ORG"], "pc1", None),
        (["PC1$@EXAMPLE.ORG", "PC1$@OTHER.ORG"], "pc1", None),
        (["host/pc1.example.org@EXAMPLE.ORG"], "pc1", None),
        ([], "pc1", None),
    ],
)
def test_the_computer_account(tools, monkeypatch, principals, host, account):
    tools.keytab = keytab(*principals)
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: host)
    if account is None:
        with pytest.raises(MachineAccountMissing):
            kerberos.machine_account(tools)
    else:
        assert str(kerberos.machine_account(tools)) == account


def test_a_machine_that_isnt_joined(tools, monkeypatch, tmp_path):
    monkeypatch.setattr(utils, "KEYTAB", tmp_path / "missing")
    with pytest.raises(MachineAccountMissing):
        kerberos.machine_account(tools)
    assert tools.calls == []


@pytest.mark.parametrize(
    ("host", "name"), [("PC1", "pc1.example.org"), ("pc1.lab.example.com", "pc1.lab.example.com")]
)
def test_the_full_name(monkeypatch, host, name):
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: host)
    assert kerberos.full_name(Account("PC1$", "EXAMPLE.ORG")) == name


def test_how_ad_is_asked(tools):
    kerberos.check_dns_host_name(Account("P(C*1$", "EXAMPLE.ORG"), FQDN, "dc1.example.org", "/x", tools)
    [(command, variables)] = tools.calls
    assert variables == {"KRB5CCNAME": "/x"}
    assert command[command.index("-H") + 1] == "ldap://dc1.example.org"
    assert command[command.index("-b") + 1] == "DC=example,DC=org"
    assert command[-3:] == [
        r"(&(objectClass=computer)(sAMAccountName=P\28C\2a1$))", "dNSHostName", "servicePrincipalName",
    ]  # fmt: skip


def test_the_ticket_is_deleted_after_an_error(tools):
    with pytest.raises(ZeroDivisionError), kerberos.ticket(Account("PC1$", "EXAMPLE.ORG"), tools):
        assert tools.cache.exists()
        assert tools.cache.parent.stat().st_mode & 0o077 == 0
        raise ZeroDivisionError
    assert not tools.cache.parent.exists()


def test_running_a_tool(monkeypatch):
    python = sys.executable
    assert kerberos.run_tool([python, "-c", "import os; print(os.environ['A'], os.environ['LC_ALL'])"], {"A": "b"}) == (
        "b C.UTF-8\n"
    )
    with pytest.raises(CommandFailed) as error:
        kerberos.run_tool([python, "-c", "import sys; sys.exit('not\\nthis')"], {})
    assert (error.value.values["status"], error.value.values["output"]) == (1, "not this")
    with pytest.raises(CommandFailed, match="No such file"):
        kerberos.run_tool(["/nonexistent"], {})
    monkeypatch.setattr(utils, "TOOL_TIMEOUT", 0.1)
    with pytest.raises(CommandFailed, match="no answer within"):
        kerberos.run_tool([python, "-c", "import time; time.sleep(30)"], {})


# --- the process that talks to the CA ---------------------------------------------------------------


@pytest.fixture
def script(monkeypatch):
    def use(code, timeout=20):
        monkeypatch.setattr(utils, "ICPR_COMMAND", [sys.executable, "-c", f"import json, os, sys, time\n{code}"])
        monkeypatch.setattr(utils, "CA_TIMEOUT", timeout)

    return use


def test_what_the_process_gets_and_gives(script):
    script(
        "task = json.load(sys.stdin)\n"
        "print(json.dumps({'sending': True}))\n"
        "print(json.dumps({'answer': {'disposition': 3, 'message': task['host'] + os.environ['KRB5CCNAME']}}))"
    )
    exchange = talk_to_ca({"host": "ca1"}, "/x")
    assert exchange == Exchange(sent=True, answer={"disposition": 3, "message": "ca1/x"})


@pytest.mark.parametrize("sent", [False, True])
def test_a_ca_that_doesnt_answer(script, sent):
    script(f"if {sent}: print(json.dumps({{'sending': True}}), flush=True)\ntime.sleep(60)", timeout=1)
    started = time.monotonic()
    exchange = talk_to_ca({}, "/x")
    assert time.monotonic() - started < 10
    assert exchange == Exchange(sent=sent, reason="no answer within 1 seconds")


@pytest.mark.parametrize(
    ("code", "exchange"),
    [
        ("raise ImportError('no impacket')", Exchange(False, None, "ImportError: no impacket")),
        ("print('{\"sending\": true}', flush=True); os._exit(1)", Exchange(True, None, "it ended without an answer")),
        ("print('{\"sending\": true}\\n{\"answ')", Exchange(True, None, "it ended without an answer")),
        ("print('5\\n{\"failed\": \"a\\\\nb\"}')", Exchange(False, None, "a b")),
    ],
)
def test_a_process_that_fails(script, code, exchange):
    script(code)
    assert talk_to_ca({}, "/x") == exchange


def test_a_process_that_cant_be_started(monkeypatch):
    monkeypatch.setattr(utils, "ICPR_COMMAND", ["/nonexistent"])
    assert talk_to_ca({}, "/x") == Exchange(False, None, "No such file or directory")


# --- settings and utilities ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("controller", ""),
        ("controller", "dc1/x"),
        ("ca_host", "-H"),
        ("ca_host", "ca1..example.org"),
        ("ca_name", ""),
        ("ca_name", " CA"),
        ("template", "A\nSAN:dns=other"),
        ("key_size", 1024),
        ("key_size", 2049),
        ("key_size", 1 << 20),
        ("key_size", True),
        ("key_size", "2048"),
    ],
)
def test_wrong_settings(name, value):
    with pytest.raises(ValueError, match=name):
        settings("ca.pem", **{name: value})


def test_right_settings():
    assert settings("ca.pem", ca_name="Örnek Kurum (CA) 1", key_size=4096).issuer.name == "ca.pem"


@pytest.mark.parametrize("value", [None, 5, "a_b", "a" * 64, "a." * 200, "a\n", "ğ.org"])
def test_not_a_host_name(value):
    assert not Checker.is_host_name(value)


def test_to_line():
    assert Fixer.to_line(" a\r\n\tb\0 ") == "a b"
    with pytest.raises(ValueError):
        Fixer.to_line(None)
