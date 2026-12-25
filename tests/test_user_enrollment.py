"""The program in a user's session that asks the CA for their certificate (#116).

What the daemon makes of it is tested in test_user_certificates.py.
"""

import contextlib
import signal
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from fake_domain import CA_HOST, CA_NAME, CONTROLLER, REALM, TEMPLATE, FakeDomain

from pardus_connector import user_enrollment
from pardus_connector.daemon.wire import CertificateTask
from pardus_connector.enrollment import kerberos, utils
from pardus_connector.enrollment.adcs import Exchange
from pardus_connector.enrollment.kerberos import Account
from pardus_connector.enrollment.utils import Outcome, Trouble
from pardus_connector.errors import CertificateRejected, CommandFailed, NoCertificateRequest, ServiceUnavailable
from pardus_connector.user_enrollment import UserEnrollment

TASK = CertificateTask("0123456789abcdef", "alice", CONTROLLER, CA_HOST, CA_NAME, TEMPLATE)
LISTED = "Ticket cache: KCM:1000:12\nDefault principal: {}\n\nValid starting       Expires              Service principal\n"


class FakeDaemon:
    """Has tasks for the program, and takes down what it hears."""

    def __init__(self, pki, *tasks):
        self.lists = [list(tasks)]  # the last one stays
        builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
        self.csr = builder.sign(pki.key(), hashes.SHA256()).public_bytes(Encoding.DER)
        self.begun = []
        self.ended = []
        self.errors = []  # what each end_certificate_request raises, in this order; None for nothing
        self.at_begin = lambda: None

    def certificate_tasks(self):
        return self.lists.pop(0) if len(self.lists) > 1 else self.lists[0]

    def begin_certificate_request(self, task, user_name):
        self.at_begin()
        self.begun.append((task, user_name))
        return self.csr

    def end_certificate_request(self, task, outcome, certificate=b"", request_id="", reason=""):
        error = self.errors.pop(0) if self.errors else None
        if not isinstance(error, ServiceUnavailable):
            self.ended.append((task, outcome, request_id, reason))
        if error is not None:
            raise error


@pytest.fixture
def domain(ca):
    domain = FakeDomain(ca)
    domain.ticket = f"alice@{REALM}"
    return domain


@pytest.fixture
def run(pki, domain):
    """Run the program for these tasks. Returns the daemon, which has what it heard."""

    def run(*tasks, daemon=None, **options):
        daemon = daemon or FakeDaemon(pki, *(tasks or [TASK]))
        pauses = []
        UserEnrollment(daemon, domain.run, domain.talk, sleep=pauses.append, **options).run()
        daemon.pauses = pauses
        return daemon

    return run


def outcomes(daemon):
    return [(outcome, reason) for _, outcome, _, reason in daemon.ended]


# --- asking the CA ------------------------------------------------------------------------------------------------


def test_nothing_to_do(run, pki, domain):
    daemon = run(daemon=FakeDaemon(pki))
    assert daemon.ended == [] and domain.calls == []


def test_a_request(run, domain):
    daemon = run()
    assert daemon.begun == [(TASK.id, "alice@example.org")]
    assert daemon.ended == [(TASK.id, Outcome.ISSUED, "42", "")]
    ((ticket, asked),) = domain.asked
    assert ticket == f"alice@{REALM}"
    assert (asked["host"], asked["authority"], asked["template"]) == (CA_HOST, CA_NAME, TEMPLATE)
    assert (asked["controller"], asked["user"], asked["realm"]) == (CONTROLLER, "alice", REALM)


def test_only_tickets_for_the_two_services_are_used(run, domain, tmp_path, monkeypatch):
    """They are in a cache of their own, in the program's directory, which is gone at the end."""
    directory = tmp_path / "program"
    directory.mkdir()
    monkeypatch.setenv("RUNTIME_DIRECTORY", str(directory))
    run()
    ((command, _),) = [call for call in domain.calls if call[0][0] == "kvno"]
    assert command[1] == "--out-cache" and Path(command[2]).is_relative_to(directory)
    assert command[3:] == [f"host/{CA_HOST}", f"ldap/{CONTROLLER}"]
    (search,) = [variables for command, variables in domain.calls if command[0] == "ldapsearch"]
    assert search == {"KRB5CCNAME": command[2]}
    assert list(directory.iterdir()) == []


def test_a_request_that_waits_is_only_asked_about(run, domain, pki):
    domain.csr[42] = None
    domain.disposition = 5
    waiting = CertificateTask(TASK.id, "alice", CONTROLLER, CA_HOST, CA_NAME, TEMPLATE, "42")
    daemon = run(waiting)
    assert daemon.begun == [] and [each[:3] for each in daemon.ended] == [(TASK.id, Outcome.WAITING, "42")]
    ((_, asked),) = domain.asked
    assert asked["request_id"] == "42" and "csr" not in asked


def test_each_task_once_and_new_ones_too(run, pki):
    """Such as when the profile was changed meanwhile."""
    daemon = FakeDaemon(pki)
    first, second = (CertificateTask(f"task-{n}", "alice", CONTROLLER, CA_HOST, CA_NAME, TEMPLATE) for n in (1, 2))
    daemon.lists = [[first], [first, second], [first]]
    run(daemon=daemon)
    assert [task for task, *_ in daemon.ended] == ["task-1", "task-2"]


@pytest.mark.parametrize("error", [CertificateRejected(source="CA", reason="no"), NoCertificateRequest()])
def test_what_the_daemon_makes_of_one_doesnt_stop_the_next(run, pki, error, caplog):
    daemon = FakeDaemon(pki, TASK, CertificateTask("another", "alice", CONTROLLER, CA_HOST, CA_NAME, TEMPLATE))
    daemon.errors = [error]
    run(daemon=daemon)
    assert len(daemon.ended) == 2 and f"there is no new certificate from {CA_HOST}" in caplog.text


# --- whose ticket it is ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ticket", "account"),
    [
        (f"alice@{REALM}", "alice"),
        (f"Alice@{REALM}", "ALICE"),  # Active Directory doesn't look at the case
        (f"bob@{REALM}", "bob"),
        (f"bob@{REALM}", "Robert.Brown"),  # a system that names its users after their principal name
    ],
)
def test_the_ticket_is_the_users(run, domain, ticket, account):
    domain.ticket = ticket
    domain.users["Alice"] = "alice@example.org"
    daemon = run(CertificateTask(TASK.id, account, CONTROLLER, CA_HOST, CA_NAME, TEMPLATE))
    assert [outcome for outcome, _ in outcomes(daemon)] == [Outcome.ISSUED]


def test_the_ticket_is_somebody_elses(run, domain):
    domain.ticket = f"bob@{REALM}"
    daemon = run()
    assert outcomes(daemon) == [(Trouble.ANOTHERS_TICKET, f"bob@{REALM}")] and domain.asked == daemon.begun == []


@pytest.mark.parametrize("name", [None, "alice", "a b@example.org"])
def test_no_usable_principal_name(run, domain, name):
    domain.users["alice"] = name
    daemon = run()
    assert outcomes(daemon) == [(Trouble.NO_PRINCIPAL_NAME, "")] and domain.asked == daemon.begun == []


def test_no_ticket(run, domain):
    domain.ticket = None
    assert outcomes(run()) == [(Trouble.NO_TICKET, "")]


@pytest.mark.parametrize("tool", ["kvno", "ldapsearch"])
def test_the_domain_cant_be_reached(run, domain, tool):
    domain.failing = tool
    daemon = run()
    ((outcome, reason),) = outcomes(daemon)
    assert outcome is Trouble.UNREACHABLE and reason.startswith(tool) and "no answer" in reason
    assert domain.asked == daemon.begun == []


def test_the_ca_cant_be_reached(run, domain):
    domain.exchange = Exchange(sent=False, reason="no route to host")
    assert outcomes(run()) == [(Trouble.UNREACHABLE, "no route to host")]


def test_no_answer_of_the_ca(run, domain):
    domain.exchange = Exchange(sent=True, reason="the connection broke")
    ((outcome, reason),) = outcomes(run())
    assert outcome is Outcome.UNCLEAR and "the connection broke" in reason


# --- the daemon, and the logout ----------------------------------------------------------------------------------------------


def test_the_daemon_hears_of_the_answer_even_if_it_isnt_there_just_now(run, pki):
    """Nobody else knows it."""
    daemon = FakeDaemon(pki, TASK)
    daemon.errors = [ServiceUnavailable(reason="gone"), ServiceUnavailable(reason="gone")]
    run(daemon=daemon)
    assert daemon.pauses == list(utils.TELL_AGAIN[:2]) and outcomes(daemon) == [(Outcome.ISSUED, "")]


def test_the_daemon_stays_away(run, pki):
    daemon = FakeDaemon(pki, TASK)
    daemon.errors = [ServiceUnavailable(reason="gone")] * (len(utils.TELL_AGAIN) + 1)
    with pytest.raises(ServiceUnavailable):
        run(daemon=daemon)
    assert daemon.ended == []


def test_it_may_be_stopped_while_it_gets_the_tickets_but_not_later(pki, domain, monkeypatch):
    """Nothing is lost then."""
    daemon, stoppable, phases = FakeDaemon(pki, TASK), [], []

    @contextlib.contextmanager
    def allow():
        stoppable.append(True)
        yield
        stoppable.pop()

    def watch(owner, name):
        method = getattr(owner, name)
        monkeypatch.setattr(owner, name, lambda *args, **options: phases.append((name, bool(stoppable))) or method(*args, **options))

    for owner, name in ((domain, "run"), (domain, "talk"), (daemon, "begin_certificate_request"), (daemon, "end_certificate_request")):
        watch(owner, name)
    UserEnrollment(daemon, domain.run, domain.talk, stoppable=allow).run()
    assert dict(phases) == {"run": True, "begin_certificate_request": False, "talk": False, "end_certificate_request": False}


def test_a_logout_while_the_daemon_changes_a_connection(run, pki, domain):
    """begin_certificate_request waits for that. The daemon has a request then, which is over without having been sent."""
    daemon, stopping = FakeDaemon(pki, TASK), []
    daemon.at_begin = lambda: stopping.append(True)
    run(daemon=daemon, stopping=lambda: bool(stopping))
    assert len(daemon.begun) == 1 and domain.asked == []
    assert outcomes(daemon) == [(Trouble.UNREACHABLE, "the user logged out")]


def test_a_logout_while_the_ca_works(run, pki, domain, monkeypatch):
    """Its answer still reaches the daemon."""
    stopping, talk = [], domain.talk
    monkeypatch.setattr(domain, "talk", lambda *args: stopping.append(True) or talk(*args))
    daemon = run(stopping=lambda: bool(stopping))
    assert outcomes(daemon) == [(Outcome.ISSUED, "")]


@pytest.fixture
def sigterm():
    """SIGTERM as it was before, whatever the program does to it."""
    before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    yield
    if signal.SIGTERM in signal.sigpending():
        signal.sigwait([signal.SIGTERM])
    signal.pthread_sigmask(signal.SIG_SETMASK, before)


@pytest.mark.parametrize(("error", "status"), [(None, 0), (ServiceUnavailable(reason="gone"), 1)])
def test_the_program(monkeypatch, sigterm, error, status):
    """SIGTERM waits as long as it has to do with the daemon."""
    seen = []

    class Fake:
        def __init__(self, interactive):
            assert interactive is False  # nobody is asked for a password
            seen.append(signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, []))  # before there is a thread

        def certificate_tasks(self):
            assert not user_enrollment._is_stopping()
            signal.raise_signal(signal.SIGTERM)  # only to this thread: other tests have some that don't block it
            seen.append(user_enrollment._is_stopping())
            if error is not None:
                raise error
            return []

    monkeypatch.setattr(user_enrollment, "Client", Fake)
    assert user_enrollment.main() == status
    assert seen == [True, True]


STOPPED = """
import os, signal, sys
from pardus_connector import user_enrollment
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
if sys.argv[1] == "before":
    os.kill(os.getpid(), signal.SIGTERM)
print("waits", flush=True)
with user_enrollment._stoppable():
    os.kill(os.getpid(), signal.SIGTERM)
    print("never", flush=True)
"""


@pytest.mark.parametrize("when", ["before", "within"])
def test_a_sigterm_ends_it_at_once_where_that_loses_nothing(when):
    process = subprocess.run([sys.executable, "-c", STOPPED, when], capture_output=True, text=True, timeout=30, check=False)
    assert (process.returncode, process.stdout) == (-signal.SIGTERM, "waits\n"), process.stderr


# --- the tools ----------------------------------------------------------------------------------------------------------------


def tool(output="", status=0):
    """A tool that prints this for each command, or fails."""

    def run(command, variables):
        if status and "-s" in command:
            raise CommandFailed(command=" ".join(command), status=status, output="")
        return output

    return run


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        (LISTED.format("alice@EXAMPLE.ORG"), Account("alice", "EXAMPLE.ORG")),
        (LISTED.format("ay\u015fe.y@EXAMPLE.ORG"), Account("ay\u015fe.y", "EXAMPLE.ORG")),
        ("", None),
        ("Ticket cache: FILE:/tmp/krb5cc_1000\n", None),
    ],
)
def test_the_account_of_the_ticket(output, expected):
    assert kerberos.user_account(tool(output)) == expected


def test_no_valid_ticket_is_no_error_but_no_klist_is():
    assert kerberos.user_account(tool(status=1)) is None
    with pytest.raises(CommandFailed):
        kerberos.user_account(tool(status=utils.SHELL_NOT_STARTED))


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("dn: CN=a,DC=example,DC=org\nuserPrincipalName: a.b@example.org\n\n", "a.b@example.org"),
        ("dn: CN=a,DC=example,DC=org\nuserPrincipalName:: YXnFn2VAZXhhbXBsZS5vcmc=\n\n", "ay\u015fe@example.org"),
        ("dn: CN=a,DC=example,DC=org\n\n", ""),
        ("", ""),
    ],
)
def test_the_principal_name_in_active_directory(output, expected):
    assert kerberos.read_principal_name(Account("a", "EXAMPLE.ORG"), CONTROLLER, "/run/cache", tool(output)) == expected


def test_an_account_name_cant_change_the_search():
    commands = []

    def run(command, variables):
        commands.append((command, variables))
        return ""

    kerberos.read_principal_name(Account("a*)(cn=*", "EXAMPLE.ORG"), CONTROLLER, "/run/cache", run)
    ((command, variables),) = commands
    assert command[-2:] == [r"(&(objectClass=user)(sAMAccountName=a\2a\29\28cn=\2a))", "userPrincipalName"]
    assert variables == {"KRB5CCNAME": "/run/cache"} and command[command.index("-b") + 1] == "DC=example,DC=org"
