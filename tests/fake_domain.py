"""A domain with users and a CA, as the program in a user's session sees them (#116): nothing leaves the tests."""

import base64
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from pardus_connector.daemon.access import Caller
from pardus_connector.enrollment.adcs import Exchange
from pardus_connector.errors import CommandFailed
from pardus_connector.user_enrollment import UserEnrollment

REALM = "EXAMPLE.ORG"
CONTROLLER, CA_HOST, CA_NAME, TEMPLATE = "dc1.example.org", "ca1.example.org", "Example CA", "User8021X"


class FakeDomain:
    """``run`` is ``klist``, ``kvno`` and ``ldapsearch``, and ``talk`` the process that asks the CA."""

    def __init__(self, ca):
        self.ca = ca
        self.users = {"alice": "alice@example.org", "bob": "robert.brown@example.org", "carol": None}  # their UPNs
        self.ticket = None  # whose ticket the session has, such as alice@EXAMPLE.ORG
        self.away = False  # neither the controller nor the CA can be reached
        self.failing = None  # a tool that fails
        self.exchange = None  # what the process gives back, instead of asking the CA
        self.disposition = 3  # what the CA decides: 2 refused, 3 issued, 5 somebody has to approve
        self.issue = {}  # options for the certificate
        self.number = 41
        self.asked = []  # everything the CA was asked: (whose ticket, the task)
        self.calls = []  # every tool: (the command, the variables)
        self.csr = {}  # by the CA's number for the request

    def run(self, command, variables):
        self.calls.append((command, dict(variables)))
        tool = command[0]
        if tool == self.failing or (self.away and tool != "klist") or (tool == "klist" and self.ticket is None):
            raise CommandFailed(command=" ".join(command), status=1, output="no answer")
        if tool == "klist":
            return f"Ticket cache: FILE:/tmp/krb5cc_1000_Xy12\nDefault principal: {self.ticket}\n\nValid starting  Expires\n"
        if tool == "kvno":
            Path(command[command.index("--out-cache") + 1]).write_text(self.ticket)
            return ""
        assert tool == "ldapsearch"
        assert Path(variables["KRB5CCNAME"]).read_text() == self.ticket
        name = re.search(r"\(sAMAccountName=([^)]*)\)", " ".join(command))[1]
        if name not in self.users:
            return ""
        principal = f"userPrincipalName: {self.users[name]}\n" if self.users[name] else ""
        return f"dn: CN={name},CN=Users,DC=example,DC=org\n{principal}\n"

    def talk(self, task, cache):
        assert Path(cache).read_text() == self.ticket
        self.asked.append((self.ticket, task))
        if self.exchange is not None:
            return self.exchange
        number = int(task.get("request_id", 0))
        if not number:
            self.number = number = self.number + 1
            self.csr[number] = x509.load_der_x509_csr(base64.b64decode(task["csr"]))
        answer = {"request_id": number, "disposition": self.disposition, "status": 0, "message": ""}
        if self.disposition == 3:
            user = self.users[self.ticket.partition("@")[0]]  # as a real CA, which doesn't look at the request's name
            certificate = self.ca.issue(self.csr[number], **({"user": user} | self.issue))
            answer["certificate"] = base64.b64encode(certificate.public_bytes(Encoding.DER)).decode()
        return Exchange(sent=True, answer=answer)


class Session:
    """The daemon, as a program in a user's session calls it, but without a bus."""

    def __init__(self, service, uid):
        self.service, self.caller = service, Caller(uid)
        self.ended = []

    def certificate_tasks(self):
        return self.service.certificate_tasks(self.caller)

    def begin_certificate_request(self, task, user_name):
        return self.service.begin_certificate_request(self.caller, task, user_name)

    def end_certificate_request(self, task, outcome, certificate=b"", request_id="", reason=""):
        self.ended.append((task, outcome, request_id, reason))
        self.service.end_certificate_request(self.caller, task, outcome, certificate, request_id, reason)


def run_program(service, uid, domain, ticket):
    """Run the program in a user's session, who has this ticket. Return how each request ended."""
    session, domain.ticket = Session(service, uid), ticket
    UserEnrollment(session, domain.run, domain.talk, sleep=lambda seconds: None).run()
    return [outcome for _, outcome, *_ in session.ended]
