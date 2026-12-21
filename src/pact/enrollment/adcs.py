"""Machine certificates from Active Directory Certificate Services (todo.md 1.4, Q23).

The machine logs in with its keytab and asks the CA over RPC (MS-ICPR). The
conversation with the CA is in ``pact.enrollment.icpr``, a separate process with
a time limit. This module starts it and makes sense of the CA's answer.
"""

import base64
import contextlib
import json
import logging
import os
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pact.enrollment import utils
from pact.enrollment.base import Answer, Connection, EnrollmentSource, Outcome
from pact.enrollment.kerberos import (
    Account,
    Runner,
    add_service_ticket,
    check_dns_host_name,
    full_name,
    machine_account,
    run_tool,
    ticket,
)
from pact.enrollment.utils import Checker, Fixer
from pact.errors import EnrollmentFailed

log = logging.getLogger(__name__)

# What the CA made of the request (MS-WCCE 3.2.1.4.2.1). A refusal is this code or a Windows error code.
_DENIED = 2
_ISSUED = 3
_UNDER_SUBMISSION = 5

# Windows error codes (HRESULT) have the highest bit set.
_FAILURE = 0x80000000
# The errors that a call can end with before the CA starts on a request: no access, a wrong CA name, and those
# of the certificate services themselves (0x8009xxxx), such as a template that the CA doesn't have.
_NOT_ACCEPTED = {0x80070005, 0x80070057}
_CERTIFICATE_SERVICES = 0x8009

# The name of an RPC fault that the CA's RPC service gives instead of passing the call on to the CA.
_RPC_ACCESS_DENIED = "rpc_s_access_denied"


@dataclass(frozen=True)
class AdcsSettings:
    """One AD CS certification authority and what to ask it for. Nothing here is secret."""

    controller: str  # a domain controller's host name
    ca_host: str  # the CA's host name
    ca_name: str  # the CA's own name, as in ca_host\ca_name
    template: str  # the certificate template's name, not its display name
    issuer: Path  # the file with the issuing CA's certificate, PEM or DER
    key_size: int = utils.KEY_SIZE

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", Path(self.issuer))
        for name in ("controller", "ca_host"):
            if not Checker.is_host_name(getattr(self, name)):
                raise ValueError(f"{name} must be a host name")
        for name in ("ca_name", "template"):
            if not Checker.is_ca_text(getattr(self, name)):
                raise ValueError(f"{name} must be one line of text")
        if not Checker.is_key_size(self.key_size):
            raise ValueError(f"key_size must be {utils.KEY_SIZE_MIN} to {utils.KEY_SIZE_MAX} bits")


@dataclass(frozen=True)
class Exchange:
    """What came of a conversation with the CA."""

    sent: bool  # whether the request may have reached the CA
    answer: Mapping[str, object] | None = field(default=None, repr=False)
    reason: str = ""  # what went wrong, if there is no answer


# -I: only what is installed, not PYTHON* variables or the current directory.
_COMMAND = [sys.executable, "-I", "-m", "pact.enrollment.icpr"]

# Gives a task and the ticket cache to the process that talks to the CA.
Talker = Callable[[Mapping[str, str], str], Exchange]


def talk_to_ca(task: Mapping[str, str], cache: str) -> Exchange:
    """Run ``pact.enrollment.icpr``, for at most ``utils.CA_TIMEOUT`` seconds."""
    try:
        process = subprocess.Popen(
            _COMMAND,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace", env=dict(os.environ) | {"LC_ALL": "C.UTF-8", "KRB5CCNAME": cache},
        )  # fmt: skip
    except OSError as error:
        return Exchange(sent=False, reason=error.strerror or str(error))
    with process:
        late = False
        try:
            output, errors = process.communicate(json.dumps(task), timeout=utils.CA_TIMEOUT)
        except subprocess.TimeoutExpired:
            late = True
            process.kill()
            # Reads the rest too, so a "sending" from the last moment isn't missed.
            output, errors = process.communicate()
        except BaseException:
            process.kill()
            raise
    return _read_exchange(output, errors, late)


def _read_exchange(output: str, errors: str, late: bool) -> Exchange:
    """What the process told, line by line."""
    sent, answer, reason = False, None, ""
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue  # cut off when the process was stopped
        if not isinstance(event, dict):
            continue
        sent = sent or "sending" in event
        answer = event.get("answer", answer)
        reason = event.get("failed", reason)
    if answer is None and not reason:
        if late:
            reason = f"no answer within {utils.CA_TIMEOUT} seconds"
        else:
            # The last line of a traceback says what was wrong, such as a missing python3-impacket.
            reason = (errors.strip().splitlines() or ["it ended without an answer"])[-1]
    return Exchange(sent, answer, Fixer.to_line(reason))


class AdcsSource(EnrollmentSource):
    """An AD CS certification authority, asked with the machine's computer account."""

    def __init__(self, settings: AdcsSettings, run: Runner = run_tool, talk: Talker = talk_to_ca) -> None:
        self.settings = settings
        self.issuer = settings.issuer
        self.key_size = settings.key_size
        self._run = run
        self._talk = talk

    @property
    def name(self) -> str:
        """The CA the way Windows writes it."""
        return f"{self.settings.ca_host}\\{self.settings.ca_name}"

    def dns_name(self) -> str:
        return full_name(machine_account(self._run))

    @contextlib.contextmanager
    def connect(self) -> Iterator["AdcsConnection"]:
        account = machine_account(self._run)
        with ticket(account, self._run) as cache:
            add_service_ticket(self.settings.ca_host, cache, self._run)
            yield AdcsConnection(self, account, cache, self._run, self._talk)


class AdcsConnection(Connection):
    """The machine is logged in to the domain; ``cache`` holds its ticket."""

    def __init__(self, source: AdcsSource, account: Account, cache: str, run: Runner, talk: Talker) -> None:
        self._source = source
        self._settings = source.settings
        self._account = account
        self._cache = cache
        self._run = run
        self._talk = talk

    def check(self) -> None:
        check_dns_host_name(
            self._account, full_name(self._account), self._settings.controller, self._cache, self._run
        )

    def request(self, csr: bytes) -> Answer:
        exchange = self._exchange(csr=base64.b64encode(csr).decode(), template=self._settings.template)
        if not exchange.sent:
            raise EnrollmentFailed(source=self._source.name, reason=exchange.reason)
        if exchange.answer is None:
            if _RPC_ACCESS_DENIED in exchange.reason:
                return Answer(Outcome.REFUSED, reason=exchange.reason)
            return Answer(Outcome.UNCLEAR, reason=exchange.reason)
        answer = _understand(exchange.answer)
        status = _number(exchange.answer, "status")
        if answer.outcome is Outcome.UNCLEAR and (status in _NOT_ACCEPTED or status >> 16 == _CERTIFICATE_SERVICES):
            return Answer(Outcome.REFUSED, reason=answer.reason)
        return answer

    def fetch(self, request_id: str) -> Answer:
        exchange = self._exchange(request_id=request_id)
        if exchange.answer is None:
            raise EnrollmentFailed(source=self._source.name, reason=exchange.reason)
        return _understand(exchange.answer)

    def _exchange(self, **task: str) -> Exchange:
        settings = self._settings
        common = {
            "host": settings.ca_host,
            "authority": settings.ca_name,
            "controller": settings.controller,
            "user": self._account.name,
            "realm": self._account.realm,
        }
        return self._talk(common | task, self._cache)


def _understand(answer: Mapping[str, object]) -> Answer:
    """What the CA made of the request. If the call itself failed, that is ``UNCLEAR``."""
    disposition, status = _number(answer, "disposition"), _number(answer, "status")
    number = _number(answer, "request_id")
    request_id = str(number) if number else ""
    if status == 0:
        if disposition == _ISSUED:
            try:
                certificate = base64.b64decode(str(answer.get("certificate", "")), validate=True)
            except ValueError:
                certificate = b""
            return Answer(Outcome.ISSUED, certificate, request_id)
        if disposition == _UNDER_SUBMISSION:
            return Answer(Outcome.WAITING, request_id=request_id, reason="the CA gave the request no number")
        if disposition == _DENIED or disposition & _FAILURE:
            return Answer(Outcome.REFUSED, request_id=request_id, reason=_reason(answer, disposition))
    return Answer(Outcome.UNCLEAR, request_id=request_id, reason=_reason(answer, status or disposition))


def _number(answer: Mapping[str, object], name: str) -> int:
    value = answer.get(name)
    return value if isinstance(value, int) else 0


def _reason(answer: Mapping[str, object], code: int) -> str:
    """The CA's own words, what Windows calls the code, and the code itself, for looking it up."""
    texts = [Fixer.to_line(str(answer.get(name, ""))) for name in ("message", "explanation")]
    return " / ".join([text for text in texts if text] + [f"0x{code:08X}" if code & _FAILURE else f"code {code}"])
