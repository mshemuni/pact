"""Certificates from Active Directory Certificate Services (todo.md 1.4, Q23).

The machine logs in with its keytab and asks the CA over RPC (MS-ICPR). For a
user's certificate, a program in their session does that with their own ticket
(``pardus_connector.user_enrollment``). The conversation with the CA is in
``pardus_connector.enrollment.icpr``, a separate process with a time limit. This module
starts it and makes sense of the CA's answer.
"""

import base64
import contextlib
import json
import logging
import os
import subprocess
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pardus_connector.enrollment import utils
from pardus_connector.enrollment.base import Answer, Connection, EnrollmentSource
from pardus_connector.enrollment.kerberos import (
    Account,
    Runner,
    add_service_ticket,
    check_dns_host_name,
    full_name,
    machine_account,
    run_tool,
    ticket,
)
from pardus_connector.enrollment.utils import Checker, Fixer, Outcome
from pardus_connector.errors import EnrollmentFailed

log = logging.getLogger(__name__)

@dataclass(frozen=True)
class AdcsSettings:
    """One AD CS certification authority and what to ask it for. Nothing here is secret."""

    controller: str  # a domain controller's host name
    ca_host: str  # the CA's host name
    ca_name: str  # the CA's own name, as in ca_host\ca_name
    template: str  # the certificate template's name, not its display name
    issuer: Path | None = None  # the file with the issuing CA's certificate, PEM or DER. Not needed for just asking
    key_size: int = utils.KEY_SIZE

    def __post_init__(self) -> None:
        if self.issuer is not None:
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


# Gives a task and the ticket cache to the process that talks to the CA.
Talker = Callable[[Mapping[str, str], str], Exchange]


def talk_to_ca(task: Mapping[str, str], cache: str) -> Exchange:
    """Run ``pardus_connector.enrollment.icpr``, for at most ``utils.CA_TIMEOUT`` seconds."""
    try:
        process = subprocess.Popen(
            utils.ICPR_COMMAND,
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
        self.issuer = settings.issuer or Path()  # in no store without one: finish() then says that it can't be read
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
    """``account``, the machine's or a user's, is logged in to the domain; ``cache`` holds the ticket for the CA."""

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
            if utils.RPC_ACCESS_DENIED in exchange.reason:
                return Answer(Outcome.REFUSED, reason=exchange.reason)
            return Answer(Outcome.UNCLEAR, reason=exchange.reason)
        answer = _understand(exchange.answer)
        status = _number(exchange.answer, "status")
        if answer.outcome is Outcome.UNCLEAR and (status in utils.NOT_ACCEPTED_ERRORS or status >> 16 == utils.CERTIFICATE_SERVICES):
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
        if disposition == utils.CA_ISSUED:
            try:
                certificate = base64.b64decode(str(answer.get("certificate", "")), validate=True)
            except ValueError:
                certificate = b""
            return Answer(Outcome.ISSUED, certificate, request_id)
        if disposition == utils.CA_UNDER_SUBMISSION:
            return Answer(Outcome.WAITING, request_id=request_id, reason="the CA gave the request no number")
        if disposition == utils.CA_DENIED or disposition & utils.HRESULT_FAILURE:
            return Answer(Outcome.REFUSED, request_id=request_id, reason=_reason(answer, disposition))
    return Answer(Outcome.UNCLEAR, request_id=request_id, reason=_reason(answer, status or disposition))


def _number(answer: Mapping[str, object], name: str) -> int:
    value = answer.get(name)
    return value if isinstance(value, int) else 0


def _reason(answer: Mapping[str, object], code: int) -> str:
    """The CA's own words, what Windows calls the code, and the code itself, for looking it up."""
    texts = [Fixer.to_line(str(answer.get(name, ""))) for name in ("message", "explanation")]
    return " / ".join([text for text in texts if text] + [f"0x{code:08X}" if code & utils.HRESULT_FAILURE else f"code {code}"])
