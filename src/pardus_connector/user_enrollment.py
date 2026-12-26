"""Asks the CA for the certificates of the user in whose session it runs (todo.md 1.6, #116).

The user's own systemd starts it, as ``python3 -m pardus_connector.user_enrollment``
(``system/pardus-connector-user.service``), when the daemon has something for it to ask
(``pardus_connector.daemon.user_certificates``). It logs in to the CA with the user's Kerberos
ticket, which the daemon never gets (Q92). It never gets the private key: it
only takes the daemon's certificate request to the CA, and the CA's answer back
(Q59).

There is nobody to read what it prints. So it also tells the daemon why it
couldn't ask the CA, for ``pardus-connector certificate`` to show.

At the logout, systemd ends it with SIGTERM. That happens at once, except
between the request and the CA's answer: nobody else would know the answer.
"""

import contextlib
import logging
import os
import signal
import sys
import time
from collections.abc import Callable, Iterator

from pardus_connector.client import CertificateTask, Client
from pardus_connector.daemon.journal import JournalFormatter
from pardus_connector.enrollment import AdcsSettings, AdcsSource, Answer, Outcome, utils
from pardus_connector.enrollment.adcs import AdcsConnection, Talker, talk_to_ca
from pardus_connector.enrollment.kerberos import Runner, read_principal_name, run_tool, service_tickets, user_account
from pardus_connector.enrollment.utils import Checker, Fixer, Trouble
from pardus_connector.errors import CommandFailed, EnrollmentFailed, PardusConnectorError, ServiceUnavailable

log = logging.getLogger("pardus_connector.user_enrollment")


class _NotAsked(Exception):
    """The CA couldn't be asked."""

    def __init__(self, trouble: Trouble, reason: str = "") -> None:
        super().__init__(trouble, reason)
        self.trouble = trouble
        self.reason = reason


class UserEnrollment:
    """Does what the daemon wants to have asked.

    ``stopping`` tells whether the program is to end, such as at the logout. It
    may be ended at once within ``stoppable()``.
    """

    def __init__(
        self,
        client: Client,
        run: Runner = run_tool,
        talk: Talker = talk_to_ca,
        stopping: Callable[[], bool] = lambda: False,
        stoppable: Callable[[], contextlib.AbstractContextManager[None]] = contextlib.nullcontext,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self._run = run
        self._talk = talk
        self._stopping = stopping
        self._stoppable = stoppable
        self._sleep = sleep

    def run(self) -> None:
        """Do every task once, also those that come up meanwhile. Raises ``ServiceUnavailable`` without a daemon."""
        done: set[str] = set()
        while tasks := [task for task in self._client.certificate_tasks() if task.id not in done]:
            for task in tasks:
                done.add(task.id)
                try:
                    self._do(task)
                except ServiceUnavailable:
                    raise
                except PardusConnectorError as error:  # what the daemon made of it
                    log.warning("there is no new certificate from %s: %s", task.ca_host, error)

    def _do(self, task: CertificateTask) -> None:
        """Ask the CA, and tell the daemon what came of it. Raises the daemon's errors."""
        try:
            with self._log_in(task) as (connection, user_name):
                if task.request_id:
                    log.info("asking %s about request %s", task.ca_host, task.request_id)
                    self._ask(task, lambda: connection.fetch(task.request_id))
                    return
                csr = self._client.begin_certificate_request(task.id, user_name)
                if self._stopping():  # the daemon may have had something to finish first
                    raise _NotAsked(Trouble.UNREACHABLE, "the user logged out")
                log.info("requesting a certificate from %s for %s", task.ca_host, user_name)
                self._ask(task, lambda: connection.request(csr, None))
        except _NotAsked as error:
            self._end(task, error.trouble, reason=error.reason)

    @contextlib.contextmanager
    def _log_in(self, task: CertificateTask) -> Iterator[tuple[AdcsConnection, str]]:
        """Get the tickets for the CA, and the user's principal name from Active Directory. Raises ``_NotAsked``."""
        with contextlib.ExitStack() as stack:
            try:
                with self._stoppable():
                    account = user_account(self._run)
                    if account is None:
                        raise _NotAsked(Trouble.NO_TICKET)
                    tickets = service_tickets([f"host/{task.ca_host}", f"ldap/{task.controller}"], self._run)
                    cache = stack.enter_context(tickets)
                    user_name = read_principal_name(account, task.controller, cache, self._run)
            except CommandFailed as error:
                raise _NotAsked(Trouble.UNREACHABLE, str(error)) from None
            # The system may name the user after either, but the ticket could also be from a kinit for somebody else.
            if task.account.lower() not in (account.name.lower(), Fixer.to_account_name(user_name or "-").lower()):
                raise _NotAsked(Trouble.ANOTHERS_TICKET, str(account))
            if not Checker.is_principal_name(user_name):
                raise _NotAsked(Trouble.NO_PRINCIPAL_NAME)
            source = AdcsSource(AdcsSettings(task.controller, task.ca_host, task.ca_name, task.template), self._run, self._talk)
            yield AdcsConnection(source, account, cache, self._run, self._talk), user_name

    def _ask(self, task: CertificateTask, ask: Callable[[], Answer]) -> None:
        """Ask the CA, now that there is no way back. The daemon must hear what came of it."""
        try:
            answer = ask()
        except EnrollmentFailed as error:
            self._end(task, Trouble.UNREACHABLE, reason=str(error.values["reason"]))
        else:
            self._end(task, answer.outcome, answer.certificate, answer.request_id, answer.reason)

    def _end(
        self, task: CertificateTask, outcome: Outcome | Trouble, certificate: bytes = b"", request_id: str = "", reason: str = ""
    ) -> None:
        """Tell the daemon, also if it can't be reached just now. Raises what it makes of it."""
        for pause in utils.TELL_AGAIN:
            try:
                self._client.end_certificate_request(task.id, outcome, certificate, request_id, reason)
                break
            except ServiceUnavailable as error:
                log.warning("can't tell the daemon what came of the request to %s, trying again: %s", task.ca_host, error)
                self._sleep(pause)
        else:
            self._client.end_certificate_request(task.id, outcome, certificate, request_id, reason)
        log.info("the daemon has a new certificate from %s", task.ca_host)


def _is_stopping() -> bool:
    """Whether a SIGTERM waits."""
    return signal.SIGTERM in signal.sigpending()


@contextlib.contextmanager
def _stoppable() -> Iterator[None]:
    """Let a SIGTERM end the program at once, also one that waits. systemd stops its tools then, and deletes the tickets."""
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})


def main() -> int:
    handler = logging.StreamHandler()
    if "JOURNAL_STREAM" in os.environ:
        handler.setFormatter(JournalFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    # SIGTERM waits, except within _stoppable(). That is set before there is another thread, such as the one for D-Bus:
    # a signal goes to any that doesn't block it.
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    try:
        UserEnrollment(Client(interactive=False), stopping=_is_stopping, stoppable=_stoppable).run()
    except PardusConnectorError as error:
        log.error("can't work with the daemon: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
