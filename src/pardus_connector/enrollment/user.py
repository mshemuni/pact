"""A user's certificate from one CA (todo.md 1.6, #116).

The daemon keeps it, but never has the user's Kerberos ticket. So a program in
the user's session asks the CA (Q92, ``pardus_connector.user_enrollment``): ``begin()``
gives it the certificate request, and ``end()`` takes the CA's answer. The key
is made here and never leaves the store (Q59).

The certificate stays on the PC when the user logs out, for their next login
(Q93), until it has expired (Q103, ``is_over()``). The rules for asking the CA are those for the machine's
(``pardus_connector.enrollment.machine``): while the result of a request isn't known, or
after a certificate that failed pardus-connector's checks, no other is requested until an
administrator has had a look.
"""

import logging
from datetime import UTC, datetime
from pathlib import Path

from pardus_connector import utils as root_utils
from pardus_connector.certificate_store import CertificateStore, Enrollment
from pardus_connector.certificates import load_issuers
from pardus_connector.enrollment import utils
from pardus_connector.enrollment.base import Answer, EnrollmentSource
from pardus_connector.enrollment.requested import Clock, Renewal, RequestedCertificate, read_renewal
from pardus_connector.enrollment.utils import Outcome
from pardus_connector.errors import (
    CertificateOutcomeUnknown,
    CertificateRejected,
    EnrollmentFailed,
    NoCertificateRequest,
    PardusConnectorError,
)
from pardus_connector.files import write_file

log = logging.getLogger(__name__)


class UserCertificate(RequestedCertificate):
    """The certificate of ``person``, an account as the system names it. ``kind`` is the template."""

    def __init__(
        self, source: EnrollmentSource, kind: str, person: str, now: Clock = lambda: datetime.now(UTC)
    ) -> None:
        super().__init__(source, f"{kind}\n{person}", now)  # the machine's kind is one line, so it is never the same
        self.person = person

    # --- looking ------------------------------------------------------------------------------

    def is_requesting(self) -> bool:
        pending, attempt = self.store.pending(), self.attempt()
        if pending is None or pending.waiting:
            return False
        if attempt is not None and attempt.code == CertificateOutcomeUnknown.code and attempt.time >= pending.requested:
            return False  # there was an answer, but no clear one
        try:
            return self._now() - datetime.fromisoformat(pending.requested) < utils.REQUEST_TIME
        except ValueError:  # the record is damaged
            return False

    def is_wanted(self, share: float) -> bool:
        """Whether the CA is to be asked: for the first certificate, for a new one once ``share`` percent of its
        lifetime has passed, or about a request that waits for approval."""
        pending = self.store.pending()
        if pending is not None:
            return pending.waiting
        if self._read().wanted:
            return True
        attempt = self.attempt()
        return self.is_due(share) and (attempt is None or attempt.code != CertificateRejected.code)

    def best_for(self, profile: str) -> Enrollment | None:
        """The certificate that ``profile`` is to log in with, or ``None`` if there is none to use.

        If its network refused the current one, that is the one it logged in with before, while that is valid.
        """
        before = self.worked_for(profile) if profile in self.refused() else None
        if before is not None:
            return before
        return self.store.current() if self.is_usable() else None

    def is_known(self) -> bool:
        """Whether it was ever requested, or was to be."""
        return self.store.directory.is_dir()

    def has(self, certificate: Path) -> bool:
        """Whether a certificate's file is one of this store."""
        return certificate.is_relative_to(self.store.directory)

    # --- asking the CA ------------------------------------------------------------------------

    def begin(self, user_name: str) -> bytes:
        """Start a request for ``user_name``, the person's principal name. Return what is sent to the CA, in DER.

        Raises ``CertificateRequestPending`` if the result of an earlier request
        isn't known, and ``IssuerUnreadable``.
        """
        try:
            load_issuers(self.source.issuer)  # without it, a new certificate couldn't be checked
        except PardusConnectorError as error:
            self._note(error)
            raise
        self._note_person()
        return self.source.begin(self.store, user_name)

    def end(self, answer: Answer) -> None:
        """Do with the pending request what the CA's answer calls for, and note how that went.

        Raises why there is no new certificate. The current one stays then.
        """
        pending = self.store.pending()
        if pending is None:
            raise NoCertificateRequest
        try:
            if pending.waiting and answer.outcome is Outcome.UNCLEAR:
                # Asking again is safe, and the CA's number for the request is known.
                raise EnrollmentFailed(source=self.source.name, reason=answer.reason)
            self.source.settle(self.store, answer, pending.user_name)
        except PardusConnectorError as error:
            self._note(error)
            raise
        self._took_effect()

    def fail(self, error: PardusConnectorError, note: bool = True) -> None:
        """The CA couldn't be asked, so a request that was begun is over. One that waits for approval still does."""
        pending = self.store.pending()
        if pending is not None and not pending.waiting and not pending.received:
            self.store.cancel()
        if note:
            self._note(error)

    def go_on(self) -> bool:
        """Finish a request whose certificate had arrived when the daemon was stopped. Return whether there is a new one.

        Never raises.
        """
        pending = self.store.pending()
        if pending is None or not pending.received:
            return False
        try:
            self.store.finish(None, self.source.issuer, pending.user_name)
        except PardusConnectorError as error:
            log.error("the certificate that %s got from %s can't be used: %s", self.person, self.source.name, error)
            self._note(error)
            return False
        self._took_effect()
        return True

    def _took_effect(self) -> None:
        """There is a new certificate, so what was noted about using the last one is over."""
        self._note()
        with self._noting:
            self._keep(self._read(), wanted=False, refused=(), untested=())

    # --- for administrators, and the daily run ------------------------------------------------------------------

    def want(self) -> None:
        """Have a new certificate requested, whatever became of the last one."""
        with self._noting:
            self._keep(self._read(), wanted=True)

    def clear(self) -> None:
        """End the pending request, after an administrator has looked at the CA. Raises ``NoCertificateRequest``."""
        self.store.cancel()

    def try_again(self) -> None:
        """Have the profiles whose network refused the current certificate use it again."""
        with self._noting:
            renewal = self._read()
            if renewal.refused:
                self._keep(renewal, refused=())

    # --- whose it is ------------------------------------------------------------------------------------------------

    def _write(self, renewal: Renewal) -> None:
        self._note_person()
        super()._write(renewal)

    def _note_person(self) -> None:
        """Note whose the store is, for ``people()``."""
        path = self.store.directory / utils.PERSON_FILE
        if path.exists():
            return
        try:
            self.store.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            write_file(path, f"{self.person}\n".encode())
        except OSError as error:
            log.error("can't note whose the certificate from %s is: %s", self.source.name, error)


def stores() -> list[tuple[str, CertificateStore]]:
    """Everybody's stores, each with its person as the system named their account. Also those that no profile uses any more."""
    found = []
    for path in Path(root_utils.CERTIFICATES_DIR).glob(f"*/{utils.PERSON_FILE}"):
        try:
            person = path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as error:
            log.error("can't read whose a certificate is: %s", error)
            continue
        if person:
            found.append((person, CertificateStore(path.parent)))
    return sorted(found, key=lambda each: (each[0], each[1].directory))


def people() -> list[str]:
    """Everybody who has a certificate here or was to get one, as the system named their account."""
    return sorted({person for person, _ in stores()})


def is_over(store: CertificateStore, now: datetime) -> bool:
    """Whether a person's certificates have all expired, and nobody has to look at the store any more (Q103)."""
    attempt = read_renewal(store).attempt
    if attempt is not None and attempt.code == CertificateRejected.code:
        return False  # without this note, the CA would be asked again at once
    return store.expired(now) is not None
