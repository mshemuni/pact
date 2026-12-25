"""The machine's certificate from one CA: getting it, and renewing it in time (todo.md 1.6, #63).

``get()`` is for a profile that is being applied, and ``renew()`` for the daily
run. Two rules keep the CA from issuing certificates that nobody uses:

- while the result of a request isn't known, no other is made
  (``pardus_connector.enrollment.base``);
- after a certificate that failed pardus-connector's checks, the daily run requests no other
  until an administrator renews it: tomorrow's would fail them too.
"""

import threading

from pardus_connector.certificate_store import Enrollment
from pardus_connector.enrollment.requested import RequestedCertificate
from pardus_connector.errors import CertificateRejected, CertificateRequestPending, PardusConnectorError, RenewalStopped

# One request at a time. It is never held while a profile is applied, so it can't lock up with that.
_ENROLLING = threading.Lock()


class MachineCertificate(RequestedCertificate):
    """The certificate of the machine itself, asked for with its computer account."""

    def is_requesting(self) -> bool:
        return _ENROLLING.locked()  # for any of the machine's certificates

    # --- getting it ------------------------------------------------------------------------------

    def get(self) -> Enrollment:
        """The certificate to use now. It is requested only if there is none, or if it has expired."""
        with _ENROLLING:
            current = self.store.current()
            return current if current is not None and self.is_usable() else self._enroll()

    def renew(self, share: float | None = None) -> bool:
        """Get a new certificate, or go on with the request that is pending. Return whether there is a new one.

        With ``share`` (``renew_at``), as the daily run does, only if it is due or its request
        was waiting. Whatever is raised, the current certificate stays.
        """
        with _ENROLLING:
            if share is not None:
                pending = self.store.pending()
                goes_on = pending is not None and (pending.waiting or pending.received)
                if not goes_on:
                    if not self.is_due(share):
                        return False
                    attempt = self.attempt()
                    if pending is None and attempt is not None and attempt.code == CertificateRejected.code:
                        raise RenewalStopped(source=self.source.name)
            self._enroll()
            return True

    def clear(self) -> None:
        """End the pending request, after an administrator has looked at the CA. Raises ``NoCertificateRequest``."""
        with _ENROLLING:
            self.store.cancel()

    def _enroll(self) -> Enrollment:
        try:
            enrollment = self.source.enroll(self.store)
        except CertificateRequestPending:
            raise  # nothing was attempted, so the attempt that led to this stays noted
        except PardusConnectorError as error:
            self._note(error)
            raise
        self._note()
        return enrollment
