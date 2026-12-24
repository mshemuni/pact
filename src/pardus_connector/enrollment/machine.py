"""The machine's certificate from one CA: getting it, and renewing it in time (todo.md 1.6, #63).

Profiles that ask the same CA for the same kind of certificate share one. It
has its own store, ``utils.CERTIFICATES_DIR/<id>/``, so that asking another CA
never touches the certificate in use. Next to it, ``renewal.json`` notes how the
last attempt went, which profiles went back to the certificate used before,
which got the current one without a login yet, and the certificate each
profile last logged in with (#73).

``get()`` is for a profile that is being applied, and ``renew()`` for the daily
run. Two rules keep the CA from issuing certificates that nobody uses:

- while the result of a request isn't known, no other is made
  (``pardus_connector.enrollment.base``);
- after a certificate that failed pardus-connector's checks, the daily run requests no other
  until an administrator renews it: tomorrow's would fail them too.
"""

import dataclasses
import hashlib
import json
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pardus_connector import utils as root_utils
from pardus_connector.certificate_store import CertificateStore, Enrollment
from pardus_connector.certificates import load_certificate
from pardus_connector.connectors.base import Problem
from pardus_connector.enrollment import utils
from pardus_connector.enrollment.base import EnrollmentSource
from pardus_connector.errors import CertificateRejected, CertificateRequestPending, PardusConnectorError, RenewalStopped
from pardus_connector.files import write_file

log = logging.getLogger(__name__)

# One request at a time. It is never held while a profile is applied, so it can't lock up with that.
_ENROLLING = threading.Lock()
# Held while renewal.json is read and written again.
_NOTING = threading.RLock()

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class Attempt:
    """How the last attempt to get, renew or use the certificate went."""

    time: str  # in UTC (ISO 8601)
    code: str = ""  # the error's; empty if it worked
    problem: Problem | None = None  # the error for people to read. Its field is the profile's name, if it is about one


@dataclass(frozen=True)
class _Renewal:
    """What ``renewal.json`` holds."""

    attempt: Attempt | None = None
    refused: tuple[str, ...] = field(default=())  # the profiles that went back to the certificate used before
    untested: tuple[str, ...] = field(default=())  # the profiles that got the current one, but haven't logged in with it
    worked: dict[str, str] = field(default_factory=dict)  # by profile: the directory of the last certificate it logged in with


@dataclass(frozen=True)
class Validity:
    """When a certificate is valid."""

    start: datetime
    end: datetime

    def renewal(self, share: float) -> datetime:
        """When to renew it: once ``share`` percent of its lifetime has passed."""
        return self.start + (self.end - self.start) * share / 100


class MachineCertificate:
    """The certificate that ``source`` issues. ``kind`` is what is asked for there, such as the template."""

    def __init__(self, source: EnrollmentSource, kind: str = "", now: Clock = lambda: datetime.now(UTC)) -> None:
        self.source = source
        self.id = hashlib.sha256(f"{source.name}\n{kind}".encode()).hexdigest()[:16]
        self.store = CertificateStore(Path(root_utils.CERTIFICATES_DIR) / self.id)
        self._now = now

    # --- looking ------------------------------------------------------------------------------

    def current(self) -> Enrollment | None:
        return self.store.current()

    def validity(self) -> Validity | None:
        """When the current certificate is valid, or ``None`` if there is none."""
        return _validity(self.store.current())

    def previous_validity(self) -> Validity | None:
        """The same for the certificate that was in use before it."""
        return _validity(self.store.previous())

    def is_usable(self) -> bool:
        validity = self.validity()
        return validity is not None and self._now() <= validity.end

    def is_due(self, share: float) -> bool:
        """Whether ``share`` percent of the certificate's lifetime has passed. Without one, it is time to renew."""
        validity = self.validity()
        return validity is None or self._now() >= validity.renewal(share)

    def is_overdue(self, share: float) -> bool:
        """Whether the daily run should have renewed it by now."""
        validity = self.validity()
        if validity is None:
            return False  # it was never there, which the last attempt explains
        start = validity.renewal(share)
        return self._now() > min(start + timedelta(days=utils.OVERDUE_DAYS), validity.end)

    def attempt(self) -> Attempt | None:
        return self._read().attempt

    def refused(self) -> tuple[str, ...]:
        """The profiles whose network refused the current certificate, so that they still use the one before it."""
        return self._read().refused

    def untested(self) -> tuple[str, ...]:
        """The profiles that got the current certificate while they weren't in use, and haven't logged in with it yet."""
        return self._read().untested

    def worked_for(self, profile: str) -> Enrollment | None:
        """The last certificate ``profile`` logged in with, if it is still there and valid; the current one isn't.

        Without a note, as for a profile from before #73, it is the one before the current one.
        """
        name = self._read().worked.get(profile)
        if name is None:
            previous = self.store.previous()
            name = previous.directory.name if previous is not None else None
        current = self.store.current()
        if name is None or (current is not None and current.directory.name == name):
            return None
        enrollment = self.store.enrollment(name)
        validity = _validity(enrollment)
        if validity is None or not validity.start <= self._now() <= validity.end:
            return None
        return enrollment

    def worked_validity(self, profile: str) -> Validity | None:
        """When the last certificate ``profile`` logged in with is valid, if it is still there."""
        name = self._read().worked.get(profile)
        return _validity(self.store.enrollment(name)) if name is not None else None

    @staticmethod
    def is_requesting() -> bool:
        """Whether a CA is being asked right now, so that a pending request may still get its answer."""
        return _ENROLLING.locked()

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

    # --- how using it went ----------------------------------------------------------------------------

    def refused_by(self, profile: str, error: PardusConnectorError) -> None:
        """The new certificate didn't work for ``profile``, which went back to the one before."""
        with _NOTING:
            renewal = self._read()
            self._note(
                error, profile, refused=tuple(sorted({*renewal.refused, profile})),
                untested=tuple(name for name in renewal.untested if name != profile),
            )  # fmt: skip

    def failed_for(self, profile: str, error: PardusConnectorError) -> None:
        """``profile`` couldn't be applied, for a reason that may have nothing to do with the certificate."""
        self._note(error, profile)

    def stuck_with(self, profile: str, error: PardusConnectorError) -> None:
        """The network refused the new certificate of ``profile`` later, and it couldn't go back to an older one."""
        with _NOTING:
            self._note(error, profile, untested=tuple(name for name in self.untested() if name != profile))

    def accepted_by(self, profile: str) -> None:
        """``profile`` logged in with the current certificate."""
        with _NOTING:
            renewal, current = self._read(), self.store.current()
            worked = dict(renewal.worked)
            if current is not None:
                worked[profile] = current.directory.name
            if profile in renewal.refused or profile in renewal.untested or worked != renewal.worked:
                # After a refusal, this attempt is the last one, and it worked.
                attempt = Attempt(self._now().isoformat(timespec="seconds")) if profile in renewal.refused else renewal.attempt
                self._keep(
                    renewal, attempt=attempt, refused=tuple(name for name in renewal.refused if name != profile),
                    untested=tuple(name for name in renewal.untested if name != profile), worked=worked,
                )  # fmt: skip

    def given_to(self, profile: str) -> None:
        """``profile`` has the current certificate now, but wasn't in use, so it hasn't logged in with it yet."""
        with _NOTING:
            renewal, current = self._read(), self.store.current()
            if current is not None and renewal.worked.get(profile) == current.directory.name:
                return  # it has logged in with it before
            if profile not in renewal.untested:
                self._keep(renewal, untested=tuple(sorted({*renewal.untested, profile})))

    def forget(self, profile: str) -> None:
        """``profile`` doesn't use this certificate any more."""
        with _NOTING:
            renewal = self._read()
            if profile in renewal.refused or profile in renewal.untested or profile in renewal.worked:
                self._keep(
                    renewal, refused=tuple(name for name in renewal.refused if name != profile),
                    untested=tuple(name for name in renewal.untested if name != profile),
                    worked={name: value for name, value in renewal.worked.items() if name != profile},
                )  # fmt: skip

    def _keep(self, renewal: _Renewal, **changes: object) -> None:
        """Change what is noted about the profiles, and keep the last attempt as it was."""
        self._write(dataclasses.replace(renewal, **changes))  # type: ignore[arg-type]

    def _note(
        self,
        error: PardusConnectorError | None = None,
        profile: str = "",
        refused: tuple[str, ...] | None = None,
        untested: tuple[str, ...] | None = None,
    ) -> None:
        """Note how the attempt went. Failing to is logged: it must not stop the certificate's use."""
        problem = None
        if error is not None:
            values = {key: v if isinstance(v, (bool, int, float)) else str(v) for key, v in error.values.items()}
            problem = Problem(profile, error.template, values, error.domain)
        attempt = Attempt(self._now().isoformat(timespec="seconds"), error.code if error is not None else "", problem)
        with _NOTING:
            renewal = self._read()
            changes: dict[str, object] = {"attempt": attempt}
            changes |= {"refused": refused} if refused is not None else {}
            changes |= {"untested": untested} if untested is not None else {}
            self._write(dataclasses.replace(renewal, **changes))  # type: ignore[arg-type]

    def _write(self, renewal: _Renewal) -> None:
        attempt: dict[str, object] | None = None
        if renewal.attempt is not None:
            attempt = {"time": renewal.attempt.time}
            problem = renewal.attempt.problem
            if renewal.attempt.code and problem is not None:
                attempt |= {
                    "code": renewal.attempt.code, "profile": problem.field,
                    "template": problem.template, "values": dict(problem.values), "domain": problem.domain,
                }  # fmt: skip
        with _NOTING:
            record = {
                "attempt": attempt, "refused": list(renewal.refused), "untested": list(renewal.untested),
                "worked": dict(renewal.worked),
            }  # fmt: skip
            try:
                self.store.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                write_file(self.store.directory / utils.RENEWAL_FILE, json.dumps(record, ensure_ascii=False, indent=2).encode())
            except OSError as problem:
                log.error("can't note how renewing the certificate from %s went: %s", self.source.name, problem)

    def _read(self) -> _Renewal:
        """What was noted. A file that is missing or damaged counts as empty."""
        try:
            record = json.loads((self.store.directory / utils.RENEWAL_FILE).read_bytes())
            noted, attempt = record["attempt"], None
            if noted is not None:
                problem = None
                if noted.get("code"):
                    problem = Problem(
                        str(noted["profile"]), str(noted["template"]), dict(noted["values"]), str(noted["domain"])
                    )
                attempt = Attempt(str(noted["time"]), str(noted.get("code", "")), problem)
            # Noted by versions before #73 without "untested" and "worked".
            untested = tuple(str(name) for name in record.get("untested", []))
            worked = {str(name): str(value) for name, value in dict(record.get("worked", {})).items()}
            return _Renewal(attempt, tuple(str(name) for name in record["refused"]), untested, worked)
        except FileNotFoundError:
            return _Renewal()
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            log.error("can't read how renewing the certificate from %s went: %s", self.source.name, error)
            return _Renewal()


def _validity(enrollment: Enrollment | None) -> Validity | None:
    if enrollment is None:
        return None
    try:
        certificate = load_certificate(enrollment.certificate.read_bytes())
    except OSError:
        return None
    if certificate is None:
        return None
    return Validity(certificate.not_valid_before_utc, certificate.not_valid_after_utc)
