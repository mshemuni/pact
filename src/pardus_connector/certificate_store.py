"""The certificates pardus-connector requested itself, and which of them is in use (todo.md 1.4, 1.6).

There is one store for each CA and kind of certificate, and for users' certificates one
for each user too (``pardus_connector.enrollment.requested``). Each is a root-only
directory in ``utils.CERTIFICATES_DIR``::

    cert-20261221T113000Z-k3x9a2b1/   one directory per request
        key.pem                       the private key, made for this request only
        certificate.pem               what the CA issued
        record.json                   where it came from, when, and its numbers at the CA
        request.der                   what was sent, for a CA that gives requests no number
    current -> cert-…                 the certificate in use
    previous -> cert-…                the one used before it
    pending                           the request whose result isn't known yet
    rejected/cert-…/                  certificates that failed a check; the record says why
    lock

A request goes through these steps:

1. ``begin()`` stores the new key and writes the ``pending`` marker. Only then
   is the request sent to the CA. While the marker exists, ``begin()`` refuses,
   so a crash can't lead to a second certificate.
2. ``finish()`` stores the CA's certificate, checks it, and only then points
   ``current`` at it, in one atomic step. A certificate that fails a check goes
   to ``rejected`` with its serial number, for the CA's administrators to
   revoke, and is never used.
3. ``wait()`` instead keeps the CA's number for a request that someone has to
   approve first, so that the certificate can be fetched later. A CA that gives
   none gets the same request again. The request stays pending until then.
4. ``cancel()`` ends a request that the CA refused, or that an
   administrator has looked into.

``current`` changes in a single rename, so stopping pardus-connector at any point leaves
either the old certificate or the fully checked new one in use. If pardus-connector stopped
after the certificate arrived, ``pending()`` says so (``received``) and
``finish()`` goes on with the stored one.

No key is ever logged or put in an error. A certificate is only deleted with its
whole store, and only a user's: ``delete_expired()`` (#130).
"""

import contextlib
import fcntl
import json
import logging
import os
import shutil
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from pardus_connector import utils
from pardus_connector.certificates import check_enrolled_certificate, load_certificate, load_issuers
from pardus_connector.errors import (
    CertificateRejected,
    CertificateRequestPending,
    CertificateUnreadable,
    NoCertificateRequest,
)
from pardus_connector.files import sync_directory, write_file

log = logging.getLogger(__name__)

@dataclass(frozen=True)
class Enrollment:
    """One request and, once the CA has answered, its certificate."""

    directory: Path
    source: str  # where the certificate was requested, for people to read
    requested: str  # when, in UTC (ISO 8601)
    serial: str = ""  # the certificate's serial number in hexadecimal; empty until it is known
    reason: str = ""  # why the certificate was rejected, in English
    request_id: str = ""  # the CA's number for a request that had to wait for approval
    dns_name: str = ""  # the machine's full name, which the certificate was checked for
    user_name: str = ""  # for a user's certificate instead: their principal name, which it must have
    waiting_since: str = ""  # when the CA said that the request waits, if it gave no number

    @property
    def certificate(self) -> Path:
        return self.directory / utils.STORE_CERTIFICATE

    @property
    def private_key(self) -> Path:
        return self.directory / utils.STORE_KEY

    @property
    def received(self) -> bool:
        """Whether the CA's certificate is stored here."""
        return self.certificate.is_file()

    @property
    def waiting(self) -> bool:
        """Whether the request waits for approval, so that the CA can be asked about it again."""
        return bool(self.request_id or (self.waiting_since and self.request)) and not self.received

    @property
    def request(self) -> bytes:
        """What was sent to the CA, in DER, if it has to be sent again. Empty if it isn't stored."""
        return _read(self.directory / utils.STORE_REQUEST)


class CertificateStore:
    """The store in ``directory``. Several threads and processes may use it at once."""

    def __init__(self, directory: str | os.PathLike | None = None) -> None:
        self.directory = Path(directory if directory is not None else utils.CERTIFICATES_DIR)

    # --- what is in the store -----------------------------------------------------------------

    def current(self) -> Enrollment | None:
        """The certificate in use. Its directory is the real one, so it stays valid after a switch."""
        return self._linked(utils.STORE_CURRENT)

    def previous(self) -> Enrollment | None:
        """The certificate that was in use before the current one."""
        return self._linked(utils.STORE_PREVIOUS)

    def pending(self) -> Enrollment | None:
        """The request whose result isn't known yet."""
        try:
            with self._locked(create=False):
                return self._pending()
        except FileNotFoundError:  # there is no store
            return None

    def enrollment(self, name: str) -> Enrollment | None:
        """The certificate in the directory ``name``, such as one a profile used before, if it is still there."""
        directory = self.directory / name
        if not _is_name(name) or not (directory / utils.STORE_CERTIFICATE).is_file():
            return None
        return _read_enrollment(directory)

    def rejected(self) -> list[Enrollment]:
        """The certificates that failed a check, oldest first."""
        directories = (self.directory / utils.STORE_REJECTED).glob(f"{utils.STORE_PREFIX}*")
        return [_read_enrollment(directory) for directory in sorted(directories)]

    # --- the end of a store ---------------------------------------------------------------------------

    def expired(self, now: datetime) -> datetime | None:
        """When the last certificate expired, if none is of use any more. ``None`` if the store has to stay.

        It stays while a certificate is valid, while the result of a request
        isn't known, and without any certificate that can be read. Those that
        failed a check don't count: they were never used.
        """
        try:
            with self._locked(create=False):
                return self._expired(now)
        except FileNotFoundError:
            return None

    def delete_expired(self, now: datetime) -> datetime | None:
        """Delete the store with every certificate and key in it, if ``expired()``. Return what that says.

        Raises ``OSError`` if it can't be deleted. Then what is left is no
        store any more, and ``empty_trash()`` deletes it.
        """
        try:
            with self._locked(create=False):
                end = self._expired(now)
                if end is None:
                    return None
                # First out of the way, in one step. So whoever waits for the lock finds no store instead of half a
                # one, and a power cut can't leave a key that nobody would look for.
                trash = self.directory.parent / utils.STORE_TRASH
                trash.mkdir(mode=0o700, exist_ok=True)
                moved = tempfile.mkdtemp(prefix=f"{self.directory.name}-", dir=trash)
                os.rename(self.directory, moved)
                sync_directory(self.directory.parent)
        except FileNotFoundError:
            return None
        shutil.rmtree(moved)
        return end

    # --- a request, step by step ---------------------------------------------------------------

    def begin(self, source: str, key: PrivateKeyTypes, user_name: str = "", request: bytes = b"") -> Enrollment:
        """Store the key of a new request and mark it as pending. Call it right before sending the request.

        ``key`` was made for this request only. ``source`` names the CA, for
        people to read. ``user_name`` is the principal name of the user whom the
        certificate is for, if it isn't the machine's. ``request`` is what will be
        sent, for a CA that may want the same again. Raises
        ``CertificateRequestPending`` if the result of an earlier request isn't known.
        """
        with self._locked():
            waiting = self._pending()
            if waiting is not None:
                raise CertificateRequestPending(source=waiting.source, requested=waiting.requested)
            self._remove_unsent()
            now = datetime.now(UTC)
            directory = Path(tempfile.mkdtemp(prefix=f"{utils.STORE_PREFIX}{now:%Y%m%dT%H%M%SZ}-", dir=self.directory))
            write_file(
                directory / utils.STORE_KEY,
                key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                ),
            )
            if request:
                write_file(directory / utils.STORE_REQUEST, request)
            record = {"source": source, "requested": now.isoformat(timespec="seconds")}
            _write_record(directory, record | ({"user_name": user_name} if user_name else {}))
            sync_directory(directory)
            write_file(self.directory / utils.STORE_PENDING, f"{directory.name}\n".encode())
            # The marker must outlast a power cut: the request is sent next.
            sync_directory(self.directory)
            log.info("requesting a certificate from %s (%s)", source, directory.name)
            return _read_enrollment(directory)

    def finish(
        self,
        certificate: bytes | None,
        issuer: str | os.PathLike,
        name: str,
        now: datetime | None = None,
    ) -> Enrollment:
        """Check the certificate the CA sent for the pending request, and switch to it.

        ``certificate`` is PEM or DER; with ``None``, the one stored before pardus-connector
        was stopped is used. ``issuer`` is the file with the issuing CA's
        certificate. ``name`` is whom it must be for: the machine's full name, or
        a user's principal name.

        Raises ``CertificateRejected`` if a check fails: the certificate is put
        aside and the request is over. After ``CertificateUnreadable`` or
        ``IssuerUnreadable`` the request stays pending; after the second, the
        certificate is stored, so ``finish(None, …)`` can go on. Whatever is
        raised, the certificate in use stays the same.
        """
        with self._locked():
            request = self._pending()
            if request is None:
                raise NoCertificateRequest
            loaded = load_certificate(certificate if certificate is not None else _read(request.certificate))
            if loaded is None:
                raise CertificateUnreadable(source=request.source)
            if certificate is not None:
                # Stored before anything else can fail, so its serial number is never lost.
                write_file(request.certificate, loaded.public_bytes(serialization.Encoding.PEM))
            serial = f"{loaded.serial_number:X}"
            kind = "user_name" if utils.Checker.is_principal_name(name) else "dns_name"
            _write_record(request.directory, _record(request) | {"serial": serial, kind: name})
            sync_directory(request.directory)

            findings = check_enrolled_certificate(
                request.certificate, request.private_key, load_issuers(issuer), name, now
            )
            if findings:
                reason = "; ".join(f"{f.part}: {f.template.format(**f.values)}" for f in findings)
                self._reject(request, reason)
                raise CertificateRejected(serial=serial, reason=reason)

            self._switch(request.directory.name)
            self._clear_marker()
            log.info("now using the certificate with serial number %s from %s", serial, request.source)
            return _read_enrollment(request.directory)

    def wait(self, request_id: str = "") -> Enrollment:
        """Note that the pending request waits for someone's approval, as ``request_id`` at the CA if that gave a number.

        It stays pending. Raises ``NoCertificateRequest`` if no request is pending.
        """
        with self._locked():
            request = self._pending()
            if request is None:
                raise NoCertificateRequest
            noted = {"request_id": request_id}
            if not request_id:
                noted = {"waiting_since": request.waiting_since or datetime.now(UTC).isoformat(timespec="seconds")}
            if any(getattr(request, name) != value for name, value in noted.items()):
                _write_record(request.directory, _record(request) | noted)
                sync_directory(request.directory)
            number = f", as number {request_id}" if request_id else ""  # EST and SCEP give none
            log.info("the certificate request to %s waits for approval%s", request.source, number)
            return _read_enrollment(request.directory)

    def cancel(self) -> None:
        """End the pending request without a certificate: the CA refused it, or an administrator looked into it.

        A certificate that did arrive is kept among the rejected ones. Raises
        ``NoCertificateRequest`` if no request is pending.
        """
        with self._locked():
            request = self._pending()
            if request is None:
                raise NoCertificateRequest
            if request.received:
                self._reject(request, "the request was cancelled")
                return
            self._clear_marker()
            self._remove_unsent()
            log.info("the certificate request to %s (%s) is over, without a certificate", request.source, request.requested)

    # --- helpers; all but _linked need the lock --------------------------------------------------

    @contextlib.contextmanager
    def _locked(self, create: bool = True) -> Iterator[None]:
        """One change at a time. The kernel releases the lock when the process ends, however it ends.

        Without ``create``, it raises ``FileNotFoundError`` if there is no store.
        """
        while True:
            if create:
                self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                os.chmod(self.directory, 0o700)
                fd = os.open(self.directory / utils.STORE_LOCK, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            except FileNotFoundError:
                if create:
                    continue  # it was deleted right now
                raise
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                if self._is_lock(fd):
                    yield
                    return
            finally:
                os.close(fd)

    def _is_lock(self, fd: int) -> bool:
        """Whether an open file is still the store's lock, and not that of a store that was deleted meanwhile."""
        try:
            return os.path.samestat(os.fstat(fd), os.lstat(self.directory / utils.STORE_LOCK))
        except FileNotFoundError:
            return False

    def _expired(self, now: datetime) -> datetime | None:
        if self._pending() is not None:
            return None
        paths = self.directory.glob(f"{utils.STORE_PREFIX}*/{utils.STORE_CERTIFICATE}")
        certificates = [load_certificate(_read(path)) for path in paths]
        end = max((each.not_valid_after_utc for each in certificates if each is not None), default=None)
        return end if end is not None and end < now else None

    def _linked(self, link: str) -> Enrollment | None:
        try:
            name = os.readlink(self.directory / link)
        except FileNotFoundError:
            return None
        directory = self.directory / name
        return _read_enrollment(directory) if _is_name(name) and directory.is_dir() else None

    def _pending(self) -> Enrollment | None:
        """The pending request. A marker left by a crash after the result was settled is removed."""
        marker = self.directory / utils.STORE_PENDING
        try:
            name = marker.read_text(errors="replace").strip()
        except FileNotFoundError:
            return None
        if not _is_name(name):
            # Damaged, so nobody knows what became of the request: it stays pending.
            return Enrollment(self.directory / f"{utils.STORE_PREFIX}unknown", "?", "?")
        in_use = self.current()
        if (in_use is not None and in_use.directory.name == name) or (self.directory / utils.STORE_REJECTED / name).is_dir():
            self._clear_marker()
            return None
        return _read_enrollment(self.directory / name)

    def _clear_marker(self) -> None:
        (self.directory / utils.STORE_PENDING).unlink(missing_ok=True)
        sync_directory(self.directory)

    def _switch(self, name: str) -> None:
        """Point ``current`` at ``name``, and ``previous`` at what it was. Each changes in one rename."""
        old = self.current()
        if old is not None:
            self._link(utils.STORE_PREVIOUS, old.directory.name)
        self._link(utils.STORE_CURRENT, name)
        sync_directory(self.directory)

    def _link(self, link: str, name: str) -> None:
        temporary = self.directory / f".{link}.new"
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(name)
        os.replace(temporary, self.directory / link)

    def _reject(self, request: Enrollment, reason: str) -> None:
        """Put the request's certificate aside for good, then end the request."""
        _write_record(request.directory, _record(request) | {"reason": reason})
        rejected = self.directory / utils.STORE_REJECTED
        rejected.mkdir(mode=0o700, exist_ok=True)
        os.rename(request.directory, rejected / request.directory.name)
        sync_directory(rejected)
        self._clear_marker()
        serial = _read_enrollment(rejected / request.directory.name).serial
        log.error(
            "the certificate with serial number %s from %s is not used and should be revoked: %s",
            serial or "?", request.source, reason,
        )  # fmt: skip

    def _remove_unsent(self) -> None:
        """Delete the keys of requests that brought no certificate. Call it only when none is pending."""
        for directory in self.directory.glob(f"{utils.STORE_PREFIX}*"):
            if not (directory / utils.STORE_CERTIFICATE).exists():
                shutil.rmtree(directory)


def empty_trash() -> None:
    """Delete what is left of stores that couldn't be deleted completely, such as after a power cut. Raises ``OSError``."""
    with contextlib.suppress(FileNotFoundError):
        shutil.rmtree(Path(utils.CERTIFICATES_DIR) / utils.STORE_TRASH)


def _is_name(name: str) -> bool:
    """Whether it names a request's directory in the store, and nothing outside it."""
    return name.startswith(utils.STORE_PREFIX) and "/" not in name and "\0" not in name


def _read(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b""


def _record(enrollment: Enrollment) -> dict[str, str]:
    """What the record says now, to add to."""
    enrollment = _read_enrollment(enrollment.directory)
    fields = {name: getattr(enrollment, name) for name in utils.STORE_RECORD_FIELDS}
    return {name: value for name, value in fields.items() if value}


def _write_record(directory: Path, record: Mapping[str, str]) -> None:
    write_file(directory / utils.STORE_RECORD, json.dumps(record, ensure_ascii=False, indent=2).encode())


def _request_id(value: object) -> str:
    """The CA's number for a request, or nothing if the record doesn't hold a number."""
    return value if isinstance(value, str) and value.isascii() and value.isdigit() else ""


def _read_enrollment(directory: Path) -> Enrollment:
    """The enrollment in a directory. A record that is missing or damaged must not stop the certificate's use."""
    try:
        record = json.loads(_read(directory / utils.STORE_RECORD))
    except ValueError:
        record = None
    if not isinstance(record, dict):
        record = {}
    return Enrollment(
        directory,
        str(record.get("source", "?")),
        str(record.get("requested", "?")),
        str(record.get("serial", "")),
        str(record.get("reason", "")),
        _request_id(record.get("request_id")),
        str(record.get("dns_name", "")),
        str(record.get("user_name", "")),
        str(record.get("waiting_since", "")),
    )
