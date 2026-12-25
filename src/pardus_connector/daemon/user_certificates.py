"""Certificates for the people who log in to the PC (#116).

The daemon keeps them (``pardus_connector.enrollment.user``), but only a
program in the person's own session can ask the CA, with their Kerberos ticket
(Q92). This tells when there is something to ask, and works with that program
(``pardus_connector.user_enrollment``):

1. ``settle()`` looks at what the person at the screen needs. To have the
   program started, it changes a file in ``root_utils.USER_TASKS_DIR``, which
   the person's own systemd watches (``system/pardus-connector-user.path``).
2. The program gets its ``tasks()``. With ``begin()``, it gets a request to
   send to the CA, and it gives the answer to ``end()``.

It is started at every login and unlock while there is something to ask. If it
couldn't ask the CA, it is started again after a while, each time a longer one.
Once the CA has answered, whatever it said, it is asked no more before the next
login, the next unlock or the daily run. So a certificate that is due for
renewal as soon as it is issued doesn't lead to one request after the other.

A connection that changes while the CA works could cut off its answer, and then
nobody knows whether there is a certificate. So the service calls ``settle()``
once the connections are right, and ``begin()`` while none is being changed.
"""

import logging
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from pardus_connector import utils as root_utils
from pardus_connector.certificate_store import empty_trash
from pardus_connector.connectors import Login
from pardus_connector.connectors.domain_login import DomainLoginSSO
from pardus_connector.daemon import utils
from pardus_connector.daemon.access import account_name, is_local, user_id
from pardus_connector.daemon.screen import Person
from pardus_connector.daemon.switching import Switcher
from pardus_connector.daemon.wire import CertificateTask
from pardus_connector.enrollment import AdcsSource, Answer
from pardus_connector.enrollment.requested import RequestedCertificate
from pardus_connector.enrollment.user import UserCertificate, is_over, people, stores
from pardus_connector.enrollment.utils import Fixer, Outcome, Trouble
from pardus_connector.errors import (
    EnrollmentFailed,
    NoCertificateRequest,
    NoPrincipalName,
    NoTicket,
    PardusConnectorError,
    TicketOfAnother,
)
from pardus_connector.profiles import Profile, Profiles

log = logging.getLogger(__name__)


@dataclass
class Enrolled[C: RequestedCertificate]:
    """A certificate that pardus-connector requests itself, and the profiles that use it."""

    certificate: C
    profiles: list[str]
    share: float  # the share of its lifetime after which it is renewed: the smallest of the profiles' renew_at


@dataclass
class _Asking:
    """When the program of the person at the screen is started for one of their certificates."""

    uid: int
    session: str  # at another login, it is started at once
    tries: int = 0  # how often it was started
    again: float | None = 0.0  # when to start it next, by time.monotonic(); None: at the next login, unlock or daily run


class UserCertificates:
    """Everybody's certificates. Any thread may call it."""

    def __init__(self, profiles: Profiles, switcher: Switcher) -> None:
        self._profiles = profiles
        self._switcher = switcher
        self._asking: dict[str, _Asking] = {}  # by certificate
        self._lock = threading.Lock()

    # --- which there are ---------------------------------------------------------------------------

    def of(self, uid: int) -> list[Enrolled[UserCertificate]]:
        """The certificates that an account's profiles use, also if they are still to be requested. None for one of this PC."""
        name = account_name(uid)
        return self._of(name, uid) if name is not None and not is_local(name) else []

    def known(self, uid: int) -> list[Enrolled[UserCertificate]]:
        """An account's certificates, also if they are still to be requested."""
        wanted = {enrolled.certificate.id for enrolled in self._wanted(uid)}
        return [e for e in self.of(uid) if e.certificate.is_known() or e.certificate.id in wanted]

    def everybodys(self) -> list[Enrolled[UserCertificate]]:
        """Every certificate that somebody has or was to get, also those to be requested for the person at the screen."""
        person = self._switcher.person()
        found = {e.certificate.id: e for e in (self._wanted(person.uid) if person is not None else [])}
        for name in people():
            theirs = user_id(name)
            for enrolled in self._of(name, theirs if theirs is not None else -1):  # -1: the system doesn't know them now
                if enrolled.certificate.is_known():
                    found.setdefault(enrolled.certificate.id, enrolled)
        return sorted(found.values(), key=lambda enrolled: (enrolled.certificate.person, enrolled.profiles))

    def _wanted(self, uid: int) -> list[Enrolled[UserCertificate]]:
        """Those that the CA is to be asked for, or about. None where NetworkManager couldn't use them (#83)."""
        found = [enrolled for enrolled in self.of(uid) if enrolled.certificate.is_wanted(enrolled.share)]
        return [] if found and self._profiles.checks_private_files() else found

    def _of(self, name: str, uid: int) -> list[Enrolled[UserCertificate]]:
        found: dict[str, Enrolled[UserCertificate]] = {}
        for profile in self._switcher.login_profiles(Person(uid, "")):
            connector = self._connector(profile)
            if connector is None:
                continue
            certificate, share = connector.certificate(profile.settings, name), connector.renew_at(profile.settings)
            enrolled = found.setdefault(certificate.id, Enrolled(certificate, [], share))
            enrolled.profiles.append(profile.name)
            enrolled.share = min(enrolled.share, share)
        return list(found.values())

    def _connector(self, profile: Profile) -> DomainLoginSSO | None:
        """The profile's connector, if people get certificates for it."""
        cls = self._profiles.connectors.get(profile.connector)
        if cls is None or not issubclass(cls, DomainLoginSSO):
            return None
        connector = cls()
        usable = not connector.validate(profile.settings) and connector.uses_certificate(profile.settings)
        return connector if usable else None

    # --- logging in to the network with one -----------------------------------------------------------

    def login(self, profile: Profile, person: str) -> Login | None:
        """The certificate that ``person`` is to log in to the profile's network with, or ``None`` if there is none to use."""
        connector = self._connector(profile)
        best = connector.certificate(profile.settings, person).best_for(profile.name) if connector is not None else None
        if best is None or not best.user_name:  # no name if its record is damaged
            return None
        if self._profiles.checks_private_files():  # NetworkManager couldn't read the key (#83)
            return None
        return Login(person, best.user_name, client_cert=best.certificate, private_key=best.private_key)

    def current(self, profile: Profile, login: Login) -> UserCertificate | None:
        """The certificate that a login has, if it is the person's current one."""
        connector = self._connector(profile)
        if connector is None or login.client_cert is None:
            return None
        certificate = connector.certificate(profile.settings, login.person)
        current = certificate.current()
        return certificate if current is not None and current.certificate == login.client_cert else None

    # --- having the CA asked ---------------------------------------------------------------------------

    def settle(self) -> float | None:
        """Start the program of whoever is at the screen, if the CA is to be asked now.

        Return when to look again, in seconds, or ``None``: the next event is soon enough.
        """
        person = self._switcher.person()
        if person is None:
            self._tell(None)
            return None
        found = [enrolled.certificate for enrolled in self.of(person.uid)]
        waits = [0.0 for certificate in found if certificate.go_on()]  # it can be used now
        wanted = [enrolled.certificate for enrolled in self._wanted(person.uid)]
        start, now = False, time.monotonic()
        with self._lock:
            for certificate in wanted:
                asking = self._asking.get(certificate.id)
                if asking is None or asking.session != person.session:
                    asking = self._asking[certificate.id] = _Asking(person.uid, person.session)
                if asking.again is None:
                    continue
                if asking.again <= now:
                    asking.again = now + utils.ASK_AGAIN[min(asking.tries, len(utils.ASK_AGAIN) - 1)]
                    asking.tries += 1
                    start = True
                waits.append(asking.again - now)
        # Only while there is something to ask, or an answer to come: the program isn't started without the file.
        self._tell(person.uid if wanted or any(certificate.is_requesting() for certificate in found) else None, start)
        return min(waits, default=None)

    def ask_again(self, uid: int | None = None) -> None:
        """Have the program of an account, or everybody's, started the next time that ``settle`` runs, if it has something to ask."""
        with self._lock:
            self._asking = {id_: a for id_, a in self._asking.items() if uid is not None and a.uid != uid}

    def renew(self, due: bool) -> None:
        """Have everybody's certificates requested anew, or with ``due``, only those that need it, as the daily run does.

        Only their programs can do that, so it happens while they are at the screen.
        """
        for enrolled in self.everybodys():
            if due:
                enrolled.certificate.try_again()
            else:
                enrolled.certificate.want()
        self.ask_again()

    def delete_expired(self, clock_is_set: Callable[[], bool]) -> None:
        """Delete the certificates and keys of people who aren't logged in, once they have expired (Q103).

        They get new ones at their next login. The caller makes sure that no
        connection is being changed and no request is begun meanwhile.

        A clock that is years ahead would make every certificate look expired.
        So nothing is deleted unless ``clock_is_set``.
        """
        try:
            empty_trash()
        except OSError as error:
            log.error("can't delete what is left of users' expired certificates: %s", error)
        now, over = datetime.now(UTC), []
        for person, store in stores():
            try:
                if is_over(store, now) and not self._switcher.is_logged_in(person, anywhere=True):
                    over.append((person, store))
            except OSError as error:
                log.error("can't tell whether the certificate of %s has expired: %s", person, error)
        if over and not clock_is_set():
            log.warning(
                "users' certificates that seem to have expired are kept (%d), because this PC's clock isn't set from the network",
                len(over),
            )  # fmt: skip
            return
        for person, store in over:
            source = "?"
            try:
                current = store.current()
                source = current.source if current is not None else source
                end = store.delete_expired(now)
            except OSError as error:
                log.error("can't delete the expired certificate of %s from %s: %s", person, source, error)
                continue
            if end is not None:
                log.info("deleted the certificate and the key of %s from %s: it had expired at %s", person, source, end.isoformat())

    def open_directory(self) -> None:
        """Let everybody's systemd watch the files in ``utils.USER_TASKS_DIR``. They hold nothing."""
        directory = Path(root_utils.USER_TASKS_DIR)
        try:
            directory.mkdir(parents=True, exist_ok=True)
            directory.chmod(0o755)  # systemd makes it as private as the daemon's other directories
        except OSError as error:
            log.error("can't let users' programs be told what to do: %s", error)

    def _tell(self, uid: int | None, start: bool = False) -> None:
        """Have a file only for this account, which has something to ask. Changing it starts the program."""
        directory = Path(root_utils.USER_TASKS_DIR)
        file = directory / str(uid) if uid is not None else None
        try:
            for path in directory.iterdir() if directory.is_dir() else ():
                if path != file:
                    path.unlink(missing_ok=True)
            if file is not None and (start or not file.exists()):
                self.open_directory()
                with open(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o644), "w") as opened:
                    os.fchmod(opened.fileno(), 0o644)
                    opened.write("\n")
        except OSError as error:
            log.error("can't have the program started that asks for a user's certificate: %s", error)

    # --- for that program ---------------------------------------------------------------------------------

    def tasks(self, uid: int) -> list[CertificateTask]:
        """What an account's program is to ask the CA. Nothing for somebody who isn't logged in at the PC."""
        name = account_name(uid)
        if name is None or not self._switcher.is_logged_in(name):
            return []
        return [_task(enrolled.certificate) for enrolled in self._wanted(uid)]

    def begin(self, uid: int, task: str, user_name: str) -> bytes:
        """The certificate request that the program is to send to the CA. ``user_name`` is the name it found in Active Directory.

        Raises ``NoCertificateRequest`` if that isn't its task any more.
        """
        if task not in {each.id for each in self.tasks(uid)}:
            raise NoCertificateRequest
        certificate = self._find(uid, task)
        log.info("requesting a certificate from %s for %s, as %s", certificate.source.name, certificate.person, user_name)
        return certificate.begin(user_name)

    def end(self, uid: int, task: str, outcome: Outcome | Trouble, certificate: bytes, request_id: str, reason: str) -> None:
        """What came of the program's task. It may have logged out meanwhile. Raises why there is no new certificate."""
        mine, person = self._find(uid, task), self._switcher.person()
        reason = Fixer.to_line(reason)
        session = person.session if person is not None and person.uid == uid else ""
        with self._lock:
            asking = self._asking.setdefault(mine.id, _Asking(uid, session))  # there is none after a restart
        try:
            if isinstance(outcome, Trouble):
                error = _error(outcome, mine, reason)
                early = outcome is Trouble.NO_TICKET and asking.tries <= utils.EARLY_TRIES
                mine.fail(error, note=not early)
                raise error
            mine.end(Answer(outcome, certificate, request_id, reason))
        except PardusConnectorError as error:
            log.log(
                logging.INFO if isinstance(error, NoTicket) else logging.ERROR,
                "no new certificate from %s for %s: %s", mine.source.name, mine.person, error,
            )  # fmt: skip
            if isinstance(outcome, Outcome) and not isinstance(error, EnrollmentFailed):
                asking.again = None  # the CA has answered
            raise
        asking.again = None
        log.info("got a certificate from %s for %s", mine.source.name, mine.person)

    def _find(self, uid: int, task: str) -> UserCertificate:
        found = next((e.certificate for e in self.of(uid) if e.certificate.id == task), None)
        if found is None:  # the profile was changed or deleted meanwhile
            raise NoCertificateRequest
        return found


def _task(certificate: UserCertificate) -> CertificateTask:
    source, pending = certificate.source, certificate.store.pending()
    assert isinstance(source, AdcsSource)  # the only kind so far
    settings = source.settings
    return CertificateTask(
        id=certificate.id,
        account=Fixer.to_account_name(certificate.person),
        controller=settings.controller,
        ca_host=settings.ca_host,
        ca_name=settings.ca_name,
        template=settings.template,
        request_id=pending.request_id if pending is not None else "",
    )


def _error(trouble: Trouble, certificate: UserCertificate, reason: str) -> PardusConnectorError:
    """What people are told. Only ``reason`` is the program's own text."""
    person, source = certificate.person, certificate.source
    if trouble is Trouble.NO_TICKET:
        return NoTicket(user=person)
    if trouble is Trouble.ANOTHERS_TICKET:
        return TicketOfAnother(user=person, other=reason)
    if trouble is Trouble.NO_PRINCIPAL_NAME:
        return NoPrincipalName(user=person, controller=_task(certificate).controller)
    return EnrollmentFailed(source=source.name, reason=reason)
