"""What the daemon does for its clients, without D-Bus (todo.md 2.4).

Every method gets the caller first and may run in any thread. Changes run one
at a time. A password prompt never holds up other changes: polkit is asked
before a change waits for its turn, and what it needs is looked at again when
its turn comes.
"""

import dataclasses
import json
import logging
import os
import stat
import shutil
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from pardus_connector import machine_password
from pardus_connector import utils as root_utils
from pardus_connector.backends import Network, Status
from pardus_connector.backends import utils as backends_utils
from pardus_connector.backends.utils import State, TargetKind
from pardus_connector.connectors import Connector, Login, Problem
from pardus_connector.connectors.directory import DirectoryService
from pardus_connector.connectors.enrolled import EnrolledCertificateSSO, RequestedCertificate
from pardus_connector.connectors.utils import FieldKind, Scope
from pardus_connector.daemon import utils
from pardus_connector.daemon.access import Access, Caller, account_name, is_account, is_local, same_user, user_id
from pardus_connector.daemon.switching import Switcher
from pardus_connector.daemon.user_certificates import Enrolled, UserCertificates
from pardus_connector.daemon.utils import Checker, Right
from pardus_connector.daemon.wire import CertificateInfo, CertificateTask, ProfileInfo
from pardus_connector.enrollment.authorities import Directory, look_up
from pardus_connector.enrollment.dns_name import DnsHostName, DnsName
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.enrollment.user import UserCertificate
from pardus_connector.enrollment.utils import Outcome, Trouble
from pardus_connector.errors import (
    AccessDenied,
    AuthenticationFailed,
    CommandFailed,
    InvalidProfile,
    NoCertificateRequest,
    NoDomainController,
    PardusConnectorError,
    ProfileNotFound,
)
from pardus_connector.files import write_file
from pardus_connector.group_policy import reader
from pardus_connector.group_policy.reader import PolicyReport
from pardus_connector.i18n import N_
from pardus_connector.presets import Defaults, Presets
from pardus_connector.profiles import Profile, Profiles, one_per_field
from pardus_connector.samba_password import SambaCopy, SambaPassword, run_service

log = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class OpenFile:
    """A file the client opened as its own user. ``name`` is used only for its extension."""

    name: str
    fd: int


Files = Mapping[str, OpenFile]  # by setting


class _Untried:
    """The profiles that got a new password without a login that shows whether it works (#108).

    They are also kept in a file until the PC restarts: a connection outlives
    the daemon, and with it the old password in wpa_supplicant.
    """

    def __init__(self) -> None:
        self._path = Path(root_utils.RUNTIME_DIR) / utils.UNTRIED_PASSWORDS
        self._names: set[str] = set()
        try:
            self._names = {str(name) for name in json.loads(self._path.read_text(encoding="utf-8"))}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError) as error:
            log.error("can't read which profiles got a new password before: %s", error)

    def __contains__(self, name: str) -> bool:
        return name in self._names

    def add(self, name: str) -> None:
        self._set(self._names | {name})

    def discard(self, name: str) -> None:
        self._set(self._names - {name})

    def keep(self, names: Iterable[str]) -> None:
        """Forget all others: they are deleted, or don't use the computer account any more."""
        self._set(self._names & set(names))

    def _set(self, names: set[str]) -> None:
        if names == self._names:
            return
        self._names = names
        try:
            write_file(self._path, json.dumps(sorted(names), ensure_ascii=False).encode())
        except OSError as error:
            log.error("can't store which profiles got a new password: %s", error)


class Service:
    """``changed`` is called after every change, because another connection may be the right one now.

    ``announce`` tells the front ends that there is another list of profiles, or another status, to ask for (#117).
    """

    def __init__(
        self,
        profiles: Profiles,
        access: Access,
        switcher: Switcher,
        changed: Callable[[], None] = lambda: None,
        dns_host_name: Callable[[str], DnsHostName] = DnsHostName,
        announce: Callable[[], None] = lambda: None,
        look_up: Callable[[str], Directory] = look_up,
        look_up_policies: Callable[[str, reader.Defaults], PolicyReport] = reader.look_up,
        clock_is_set: Callable[[], bool] = lambda: False,
    ) -> None:
        self._profiles = profiles
        self._presets = Presets(lambda: profiles.connectors)  # the administrator's defaults and locks (#128)
        self._access = access
        self._switcher = switcher
        self._changed = changed
        self._announce = announce
        self._dns_host_name = dns_host_name  # for a domain controller
        self._look_up = look_up  # at a domain controller
        self._look_up_policies = look_up_policies  # the same
        self._clock_is_set = clock_is_set  # from the network
        self._changing = threading.Lock()
        # For profiles that use the computer account (#108): what its password was last read from, and the profiles
        # that got a new one without a login that shows whether it works.
        self._password_state: tuple[object, ...] | None = None
        self._password_untried = _Untried()
        # Logins to the PC (#113), by user ID: who has just logged in and isn't at the screen yet, and until when
        # their password is kept. And the profiles that got another password while they were connected.
        self._logins: dict[int, tuple[Login, float]] = {}
        self._logins_lock = threading.Lock()
        self._login_untried: set[str] = set()
        self._users = UserCertificates(profiles, switcher)  # that these people get (#116)

    # --- for everyone ------------------------------------------------------------------

    def connectors(self, caller: Caller) -> list[type[Connector]]:
        connectors = self._profiles.connectors
        return [connectors[name] for name in sorted(connectors)]

    def profiles(self, caller: Caller) -> list[ProfileInfo]:
        """Every profile, broken ones included, so that they can be found and deleted."""
        infos = []
        for name in self._profiles.names():
            try:
                profile, problems = self._profiles.inspect(name)
            except ProfileNotFound:
                continue  # deleted meanwhile
            if profile is None:
                infos.append(ProfileInfo(name, own=False, broken=True))
                continue
            try:
                status = self._profiles.status(profile)
            except PardusConnectorError as error:
                log.error("can't tell the status of profile %s: %s", name, error)
                status = None
            infos.append(
                ProfileInfo(
                    name=name,
                    own=self._access.is_own(caller, profile),
                    broken=bool(problems),
                    target=profile.target,
                    scope=profile.scope,
                    user=profile.user,
                    connector=profile.connector,
                    status=status,
                )
            )
        return infos

    def status(self, caller: Caller, name: str) -> Status:
        profile, problems = self._profiles.inspect(name)
        if profile is None:
            raise InvalidProfile(problems, name=name)
        return self._profiles.status(profile)

    def networks(self, caller: Caller) -> list[Network]:
        """The networks to choose from for a profile. NetworkManager shows the same to everyone.

        No change waits for it, though it can take some seconds to look for Wi-Fi networks.
        """
        return self._profiles.networks()

    def defaults(self, caller: Caller, connector: str, kind: TargetKind) -> Defaults:
        """What an administrator set for new profiles with this connector on this kind of network (#128).

        Everyone may read the file it is in. There is nothing for a connector that isn't installed.
        """
        cls = self._profiles.connectors.get(connector)
        return self._presets.get(cls, kind) if cls is not None else Defaults()

    def certificates(self, caller: Caller) -> list[CertificateInfo]:
        """The certificates that pardus-connector requests itself, and how renewing them goes: the machine's and the caller's own.

        Administrators see everybody's.
        """
        found = [_describe(enrolled) for enrolled in self._enrolled()]
        everybodys = Checker.is_administrator(account_name(caller.uid))
        for enrolled in self._users.everybodys() if everybodys else self._users.known(caller.uid):
            info, certificate = _describe(enrolled), enrolled.certificate
            # It can't be renewed before they log in again, so until then nothing is wrong.
            overdue = info.overdue and self._switcher.is_logged_in(certificate.person)
            wanted = not info.requested and certificate.is_wanted(enrolled.share)
            found.append(dataclasses.replace(info, overdue=overdue, wanted=wanted))
        return found

    # --- for the profile's own user, or with an administrator's password ------------------------

    def read(self, caller: Caller, name: str) -> Profile:
        """The stored profile with its settings, never its secrets."""
        profile, problems = self._profiles.inspect(name)
        if self._access.right(caller, profile) is Right.ALL:  # reading your own needs no permission
            self._access.require(caller, Right.ALL)
        if profile is not None and profile.connector not in self._profiles.connectors:
            # Without its connector, nobody can tell whether one of its settings is a secret.
            problems = [*problems, Problem("connector", N_("no connector named {connector} is installed"), {"connector": profile.connector})]  # fmt: skip
        if problems or profile is None:
            raise InvalidProfile(problems, name=name)
        return profile

    def check(self, caller: Caller, profile: Profile, files: Files) -> list[Problem]:
        """Every problem that would stop ``save``. It uses the stored secrets, so it needs the same rights.

        Those that are ``locked`` don't stop a stored profile from working (Q104).
        """
        profile = _with_system_name(profile)
        stored, exists = self._stored(profile.name)
        self._access.require_creator(caller, profile, stored)  # before polkit: no password helps
        needed = self._access.right(caller, profile, *([stored] if exists else []))
        self._access.require(caller, needed)
        with self._received(profile, files) as (profile, problems):
            problems = [*self._over_limit(caller, profile, stored), *problems]
            return self._problems(profile, problems, stored, files)[1]

    def save(self, caller: Caller, profile: Profile, files: Files) -> bool:
        """Store and apply a profile. Return whether anything changed."""
        profile = _with_system_name(profile)

        def right() -> Right:
            """Replacing a profile takes the right to change both the stored one and the new one."""
            stored, exists = self._stored(profile.name)
            return self._access.right(caller, profile, *([stored] if exists else []))

        self._access.require_creator(caller, profile, self._stored(profile.name)[0])  # before polkit: no password helps
        granted = right()
        self._access.require(caller, granted)
        # Read before it is this change's turn: a file on a slow disk only holds up its own user.
        with self._received(profile, files) as (received, file_problems):

            def save() -> bool:
                stored, _ = self._stored(profile.name)
                self._access.require_creator(caller, profile, stored)  # the stored one may have changed meanwhile
                problems = [*self._over_limit(caller, profile, stored), *file_problems]
                complete, problems = self._problems(received, problems, stored, files)
                if problems:
                    raise InvalidProfile(problems, name=profile.name)
                return self._put_to_use(complete, lambda: self._profiles.save(complete))

            return self._change(caller, f"save profile {profile.name!r} for {_whom(profile)}", right, save, granted)

    def apply(self, caller: Caller, name: str) -> bool:
        """Apply a stored profile again. Return whether anything changed."""
        right = lambda: self._access.right(caller, self._profiles.inspect(name)[0])  # noqa: E731

        def apply() -> bool:
            profile = self._profiles.load(name)
            return self._put_to_use(profile, lambda: self._profiles.apply(profile))

        return self._change(caller, f"apply profile {name!r}", right, apply)

    def delete(self, caller: Caller, name: str) -> bool:
        right = lambda: self._access.right(caller, self._profiles.inspect(name)[0])  # noqa: E731
        return self._change(caller, f"delete profile {name!r}", right, lambda: self._profiles.delete(name))

    def connect(self, caller: Caller, name: str) -> bool:
        """Try to connect with a profile now. Return ``False`` if its network isn't there.

        Users may do this with their own profile while they are at the screen.
        Afterwards, the right connection for whoever is there is put back.
        """

        def right() -> Right:
            needed = self._access.right(caller, self._profiles.inspect(name)[0])
            return needed if self._switcher.is_at_the_screen(caller.uid) else Right.ALL

        return self._change(
            caller, f"connect with profile {name!r}", right, lambda: self._connect(self._profiles.load(name))
        )

    def _connect(self, profile: Profile) -> bool:
        if self._profiles.uses_login(profile) and self._profiles.stored_login(profile) is None:
            raise self._profiles.waiting_for_login(profile)()
        return self._switcher.connect(profile)

    # --- for root alone: logins to the PC (1.6, #113) ------------------------------------------------------------------

    def log_in(self, caller: Caller, user: str, password: str) -> bool:
        """Somebody's name and password were right at the login screen, or they are changing an expired one there.

        Their session may not have started yet, so the login is only kept in
        memory here, and used once they are at the screen (``settle``). Return
        whether it is kept: not that of an account of this PC, nor without a
        profile that takes a password.

        It also means that they have a new Kerberos ticket, so a certificate
        that couldn't be requested for them gets another try (#116).
        """
        if caller.uid != 0:
            log.warning("refused %s: only root passes on a login to the PC", caller)
            raise AccessDenied
        profiles = [profile for profile in self._switcher.all() if self._profiles.uses_login(profile)]
        if not password or not profiles:
            return False
        uid = user_id(user)
        person = account_name(uid) if uid is not None else None
        if uid is None or person is None or not Checker.is_user_name(person):
            log.warning("a login to the PC can't be used for the network: the system doesn't know the account")
            return False
        if is_local(person):
            return False
        keep = any(map(self._profiles.uses_password, profiles))
        if keep:
            with self._logins_lock:
                self._logins[uid] = (Login(person, user, password), time.monotonic() + utils.LOGIN_KEPT)
        self._users.ask_again(uid)
        self._changed()
        return keep

    # --- for the program in a user's session that asks the CA for their certificate (1.6, #116) ------------------------

    def certificate_tasks(self, caller: Caller) -> list[CertificateTask]:
        """What the caller's program is to ask the CA. Only somebody who is logged in at the PC has any."""
        return self._users.tasks(caller.uid)

    def begin_certificate_request(self, caller: Caller, task: str, user_name: str) -> bytes:
        """The certificate request for a task, which the program sends to the CA. The key stays here (Q59).

        It waits for a change that is being made: one of the connection could cut off the CA's answer.
        """
        with self._changing:
            return self._users.begin(caller.uid, task, user_name)

    def end_certificate_request(
        self, caller: Caller, task: str, outcome: Outcome | Trouble, certificate: bytes, request_id: str, reason: str
    ) -> None:
        """What came of a task. Raises why there is no new certificate.

        It doesn't wait for a change that is being made, so that the CA's
        answer isn't lost when they log out.
        """
        try:
            self._users.end(caller.uid, task, outcome, certificate, request_id, reason)
        except NoCertificateRequest:
            raise  # and nothing has changed
        except PardusConnectorError:
            self._changed()
            raise
        self._changed()

    # --- certificates that pardus-connector requests itself (1.6) ----------------------------------------------------

    def renew(self, caller: Caller, due: bool) -> bool:
        """Renew the certificates, with ``due`` only those that need it, and apply every profile that uses one.

        With ``due``, which is the daily run, the profiles that use the
        computer account get its password too, if it has changed (Q82). And
        users' expired certificates are deleted (Q103), and stored passwords
        that no profile uses any more (Q98).

        A user's certificate can only be requested in their session. So they
        get another one the next time they are at the screen (#116).

        Return whether there is a new certificate. The daily timer calls this
        with ``due``. The profiles are applied even without a new certificate:
        one may have missed the last, or its network may have refused it.
        Everything is tried before the first error is raised.

        No change has to wait while the CA is asked, only while a profile is applied.
        """
        self._access.require(caller, Right.ALL)
        renewed, errors = False, []
        for enrolled in self._enrolled():
            certificate = enrolled.certificate
            try:
                if certificate.renew(enrolled.share if due else None):
                    renewed = True
                    log.info("%s: got a new certificate from %s", caller, certificate.source.name)
            except PardusConnectorError as error:
                log.error("%s: no new certificate from %s: %s", caller, certificate.source.name, error)
                errors.append(error)
            if not certificate.is_usable():  # applying a profile would only ask the CA again
                if certificate.current() is not None:
                    log.error(
                        "the certificate from %s has expired. If the network lets in only machines with a valid one, "
                        "pardus-connector can't renew it there: connect this PC to another network that reaches the CA",
                        certificate.source.name,
                    )
                continue
            for name in enrolled.profiles:
                try:
                    self._use(caller, name, certificate)
                except ProfileNotFound:
                    continue  # deleted meanwhile
                except PardusConnectorError as error:
                    errors.append(error)
        for profile in self._with_computer_account() if due else ():
            try:
                self._change(
                    caller, f"update the password of profile {profile.name!r}", lambda: Right.ALL,
                    lambda name=profile.name: self._update_password(self._profiles.load(name)), Right.ALL,
                )  # fmt: skip
            except ProfileNotFound:
                continue  # deleted meanwhile
            except PardusConnectorError as error:
                errors.append(error)
        if due:
            with self._changing:  # so nobody's login is being put to use, no request is begun, and no profile is saved
                self._users.delete_expired(self._clock_is_set)
                self._profiles.forget_passwords()  # those of profiles that somebody deleted by hand
        self._users.renew(due)
        self._changed()
        if errors:
            raise errors[0]
        return renewed

    def clear_request(self, caller: Caller, name: str, user: str = "") -> None:
        """End the certificate request that a profile waits for, after an administrator has looked at the CA.

        ``user`` is whose request it is, if it isn't the machine's. Raises
        ``NoCertificateRequest`` if there is none.
        """
        self._access.require(caller, Right.ALL)
        if user:
            self._clear_users_request(caller, name, user)
            return
        for enrolled in self._enrolled():
            if name in enrolled.profiles:
                log.info("%s: clear the certificate request to %s", caller, enrolled.certificate.source.name)
                enrolled.certificate.clear()
                return
        raise NoCertificateRequest

    def _clear_users_request(self, caller: Caller, name: str, user: str) -> None:
        uid = user_id(user)
        for enrolled in self._users.everybodys():
            person = enrolled.certificate.person
            if name in enrolled.profiles and (person == user or (uid is not None and is_account(person, uid))):
                log.info("%s: clear the certificate request of %s to %s", caller, person, enrolled.certificate.source.name)
                enrolled.certificate.clear()
                self._users.ask_again(uid)
                self._changed()
                return
        raise NoCertificateRequest

    # --- the certification authorities in Active Directory (#124) -------------------------------------

    def authorities(self, caller: Caller, controller: str) -> Directory:
        """The CAs that ``controller`` lists, or without one, the first domain controller that answers.

        It only reads, but with the machine's keys, so it is for administrators. No change waits for it.
        """
        self._access.require(caller, Right.ALL)
        log.info("%s: look up the certification authorities in Active Directory", caller)
        return self._look_up(controller)

    # --- what Group Policy says about 802.1X (#125) --------------------------------------------------

    def policies(self, caller: Caller, controller: str) -> PolicyReport:
        """The policies for this PC at ``controller`` or whichever answers, and which profiles they would give.

        As ``authorities()``, it only reads, for administrators.
        """
        self._access.require(caller, Right.ALL)
        log.info("%s: look up what Group Policy says about 802.1X", caller)
        return self._look_up_policies(controller, self._default_values)

    def _default_values(self, connector: str, kind: TargetKind) -> Mapping[str, object]:
        cls = self._profiles.connectors.get(connector)
        return self._presets.get(cls, kind).values if cls is not None else {}

    # --- the machine's DNS name in Active Directory (#72) -------------------------------------------

    def dns_name(self, caller: Caller) -> DnsName:
        """The machine's DNS name in Active Directory, and the one it must be. Needs the machine's keys."""
        self._access.require(caller, Right.ALL)
        return self._dns_host_name(self._controller()).look()

    def fix_dns_name(self, caller: Caller) -> bool:
        """Give the machine's computer account its full name in Active Directory. Return whether it was changed.

        Only on an administrator's request, never by itself (Q31). No change
        waits for it: it changes no profile.
        """
        self._access.require(caller, Right.ALL)
        dns_host_name = self._dns_host_name(self._controller())
        log.info("%s: correct the DNS name in Active Directory, at %s", caller, dns_host_name.controller)
        try:
            changed = dns_host_name.fix()
        except PardusConnectorError as error:
            log.error("%s: could not correct the DNS name in Active Directory: %s", caller, error)
            raise
        log.info("%s: the DNS name in Active Directory: %s", caller, "corrected" if changed else "was right")
        return changed

    # --- Samba's copy of the machine's password (#109) -----------------------------------------------

    def samba_password(self, caller: Caller) -> SambaCopy:
        """What has to be changed so that Samba has the machine's password. Needs the machine's keys."""
        self._access.require(caller, Right.ALL)
        return SambaPassword().look()

    def fix_samba_password(self, caller: Caller) -> bool:
        """Give Samba a current copy of the machine's password. Return whether anything was changed.

        Only on an administrator's request, never by itself (Q25). A service
        of its own does it (Q84). Other changes wait, so that no profile gets
        a password from the middle of it.
        """
        return self._change(caller, "correct Samba's copy of the machine's password", lambda: Right.ALL, run_service)

    def _controller(self) -> str:
        """The domain controller of the first profile, by name, that names one."""
        for profile in self._profiles.all():
            connector = self._enrolled_connector(profile)
            if isinstance(connector, EnrolledCertificateSSO) and not connector.validate(profile.settings):
                return str(connector.with_defaults(profile.settings)["controller"])
        raise NoDomainController

    def _use(self, caller: Caller, name: str, certificate: MachineCertificate) -> None:
        """Apply a profile, so that it uses the current certificate, and note how that went."""

        def apply() -> bool:
            profile = self._profiles.load(name)
            had_one_before = self._profiles.status(profile).state is not State.NOT_CONFIGURED
            try:
                return self._put_to_use(profile, lambda: self._profiles.apply(profile))
            except backends_utils.LOGIN_ERRORS as error:
                if had_one_before:
                    certificate.refused_by(name, error)
                else:
                    certificate.failed_for(name, error)
                raise

        try:
            self._change(caller, f"apply profile {name!r} with its certificate", lambda: Right.ALL, apply, Right.ALL)
        except (ProfileNotFound, *backends_utils.LOGIN_ERRORS):
            raise
        except PardusConnectorError as error:
            certificate.failed_for(name, error)
            raise

    def _enrolled(self) -> list[Enrolled[MachineCertificate]]:
        """Every certificate of the machine that a profile uses. Profiles for the same one share it, with the settings of the first."""
        found: dict[str, Enrolled[MachineCertificate]] = {}
        for profile in self._profiles.all():
            connector = self._enrolled_connector(profile)
            if connector is None:
                continue
            problems = connector.validate(profile.settings)
            if problems:
                log.error("the certificate of %s", InvalidProfile(problems, name=profile.name))
                continue
            certificate, share = connector.certificate(profile.settings), connector.renew_at(profile.settings)
            enrolled = found.setdefault(certificate.id, Enrolled(certificate, [], share))
            enrolled.profiles.append(profile.name)
            enrolled.share = min(enrolled.share, share)
        return list(found.values())

    def _enrolled_connector(self, profile: Profile) -> RequestedCertificate | None:
        cls = self._profiles.connectors.get(profile.connector)
        return cls() if cls is not None and issubclass(cls, RequestedCertificate) else None

    # --- for the daemon itself ----------------------------------------------------------------------

    def settle(self) -> float | None:
        """Put the right connection into use on every network, when no change is being made (#41).

        Then see how the profiles that got a new certificate without a login fared since (#73), and whether
        the computer account's password has changed (#108). Logins to the PC are put to use first, and
        forgotten once their person is on the machine's connection again (#113). Whoever is at the screen
        has the certificate requested that they need (#116).
        """
        with self._changing:
            self._use_logins()
            pause = self._switcher.settle()
            self._forget_logins()
            self._follow_untested()
            self._follow_password()
            ask = self._users.settle()  # last: a connection that changes could cut off the CA's answer
            with self._logins_lock:
                waits = [until - time.monotonic() for _, until in self._logins.values()]
            waits += [wait for wait in (ask, pause) if wait is not None]
            return min((max(wait, 0) for wait in waits), default=None)

    def clean_up(self) -> None:
        """Delete clients' files that a crashed daemon left behind. Only call it before the first request."""
        for path in Path(root_utils.RUNTIME_DIR).glob(f"{utils.RECEIVED_FILES}*"):
            shutil.rmtree(path, ignore_errors=True)
        self._users.open_directory()

    def close(self) -> bool:
        """Start no more changes, and wait a moment for the one being made. Return whether it finished."""
        return self._changing.acquire(timeout=utils.STOP_TIMEOUT)  # and never released

    # --- changing ------------------------------------------------------------------------------------

    def _change(
        self,
        caller: Caller,
        what: str,
        right: Callable[[], Right],
        work: Callable[[], bool],
        granted: Right | None = None,
    ) -> bool:
        """Do ``work`` when it is its turn and the caller has the right to.

        ``right`` is asked again at that moment: the profile may have become
        someone else's meanwhile.
        """
        while True:
            needed = right()
            if granted is not Right.ALL and granted is not needed:
                self._access.require(caller, needed)
                granted = needed
            with self._changing:
                if granted is not Right.ALL and right() is not granted:
                    continue
                log.info("%s: %s", caller, what)
                changed = True  # also if it fails: a new profile stays stored after a login that failed
                try:
                    changed = work()
                except PardusConnectorError as error:
                    log.error("%s: could not %s: %s", caller, what, error)
                    raise
                finally:
                    self._changed()
                    if changed:
                        self._announce()
                log.info("%s: %s: %s", caller, what, "done" if changed else "nothing to change")
                return changed

    def _put_to_use(self, profile: Profile, work: Callable[[], bool]) -> bool:
        """Do ``work``, which applies ``profile``, and tell the switcher how that went."""
        try:
            changed = work()
        except backends_utils.LOGIN_ERRORS as error:
            if self._switcher.connects(profile.target, profile.owner):  # otherwise nobody was using it
                self._switcher.failed(profile, error)
            raise
        if changed:
            self._switcher.changed(profile)
        connector = self._enrolled_connector(profile)
        if connector is not None:
            certificate = connector.certificate(profile.settings)
            if self._profiles.status(profile).state is State.CONNECTED:
                certificate.accepted_by(profile.name)
            else:  # cable out, out of range, or another owner's connection in use: it is tried later (#73)
                certificate.given_to(profile.name)
        return changed

    def _follow_untested(self) -> None:
        """Look at the profiles that got the current certificate without a login (#73).

        The first login that works ends this. A refusal, also of a login that
        NetworkManager started by itself, puts the certificate the profile last
        logged in with back, if it is still valid. Then it goes on as for a
        refusal during the renewal: the next daily run tries the new one again.
        A network that doesn't answer says nothing about the certificate.

        NetworkManager may try a refused login again within milliseconds, and go
        on for ever, such as after a user logged out. So the refusal of the last
        login counts even while the profile is connecting again.
        """
        for enrolled in self._enrolled():
            certificate = enrolled.certificate
            for name in certificate.untested():
                if name not in enrolled.profiles:
                    certificate.forget(name)  # deleted, or now uses another certificate
                    continue
                try:
                    profile = self._profiles.load(name)
                    status = self._profiles.status(profile)
                except PardusConnectorError as error:
                    log.error("can't tell how profile %s does with its new certificate: %s", name, error)
                    continue
                if status.state is State.CONNECTED:
                    log.info("profile %s logged in with the new certificate from %s", name, certificate.source.name)
                    certificate.accepted_by(name)
                elif status.refused:
                    self._put_back(profile, certificate, status.reason)

    def _put_back(self, profile: Profile, certificate: MachineCertificate | UserCertificate, reason: str) -> None:
        """The network refused the new certificate of ``profile`` later: use the one it logged in with before."""
        name, source = profile.name, certificate.source.name
        refusal = AuthenticationFailed(interface=profile.target.name, reason=reason)
        before = certificate.worked_for(name)
        if before is None:
            log.error(
                "the network refused the new certificate from %s for profile %s (%s), and there is no valid "
                "certificate it used before", source, name, reason,
            )  # fmt: skip
            certificate.stuck_with(name, refusal)
            return
        log.warning(
            "the network refused the new certificate from %s for profile %s (%s), so it goes back to the one "
            "it used before", source, name, reason,
        )  # fmt: skip
        if isinstance(certificate, UserCertificate):
            certificate.refused_by(name, refusal)
            self._changed()  # the next look at the logins finds the one from before for them
            return
        connector = self._enrolled_connector(profile)
        assert connector is not None
        try:
            self._profiles.apply(profile, lambda _connector, settings: connector.build_with(settings, before))
        except PardusConnectorError as error:
            # The backend is back at the new certificate (Q39). It stays there: no trying the two in turn.
            log.error("profile %s doesn't log in with the certificate it used before either: %s", name, error)
            certificate.stuck_with(name, error)
            return
        certificate.refused_by(name, refusal)  # the next daily run tries the new one again
        self._switcher.changed(profile)

    # --- logins to the PC (#113, #116) ---------------------------------------------------------------------------------

    def _use_logins(self) -> None:
        """Give the login of whoever is at the screen to their profiles. The switcher then connects with them.

        That is their certificate, if there is one to use, or else the password they just gave.
        """
        person = self._switcher.person()
        with self._logins_lock:
            now = time.monotonic()
            for uid in [uid for uid, (_, until) in self._logins.items() if until <= now]:
                del self._logins[uid]
                log.info("user ID %s didn't get to the screen, so their login is forgotten", uid)
            password, until = self._logins.pop(person.uid, (None, 0.0)) if person is not None else (None, 0.0)
        name = account_name(person.uid) if person is not None else None
        if person is None or name is None:
            return
        for profile in self._switcher.login_profiles(person):
            login = self._users.login(profile, name) or (password if self._profiles.uses_password(profile) else None)
            if login is None:
                continue
            try:
                self._use_login(profile, login)
            except PardusConnectorError as error:
                log.error("profile %s can't use the login of %s: %s", profile.name, name, error)
                if password is not None and isinstance(error, CommandFailed):  # such as while NetworkManager starts
                    with self._logins_lock:
                        self._logins.setdefault(person.uid, (password, until))  # the next event tries again
            except Exception:  # a mistake in a connector, such as one from another package: the other profiles go on
                log.exception("profile %s can't use the login of %s", profile.name, name)

    def _use_login(self, profile: Profile, login: Login) -> None:
        """Store somebody's login in the profile's connection. A connection that works isn't interrupted.

        The same password again changes nothing, so one that was refused isn't
        repeated each time they unlock the screen: that could lock their account.
        Another certificate isn't even stored while the connection works, so
        that a connection always tells which one the network accepted.
        """
        before = self._profiles.stored_login(profile)
        if before is not None and before.person != login.person:
            self._profiles.forget_login(profile)  # also if it is in use: the network must not take one for the other
            before = None
        if before is not None and (before.password, before.client_cert) == (login.password, login.client_cert):
            return
        status = self._profiles.status(profile)
        connected = status.state is State.CONNECTED
        if login.client_cert is not None and connected and not status.refused:
            return
        self._profiles.apply(profile, login=login, connect=False)
        self._switcher.changed(profile)
        self._login_untried.discard(profile.name)
        log.info("profile %s is used with the login of %s", profile.name, login.person)
        if login.client_cert is None:
            if connected:
                self._login_untried.add(profile.name)
            return
        certificate = self._users.current(profile, login)
        if certificate is not None:
            certificate.given_to(profile.name)
        if connected and self._switcher.connects(profile.target, profile.owner):
            log.info("the network refused profile %s, which has another certificate now: trying once more", profile.name)
            self._switcher.connect(profile)

    def _forget_logins(self) -> None:
        """Delete the connections of everybody who has logged out, with their password (Q86), also what a stopped daemon
        or a power cut left. Then see how those who are logged in fare with a new password or certificate."""
        for profile in self._switcher.all():
            try:
                login = self._profiles.stored_login(profile)
                if login is None:
                    self._login_untried.discard(profile.name)
                elif not self._switcher.is_logged_in(login.person):
                    self._profiles.forget_login(profile)
                    self._login_untried.discard(profile.name)
                    log.info("%s has logged out, so profile %s isn't used with their login any more", login.person, profile.name)
                elif profile.name in self._login_untried:
                    self._try_login_again(profile)
                elif login.client_cert is not None:
                    self._follow_certificate(profile, login)
            except PardusConnectorError as error:
                log.error("can't look after the login in profile %s: %s", profile.name, error)

    def _try_login_again(self, profile: Profile) -> None:
        """If the switch asked a connected person again and refused the old password, connect once with the new one.

        As with the computer account, wpa_supplicant keeps the old one until the next connection (#108).
        """
        status = self._profiles.status(profile)
        if status.state is State.CONNECTED and not status.refused:
            return
        self._login_untried.discard(profile.name)
        if status.state is State.CONNECTED and self._switcher.connects(profile.target, profile.owner):
            log.info("the network refused profile %s, whose password changed: trying once more", profile.name)
            self._switcher.connect(profile)

    def _follow_certificate(self, profile: Profile, login: Login) -> None:
        """See whether the network takes a person's new certificate, as ``_follow_untested`` does for the machine's (#73)."""
        certificate = self._users.current(profile, login)
        if certificate is None or not certificate.is_unproven_for(profile.name):
            return
        status = self._profiles.status(profile)
        if status.state is State.CONNECTED:
            log.info("%s logged in to profile %s with their certificate from %s", login.person, profile.name, certificate.source.name)  # fmt: skip
            certificate.accepted_by(profile.name)
        elif status.refused and profile.name in certificate.untested():
            self._put_back(profile, certificate, status.reason)

    # --- the computer account (#108) ---------------------------------------------------------------------------------

    def _with_computer_account(self) -> list[Profile]:
        """The machine profiles that log in with the computer account."""
        found = []
        for profile in self._profiles.all():
            cls = self._profiles.connectors.get(profile.connector)
            if cls is not None and issubclass(cls, DirectoryService) and cls().uses_computer_account(profile.settings):
                found.append(profile)
        return found

    def _follow_password(self) -> None:
        """Give the profiles that use the computer account its password when that has changed (Q82).

        The first look after the daemon started counts as a change. Samba's
        database is only read when something about it is new. Where a
        connection was in use, wpa_supplicant keeps the old password until
        the next connection. So if the switch asks again and refuses it, the
        profile is connected with once more, now with the new one.
        """
        profiles = self._with_computer_account()
        self._password_untried.keep(profile.name for profile in profiles)
        if not profiles:
            self._password_state = None
            return
        state = machine_password.state()  # before reading, so that a change meanwhile counts as another
        if state != self._password_state:
            self._password_state = state
            for profile in profiles:
                try:
                    self._profiles.status(profile)
                except PardusConnectorError as error:  # NetworkManager starts after the daemon at boot
                    log.info("the password of profile %s is looked at later: %s", profile.name, error)
                    self._password_state = None
                    continue
                try:
                    self._update_password(profile)
                except PardusConnectorError as error:
                    log.error("could not update the password of profile %s: %s", profile.name, error)
        for profile in profiles:
            if profile.name in self._password_untried:
                self._try_password_again(profile)

    def _update_password(self, profile: Profile) -> bool:
        """Store the computer account's password, if it is another one. Return whether it was.

        A connection that works isn't interrupted. Otherwise it is connected
        with, and if that fails, the password from before is back (Q39).
        """
        connected = self._profiles.status(profile).state is State.CONNECTED
        try:
            changed = self._profiles.apply(profile, connect=not connected)
        except backends_utils.LOGIN_ERRORS:
            self._password_untried.add(profile.name)
            raise
        if changed:
            log.info("profile %s got the computer account's new password", profile.name)
            if self._profiles.status(profile).state is not State.CONNECTED or connected:
                self._password_untried.add(profile.name)
        return changed

    def _try_password_again(self, profile: Profile) -> None:
        """If the network refused the profile since it got a new password, read it again and log in once more."""
        try:
            status = self._profiles.status(profile)
            if not status.refused:
                return
            if not self._switcher.connects(profile.target, profile.owner):
                return  # a person's connection is in use
            self._password_untried.discard(profile.name)
            log.info("the network refused profile %s, whose password changed: trying once more", profile.name)
            if not self._profiles.apply(profile):  # it has the right password, but NetworkManager has given up
                self._switcher.connect(profile)
        except PardusConnectorError as error:
            log.error("profile %s doesn't log in with the computer account's password: %s", profile.name, error)

    def _stored(self, name: str) -> tuple[Profile | None, bool]:
        """The stored profile, or ``None`` if its file doesn't say whose it is, and whether there is one at all."""
        try:
            return self._profiles.inspect(name)[0], True
        except ProfileNotFound:
            return None, False

    def _over_limit(self, caller: Caller, profile: Profile, stored: Profile | None) -> list[Problem]:
        """A problem if a named user would get a second cable or a second Wi-Fi profile (Q60).

        It goes by who the profile is for, whoever asks: an administrator can't
        give anyone a second one either (Q62, Q63). ``stored`` is the profile
        being replaced. Only what is added counts: a user who already has
        several keeps them, and each of them can still be changed.
        """
        kind = profile.target.kind
        if stored is not None and stored.target.kind is kind and same_user(stored, profile):
            return []
        for name in self._profiles.names():
            other, _ = self._stored(name)
            if other is None or other.target.kind is not kind or not same_user(other, profile):
                continue
            wired = kind is TargetKind.WIRED
            if self._access.is_own(caller, profile):
                if wired:
                    message = N_("you can have only one cable profile, and you already have {other}")
                else:
                    message = N_("you can have only one Wi-Fi profile, and you already have {other}")
                return [Problem("target", message, {"other": name})]
            if wired:
                message = N_("user {user} can have only one cable profile, and already has {other}")
            else:
                message = N_("user {user} can have only one Wi-Fi profile, and already has {other}")
            return [Problem("target", message, {"user": profile.user, "other": name})]
        return []

    # --- files (Q42) ------------------------------------------------------------------------------------

    @contextmanager
    def _received(self, profile: Profile, files: Files) -> Iterator[tuple[Profile, list[Problem]]]:
        """The profile with the client's files in place, and the problems with those files.

        They are copied into a directory only root can read, which is deleted
        afterwards. ``Profiles`` checks them there and makes its own copies.
        """
        fields = self._file_fields(profile)
        settings, problems = dict(profile.settings), []
        Path(root_utils.RUNTIME_DIR).mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root_utils.RUNTIME_DIR, prefix=utils.RECEIVED_FILES) as directory:
            for name, file in files.items():
                settings.pop(name, None)
                if name not in fields:
                    problems.append(Problem(name, N_("doesn't take a file")))
                    continue
                try:
                    data = _read(file.fd)
                except ValueError:
                    problems.append(Problem(name, N_("must be a regular file")))
                except OverflowError:
                    problems.append(Problem(name, N_("must be at most {max} KiB"), {"max": utils.FILE_MAX // 1024}))
                except OSError:
                    problems.append(Problem(name, N_("must be a readable file")))
                else:
                    path = Path(directory, name).with_suffix(root_utils.Fixer.to_suffix(file.name))
                    path.write_bytes(data)
                    settings[name] = str(path)
            yield dataclasses.replace(profile, settings=settings), problems

    def _problems(
        self, profile: Profile, problems: list[Problem], stored: Profile | None, files: Files
    ) -> tuple[Profile, list[Problem]]:
        """The profile without the paths it may not have, and everything wrong with it.

        The daemon runs as root, so it never opens a path that a client names:
        the answer alone could tell what is in a file. The only paths it takes
        are those already in the same setting of the stored profile, which are
        pardus-connector's own copies.

        What an administrator locked counts here and not when a stored profile
        is applied, so a lock never takes a PC off the network (#128). It comes
        last, so that it never hides another problem with the same setting.
        """
        settings, problems = dict(profile.settings), list(problems)
        for name in sorted(self._file_fields(profile) - set(files)):
            path = settings.get(name)
            if Connector.is_missing(path) or (stored is not None and path == stored.settings.get(name)):
                continue
            log.warning("refused a path instead of an open file for %s", name)
            problems.append(Problem(name, N_("must be a readable file")))
            del settings[name]
        profile = dataclasses.replace(profile, settings=settings)
        connector = self._profiles.connectors.get(profile.connector)
        locks = self._presets.problems(connector, profile.target.kind, settings) if connector is not None else []
        return profile, one_per_field([*problems, *self._profiles.check(profile), *locks])

    def _file_fields(self, profile: Profile) -> set[str]:
        connector = self._profiles.connectors.get(profile.connector)
        return {field.name for field in connector.fields if field.kind is FieldKind.FILE} if connector else set()


# --- helpers ---------------------------------------------------------------------------------------


def _with_system_name(profile: Profile) -> Profile:
    """The profile with its account's name as the system gives it, so that one person has one name.

    An account the system doesn't know keeps the name it was given, as when
    the domain can't be reached.
    """
    uid = user_id(profile.user) if profile.user is not None else None
    name = account_name(uid) if uid is not None else None
    return dataclasses.replace(profile, user=name) if name is not None else profile


def _describe(enrolled: Enrolled) -> CertificateInfo:
    certificate = enrolled.certificate
    validity, attempt, pending = certificate.validity(), certificate.attempt(), None
    if not certificate.is_requesting():
        pending = certificate.store.pending()
    refused = tuple(name for name in certificate.refused() if name in enrolled.profiles)
    untested = tuple(name for name in certificate.untested() if name in enrolled.profiles)
    # The certificate those profiles went back to: the last one they logged in with, or else the one before.
    befores = [certificate.worked_validity(name) or certificate.previous_validity() for name in refused]
    before = min((b for b in befores if b is not None), key=lambda validity: validity.end, default=None)
    return CertificateInfo(
        source=certificate.source.name,
        user=certificate.person,
        profiles=tuple(enrolled.profiles),
        expires=validity.end.isoformat(timespec="seconds") if validity is not None else "",
        renewal=validity.renewal(enrolled.share).isoformat(timespec="seconds") if validity is not None else "",
        expired=validity is not None and not certificate.is_usable(),
        overdue=certificate.is_overdue(enrolled.share),
        attempted=attempt.time if attempt is not None else "",
        problem=attempt.problem if attempt is not None else None,
        requested=pending.requested if pending is not None else "",
        request_id=pending.request_id if pending is not None and pending.waiting else "",
        waiting=pending is not None and pending.waiting,
        refused=refused,
        previous_expires=before.end.isoformat(timespec="seconds") if before is not None else "",
        untested=untested,
    )


def _whom(profile: Profile) -> str:
    if profile.scope is Scope.MACHINE:
        return "the machine"
    return f"user {profile.user!r}" if profile.user is not None else "any user"


def _read(fd: int) -> bytes:
    """What an open file holds, from its start.

    Raises ``ValueError`` for anything but a regular file, ``OverflowError``
    for one larger than ``utils.FILE_MAX``, and ``OSError``.
    """
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise ValueError
    data = b""
    while len(data) <= utils.FILE_MAX:
        part = os.pread(fd, utils.FILE_MAX + 1 - len(data), len(data))
        if not part:
            return data
        data += part
    raise OverflowError
