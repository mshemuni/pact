"""Which connection each network uses: the machine's, or that of the person at the screen (#41).

==============================  ==========================================
Nobody is at the screen         the machine's
Someone with their own profile  theirs
Someone without one             the any-user profile, or else the machine's
The network refuses them        the machine's (Q56)
==============================  ==========================================

A profile that uses the login to the PC (#113) counts only for the person whose
password its connection has, and has no connection before somebody logged in.

What should be in use is worked out again each time something may have changed,
and a connection is only changed if it is the wrong one. So a restart of the
daemon or a missed event corrects itself.
"""

import json
import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from pardus_connector import utils as root_utils
from pardus_connector.backends import Backend, Owner, Target
from pardus_connector.backends import utils as backends_utils
from pardus_connector.backends.utils import State
from pardus_connector.connectors.utils import Scope
from pardus_connector.daemon import utils
from pardus_connector.daemon.access import account_name, is_account, user_id
from pardus_connector.daemon.screen import Person, Screen
from pardus_connector.errors import AuthenticationFailed, PardusConnectorError, ProfileNotFound
from pardus_connector.files import write_file
from pardus_connector.i18n import translate
from pardus_connector.profiles import Profile, Profiles

log = logging.getLogger(__name__)

Announce = Callable[[str, PardusConnectorError, bool], None]


@dataclass(frozen=True)
class _Attempt:
    """A person's login to a network that failed.

    It isn't tried again by itself, as repeating an expired password can lock
    a domain account. The next time they log in, it is another session.
    """

    session: str
    target: Target
    owner: Owner


class _Failures:
    """The attempts that failed, and whether the network refused them or nobody answered.

    They are also kept in a file until the PC restarts. Otherwise a daemon that
    is restarted, or crashes again and again, would repeat them.
    """

    def __init__(self) -> None:
        self._path = Path(root_utils.RUNTIME_DIR) / utils.FAILED_LOGINS
        self._refused: dict[_Attempt, bool] = {}
        try:
            for session, kind, name, user, refused in json.loads(self._path.read_text(encoding="utf-8")):
                self._refused[_Attempt(session, Target(kind, name), Owner.for_user(user))] = bool(refused)
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError) as error:
            log.error("can't read which logins failed before: %s", error)

    def __contains__(self, attempt: _Attempt) -> bool:
        return attempt in self._refused

    def add(self, attempt: _Attempt, refused: bool) -> None:
        self._refused[attempt] = refused
        self._store()

    def forget(self, target: Target, owner: Owner | None = None) -> None:
        """Forget those of ``owner``, or with ``None`` everyone's that nobody answered."""
        gone = [a for a, refused in self._refused.items() if a.target == target and (a.owner == owner if owner else not refused)]  # fmt: skip
        for attempt in gone:
            del self._refused[attempt]
        if gone:
            self._store()

    def _store(self) -> None:
        rows = [[a.session, a.target.kind, a.target.name, a.owner.user, refused] for a, refused in self._refused.items()]
        try:
            write_file(self._path, json.dumps(rows, ensure_ascii=False).encode())
        except OSError as error:
            log.error("can't store which logins failed: %s", error)


class Switcher:
    """Puts the right connection into use on every network.

    Whoever calls it makes sure that no other change is being made (``Service``
    does). ``announce`` tells the front ends that the login of a profile
    failed, and whether the machine's connection is in use instead.
    """

    def __init__(self, profiles: Profiles, backend: Backend, screen: Screen, announce: Announce) -> None:
        self._profiles = profiles
        self._backend = backend
        self._screen = screen
        self._announce = announce
        self._failures = _Failures()

    # --- asking --------------------------------------------------------------------------------

    def connects(self, target: Target, owner: Owner) -> bool:
        """Whether a profile that is being applied should be connected with now, as ``Profiles.connects``.

        The machine's shouldn't while a person's connection is the right one:
        that would take them off the network.
        """
        person = self._screen.person()
        if owner.scope is Scope.USER:
            theirs = _theirs(self._usable(self._stored(target), person), person)
            return theirs is not None and theirs.owner == owner
        wanted = self._wanted(target, self._connections(target), person)
        return wanted is None or wanted.scope is Scope.MACHINE

    def is_at_the_screen(self, uid: int) -> bool:
        person = self._screen.person()
        return person is not None and person.uid == uid

    def person(self) -> Person | None:
        return self._screen.person()

    def is_logged_in(self, account: str, anywhere: bool = False) -> bool:
        """Whether an account is logged in at the PC, also while somebody else is at the screen.

        With ``anywhere``, a login over the network counts too.
        """
        return self._screen.is_logged_in(lambda uid: is_account(account, uid), anywhere)

    def login_profiles(self, person: Person) -> list[Profile]:
        """The profiles that are to be used with this person's login to the PC, on every network (#113)."""
        found = []
        for target in sorted({profile.target for profile in self.all()}, key=str):
            theirs = _theirs(self._stored(target), person)
            if theirs is not None and self._profiles.uses_login(theirs):
                found.append(theirs)
        return found

    # --- acting ------------------------------------------------------------------------------------

    def settle(self) -> float | None:
        """Put the right connection into use on every network. Return when to look again, in seconds, or ``None``.

        Otherwise the next event is soon enough. Only a logout while the login
        screen or a locked screen is in front makes no event.
        """
        person, to_try = self._screen.person(), []
        targets = {profile.target for profile in self.all() if profile.scope is Scope.USER}
        for target in sorted(targets, key=str):
            try:
                theirs = self._settle(target, person)
            except PardusConnectorError as error:
                log.error("%s: can't put the right connection into use: %s", target, error)
            else:
                to_try += [theirs] if theirs is not None else []
        # A person's login can take long to fail, so nobody waits for it to get the machine's connection back.
        for profile in to_try:
            assert person is not None  # nobody else has a profile to try
            try:
                self._try(profile, person)
            except PardusConnectorError as error:
                log.error("%s: can't put the right connection into use: %s", profile.target, error)
            if self._screen.person() != person:
                return 0
        return None if self._screen.in_front else utils.LOCKED_CHECK

    def connect(self, profile: Profile) -> bool:
        """Try a profile now, because someone asked for it. Return ``False`` if its network isn't there.

        Raises the 802.1X error if it fails.
        """
        self.changed(profile)
        try:
            return self._backend.connect(profile.target, profile.owner)
        except PardusConnectorError as error:
            self.failed(profile, error)
            raise

    def changed(self, profile: Profile) -> None:
        """A profile has new settings, or someone asked for it, so it may be tried again."""
        if profile.scope is Scope.USER:
            self._failures.forget(profile.target, profile.owner)

    def failed(self, profile: Profile, error: PardusConnectorError, person: Person | None = None) -> bool:
        """A login failed. Go back from a person's connection to the machine's, and return whether that works.

        ``person`` is who it was tried for, by default whoever is at the screen.
        """
        if profile.scope is Scope.MACHINE:
            return False
        self._say_what_to_do(profile, error)
        if self._state(profile) in backends_utils.IN_USE:  # e.g. with its previous settings (Q39)
            return False
        person = person or self._screen.person()
        if person is not None:
            attempt = _Attempt(person.session, profile.target, profile.owner)
            self._failures.add(attempt, refused=isinstance(error, AuthenticationFailed))
        return self._go_back(profile.target)

    def _say_what_to_do(self, profile: Profile, error: PardusConnectorError) -> None:
        """Log what the user can do about a refusal, such as give a new password (Q68, Q70, #81).

        Only a refusal counts: a network that didn't answer has nothing to do with the password.
        """
        connector = self._profiles.connectors.get(profile.connector)
        if not isinstance(error, AuthenticationFailed) or connector is None or not connector.after_refusal:
            return
        what_to_do = translate(connector.after_refusal, values={"profile": profile.name})  # in English, as logs are
        log.warning("%s: the network refused profile %s. %s", profile.target, profile.name, what_to_do)

    # --- one network --------------------------------------------------------------------------------

    def _settle(self, target: Target, person: Person | None) -> Profile | None:
        """Go back to the machine's connection if it should be in use. Return the person's profile if that should be."""
        connections = self._connections(target)
        in_use = next((p for p, state in connections.values() if state in backends_utils.IN_USE), None)
        here = in_use is not None or self._backend.can_connect(target)
        if not here:
            # Another cable or access point may answer where this one didn't. A refusal stays one.
            self._failures.forget(target)

        if in_use is not None and in_use.scope is Scope.USER:
            state = connections[in_use.owner][1]
            if state is State.CONNECTED:
                self._failures.forget(target, in_use.owner)  # it works after all
            elif _theirs(self._usable({owner: p for owner, (p, _) in connections.items()}, person), person) == in_use:
                return None  # still being tried, by a daemon that was stopped meanwhile. Its end is an event.

        wanted = self._wanted(target, connections, person)
        if in_use is not None and wanted is not None and in_use.owner == wanted.owner:
            return None
        if wanted is None:
            if in_use is not None:
                log.error("%s: there is no machine profile to go back to, so it is disconnected", target)
                self._backend.disconnect(target, in_use.owner)
        elif wanted.scope is Scope.MACHINE:
            if in_use is not None:  # with nothing in use, NetworkManager connects the machine's by itself
                log.info("%s: going back to the machine's connection", target)
                self._go_back(target)
        elif here:
            return wanted
        return None

    def _try(self, profile: Profile, person: Person) -> None:
        # It counts as refused until the result is there, in case the daemon is stopped or crashes meanwhile.
        self._failures.add(_Attempt(person.session, profile.target, profile.owner), refused=True)
        log.info("%s: connecting with profile %s for %s", profile.target, profile.name, _account(person))
        try:
            self._backend.connect(profile.target, profile.owner)
        except PardusConnectorError as error:
            back = self.failed(profile, error, person)
            now = "the machine's connection is in use" if back else "there is no connection"
            log.error("%s: %s could not log in, so %s: %s", profile.target, _account(person), now, error)
            self._announce(profile.name, error, back)
        else:
            self._failures.forget(profile.target, profile.owner)

    def _go_back(self, target: Target) -> bool:
        """Use the machine's connection. Return whether that works. Never raises."""
        machine = self._stored(target).get(Owner.machine())
        if machine is None:
            log.error("%s: there is no machine profile to go back to", target)
            return False
        try:
            return self._state(machine) is State.CONNECTED or self._backend.connect(target, machine.owner)
        except PardusConnectorError as error:
            log.error("%s: the machine's connection failed too: %s", target, error)
            return False

    # --- looking -----------------------------------------------------------------------------------------

    def all(self) -> list[Profile]:
        """The stored profiles, also those whose file has a mistake: they may still have their connection (Q49)."""
        found = []
        for name in self._profiles.names():
            try:
                profile, _ = self._profiles.inspect(name)
            except ProfileNotFound:
                continue  # deleted meanwhile
            if profile is not None:
                found.append(profile)
        return found

    def _stored(self, target: Target) -> dict[Owner, Profile]:
        return {profile.owner: profile for profile in self.all() if profile.target == target}

    def _usable(self, profiles: Mapping[Owner, Profile], person: Person | None) -> dict[Owner, Profile]:
        """The profiles without those that use the login of somebody else than ``person``, or of nobody yet (Q88)."""
        if person is None:
            return dict(profiles)  # none of them is anybody's then
        usable = {}
        for owner, profile in profiles.items():
            if self._profiles.uses_login(profile):
                login = self._profiles.stored_login(profile)
                if login is None or not is_account(login.person, person.uid):
                    continue
            usable[owner] = profile
        return usable

    def _connections(self, target: Target) -> dict[Owner, tuple[Profile, State]]:
        """The network's profiles that have a connection, with its state."""
        states = {owner: (profile, self._state(profile)) for owner, profile in self._stored(target).items()}
        return {owner: found for owner, found in states.items() if found[1] is not State.NOT_CONFIGURED}

    def _state(self, profile: Profile) -> State:
        return self._backend.status(profile.target, profile.owner).state

    def _wanted(
        self, target: Target, connections: Mapping[Owner, tuple[Profile, State]], person: Person | None
    ) -> Profile | None:
        """The profile that should be in use. ``None`` if the machine's should be, but there is none."""
        profiles = {owner: profile for owner, (profile, _) in connections.items()}
        theirs = _theirs(self._usable(profiles, person), person)
        if theirs is not None and person is not None:
            if _Attempt(person.session, target, theirs.owner) not in self._failures:
                return theirs
        return profiles.get(Owner.machine())


class Worker:
    """Runs ``settle`` in a thread of its own each time ``wake`` is called. Calls that come together count as one."""

    def __init__(self, settle: Callable[[], float | None]) -> None:
        self._settle = settle
        self._woken = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._run, name="switching", daemon=True).start()

    def wake(self) -> None:
        self._woken.set()

    def _run(self) -> None:
        pause = None
        while True:
            self._woken.wait(pause)
            self._woken.clear()
            try:
                pause = self._settle()
            except Exception:
                log.exception("switching failed")
                pause = None


def _theirs(profiles: Mapping[Owner, Profile], person: Person | None) -> Profile | None:
    """The person's own profile, or else the one for any user."""
    if person is None:
        return None
    for owner, profile in profiles.items():
        if owner.user is not None and user_id(owner.user) == person.uid:
            return profile
    return profiles.get(Owner.for_user())


def _account(person: Person | None) -> str:
    return (account_name(person.uid) or f"user ID {person.uid}") if person is not None else "nobody"
