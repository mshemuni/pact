"""What the daemon does for its clients, without D-Bus (todo.md 2.4).

Every method gets the caller first and may run in any thread. Changes run one
at a time. A password prompt never holds up other changes: polkit is asked
before a change waits for its turn, and what it needs is looked at again when
its turn comes.
"""

import dataclasses
import logging
import os
import stat
import shutil
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from pact import utils as root_utils
from pact.backends import Status, TargetKind
from pact.connectors import Connector, FieldKind, Problem, Scope
from pact.daemon import utils
from pact.daemon.access import Access, Caller, Right, account_name, same_user, user_id
from pact.daemon.switching import Switcher
from pact.daemon.wire import ProfileInfo
from pact.errors import (
    AuthenticationFailed,
    AuthenticationTimeout,
    CommandFailed,
    InvalidProfile,
    PactError,
    ProfileNotFound,
)
from pact.i18n import N_
from pact.profiles import Profile, Profiles, one_per_field

log = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class OpenFile:
    """A file the client opened as its own user. ``name`` is used only for its extension."""

    name: str
    fd: int


Files = Mapping[str, OpenFile]  # by setting


class Service:
    """``changed`` is called after every change, because another connection may be the right one now."""

    def __init__(
        self, profiles: Profiles, access: Access, switcher: Switcher, changed: Callable[[], None] = lambda: None
    ) -> None:
        self._profiles = profiles
        self._access = access
        self._switcher = switcher
        self._changed = changed
        self._changing = threading.Lock()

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
            except PactError as error:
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
        """Every problem that would stop ``save``. It uses the stored secrets, so it needs the same rights."""
        profile = _with_system_name(profile)
        stored, exists = self._stored(profile.name)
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

        granted = right()
        self._access.require(caller, granted)
        # Read before it is this change's turn: a file on a slow disk only holds up its own user.
        with self._received(profile, files) as (received, file_problems):

            def save() -> bool:
                stored, _ = self._stored(profile.name)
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
            caller, f"connect with profile {name!r}", right, lambda: self._switcher.connect(self._profiles.load(name))
        )

    # --- for the daemon itself ----------------------------------------------------------------------

    def settle(self) -> float | None:
        """Put the right connection into use on every network, when no change is being made (#41)."""
        with self._changing:
            return self._switcher.settle()

    def clean_up(self) -> None:
        """Delete clients' files that a crashed daemon left behind. Only call it before the first request."""
        for path in Path(root_utils.RUNTIME_DIR).glob(f"{utils.RECEIVED_FILES}*"):
            shutil.rmtree(path, ignore_errors=True)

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
                try:
                    changed = work()
                except PactError as error:
                    log.error("%s: could not %s: %s", caller, what, error)
                    raise
                finally:
                    self._changed()
                log.info("%s: %s: %s", caller, what, "done" if changed else "nothing to change")
                return changed

    def _put_to_use(self, profile: Profile, work: Callable[[], bool]) -> bool:
        """Do ``work``, which applies ``profile``, and tell the switcher how that went."""
        try:
            changed = work()
        except (AuthenticationFailed, AuthenticationTimeout, CommandFailed) as error:
            if self._switcher.connects(profile.target, profile.owner):  # otherwise nobody was using it
                self._switcher.failed(profile, error)
            raise
        if changed:
            self._switcher.changed(profile)
        return changed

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
        pact's own copies.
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
        return profile, one_per_field([*problems, *self._profiles.check(profile)])

    def _file_fields(self, profile: Profile) -> set[str]:
        connector = self._profiles.connectors.get(profile.connector)
        return {field.name for field in connector.fields if field.kind is FieldKind.FILE} if connector else set()


# --- helpers ---------------------------------------------------------------------------------------


def _with_system_name(profile: Profile) -> Profile:
    """The profile with its account's name as the system gives it, so that one person has one name.

    An account the system doesn't know keeps the name it was given: an
    administrator may set a profile up while the domain can't be reached.
    """
    uid = user_id(profile.user) if profile.user is not None else None
    name = account_name(uid) if uid is not None else None
    return dataclasses.replace(profile, user=name) if name is not None else profile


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
