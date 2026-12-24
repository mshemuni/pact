"""Who may do what (Q51).

Everyone may see the list of profiles and their status. Users may read, change
and delete their own profiles. For every other profile, polkit asks for an
administrator's password. A profile for a named user can be created only by
that user, and an administrator's password doesn't change that (Q69).
"""

import logging
import pwd
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pardus_connector import utils as root_utils
from pardus_connector.connectors.utils import Scope
from pardus_connector.daemon.utils import Right
from pardus_connector.errors import AccessDenied, OnlyTheirOwn
from pardus_connector.profiles import Profile

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Caller:
    """Who sent a request.

    ``uid`` and ``bus_name`` come from the bus, never from the message, so a
    client can't claim to be someone else. ``interactive`` tells whether
    polkit may ask for a password: a script may not want that.
    """

    uid: int
    bus_name: str = ""
    interactive: bool = True

    def __str__(self) -> str:
        return f"{account_name(self.uid) or '?'} (user ID {self.uid})"


Authorize = Callable[[Caller, Right], bool]


def account_name(uid: int) -> str | None:
    """The name the system gives for a user ID, or ``None`` if it has none."""
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


def user_id(name: str) -> int | None:
    """An account's user ID. ``alice`` and ``alice@corp.example`` can have the same one."""
    try:
        return pwd.getpwnam(name).pw_uid
    except (KeyError, ValueError):  # ValueError: a name with a null byte
        return None


def is_account(name: str, uid: int) -> bool:
    """Whether an account's name is that of a user ID. It also works for the name the system gives while the domain can't be reached."""
    return name == account_name(uid) or user_id(name) == uid


def is_local(name: str) -> bool:
    """Whether an account is this PC's own, not one from a directory. ``True`` if that can't be told."""
    try:
        lines = Path(root_utils.LOCAL_ACCOUNTS).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as error:
        log.error("can't read %s: %s", root_utils.LOCAL_ACCOUNTS, error)
        return True
    return any(line.partition(":")[0] == name for line in lines)


def same_user(profile: Profile, other: Profile) -> bool:
    """Whether both profiles are for the same named user. Machine and any-user profiles are for nobody in particular.

    One person's names have one user ID. Accounts the system doesn't know, such
    as when the domain can't be reached, are compared by name.
    """
    if profile.scope is not Scope.USER or other.scope is not Scope.USER or profile.user is None or other.user is None:
        return False
    if profile.user == other.user:
        return True
    uid = user_id(profile.user)
    return uid is not None and uid == user_id(other.user)


class Access:
    """Decides what a caller may do. ``authorize`` asks polkit; tests pass a fake."""

    def __init__(self, authorize: Authorize) -> None:
        self._authorize = authorize

    @staticmethod
    def is_own(caller: Caller, profile: Profile | None) -> bool:
        """Whether a profile is the caller's own: it is for an account with the caller's user ID."""
        if profile is None or profile.scope is not Scope.USER or profile.user is None:
            return False
        return user_id(profile.user) == caller.uid

    @classmethod
    def right(cls, caller: Caller, *profiles: Profile | None) -> Right:
        """What changing all of these profiles needs. ``None`` is a profile whose file can't be read."""
        return Right.OWN if all(cls.is_own(caller, profile) for profile in profiles) else Right.ALL

    def require(self, caller: Caller, right: Right) -> None:
        """Ask polkit, which may ask for a password. Raises ``AccessDenied``."""
        if not self._authorize(caller, right):
            log.warning("refused %s: %s", caller, right.value)
            raise AccessDenied

    @classmethod
    def require_creator(cls, caller: Caller, profile: Profile, stored: Profile | None) -> None:
        """Only its user may create a profile for a named user, or move one to them (Q69). Raises ``OnlyTheirOwn``.

        ``stored`` is the profile being replaced, ``None`` if there is none or
        its file can't be read. Keeping it for the same user is changing, not
        creating. Machine and any-user profiles are for nobody in particular.
        """
        if profile.scope is not Scope.USER or profile.user is None or cls.is_own(caller, profile):
            return
        if stored is not None and same_user(stored, profile):
            return
        log.warning("refused %s: only %s can create a profile for %s", caller, profile.user, profile.user)
        raise OnlyTheirOwn(user=profile.user)
