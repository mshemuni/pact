"""Who may do what (Q51).

Everyone may see the list of profiles and their status. Users may read, change
and delete their own profiles. For every other profile, polkit asks for an
administrator's password.
"""

import enum
import logging
import pwd
from collections.abc import Callable
from dataclasses import dataclass

from pact.connectors import Scope
from pact.daemon import utils
from pact.errors import AccessDenied
from pact.profiles import Profile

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


class Right(enum.Enum):
    """What a request needs. The value is polkit's action."""

    OWN = utils.OWN_PROFILES
    ALL = utils.ALL_PROFILES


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
