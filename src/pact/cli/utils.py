"""Utilities of the CLI package. See CONTRIBUTING.md for the convention."""

import grp
import os
import pwd
from datetime import datetime

from pact.utils import Checker as _Checker
from pact.utils import Fixer as _Fixer

# Exit codes. Click uses 2 for wrong usage as well.
SUCCESS = 0
FAILURE = 1  # something failed, or `check` found a problem
WRONG_USAGE = 2

# polkit's agent that asks for a password in a terminal, in Debian's package polkitd,
# and how many seconds it may take to start.
AGENT = "pkttyagent"
AGENT_TIMEOUT = 5

# NetworkManager shows every stored password to this group's members (Q54). Debian's
# polkit rules count the members of the others as administrators.
NETWORK_GROUP = "netdev"
ADMIN_GROUPS = ("sudo",)


class Fixer(_Fixer):
    """CLI-specific fixers."""

    @staticmethod
    def to_printable(value: object) -> str:
        """Text that is safe to print on one line: control characters are shown as escapes, such as ``\\x1b``.

        Any user can choose a network name, and an administrator's terminal must not obey what is in it.
        """
        return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in str(value))

    @staticmethod
    def to_local_time(value: object) -> str:
        """A time from the daemon (ISO 8601, in UTC) as the date and time here, such as ``2027-01-20 14:05``."""
        if not isinstance(value, str):
            raise ValueError(f"not a time: {value!r}")
        return f"{datetime.fromisoformat(value).astimezone():%Y-%m-%d %H:%M}"


class Checker(_Checker):
    """CLI-specific checkers."""

    @staticmethod
    def is_administrator(user: object) -> bool:
        """``True`` for ``root`` and the members of ``ADMIN_GROUPS``. ``False`` for an account the system doesn't know."""
        if not isinstance(user, str):
            return False
        try:
            account = pwd.getpwnam(user)
            groups = set(os.getgrouplist(user, account.pw_gid))
        except (KeyError, ValueError, OSError):
            return False
        if account.pw_uid == 0:
            return True
        for name in ADMIN_GROUPS:
            try:
                if grp.getgrnam(name).gr_gid in groups:
                    return True
            except KeyError:
                continue
        return False
