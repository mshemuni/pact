"""Utilities of the CLI package. See CONTRIBUTING.md for the convention."""

import grp
import os
import pwd
from datetime import datetime

from pardus_connector.connectors.utils import FieldKind
from pardus_connector.errors import (
    CertificateOutcomeUnknown,
    CertificateRejected,
    CertificateRequestPending,
    CertificateRequestRefused,
    CertificateRequestWaiting,
    CertificateUnreadable,
    DnsHostNameWrong,
    EnrollmentFailed,
    MachineAccountMissing,
)
from pardus_connector.i18n import N_
from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer

# Exit codes. Click uses 2 for wrong usage as well.
SUCCESS = 0
FAILURE = 1  # something failed, or `check` found a problem
WRONG_USAGE = 2

# Click's variable that is set when the shell asks for completions.
COMPLETE_VARIABLE = "_PARDUS_CONNECTOR_COMPLETE"

# polkit's agent that asks for a password in a terminal, in Debian's package polkitd,
# and how many seconds it may take to start.
AGENT = "pkttyagent"
AGENT_TIMEOUT = 5

# NetworkManager shows every stored password to this group's members (Q54). Debian's
# polkit rules count the members of the others as administrators.
NETWORK_GROUP = "netdev"
ADMIN_GROUPS = ("sudo",)

# Click's own texts, for xgettext. Click translates them with gettext's default domain, which run() sets to
# pardus-connector's.
CLICK_TEXTS = (
    N_("Usage:"),
    N_("Options"),
    N_("Commands"),
    N_("Show this message and exit."),
    N_("Error: {message}"),
    N_("Try '{command} {option}' for help."),
    N_("Missing command."),
    N_("Missing argument"),
    N_("No such command {name!r}."),
    N_("No such option: {name}"),
    N_("Option {name!r} does not take a value."),
    N_("Option {name!r} requires an argument."),
    N_("Error: {e.message}"),
)

# A new profile stays stored after these, and after a failed login (backends.utils.LOGIN_ERRORS).
NO_CERTIFICATE_ERRORS = (
    CertificateOutcomeUnknown,
    CertificateRejected,
    CertificateRequestPending,
    CertificateRequestRefused,
    CertificateRequestWaiting,
    CertificateUnreadable,
    DnsHostNameWrong,
    EnrollmentFailed,
    MachineAccountMissing,
)

# Where Click keeps an option's value for a connector's setting: the start of a name that no option of
# pardus-connector's own has. One for a value given, one for a secret to ask for.
GIVEN_PREFIX = "setting "
ASKED_PREFIX = "ask "

# What the help shows as the value of a setting of each kind.
METAVARS = {
    FieldKind.TEXT: N_("TEXT"),
    FieldKind.NUMBER: N_("NUMBER"),
    FieldKind.BOOLEAN: N_("YES|NO"),
    FieldKind.FILE: N_("FILE"),
}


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
