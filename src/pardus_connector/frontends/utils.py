"""Utilities of the frontends package. See CONTRIBUTING.md for the convention."""

from datetime import datetime

from pardus_connector.errors import (
    CertificateOutcomeUnknown,
    CertificateRejected,
    CertificateRequestPending,
    CertificateRequestRefused,
    CertificateRequestWaiting,
    CertificateUnreadable,
    CommandFailed,
    DirectoryNotRead,
    DnsHostNameWrong,
    EnrollmentFailed,
    MachineAccountMissing,
    NoControllerAnswers,
)
from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer

# NetworkManager shows every stored password to this group's members (Q54).
NETWORK_GROUP = "netdev"

# After these, Active Directory couldn't be asked for the CA (#124), which can then still be typed in.
LOOKUP_ERRORS = (CommandFailed, DirectoryNotRead, MachineAccountMissing, NoControllerAnswers)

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


class Fixer(_Fixer):
    """Fixers for what a front end shows."""

    @staticmethod
    def to_printable(value: object) -> str:
        """Text that is safe to show on one line: control characters are shown as escapes, such as ``\\x1b``.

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
    """Checkers for the front ends. Empty for now."""
