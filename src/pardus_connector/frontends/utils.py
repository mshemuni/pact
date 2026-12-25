"""Utilities of the frontends package. See CONTRIBUTING.md for the convention."""

import enum
import unicodedata
from datetime import datetime

from pardus_connector import utils as root_utils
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

# What the GUI and the TUI are called, in the menu too (Q95), in every language.
APP_NAME = "Pardus Connector"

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

# The connector that a form for a new profile opens with, if it is installed: what somebody without an
# administrator's help most probably has is a name and a password.
FIRST_CONNECTOR = "user-password"

# What a new profile is called if its network's name has nothing that a profile's name can have.
UNNAMED = "network"

# Letters that Unicode doesn't take apart into a plain letter and a mark.
PLAIN_LETTERS = str.maketrans({"ı": "i", "ß": "ss", "ø": "o", "Ø": "O", "æ": "ae", "Æ": "AE", "ł": "l", "Ł": "L"})


class Kind(enum.Enum):
    """How somebody answers what a form asks."""

    NOTHING = enum.auto()  # they only read it: an administrator locked it (#128)
    TEXT = enum.auto()
    SECRET = enum.auto()
    SWITCH = enum.auto()  # yes or no
    CHOICE = enum.auto()
    FILE = enum.auto()


class Place(enum.StrEnum):
    """Where in a form something is wrong."""

    NAME = "name"
    NETWORK = "target"
    OWNER = "scope"
    CONNECTOR = "connector"
    SETTING = "setting"  # one of the connector's
    FORM = "form"  # nothing that the form has a place for


class Fixer(_Fixer):
    """Fixers for what a front end shows."""

    @staticmethod
    def to_capital(text: str, language: str) -> str:
        """``text`` with a capital letter at the beginning. In Turkish, that of ``i`` has a dot."""
        first = "İ" if language == "tr" and text.startswith("i") else text[:1].upper()
        return first + text[1:]

    @staticmethod
    def to_profile_name(value: object) -> str:
        """A name for a profile like the text, such as ``Ofis-Agi`` for ``Ofis Ağı``, or ``UNNAMED`` if nothing is left of it."""
        plain = unicodedata.normalize("NFKD", str(value).translate(PLAIN_LETTERS))
        kept = "".join(c for c in plain if not unicodedata.combining(c))
        words = "".join(c if Checker.is_profile_name(f"a{c}") else " " for c in kept).split()
        return "-".join(words).lstrip("._-")[: root_utils.PROFILE_NAME_MAX] or UNNAMED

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
