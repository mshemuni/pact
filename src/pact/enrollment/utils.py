"""Utilities of the enrollment package. See CONTRIBUTING.md for the convention."""

import re
from pathlib import Path

from pact.utils import Checker as _Checker
from pact.utils import Fixer as _Fixer

# The keys of the machine's computer account in Active Directory.
KEYTAB = Path("/etc/krb5.keytab")

# RSA key sizes in bits. A larger key takes minutes to make and gains nothing.
KEY_SIZE = 2048
KEY_SIZE_MIN = 2048
KEY_SIZE_MAX = 8192

# Renewal starts once this share of a certificate's lifetime has passed, in percent, unless a profile says
# otherwise (#75).
RENEW_AT = 90
# Days after which a renewal that was due is overdue: the daily run had its chance.
OVERDUE_DAYS = 2

# `pact fix dns-hostname` (#72): adcli changes the machine password only if it is older than this many days, so
# that it never does while correcting the DNS name. A new password would have to be written to the keytab.
ADCLI_PASSWORD_LIFETIME = 36500
# After the change, Active Directory is read this many times, this many seconds apart, until it has the new name.
REREAD_TRIES = 6
REREAD_WAIT = 5

# Seconds a tool such as kinit or ldapsearch may take.
TOOL_TIMEOUT = 25
# Seconds for connecting to the CA, and for the whole exchange with it, which runs in its own process.
CONNECT_TIMEOUT = 15
CA_TIMEOUT = 100

# The longest common name a certificate can have (RFC 5280), and Active Directory's longest computer name.
COMMON_NAME_MAX = 64
COMPUTER_NAME_MAX = 15

_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class Fixer(_Fixer):
    """Enrollment-specific fixers."""

    @staticmethod
    def to_line(value: object) -> str:
        """Text from elsewhere, such as a CA's message, as one line without control characters."""
        if not isinstance(value, str):
            raise ValueError(f"not text: {value!r}")
        return " ".join("".join(c if c.isprintable() else " " for c in value).split())


class Checker(_Checker):
    """Enrollment-specific checkers."""

    @staticmethod
    def is_host_name(value: object) -> bool:
        """``True`` for a DNS host name, such as ``ca1.example.org``."""
        if not isinstance(value, str) or not 0 < len(value) <= 253:
            return False
        return all(_LABEL.fullmatch(label) for label in value.split("."))

    @staticmethod
    def is_ca_text(value: object) -> bool:
        """``True`` for a possible name of a CA or a template: one line, at most 256 characters, no space at either end."""
        if not isinstance(value, str) or not 0 < len(value) <= 256:
            return False
        return value.isprintable() and value == value.strip()

    @staticmethod
    def is_key_size(value: object) -> bool:
        """``True`` for a size of RSA key pact makes: ``KEY_SIZE_MIN`` to ``KEY_SIZE_MAX`` bits, in whole bytes."""
        if isinstance(value, bool) or not isinstance(value, int):
            return False
        return KEY_SIZE_MIN <= value <= KEY_SIZE_MAX and value % 8 == 0

    @staticmethod
    def is_renew_at(value: object) -> bool:
        """``True`` for the share of a lifetime after which a certificate is renewed: more than 0 and less than 100."""
        return Checker.is_number(value) and 0 < value < 100  # type: ignore[operator]
