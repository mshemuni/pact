"""Root utilities: the base ``Fixer`` and ``Checker`` that every package's ``utils.py`` builds on.

See CONTRIBUTING.md for the convention.
"""

import math
import os
import unicodedata
from pathlib import Path

# Where pact backs up a system file before changing it (todo.md 1.10, Q40).
BACKUP_DIR = Path("/var/backups/pact")

# Profiles (todo.md 2.6): one root-only INI file each (Q43), and pact's own
# root-only copies of the files they refer to, which NetworkManager uses (Q42).
PROFILE_DIR = Path("/etc/pact/profiles")
PROFILE_SUFFIX = ".ini"
FILES_DIR = Path("/var/lib/pact/files")
# Files a user passed to the daemon, until they are checked and copied. In memory, so a
# refused private key never reaches the disk.
RUNTIME_DIR = Path("/run/pact")
PROFILE_NAME_MAX = 64
# Certificates that pact requested itself, and their keys (pact/certificate_store.py).
CERTIFICATES_DIR = Path("/var/lib/pact/certificates")

# pact's system-wide settings (pact/settings.py). Cable connections are named
# <prefix>-<interface> (Q50, Q52); this is the prefix when none is set.
SETTINGS_FILE = Path("/etc/pact/pact.ini")
CABLE_PREFIX = "pact"
CABLE_PREFIX_MAX = 32

# The characters allowed in profile names and the cable prefix.
_NAME_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")

# Translations (todo.md 3.5). pact's own gettext domain, the languages it speaks,
# where the compiled catalogs are installed, and the variables that give the locale.
TEXT_DOMAIN = "pact"
LANGUAGES = ("en", "tr")
DEFAULT_LANGUAGE = "en"
LOCALE_DIR = Path("/usr/share/locale")
LOCALE_VARIABLES = ("LC_ALL", "LC_MESSAGES", "LANG")


class Fixer:
    """Turns a value into the expected form. Static methods only.

    Every method returns the fixed value or raises ``ValueError``; it never
    returns a value it couldn't fix.
    """

    @staticmethod
    def to_boolean(value: object) -> bool:
        """``yes``/``no``, ``true``/``false``, ``on``/``off`` or ``1``/``0`` (any case) as a ``bool``; a ``bool`` as it is."""
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            text = value.strip().lower()
            if text in ("yes", "true", "on", "1"):
                return True
            if text in ("no", "false", "off", "0"):
                return False
        raise ValueError(f"not yes or no: {value!r}")

    @staticmethod
    def to_number(value: object) -> int | float:
        """A number, or text holding one (``"5"``, ``"2.5"``), as an ``int`` or a finite ``float``."""
        if Checker.is_number(value):
            return value  # type: ignore[return-value]
        if isinstance(value, str):
            text = value.strip()
            try:
                return int(text)
            except ValueError:
                pass
            try:
                number = float(text)
            except ValueError:
                pass
            else:
                if math.isfinite(number):
                    return number
        raise ValueError(f"not a number: {value!r}")

    @staticmethod
    def to_suffix(path: str | os.PathLike) -> str:
        """A file's extension in lower case, such as ``.pem`` or ``.p12``. Empty if it isn't a short, plain one."""
        suffix = Path(path).suffix.lower()
        return suffix if 1 < len(suffix) <= 8 and suffix[1:].isascii() and suffix[1:].isalnum() else ""


class Checker:
    """Answers yes/no questions about a value. Static methods only.

    Every method returns a ``bool`` and never raises: wrong input returns ``False``.
    """

    @staticmethod
    def is_text(value: object) -> bool:
        """``True`` for a string."""
        return isinstance(value, str)

    @staticmethod
    def is_number(value: object) -> bool:
        """``True`` for a finite ``int`` or ``float``. ``bool`` is not a number here."""
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        return math.isfinite(value)

    @staticmethod
    def is_boolean(value: object) -> bool:
        """``True`` for ``True`` or ``False``."""
        return isinstance(value, bool)

    @staticmethod
    def is_profile_name(value: object) -> bool:
        """``True`` for a profile name: 1 to ``PROFILE_NAME_MAX`` ASCII letters, digits, ``.``, ``_`` or ``-``, starting with a letter or digit.

        It names the profile's file, so it can't hold a ``/`` or start with ``.``.
        """
        if not isinstance(value, str) or not 0 < len(value) <= PROFILE_NAME_MAX:
            return False
        return value[0].isascii() and value[0].isalnum() and all(c in _NAME_CHARACTERS for c in value)

    @staticmethod
    def is_cable_prefix(value: object) -> bool:
        """``True`` for a cable prefix (Q50): 1 to ``CABLE_PREFIX_MAX`` ASCII letters, digits, ``.``, ``_`` or ``-``."""
        if not isinstance(value, str) or not 0 < len(value) <= CABLE_PREFIX_MAX:
            return False
        return all(c in _NAME_CHARACTERS for c in value)

    @staticmethod
    def is_user_name(value: object) -> bool:
        """``True`` for a plausible local or domain account name, such as ``alice`` or ``alice@example.org``.

        Not empty, at most 256 characters, not ``.`` or ``..``, and no ``:``
        (the ``passwd`` separator), ``,`` (nmcli's: it would make two users of
        one), ``/``, whitespace or control characters.
        """
        if not isinstance(value, str) or not 0 < len(value) <= 256 or value in (".", ".."):
            return False
        return not any(c in ":/," or c.isspace() or not c.isprintable() for c in value)

    @staticmethod
    def is_secret(value: object) -> bool:
        """``True`` for a secret that can be stored: text without control characters or spaces at either end.

        nmcli takes secrets on its standard input, where such characters are lost or do something else (#29).
        """
        if not isinstance(value, str):
            return False
        return value == value.strip() and not any(unicodedata.category(c) == "Cc" for c in value)

    @staticmethod
    def is_file(value: object) -> bool:
        """``True`` for a path (``str`` or path-like) to an existing regular file."""
        if not isinstance(value, (str, os.PathLike)):
            return False
        try:
            return Path(value).is_file()
        except (OSError, ValueError):
            return False
