"""Root utilities: the base ``Fixer`` and ``Checker`` that every package's ``utils.py`` builds on.

See CONTRIBUTING.md for the convention.
"""

import math
import os
from pathlib import Path

# Where pact backs up a system file before changing it (todo.md 1.10, Q40).
BACKUP_DIR = Path("/var/backups/pact")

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
    Empty for now; methods are added when a feature needs them.
    """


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
    def is_file(value: object) -> bool:
        """``True`` for a path (``str`` or path-like) to an existing regular file."""
        if not isinstance(value, (str, os.PathLike)):
            return False
        try:
            return Path(value).is_file()
        except (OSError, ValueError):
            return False
