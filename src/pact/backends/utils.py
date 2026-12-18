"""Utilities of the backends package. See CONTRIBUTING.md for the convention."""

from pathlib import Path

from pact.utils import Checker as _Checker
from pact.utils import Fixer as _Fixer

# Every NetworkManager profile pact creates is named "pact-…".
PROFILE_PREFIX = "pact-"

# Seconds wpa_supplicant waits for the switch or access point, as in the pilot.
AUTH_TIMEOUT = 75

# Seconds `nmcli connection up` waits for the connection, as in the pilot's install guide.
UP_WAIT = 100

# pact's profiles win over NetworkManager's automatic ones, as in the pilot.
AUTOCONNECT_PRIORITY = 50

# Profile UUIDs are derived from this machine's ID, so repeated runs find the same profile.
MACHINE_ID_FILE = Path("/etc/machine-id")


class Fixer(_Fixer):
    """Backend-specific fixers. Empty for now."""


class Checker(_Checker):
    """Backend-specific checkers. Empty for now."""
