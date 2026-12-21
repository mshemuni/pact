"""Utilities of the backends package. See CONTRIBUTING.md for the convention."""

from pathlib import Path

from pact.utils import Checker as _Checker
from pact.utils import Fixer as _Fixer

# Seconds wpa_supplicant waits for the switch or access point, as in the pilot.
AUTH_TIMEOUT = 75

# The same for a user's login. pact ends that at the first refusal (Q61), so this is for a network
# that doesn't answer. It is shorter in case the journal can't be read: on cable, wpa_supplicant sends
# a refused password again after 60 seconds, and each try counts towards locking an account. On Wi-Fi
# it does so after 14 (both seen on Pardus 25), too soon for any useful limit.
USER_AUTH_TIMEOUT = 45

# Seconds `nmcli connection up` waits for the connection, as in the pilot's install guide.
UP_WAIT = 100

# What NetworkManager says when a login failed and it has no other secret to try.
NO_SECRETS = "Secrets were required, but not provided"

# Its timer can end a little early: 9.8 of 10 seconds was seen.
TIMER_MARGIN = 2

# pact's profiles win over NetworkManager's automatic ones, as in the pilot.
AUTOCONNECT_PRIORITY = 50

# Profile UUIDs are derived from this machine's ID, so repeated runs find the same profile.
MACHINE_ID_FILE = Path("/etc/machine-id")


class Fixer(_Fixer):
    """Backend-specific fixers. Empty for now."""


class Checker(_Checker):
    """Backend-specific checkers."""

    @staticmethod
    def is_full_timeout(seconds: object, timeout: float) -> bool:
        """``True`` when a login that failed after ``seconds`` ran into the 802.1X ``timeout``."""
        return Checker.is_number(seconds) and seconds >= timeout - TIMER_MARGIN  # type: ignore[operator]
