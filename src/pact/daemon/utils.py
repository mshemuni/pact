"""Utilities of the daemon package. See CONTRIBUTING.md for the convention."""

from pact.utils import Checker as _Checker
from pact.utils import Fixer as _Fixer

# Where the daemon is on the system bus.
BUS_NAME = "tr.org.pardus.pact"
OBJECT_PATH = "/tr/org/pardus/pact"
INTERFACE = "tr.org.pardus.pact"

# A PactError travels as a D-Bus error with this and the name of its class.
ERROR_PREFIX = "tr.org.pardus.pact.Error."
# What D-Bus calls a request whose contents make no sense.
INVALID_ARGS = "org.freedesktop.DBus.Error.InvalidArgs"

# The polkit actions, in system/tr.org.pardus.pact.policy.
OWN_PROFILES = "tr.org.pardus.pact.own-profiles"
ALL_PROFILES = "tr.org.pardus.pact.all-profiles"

# Seconds to wait for a password to be typed into polkit's prompt.
PROMPT_TIMEOUT = 300

# The largest file a client may pass: certificates and keys are a few KiB.
FILE_MAX = 1024 * 1024

# How many requests one user may have waiting. Root has no limit.
REQUESTS_MAX = 16

# In RUNTIME_DIR: people's logins that failed, and the start of the names of directories with files
# that a client has just sent.
FAILED_LOGINS = "failed-logins.json"
RECEIVED_FILES = "files-"

# Seconds between two looks at who is logged in while the login screen or a locked screen is in
# front: logind doesn't tell when they log out then.
LOCKED_CHECK = 5

# Seconds a stopping daemon waits for the change it is making.
STOP_TIMEOUT = 5

# Seconds a client waits for an answer. The daemon may first wait for a password and for
# other changes, and one change can take minutes: a refused login, then the old settings again.
CALL_TIMEOUT = 900


class Fixer(_Fixer):
    """Daemon-specific fixers. Empty for now."""


class Checker(_Checker):
    """Daemon-specific checkers."""

    @staticmethod
    def is_error_name(value: object) -> bool:
        """``True`` for a class name that can be part of a D-Bus error name."""
        return isinstance(value, str) and value.isascii() and value.isidentifier()
