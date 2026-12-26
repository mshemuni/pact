"""Utilities of the daemon package. See CONTRIBUTING.md for the convention."""

import enum
import logging

from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer

# Where the daemon is on the system bus.
BUS_NAME = "tr.org.pardus.connector"
OBJECT_PATH = "/tr/org/pardus/connector"
INTERFACE = "tr.org.pardus.connector"

# A PardusConnectorError travels as a D-Bus error with this and the name of its class.
ERROR_PREFIX = "tr.org.pardus.connector.Error."
# What D-Bus calls a request whose contents make no sense.
INVALID_ARGS = "org.freedesktop.DBus.Error.InvalidArgs"

# The polkit actions, in system/tr.org.pardus.connector.policy.
OWN_PROFILES = "tr.org.pardus.connector.own-profiles"
ALL_PROFILES = "tr.org.pardus.connector.all-profiles"


class Right(enum.Enum):
    """What a request needs. The value is polkit's action."""

    OWN = OWN_PROFILES
    ALL = ALL_PROFILES


# Seconds to wait for a password to be typed into polkit's prompt.
PROMPT_TIMEOUT = 300

# The largest file a client may pass: certificates and keys are a few KiB.
FILE_MAX = 1024 * 1024

# How many requests one user may have waiting. Root has no limit.
REQUESTS_MAX = 16

# In RUNTIME_DIR: people's logins that failed, the profiles that got a new password of the computer account
# without a login that shows whether it works, and the start of the names of directories with files
# that a client has just sent.
FAILED_LOGINS = "failed-logins.json"
UNTRIED_PASSWORDS = "untried-passwords.json"
RECEIVED_FILES = "files-"

# Seconds between two looks at who is logged in while the login screen or a locked screen is in
# front: logind doesn't tell when they log out then.
LOCKED_CHECK = 5

# Seconds a password from the login screen is kept in memory until the person is at the screen (#113). 9 were seen
# between the two; making somebody's home directory at their first login takes longer.
LOGIN_KEPT = 120

# Seconds after which the program in a user's session is started again when it couldn't ask the CA for their certificate
# (#116), such as because the domain can't be reached: after the first try, the second and so on.
ASK_AGAIN = (3, 10, 30, 120, 600, 1800)
# The first of these tries can come too early after a login: their systemd may not watch the file yet that starts the
# program, or may not have heard where their Kerberos ticket is. So then a missing ticket is nothing to tell people.
EARLY_TRIES = 2
# The most of the CA's answer that is taken from that program: the certificate's bytes, and the characters of the CA's
# number for the request and of the reason.
CERTIFICATE_MAX = 64 * 1024
REQUEST_ID_MAX = 20
REASON_MAX = 1000

# Seconds a stopping daemon waits for the change it is making.
STOP_TIMEOUT = 5

# Seconds a client waits for an answer. The daemon may first wait for a password and for
# other changes, and one change can take minutes: a refused login, then the old settings again.
CALL_TIMEOUT = 900

# Services the daemon asks on the system bus: name, object path and interface.
DBUS = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")
POLKIT = ("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority")

# logind, the systemd login service: its name, its manager's object path and interface, and its sessions' interface.
LOGIND = "org.freedesktop.login1"
LOGIND_MANAGER = ("/org/freedesktop/login1", "org.freedesktop.login1.Manager")
LOGIND_SESSION = "org.freedesktop.login1.Session"
# systemd's time and date service, whose name on the bus is its interface's, and how long to wait for it, in seconds.
TIMEDATE = ("/org/freedesktop/timedate1", "org.freedesktop.timedate1")
TIMEDATE_TIMEOUT = 10

# The PC's own screen and keyboard. Other seats have their own, but not their own network.
SEAT = "seat0"
# Sessions of people. Others are the login screen, screen lockers and background services.
PERSON_CLASSES = {"user", "user-early", "user-light", "user-early-light"}

# The least number of seconds between two signals that something changed (#117). For each, a front end asks for the list
# of profiles, and for that the daemon runs nmcli two or three times for every profile.
CHANGED_PAUSE = 1

# The journal's priorities, from syslog.
JOURNAL_PRIORITIES = {logging.CRITICAL: 2, logging.ERROR: 3, logging.WARNING: 4, logging.INFO: 6, logging.DEBUG: 7}

# The keys of a profile as it travels (pardus_connector/daemon/wire.py).
WIRE_PROFILE_KEYS = {"name", "wired", "wifi", "scope", "user", "connector", "settings"}

# The texts of a certificate's information as it travels, and of what a user's program is to ask the CA
# (pardus_connector/daemon/wire.py).
CERTIFICATE_TEXTS = (
    "source", "user", "expires", "renewal", "expired", "overdue", "wanted", "attempted", "requested", "request_id",
    "waiting", "previous_expires",
)  # fmt: skip
TASK_TEXTS = ("id", "account", "controller", "ca_host", "ca_name", "template", "request_id")

# The daemon's D-Bus interface. A profile is a dictionary: name, wired or wifi, scope, user, connector and settings.
# Files are passed open, by setting, each with its name: an a{s(sh)}.
BUS_XML = f"""
<node>
  <interface name="{INTERFACE}">
    <method name="ListConnectors"><arg name="connectors" type="aa{{sv}}" direction="out"/></method>
    <method name="ListProfiles"><arg name="profiles" type="aa{{sv}}" direction="out"/></method>
    <method name="ListNetworks"><arg name="networks" type="aa{{sv}}" direction="out"/></method>
    <method name="GetDefaults">
      <arg name="connector" type="s" direction="in"/>
      <arg name="network" type="s" direction="in"/>
      <arg name="defaults" type="a{{sv}}" direction="out"/>
    </method>
    <method name="GetStatus">
      <arg name="name" type="s" direction="in"/>
      <arg name="state" type="s" direction="out"/>
      <arg name="reason" type="s" direction="out"/>
      <arg name="refused" type="b" direction="out"/>
    </method>
    <method name="ReadProfile">
      <arg name="name" type="s" direction="in"/>
      <arg name="profile" type="a{{sv}}" direction="out"/>
    </method>
    <method name="CheckProfile">
      <arg name="profile" type="a{{sv}}" direction="in"/>
      <arg name="files" type="a{{s(sh)}}" direction="in"/>
      <arg name="problems" type="aa{{sv}}" direction="out"/>
    </method>
    <method name="SaveProfile">
      <arg name="profile" type="a{{sv}}" direction="in"/>
      <arg name="files" type="a{{s(sh)}}" direction="in"/>
      <arg name="changed" type="b" direction="out"/>
    </method>
    <method name="ApplyProfile">
      <arg name="name" type="s" direction="in"/>
      <arg name="changed" type="b" direction="out"/>
    </method>
    <method name="DeleteProfile">
      <arg name="name" type="s" direction="in"/>
      <arg name="deleted" type="b" direction="out"/>
    </method>
    <method name="Connect">
      <arg name="name" type="s" direction="in"/>
      <arg name="connected" type="b" direction="out"/>
    </method>
    <method name="ListCertificates"><arg name="certificates" type="aa{{sv}}" direction="out"/></method>
    <method name="RenewCertificates">
      <arg name="only_due" type="b" direction="in"/>
      <arg name="renewed" type="b" direction="out"/>
    </method>
    <method name="ClearCertificateRequest">
      <arg name="profile" type="s" direction="in"/>
      <arg name="user" type="s" direction="in"/>
    </method>
    <method name="ListCertificateTasks"><arg name="tasks" type="aa{{sv}}" direction="out"/></method>
    <method name="BeginCertificateRequest">
      <arg name="task" type="s" direction="in"/>
      <arg name="user_name" type="s" direction="in"/>
      <arg name="request" type="ay" direction="out"/>
    </method>
    <method name="EndCertificateRequest">
      <arg name="task" type="s" direction="in"/>
      <arg name="outcome" type="s" direction="in"/>
      <arg name="certificate" type="ay" direction="in"/>
      <arg name="request_id" type="s" direction="in"/>
      <arg name="reason" type="s" direction="in"/>
    </method>
    <method name="GetAuthorities">
      <arg name="controller" type="s" direction="in"/>
      <arg name="directory" type="a{{sv}}" direction="out"/>
    </method>
    <method name="GetPolicies">
      <arg name="controller" type="s" direction="in"/>
      <arg name="report" type="a{{sv}}" direction="out"/>
    </method>
    <method name="GetDnsName"><arg name="name" type="a{{sv}}" direction="out"/></method>
    <method name="FixDnsName"><arg name="changed" type="b" direction="out"/></method>
    <method name="GetSambaPassword"><arg name="copy" type="a{{sv}}" direction="out"/></method>
    <method name="FixSambaPassword"><arg name="changed" type="b" direction="out"/></method>
    <method name="LogIn">
      <arg name="user" type="s" direction="in"/>
      <arg name="password" type="s" direction="in"/>
      <arg name="kept" type="b" direction="out"/>
    </method>
    <signal name="LoginFailed">
      <arg name="profile" type="s"/>
      <arg name="machine_connected" type="b"/>
      <arg name="text" type="s"/>
      <arg name="error" type="a{{sv}}"/>
    </signal>
    <signal name="Changed"/>
  </interface>
</node>
"""


class Fixer(_Fixer):
    """Daemon-specific fixers. Empty for now."""


class Checker(_Checker):
    """Daemon-specific checkers."""

    @staticmethod
    def is_request_id(value: object) -> bool:
        """``True`` for a CA's number for a request: digits only."""
        return isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= REQUEST_ID_MAX

    @staticmethod
    def is_error_name(value: object) -> bool:
        """``True`` for a class name that can be part of a D-Bus error name."""
        return isinstance(value, str) and value.isascii() and value.isidentifier()
