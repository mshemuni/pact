"""Root utilities: the base ``Fixer`` and ``Checker`` that every package's ``utils.py`` builds on.

See CONTRIBUTING.md for the convention.
"""

import enum
import grp
import math
import os
import pwd
import re
import unicodedata
from datetime import timedelta
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm

# Where pardus-connector backs up a system file before changing it (todo.md 1.10, Q40).
BACKUP_DIR = Path("/var/backups/pardus-connector")

# Profiles (todo.md 2.6): one root-only INI file each (Q43), and pardus-connector's own
# root-only copies of the files they refer to, which NetworkManager uses (Q42).
PROFILE_DIR = Path("/etc/pardus-connector/profiles")
PROFILE_SUFFIX = ".ini"
FILES_DIR = Path("/var/lib/pardus-connector/files")
# Files a user passed to the daemon, until they are checked and copied. In memory, so a
# refused private key never reaches the disk.
RUNTIME_DIR = Path("/run/pardus-connector")
# A file for each user who is to get a certificate, named after their user ID (#116). When the daemon changes it, the
# user's own systemd starts the program that asks the CA (system/pardus-connector-user.path and .service).
USER_TASKS_DIR = Path("/run/pardus-connector-users")
PROFILE_NAME_MAX = 64
# A named user reads the public certificates of their own profile's copies, such as its CA certificate,
# because NetworkManager versions with the fix for CVE-2025-9615 read them as that user (#90). Each
# such copy, and the profile's directory of copies, gets an ACL entry for the user with `setfacl`, from
# the package `acl`; the directories above can be passed by anyone, but not listed. Private keys stay
# readable only by root (Q59).
SETFACL = "setfacl"
SHARED_DIR_MODE = 0o711
ACL_FILE = "u::rw-,g::---,o::---,u:{uid}:r--,m::r--"
ACL_DIRECTORY = "u::rwx,g::---,o::---,u:{uid}:--x,m::--x"
ACL_XATTR = "system.posix_acl_access"
# Certificates that pardus-connector requested itself, and their keys (pardus_connector/certificate_store.py).
CERTIFICATES_DIR = Path("/var/lib/pardus-connector/certificates")
# Passwords for servers that issue certificates, each in a file that only root can read (pardus_connector/passwords.py).
PASSWORDS_DIR = Path("/var/lib/pardus-connector/passwords")
PASSWORD_SUFFIX = ".json"

# Logging in to the network with the login to the PC (#113): the connector that does it, and how the file of a profile
# says that its connector does, for those from other packages (#122).
DOMAIN_LOGIN = "domain-login"
LOGIN_KEY = "uses_login"
# The PAM hook that passes the password on (pardus_connector/login_hook.py), in system/pardus-connector.pam-config.
# Which kinds of PAM call it answers, from which services: the login screen and its unlock (Q89).
LOGIN_HOOK_TYPES = ("auth", "password")
LOGIN_SERVICES = ("gdm-password", "lightdm")
# Seconds it waits for the daemon, and after which it is ended whatever it does: a login never waits longer.
LOGIN_HOOK_ANSWER = 3
LOGIN_HOOK_TIMEOUT = 5
# The accounts of this PC itself. Their passwords are never used for the network.
LOCAL_ACCOUNTS = Path("/etc/passwd")

# The groups whose members Debian's polkit rules count as administrators, besides root.
ADMIN_GROUPS = ("sudo",)

# pardus-connector's system-wide settings (pardus_connector/settings.py). Cable connections are named
# <prefix>-<interface> (Q50, Q52); this is the prefix when none is set.
SETTINGS_FILE = Path("/etc/pardus-connector/pardus-connector.ini")
CABLE_PREFIX = "pardus-connector"
CABLE_PREFIX_MAX = 32
# A user's own settings file, in $XDG_CONFIG_HOME or else ~/.config. Only the language counts there (Q76).
USER_CONFIG_VARIABLE = "XDG_CONFIG_HOME"
USER_CONFIG_DIR = ".config"
USER_SETTINGS_FILE = Path("pardus-connector/pardus-connector.ini")

# The characters allowed in profile names and the cable prefix.
_NAME_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")

# pardus-connector was called pact until 0.2.0 (#100). Where it kept its files, the settings file's name and the
# gettext domain it had then, for upgrading (pardus_connector/upgrade.py).
OLD_CONFIG_DIR = Path("/etc/pact")
OLD_STATE_DIR = Path("/var/lib/pact")
OLD_RUNTIME_DIR = Path("/run/pact")
OLD_BACKUP_DIR = Path("/var/backups/pact")
OLD_SETTINGS_NAME = "pact.ini"
OLD_TEXT_DOMAIN = "pact"

# Translations (todo.md 3.5). pardus-connector's own gettext domain, the languages it speaks,
# where the compiled catalogs are installed, and the variables that give the locale.
TEXT_DOMAIN = "pardus-connector"
REASON_DOMAINS = (TEXT_DOMAIN, "NetworkManager")  # where the reasons for a failed login are looked up, one by one
LANGUAGES = ("en", "tr")
DEFAULT_LANGUAGE = "en"
AUTO_LANGUAGE = "auto"  # the setting that means the locale's language, then English
LOCALE_DIR = Path("/usr/share/locale")
LOCALE_VARIABLES = ("LC_ALL", "LC_MESSAGES", "LANG")

# D-Bus's interface for reading an object's properties.
DBUS_PROPERTIES = "org.freedesktop.DBus.Properties"

# A profile's INI file (pardus_connector/profiles.py): its sections, the keys of its [profile] section, and the
# field that problems with the file itself are reported on.
PROFILE_SECTION = "profile"
SETTINGS_SECTION = "settings"
PROFILE_KEYS = ("wired", "wifi", "scope", "user", "connector", LOGIN_KEY)
PROFILE_FILE_FIELD = "file"

# SETTINGS_FILE's sections and keys (pardus_connector/settings.py).
CONNECTIONS_SECTION = "connections"
CABLE_PREFIX_KEY = "cable_prefix"
GENERAL_SECTION = "general"
LANGUAGE_KEY = "language"
# [defaults], [defaults wired], [defaults wifi] and [defaults <connector>] have the names of connectors' settings (#128).
DEFAULTS_SECTION = "defaults"
LOCKED_SECTION = "locked"
LOCKED_KEY = "settings"
KNOWN_SETTINGS = {
    GENERAL_SECTION: {LANGUAGE_KEY},
    CONNECTIONS_SECTION: {CABLE_PREFIX_KEY},
    LOCKED_SECTION: {LOCKED_KEY},
}

# The names in a certificate store (pardus_connector/certificate_store.py): a request's directory starts with
# STORE_PREFIX and holds STORE_KEY, STORE_CERTIFICATE and STORE_RECORD, which has some of STORE_RECORD_FIELDS.
STORE_PREFIX = "cert-"
STORE_CURRENT = "current"
STORE_PREVIOUS = "previous"
STORE_PENDING = "pending"
STORE_REJECTED = "rejected"
STORE_LOCK = "lock"
STORE_TRASH = ".deleted"  # next to the stores: those that are being deleted
STORE_KEY = "key.pem"
STORE_CERTIFICATE = "certificate.pem"
STORE_RECORD = "record.json"
STORE_REQUEST = "request.der"  # what was sent to the CA, only while it has to be sent again
STORE_RECORD_FIELDS = ("source", "requested", "serial", "reason", "request_id", "dns_name", "user_name", "waiting_since")

# The machine's password (pardus_connector/machine_password.py). Samba's database, with the entries for a domain's
# password and for when it was last changed, each followed by / and the domain's short name in capitals.
SAMBA_SECRETS = Path("/var/lib/samba/private/secrets.tdb")
SECRETS_PASSWORD = "SECRETS/MACHINE_PASSWORD"
SECRETS_CHANGED = "SECRETS/MACHINE_LAST_CHANGE_TIME"
# SSSD's settings, and the option that makes it update Samba's copy when it changes the machine's password.
SSSD_CONFIG = Path("/etc/sssd/sssd.conf")
SSSD_UPDATE_SAMBA = "ad_update_samba_machine_account_password"
# How long after the keytab Samba's copy of the same password may be written.
PASSWORD_COPY_DELAY = timedelta(minutes=5)
# `pardus-connector fix samba-password` (pardus_connector/samba_password.py, #109). The daemon can't write the system
# files, so it starts this one-time service (Q84), which leaves its answer in RUNTIME_DIR.
SAMBA_PASSWORD_UNIT = "pardus-connector-samba-password.service"
SAMBA_PASSWORD_ANSWER = "samba-password.json"
# Seconds the daemon waits for the service, and the service for a tool. adcli has no limit of its own, and must not
# be stopped between changing the password and writing the keytab.
SAMBA_PASSWORD_TIMEOUT = 600
SAMBA_TOOL_TIMEOUT = 300
# Samba's settings. Its `net` writes the password only on a member of the domain, so these have to be right.
SAMBA_CONFIG = Path("/etc/samba/smb.conf")
SAMBA_GLOBAL_SECTION = "global"
SAMBA_MEMBER_ROLES = ("member server", "auto")  # auto: what `security` says
SAMBA_CONTROLLER_ROLE = "domain controller"  # how the names of the other roles that aren't for a member end
# The tools it needs, with their packages.
SAMBA_PASSWORD_TOOLS = {
    "adcli": "adcli",
    "net": "samba-common-bin",
    "testparm": "samba-common-bin",
    "sssctl": "sssd-tools",
    "klist": "krb5-user",
    "kinit": "krb5-user",
}
# Where a domain's controllers are in DNS, and the ports that must answer: Kerberos, LDAP and changing passwords.
CONTROLLER_SERVICE = "dc._msdcs.{domain}"
CONTROLLER_PORTS = (88, 389, 464)
LDAP_PORTS = (389,)
CONTROLLER_TIMEOUT = 3
# The machine's own ticket from one controller only: another may not know the new password yet. SSSD's plugin
# for finding controllers would overrule the file.
KRB5_ONE_CONTROLLER = "[realms]\n{realm} = {{\n  kdc = {host}\n  }}\n"
KRB5_CONFIG = "/etc/krb5.conf"
# An entry that `net` only needs to be there: it takes the new password only where there was one. Its time is one
# second after 1970, not zero, which `net` takes for no entry: if it stays, the copy counts as outdated.
SECRETS_SID = "SECRETS/SID"
PLACEHOLDER_PASSWORD = b"placeholder\0"
PLACEHOLDER_CHANGED = (1).to_bytes(4, "little")
PLACEHOLDER_SID = "S-1-5-21-1-2-3"
# "   3 12/24/26 10:42:30 PC1$@EXAMPLE.ORG (aes256-cts-hmac-sha1-96)  (0x0123...)", in what klist prints about a
# keytab with -t -e -K, and how it writes the time in the C locale.
KEYTAB_KEY = re.compile(
    r"\s*(?P<version>\d+)\s+(?P<written>\S+ \S+)\s+(?P<principal>\S+)\s+\((?P<kind>\S+)\)\s+\(0x(?P<key>[0-9a-f]+)\)\s*"
)
KLIST_TIME = "%m/%d/%y %H:%M:%S"
# The kinds of key that are compared, with Kerberos's numbers for them (RFC 3962).
AES_KINDS = {"aes256-cts-hmac-sha1-96": 18, "aes128-cts-hmac-sha1-96": 17}

# A PKCS#12 file is a DER SEQUENCE whose content starts with the PKCS#7 "data" type
# (OID 1.2.840.113549.1.7.1). Used only to tell "wrong password" from "not PKCS#12".
PKCS7_DATA_OID = bytes.fromhex("06092a864886f70d010701")

# How much a PC's clock may be behind the CA's. Some CAs issue certificates that are valid from that very second on, so
# without this a good one would be refused, and the network's server checks the dates anyway (#120).
CLOCK_BEHIND_MAX = timedelta(days=1)

# A user's principal name (UPN), such as alice@example.org, as Active Directory puts it into a certificate: the type of
# an "other name", which holds an ASN.1 UTF8String, whose tag this is. And the longest one that is taken.
PRINCIPAL_NAME_OID = "1.3.6.1.4.1.311.20.2.3"
UTF8_STRING_TAG = 0x0C
PRINCIPAL_NAME_MAX = 320

# Errors cryptography raises for data it can't read.
UNREADABLE_ERRORS = (ValueError, UnsupportedAlgorithm)


class Part(enum.StrEnum):
    """What a finding about a client certificate is about (pardus_connector/certificates.py)."""

    CERTIFICATE = "certificate"  # the certificate file, or the whole PKCS#12 file
    KEY = "key"  # the separate private key file
    PASSWORD = "password"  # the password of the key or of the PKCS#12 file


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
    def to_account_name(value: object) -> str:
        """An account's name without its domain: ``alice`` for ``alice@example.org`` and for ``EXAMPLE\\alice``."""
        if not isinstance(value, str) or not value:
            raise ValueError(f"not an account's name: {value!r}")
        return value.rpartition("\\")[2].partition("@")[0] or value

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
    def is_principal_name(value: object) -> bool:
        """``True`` for a user's principal name (UPN) in Active Directory, such as ``alice@example.org``.

        It has exactly one ``@``, with something on both sides. A machine's DNS name never has one.
        """
        if not isinstance(value, str) or len(value) > PRINCIPAL_NAME_MAX:
            return False
        if any(c.isspace() or not c.isprintable() for c in value):
            return False
        parts = value.split("@")
        return len(parts) == 2 and all(parts)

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
