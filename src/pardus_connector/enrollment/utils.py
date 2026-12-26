"""Utilities of the enrollment package. See CONTRIBUTING.md for the convention."""

import enum
import ipaddress
import re
import sys
from datetime import timedelta
from pathlib import Path

from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer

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

# `pardus-connector fix dns-hostname` (#72): after the change, Active Directory is read this many times, this many
# seconds apart, until it has the new name.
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

# Next to a certificate's store: how its renewal went (pardus_connector/enrollment/requested.py) and, for a user's,
# whose it is (pardus_connector/enrollment/user.py).
RENEWAL_FILE = "renewal.json"
PERSON_FILE = "person"
# A request for a user's certificate that is younger may still get its answer: the exchange with the CA is limited to
# CA_TIMEOUT.
REQUEST_TIME = timedelta(seconds=150)

# What the CA made of a request (MS-WCCE 3.2.1.4.2.1). A refusal is this code or a Windows error code.
CA_DENIED = 2
CA_ISSUED = 3
CA_UNDER_SUBMISSION = 5

# Windows error codes (HRESULT) have the highest bit set.
HRESULT_FAILURE = 0x80000000
# The errors that a call can end with before the CA starts on a request: no access, a wrong CA name, and those
# of the certificate services themselves (0x8009xxxx), such as a template that the CA doesn't have.
NOT_ACCEPTED_ERRORS = {0x80070005, 0x80070057}
CERTIFICATE_SERVICES = 0x8009

# The name of an RPC fault that the CA's RPC service gives instead of passing the call on to the CA.
RPC_ACCESS_DENIED = "rpc_s_access_denied"

# The process that talks to the CA. -I: only what is installed, not PYTHON* variables or the current directory.
ICPR_COMMAND = [sys.executable, "-I", "-m", "pardus_connector.enrollment.icpr"]

# The process that talks to an EST server (#120), and the server's addresses (RFC 7030, 3.2.2): a request for a first
# certificate, one that renews the certificate it is logged in with, and the CA's certificates, which need no login.
EST_COMMAND = [sys.executable, "-I", "-m", "pardus_connector.enrollment.est_client"]
EST_PORT = 443
EST_PATH = "/.well-known/est"
EST_ENROLL = "simpleenroll"
EST_RENEW = "simplereenroll"
EST_CA_CERTIFICATES = "cacerts"
EST_ANSWER_MAX = 1024 * 1024  # bytes
# The ways to log in with a password without sending it, the best first (RFC 7616), and what Python calls them.
DIGEST_ALGORITHMS = {"SHA-256": "sha256", "MD5": "md5"}
# What OpenSSL calls the alerts that a server sends only while it checks who connects to it (RFC 8446, 6.2).
TLS_LOGIN_ALERTS = ("CERTIFICATE", "UNKNOWN_CA", "ACCESS_DENIED", "HANDSHAKE_FAILURE", "DECRYPT_ERROR")
# How much of what a server says is kept, in characters.
REASON_MAX = 500

# What talks to a SCEP server (#121): strongSwan's tool, and its packages in Debian. The second one has what it needs for
# HTTP, and nothing installs it along with the first.
PKI_COMMAND = ["pki"]
PKI_PACKAGE = "strongswan-pki"
PKI_HTTP_PACKAGE = "libstrongswan-extra-plugins"
# Seconds after which it asks once more about a request that waits, and then ends. 0 would mean never.
PKI_POLL = 1
# What it prints (6.0.1), at the start of a line. These say nothing about the request:
PKI_NOISE = ("plugin '", "TPM 2.0 - ", "building CRED_")
PKI_NO_HTTP = re.compile(r"unable to fetch from .*, no capable fetcher found", re.MULTILINE)
PKI_NO_AES = re.compile(r"^AES_CBC encryption algorithm not supported by CA", re.MULTILINE)
PKI_NO_RENEWAL = re.compile(r"^Renewal operation not supported by SCEP server", re.MULTILINE)
# It is about to send the request, unless one of the second kind follows: it couldn't read a file or reach the server.
PKI_SENDING = re.compile(r"^transaction ID: ", re.MULTILINE)
PKI_NOT_SENT = re.compile(
    r"^(could not load |loading .* failed|Renewal operation not supported|libcurl request failed \[(5|6|7|35|60)\])", re.MULTILINE
)
PKI_WAITS = re.compile(r"^\s*(SCEP request pending|maximum poll time reached)", re.MULTILINE)
PKI_REFUSED = re.compile(r"^reply status is not 'SUCCESS'", re.MULTILINE)
PKI_HTTP_STATUS = re.compile(r"^did not receive a valid SCEP response: HTTP (\d+)", re.MULTILINE | re.IGNORECASE)
# The lines that say best what went wrong, the best first.
PKI_REASONS = (
    re.compile(r"^failInfo:\s*(.+)", re.MULTILINE),
    re.compile(r"^(libcurl request failed .+)", re.MULTILINE),
    re.compile(r"^did not receive a valid SCEP response: (HTTP [1-9]\d*)", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^(.+ not supported by .+)", re.MULTILINE),
)
# What a certificate is for that may handle requests in the CA's name: "Certificate Request Agent", as AD CS's SCEP
# service has it, and the standard's own one (RFC 6402, 2.10).
REQUEST_AGENT = ("1.3.6.1.4.1.311.20.2.1", "1.3.6.1.5.5.7.3.28")

# The interface ICertPassage (MS-ICPR), and the port where a server tells on which port an interface is.
ICPR_INTERFACE = ("91ae6020-9e3c-11cf-8d7c-00aa00c091be", "0.0")
ENDPOINT_MAPPER_PORT = 135

# "   3 PC1$@EXAMPLE.ORG", in what klist prints about a keytab.
KEYTAB_ENTRY = re.compile(r"\s*\d+\s+([^\s/@]+\$)@(\S+)\s*")
# Whose tickets a cache holds, in what klist prints about it, and the exit status of `klist -s` without a valid one.
CACHE_OWNER = re.compile(r"Default principal: (.+)@([^\s@]+)\s*")
KLIST_NO_TICKET = 1

# Seconds after which the program in a user's session tells the daemon the CA's answer again, if the daemon can't be
# reached just then, such as while it is updated.
TELL_AGAIN = (1, 4, 10)

# The exit statuses a shell gives for a command that took too long or couldn't be started.
SHELL_TIMED_OUT = 124
SHELL_NOT_STARTED = 127

# Looking up the CAs in Active Directory (pardus_connector/enrollment/authorities.py): where they and their templates
# are (MS-WCCE 2.2.2.11, MS-CRTD), and seconds after which no other domain controller is tried.
ENROLLMENT_SERVICES = "CN=Enrollment Services,CN=Public Key Services,CN=Services,{configuration}"
CERTIFICATE_TEMPLATES = "CN=Certificate Templates,CN=Public Key Services,CN=Services,{configuration}"
LOOKUP_TIMEOUT = 60
# The exit status of ldapsearch when the place to search doesn't exist (RFC 4511: noSuchObject).
LDAP_NO_SUCH_OBJECT = 32
# In a template's flags: it is for computers (MS-CRTD 2.4), and the CA takes the DNS name from the computer account
# (2.28), or a user's principal name from theirs. And the purposes that allow logging in: client authentication, or any.
TEMPLATE_FOR_MACHINES = 0x40
TEMPLATE_DNS_NAME = 0x08000000
TEMPLATE_PRINCIPAL_NAME = 0x02000000
CLIENT_AUTHENTICATION = ("1.3.6.1.5.5.7.3.2", "2.5.29.37.0")

# RFC 4515: the characters with a meaning in an LDAP filter, and how they are escaped.
LDAP_FILTER_ESCAPES = str.maketrans({c: f"\\{ord(c):02x}" for c in "\\*()\0"})

# The path of a web address, with what may be in it as it is (RFC 3986, 3.3).
_WEB_PATH = re.compile(r"(?:/[A-Za-z0-9._~!$&'()*+,;=:@%-]*)*")
# The extra part of an EST server's address: one part of a path, without characters that need escaping (RFC 3986).
_EST_LABEL = re.compile(r"[A-Za-z0-9._~-]{1,128}")
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class Outcome(enum.StrEnum):
    """What a CA made of a request."""

    ISSUED = "issued"
    REFUSED = "refused"
    WAITING = "waiting"  # for a person's approval
    UNCLEAR = "unclear"  # it may have issued a certificate


class Obstacle(enum.StrEnum):
    """Why a machine or a user can't use a certificate template to log in to a network (pardus_connector/enrollment/authorities.py)."""

    NOT_FOR_COMPUTERS = "not-for-computers"
    NOT_FOR_USERS = "not-for-users"
    NO_CLIENT_AUTHENTICATION = "no-client-authentication"
    NO_DNS_NAME = "no-dns-name"  # the CA doesn't put the computer account's DNS name into the certificate
    NO_PRINCIPAL_NAME = "no-principal-name"  # nor the user's
    NEEDS_SIGNATURE = "needs-signature"  # of somebody else, such as an enrollment agent
    UNKNOWN = "unknown"  # the CA offers it, but Active Directory has no such template


class Trouble(enum.StrEnum):
    """Why the program in a user's session couldn't ask the CA for their certificate (pardus_connector/user_enrollment.py)."""

    NO_TICKET = "no-ticket"
    ANOTHERS_TICKET = "anothers-ticket"  # the reason is whose
    NO_PRINCIPAL_NAME = "no-principal-name"  # Active Directory has none for the user
    UNREACHABLE = "unreachable"  # the reason is what went wrong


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
    def is_server(value: object) -> bool:
        """``True`` for a server's host name, with a port if needed: ``est.example.org`` or ``est.example.org:8443``."""
        if not isinstance(value, str):
            return False
        host, colon, port = value.partition(":")
        if colon and not (port.isascii() and port.isdigit() and 0 < int(port) < 65536):
            return False
        return Checker.is_host_name(host)

    @staticmethod
    def is_est_label(value: object) -> bool:
        """``True`` for the extra part of an EST server's address, such as ``machines``. The operations' names can't be one."""
        if not isinstance(value, str) or value in (".", "..", EST_ENROLL, EST_RENEW, EST_CA_CERTIFICATES):
            return False
        return _EST_LABEL.fullmatch(value) is not None

    @staticmethod
    def is_user_of_server(value: object) -> bool:
        """``True`` for a name to log in to an EST server with: one line without a colon, which ends the name there."""
        return Checker.is_ca_text(value) and ":" not in str(value)

    @staticmethod
    def is_web_address(value: object) -> bool:
        """``True`` for the address of a SCEP server, such as ``http://ca.example.org/scep``: without a name, a query or an anchor."""
        if not isinstance(value, str) or len(value) > 1000:
            return False
        scheme, colon, rest = value.partition("://")
        host, slash, path = rest.partition("/")
        if scheme.lower() not in ("http", "https") or not colon:
            return False
        return Checker.is_server(host) and _WEB_PATH.fullmatch(slash + path) is not None

    @staticmethod
    def is_pki_text(value: object) -> bool:
        """``True`` for a password that strongSwan's ``pki`` can take from a file: it knows no way to write both kinds of quotes."""
        return isinstance(value, str) and value.isprintable() and not ("'" in value and '"' in value)

    @staticmethod
    def is_refusal(status: object) -> bool:
        """``True`` for an HTTP status with which a server says itself that it didn't take a request."""
        return isinstance(status, int) and (300 <= status < 500 or status in (501, 503))

    @staticmethod
    def is_ip_address(value: object) -> bool:
        """``True`` for an IPv4 or IPv6 address as text, such as ``10.0.0.5``."""
        if not isinstance(value, str):
            return False
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
        return True

    @staticmethod
    def is_ca_text(value: object) -> bool:
        """``True`` for a possible name of a CA or a template: one line, at most 256 characters, no space at either end."""
        if not isinstance(value, str) or not 0 < len(value) <= 256:
            return False
        return value.isprintable() and value == value.strip()

    @staticmethod
    def is_key_size(value: object) -> bool:
        """``True`` for a size of RSA key that is made here: ``KEY_SIZE_MIN`` to ``KEY_SIZE_MAX`` bits, in whole bytes."""
        if isinstance(value, bool) or not isinstance(value, int):
            return False
        return KEY_SIZE_MIN <= value <= KEY_SIZE_MAX and value % 8 == 0

    @staticmethod
    def is_renew_at(value: object) -> bool:
        """``True`` for the share of a lifetime after which a certificate is renewed: more than 0 and less than 100."""
        return Checker.is_number(value) and 0 < value < 100  # type: ignore[operator]
