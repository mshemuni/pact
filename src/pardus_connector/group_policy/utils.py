"""Utilities of the group_policy package. See CONTRIBUTING.md for the convention."""

import enum
import re
import sys
from pathlib import Path

from pardus_connector.enrollment.utils import Checker as _Checker
from pardus_connector.enrollment.utils import LDAP_NO_SUCH_OBJECT  # noqa: F401
from pardus_connector.enrollment.utils import Fixer as _Fixer
from pardus_connector.utils import UNREADABLE_ERRORS  # noqa: F401

# Where the policies are in a domain, and a policy's settings for cable and Wi-Fi (MS-GPWL 3.2.5). WIRELESS_OLD has the
# binary form for Windows XP.
POLICIES = "CN=Policies,CN=System,{domain}"
WIRED = ("CN=IEEE8023,CN=Windows,CN=Microsoft,CN=Machine,{policy}", "ms-net-ieee-8023-GroupPolicy", "ms-net-ieee-8023-GP-PolicyData")
WIRELESS = ("CN=IEEE80211,CN=Windows,CN=Microsoft,CN=Machine,{policy}", "ms-net-ieee-80211-GroupPolicy", "ms-net-ieee-80211-GP-PolicyData")
WIRELESS_OLD = ("CN=Wireless,CN=Windows,CN=Microsoft,CN=Machine,{policy}", "msieee80211-Policy", "cn")
# What a policy says it has settings of, in gPCMachineExtensionNames (MS-GPWL 1.9, MS-GPREG 1.9).
WIRED_EXTENSION = "{b587e2b1-4d59-4e7e-aed9-22b9df11d053}"
WIRELESS_EXTENSION = "{0acdd40c-75ac-47ab-baa0-bf6de7e7fe63}"
REGISTRY_EXTENSION = "{35378eac-683f-11d2-a89a-00c04fbbcfa2}"

# Certificates of CAs in the forest, for the fingerprints in the policies, and those that this PC trusts anyway.
PUBLIC_KEY_SERVICES = "CN=Public Key Services,CN=Services,{configuration}"
SITES = "CN=Sites,{configuration}"
SYSTEM_CERTIFICATES = Path("/etc/ssl/certs/ca-certificates.crt")

# ldapsearch: ask for a permission list without the part that only administrators may read (LDAP_SERVER_SD_FLAGS_OID).
WITH_PERMISSIONS = ("-E", "!1.2.840.113556.1.4.801=::MAMCAQQ=")

# In gPLink (MS-GPOL 2.2.2): the links of a place, each with its options. The last one has the highest precedence.
LINK = re.compile(r"\[LDAP://([^;\]]+);(\d+)\]", re.IGNORECASE)
LINK_DISABLED = 1
LINK_ENFORCED = 2
BLOCKS_INHERITANCE = 1  # gPOptions
# A policy's version of the format, and in its flags: its settings for computers are switched off (MS-GPOL 2.2.4). And the
# half of its version number that is for them; the other one is for users.
FUNCTIONALITY_VERSION = 2
COMPUTER_PART_DISABLED = 2
COMPUTER_VERSION = 0xFFFF

# The right "Apply Group Policy" (MS-ADTS 5.1.3.2.1): its bit in an entry of a permission list, and its GUID there. An
# entry without a GUID is for every such right.
CONTROL_ACCESS = 0x100
APPLY_GROUP_POLICY = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"
# The entries that are understood: allowed and denied, for everything or for one right (MS-DTYP 2.4.4.1).
HAS_PERMISSIONS = 0x04  # in a security descriptor's control bits
ALLOWING_ENTRIES = (0x00, 0x05)
DENYING_ENTRIES = (0x01, 0x06)
OTHER_ENTRIES = (0x09, 0x0A, 0x0B, 0x0C)  # with a condition
RIGHT_ENTRIES = (0x05, 0x06, 0x0B, 0x0C)
INHERIT_ONLY = 0x08
HAS_RIGHT = 0x01  # what an entry for one right has: the right's GUID, and that of what inherits it
HAS_HEIR = 0x02
# Groups that every computer account is in, but that Active Directory doesn't list: Everyone and Authenticated Users.
WELL_KNOWN_GROUPS = (bytes.fromhex("010100000000000100000000"), bytes.fromhex("01010000000000050b000000"))

# How a PC asks a domain controller for its site (MS-ADTS 6.3.3), the kind of answer, where its names start, and
# which of them is the PC's site.
SITE_QUESTION = r"(&(DnsDomain={domain})(Host={host})(NtVer=\06\00\00\00))"
SITE_ANSWER = 23
SITE_NAMES_START = 24
SITE_NAME = 7

# A policy's text: characters at most (the schema of Active Directory allows no more), elements, how deep they are in one
# another, and networks.
POLICY_MAX = 4 * 1024 * 1024
ELEMENTS_MAX = 50_000
DEPTH_MAX = 50
NETWORKS_MAX = 256
SHOWN_MAX = 60  # characters of a value that isn't used

# EAP methods by their number (IANA), as people know them. The two that pardus-connector can use, and PEAP's inner one.
EAP_NAMES = {
    13: "EAP-TLS", 18: "EAP-SIM", 21: "EAP-TTLS", 23: "EAP-AKA", 25: "PEAP", 26: "EAP-MSCHAPv2", 43: "EAP-FAST",
    50: "EAP-AKA'", 55: "TEAP",
}  # fmt: skip
EAP_TLS = 13
EAP_PEAP = 25
EAP_MSCHAPV2 = 26
WIFI_SECURITY = ("WPA", "WPA2")

# What of a network's settings is used, or makes no difference here. Anything else is named to the reader.
KNOWN = frozenset({
    "name", "hex", "nonBroadcast", "connectionType", "OneXEnforced", "OneXEnabled", "authentication", "encryption",
    "useOneX", "authMode", "Type", "VendorId", "VendorType", "AuthorId", "CertificateStore", "SimpleCertSelection",
    "SmartCard", "DisableUserPromptForServerValidation", "ServerNames", "TrustedRootCA", "PerformServerValidation",
    "AcceptServerName", "FastReconnect", "PeapExtensions", "EnableIdentityPrivacy", "AnonymousUserName", "ConfigBlob",
    "autoSwitch", "PMKCacheMode", "PMKCacheTTL", "PMKCacheSize", "preAuthMode", "preAuthThrottle",
})  # fmt: skip
# The same, as long as it has this value.
HARMLESS = {
    "connectionMode": "auto", "DifferentUsername": "false", "EnableQuarantineChecks": "false",
    "RequireCryptoBinding": "false", "InnerEapOptional": "false", "UseWinLogonCredentials": "true",
    "FIPSMode": "false", "fallbackGuestAuth": "false", "clearUserData": "false", "enableRandomization": "false",
}  # fmt: skip
# Named as a whole, without what is in it.
WHOLE = frozenset({"singleSignOn", "FilteringInfo"})

# A policy's file for the registry (MS-GPREG 2.2.1), in its directory on the controller's share.
REGISTRY_FILE = r"\Machine\Registry.pol"
SHARE_PATH = re.compile(r"\\\\[^\\]+\\(sysvol)\\([^\\/:*?\"<>|]+(?:\\[^\\/:*?\"<>|]+)*)", re.IGNORECASE)
REGISTRY_HEADER = b"PReg\x01\x00\x00\x00"
REGISTRY_MAX = 8 * 1024 * 1024
DWORD = 4
# In it: whether PCs request certificates by themselves (MS-CAESO 4.4.5.1), and certificates that they are to trust, each
# with its properties, of which this one is the certificate itself.
ENROLLMENT_KEY = r"software\policies\microsoft\cryptography\autoenrollment"
ENROLLMENT_VALUE = "aepolicy"
ENROLLMENT_ENABLED = 0x1
ENROLLMENT_DISABLED = 0x8000
ROOTS_KEY = "software\\policies\\microsoft\\systemcertificates\\root\\certificates\\"
ROOTS_VALUE = "blob"
CERTIFICATE_PROPERTY = 0x20

# The process that reads files from a controller's share. -I: only what is installed, not PYTHON* variables or the
# current directory. And seconds for connecting, and for everything.
FILES_COMMAND = [sys.executable, "-I", "-m", "pardus_connector.group_policy.files"]
CONNECT_TIMEOUT = 10
FILES_TIMEOUT = 40


class Reason(enum.StrEnum):
    """Why a policy isn't meant for this PC, or isn't used."""

    BLOCKED = "blocked"  # an organizational unit takes nothing from above
    OTHER_DOMAIN = "other-domain"
    UNREADABLE = "unreadable"  # this PC may not read it, or it is gone
    DISABLED = "disabled"
    EMPTY = "empty"
    NOT_ALLOWED = "not-allowed"  # limited to a group, or denied
    UNCLEAR = "unclear"  # its permissions can't be understood
    OVERRIDDEN = "overridden"  # another one with the same kind of network counts more


class Fixer(_Fixer):
    """Fixers for Group Policy."""

    @staticmethod
    def to_places(dn: object) -> list[str]:
        """The places an account is in that can have policies, from the nearest one to the domain.

        ``CN=PC1,OU=Lab,DC=example,DC=org`` gives ``OU=Lab,DC=example,DC=org`` and ``DC=example,DC=org``.
        """
        if not isinstance(dn, str):
            raise ValueError(f"not a distinguished name: {dn!r}")
        parts = re.split(r"(?<!\\)(?:\\\\)*,", dn)
        starts = [match.end() for match in re.finditer(r"(?<!\\)(?:\\\\)*,", dn)]
        places = []
        for start, part in zip(starts, parts[1:], strict=True):
            if part.upper().startswith("OU="):
                places.append(dn[start:])
            elif part.upper().startswith("DC="):
                return [*places, dn[start:]]
        raise ValueError(f"not in a domain: {dn!r}")

    @staticmethod
    def to_boolean(value: object) -> bool:
        """A boolean as XML writes it (XML Schema 3.2.2)."""
        text = value.strip() if isinstance(value, str) else ""
        if text not in ("true", "1", "false", "0"):
            raise ValueError(f"neither true nor false: {value!r}")
        return text in ("true", "1")

    @staticmethod
    def to_fingerprint(value: object) -> str:
        """A SHA-1 fingerprint in capitals without spaces, from what a policy has, such as ``0a 1b ...``."""
        text = re.sub(r"[\s:]", "", value).upper() if isinstance(value, str) else ""
        if not re.fullmatch(r"[0-9A-F]{40}", text):
            raise ValueError(f"not a SHA-1 fingerprint: {value!r}")
        return text


class Checker(_Checker):
    """Checkers for Group Policy. Empty for now."""
