"""An Active Directory with Group Policy for the tests (#125): entries by their name, and the tools that ask for them."""

import base64
import re
import struct
import uuid

from pardus_connector.enrollment import kerberos
from pardus_connector.errors import CommandFailed

DOMAIN = "DC=example,DC=org"
CONFIGURATION = f"CN=Configuration,{DOMAIN}"
DC = "dc1.example.org"
OU = f"OU=Workstations,{DOMAIN}"
UPPER = f"OU=Ankara,{DOMAIN}"
WIRED = "{B587E2B1-4D59-4e7e-AED9-22B9DF11D053}"
WIRELESS = "{0ACDD40C-75AC-47ab-BAA0-BF6DE7E7FE63}"
REGISTRY = "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"
APPLY = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"
OTHER_RIGHT = "00299570-246d-11d0-a768-00aa006e0529"  # resetting a password
CLIENT = "1.3.6.1.5.5.7.3.2"


# --- permissions (MS-DTYP 2.4) -----------------------------------------------------------------


def sid(*parts, authority=5):
    return bytes([1, len(parts)]) + authority.to_bytes(6, "big") + b"".join(struct.pack("<I", part) for part in parts)


EVERYONE = sid(0, authority=1)
AUTHENTICATED = sid(11)
PC, COMPUTERS, NESTED, OTHERS = (sid(21, 1, 2, 3, number) for number in (1104, 515, 1201, 1202))


def ace(who, *, allow=True, right=APPLY, mask=0x100, flags=0, kind=None):
    """One entry of a permission list. Without ``right``, for every right in ``mask``."""
    body = struct.pack("<I", mask)
    if right:
        body += struct.pack("<I", 1) + uuid.UUID(right).bytes_le
    body += who
    kind = {(True, True): 5, (True, False): 0, (False, True): 6, (False, False): 1}[allow, bool(right)] if kind is None else kind
    return struct.pack("<BBH", kind, flags, 4 + len(body)) + body


def permissions(*aces):
    acl = struct.pack("<BBHHH", 4, 0, 8 + sum(map(len, aces)), len(aces), 0) + b"".join(aces)
    return struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl


# --- the policies' texts (MS-GPWL 2.2) ------------------------------------------------------------

ROOT = "0A1B2C3D4E5F60718293A4B5C6D7E8F901234567"


def spaced(fingerprint):
    return "".join(f"{fingerprint[i : i + 2].lower()} " for i in range(0, len(fingerprint), 2))


def validation(names="radius.example.org", roots=(ROOT,), prompt="false"):
    trusted = "".join(f"<TrustedRootCA>{spaced(root)}</TrustedRootCA>" for root in roots) or "<TrustedRootCA></TrustedRootCA>"
    return (
        f"<ServerValidation><DisableUserPromptForServerValidation>{prompt}</DisableUserPromptForServerValidation>"
        f"<ServerNames>{names}</ServerNames>{trusted}</ServerValidation>"
    )


def tls(server=None, source="<CertificateStore><SimpleCertSelection>true</SimpleCertSelection></CertificateStore>", more=""):
    return (
        '<Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>13</Type>'
        '<EapType xmlns="http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV1">'
        f"<CredentialsSource>{source}</CredentialsSource>{validation() if server is None else server}"
        f"<DifferentUsername>false</DifferentUsername>{more}</EapType></Eap>"
    )


def peap(server=None, inner=26, more=""):
    inside = f"<Eap><Type>{inner}</Type><EapType><UseWinLogonCredentials>true</UseWinLogonCredentials></EapType></Eap>" if inner else ""
    return (
        '<Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>25</Type>'
        '<EapType xmlns="http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1">'
        f"{validation() if server is None else server}<FastReconnect>true</FastReconnect><InnerEapOptional>false</InnerEapOptional>"
        f"{inside}<EnableQuarantineChecks>false</EnableQuarantineChecks><RequireCryptoBinding>false</RequireCryptoBinding>"
        f"{more}</EapType></Eap>"
    )


def one_x(eap, mode="machine", method=None, more=""):
    method = method or re.search(r"<Type>(\d+)", eap)[1]
    config = f'<Config xmlns="http://www.microsoft.com/provisioning/EapHostConfig">{eap}</Config>' if eap else ""
    return (
        '<OneX xmlns="http://www.microsoft.com/networking/OneX/v1">'
        f"{more}{f'<authMode>{mode}</authMode>' if mode else ''}<EAPConfig>"
        '<EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig"><EapMethod>'
        f'<Type xmlns="http://www.microsoft.com/provisioning/EapCommon">{method}</Type>'
        '<VendorId xmlns="http://www.microsoft.com/provisioning/EapCommon">0</VendorId></EapMethod>'
        f"{config}</EapHostConfig></EAPConfig></OneX>"
    )


def lan_profile(login=None, enabled="true"):
    return (
        '<LANProfile xmlns="http://www.microsoft.com/networking/LAN/profile/v1"><MSM><security>'
        f"<OneXEnforced>false</OneXEnforced><OneXEnabled>{enabled}</OneXEnabled>{one_x(tls()) if login is None else login}"
        "</security></MSM></LANProfile>"
    )


def lan(*profiles, name="Kablolu ağ"):
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\r\n<LANPolicy xmlns="http://www.microsoft.com/networking/LAN/policy/v1">'
        f"<name>{name}</name><description>Sample</description><globalFlags><enableAutoConfig>true</enableAutoConfig>"
        f"<enableExplicitCreds>false</enableExplicitCreds></globalFlags><profileList>{''.join(profiles or [lan_profile()])}"
        "</profileList></LANPolicy>"
    )


def wlan_profile(name="Kurum", login=None, ssids="", security="WPA2", one="true", kind="ESS", hidden="false", more=""):
    return (
        f'<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>{name}</name>'
        f"<SSIDConfig>{ssids or f'<SSID><name>{name}</name></SSID>'}<nonBroadcast>{hidden}</nonBroadcast></SSIDConfig>"
        f"<connectionType>{kind}</connectionType><connectionMode>auto</connectionMode>{more}<MSM><security><authEncryption>"
        f"<authentication>{security}</authentication><encryption>AES</encryption><useOneX>{one}</useOneX></authEncryption>"
        f"{one_x(peap()) if login is None else login}</security></MSM></WLANProfile>"
    )


def wlan(*profiles, name="Kablosuz ağlar"):
    return (
        '<WLANPolicy xmlns="http://www.microsoft.com/networking/WLAN/policy/v1">'
        f"<name>{name}</name><description/><globalFlags><enableAutoConfig>true</enableAutoConfig></globalFlags>"
        f"<networkFilter><showDeniedNetwork>true</showDeniedNetwork></networkFilter>"
        f"<profileList>{''.join(profiles or [wlan_profile()])}</profileList></WLANPolicy>"
    )


# --- Registry.pol (MS-GPREG 2.2.1) -------------------------------------------------------------------


def registry(*entries):
    data = b"PReg\x01\0\0\0"
    for key, value, kind, content in entries:
        texts = [f"{each}\0".encode("utf-16-le") for each in (key, value)]
        parts = [*texts, struct.pack("<I", kind), struct.pack("<I", len(content)), content]
        data += "[".encode("utf-16-le") + ";".encode("utf-16-le").join(parts) + "]".encode("utf-16-le")
    return data


def auto_enrollment(flags):
    key = r"Software\Policies\Microsoft\Cryptography\AutoEnrollment"
    return key, "AEPolicy", 4, struct.pack("<I", flags)


def trusted(certificate, before=()):
    """A certificate as Windows stores it, among its other properties."""
    blob = b"".join(struct.pack("<III", number, 1, len(data)) + data for number, data in [*before, (0x20, certificate)])
    return "Software\\Policies\\Microsoft\\SystemCertificates\\Root\\Certificates\\AB12", "Blob", 3, blob


# --- the directory --------------------------------------------------------------------------------


def site_answer(site="Merkez", kind=23):
    """What a domain controller says about a PC (MS-ADTS 6.3.1.9), with names as DNS packs them."""

    def label(*texts):
        return b"".join(bytes([len(text.encode())]) + text.encode() for text in texts)

    forest = label("example", "org") + b"\0"  # at 24
    names = [forest, b"\xc0\x18", label("dc1") + b"\xc0\x18", label("EXAMPLE") + b"\0", label("DC1") + b"\0", b"\0", label("Other-Site") + b"\0"]
    names.append(label(site) + b"\0" if site else b"\0")
    return struct.pack("<HHI", kind, 0, 0x1FD) + bytes(16) + b"".join(names) + struct.pack("<IHH", 5, 0xFFFF, 0xFFFF)


class PolicyDirectory:
    """klist, kinit, kvno and ldapsearch, and the files on the domain controller's share."""

    def __init__(self, place=OU):
        self.computer = f"CN=PC1,{place}"
        self.entries = {
            self.computer: {"sAMAccountName": "PC1$", "objectSid": PC, "tokenGroups": [COMPUTERS, NESTED]},
            DOMAIN: {}, UPPER: {}, OU: {}, f"OU=Lab,{UPPER}": {},
            f"CN=Merkez,CN=Sites,{CONFIGURATION}": {},
        }  # fmt: skip
        self.site = site_answer()
        self.files = {}
        self.fetched = []
        self.failing = {}  # part of a command -> (status, output)
        self.commands = []

    # --- filling it ---

    def policy(self, name, place=OU, *, options=0, aces=None, wired=None, wireless=None, old=None, pol=None, **more):
        """Another policy, linked to ``place`` before those that are there: Windows puts new links first."""
        guid = "{" + str(uuid.uuid5(uuid.NAMESPACE_DNS, name)).upper() + "}"
        dn = f"CN={guid},CN=Policies,CN=System,{DOMAIN}"
        path = f"\\\\example.org\\sysvol\\example.org\\Policies\\{guid}"
        extensions = "".join(
            f"[{each}{{00000000-0000-0000-0000-000000000000}}]"
            for each, value in ((WIRED, wired), (WIRELESS, wireless or old), (REGISTRY, pol)) if value is not None
        )  # fmt: skip
        self.entries[dn] = {
            "cn": guid, "displayName": name, "flags": 0, "versionNumber": 3, "gPCFunctionalityVersion": 2, "gPCFileSysPath": path,
            "gPCMachineExtensionNames": extensions or (), "nTSecurityDescriptor": permissions(*(aces or [ace(AUTHENTICATED)])),
        } | more  # fmt: skip
        for text, branch, kind, attribute in (
            (wired, "IEEE8023", "ms-net-ieee-8023-GroupPolicy", "ms-net-ieee-8023-GP-PolicyData"),
            (wireless, "IEEE80211", "ms-net-ieee-80211-GroupPolicy", "ms-net-ieee-80211-GP-PolicyData"),
            (old, "Wireless", "msieee80211-Policy", "msieee80211-Data"),
        ):
            if text:
                where = f"CN={{1}},CN={branch},CN=Windows,CN=Microsoft,CN=Machine,{dn}"
                self.entries[where] = {"cn": "x", "objectClass": ["top", kind], attribute: text}
        if pol is not None:
            self.files[f"{path}\\Machine\\Registry.pol"] = pol
        self.link(dn, place, options)
        return dn

    def link(self, dn, place, options=0):
        entry = self.entries[place]
        entry["gPLink"] = f"[LDAP://{dn};{options}]" + entry.get("gPLink", "")

    # --- the tools ---

    def __call__(self, command, variables):
        self.commands.append(command)
        for part, (status, output) in self.failing.items():
            if part in " ".join(command):
                raise CommandFailed(command=" ".join(command), status=status, output=output)
        if command[0] == "klist":
            return "KVNO Principal\n   2 PC1$@EXAMPLE.ORG\n"
        if command[0] == "kinit":
            kerberos.Path(command[command.index("-c") + 1]).write_text("ticket")
            return ""
        if command[0] == "kvno":
            return ""
        assert command[0] == "ldapsearch" and "minssf=56" in command
        where = command.index("-b")
        base, condition, attributes = command[where + 1], command[where + 2], command[where + 3 :]
        if not base and "netlogon" in attributes:
            assert condition == r"(&(DnsDomain=example.org)(Host=PC1)(NtVer=\06\00\00\00))"
            return ldif("", {"netlogon": self.site} if self.site else {})
        if not base:
            return ldif("", {"configurationNamingContext": CONFIGURATION})
        scope = command[command.index("-s") + 1] if "-s" in command else "sub"
        found = {dn: entry for dn, entry in self.entries.items() if within(dn, base, scope) and meets(entry, condition)}
        if base not in self.entries and not any(within(dn, base, "sub") for dn in self.entries):
            raise CommandFailed(command="ldapsearch", status=32, output="No such object (32)")
        wanted = {each.lower() for each in attributes}
        secret = "nTSecurityDescriptor" in attributes and not any("1.2.840.113556.1.4.801" in each for each in command)
        assert not secret, "the permission list needs the control"
        return "".join(ldif(dn, {k: v for k, v in entry.items() if k.lower() in wanted}) for dn, entry in found.items())

    def fetch(self, controller, account, paths, cache):
        paths = list(paths)
        self.fetched.append((controller, account.name, paths))
        assert ["kvno", "-c", cache, f"cifs/{controller}"] in self.commands
        return {path: self.files.get(path) for path in paths}


def within(dn, base, scope):
    dn, base = dn.lower(), base.lower()
    if scope == "base":
        return dn == base
    return dn.partition(",")[2] == base if scope == "one" else dn == base or dn.endswith("," + base)


def meets(entry, condition):
    """The filters that pardus-connector uses: one check, or several with ``&`` or ``|``."""
    entry = {"objectClass": "computer" if "sAMAccountName" in entry else "top"} | entry
    values = {name.lower(): [str(each) for each in value] if isinstance(value, list) else [str(value)] for name, value in entry.items()}

    def passes(name, wanted):
        found = values.get(name.lower(), [])
        return bool(found) if wanted == "*" else re.sub(r"\\([0-9a-f]{2})", lambda code: chr(int(code[1], 16)), wanted) in found

    passed = [passes(name, wanted) for name, wanted in re.findall(r"\((\w+)=([^()]*)\)", condition)]
    return any(passed) if condition.startswith("(|") else all(passed)


def ldif(dn, attributes):
    lines = [f"dn: {dn}".rstrip()]
    for name, values in attributes.items():
        for value in values if isinstance(values, list | tuple) else [values]:
            data = value if isinstance(value, bytes) else str(value).encode()
            plain = data.isascii() and data.decode().isprintable()
            lines.append(f"{name}: {data.decode()}" if plain else f"{name}:: {base64.b64encode(data).decode()}")
    return "\n".join(lines) + "\n\n"
