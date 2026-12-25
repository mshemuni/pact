"""Which policies are meant for this PC, the strongest first, as Windows works it out (MS-GPOL 3.2.5.1).

A policy is linked to a site, a domain or an organizational unit (OU), and can
be limited to a group. The nearest place counts most, and in one place the last
link. An enforced link counts more than every other one, and there the farthest
place counts most.

Samba has this too, but its list ignores a limit to a group, and it needs a
Samba that is set up, which a PC that joined with SSSD doesn't have (#125).
"""

import dataclasses
import logging
import struct
import uuid
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field

from pardus_connector.backends.utils import TargetKind
from pardus_connector.enrollment.kerberos import Account, Entry, Runner, read_computer, read_entries, run_tool
from pardus_connector.enrollment.utils import LDAP_FILTER_ESCAPES
from pardus_connector.errors import CommandFailed, DirectoryNotRead
from pardus_connector.group_policy import utils
from pardus_connector.group_policy.utils import Fixer, Reason

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class GroupPolicy:
    """A Group Policy object (GPO) that is linked to a place this PC is in."""

    guid: str  # with braces, as its entry is called
    name: str  # what people call it; the GUID if this PC may not read it
    place: str  # where it is linked
    enforced: bool = False
    filtered: bool = False  # by a WMI filter, which only Windows can evaluate, so it may not be meant for this PC
    reason: Reason | None = None  # why it isn't used
    kinds: tuple[TargetKind, ...] = ()  # the kinds of network it has settings for
    dn: str = field(default="", compare=False)
    path: str = field(default="", compare=False)  # its files, on every domain controller
    has_registry: bool = field(default=False, compare=False)


@dataclass(frozen=True)
class Scope:
    """This PC in its domain, and the policies there."""

    computer: str  # where its account is
    site: str | None  # empty without one, None if the domain controller didn't tell
    policies: tuple[GroupPolicy, ...]  # the strongest first, then those that inheritance leaves out


@dataclass(frozen=True)
class _Link:
    policy: str
    place: str
    enforced: bool
    blocked: bool  # a place nearer to the PC takes nothing from this one


def read_scope(account: Account, domain: str, configuration: str, controller: str, cache: str, run: Runner = run_tool) -> Scope:
    """Ask ``controller`` with the ticket in ``cache``. Raises ``CommandFailed`` or ``DirectoryNotRead``.

    ``domain`` and ``configuration`` are the names of the places where the
    domain and the forest's configuration are.
    """
    computer = read_computer(account, controller, cache, run)
    if computer is None:
        raise DirectoryNotRead(controller=controller, reason=f"it has no computer account named {account.name}")
    (entry, *_) = [
        *read_entries(computer.dn, "(objectClass=*)", ["objectSid", "tokenGroups"], controller, cache, run, scope="base"),
        Entry({}),
    ]
    groups = entry.values("tokenGroups")
    if not groups or not entry.values("objectSid"):  # every computer is in one at least
        raise DirectoryNotRead(controller=controller, reason=f"it doesn't tell which groups {account.name} is in")
    members = {*groups, *entry.values("objectSid"), *utils.WELL_KNOWN_GROUPS}

    site = _read_site(account, controller, cache, run)
    places = Fixer.to_places(computer.dn)
    if site:
        places.append(f"CN={site},{utils.SITES.format(configuration=configuration)}")
    links = _in_order(_read_links(places, controller, cache, run))
    found = _read_policies(domain, {link.policy for link in links}, controller, cache, run)
    policies: dict[str, GroupPolicy] = {}
    for link in links:
        policy = _policy(link, domain, found.get(link.policy.lower()), members)
        policies.setdefault(policy.dn.lower(), policy)  # linked twice, the stronger link counts
    return Scope(computer.dn, site, tuple(policies.values()))


def _read_links(places: Iterable[str], controller: str, cache: str, run: Runner) -> list[list[_Link]]:
    """The links of each place, the strongest first."""
    links, blocked = [], False
    for place in places:
        entries = read_entries(place, "(objectClass=*)", ["gPLink", "gPOptions"], controller, cache, run, scope="base")
        if not entries:  # without it, nobody can tell which policies there are
            raise DirectoryNotRead(controller=controller, reason=f"this PC may not read {place}")
        found = utils.LINK.findall(entries[0].text("gPLink"))
        links.append([
            _Link(policy, place, enforced, blocked and not enforced)
            for policy, options in reversed(found) if not int(options) & utils.LINK_DISABLED
            for enforced in [bool(int(options) & utils.LINK_ENFORCED)]
        ])  # fmt: skip
        blocked = blocked or bool(entries[0].number("gPOptions") & utils.BLOCKS_INHERITANCE)
    return links


def _in_order(links: list[list[_Link]]) -> list[_Link]:
    enforced = [link for place in reversed(links) for link in place if link.enforced]
    others = [link for place in links for link in place if not link.enforced]
    return [*enforced, *(link for link in others if not link.blocked), *(link for link in others if link.blocked)]


def _read_policies(domain: str, wanted: Collection[str], controller: str, cache: str, run: Runner) -> dict[str, Entry]:
    """The entries of the policies of this domain, by their place in lower case."""
    base = utils.POLICIES.format(domain=domain)
    names = [name for dn in sorted(wanted) if (name := _name_in(dn, base))]
    if not names:
        return {}
    condition = "".join(f"(cn={name.translate(LDAP_FILTER_ESCAPES)})" for name in names)
    attributes = [
        "cn", "displayName", "flags", "versionNumber", "gPCFunctionalityVersion", "gPCFileSysPath", "gPCMachineExtensionNames",
        "gPCWQLFilter", "nTSecurityDescriptor",
    ]  # fmt: skip
    entries = read_entries(
        base, f"(|{condition})", attributes, controller, cache, run, scope="one", options=utils.WITH_PERMISSIONS
    )
    return {entry.text("dn").lower(): entry for entry in entries}


def _name_in(dn: str, base: str) -> str:
    """The name of an entry directly in ``base``. Empty if it isn't there."""
    name, _, rest = dn.partition(",")
    return name[3:] if rest.lower() == base.lower() and name.upper().startswith("CN=") else ""


def _policy(link: _Link, domain: str, entry: Entry | None, members: Collection[bytes]) -> GroupPolicy:
    guid = link.policy.partition(",")[0].partition("=")[2]
    policy = GroupPolicy(guid, guid, link.place, link.enforced, dn=link.policy)
    if not _name_in(link.policy, utils.POLICIES.format(domain=domain)):
        return dataclasses.replace(policy, reason=Reason.OTHER_DOMAIN)
    if entry is None:
        return dataclasses.replace(policy, reason=Reason.UNREADABLE)
    extensions = entry.text("gPCMachineExtensionNames").lower()
    kinds = {TargetKind.WIRED: utils.WIRED_EXTENSION, TargetKind.WIFI: utils.WIRELESS_EXTENSION}
    return dataclasses.replace(
        policy, name=entry.text("displayName") or guid, filtered=bool(entry.text("gPCWQLFilter").strip()),
        reason=Reason.BLOCKED if link.blocked else _reason(entry, members),
        kinds=tuple(kind for kind, extension in kinds.items() if extension in extensions),
        path=entry.text("gPCFileSysPath"), has_registry=utils.REGISTRY_EXTENSION in extensions,
    )  # fmt: skip


def _reason(entry: Entry, members: Collection[bytes]) -> Reason | None:
    """Why the policy isn't meant for this PC (MS-GPOL 3.2.5.1.6). ``None`` if it is."""
    if entry.number("flags") & utils.COMPUTER_PART_DISABLED or entry.number("gPCFunctionalityVersion") != utils.FUNCTIONALITY_VERSION:
        return Reason.DISABLED
    if not entry.number("versionNumber") & utils.COMPUTER_VERSION:  # counted up with every change
        return Reason.EMPTY
    try:
        return None if may_apply(b"".join(entry.values("nTSecurityDescriptor")[:1]), members) else Reason.NOT_ALLOWED
    except ValueError as error:
        log.warning("the permissions of the Group Policy %r can't be understood: %s", entry.text("displayName"), error)
        return Reason.UNCLEAR


def may_apply(descriptor: bytes, members: Collection[bytes]) -> bool:
    """Whether an account has the right "Apply Group Policy", by its and its groups' security identifiers (SIDs).

    As in every permission list of Windows, the first entry about it decides,
    and without one it hasn't. Raises ``ValueError`` if that can't be told.
    """
    right = uuid.UUID(utils.APPLY_GROUP_POLICY).bytes_le
    for each in _permissions(descriptor):
        if each.flags & utils.INHERIT_ONLY or each.who not in members:
            continue
        if each.kind in utils.OTHER_ENTRIES:
            raise ValueError("it has an entry with a condition")
        if each.mask & utils.CONTROL_ACCESS and each.right in (None, right):
            return each.kind in utils.ALLOWING_ENTRIES
    return False


@dataclass(frozen=True)
class _Permission:
    kind: int
    flags: int
    mask: int
    right: bytes | None  # None for every right in the mask
    who: bytes


def _permissions(descriptor: bytes) -> list[_Permission]:
    """The entries of a security descriptor's permission list (MS-DTYP 2.4.4 to 2.4.6). Raises ``ValueError``.

    impacket can read it too, but it never runs in the daemon itself.
    """
    permissions = []
    try:
        control, start = struct.unpack_from("<H12xI", descriptor, 2)
        if not control & utils.HAS_PERMISSIONS or not start:
            raise ValueError("there is no permission list")
        size, count = struct.unpack_from("<HH", descriptor, start + 2)
        end, offset = start + size, start + 8
        for _ in range(count):
            kind, flags, length, mask = struct.unpack_from("<BBHI", descriptor, offset)
            position, offset = offset + 8, offset + length
            right = None
            if kind in utils.RIGHT_ENTRIES:
                (present,) = struct.unpack_from("<I", descriptor, position)
                position += 4
                if present & utils.HAS_RIGHT:
                    right = descriptor[position : position + 16]
                position += 16 * (bool(present & utils.HAS_RIGHT) + bool(present & utils.HAS_HEIR))
            elif kind not in (*utils.ALLOWING_ENTRIES, *utils.DENYING_ENTRIES, *utils.OTHER_ENTRIES):
                raise ValueError(f"unknown kind of entry {kind}")
            who_ends = position + 8 + 4 * descriptor[position + 1]
            if not who_ends <= offset <= end <= len(descriptor):
                raise ValueError("it is damaged")
            permissions.append(_Permission(kind, flags, mask, right, descriptor[position:who_ends]))
    except (struct.error, IndexError):
        raise ValueError("it is damaged") from None
    return permissions


# --- the PC's site ----------------------------------------------------------------------------


def _read_site(account: Account, controller: str, cache: str, run: Runner) -> str | None:
    """The site this PC is in, by its address. Empty without one, ``None`` if the controller doesn't tell."""
    question = utils.SITE_QUESTION.format(domain=account.domain, host=account.name.rstrip("$"))
    try:
        entries = read_entries("", question, ["netlogon"], controller, cache, run, scope="base")
        return read_site_answer(b"".join(value for entry in entries for value in entry.values("netlogon")[:1]))
    except (CommandFailed, ValueError) as error:
        log.warning("%s doesn't tell which site this PC is in: %s", controller, error)
        return None


def read_site_answer(data: bytes) -> str:
    """The client's site in a controller's answer (MS-ADTS 6.3.1.9). Raises ``ValueError`` if it is damaged."""
    if len(data) < utils.SITE_NAMES_START or int.from_bytes(data[:2], "little") != utils.SITE_ANSWER:
        raise ValueError("another kind of answer")
    offset, name = utils.SITE_NAMES_START, ""
    for _ in range(utils.SITE_NAME + 1):
        name, offset = _dns_name(data, offset)
    return name


def _dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """A name as DNS packs it (RFC 1035 4.1.4), and where the next one starts."""
    labels, end, steps = [], None, 0
    while True:
        steps += 1
        if offset >= len(data) or steps > len(data):
            raise ValueError("a damaged name")
        length = data[offset]
        if length & 0xC0:  # it goes on elsewhere
            if offset + 1 >= len(data):
                raise ValueError("a damaged name")
            end = offset + 2 if end is None else end
            offset = (length & 0x3F) << 8 | data[offset + 1]
            continue
        offset += 1
        if not length:
            return ".".join(labels), offset if end is None else end
        labels.append(data[offset : offset + length].decode())
        offset += length
