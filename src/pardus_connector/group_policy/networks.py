"""What a policy says about cable or Wi-Fi: its XML text, as Windows writes it into Active Directory (MS-GPWL 2.2).

The names of the elements count, not their namespaces, because Windows moves
settings to new ones (``v1``, ``v2`` …). What isn't understood or can't be done
is a ``Problem``, and what makes no difference to pardus-connector, or isn't used, is
named in ``unused``. So nothing is left out without a word.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from xml.etree import ElementTree
from xml.etree.ElementTree import Element

from pardus_connector.backends.utils import TargetKind
from pardus_connector.connectors import Problem
from pardus_connector.connectors.utils import EapMethod, Scope
from pardus_connector.group_policy import utils
from pardus_connector.group_policy.utils import Checker, Fixer
from pardus_connector.i18n import N_


@dataclass(frozen=True)
class NetworkSettings:
    """One network in a policy. ``problems`` say why pardus-connector can't use it as it is."""

    kind: TargetKind
    label: str = ""  # what the policy calls it
    ssids: tuple[str, ...] = ()  # of a Wi-Fi network
    method: EapMethod | None = None  # TLS, or PEAP with MSCHAPv2. None if it is neither
    logins: tuple[Scope, ...] = ()  # who logs in: the PC, its users, or both
    server_names: tuple[str, ...] = ()
    roots: tuple[str, ...] = ()  # the SHA-1 fingerprints of the CAs that the server's certificate may come from
    anonymous_identity: str = ""
    problems: tuple[Problem, ...] = ()
    unused: tuple[str, ...] = ()


class _Builder(ElementTree.TreeBuilder):
    """Stops at a text that isn't a policy but wants to do harm.

    A document type could define entities, which make a short text huge or name files.
    """

    _count = _depth = 0

    def doctype(self, *_args: object) -> None:
        raise ValueError("it has a document type")

    def start(self, tag: str, attributes: dict[str, str]) -> Element:
        self._count += 1
        self._depth += 1
        if self._count > utils.ELEMENTS_MAX or self._depth > utils.DEPTH_MAX:
            raise ValueError("it has too many elements")
        return super().start(tag, attributes)

    def end(self, tag: str) -> Element:
        self._depth -= 1
        return super().end(tag)


def read_networks(kind: TargetKind, text: str) -> tuple[str, list[NetworkSettings]]:
    """The policy's own name, and its networks in their order. Raises ``ValueError`` if it can't be read.

    ``text`` may also be a single network, as ``netsh lan export profile`` and
    ``netsh wlan export profile`` write it.
    """
    if len(text) > utils.POLICY_MAX:
        raise ValueError(f"it is longer than {utils.POLICY_MAX} characters")
    parser = ElementTree.XMLParser(target=_Builder())
    try:
        # As text, so that an encoding which the first line names doesn't count: Active Directory has Unicode.
        parser.feed(text.lstrip("\ufeff \t\r\n").rstrip("\0"))
        root = parser.close()
    except ElementTree.ParseError as error:
        raise ValueError(f"damaged XML: {error}") from None
    policy, network = ("LANPolicy", "LANProfile") if kind is TargetKind.WIRED else ("WLANPolicy", "WLANProfile")
    if _name(root) == network:
        return "", [_network(kind, root)]
    if _name(root) != policy:
        raise ValueError(f"it starts with {_name(root)[: utils.SHOWN_MAX]!r}, not {policy!r}")
    found = [each for entry in _all(root, "profileList") for each in entry if _name(each) == network]
    if kind is TargetKind.WIRED:
        found = found[:1]  # Windows takes no more (MS-GPWL 6.2)
    if len(found) > utils.NETWORKS_MAX:
        raise ValueError(f"it has more than {utils.NETWORKS_MAX} networks")
    name = next((Fixer.to_line(each.text or "") for each in root if _name(each) == "name"), "")
    return name, [_network(kind, each) for each in found]


# --- one network ------------------------------------------------------------------------------


def _network(kind: TargetKind, root: Element) -> NetworkSettings:
    label = next((Fixer.to_line(each.text or "") for each in root if _name(each) == "name"), "")
    unused = tuple(dict.fromkeys(_unused(root)))
    ssids, problems = (), []
    try:
        if kind is TargetKind.WIFI:
            ssids, problems = _wifi(root)
        if not _boolean(root, "OneXEnabled" if kind is TargetKind.WIRED else "useOneX", False):
            problems = [Problem("network", N_("it doesn't use 802.1X, so pardus-connector has nothing to do for it"))]
            return NetworkSettings(kind, label, ssids, problems=tuple(problems), unused=unused)
        logins, more = _logins(root)
        method, server_names, roots, anonymous, eap_problems = _eap(root)
    except ValueError as error:
        problems = [Problem("network", N_("it can't be understood: {reason}"), {"reason": Fixer.to_line(str(error))})]
        return NetworkSettings(kind, label, ssids, problems=tuple(problems), unused=unused)
    problems = (*problems, *more, *eap_problems)
    return NetworkSettings(kind, label, ssids, method, logins, server_names, roots, anonymous, problems, unused)


def _wifi(root: Element) -> tuple[tuple[str, ...], list[Problem]]:
    ssids, problems = [], []
    for entry in _all(root, "SSID"):
        code, name = _text(entry, "hex"), next((each.text or "" for each in entry if _name(each) == "name"), "")
        try:
            ssid = bytes.fromhex(code).decode() if code else name
        except ValueError:
            ssid = ""
        if ssid and len(ssid.encode()) <= 32 and not any(c in ssid for c in "\n\r\0"):
            ssids.append(ssid)
        else:
            shown = Fixer.to_line(name or code)[: utils.SHOWN_MAX]
            problems.append(Problem("network", N_("the Wi-Fi name {name} can't be used"), {"name": shown or "?"}))
    if not ssids and not problems:
        problems.append(Problem("network", N_("it has no Wi-Fi name")))
    security = _text(root, "authentication")
    if security not in utils.WIFI_SECURITY and _boolean(root, "useOneX", False):
        message = N_("pardus-connector doesn't support the Wi-Fi security {name}")
        problems.append(Problem("network", message, {"name": Fixer.to_line(security)[: utils.SHOWN_MAX] or "?"}))
    if _text(root, "connectionType") == "IBSS":
        problems.append(Problem("network", N_("it is an ad hoc network, which pardus-connector doesn't support")))
    if _boolean(root, "nonBroadcast", False):
        problems.append(Problem("network", N_("it is a hidden network, which pardus-connector doesn't support")))
    return tuple(dict.fromkeys(ssids)), problems


def _logins(root: Element) -> tuple[tuple[Scope, ...], list[Problem]]:
    mode = _text(root, "authMode") or "machineOrUser"  # what Windows does without one
    whose = {"machineOrUser": (Scope.MACHINE, Scope.USER), "machine": (Scope.MACHINE,), "user": (Scope.USER,)}
    if mode in whose:
        return whose[mode], []
    if mode == "guest":
        return (), [Problem("login", N_("PCs log in as a guest, which pardus-connector doesn't support"))]
    raise ValueError(f"unknown authMode {mode[: utils.SHOWN_MAX]!r}")


def _eap(root: Element) -> tuple[EapMethod | None, tuple[str, ...], tuple[str, ...], str, list[Problem]]:
    """The method, the server's names, the trusted roots, the anonymous identity, and what can't be used."""
    host = next(_all(root, "EapHostConfig"), None)
    if host is None:
        raise ValueError("it has no EAP settings")
    number = _number(next(_all(host, "EapMethod"), None))
    outer = next((each for config in _all(host, "Config") for each in config if _name(each) == "Eap"), None)
    if number not in (utils.EAP_TLS, utils.EAP_PEAP):
        return None, (), (), "", [_unsupported(_eap_name(number))]
    if outer is None:
        return None, (), (), "", [Problem("login", N_("its login settings are only there in a binary form, which pardus-connector doesn't read"))]
    settings = next((each for each in outer if _name(each) == "EapType"), None)
    if _number(outer) != number or settings is None:
        raise ValueError("its EAP settings contradict each other")

    problems, method, anonymous = [], EapMethod.TLS, ""
    if number == utils.EAP_PEAP:
        inner = [_number(each) for each in settings if _name(each) == "Eap"]
        if inner != [utils.EAP_MSCHAPV2]:
            names = ", ".join(map(_eap_name, inner)) or "?"
            return None, (), (), "", [_unsupported(f"{_eap_name(number)} ({names})")]
        method, anonymous = EapMethod.PEAP, _anonymous_identity(settings)
    elif next(_all(settings, "SmartCard"), None) is not None:
        problems.append(Problem("login", N_("it uses smart cards, which pardus-connector doesn't support")))
    server_names, roots, more = _server(settings)
    return method, server_names, roots, anonymous, [*problems, *more]


def _unsupported(name: str) -> Problem:
    return Problem("login", N_("pardus-connector doesn't support its login method {name}"), {"name": name})


def _server(settings: Element) -> tuple[tuple[str, ...], tuple[str, ...], list[Problem]]:
    """How the RADIUS server is checked. The check is never switched off here because of what a policy says or lacks."""
    problems = []
    if not _all_true(settings, "PerformServerValidation"):
        message = N_("it switches off the check of the RADIUS server's certificate, which pardus-connector only does when an administrator says so on the PC")
        return (), (), [Problem("server", message)]
    names = [name for entry in _all(settings, "ServerNames") for each in (entry.text or "").split(";") if (name := each.strip())]
    if not names or not _all_true(settings, "AcceptServerName"):
        names = []
        problems.append(Problem("server", N_("it doesn't say which name the RADIUS server must have, and pardus-connector needs it")))
    for name in names:
        if not Checker.is_host_name(name):  # Windows takes regular expressions too
            message = N_("the server name {name} is a pattern, and pardus-connector needs whole names")
            problems.append(Problem("server", message, {"name": Fixer.to_line(name)[: utils.SHOWN_MAX]}))
    roots = [Fixer.to_fingerprint(each.text) for each in _all(settings, "TrustedRootCA") if (each.text or "").strip()]
    if not roots:
        message = N_("it doesn't say which CA the RADIUS server's certificate must come from, and pardus-connector needs it")
        problems.append(Problem("server", message))
    return tuple(dict.fromkeys(names)), tuple(dict.fromkeys(roots)), problems


def _anonymous_identity(settings: Element) -> str:
    """What PEAP sends instead of the name. The newer place counts more (MS-GPWL 2.2.3.2.6)."""
    entries = list(_all(settings, "IdentityPrivacy"))
    if not entries or not _boolean(entries[-1], "EnableIdentityPrivacy", False):
        return ""
    return Fixer.to_line(_text(entries[-1], "AnonymousUserName")) or "anonymous"


# --- the XML -----------------------------------------------------------------------------------


def _name(element: Element) -> str:
    return element.tag.rpartition("}")[2]


def _all(element: Element, name: str) -> Iterator[Element]:
    return (each for each in element.iter() if _name(each) == name and each is not element)


def _text(element: Element, name: str) -> str:
    """The text of the first element with this name in it. Empty if there is none."""
    return next(((each.text or "").strip() for each in _all(element, name)), "")


def _boolean(element: Element, name: str, default: bool) -> bool:
    text = _text(element, name)
    return Fixer.to_boolean(text) if text else default


def _all_true(settings: Element, name: str) -> bool:
    """Whether no element and no attribute with this name says no: Windows had both, one after the other."""
    texts = [(each.text or "").strip() for each in _all(settings, name)]
    texts += [value.strip() for each in settings.iter() for key, value in each.attrib.items() if key.rpartition("}")[2] == name]
    return all(Fixer.to_boolean(text) for text in texts if text)


def _number(element: Element | None) -> int:
    """The EAP method's number, directly in the element."""
    children = [] if element is None else element
    text = next(((each.text or "").strip() for each in children if _name(each) == "Type"), "")
    if not re.fullmatch(r"[0-9]{1,3}", text):
        raise ValueError("it doesn't say which EAP method it uses")
    return int(text)


def _eap_name(number: int) -> str:
    return utils.EAP_NAMES.get(number, f"EAP {number}")


def _unused(element: Element) -> Iterator[str]:
    """The settings in it that pardus-connector doesn't use, such as ``maxStart: 3``."""
    for each in element:
        name, text = _name(each), Fixer.to_line(each.text or "")
        if name in utils.WHOLE:
            yield name
        elif len(each):
            yield from _unused(each)
        elif text and name not in utils.KNOWN and utils.HARMLESS.get(name) != _plain_boolean(text):
            yield f"{Fixer.to_line(name)[: utils.SHOWN_MAX]}: {text[: utils.SHOWN_MAX]}"


def _plain_boolean(text: str) -> str:
    return {"1": "true", "0": "false"}.get(text, text)
