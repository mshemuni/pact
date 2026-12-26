"""What travels between the daemon and its clients, as plain Python values (todo.md 2.4).

Both sides use these functions, so they always agree on the format. Everything
is a string, a number, a boolean, a list or a dictionary. Texts travel in
English with their gettext domain, and each client translates them for its
user (Q41).

Turning the plain values into D-Bus ones needs PyGObject, which is imported
only then: the rest of pardus-connector, and most tests, work without it.
"""

import dataclasses
import enum
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from pardus_connector import errors
from pardus_connector.backends import Network, Status, Target
from pardus_connector.backends.utils import State, TargetKind
from pardus_connector.connectors import Connector, Field, Problem
from pardus_connector.connectors.utils import EapMethod, FieldKind, Scope
from pardus_connector.daemon import utils
from pardus_connector.daemon.utils import ERROR_PREFIX, Checker
from pardus_connector.enrollment.authorities import Authority, CaCertificate, Directory, Template
from pardus_connector.enrollment.dns_name import DnsName
from pardus_connector.enrollment.utils import Obstacle, Outcome, Trouble
from pardus_connector.errors import InvalidProfile, PardusConnectorError
from pardus_connector.group_policy.networks import NetworkSettings
from pardus_connector.group_policy.reader import PlannedProfile, PolicyNetwork, PolicyReport
from pardus_connector.group_policy.scope import GroupPolicy
from pardus_connector.group_policy.utils import Reason
from pardus_connector.i18n import N_, translate
from pardus_connector.presets import Defaults
from pardus_connector.profiles import Profile
from pardus_connector.samba_password import SambaCopy, SambaSetting

Plain = dict[str, Any]


class BadRequest(Exception):
    """A request none of our clients would send.

    Not a ``PardusConnectorError``: it is a mistake in a program, not something to show a user.
    """


# --- connectors ------------------------------------------------------------------------


@dataclass(frozen=True)
class ConnectorInfo:
    """What a front end needs to know about a connector to build its form (2.3)."""

    name: str
    label: str  # English; shown with ``text()``
    scopes: frozenset[Scope]
    fields: tuple[Field, ...]
    domain: str  # the gettext domain of the label and of the fields' texts
    after_refusal: str = ""  # English, with {profile}; see Connector.after_refusal
    from_directory: tuple[str, ...] = ()  # the fields that Active Directory may know; see Connector.from_directory

    def text(self, text: str, language: str | None = None) -> str:
        """One of the connector's texts, such as its label or a field's help, in ``language``."""
        return translate(text, language, self.domain) if text else ""


def pack_connector(connector: type[Connector]) -> Plain:
    return {
        "name": connector.name,
        "label": connector.label,
        "scopes": sorted(scope.value for scope in connector.scopes),
        "domain": connector.domain,
        "after_refusal": connector.after_refusal,
        "from_directory": list(connector.from_directory),
        "fields": [_pack_field(field) for field in connector.fields],
    }


def _pack_field(field: Field) -> Plain:
    plain = {
        "name": field.name,
        "kind": field.kind.value,
        "label": field.label,
        "help": field.help,
        "required": field.required,
        "secret": field.secret,
        "private": field.private,
        "choices": list(field.choices),
    }
    if field.default is not None:
        plain["default"] = field.default
    return plain


def unpack_connector(plain: Plain) -> ConnectorInfo:
    fields = tuple(
        Field(**{**field, "kind": FieldKind(field["kind"]), "choices": tuple(field["choices"])})
        for field in plain["fields"]
    )
    scopes = frozenset(Scope(scope) for scope in plain["scopes"])
    return ConnectorInfo(
        plain["name"], plain["label"], scopes, fields, plain["domain"], plain["after_refusal"], tuple(plain["from_directory"])
    )


def pack_defaults(defaults: Defaults) -> Plain:
    return {
        "values": dict(defaults.values),
        "locked": sorted(defaults.locked),
        "problems": [pack_problem(problem) for problem in defaults.problems],
    }


def unpack_defaults(plain: Plain) -> Defaults:
    problems = tuple(unpack_problem(problem) for problem in plain["problems"])
    return Defaults(plain["values"], frozenset(plain["locked"]), problems)


# --- profiles --------------------------------------------------------------------------

@dataclass(frozen=True)
class ProfileInfo:
    """One profile in the list, which everyone may see (Q51). It has no settings.

    ``target``, ``scope`` and ``connector`` are ``None`` when the profile's file
    can't be read. ``own`` tells whether the caller may change the profile
    without an administrator's password. ``status`` is ``None`` when it isn't
    known, such as while NetworkManager isn't running.
    """

    name: str
    own: bool
    broken: bool = False  # its file has problems: ``read`` lists them
    target: Target | None = None
    scope: Scope | None = None
    user: str | None = None
    connector: str | None = None
    status: Status | None = None

    @property
    def is_refused(self) -> bool:
        """Whether the network refused the last login of a user's profile, so that they may have to do something (#81).

        A network that didn't answer doesn't count: that has nothing to do with their password.
        """
        status = self.status
        return status is not None and status.state is State.FAILED and status.refused and self.scope is Scope.USER


def pack_network(network: Network) -> Plain:
    plain: Plain = {network.target.kind.value: network.target.name, "available": network.available}
    return plain | ({"8021x": network.is_8021x} if network.is_8021x is not None else {})


def unpack_network(plain: Plain) -> Network:
    kind = next(kind for kind in TargetKind if kind.value in plain)
    return Network(Target(kind, plain[kind.value]), plain["available"], plain.get("8021x"))


def _pack_whom(profile: Profile) -> Plain:
    plain = {
        "name": profile.name,
        profile.target.kind.value: profile.target.name,
        "scope": profile.scope.value,
        "connector": profile.connector,
    }
    if profile.user is not None:
        plain["user"] = profile.user
    return plain


def pack_info(info: ProfileInfo) -> Plain:
    plain: Plain = {"name": info.name, "own": info.own, "broken": info.broken}
    if info.target is not None:
        plain[info.target.kind.value] = info.target.name
    if info.status is not None:
        plain |= {"state": info.status.state.value, "reason": info.status.reason, "refused": info.status.refused}
    optional = {"scope": info.scope, "user": info.user, "connector": info.connector}
    return plain | {key: str(value) for key, value in optional.items() if value is not None}


def unpack_info(plain: Plain) -> ProfileInfo:
    kind = next((kind for kind in TargetKind if kind.value in plain), None)
    return ProfileInfo(
        name=plain["name"],
        own=plain["own"],
        broken=plain["broken"],
        target=Target(kind, plain[kind.value]) if kind is not None else None,
        scope=Scope(plain["scope"]) if "scope" in plain else None,
        user=plain.get("user"),
        connector=plain.get("connector"),
        status=Status(State(plain["state"]), plain["reason"], plain["refused"]) if "state" in plain else None,
    )


def pack_profile(profile: Profile) -> Plain:
    settings = {key: value for key, value in profile.settings.items() if value is not None}
    return _pack_whom(profile) | {"settings": settings}


def unpack_profile(plain: Plain) -> Profile:
    """The profile a client sent.

    Raises ``InvalidProfile`` for what a user can get wrong, such as a network
    name that is too long, and ``BadRequest`` for what only a program can.
    """
    unknown = sorted(set(plain) - utils.WIRE_PROFILE_KEYS)
    if unknown:
        raise BadRequest(f"unknown keys: {', '.join(unknown)}")
    settings = plain.get("settings", {})
    if not isinstance(settings, dict):
        raise BadRequest("settings must be a dictionary")
    texts = {key: plain.get(key) for key in utils.WIRE_PROFILE_KEYS - {"settings"}}
    for key, value in texts.items():
        if value is not None and not isinstance(value, str):
            raise BadRequest(f"{key} must be text")

    name, problems = texts["name"] or "", []
    target = scope = None
    kinds = [kind for kind in TargetKind if texts[kind.value]]
    if len(kinds) != 1:
        problems.append(Problem("target", N_("give exactly one of wired or wifi")))
    else:
        try:
            target = Target(kinds[0], texts[kinds[0].value] or "")
        except ValueError:
            problems.append(Problem(kinds[0].value, N_("not a valid interface or network name")))
    try:
        scope = Scope(texts["scope"] or "")
    except ValueError:
        choices = ", ".join(scope.value for scope in Scope)
        problems.append(Problem("scope", N_("must be one of: {choices}"), {"choices": choices}))
    if not texts["connector"]:
        problems.append(Problem("connector", N_("required")))
    if problems or target is None or scope is None:
        raise InvalidProfile(problems, name=name)
    return Profile(
        name=name, target=target, scope=scope, user=texts["user"] or None,
        connector=texts["connector"] or "", settings=settings,
    )  # fmt: skip


# --- certificates --------------------------------------------------------------------------


@dataclass(frozen=True)
class CertificateInfo:
    """A certificate that pardus-connector requests itself. It holds no key and no secret.

    Everyone may see the machine's. Those of users are for themselves and for administrators.
    Times are in UTC (ISO 8601), and empty when there is none.
    """

    source: str  # the CA
    profiles: tuple[str, ...]  # that use it
    user: str = ""  # whose it is: an account, or empty for the machine
    expires: str = ""  # empty if pardus-connector has no certificate yet
    renewal: str = ""  # when renewing it is due
    expired: bool = False
    overdue: bool = False  # it should have been renewed by now
    wanted: bool = False  # for a user's: one is requested as soon as they are at the screen and the domain can be reached
    attempted: str = ""  # when pardus-connector last tried to get, renew or use it
    problem: Problem | None = None  # why that failed. Its field is the profile's name, if it is about one
    requested: str = ""  # when the request whose result isn't known yet was made
    waiting: bool = False  # whether it waits for approval; otherwise an administrator must look
    request_id: str = ""  # the CA's number for it while it waits, if the CA gives one
    refused: tuple[str, ...] = ()  # the profiles whose network refused it, which use the one before
    previous_expires: str = ""  # when that one expires
    untested: tuple[str, ...] = ()  # the profiles that got it while not in use, and haven't logged in with it yet


def pack_certificate(info: CertificateInfo) -> Plain:
    plain = {name: getattr(info, name) for name in utils.CERTIFICATE_TEXTS}
    plain |= {"profiles": list(info.profiles), "refused": list(info.refused), "untested": list(info.untested)}
    return plain | ({"problem": pack_problem(info.problem)} if info.problem is not None else {})


def unpack_certificate(plain: Plain) -> CertificateInfo:
    problem = plain.get("problem")
    return CertificateInfo(
        **{name: plain[name] for name in utils.CERTIFICATE_TEXTS},
        profiles=tuple(plain["profiles"]),
        refused=tuple(plain["refused"]),
        untested=tuple(plain.get("untested", ())),
        problem=unpack_problem(problem) if problem is not None else None,
    )


@dataclass(frozen=True)
class CertificateTask:
    """A certificate that the program in a user's session is to ask the CA for (#116). Nothing here is secret."""

    id: str
    account: str  # the user's name in Active Directory, without the domain
    controller: str
    ca_host: str
    ca_name: str
    template: str
    request_id: str = ""  # the CA's number of a request that waits for approval, which it is only asked about


def pack_task(task: CertificateTask) -> Plain:
    return {name: getattr(task, name) for name in utils.TASK_TEXTS}


def unpack_task(plain: Plain) -> CertificateTask:
    return CertificateTask(**{name: plain[name] for name in utils.TASK_TEXTS})


def unpack_outcome(text: str) -> Outcome | Trouble:
    """What a user's program says came of its task. Raises ``BadRequest``."""
    for kind in (Outcome, Trouble):
        if text in set(kind):
            return kind(text)
    raise BadRequest(f"unknown outcome: {text!r}")


def pack_dns_name(name: DnsName) -> Plain:
    return {"account": name.account, "found": name.found, "expected": name.expected}


def unpack_dns_name(plain: Plain) -> DnsName:
    return DnsName(plain["account"], plain["found"], plain["expected"])


def pack_samba_copy(copy: SambaCopy) -> Plain:
    settings = [{"name": each.name, "found": each.found, "expected": each.expected} for each in copy.settings]
    return {"account": copy.account, "password": copy.password, "section": copy.section, "settings": settings}


def unpack_samba_copy(plain: Plain) -> SambaCopy:
    settings = tuple(SambaSetting(each["name"], each["found"], each["expected"]) for each in plain["settings"])
    return SambaCopy(plain["account"], plain["password"], plain["section"], settings)


def pack_directory(directory: Directory) -> Plain:
    return {
        "controller": directory.controller,
        "authorities": [
            {
                "host": each.host,
                "name": each.name,
                "label": each.label,
                "certificates": [dataclasses.asdict(certificate) for certificate in each.certificates],
                "templates": [
                    {
                        "name": template.name, "label": template.label,
                        "obstacles": [str(item) for item in template.obstacles],
                        "user_obstacles": [str(item) for item in template.user_obstacles],
                    }  # fmt: skip
                    for template in each.templates
                ],
            }
            for each in directory.authorities
        ],
    }


def unpack_directory(plain: Plain) -> Directory:
    return Directory(plain["controller"], tuple(
        Authority(
            each["host"], each["name"], each["label"],
            tuple(CaCertificate(**certificate) for certificate in each["certificates"]),
            tuple(
                Template(
                    template["name"], template["label"],
                    tuple(Obstacle(item) for item in template["obstacles"]),
                    tuple(Obstacle(item) for item in template["user_obstacles"]),
                )  # fmt: skip
                for template in each["templates"]
            ),
        )
        for each in plain["authorities"]
    ))  # fmt: skip


# --- what Group Policy says about 802.1X (#125) -----------------------------------------------


def pack_policies(report: PolicyReport) -> Plain:
    """What isn't known (``None``) is left out, because D-Bus has nothing for it."""
    return _known({
        "controller": report.controller,
        "computer": report.computer,
        "site": report.site,
        "networks": [_pack_network(each) for each in report.networks],
        "policies": [_pack_policy(each) for each in report.policies],
        "enrollment": report.enrollment,
        "enrollment_policy": report.enrollment_policy,
        "problems": _pack_problems(report.problems),
    })  # fmt: skip


def unpack_policies(plain: Plain) -> PolicyReport:
    return PolicyReport(
        plain["controller"], plain["computer"], plain.get("site"),
        tuple(_unpack_network(each) for each in plain["networks"]),
        tuple(_unpack_policy(each) for each in plain["policies"]),
        plain.get("enrollment"), plain["enrollment_policy"], _unpack_problems(plain["problems"]),
    )  # fmt: skip


def _pack_policy(policy: GroupPolicy) -> Plain:
    """Without where its entry and its files are: only the daemon needs that."""
    return _known({
        "guid": policy.guid, "name": policy.name, "place": policy.place, "enforced": policy.enforced,
        "filtered": policy.filtered, "reason": policy.reason and str(policy.reason), "kinds": [str(kind) for kind in policy.kinds],
    })  # fmt: skip


def _unpack_policy(plain: Plain) -> GroupPolicy:
    reason = Reason(plain["reason"]) if "reason" in plain else None
    kinds = tuple(TargetKind(kind) for kind in plain["kinds"])
    return GroupPolicy(plain["guid"], plain["name"], plain["place"], plain["enforced"], plain["filtered"], reason, kinds)


def _pack_network(network: PolicyNetwork) -> Plain:
    settings = network.settings
    return _known({
        "policy": _pack_policy(network.policy),
        "name": network.name,
        "kind": str(settings.kind),
        "label": settings.label,
        "ssids": list(settings.ssids),
        "method": settings.method and str(settings.method),
        "logins": [str(scope) for scope in settings.logins],
        "server_names": list(settings.server_names),
        "roots": list(settings.roots),
        "anonymous_identity": settings.anonymous_identity,
        "problems": _pack_problems(settings.problems),
        "unused": list(settings.unused),
        "profiles": [
            {
                "scope": str(each.scope),
                "connector": each.connector,
                "settings": dict(each.settings),
                "certificates": {
                    name: [dataclasses.asdict(item) for item in certificates] for name, certificates in each.certificates.items()
                },
                "problems": _pack_problems(each.problems),
            }
            for each in network.profiles
        ],
    })  # fmt: skip


def _unpack_network(plain: Plain) -> PolicyNetwork:
    settings = NetworkSettings(
        TargetKind(plain["kind"]), plain["label"], tuple(plain["ssids"]),
        EapMethod(plain["method"]) if "method" in plain else None, tuple(Scope(each) for each in plain["logins"]),
        tuple(plain["server_names"]), tuple(plain["roots"]), plain["anonymous_identity"],
        _unpack_problems(plain["problems"]), tuple(plain["unused"]),
    )  # fmt: skip
    profiles = tuple(
        PlannedProfile(
            Scope(each["scope"]), each["connector"], each["settings"],
            {name: tuple(CaCertificate(**item) for item in items) for name, items in each["certificates"].items()},
            _unpack_problems(each["problems"]),
        )
        for each in plain["profiles"]
    )  # fmt: skip
    return PolicyNetwork(_unpack_policy(plain["policy"]), settings, plain["name"], profiles)


def _pack_problems(problems: Iterable[Problem]) -> list[Plain]:
    return [pack_problem(problem) for problem in problems]


def _unpack_problems(plain: Iterable[Plain]) -> tuple[Problem, ...]:
    return tuple(unpack_problem(each) for each in plain)


def _known(plain: Plain) -> Plain:
    return {key: value for key, value in plain.items() if value is not None}


# --- problems and errors ------------------------------------------------------------------


def pack_problem(problem: Problem) -> Plain:
    values = {key: _simple(value) for key, value in problem.values.items()}
    plain = {"field": problem.field, "template": problem.template, "values": values, "domain": problem.domain}
    return plain | ({"locked": True} if problem.locked else {})


def unpack_problem(plain: Plain) -> Problem:
    return Problem(plain["field"], plain["template"], plain["values"], plain["domain"], plain.get("locked", False))


def pack_error(error: PardusConnectorError) -> tuple[str, str, Plain]:
    """The D-Bus error name, the English text for any other D-Bus client, and what a pardus-connector client needs."""
    name = type(error).__name__
    plain: Plain = {
        "code": error.code,
        "template": error.template,
        "domain": error.domain,
        "values": {key: _simple(value) for key, value in error.values.items()},
    }
    if isinstance(error, InvalidProfile):
        plain["problems"] = [pack_problem(problem) for problem in error.problems]
    return ERROR_PREFIX + (name if Checker.is_error_name(name) else PardusConnectorError.__name__), str(error), plain


def unpack_error(name: str, plain: Plain) -> PardusConnectorError:
    """The error the daemon raised, as the same class.

    An error class from a connector's package may not be installed on the
    client's side. It becomes a plain ``PardusConnectorError`` with the same texts.
    """
    cls = getattr(errors, name.removeprefix(ERROR_PREFIX), None)
    values = plain.get("values", {})
    if cls is InvalidProfile:
        return InvalidProfile([unpack_problem(problem) for problem in plain.get("problems", [])], **values)
    if not (isinstance(cls, type) and issubclass(cls, PardusConnectorError)) or cls is PardusConnectorError:
        texts = {key: plain[key] for key in ("code", "template", "domain") if key in plain}
        cls = type("PardusConnectorError", (PardusConnectorError,), texts)
    return cls(**values)


def _simple(value: object) -> object:
    """A value that D-Bus can carry. Anything else, such as a path, becomes its text."""
    if isinstance(value, enum.Enum):
        return str(value.value)
    if isinstance(value, bool) or (isinstance(value, int) and -(2**63) <= value < 2**63):
        return value
    return value if isinstance(value, (str, float)) else str(value)


# --- D-Bus values ------------------------------------------------------------------------------


def variant(value: object):  # type: ignore[no-untyped-def]
    """A plain value as a ``GLib.Variant``."""
    from gi.repository import GLib

    match value:
        case bool():
            return GLib.Variant("b", value)
        case int():
            return GLib.Variant("x", value)
        case float():
            return GLib.Variant("d", value)
        case str():
            return GLib.Variant("s", value)
        case Mapping():
            return GLib.Variant("a{sv}", variants(value))
        case list() | tuple() if value and all(isinstance(item, Mapping) for item in value):
            return GLib.Variant("aa{sv}", [variants(item) for item in value])
        case list() | tuple() if all(isinstance(item, str) for item in value):
            return GLib.Variant("as", list(value))
    raise TypeError(f"D-Bus can't carry a {type(value).__name__}")


def variants(plain: Mapping[str, object]) -> dict[str, object]:
    """The values of a dictionary as ``GLib.Variant``, for a D-Bus ``a{sv}``."""
    return {key: variant(value) for key, value in plain.items()}


def variants_of(items: Iterable[Mapping[str, object]]) -> list[dict[str, object]]:
    """The same for a list of dictionaries, for a D-Bus ``aa{sv}``."""
    return [variants(item) for item in items]
