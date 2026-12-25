"""What the GUI and the TUI show of the profiles: the list, and one profile's page. Every text is safe to show on a line."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from pardus_connector.backends.utils import State, TargetKind
from pardus_connector.client import CertificateInfo, ConnectorInfo, ProfileInfo
from pardus_connector.connectors import Field, Problem
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.frontends import notices
from pardus_connector.frontends.form import to_give_again
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.i18n import N_
from pardus_connector.profiles import Profile

Rows = Sequence[tuple[str, str]]  # what each thing is, and its value


@dataclass(frozen=True)
class Known:
    """What is known of a profile besides its status: its settings, or why there are none."""

    profile: Profile | None = None
    problems: Sequence[Problem] = field(default_factory=tuple)  # with a stored profile's file, or what differs from a lock


@dataclass(frozen=True)
class SettingsPart:
    """A profile's settings on its page, without its secrets."""

    rows: Rows = ()
    lines: Sequence[str] = ()  # what there is to say instead of them, or after them
    question: str = ""  # why there are none, if a password shows them


@dataclass(frozen=True)
class Page:
    """A profile's page."""

    name: str
    own: bool
    state: State | None
    status: str
    advice: str  # what to do about a refused login. Empty if a new password is asked for, or there is nothing to do
    about: Rows
    settings: SettingsPart
    certificates: Sequence[tuple[str, Sequence[str]]]  # each with what there is to know about it
    secrets: Rows  # what to ask for after the network refused somebody (Q70): each setting, and what it is called


def page(
    texts: Texts, info: ProfileInfo, connector: ConnectorInfo | None, certificates: Iterable[CertificateInfo], known: Known | None
) -> Page:  # fmt: skip
    """A profile's page. ``known`` is ``None`` while its settings are being read."""
    secrets = [(each.name, connector.text(each.label, texts.language)) for each in to_give_again(info, connector) if connector is not None]
    about = [
        (texts.text(N_("Network")), Fixer.to_printable(texts.network(info.target))),
        (texts.text(N_("For")), Fixer.to_printable(texts.owner(info))),
        (texts.text(N_("Connector")), _label(texts, info, connector)),
    ]
    lines = [notices.certificate(texts, each) for each in certificates if info.name in each.profiles]
    return Page(
        name=Fixer.to_printable(info.name),
        own=info.own,
        state=info.status.state if info.status is not None else None,
        status=Fixer.to_printable(texts.status(info.status)),
        advice="" if secrets else Fixer.to_printable(texts.what_to_do(info, connector) or ""),
        about=about,
        settings=_settings(texts, info, connector, known),
        certificates=[(Fixer.to_printable(title), [Fixer.to_printable(line) for line in rest]) for title, rest in lines],
        secrets=secrets,
    )


def _label(texts: Texts, info: ProfileInfo, connector: ConnectorInfo | None) -> str:
    return Fixer.to_printable(connector.text(connector.label, texts.language) if connector is not None else info.connector or "?")


def _settings(texts: Texts, info: ProfileInfo, connector: ConnectorInfo | None, known: Known | None) -> SettingsPart:
    if known is None:
        return SettingsPart(lines=[texts.text(N_("Reading…"))])
    if known.profile is None and known.problems:
        return SettingsPart(lines=[Fixer.to_printable(f"{each.field}: {each.message(texts.language)}") for each in known.problems])
    if known.profile is None:
        # One's own only need a password from another PC, such as with ``ssh -X``.
        own, others = N_("Showing the settings needs your password."), N_("Only administrators can see the settings of this profile.")
        return SettingsPart(question=texts.text(own if info.own else others))
    rows, settings = [], known.profile.settings
    for each in connector.fields if connector is not None else ():
        if each.name in settings and not each.secret:  # the daemon never sends one; don't rely on it
            rows.append((connector.text(each.label, texts.language), shown(texts, each, settings[each.name])))
    warning = notices.lock_warning(texts, info.name, known.problems)
    lines = [] if rows else [texts.text(N_("This profile has no settings."))]
    return SettingsPart(rows, [*lines, *([Fixer.to_printable(warning)] if warning else [])])


def shown(texts: Texts, field: Field, value: object) -> str:
    """A setting's value."""
    return Fixer.to_printable(texts.file(value) if field.kind is FieldKind.FILE else texts.value(value))


# --- the list -------------------------------------------------------------------------------------------


def in_order(infos: Iterable[ProfileInfo]) -> list[ProfileInfo]:
    """The profiles network by network: the cables first, then Wi-Fi, and at the end the profiles whose file can't be read."""

    def place(info: ProfileInfo) -> tuple[int, str, str]:
        if info.target is None:
            return len(TargetKind), "", info.name
        return list(TargetKind).index(info.target.kind), info.target.name, info.name

    return sorted(infos, key=place)


def heading(texts: Texts, info: ProfileInfo) -> str:
    """The network's name, above its first profile."""
    return Fixer.to_printable(texts.network(info.target)) if info.target is not None else texts.text(N_("Unknown network"))


def summary(texts: Texts, info: ProfileInfo) -> str:
    """Whom a profile is for and how it does, such as ``alice, connected``."""
    state = texts.state(info.status)
    if info.broken:
        state = texts.text(N_("{state} (broken file)"), state=state)
    return Fixer.to_printable(f"{texts.owner(info)}, {state}")
