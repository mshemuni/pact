"""What an administrator sets for new profiles: default values, and settings locked to them (#128, todo.md 2.6).

Both are in the system-wide settings file (``pardus_connector/settings.py``)::

    [defaults]
    server_name = radius.example.org
    ca_cert = /etc/pardus-connector/radius-ca.pem

    [defaults wifi]
    server_name = wifi-radius.example.org

    [defaults enrolled-certificate]
    template = PardusMachine

    [locked]
    settings = server_name, ca_cert, check_server

A default goes by the name of a connector's field. One for a connector comes
before one for a kind of network, and that before ``[defaults]`` (Q107). It fills in a new profile's
form, where it can be changed, and never changes a stored profile. Everyone may
read the file, so a default is never a secret or a private key.

A locked setting has its default, or else the connector's own, in every profile
that is saved from now on, whoever saves it. A stored profile is applied as it
is, whatever is locked (Q104).

Only the daemon reads this, each time it is asked, so a change of the file
counts at once. It gives the front ends what counts for their form.
"""

import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pardus_connector import settings, utils
from pardus_connector.backends.utils import TargetKind
from pardus_connector.connectors import Connector, Field, Problem
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.i18n import N_
from pardus_connector.settings import Settings
from pardus_connector.utils import Fixer

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Defaults:
    """What a new profile starts with, for one connector on one kind of network."""

    values: Mapping[str, object] = field(default_factory=dict, hash=False)  # by field; each locked one has its value here
    locked: frozenset[str] = frozenset()  # the fields that can't be changed
    problems: tuple[Problem, ...] = ()  # why no profile can be saved until an administrator corrects the file


class Presets:
    """The administrator's defaults and locks, for the installed connectors. Any thread may use it."""

    def __init__(self, connectors: Callable[[], Mapping[str, type[Connector]]]) -> None:
        self._connectors = connectors
        self._logged: list[settings.Message] = []

    def get(self, connector: type[Connector], kind: TargetKind) -> Defaults:
        """What counts for a profile with this connector on this kind of network.

        If the file can't be read, nobody can tell what is locked. The same
        goes for a locked setting whose default is wrong. Then there are
        ``problems``, so that a typo never lifts a lock.
        """
        current = self._read()
        if current.problem is not None:
            return Defaults(problems=(current.problem,))
        texts, values, locked, problems = _texts(current, kind, connector.name), {}, set(), []
        for f in filter(_can_have_default, connector.fields):
            try:
                value = _typed(f, texts[f.name]) if f.name in texts else None
            except ValueError:
                if f.name in current.locked:
                    message = N_("the default of the locked setting {setting} is wrong")
                    problems.append(Problem(str(utils.SETTINGS_FILE), message, {"setting": f.name}))
                continue
            if value is None and f.name in current.locked:
                value = f.default
            if value is None:
                continue
            values[f.name] = value
            if f.name in current.locked:
                locked.add(f.name)
        return Defaults(values, frozenset(locked), tuple(problems))

    def problems(self, connector: type[Connector], kind: TargetKind, given: Mapping[str, object]) -> list[Problem]:
        """Why a profile with these settings can't be saved: they differ from a locked value, or the file is wrong.

        A file is the same if its content is: profiles have copies of their files (Q42).
        """
        defaults = self.get(connector, kind)
        if defaults.problems:
            return list(defaults.problems)
        problems, actual = [], connector().with_defaults(given)
        for f in connector.fields:
            if f.name not in defaults.locked:
                continue
            value, wanted = actual[f.name], defaults.values[f.name]
            if f.kind is FieldKind.FILE:
                content = _content(wanted)
                if content is None:
                    message = N_("an administrator locked this setting to a file that can't be read: {path}")
                    problems.append(Problem(f.name, message, {"path": wanted}))
                    continue
                value, wanted = _content(value), content
            if value != wanted:
                message = N_("an administrator locked this setting, and it must have the locked value")
                problems.append(Problem(f.name, message, locked=True))
        return problems

    def _read(self) -> Settings:
        """The file as it is now. What is wrong with it is logged when that is new, and not at each request."""
        current, messages = settings.read()
        messages += self._mistakes(current)
        if messages != self._logged:
            self._logged = messages
            settings.say(messages)
        return current

    def _mistakes(self, current: Settings) -> Iterable[settings.Message]:
        """The lines that don't count, each without its value: it could be a secret."""
        path, connectors = utils.SETTINGS_FILE, self._connectors()
        all_fields: dict[str, list[Field]] = {}
        for connector in connectors.values():
            for f in connector.fields:
                all_fields.setdefault(f.name, []).append(f)
        for section, texts in current.defaults.items():
            fields, nobody = all_fields, "no installed connector has this setting"
            whose = section.removeprefix(utils.DEFAULTS_SECTION).strip()
            if whose and whose not in set(TargetKind):
                if whose not in connectors:
                    yield logging.WARNING, f"{path}: ignoring the section [{section}]: no connector named {whose} is installed"
                    continue
                fields, nobody = {f.name: [f] for f in connectors[whose].fields}, "this connector has no such setting"
            for name, text in texts.items():
                if name not in fields:
                    yield logging.WARNING, f"{path}: ignoring {name} in [{section}]: {nobody}"
                    continue
                usable = [f for f in fields[name] if _can_have_default(f)]
                if not usable:
                    yield logging.ERROR, f"{path}: ignoring {name} in [{section}]: a secret or a private key can't have a default, because everyone may read this file"  # fmt: skip
                elif text.strip() and not any(map(_fits, usable, [text] * len(usable))):
                    yield logging.ERROR, f"{path}: {name} in [{section}] is wrong: {_expected(usable[0])}"
                elif text.strip() and usable[0].kind is FieldKind.FILE and not Path(text.strip()).is_file():
                    yield logging.WARNING, f"{path}: {name} in [{section}]: there is no such file"
        for name in current.locked:
            if name not in all_fields:
                yield logging.ERROR, f"{path}: can't lock {name}: no installed connector has this setting"
                continue
            having = {key: f for key, c in connectors.items() for f in c.fields if f.name == name and _can_have_default(f)}
            for kind in TargetKind:
                without = [key for key, f in having.items() if f.default is None and name not in _texts(current, kind, key)]
                if len(without) == len(having):
                    yield logging.ERROR, f"{path}: {name} isn't locked for {kind.value} networks: it has no default there"
                elif without:
                    names = ", ".join(sorted(without))
                    yield logging.WARNING, f"{path}: {name} isn't locked for {kind.value} networks with {names}: it has no default there"  # fmt: skip


def _texts(current: Settings, kind: TargetKind, connector: str) -> dict[str, str]:
    """The defaults for a connector on one kind of network, as written. A blank one counts as none."""
    found: dict[str, str] = {}
    for whose in ("", kind.value, connector):  # the last one counts
        section = f"{utils.DEFAULTS_SECTION} {whose}".strip()
        found |= {name: text.strip() for name, text in current.defaults.get(section, {}).items() if text.strip()}
    return found


def _can_have_default(f: Field) -> bool:
    return not f.secret and not f.private


def _typed(f: Field, text: str) -> object:
    """A default as its field's type. Raises ``ValueError``."""
    text = text.strip()
    if f.kind is FieldKind.BOOLEAN:
        return Fixer.to_boolean(text)
    if f.kind is FieldKind.NUMBER:
        return Fixer.to_number(text)
    if f.kind is FieldKind.CHOICE and text not in f.choices:
        raise ValueError("not one of the choices")
    if f.kind is FieldKind.FILE and not Path(text).is_absolute():
        raise ValueError("not an absolute path")
    return text


def _fits(f: Field, text: str) -> bool:
    try:
        _typed(f, text)
    except ValueError:
        return False
    return True


def _expected(f: Field) -> str:
    """What a default must be, for the log."""
    if f.kind is FieldKind.CHOICE:
        return f"it must be one of: {', '.join(f.choices)}"
    return {
        FieldKind.BOOLEAN: "it must be yes or no",
        FieldKind.NUMBER: "it must be a number",
        FieldKind.FILE: "it must be the file's whole path, starting with /",
    }.get(f.kind, "it doesn't fit")


def _content(path: object) -> bytes | None:
    """What is in a file, or ``None`` if there is none or it can't be read."""
    if Connector.is_missing(path):
        return None
    try:
        return Path(path).read_bytes()  # type: ignore[arg-type]
    except (OSError, ValueError):
        return None
