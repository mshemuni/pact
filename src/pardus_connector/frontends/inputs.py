"""What a form asks for one of a connector's settings (todo.md 2.3): the GUI and the TUI each have a widget for every kind.

A connector from another package needs no code here.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from pardus_connector.client import ConnectorInfo
from pardus_connector.connectors import Field
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.frontends import pages
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Kind
from pardus_connector.i18n import N_


@dataclass(frozen=True)
class Question:
    """What a form shows for one setting."""

    kind: Kind
    name: str
    help: str = ""
    value: object = None  # what it shows at first. A text for ``NOTHING``, and yes or no for ``SWITCH``
    default: str = ""  # what counts while it is blank, to be shown there
    options: Sequence[tuple[object, str]] = ()  # of a ``CHOICE``: the values with their texts


def question(texts: Texts, connector: ConnectorInfo, field: Field, value: object, *, locked: bool = False, stored: bool = False) -> Question:
    """What to ask for a connector's setting. ``stored`` is for a secret that the profile may have already."""
    name = connector.text(field.label, texts.language)
    help = connector.text(field.help, texts.language)
    default = texts.text(N_("Default: {value}"), value=texts.value(field.default)) if field.default is not None else ""
    if locked:
        return Question(Kind.NOTHING, name, help, pages.shown(texts, field, value))
    if field.secret:
        if stored:
            help = " ".join((help, texts.text(N_("Leave it empty to keep the stored one.")))).strip()
        return Question(Kind.SECRET, name, help, value)
    if field.kind is FieldKind.BOOLEAN:
        return Question(Kind.SWITCH, name, help, bool(field.default if value is None else value))
    if field.kind is FieldKind.CHOICE:
        options: list[tuple[object, str]] = [(each, each) for each in field.choices]
        if not field.required or value is None:
            options.insert(0, (None, default or texts.text(N_("Not chosen"))))
        return Question(Kind.CHOICE, name, help, value, options=options)
    if field.kind is FieldKind.FILE:
        return Question(Kind.FILE, name, help, value)
    return Question(Kind.TEXT, name, help, value, default)
