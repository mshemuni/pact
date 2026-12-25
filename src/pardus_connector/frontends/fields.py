"""The settings of a profile, from what somebody typed or chose for a connector's fields (todo.md 2.3)."""

from collections.abc import Mapping
from pathlib import Path

from pardus_connector.client import ConnectorInfo
from pardus_connector.connectors import Field, Problem
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Checker, Fixer
from pardus_connector.i18n import N_


def typed(texts: Texts, field: Field, text: str) -> object:
    """What was typed, as the field's type. Raises ``ValueError``; ``wrong`` then says what is wrong with it."""
    if field.secret:
        if not Checker.is_secret(text):
            raise ValueError("a secret that can't be stored")
        return text
    if field.kind is FieldKind.BOOLEAN:
        word = text.strip().lower()
        for value in (True, False):
            if word == texts.value(value).lower():
                return value
        return Fixer.to_boolean(text)
    if field.kind is FieldKind.NUMBER:
        return Fixer.to_number(text)
    if field.kind is FieldKind.CHOICE and text not in field.choices:
        raise ValueError("not one of the choices")
    if field.kind is FieldKind.FILE and text.strip():
        return str(Path(text).expanduser()) if text.startswith("~") else text
    return text


def wrong(field: Field) -> Problem:
    """What to say about a text that ``typed`` doesn't take."""
    if field.secret:
        return Problem(field.name, N_("can't hold control characters, or start or end with a space"))
    if field.kind is FieldKind.BOOLEAN:
        return Problem(field.name, N_("must be yes or no"))
    if field.kind is FieldKind.NUMBER:
        return Problem(field.name, N_("must be a number"))
    return Problem(field.name, N_("must be one of: {choices}"), {"choices": ", ".join(field.choices)})


def kept(settings: Mapping[str, object], before: ConnectorInfo, after: ConnectorInfo) -> dict[str, object]:
    """The settings that a profile keeps when it gets another connector: those that both have, with a value that fits."""
    kinds = {field.name: field.kind for field in before.fields}
    fields = {field.name: field for field in after.fields}
    return {
        key: value for key, value in settings.items()
        if key in fields and fields[key].kind is kinds.get(key) and (not fields[key].choices or value in fields[key].choices)
    }  # fmt: skip
