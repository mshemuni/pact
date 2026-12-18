"""Auth connectors: one class per way to authenticate (todo.md 1.3, 2.2)."""

from pact.connectors.base import (
    Connector,
    EapMethod,
    EapSettings,
    Field,
    FieldKind,
    InnerMethod,
    Problem,
    Scope,
    discover,
)

__all__ = [
    "Connector",
    "EapMethod",
    "EapSettings",
    "Field",
    "FieldKind",
    "InnerMethod",
    "Problem",
    "Scope",
    "discover",
]
