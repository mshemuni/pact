"""Utilities of the connectors package. See CONTRIBUTING.md for the convention."""

from pact.utils import Checker as _Checker
from pact.utils import Fixer as _Fixer

# Python entry-point group that lists connectors, pact's own and third-party ones.
ENTRY_POINT_GROUP = "pact.connectors"


class Fixer(_Fixer):
    """Connector-specific fixers. Empty for now."""


class Checker(_Checker):
    """Connector-specific checkers. Empty for now."""
