"""Utilities of the connectors package. See CONTRIBUTING.md for the convention."""

from pact.utils import Checker as _Checker
from pact.utils import Fixer as _Fixer

# Python entry-point group that lists connectors, pact's own and third-party ones.
ENTRY_POINT_GROUP = "pact.connectors"

# The ways UserPassword can send a username and password: choice -> (EAP method, inner method).
PASSWORD_METHODS = {
    "peap-mschapv2": ("peap", "mschapv2"),
    "ttls-pap": ("ttls", "pap"),
    "ttls-mschapv2": ("ttls", "mschapv2"),
}
# PEAP with MSCHAPv2 is the usual choice with Active Directory (todo.md 1.5).
DEFAULT_PASSWORD_METHOD = "peap-mschapv2"


class Fixer(_Fixer):
    """Connector-specific fixers. Empty for now."""


class Checker(_Checker):
    """Connector-specific checkers. Empty for now."""
