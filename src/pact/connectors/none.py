"""The "No authentication" connector (todo.md 1.2).

pact removes its own 802.1X settings from a target and leaves the connection
to NetworkManager (Q17): open and WPA-Personal Wi-Fi and every other setting
stay NetworkManager's.
"""

from collections.abc import Mapping

from pact.connectors.base import Connector, EapSettings
from pact.connectors.utils import Scope
from pact.i18n import N_


class NoAuth(Connector):
    """No 802.1X: ``build()`` returns ``None``, so the backend removes pact's profile."""

    name = "none"
    label = N_("No authentication")
    scopes = frozenset({Scope.MACHINE, Scope.USER})
    fields = ()

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings | None:
        return None
