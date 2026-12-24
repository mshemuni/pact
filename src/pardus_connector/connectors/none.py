"""The "No authentication" connector (todo.md 1.2).

pardus-connector removes its own 802.1X settings from a target and leaves the connection
to NetworkManager (Q17): open and WPA-Personal Wi-Fi and every other setting
stay NetworkManager's.
"""

from collections.abc import Mapping

from pardus_connector.connectors.base import Connector, EapSettings
from pardus_connector.connectors.utils import Scope
from pardus_connector.i18n import N_


class NoAuth(Connector):
    """No 802.1X: ``build()`` returns ``None``, so the backend removes pardus-connector's profile."""

    name = "none"
    label = N_("No authentication")
    scopes = frozenset({Scope.MACHINE, Scope.USER})
    fields = ()

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings | None:
        return None
