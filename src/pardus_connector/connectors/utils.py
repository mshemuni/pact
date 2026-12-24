"""Utilities of the connectors package. See CONTRIBUTING.md for the convention."""

import enum

from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer
from pardus_connector.utils import Part


class Scope(enum.StrEnum):
    """Who authenticates (todo.md 1.2)."""

    MACHINE = "machine"
    USER = "user"


class FieldKind(enum.StrEnum):
    """What kind of value a setting takes. Front ends pick their input widget from it."""

    TEXT = "text"
    NUMBER = "number"
    BOOLEAN = "boolean"  # yes/no
    CHOICE = "choice"
    FILE = "file"  # path to an existing file


class EapMethod(enum.StrEnum):
    TLS = "tls"
    PEAP = "peap"
    TTLS = "ttls"


class InnerMethod(enum.StrEnum):
    """The inner method of PEAP or TTLS."""

    MSCHAPV2 = "mschapv2"
    PAP = "pap"


# Which inner methods each tunnelled method allows (todo.md 1.2: PEAP-MSCHAPv2, EAP-TTLS/PAP).
INNER_METHODS = {
    EapMethod.PEAP: {InnerMethod.MSCHAPV2},
    EapMethod.TTLS: {InnerMethod.PAP, InnerMethod.MSCHAPV2},
}

# Which setting of the Certificate connector a finding about each part of a client certificate is reported on.
FIELD_OF_PART = {
    Part.CERTIFICATE: "client_cert",
    Part.KEY: "private_key",
    Part.PASSWORD: "private_key_password",
}

# Python entry-point group that lists connectors, pardus-connector's own and third-party ones.
ENTRY_POINT_GROUP = "pardus_connector.connectors"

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
