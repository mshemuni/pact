"""Constants and helpers of this package."""

from pardus_connector.connectors import Field, FieldKind
from pardus_connector.i18n import N_

# The name of this package's translations: /usr/share/locale/tr/LC_MESSAGES/pardus-connector-campus.mo.
TEXT_DOMAIN = "pardus-connector-campus"

# How many digits a student number has.
NUMBER_LENGTH = 8

# What both connectors ask for.
REALM = Field(
    "realm",
    FieldKind.TEXT,
    N_("Campus"),
    help=N_("The campus's name on the network, such as campus.example.edu."),
)


class Checker:
    """Says whether a value is right. It never raises."""

    @staticmethod
    def is_student_number(value: object) -> bool:
        return isinstance(value, str) and len(value) == NUMBER_LENGTH and value.isascii() and value.isdigit()
