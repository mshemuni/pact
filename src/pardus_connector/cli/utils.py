"""Utilities of the CLI package. See CONTRIBUTING.md for the convention."""

from pardus_connector.connectors.utils import FieldKind
from pardus_connector.i18n import N_
from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer

# Exit codes. Click uses 2 for wrong usage as well.
SUCCESS = 0
FAILURE = 1  # something failed, or `check` found a problem
WRONG_USAGE = 2

# Click's variable that is set when the shell asks for completions.
COMPLETE_VARIABLE = "_PARDUS_CONNECTOR_COMPLETE"

# polkit's agent that asks for a password in a terminal, in Debian's package polkitd,
# and how many seconds it may take to start.
AGENT = "pkttyagent"
AGENT_TIMEOUT = 5

# Click's own texts, for xgettext. Click translates them with gettext's default domain, which run() sets to
# pardus-connector's.
CLICK_TEXTS = (
    N_("Usage:"),
    N_("Options"),
    N_("Commands"),
    N_("Show this message and exit."),
    N_("Error: {message}"),
    N_("Try '{command} {option}' for help."),
    N_("Missing command."),
    N_("Missing argument"),
    N_("No such command {name!r}."),
    N_("No such option: {name}"),
    N_("Option {name!r} does not take a value."),
    N_("Option {name!r} requires an argument."),
    N_("Error: {e.message}"),
)

# Where Click keeps an option's value for a connector's setting: the start of a name that no option of
# pardus-connector's own has. One for a value given, one for a secret to ask for.
GIVEN_PREFIX = "setting "
ASKED_PREFIX = "ask "

# What the help shows as the value of a setting of each kind.
METAVARS = {
    FieldKind.TEXT: N_("TEXT"),
    FieldKind.NUMBER: N_("NUMBER"),
    FieldKind.BOOLEAN: N_("YES|NO"),
    FieldKind.FILE: N_("FILE"),
}


class Fixer(_Fixer):
    """CLI-specific fixers. Empty for now."""


class Checker(_Checker):
    """CLI-specific checkers. Empty for now."""
