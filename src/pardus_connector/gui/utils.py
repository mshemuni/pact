"""Utilities of the GUI package. See CONTRIBUTING.md for the convention."""

from pardus_connector.backends.utils import State, TargetKind
from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer

# The name of the program for the desktop. Its menu entry and its icon are called the same, so that they are found.
APP_ID = "tr.org.pardus.connector.gui"

# The window's size at first, and the list's width, in pixels.
WINDOW_SIZE = (900, 640)
LIST_WIDTH = 270
# The spaces between things that belong together, between others, and around a page.
SMALL, SPACE, MARGIN = 6, 12, 24

# After so many new objects, Python looks for those that nobody needs any more. A form with its settings makes some
# thousands, and looking through all of them takes about 25 ms.
OBJECTS_MAX = 10_000

# The icons, by names that every icon theme has or takes from Adwaita, which GTK brings.
NETWORK_ICONS = {TargetKind.WIRED: "network-wired-symbolic", TargetKind.WIFI: "network-wireless-symbolic"}
STATE_ICONS = {
    State.CONNECTED: "object-select-symbolic",
    State.CONNECTING: "content-loading-symbolic",
    State.DISCONNECTED: "network-offline-symbolic",
    State.FAILED: "dialog-error-symbolic",
    State.NOT_CONFIGURED: "action-unavailable-symbolic",
}
UNKNOWN_ICON = "dialog-question-symbolic"
NEW_ICON = "list-add-symbolic"
CHANGE_ICON = "document-edit-symbolic"
CONNECT_ICON = "network-transmit-receive-symbolic"
APPLY_ICON = "view-refresh-symbolic"
DELETE_ICON = "user-trash-symbolic"
CLOSE_ICON = "window-close-symbolic"
CLEAR_ICON = "edit-clear-symbolic"
FILE_ICON = "document-open-symbolic"
LOCK_ICON = "changes-prevent-symbolic"
WARNING_ICON = "dialog-warning-symbolic"
INFORMATION_ICON = "dialog-information-symbolic"

# What the default theme and the ones that people choose don't have. The colours are those of the theme.
STYLE = """
.pc-title { font-size: 150%; font-weight: bold; }
.pc-heading { font-weight: bold; }
.pc-help { font-size: 88%; opacity: 0.75; }
.pc-problem { color: @error_color; }
.pc-section { padding: 12px; }
.pc-notice { padding: 6px 12px; border-bottom: 1px solid @borders; }
.pc-list row { padding: 6px 12px; }
.pc-network { padding: 12px 12px 3px 12px; }
"""


class Fixer(_Fixer):
    """GUI-specific fixers. Empty for now."""


class Checker(_Checker):
    """GUI-specific checkers. Empty for now."""
