"""Utilities of the TUI package. See CONTRIBUTING.md for the convention."""

import curses

from pardus_connector.backends.utils import State
from pardus_connector.utils import Checker as _Checker
from pardus_connector.utils import Fixer as _Fixer

# Below this many colours, everything is shown without any.
COLOURS_MIN = 8

# How the states look. Each one is also written as a word, as not every terminal has colours. These are the values of
# a text console's own green, yellow and red, so that it shows them as they are meant.
STATE_STYLES = {
    State.CONNECTED: "#55ff55",
    State.CONNECTING: "#ffff55",
    State.DISCONNECTED: "",
    State.FAILED: "bold #ff5555",
    State.NOT_CONFIGURED: "",
}

# How wide the names of a profile's settings can be, so that there is room for the values.
NAMES_WIDTH = 22

# Empties a terminal, and begins at its top.
EMPTY_SCREEN = "\x1b[H\x1b[2J"

# polkit's side of asking for a password, and what an agent has to understand.
POLKIT_NAME = "org.freedesktop.PolicyKit1"
POLKIT_PATH = "/org/freedesktop/PolicyKit1/Authority"
POLKIT_INTERFACE = "org.freedesktop.PolicyKit1.Authority"
POLKIT_TIMEOUT = 5  # seconds
CANCELLED_ERROR = "org.freedesktop.PolicyKit1.Error.Cancelled"
AGENT_PATH = "/tr/org/pardus/connector/agent"
AGENT_INTERFACE = """<node><interface name="org.freedesktop.PolicyKit1.AuthenticationAgent">
  <method name="BeginAuthentication">
    <arg type="s" name="action_id" direction="in"/>
    <arg type="s" name="message" direction="in"/>
    <arg type="s" name="icon_name" direction="in"/>
    <arg type="a{ss}" name="details" direction="in"/>
    <arg type="s" name="cookie" direction="in"/>
    <arg type="a(sa{sv})" name="identities" direction="in"/>
  </method>
  <method name="CancelAuthentication"><arg type="s" name="cookie" direction="in"/></method>
</interface></node>"""
# How often somebody can try a password, as with sudo.
ATTEMPTS = 3
# What PAM asks for a password with. polkit's helper always does it in English.
PASSWORD_PROMPT = "Password:"

# What is chosen and what the keyboard gets to are inverted. Textual 2.1.2 leaves "reverse" out of lists and labels, so
# the colours are swapped, and without colours these are underlined. None of that is bold as well: a text console
# makes grey of bold black. A field has brackets, so that it can be seen.
STYLE = """
$wrong: #ff5555;
Screen { layout: vertical; }
#title { height: 1; background: $primary; color: $text; text-style: bold; padding: 0 1; }
Notice { height: auto; max-height: 14; padding: 0 1; display: none; }
Notice VerticalScroll { width: 1fr; height: auto; max-height: 14; }
Notice Label { height: auto; text-style: bold; }
Notice.-problem Label { color: $wrong; }
#working { height: 1; padding: 0 1; display: none; text-style: bold; }
#panes { height: 1fr; }
#sidebar { width: 30; height: 1fr; border: none; border-right: solid $foreground-muted; padding: 0; background: $background; }
#sidebar > .option-list--option { padding: 0 1; }
#sidebar > .option-list--option-disabled { color: $text; text-style: bold; }
#sidebar > .option-list--option-highlighted { background: $primary; color: $text; text-style: none; }
#sidebar:focus > .option-list--option-highlighted { background: $foreground; color: $background; text-style: none; }
App:nocolor #sidebar > .option-list--option-highlighted { text-style: underline; }
App:nocolor #sidebar:focus > .option-list--option-highlighted { text-style: bold underline; }
#nothing { height: 1fr; align: center middle; padding: 0 2; }
#nothing Static { width: auto; max-width: 100%; margin-bottom: 1; }
#nothing Button { width: auto; }
#details { height: 1fr; padding: 0 1; }
#details Static { height: auto; }
#ask { height: auto; margin-top: 1; display: none; }
#bar { height: 1; background: $panel; }
#bar .key { width: auto; height: 1; padding: 0 1; }
#bar .key:hover { background: $foreground; color: $background; }

Button { width: auto; min-width: 0; height: 1; border: none; background: $background; color: $foreground; text-style: bold; margin-right: 1; }
Button:hover, Button:focus { border: none; background: $foreground; background-tint: transparent 0%; color: $background; text-style: none; }
App:nocolor Button:focus { text-style: bold underline; }
Button.-active { border: none; tint: transparent 0%; }
Button:disabled { text-style: dim; }
Input { height: 1; border: none; padding: 0; background: $surface; width: 1fr; }
Input:focus { border: none; background: $panel; }
Select { height: 1; }
SelectCurrent, Select:focus > SelectCurrent { height: 1; border: none; padding: 0; background: $surface; }
Select:focus > SelectCurrent, Select:focus > SelectCurrent Static { background: $foreground; color: $background; text-style: none; }
App:nocolor Select:focus > SelectCurrent #label { text-style: bold underline; }
Select > SelectOverlay { border: solid $foreground; }
SelectOverlay > .option-list--option-highlighted, SelectOverlay:focus > .option-list--option-highlighted { background: $foreground; color: $background; text-style: none; }
App:nocolor SelectOverlay > .option-list--option-highlighted { text-style: bold underline; }

#editor { height: 1fr; }
#form { height: 1fr; padding: 0 1; }
.heading { height: 1; text-style: bold underline; margin-top: 1; }
Row { height: auto; }
Row .line { height: auto; }
Row .name { width: 25; padding-right: 1; height: auto; }
Row .content, .content Vertical { width: 1fr; height: auto; }
Row .problem { height: auto; padding-left: 25; color: $wrong; text-style: bold; display: none; }
Row .help { height: auto; padding-left: 25; color: $text-muted; display: none; }
Row.-wrong .name { color: $wrong; text-style: bold; }
Row:focus-within .name { text-style: bold; }
.bracket { width: 1; height: 1; }
.field { height: 1; }
#settings { height: auto; }
#lookup { height: auto; }
#buttons { height: auto; min-height: 1; padding: 0 1; }
#message { width: 1fr; height: auto; }

ModalScreen { align: center middle; }
.dialog { width: 70; max-width: 100%; height: auto; max-height: 100%; border: solid $foreground; padding: 0 1; background: $background; }
.dialog Static { height: auto; }
.dialog .question { margin-bottom: 1; }
.dialog .field { margin-bottom: 1; }
.dialog .answers { height: 1; }
.dialog DirectoryTree { height: 14; background: $background; }
.dialog DirectoryTree > .tree--cursor, .dialog DirectoryTree:focus > .tree--cursor { background: $foreground; color: $background; text-style: none; }
App:nocolor .dialog DirectoryTree:focus > .tree--cursor { text-style: bold underline; }
"""


class Fixer(_Fixer):
    """TUI-specific fixers. Empty for now."""


class Checker(_Checker):
    """TUI-specific checkers. What nobody knows about the terminal is taken for what most of them have."""

    @staticmethod
    def has_colours() -> bool:
        """Whether the terminal says that it has colours."""
        try:
            curses.setupterm()
            return curses.tigetnum("colors") >= COLOURS_MIN
        except curses.error:
            return True

    @staticmethod
    def has_second_screen() -> bool:
        """Whether what was in the terminal comes back once the view is gone. A text console has only one screen."""
        try:
            curses.setupterm()
            return curses.tigetstr("rmcup") is not None
        except curses.error:
            return True
