"""The PAM hook: passes the name and password of a login to the PC on to the daemon (todo.md 1.6, #113).

``pam_exec`` runs it as root: ``python3 -I -m pardus_connector.login_hook``. The
package puts it into PAM with ``pam-auth-update``
(``system/pardus-connector.pam-config``), for the login screen and its unlock only
(Q89). The password is on its standard input.

It never holds up or refuses a login: it ends itself after a few seconds, PAM
ignores how it went, and problems only go to the journal. Without a profile
that uses the login, it does nothing.
"""

import configparser
import os
import signal
import sys
import syslog
from pathlib import Path

from pardus_connector import utils


def main() -> int:
    signal.alarm(utils.LOGIN_HOOK_TIMEOUT)  # it ends the program, whatever that waits for
    kind, service, user = (os.environ.get(name, "") for name in ("PAM_TYPE", "PAM_SERVICE", "PAM_USER"))
    os.environ.clear()  # PAM's environment can be the user's: it must not say which bus or library is used
    if os.geteuid() != 0 or kind not in utils.LOGIN_HOOK_TYPES or service not in utils.LOGIN_SERVICES or not user:
        return 0
    if not is_used():
        return 0
    syslog.openlog("pardus-connector", 0, syslog.LOG_AUTHPRIV)
    try:
        password = sys.stdin.buffer.read().rstrip(b"\0").decode()
        if password:
            pass_on(user, password)
    except Exception as error:  # noqa: BLE001 - whatever it is, the login goes on
        # Only what kind of error: its text could have the password.
        syslog.syslog(syslog.LOG_ERR, f"the login could not be passed on for the network: {describe(error)}")
    return 0


def is_used() -> bool:
    """Whether there is a profile that uses the login. Those of connectors from other packages say so in their file (#122)."""
    for path in Path(utils.PROFILE_DIR).glob(f"*{utils.PROFILE_SUFFIX}"):
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, configparser.Error):
            continue  # the daemon reports it
        connector, mark = (parser.get(utils.PROFILE_SECTION, key, fallback="").strip() for key in ("connector", utils.LOGIN_KEY))
        if connector == utils.DOMAIN_LOGIN or mark == "yes":
            return True
    return False


def pass_on(user: str, password: str) -> None:
    """Give the login to the daemon, if it is running. Raises ``GLib.Error``."""
    from gi.repository import Gio, GLib

    from pardus_connector.daemon import utils as daemon_utils

    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
    bus.call_sync(
        daemon_utils.BUS_NAME, daemon_utils.OBJECT_PATH, daemon_utils.INTERFACE, "LogIn",
        GLib.Variant("(ss)", (user, password)), GLib.VariantType("(b)"),
        Gio.DBusCallFlags.NO_AUTO_START, int(utils.LOGIN_HOOK_ANSWER * 1000), None,
    )  # fmt: skip


def describe(error: Exception) -> str:
    """What went wrong, without the error's own text: D-Bus's name for it if it has one."""
    if type(error).__name__ != "GError" and type(error).__name__ != "Error":
        return type(error).__name__
    from gi.repository import Gio

    return Gio.dbus_error_get_remote_error(error) or f"{error.domain} {error.code}"  # type: ignore[attr-defined]


if __name__ == "__main__":
    sys.exit(main())
