"""pardus-connector's settings: the system-wide ones (todo.md 2.6, Q50), and the language (3.5, Q73, Q76).

The system-wide ones are in ``utils.SETTINGS_FILE``, ``/etc/pardus-connector/pardus-connector.ini``, which an
administrator writes or a management tool deploys::

    [general]
    language = tr

    [connections]
    cable_prefix = CORP

The file is optional and holds no secrets, so every user may read it. Nothing
wrong with it ever stops pardus-connector: the problem is logged and the default is used,
because a bad setting must never keep a machine off the network.

The language is for the clients; the daemon doesn't use it. A user can also set
it in a file of their own, ``~/.config/pardus-connector/pardus-connector.ini``,
where nothing else counts. ``choose_language()`` reads both files.
"""

import configparser
import logging
import os
from dataclasses import dataclass
from pathlib import Path

from pardus_connector import ini, utils
from pardus_connector.connectors import Problem
from pardus_connector.i18n import N_, resolve_language
from pardus_connector.utils import Checker

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Settings:
    """The settings that the daemon uses, each with its default."""

    cable_prefix: str = utils.CABLE_PREFIX  # cable connections are named <prefix>-<interface> (Q52)


def load() -> Settings:
    """The settings in ``utils.SETTINGS_FILE``, with the default for each that is missing, blank or wrong. Never raises.

    The whole file is ignored if it can't be read, or if someone other than
    root could change it, as profile files are refused (Q53).
    """
    path = Path(utils.SETTINGS_FILE)
    parser = ini.new_parser()
    try:
        parser.read_string(ini.read_safely(path), source=str(path))
    except FileNotFoundError:
        return Settings()
    except ini.UnsafeFile:
        log.error("ignoring %s: it must be a regular file that only root can change", path)
        return Settings()
    except (OSError, UnicodeDecodeError, configparser.Error) as error:
        log.error("ignoring %s: it can't be read: %s", path, ini.reason(error))
        return Settings()

    for section in parser.sections():
        if section not in utils.KNOWN_SETTINGS:
            log.warning("%s: ignoring the unknown section [%s]", path, section)
            continue
        for key in parser[section]:
            if key not in utils.KNOWN_SETTINGS[section]:
                log.warning("%s: ignoring the unknown setting %s in [%s]", path, key, section)

    prefix = parser.get(utils.CONNECTIONS_SECTION, utils.CABLE_PREFIX_KEY, fallback="").strip()
    if prefix and not Checker.is_cable_prefix(prefix):
        log.error(
            "%s: %s = %r is not 1 to %d letters, digits, '.', '_' or '-'; using %r",
            path, utils.CABLE_PREFIX_KEY, prefix, utils.CABLE_PREFIX_MAX, utils.CABLE_PREFIX,
        )  # fmt: skip
        prefix = ""
    return Settings(cable_prefix=prefix or utils.CABLE_PREFIX)


def choose_language(option: str | None = None) -> tuple[str, list[Problem]]:
    """The language a client speaks, ``"en"`` or ``"tr"``, and what is wrong with the settings files it read.

    The first of these that gives one (Q27, Q76): ``option``, which is the
    CLI's ``--language``; the user's own file; the system-wide file; the
    locale; English. In a file, ``auto`` and no setting leave it to the next
    step. As ``option``, ``auto`` means the locale, whatever the files say.

    A problem's field is the file's path. A missing file is none, because both
    are optional. Raises ``ValueError`` only for a wrong ``option``.
    """
    if option is not None:
        return resolve_language(option), []
    problems: list[Problem] = []
    for path, own in ((user_file(), True), (Path(utils.SETTINGS_FILE), False)):
        if path is None:
            continue
        setting, found = _language_in(path, own)
        problems += found
        if setting != utils.AUTO_LANGUAGE:
            return setting, problems
    return resolve_language(), problems


def user_file() -> Path | None:
    """The running user's own settings file, which may not exist. ``None`` if they have no home directory."""
    directory = os.environ.get(utils.USER_CONFIG_VARIABLE, "")
    if os.path.isabs(directory):  # any other is to be ignored, says the XDG specification
        return Path(directory) / utils.USER_SETTINGS_FILE
    try:
        return Path.home() / utils.USER_CONFIG_DIR / utils.USER_SETTINGS_FILE
    except RuntimeError:
        return None


def _language_in(path: Path, own: bool) -> tuple[str, list[Problem]]:
    """The language set in one file, ``auto`` if none is, and the file's problems. ``own``: it is the user's file."""
    parser = ini.new_parser()
    try:
        parser.read_string(ini.read_safely(path, private_group=own), source=str(path))
    except FileNotFoundError:
        return utils.AUTO_LANGUAGE, []
    except ini.UnsafeFile:
        only_root = N_("must be a regular file that only root can change")
        only_user = N_("must be a regular file that only you or root can change")
        return utils.AUTO_LANGUAGE, [Problem(str(path), only_user if own else only_root)]
    except (OSError, UnicodeDecodeError, configparser.Error) as error:
        return utils.AUTO_LANGUAGE, [Problem(str(path), N_("can't be read: {reason}"), {"reason": ini.reason(error)})]

    problems = []
    if own:  # the daemon logs those in the system-wide file
        others = [f"[{section}] {key}" for section in parser.sections() for key in parser[section]]
        others = [name for name in others if name != f"[{utils.GENERAL_SECTION}] {utils.LANGUAGE_KEY}"]
        if others:
            template = N_("only [general] language can be set here; ignoring {settings}")
            problems.append(Problem(str(path), template, {"settings": ", ".join(others)}))

    setting = parser.get(utils.GENERAL_SECTION, utils.LANGUAGE_KEY, fallback="").strip().lower() or utils.AUTO_LANGUAGE
    if setting != utils.AUTO_LANGUAGE and setting not in utils.LANGUAGES:
        problems.append(Problem(str(path), N_("language must be auto, en or tr")))
        setting = utils.AUTO_LANGUAGE
    return setting, problems
