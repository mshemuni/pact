"""pardus-connector's settings: the system-wide ones (todo.md 2.6, Q50, #128), and the language (3.5, Q73, Q76).

The system-wide ones are in ``utils.SETTINGS_FILE``, ``/etc/pardus-connector/pardus-connector.ini``, which an
administrator writes or a management tool deploys::

    [general]
    language = tr

    [connections]
    cable_prefix = CORP

    [defaults]
    server_name = radius.example.org

    [locked]
    settings = server_name, check_server

The file is optional and holds no secrets, so every user may read it. Nothing
wrong with it ever stops pardus-connector: the problem is logged and the default is used,
because a bad setting must never keep a machine off the network. Only creating
and changing profiles waits until the file can be read again, because nobody
can tell what is locked (``pardus_connector/presets.py``).

The language is for the clients; the daemon doesn't use it. A user can also set
it in a file of their own, ``~/.config/pardus-connector/pardus-connector.ini``,
where nothing else counts. ``choose_language()`` reads both files.
"""

import configparser
import logging
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pardus_connector import ini, utils
from pardus_connector.backends.utils import TargetKind
from pardus_connector.connectors import Problem
from pardus_connector.i18n import N_, resolve_language
from pardus_connector.utils import Checker

log = logging.getLogger(__name__)

# Something to log about the file: the level and the text.
Message = tuple[int, str]


@dataclass(frozen=True)
class Settings:
    """The settings that the daemon uses, each with its default."""

    cable_prefix: str = utils.CABLE_PREFIX  # cable connections are named <prefix>-<interface> (Q52)
    # As written, for ``pardus_connector.presets`` (#128): the defaults by section and name, and the locked settings.
    defaults: Mapping[str, Mapping[str, str]] = field(default_factory=dict, hash=False)
    locked: tuple[str, ...] = ()
    problem: Problem | None = None  # why the whole file is ignored. Its field is the file's path


def load() -> Settings:
    """The settings in ``utils.SETTINGS_FILE``, with the default for each that is missing, blank or wrong. Never raises.

    The whole file is ignored if it can't be read, or if someone other than
    root could change it, as profile files are refused (Q53). What is wrong is logged.
    """
    settings, messages = read()
    say(messages)
    return settings


def say(messages: Iterable[Message]) -> None:
    """Log what is wrong with the file."""
    for level, text in messages:
        log.log(level, "%s", text)


def read() -> tuple[Settings, list[Message]]:
    """As ``load``, but it only returns what there is to log."""
    path, messages = Path(utils.SETTINGS_FILE), []
    parser = ini.new_parser()
    try:
        parser.read_string(ini.read_safely(path), source=str(path))
    except FileNotFoundError:
        return Settings(), []
    except ini.UnsafeFile:
        problem = Problem(str(path), N_("must be a regular file that only root can change"))
        return Settings(problem=problem), [(logging.ERROR, f"ignoring {path}: it {problem.message()}")]
    except (OSError, UnicodeDecodeError, configparser.Error) as error:
        problem = Problem(str(path), N_("can't be read: {reason}"), {"reason": ini.reason(error)})
        return Settings(problem=problem), [(logging.ERROR, f"ignoring {path}: it {problem.message()}")]

    defaults = {}
    sections_of_defaults = {utils.DEFAULTS_SECTION, *(f"{utils.DEFAULTS_SECTION} {kind.value}" for kind in TargetKind)}
    for section in parser.sections():
        if section in sections_of_defaults:
            defaults[section] = dict(parser[section])
            continue
        if section not in utils.KNOWN_SETTINGS:
            messages.append((logging.WARNING, f"{path}: ignoring the unknown section [{section}]"))
            continue
        for key in parser[section]:
            if key not in utils.KNOWN_SETTINGS[section]:
                messages.append((logging.WARNING, f"{path}: ignoring the unknown setting {key} in [{section}]"))
    names = parser.get(utils.LOCKED_SECTION, utils.LOCKED_KEY, fallback="").replace("\n", ",").split(",")
    locked = tuple(dict.fromkeys(name.strip() for name in names if name.strip()))

    prefix = parser.get(utils.CONNECTIONS_SECTION, utils.CABLE_PREFIX_KEY, fallback="").strip()
    if prefix and not Checker.is_cable_prefix(prefix):
        messages.append((
            logging.ERROR,
            f"{path}: {utils.CABLE_PREFIX_KEY} = {prefix!r} is not 1 to {utils.CABLE_PREFIX_MAX} letters, digits, "
            f"'.', '_' or '-'; using {utils.CABLE_PREFIX!r}",
        ))  # fmt: skip
        prefix = ""
    return Settings(prefix or utils.CABLE_PREFIX, defaults, locked), messages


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
