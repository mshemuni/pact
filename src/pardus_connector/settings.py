"""pardus-connector's system-wide settings (todo.md 2.6, Q50).

They are in ``utils.SETTINGS_FILE``, ``/etc/pardus-connector/pardus-connector.ini``, which an
administrator writes or a management tool deploys::

    [connections]
    cable_prefix = CORP

The file is optional and holds no secrets, so every user may read it. Nothing
wrong with it ever stops pardus-connector: the problem is logged and the default is used,
because a bad setting must never keep a machine off the network.
"""

import configparser
import logging
from dataclasses import dataclass
from pathlib import Path

from pardus_connector import ini, utils
from pardus_connector.utils import Checker

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Settings:
    """pardus-connector's settings, each with its default."""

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
