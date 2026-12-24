"""Taking over what ``pact`` 0.1.0 left: pardus-connector was called that until 0.2.0 (#100).

The package's ``postinst`` runs this when it is installed for the first time:
``python3 -m pardus_connector.upgrade``. The old daemon is stopped by then and
the new one not started yet. On a PC without ``pact``, it finds nothing to do.

1. The old backups are moved, and every other file is backed up there (1.10).
2. The old directories are renamed, each in one step.
3. ``/var/lib/pact`` stays as a link to the new directory. Until a connection in
   use is next activated, wpa_supplicant has the files' old paths, and opens them
   again after a login that failed. Without the link, no later login would succeed.
4. The paths in the profiles, and what is noted about renewing certificates,
   get the new names.
5. So do NetworkManager's connections. They keep their UUIDs, and those in use
   stay up.

Each step can be repeated and leaves alone what is done already. So if it stops
halfway, nothing is lost, and the next run goes on from there.
"""

import json
import logging
import os
import re
import shutil
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path

from pardus_connector import errors, settings, utils
from pardus_connector.backends.networkmanager import NetworkManager
from pardus_connector.backup import backup
from pardus_connector.enrollment.utils import RENEWAL_FILE
from pardus_connector.errors import PardusConnectorError
from pardus_connector.files import sync_directory, write_file
from pardus_connector.profiles import Profiles

log = logging.getLogger("pardus_connector.upgrade")


def upgrade(backend: NetworkManager | None = None) -> None:
    """Take over everything that ``pact`` left. ``backend`` is made from the settings by default.

    Raises ``BackupFailed`` or ``OSError``, with every file still in its old
    place or its new one. A connection that can't be changed is only logged: it
    works through the link.
    """
    state, config = Path(utils.FILES_DIR).parent, Path(utils.SETTINGS_FILE).parent
    moved = {Path(utils.OLD_STATE_DIR): state, Path(utils.OLD_CONFIG_DIR): config}
    _move_backups(Path(utils.OLD_BACKUP_DIR), Path(utils.BACKUP_DIR))
    files = [path for old, new in moved.items() if _is_left(old, new) for path in _files(old)]
    if files:
        log.info("backed up the files of pact to %s", backup(*files))

    # The directory in memory isn't backed up: files that a client had just sent must never reach the disk.
    for old, new in {**moved, Path(utils.OLD_RUNTIME_DIR): Path(utils.RUNTIME_DIR)}.items():
        if _is_left(old, new):
            _place(old, new)
            sync_directory(new.parent)
            log.info("moved %s to %s", old, new)
        if new == state and new.is_dir() and not os.path.lexists(old):  # the package is new here, so this was pact's
            old.symlink_to(new)
    old_settings = config / utils.OLD_SETTINGS_NAME
    if os.path.lexists(old_settings):
        _place(old_settings, Path(utils.SETTINGS_FILE))

    _rewrite_profiles(moved)
    _rewrite_renewals()
    _update_connections(backend or NetworkManager(cable_prefix=settings.load().cable_prefix), moved)


# --- moving ------------------------------------------------------------------------------------


def _is_left(old: Path, new: Path) -> bool:
    """Whether the old directory is still to be moved. The link that replaces it doesn't count."""
    return os.path.lexists(old) and not (old.is_symlink() and old.resolve() == new.resolve())


def _is_directory(path: Path) -> bool:
    return path.is_dir() and not path.is_symlink()


def _files(directory: Path) -> Iterator[Path]:
    """Every file and link in ``directory`` and below."""
    return (path for path in sorted(directory.rglob("*")) if not _is_directory(path))


def _place(old: Path, new: Path) -> None:
    """Move ``old`` to ``new`` in one step. Where something is there already, directories are merged and a file stays."""
    if not os.path.lexists(new):
        os.rename(old, new)
    elif _is_directory(old) and _is_directory(new):
        for path in sorted(old.iterdir()):
            _place(path, new / path.name)
        old.rmdir()
    else:
        log.warning("%s was there already and stays; the old %s is only in the backup", new, old)
        shutil.rmtree(old) if _is_directory(old) else old.unlink()


def _move_backups(old: Path, new: Path) -> None:
    """Move the old backups. If there are new ones too, both are kept, under another name if need be."""
    if not _is_left(old, new):
        return
    if not os.path.lexists(new):
        os.rename(old, new)
    else:
        for path in sorted(old.iterdir()):
            names = (path.name if n == 1 else f"{path.name}-{n}" for n in range(1, 1000))
            os.rename(path, next(new / name for name in names if not os.path.lexists(new / name)))
        old.rmdir()
    sync_directory(new.parent)
    log.info("moved %s to %s", old, new)


# --- names in files -----------------------------------------------------------------------------


def _rewrite_profiles(moved: Mapping[Path, Path]) -> None:
    """Give the settings that name a file in a directory that was moved its new path.

    The text is changed, not read as a profile, so that comments stay and a
    profile with a mistake is changed too.
    """
    for path in sorted(Path(utils.PROFILE_DIR).glob(f"*{utils.PROFILE_SUFFIX}")):
        if path.is_symlink() or not path.is_file():
            continue  # never used as a profile
        text = data = path.read_bytes()
        for old, new in moved.items():
            start = rb"^([^\n=:]+[=:][ \t]*)" + re.escape(os.fsencode(old)) + b"/"
            text = re.sub(start, lambda match, new=new: match[1] + os.fsencode(new) + b"/", text, flags=re.MULTILINE)
        if text != data:
            write_file(path, text)


def _rewrite_renewals() -> None:
    """What is noted about renewing each certificate holds a text and its gettext domain: give it those of today."""
    templates = {
        cls.code: cls.template
        for cls in vars(errors).values()
        if isinstance(cls, type) and issubclass(cls, PardusConnectorError)
    }
    for path in sorted(Path(utils.CERTIFICATES_DIR).glob(f"*/{RENEWAL_FILE}")):
        try:
            record = json.loads(path.read_bytes())
            attempt = record["attempt"]
            if attempt is None or attempt.get("domain") != utils.OLD_TEXT_DOMAIN:
                continue
            attempt["template"] = templates.get(attempt["code"], attempt["template"])
            attempt["domain"] = utils.TEXT_DOMAIN
        except (ValueError, KeyError, TypeError, AttributeError):
            continue  # damaged: the daemon says so, and takes it as empty
        write_file(path, json.dumps(record, ensure_ascii=False, indent=2).encode())


# --- NetworkManager -------------------------------------------------------------------------------


def _update_connections(backend: NetworkManager, moved: Mapping[Path, Path]) -> None:
    profiles = Profiles(backend)
    for name in profiles.names():
        profile, _ = profiles.inspect(name)
        if profile is None:
            log.warning("profile %s can't be read, so its connection, if any, is left alone", name)
            continue
        try:
            if backend.move_files(profile.target, profile.owner, moved):
                log.info("changed the connection of profile %s, without restarting it", name)
        except (PardusConnectorError, OSError) as error:
            log.warning("the connection of profile %s still has its old name and paths, which go on working: %s", name, error)


def main() -> int:
    logging.basicConfig(level=logging.WARNING, format="pardus-connector: %(message)s")
    log.setLevel(logging.INFO)
    try:
        upgrade()
    except (PardusConnectorError, OSError) as error:
        log.error("can't take over the files of pact: %s", error)
        log.error("nothing is lost. When that is solved, `dpkg --configure -a` goes on from here")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
