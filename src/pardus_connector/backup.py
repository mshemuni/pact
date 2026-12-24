"""Back up system files before pardus-connector changes them (todo.md 1.10).

Every change pardus-connector makes to a system file, itself or through a tool, first
calls ``backup()`` with the files the change will touch. If the backup fails,
the change must not go ahead.
"""

import logging
import os
import shutil
from datetime import datetime
from pathlib import Path

from pardus_connector import utils
from pardus_connector.errors import BackupFailed

log = logging.getLogger(__name__)


def _timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%dT%H-%M-%S")


def _new_directory(root: Path) -> Path:
    """Create a new root-only directory for one change. Two changes in the same second get ``-2``, ``-3``, …"""
    stamp = _timestamp()
    for n in range(1, 1000):
        directory = root / (stamp if n == 1 else f"{stamp}-{n}")
        try:
            directory.mkdir(mode=0o700)
            return directory
        except FileExistsError:
            continue
    raise FileExistsError(f"too many backups at {stamp}")


def backup(*paths: str | os.PathLike) -> Path:
    """Copy ``paths`` into one new directory under ``BACKUP_DIR`` and return that directory.

    Each file keeps its original path inside it, e.g.
    ``/var/backups/pardus-connector/2026-12-18T10-30-00/etc/sssd/sssd.conf``, with its
    content, permissions, owner and timestamps. A path that doesn't exist is
    skipped: there is nothing to back up yet. Backups are never deleted
    automatically.

    Raises ``BackupFailed`` if anything can't be copied; the caller must then
    not make the change.
    """
    root = Path(utils.BACKUP_DIR)
    current = root
    try:
        # Backups can hold secrets (keytab, secrets.tdb, NetworkManager profiles): root-only.
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(root, 0o700)
        directory = _new_directory(root)
        for path in paths:
            current = Path(path).absolute()
            if not current.exists() and not current.is_symlink():
                log.info("nothing to back up: %s does not exist", current)
                continue
            target = directory / current.relative_to(current.anchor)
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copy2(current, target, follow_symlinks=False)
            stat = current.lstat()
            os.chown(target, stat.st_uid, stat.st_gid, follow_symlinks=False)
            log.info("backed up %s to %s", current, target)
    except OSError as error:
        raise BackupFailed(path=str(current), reason=error.strerror or str(error)) from error
    return directory
