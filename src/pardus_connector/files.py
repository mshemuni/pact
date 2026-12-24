"""Writing pardus-connector's own root-only files, so that a crash or a power cut never leaves half of one."""

import os
import subprocess
import tempfile
from pathlib import Path

from pardus_connector import utils
from pardus_connector.errors import CommandFailed


def write_file(path: Path, data: bytes) -> None:
    """Write a root-only (0600) file atomically: a temporary file, then a rename."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def share(path: Path, uid: int | None) -> None:
    """Let the account ``uid`` read a root-only file, or pass through a root-only directory (#90).

    With ``None``, nobody but root may again. Root still owns it, so the
    account can't change, replace or delete it (Q42). Root keeps reading and
    writing, the group and others get nothing. Raises ``CommandFailed``.
    """
    if uid is None:
        if utils.ACL_XATTR not in os.listxattr(path):
            return
        command = [utils.SETFACL, "--remove-all", "--", str(path)]
    else:
        acl = utils.ACL_DIRECTORY if path.is_dir() else utils.ACL_FILE
        command = [utils.SETFACL, "--set", acl.format(uid=uid), "--", str(path)]
    try:
        result = subprocess.run(command, capture_output=True, encoding="utf-8", check=False)
    except OSError as error:  # no setfacl
        raise CommandFailed(command=utils.SETFACL, status=-1, output=str(error)) from error
    if result.returncode != 0:
        raise CommandFailed(command=utils.SETFACL, status=result.returncode, output=result.stderr.strip())


def sync_directory(directory: Path) -> None:
    """Make sure that files created, renamed or deleted in ``directory`` stay so after a power cut."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
