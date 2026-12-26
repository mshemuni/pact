"""Passwords that pardus-connector keeps itself, because no connection of NetworkManager uses them (Q98, todo.md 2.6).

That is the password for a server that issues certificates, such as an EST
server. With it, the PC can get a new certificate by itself even after the old
one has expired. Each is in a file of its own in ``utils.PASSWORDS_DIR``, which
only root can read. It is never in a profile's file and never backed up,
because backups stay for ever.

There is one for each server and user name, whichever profiles use it. So a
password never goes to another server, or with another name, than it was
entered for. ``delete_unused()`` deletes those that no profile uses any more.

A password that the server refused is marked, and isn't sent again until
somebody enters one: repeating it could lock the account.
"""

import hashlib
import json
import logging
import threading
from collections.abc import Collection
from pathlib import Path

from pardus_connector import utils
from pardus_connector.files import sync_directory, write_file

log = logging.getLogger(__name__)

_CHANGING = threading.RLock()  # held while a file is read and written again


class StoredPassword:
    """The password of ``user`` at ``server``, if there is one."""

    def __init__(self, server: str, user: str) -> None:
        self.server = server
        self.user = user
        self.id = hashlib.sha256(f"{server}\n{user}".encode()).hexdigest()[:16]

    def __str__(self) -> str:
        return f"password of {self.user!r} for {self.server}" if self.user else f"password for {self.server}"

    @property
    def path(self) -> Path:
        return Path(utils.PASSWORDS_DIR) / f"{self.id}{utils.PASSWORD_SUFFIX}"

    def read(self) -> str | None:
        """The password, also one that was refused. ``None`` if there is none."""
        return self._read()[0]

    def is_refused(self) -> bool:
        """Whether the server refused it."""
        return self._read()[1]

    def write(self, password: str) -> bool:
        """Keep a password that somebody entered, which may be sent again. Return whether that changed anything."""
        with _CHANGING:
            if self._read() == (password, False):
                return False
            self._write(password, refused=False)
            log.info("stored the %s", self)
            return True

    def refuse(self, password: str) -> None:
        """The server refused ``password``. One that was entered meanwhile stays as it is."""
        with _CHANGING:
            if self._read() == (password, False):
                self._write(password, refused=True)
                log.error("%s refused the password of %r, so it isn't sent again until somebody enters one", self.server, self.user)  # fmt: skip

    def _write(self, password: str, refused: bool) -> None:
        record = {"server": self.server, "user": self.user, "password": password, "refused": refused}
        write_file(self.path, json.dumps(record, ensure_ascii=False, indent=2).encode())
        sync_directory(self.path.parent)

    def _read(self) -> tuple[str | None, bool]:
        try:
            record = json.loads(self.path.read_bytes())
            password = record["password"]
        except FileNotFoundError:
            return None, False
        except (OSError, ValueError, KeyError, TypeError) as error:
            # Without the error's text: it could hold a part of the file.
            log.error("can't read the %s: %s", self, type(error).__name__)
            return None, False
        if not isinstance(password, str) or not password:
            return None, False
        return password, bool(record.get("refused", False))


def delete_unused(used: Collection[str]) -> None:
    """Delete every password whose ``id`` isn't in ``used``. One that can't be deleted is logged."""
    with _CHANGING:
        for path in sorted(Path(utils.PASSWORDS_DIR).glob(f"*{utils.PASSWORD_SUFFIX}")):
            if path.name.removesuffix(utils.PASSWORD_SUFFIX) in used:
                continue
            try:
                path.unlink()
                sync_directory(path.parent)
                log.info("deleted a password that no profile uses any more (%s)", path.name)
            except OSError as error:
                log.error("can't delete %s, a password that no profile uses any more: %s", path, error)
