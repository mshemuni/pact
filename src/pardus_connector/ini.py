"""Reading INI files that only root may change: profiles (Q43, Q53) and pardus-connector's settings file.

pardus-connector runs as root and does what these files say, so a file that someone else
could have changed is never used.
"""

import configparser
import os
import stat
from pathlib import Path


class UnsafeFile(Exception):
    """A file that someone other than root could have changed."""


def new_parser() -> configparser.ConfigParser:
    """A parser that reads every section as written.

    There is no interpolation, so ``%`` is an ordinary character. Keys keep
    their case, and ``[DEFAULT]`` has no special meaning.
    """
    parser = configparser.ConfigParser(interpolation=None, default_section="\0", strict=True)
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    return parser


def read_safely(path: Path) -> str:
    """Read a UTF-8 file, which must be a regular file and its directory, both changeable only by root.

    The file is opened without following a symlink and checked through its
    open descriptor. Raises ``UnsafeFile``, ``FileNotFoundError``, another
    ``OSError`` or ``UnicodeDecodeError``.
    """
    if _changeable_by_others(path.parent.stat()):
        raise UnsafeFile
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or _changeable_by_others(info):
            raise UnsafeFile
        return file.read().decode("utf-8")


def reason(error: Exception) -> str:
    """Why a file couldn't be read, in English, never quoting its content: it may hold a secret."""
    if isinstance(error, UnicodeDecodeError):
        return "not UTF-8 text"
    if isinstance(error, configparser.DuplicateSectionError):
        return f"section [{error.section}] appears twice"
    if isinstance(error, configparser.DuplicateOptionError):
        return f"{error.option} appears twice in [{error.section}]"
    if isinstance(error, configparser.MissingSectionHeaderError):
        return f"line {error.lineno} comes before the first [section]"
    if isinstance(error, configparser.ParsingError) and error.errors:
        return f"line {error.errors[0][0]} isn't 'name = value'"
    if isinstance(error, OSError) and error.strerror:
        return error.strerror
    return type(error).__name__


def _changeable_by_others(info: os.stat_result) -> bool:
    """Owned by someone other than root (or the running user, when not run as root), or writable by group or others."""
    return info.st_uid not in (0, os.geteuid()) or bool(info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
