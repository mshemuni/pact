"""Reading INI files that only root may change: profiles (Q43, Q53) and pardus-connector's settings file.

pardus-connector runs as root and does what these files say, so a file that someone else
could have changed is never used. A client reads its user's own settings file
the same way (Q76), which that user may change too.
"""

import configparser
import grp
import os
import pwd
import stat
from collections.abc import Mapping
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


def read_safely(path: Path, private_group: bool = False) -> str:
    """Read a UTF-8 file, which must be a regular file and its directory, both changeable only by root.

    The file is opened without following a symlink and checked through its
    open descriptor. With ``private_group``, the running user's private group
    may change them too. Raises ``UnsafeFile``, ``FileNotFoundError``, another
    ``OSError`` or ``UnicodeDecodeError``.
    """
    if _changeable_by_others(path.parent.stat(), private_group):
        raise UnsafeFile
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or _changeable_by_others(info, private_group):
            raise UnsafeFile
        return file.read().decode("utf-8")


def set_options(text: str, section: str, options: Mapping[str, str]) -> str:
    """The text of another program's INI file with these options set in ``section``, and everything else as it was.

    An option that is there gets the new value wherever it is set; a missing
    one is added at the start of the section, and a missing section at the
    end. Names are compared as Samba and SSSD do: case doesn't count, nor do
    spaces, which only Samba has in them. A value that goes on after ``\\``
    at the end of a line, as in ``smb.conf``, is one value.
    """
    wanted = {_plain(name): (name, value) for name, value in options.items()}
    missing = dict(wanted)
    lines: list[str] = []
    start, inside = None, False  # the line after the section's header; whether this line is in the section
    goes_on, replaced = False, False  # whether this line belongs to the option before it, and that one was replaced
    for line in text.split("\n"):
        content = line.strip()
        if goes_on:
            goes_on = content.endswith("\\")
            if not replaced:
                lines.append(line)
            continue
        if content.startswith("[") and "]" in content:
            inside = _plain(content[1 : content.index("]")]) == _plain(section)
            lines.append(line)
            if inside and start is None:
                start = len(lines)
            continue
        name = _plain(content.partition("=")[0])
        is_option = "=" in content and content[0] not in "#;"
        goes_on = is_option and content.endswith("\\")
        replaced = inside and is_option and name in wanted
        if replaced:
            missing.pop(name, None)
            indent = line[: len(line) - len(line.lstrip())]
            line = f"{indent}{wanted[name][0]} = {wanted[name][1]}"
        lines.append(line)
    added = [f"{name} = {value}" for name, value in missing.values()]
    if not added:
        return "\n".join(lines)
    if start is not None:
        return "\n".join(lines[:start] + added + lines[start:])
    before = "\n".join(lines).rstrip("\n")
    return "\n".join([*([before, ""] if before else []), f"[{section}]", *added, ""])


def _plain(name: str) -> str:
    return "".join(name.split()).lower()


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


def _changeable_by_others(info: os.stat_result, private_group: bool) -> bool:
    """Owned by someone other than root (or the running user, when not run as root), or writable by group or others."""
    writable = stat.S_IWGRP | stat.S_IWOTH
    if private_group and _is_private_group(info.st_gid):
        writable = stat.S_IWOTH
    return info.st_uid not in (0, os.geteuid()) or bool(info.st_mode & writable)


def _is_private_group(gid: int) -> bool:
    """Whether the group is the running user's own: their main one, with their name and nobody else in it.

    Debian makes one for each local user, whose new files the group can then
    change (umask 002), so such a file is still changeable only by its user.
    """
    try:
        user, group = pwd.getpwuid(os.geteuid()), grp.getgrgid(gid)
    except KeyError:
        return False
    return gid == user.pw_gid and group.gr_name == user.pw_name and set(group.gr_mem) <= {user.pw_name}
