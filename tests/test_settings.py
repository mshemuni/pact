"""Tests for pardus-connector's settings files. They are written to a temporary directory."""

import grp
import logging
import os
import pwd
from pathlib import Path
from types import SimpleNamespace

import pytest

from pardus_connector import ini, settings, utils
from pardus_connector.settings import Settings, choose_language


@pytest.fixture(autouse=True)
def settings_file(tmp_path, monkeypatch):
    path = tmp_path / "etc" / "pardus-connector.ini"
    path.parent.mkdir(mode=0o755)
    monkeypatch.setattr(utils, "SETTINGS_FILE", path)
    return path


def write(path, text, mode=0o644):
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


def problems(caplog):
    return [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING]


def test_the_cable_prefix(settings_file, caplog):
    write(settings_file, "[connections]\ncable_prefix = CORP\n")  # readable by every user
    assert settings.load() == Settings(cable_prefix="CORP")
    assert problems(caplog) == []


def test_without_a_file_every_setting_has_its_default(settings_file, caplog):
    assert settings.load() == Settings(cable_prefix="pardus-connector")
    settings_file.parent.rmdir()  # not even /etc/pardus-connector
    assert settings.load() == Settings(cable_prefix="pardus-connector")
    assert problems(caplog) == []


@pytest.mark.parametrize("text", ["", "[connections]\n", "[connections]\ncable_prefix =\n"])
def test_a_setting_that_isnt_given_has_its_default(settings_file, caplog, text):
    write(settings_file, text)
    assert settings.load() == Settings()
    assert problems(caplog) == []


@pytest.mark.parametrize("prefix", ["my corp", "CORP/x", "KÖRP", "x" * 33, "CORP ; comment"])
def test_a_wrong_prefix_is_logged_and_the_default_used(settings_file, caplog, prefix):
    write(settings_file, f"[connections]\ncable_prefix = {prefix}\n")
    assert settings.load() == Settings()
    (problem,) = problems(caplog)
    assert "cable_prefix" in problem and repr(prefix) in problem


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("cable_prefix = CORP\n", "line 1 comes before the first [section]"),
        ("[connections]\ncable_prefix\n", "line 2 isn't 'name = value'"),
        ("[connections]\ncable_prefix = A\ncable_prefix = B\n", "cable_prefix appears twice in [connections]"),
        ("[connections]\n[connections]\n", "section [connections] appears twice"),
    ],
)
def test_a_broken_file_is_logged_and_ignored(settings_file, caplog, text, reason):
    write(settings_file, text)
    loaded = settings.load()
    assert (loaded.cable_prefix, loaded.defaults, loaded.locked) == ("pardus-connector", {}, ())
    assert loaded.problem.message() == f"can't be read: {reason}"
    (problem,) = problems(caplog)
    assert problem.endswith(reason)


def test_a_file_that_isnt_text_is_logged_and_ignored(settings_file, caplog):
    settings_file.write_bytes(b"[connections]\ncable_prefix = \xff\n")
    settings_file.chmod(0o644)
    assert settings.load().problem.message() == "can't be read: not UTF-8 text"
    assert problems(caplog) == [f"ignoring {settings_file}: it can't be read: not UTF-8 text"]


def test_a_file_others_could_change_is_ignored(settings_file, tmp_path, caplog):
    text = "[connections]\ncable_prefix = CORP\n"
    write(settings_file, text, mode=0o664)
    assert settings.load().problem.message() == "must be a regular file that only root can change"
    write(settings_file, text, mode=0o646)
    assert settings.load().problem.message() == "must be a regular file that only root can change"

    settings_file.chmod(0o644)
    settings_file.parent.chmod(0o777)
    assert settings.load().problem.message() == "must be a regular file that only root can change"
    settings_file.parent.chmod(0o755)
    assert settings.load() == Settings(cable_prefix="CORP")

    settings_file.unlink()
    write(tmp_path / "elsewhere.ini", text)
    settings_file.symlink_to(tmp_path / "elsewhere.ini")
    assert "can't be read" in settings.load().problem.message()
    assert len(problems(caplog)) == 4


def test_defaults_and_locks_are_read_as_written(settings_file, caplog):
    """What they mean depends on the connectors (test_presets.py)."""
    write(settings_file, "[defaults]\nserver_name = a%b\n[defaults wifi]\nCase = 1\n[locked]\nsettings = server_name, x\n")
    loaded = settings.load()
    assert loaded.defaults == {"defaults": {"server_name": "a%b"}, "defaults wifi": {"Case": "1"}}
    assert loaded.locked == ("server_name", "x")
    assert problems(caplog) == []
    write(settings_file, "[defaults domain-login]\nx = 1\n[defaultsx]\nx = 1\n[locked]\nsetting = x\n")
    assert settings.load() == Settings(defaults={"defaults domain-login": {"x": "1"}})
    assert ["[defaultsx]" in problems(caplog)[0], "setting in [locked]" in problems(caplog)[1]] == [True, True]


def test_unknown_settings_are_logged_and_the_rest_used(settings_file, caplog):
    write(settings_file, "[conections]\nx = 1\n[connections]\ncable-prefix = A\ncable_prefix = CORP\n")
    assert settings.load() == Settings(cable_prefix="CORP")
    messages = problems(caplog)
    assert len(messages) == 2
    assert "[conections]" in messages[0] and "cable-prefix" in messages[1]


def test_the_daemon_knows_the_language_but_doesnt_use_it(settings_file, caplog):
    write(settings_file, "[general]\nlanguage = de\n[connections]\ncable_prefix = CORP\n")
    assert settings.load() == Settings(cable_prefix="CORP")
    assert problems(caplog) == []


# --- the language (#101) ------------------------------------------------------------------------


@pytest.fixture
def own_file(tmp_path, monkeypatch):
    """The user's own file, whose directory exists. The locale is Turkish."""
    for name in ("LANGUAGE", "LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    path = tmp_path / "config" / "pardus-connector" / "pardus-connector.ini"
    path.parent.mkdir(mode=0o755, parents=True)
    return path


def language(path, setting):
    write(path, f"[general]\nlanguage = {setting}\n")


def chosen(option=None):
    """The language and the problems, each as its file and its English message."""
    speaks, found = choose_language(option)
    return speaks, [(problem.field, problem.message()) for problem in found]


@pytest.mark.parametrize(
    ("option", "own", "system", "locale", "speaks"),
    [
        # 1. --language, which overrides both files; auto means the locale
        ("en", "tr", "tr", "tr_TR.UTF-8", "en"),
        ("tr", "en", "en", "en_US.UTF-8", "tr"),
        ("auto", "en", "en", "tr_TR.UTF-8", "tr"),
        # 2. the user's file, which overrides the system-wide one
        (None, "en", "tr", "tr_TR.UTF-8", "en"),
        (None, "tr", "en", "en_US.UTF-8", "tr"),
        (None, "TR", None, "C", "tr"),
        # 3. the system-wide file
        (None, None, "tr", "en_US.UTF-8", "tr"),
        (None, None, "en", "tr_TR.UTF-8", "en"),
        (None, "auto", "tr", "en_US.UTF-8", "tr"),
        (None, "", "tr", "en_US.UTF-8", "tr"),  # blank
        # 4. the locale
        (None, None, None, "tr_TR.UTF-8", "tr"),
        (None, None, None, "en_US.UTF-8", "en"),
        (None, "auto", "auto", "tr_TR.UTF-8", "tr"),
        # 5. English
        (None, None, None, "de_DE.UTF-8", "en"),
        (None, "auto", "auto", "C", "en"),
    ],
)
def test_the_order(settings_file, own_file, monkeypatch, option, own, system, locale, speaks):
    monkeypatch.setenv("LANG", locale)
    for path, setting in ((own_file, own), (settings_file, system)):
        if setting is not None:
            language(path, setting)
    assert chosen(option) == (speaks, [])


def test_a_wrong_option_is_an_error(own_file):
    with pytest.raises(ValueError, match="unknown language setting"):
        choose_language("de")


def test_a_wrong_value_is_passed_over(settings_file, own_file):
    language(own_file, "de")
    language(settings_file, "en")
    message = "language must be auto, en or tr"
    assert chosen() == ("en", [(str(own_file), message)])
    language(settings_file, "deutsch")
    assert chosen() == ("tr", [(str(own_file), message), (str(settings_file), message)])  # the locale
    assert chosen("en") == ("en", [])  # the files aren't even read


def test_files_after_the_one_that_decides_arent_read(settings_file, own_file):
    language(own_file, "en")
    language(settings_file, "de")
    assert chosen() == ("en", [])


def test_missing_files_and_directories_are_no_problem(settings_file, own_file):
    assert chosen() == ("tr", [])
    own_file.parent.rmdir()
    own_file.parent.parent.rmdir()
    settings_file.parent.rmdir()
    assert chosen() == ("tr", [])


@pytest.mark.parametrize("text", [b"language = en\n", b"[general]\nlanguage = \xff\n", b"[general]\nlanguage\n"])
def test_a_broken_file_is_passed_over(settings_file, own_file, text):
    own_file.write_bytes(text)
    own_file.chmod(0o644)
    language(settings_file, "en")
    speaks, [(path, message)] = chosen()
    assert (speaks, path) == ("en", str(own_file))
    assert message.startswith("can't be read: ")


def test_an_unreadable_file_is_passed_over(settings_file, own_file, monkeypatch):
    language(settings_file, "en")

    def read(path, **options):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("pardus_connector.ini.read_safely", read)  # the tests may run as root, who can read any file
    message = "can't be read: Permission denied"
    assert chosen() == ("tr", [(str(own_file), message), (str(settings_file), message)])


def test_only_the_language_counts_in_the_users_file(settings_file, own_file):
    write(own_file, "[general]\nlanguage = en\nLanguage = tr\n[connections]\ncable_prefix = MINE\n[x]\ny = 1\n")
    message = "only [general] language can be set here; ignoring [general] Language, [connections] cable_prefix, [x] y"
    assert chosen() == ("en", [(str(own_file), message)])
    assert settings.load() == Settings()


def test_unknown_settings_in_the_system_wide_file_are_left_to_the_daemon(settings_file, own_file):
    write(settings_file, "[general]\nlanguage = en\nx = 1\n[connections]\ncable_prefix = CORP\n")
    assert chosen() == ("en", [])


def test_a_file_that_others_could_change_is_passed_over(settings_file, own_file, monkeypatch):
    monkeypatch.setattr("pardus_connector.ini._is_private_group", lambda gid: False)
    ignored = ("tr", [(str(own_file), "must be a regular file that only you or root can change")])
    language(own_file, "en")
    for mode in (0o664, 0o646):
        own_file.chmod(mode)
        assert chosen() == ignored
    own_file.chmod(0o644)
    for mode in (0o775, 0o757):
        own_file.parent.chmod(mode)
        assert chosen() == ignored
    own_file.parent.chmod(0o755)
    assert chosen() == ("en", [])

    if own_file.stat().st_uid != 0:
        monkeypatch.setattr(os, "geteuid", lambda: own_file.stat().st_uid + 1)  # it is another user's file
        speaks, found = chosen()
        assert (speaks, found[0]) == ("tr", ignored[1][0])


def test_the_users_private_group_may_change_only_their_own_file(settings_file, own_file, monkeypatch):
    """Debian gives a local user umask 002, so their files are writable by their own group."""
    monkeypatch.setattr("pardus_connector.ini._is_private_group", lambda gid: True)
    for path in (own_file, settings_file):
        language(path, "en")
        path.chmod(0o664)
    own_file.parent.chmod(0o775)
    assert chosen() == ("en", [])
    own_file.unlink()
    assert chosen() == ("tr", [(str(settings_file), "must be a regular file that only root can change")])


@pytest.mark.parametrize(
    ("gid", "name", "members", "private"),
    [
        (1000, "alice", [], True),
        (1000, "alice", ["alice"], True),
        (1000, "alice", ["bob"], False),
        (1000, "users", [], False),  # a main group that users share, as a domain's
        (27, "alice", [], False),  # not their main one
    ],
)
def test_a_private_group(monkeypatch, gid, name, members, private):
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="alice", pw_gid=1000))
    monkeypatch.setattr(grp, "getgrgid", lambda gid: SimpleNamespace(gr_name=name, gr_mem=members))
    assert ini._is_private_group(gid) is private


def test_a_group_or_user_without_a_name_isnt_private(monkeypatch):
    def unknown(number):
        raise KeyError(number)

    monkeypatch.setattr(pwd, "getpwuid", unknown)
    assert not ini._is_private_group(1000)


def test_where_the_users_file_is(monkeypatch, tmp_path):
    name = Path("pardus-connector/pardus-connector.ini")
    monkeypatch.setenv("HOME", "/home/alice")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert settings.user_file() == tmp_path / name
    for ignored in ("", "relative"):
        monkeypatch.setenv("XDG_CONFIG_HOME", ignored)
        assert settings.user_file() == Path("/home/alice/.config") / name
    monkeypatch.delenv("XDG_CONFIG_HOME")
    assert settings.user_file() == Path("/home/alice/.config") / name


def test_a_user_without_a_home_directory(settings_file, own_file, monkeypatch):
    def no_home():
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.delenv("XDG_CONFIG_HOME")
    monkeypatch.setattr(Path, "home", no_home)
    language(settings_file, "en")
    assert settings.user_file() is None
    assert chosen() == ("en", [])
