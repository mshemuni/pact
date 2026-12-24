"""Tests for pardus-connector's settings file. It is written to a temporary directory."""

import logging

import pytest

from pardus_connector import settings, utils
from pardus_connector.settings import Settings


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
    assert settings.load() == Settings()
    (problem,) = problems(caplog)
    assert problem.endswith(reason)


def test_a_file_that_isnt_text_is_logged_and_ignored(settings_file, caplog):
    settings_file.write_bytes(b"[connections]\ncable_prefix = \xff\n")
    settings_file.chmod(0o644)
    assert settings.load() == Settings()
    assert problems(caplog) == [f"ignoring {settings_file}: it can't be read: not UTF-8 text"]


def test_a_file_others_could_change_is_ignored(settings_file, tmp_path, caplog):
    text = "[connections]\ncable_prefix = CORP\n"
    write(settings_file, text, mode=0o664)
    assert settings.load() == Settings()
    write(settings_file, text, mode=0o646)
    assert settings.load() == Settings()

    settings_file.chmod(0o644)
    settings_file.parent.chmod(0o777)
    assert settings.load() == Settings()
    settings_file.parent.chmod(0o755)
    assert settings.load() == Settings(cable_prefix="CORP")

    settings_file.unlink()
    write(tmp_path / "elsewhere.ini", text)
    settings_file.symlink_to(tmp_path / "elsewhere.ini")
    assert settings.load() == Settings()
    assert len(problems(caplog)) == 4


def test_unknown_settings_are_logged_and_the_rest_used(settings_file, caplog):
    write(settings_file, "[conections]\nx = 1\n[connections]\ncable-prefix = A\ncable_prefix = CORP\n")
    assert settings.load() == Settings(cable_prefix="CORP")
    messages = problems(caplog)
    assert len(messages) == 2
    assert "[conections]" in messages[0] and "cable-prefix" in messages[1]
