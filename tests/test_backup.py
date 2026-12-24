import logging
import os
import stat

import pytest

import pardus_connector.backup as backup_module
from pardus_connector import utils
from pardus_connector.backup import backup
from pardus_connector.errors import BackupFailed


@pytest.fixture
def backup_dir(tmp_path, monkeypatch):
    directory = tmp_path / "backups"
    monkeypatch.setattr(utils, "BACKUP_DIR", directory)
    return directory


@pytest.fixture
def system_file(tmp_path):
    path = tmp_path / "etc" / "sssd" / "sssd.conf"
    path.parent.mkdir(parents=True)
    path.write_text("[sssd]\ndomains = example.org\n")
    path.chmod(0o600)
    os.utime(path, (1_700_000_000, 1_700_000_000))
    return path


def copy_of(directory, path):
    return directory / path.relative_to(path.anchor)


def test_backup_keeps_content_permissions_and_timestamps(backup_dir, system_file):
    directory = backup(system_file)

    copy = copy_of(directory, system_file)
    assert copy.read_text() == system_file.read_text()
    original, copied = system_file.stat(), copy.stat()
    assert stat.S_IMODE(copied.st_mode) == 0o600
    assert copied.st_mtime == original.st_mtime
    assert (copied.st_uid, copied.st_gid) == (original.st_uid, original.st_gid)


def test_layout_is_backup_dir_date_time_original_path(backup_dir, system_file, monkeypatch):
    monkeypatch.setattr(backup_module, "_timestamp", lambda: "2026-12-18T10-30-00")
    directory = backup(system_file)
    assert directory == backup_dir / "2026-12-18T10-30-00"
    assert copy_of(directory, system_file).is_file()


def test_backup_dir_is_root_only(backup_dir, system_file):
    directory = backup(system_file)
    assert stat.S_IMODE(backup_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_several_files_go_into_one_directory(backup_dir, system_file, tmp_path):
    keytab = tmp_path / "etc" / "krb5.keytab"
    keytab.write_bytes(b"\x05\x02keys")
    directory = backup(system_file, keytab)
    assert copy_of(directory, system_file).is_file()
    assert copy_of(directory, keytab).read_bytes() == b"\x05\x02keys"
    assert len(list(backup_dir.iterdir())) == 1


def test_missing_file_is_skipped_and_logged(backup_dir, tmp_path, caplog):
    missing = tmp_path / "etc" / "not-there.conf"
    with caplog.at_level(logging.INFO):
        directory = backup(missing)
    assert not copy_of(directory, missing).exists()
    assert "nothing to back up" in caplog.text


def test_two_backups_in_the_same_second_dont_collide(backup_dir, system_file, monkeypatch):
    monkeypatch.setattr(backup_module, "_timestamp", lambda: "2026-12-18T10-30-00")
    first = backup(system_file)
    system_file.write_text("changed\n")
    second = backup(system_file)
    assert first.name == "2026-12-18T10-30-00"
    assert second.name == "2026-12-18T10-30-00-2"
    assert copy_of(first, system_file).read_text() == "[sssd]\ndomains = example.org\n"
    assert copy_of(second, system_file).read_text() == "changed\n"


def test_every_saved_file_is_logged(backup_dir, system_file, caplog):
    with caplog.at_level(logging.INFO):
        directory = backup(system_file)
    assert str(copy_of(directory, system_file)) in caplog.text


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
def test_unreadable_file_raises_backup_failed(backup_dir, system_file):
    system_file.chmod(0o000)
    try:
        with pytest.raises(BackupFailed) as raised:
            backup(system_file)
    finally:
        system_file.chmod(0o600)
    assert raised.value.values["path"] == str(system_file)
    assert raised.value.code == "backup-failed"


def test_default_backup_dir():
    assert str(utils.BACKUP_DIR) == "/var/backups/pardus-connector"
