"""The computer account's password from Samba's database (#108), with a fake database and fake tools."""

import sys
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from pardus_connector import machine_password as module
from pardus_connector import utils
from pardus_connector.enrollment import kerberos
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.enrollment.kerberos import Account
from pardus_connector.errors import (
    CommandFailed,
    MachinePasswordMissing,
    MachinePasswordNotKept,
    MachinePasswordNotShared,
    MachinePasswordOutdated,
    SambaSecretsUnreadable,
    TdbMissing,
)
from pardus_connector.machine_password import machine_password, read_database

PASSWORD = "s3cret-machine-password"
OLD = "0ld-machine-password"
ACCOUNT = Account("PC1$", "EXAMPLE.ORG")
CHANGED = datetime(2026, 12, 24, 10, 41, 3, tzinfo=UTC)
SSSD = """\
[sssd]
domains = example.org
services = nss, pam

[domain/example.org]
id_provider = ad
ad_domain = example.org
"""
KEPT = f"{utils.SSSD_UPDATE_SAMBA} = True\n"


def key_line(version, password, written=CHANGED, kind="aes256-cts-hmac-sha1-96", principal="PC1$@EXAMPLE.ORG", key=None):
    key = key or FAKE_KEY(password, kind)
    return f"{version:4} {written:%m/%d/%y %H:%M:%S} {principal} ({kind})  (0x{key.hex()}) "


def FAKE_KEY(password, kind="aes256-cts-hmac-sha1-96"):
    return f"{kind[:6]}/{password}".encode()


@pytest.fixture
def pc(tmp_path, monkeypatch):
    """A PC joined with SSSD, where everything is right."""
    config, keytab = tmp_path / "sssd" / "sssd.conf", tmp_path / "krb5.keytab"
    (config.parent / "conf.d").mkdir(parents=True)
    config.write_text(SSSD + KEPT)
    keytab.write_text("keys")
    monkeypatch.setattr(utils, "SSSD_CONFIG", config)
    monkeypatch.setattr(utils, "SAMBA_SECRETS", tmp_path / "secrets.tdb")
    monkeypatch.setattr(enrollment_utils, "KEYTAB", keytab)
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc1")
    monkeypatch.setattr(module, "_make_key", lambda kind, password, account: FAKE_KEY(password.decode(), kind))
    world = SimpleNamespace(
        config=config, database={}, keys=[key_line(2, OLD), key_line(3, PASSWORD)], samba={"workgroup": "EXAMPLE", "realm": "EXAMPLE.ORG"},
    )  # fmt: skip

    def set_password(password, domain="EXAMPLE", changed=CHANGED):
        world.database[f"{utils.SECRETS_PASSWORD}/{domain}".encode()] = password.encode() + b"\0"
        world.database[f"{utils.SECRETS_CHANGED}/{domain}".encode()] = int(changed.timestamp()).to_bytes(4, "little")

    def run(command, variables):
        if command[0] == "testparm":
            return world.samba[command[-1].partition("=")[2]] + "\n"
        assert command[0] == "klist"
        if "-K" in command:
            assert variables == {"TZ": "UTC"}
            return "Keytab name: FILE:/etc/krb5.keytab\nKVNO Timestamp         Principal\n" + "\n".join(world.keys)
        return "   3 PC1$@EXAMPLE.ORG\n"

    def read(path):
        if world.database is None:
            raise FileNotFoundError(path)
        return world.database

    world.set_password, world.run = set_password, run
    world.ask = lambda: machine_password(run, read)
    set_password(PASSWORD)
    return world


def winbind(pc):
    pc.config.unlink()


# --- where the password is right --------------------------------------------------------------------


def test_an_sssd_join_with_a_current_copy(pc):
    assert pc.ask() == module.MachinePassword("host/pc1.example.org", PASSWORD)


def test_a_winbind_join_needs_no_keytab(pc):
    winbind(pc)
    enrollment_utils.KEYTAB.unlink()
    pc.keys = []
    assert pc.ask() == module.MachinePassword("host/pc1.example.org", PASSWORD)


def test_a_winbind_password_can_hold_any_character(pc):
    winbind(pc)
    pc.set_password("ķ\u0014\n漢\ue017 ")
    assert pc.ask().password == "ķ\u0014\n漢\ue017 "


def test_with_several_domains_it_is_the_one_samba_is_set_to(pc):
    pc.set_password("another", domain="OLDDOMAIN")
    assert pc.ask().password == PASSWORD
    pc.samba["workgroup"] = "WORKGROUP"
    with pytest.raises(MachinePasswordNotShared):
        pc.ask()


def test_the_password_is_not_in_repr(pc):
    assert PASSWORD not in repr(pc.ask())


# --- what can be wrong ----------------------------------------------------------------------------------


@pytest.mark.parametrize("database", [None, {}, {b"SECRETS/SID/EXAMPLE": b"x"}], ids=["no file", "empty", "no password"])
def test_no_password(pc, database):
    pc.database = database
    with pytest.raises(MachinePasswordNotShared, match="pardus-connector fix samba-password"):
        pc.ask()
    winbind(pc)
    with pytest.raises(MachinePasswordMissing, match="must be joined"):
        pc.ask()


def test_an_outdated_copy(pc):
    pc.set_password(OLD)
    with pytest.raises(MachinePasswordOutdated, match="fix samba-password") as raised:
        pc.ask()
    assert OLD not in str(raised.value)


def test_a_copy_whose_keys_are_gone_is_outdated_if_the_newest_is_younger(pc):
    pc.set_password("much older")
    pc.keys = [key_line(8, OLD), key_line(9, PASSWORD, CHANGED + timedelta(days=30))]
    with pytest.raises(MachinePasswordOutdated):
        pc.ask()


def test_a_key_made_in_an_unusual_way_doesnt_stop_anything(pc, caplog):
    pc.keys = [key_line(3, "", CHANGED - timedelta(seconds=2), key=b"unusual")]
    assert pc.ask().password == PASSWORD
    assert "fits no key" in caplog.text


def test_a_key_written_anew_for_a_service_name_doesnt_count_as_a_new_password(pc):
    pc.keys = [key_line(3, PASSWORD, CHANGED + timedelta(days=9))]
    assert pc.ask().password == PASSWORD


def test_other_principals_and_kinds_of_keys_are_ignored(pc):
    pc.keys += [key_line(9, "other", principal="host/PC1@EXAMPLE.ORG"), key_line(9, "x", kind="DEPRECATED:arcfour-hmac")]
    assert pc.ask().password == PASSWORD


def test_without_impacket_the_copy_is_used(pc, monkeypatch, caplog):
    def missing(*_args):
        raise ImportError

    monkeypatch.setattr(module, "_make_key", missing)
    pc.set_password(OLD)
    assert pc.ask().password == OLD
    assert "python3-impacket" in caplog.text


def test_when_the_keys_cant_be_read_the_copy_is_used(pc):
    run = pc.run

    def failing(command, variables):
        if "-K" in command:
            raise CommandFailed(command="klist", status=1, output="no")
        return run(command, variables)

    assert machine_password(failing, lambda path: pc.database).password == PASSWORD


@pytest.mark.parametrize("text", ["", f"{utils.SSSD_UPDATE_SAMBA} = false\n"], ids=["not set", "false"])
def test_sssd_wouldnt_update_the_copy(pc, text):
    pc.config.write_text(SSSD + text)
    with pytest.raises(MachinePasswordNotKept, match=r"\[domain/example.org\].*fix samba-password"):
        pc.ask()


def test_files_in_conf_d_override_sssd_conf(pc):
    more = pc.config.parent / "conf.d"
    (more / "50-samba.conf").write_text(f"[domain/example.org]\n{utils.SSSD_UPDATE_SAMBA} = false\n")
    with pytest.raises(MachinePasswordNotKept):
        pc.ask()
    (more / "60-samba.conf").write_text(f"[domain/example.org]\n{KEPT}")
    (more / ".70-hidden.conf").write_text(f"[domain/example.org]\n{utils.SSSD_UPDATE_SAMBA} = false\n")
    assert pc.ask().password == PASSWORD


@pytest.mark.parametrize("text", [SSSD.replace("= ad\n", "= ldap\n"), SSSD.replace("domains = example.org", "domains = other")])
def test_an_sssd_without_the_domain_isnt_an_sssd_join(pc, text):
    pc.config.write_text(text)
    pc.set_password(OLD)  # the keytab isn't looked at
    assert pc.ask().password == OLD


def test_a_damaged_sssd_conf_is_logged_without_its_content(pc, caplog):
    pc.config.write_text("ldap_default_authtok hunter2")
    assert pc.ask().password == PASSWORD
    assert "can't read" in caplog.text and "hunter2" not in caplog.text


def test_a_password_that_isnt_text(pc):
    pc.database[f"{utils.SECRETS_PASSWORD}/EXAMPLE".encode()] = b"\xff\xfe\0"
    with pytest.raises(SambaSecretsUnreadable):
        pc.ask()


# --- the database and the keys ---------------------------------------------------------------------------


class FakeTdb:
    def __init__(self, entries=None, error=None):
        self.entries, self.error, self.closed = entries, error, False

    def open(self, name, flags):
        if self.error:
            raise self.error
        return self

    def keys(self):
        return self.entries.keys()

    def __getitem__(self, key):
        return self.entries[key]

    def close(self):
        self.closed = True


def test_reading_the_database(tmp_path, monkeypatch):
    path = tmp_path / "secrets.tdb"
    path.write_text("x")
    fake = FakeTdb({b"a": b"b"})
    monkeypatch.setitem(sys.modules, "tdb", fake)
    assert read_database(path) == {b"a": b"b"}
    assert fake.closed
    with pytest.raises(FileNotFoundError):
        read_database(tmp_path / "missing.tdb")
    fake.error = OSError(13, "Permission denied")
    with pytest.raises(SambaSecretsUnreadable):
        read_database(path)


def test_the_database_needs_the_package(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "tdb", None)
    with pytest.raises(TdbMissing, match="python3-tdb"):
        read_database(tmp_path / "secrets.tdb")


def test_the_state_changes_with_the_files(pc):
    before = module.state()
    assert module.state() == before
    utils.SAMBA_SECRETS.write_text("new")
    assert module.state() != before


def test_the_key_of_a_computer_account():
    """What ktutil makes of this password with the salt EXAMPLE.ORGhostpc1.example.org."""
    pytest.importorskip("impacket")
    key = module._make_key("aes256-cts-hmac-sha1-96", b"Passw0rd-1", ACCOUNT)
    assert key.hex() == "397ae0e2c1790174981920f09470c83973ce5a4cda7f048c3310c076bf4fa9f0"
    assert len(module._make_key("aes128-cts-hmac-sha1-96", b"Passw0rd-1", ACCOUNT)) == 16
