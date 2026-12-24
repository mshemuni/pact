"""Upgrading from ``pact`` 0.1.0 (#100): its files and connections are taken over.

What it left is made with today's code, in the old directories and with the old cable prefix, and a fake nmcli.
"""

import json
import logging
from types import SimpleNamespace

import pytest
from fakes import Dummy, extra_acl, needs_setfacl
from test_networkmanager import MACHINE_ID, FakeNmcli

from pardus_connector import settings, utils
from pardus_connector import upgrade as upgrade_module
from pardus_connector.backends import Owner, State, Target
from pardus_connector.backends import utils as backends_utils
from pardus_connector.backends.networkmanager import NetworkManager
from pardus_connector.certificate_store import CertificateStore
from pardus_connector.connectors import Scope
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.errors import BackupFailed, DnsHostNameWrong
from pardus_connector.files import share
from pardus_connector.profiles import Profile, Profiles
from pardus_connector.upgrade import main, upgrade

WIRED = Target.wired("eno1")
MACHINE = Owner.machine()
SECRET = "password with spaces"
NOTE = {
    "attempt": {
        "time": "2026-12-23T00:10:00+00:00",
        "code": DnsHostNameWrong.code,
        "profile": "",
        "template": "wrong: use `pact fix dns-hostname`",
        "values": {"account": "PC1$", "found": "pc1", "expected": "pc1.example.org"},
        "domain": "pact",
    },
    "refused": ["office"],
    "untested": [],
    "worked": {"office": "cert-1"},
}


def use(monkeypatch, root, name, settings_name):
    """Keep everything in ``root``, under the name that the program has."""
    config, state = root / "etc" / name, root / "var/lib" / name
    monkeypatch.setattr(utils, "PROFILE_DIR", config / "profiles")
    monkeypatch.setattr(utils, "SETTINGS_FILE", config / settings_name)
    monkeypatch.setattr(utils, "FILES_DIR", state / "files")
    monkeypatch.setattr(utils, "CERTIFICATES_DIR", state / "certificates")
    monkeypatch.setattr(utils, "RUNTIME_DIR", root / "run" / name)
    monkeypatch.setattr(utils, "BACKUP_DIR", root / "var/backups" / name)
    return SimpleNamespace(config=config, state=state, runtime=utils.RUNTIME_DIR, backups=utils.BACKUP_DIR)


@pytest.fixture
def pc(monkeypatch):
    """Make a PC in a directory: ``pc(root)`` with ``pact`` and a connected profile, or without it."""

    def make(root, pact=True):
        for directory in ("etc", "var/lib", "var/backups", "run"):
            (root / directory).mkdir(parents=True)
        nmcli = FakeNmcli(root)
        old = use(monkeypatch, root, "pact", "pact.ini")
        ca = root / "ca.pem"
        ca.write_text("a certificate")
        if pact:
            backend = NetworkManager(run=nmcli, machine_id=MACHINE_ID, cable_prefix="pact", host_name=lambda: "pc1")
            values = {"identity": "alice", "password": SECRET, "ca_cert": str(ca)}
            profile = Profile(name="office", target=WIRED, scope=Scope.MACHINE, connector="dummy", settings=values)
            assert Profiles(backend, {"dummy": Dummy}).save(profile) is True
            store = utils.CERTIFICATES_DIR / "0123456789abcdef"
            (store / "cert-1").mkdir(parents=True)
            (store / "cert-1" / utils.STORE_CERTIFICATE).write_text("the certificate")
            (store / utils.STORE_CURRENT).symlink_to("cert-1")
            (store / enrollment_utils.RENEWAL_FILE).write_text(json.dumps(NOTE))
            old.runtime.mkdir()
            (old.runtime / "failed-logins.json").write_text("[]")
            (old.backups / "2026-12-01T10-00-00" / "etc").mkdir(parents=True)
            nmcli.calls.clear()

        for name, directory in vars(old).items():
            monkeypatch.setattr(utils, {"backups": "OLD_BACKUP_DIR"}.get(name, f"OLD_{name.upper()}_DIR"), directory)
        new = use(monkeypatch, root, "pardus-connector", "pardus-connector.ini")
        backend = NetworkManager(run=nmcli, machine_id=MACHINE_ID, host_name=lambda: "pc1")
        return SimpleNamespace(root=root, old=old, new=new, nmcli=nmcli, backend=backend, uid=backend.profile_uuid(WIRED, MACHINE))

    return make


def check_taken_over(pc):
    """Everything is at its new place, and works from there."""
    assert not pc.old.config.exists() and not pc.old.runtime.exists() and not pc.old.backups.exists()
    profiles = Profiles(pc.backend, {"dummy": Dummy})
    copy = profiles.load("office").settings["ca_cert"]
    assert copy.startswith(f"{pc.new.state}/files/office/ca_cert-")
    connection = pc.nmcli.profile(pc.uid)
    assert connection["802-1x.ca-cert"] == copy
    assert connection["connection.id"] == "pardus-connector-eno1 (pc1)"
    assert connection["802-1x.password"] == SECRET
    assert CertificateStore(utils.CERTIFICATES_DIR / "0123456789abcdef").current().certificate.read_text() == "the certificate"
    note = json.loads((utils.CERTIFICATES_DIR / "0123456789abcdef" / enrollment_utils.RENEWAL_FILE).read_text())
    assert (note["attempt"]["domain"], note["attempt"]["template"]) == ("pardus-connector", DnsHostNameWrong.template)
    assert {**note, "attempt": None} == {**NOTE, "attempt": None}
    assert (pc.new.runtime / "failed-logins.json").read_text() == "[]"

    # The connection stayed up, and nothing is left for the daemon to change, which would start it again.
    assert profiles.status("office").state is State.CONNECTED
    assert profiles.apply("office") is False
    assert not pc.nmcli.commands("--wait") and not pc.nmcli.commands("connection", "down")


def write_settings(path, prefix):
    """A settings file that only its owner can change, whatever the umask is: any other is ignored (Q53)."""
    path.parent.mkdir(exist_ok=True)
    path.parent.chmod(0o755)
    path.write_text(f"[connections]\ncable_prefix = {prefix}\n")
    path.chmod(0o644)


def in_backups(pc, path):
    """The copies of a file that are in the backups."""
    return [directory / path.relative_to("/") for directory in pc.new.backups.iterdir() if (directory / path.relative_to("/")).exists()]


def test_everything_is_taken_over(pc, tmp_path):
    pc = pc(tmp_path / "pc")
    profile = (pc.old.config / "profiles" / "office.ini").read_text()
    connection = pc.nmcli.profiles[pc.uid]["file"]
    upgrade(pc.backend)
    check_taken_over(pc)

    assert (pc.new.backups / "2026-12-01T10-00-00").is_dir()  # an old backup
    assert [path.read_text() for path in in_backups(pc, pc.old.config / "profiles" / "office.ini")] == [profile]
    assert len(in_backups(pc, connection)) == 1
    assert len(in_backups(pc, pc.old.state / "certificates/0123456789abcdef/cert-1/certificate.pem")) == 1
    assert not in_backups(pc, pc.old.runtime / "failed-logins.json")  # what is only in memory stays there


def test_a_connection_in_use_still_finds_its_files(pc, tmp_path):
    """wpa_supplicant opens them again after a login that failed, by the paths it got when it was activated."""
    pc = pc(tmp_path / "pc")
    before = pc.nmcli.profile(pc.uid)["802-1x.ca-cert"]
    assert before.startswith(str(pc.old.state))
    upgrade(pc.backend)
    assert pc.old.state.is_symlink()
    with open(before) as file:
        assert file.read() == "a certificate"


def test_the_second_time_nothing_is_left_to_do(pc, tmp_path):
    pc = pc(tmp_path / "pc")
    upgrade(pc.backend)
    backups = sorted(pc.new.backups.iterdir())
    pc.nmcli.calls.clear()
    upgrade(pc.backend)
    assert sorted(pc.new.backups.iterdir()) == backups
    assert not pc.nmcli.commands("connection", "modify")
    check_taken_over(pc)


def test_without_pact_nothing_happens(pc, tmp_path):
    pc = pc(tmp_path / "pc", pact=False)
    before = sorted(pc.root.rglob("*"))
    upgrade(pc.backend)
    assert sorted(pc.root.rglob("*")) == before
    assert pc.nmcli.calls == []


@pytest.mark.parametrize("step", ["backup", "_place", "sync_directory", "write_file", "_rewrite_renewals", "_update_connections"])
@pytest.mark.parametrize("before", [True, False], ids=["before", "after"])
def test_an_interrupted_upgrade_goes_on(pc, tmp_path, step, before):
    """Stopped before and after each call of each step, the next run finishes it."""
    real = getattr(upgrade_module, step)
    for stop_at in range(1, 20):
        calls = 0

        def stop(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == stop_at and before:
                raise OSError("stopped")
            result = real(*args, **kwargs)
            if calls == stop_at:
                raise OSError("stopped")
            return result

        with pytest.MonkeyPatch.context() as patch:
            computer = pc(tmp_path / str(stop_at))
            patch.setattr(upgrade_module, step, stop)
            try:
                upgrade(computer.backend)
            except OSError as error:
                assert str(error) == "stopped"
            else:
                assert stop_at > 1, "the step was never reached"
                return
        upgrade(computer.backend)
        check_taken_over(computer)
    raise AssertionError("the upgrade never got to its end")


def test_without_a_backup_nothing_is_moved(pc, tmp_path, monkeypatch, caplog):
    pc = pc(tmp_path / "pc")

    def fail(*paths):
        raise BackupFailed(path="/etc/pact", reason="No space left on device")

    monkeypatch.setattr(upgrade_module, "backup", fail)
    monkeypatch.setattr(upgrade_module, "NetworkManager", lambda **_: pc.backend)
    assert main() == 1
    assert "No space left on device" in caplog.text and "dpkg --configure -a" in caplog.text
    assert (pc.old.config / "profiles" / "office.ini").is_file() and pc.old.state.is_dir()
    assert not pc.new.config.exists() and not pc.new.state.exists()


def test_without_networkmanager_the_connection_goes_on_with_its_old_paths(pc, tmp_path, monkeypatch, caplog):
    pc = pc(tmp_path / "pc")
    stopped = backends_utils.NOT_FOUND - 2  # nmcli's exit status when NetworkManager isn't running

    def not_running(args, stdin=None):
        return SimpleNamespace(returncode=stopped, stdout="", stderr="Error: NetworkManager is not running.")

    backend = NetworkManager(run=not_running, machine_id=MACHINE_ID)
    monkeypatch.setattr(upgrade_module, "NetworkManager", lambda **_: backend)
    assert main() == 0
    assert "NetworkManager is not running" in caplog.text
    assert Profiles(pc.backend, {"dummy": Dummy}).load("office")
    with open(pc.nmcli.profile(pc.uid)["802-1x.ca-cert"]) as file:
        assert file.read() == "a certificate"


def test_the_settings_get_their_new_name_and_name_the_connections(pc, tmp_path, monkeypatch):
    pc = pc(tmp_path / "pc")
    write_settings(pc.old.config / "pact.ini", "CORP")
    prefixes = []

    def backend(cable_prefix):
        prefixes.append(cable_prefix)
        return pc.backend

    monkeypatch.setattr(upgrade_module, "NetworkManager", backend)
    assert main() == 0
    assert prefixes == ["CORP"]
    assert settings.load().cable_prefix == "CORP"
    assert not (pc.new.config / "pact.ini").exists()


def test_what_is_there_already_stays(pc, tmp_path, caplog):
    """Such as settings that were deployed for the new name before the upgrade, and new backups."""
    pc = pc(tmp_path / "pc")
    write_settings(pc.old.config / "pact.ini", "OLD")
    write_settings(utils.SETTINGS_FILE, "NEW")
    (pc.new.backups / "2026-12-01T10-00-00").mkdir(parents=True)

    upgrade(pc.backend)
    assert settings.load().cable_prefix == "NEW"
    assert f"{utils.SETTINGS_FILE} was there already" in caplog.text
    assert [path.read_text() for path in in_backups(pc, pc.old.config / "pact.ini")] == ["[connections]\ncable_prefix = OLD\n"]
    assert (pc.new.backups / "2026-12-01T10-00-00").is_dir() and (pc.new.backups / "2026-12-01T10-00-00-2" / "etc").is_dir()
    check_taken_over(pc)


def test_only_the_paths_in_a_profile_change(pc, tmp_path, caplog):
    """A file that an administrator wrote keeps its comments, and one with a mistake is moved too."""
    pc = pc(tmp_path / "pc")
    written = (
        "# for /etc/pact/ca.pem\n[profile]\nwired = eno2\nscope = machine\nconnector = dummy\n\n[settings]\n"
        "identity = pact\nca_cert={config}/ca.pem\nother = /etc/pactum/x, {config}/y\n"
    )
    (pc.old.config / "ca.pem").write_text("another certificate")
    (pc.old.config / "profiles" / "hand.ini").write_text(written.format(config=pc.old.config))
    (pc.old.config / "profiles" / "broken.ini").write_bytes(b"\xff client_cert = " + bytes(pc.old.state) + b"/files/x.pem\n")

    upgrade(pc.backend)
    changed = written.format(config=pc.old.config).replace(f"ca_cert={pc.old.config}", f"ca_cert={pc.new.config}")
    assert (utils.PROFILE_DIR / "hand.ini").read_text() == changed
    assert (pc.new.config / "ca.pem").read_text() == "another certificate"
    assert (utils.PROFILE_DIR / "broken.ini").read_bytes() == b"\xff client_cert = " + bytes(pc.new.state) + b"/files/x.pem\n"
    assert "profile broken can't be read" in caplog.text


@needs_setfacl
def test_a_named_user_can_still_read_their_certificates(pc, tmp_path):
    pc = pc(tmp_path / "pc")
    copy = next((pc.old.state / "files" / "office").iterdir())
    share(copy, 61000)
    allowed = extra_acl(copy)
    upgrade(pc.backend)
    assert allowed and extra_acl(pc.new.state / "files" / "office" / copy.name) == allowed


def test_a_damaged_note_does_not_stop_it(pc, tmp_path, caplog):
    pc = pc(tmp_path / "pc")
    for name, text in {"a": "{", "b": '{"attempt": 3}', "c": "[]", "d": '{"attempt": null, "refused": []}'}.items():
        (pc.old.state / "certificates" / name).mkdir()
        (pc.old.state / "certificates" / name / enrollment_utils.RENEWAL_FILE).write_text(text)
    with caplog.at_level(logging.ERROR):
        upgrade(pc.backend)
    assert not caplog.records
    check_taken_over(pc)
    assert (utils.CERTIFICATES_DIR / "b" / enrollment_utils.RENEWAL_FILE).read_text() == '{"attempt": 3}'


def test_the_old_places():
    assert [str(path) for path in (utils.OLD_CONFIG_DIR, utils.OLD_STATE_DIR, utils.OLD_RUNTIME_DIR, utils.OLD_BACKUP_DIR)] == [
        "/etc/pact", "/var/lib/pact", "/run/pact", "/var/backups/pact",
    ]  # fmt: skip
