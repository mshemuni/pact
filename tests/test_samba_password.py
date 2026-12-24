"""``pardus-connector fix samba-password`` (#109), with fake tools that do what the real ones did in the lab."""

import json
import os
import sys
from pathlib import Path

import pytest

from pardus_connector import machine_password as password_module
from pardus_connector import samba_password as module
from pardus_connector import utils
from pardus_connector.enrollment import kerberos
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.errors import (
    BackupFailed,
    CommandFailed,
    InternalError,
    MachineKeytabNotWorking,
    MachinePasswordNotChanged,
    MachinePasswordNotCopied,
    NoControllerAnswers,
    NotJoinedWithSssd,
    SambaIsController,
    SambaSettingNotChanged,
    SssdConfigRefused,
    SssdNotRestarted,
    TdbMissing,
    ToolMissing,
)
from pardus_connector.files import replace_file
from pardus_connector.ini import set_options
from pardus_connector.samba_password import SambaCopy, SambaPassword, SambaSetting

SSSD = """\
[sssd]
domains = example.org
config_file_version = 2

# the domain
[domain/example.org]
id_provider = ad
"""
SMB = """\
# Sample file
[global]
   workgroup = WORKGROUP
;  security = user
   server role = standalone server

[homes]
   read only = yes
"""
MEMBER = {"workgroup": "EXAMPLE", "realm": "EXAMPLE.ORG", "security": "ads", "server role": "member server"}
KEPT = f"{utils.SSSD_UPDATE_SAMBA} = true"
OLD, NEW = "old-password", "new-password"


def failed(command, status=1, output="no"):
    return CommandFailed(command=command, status=status, output=output)


class PC:
    """A PC joined with SSSD: its files, and the tools. The databases are JSON, and the keytab holds the password itself."""

    def __init__(self, tmp_path):
        self.sssd, self.smb = tmp_path / "sssd" / "sssd.conf", tmp_path / "samba" / "smb.conf"
        self.secrets, self.keytab = tmp_path / "private" / "secrets.tdb", tmp_path / "krb5.keytab"
        (self.sssd.parent / "conf.d").mkdir(parents=True)
        self.smb.parent.mkdir()
        self.sssd.write_text(SSSD)
        self.sssd.chmod(0o640)
        self.smb.write_text(SMB)
        self.keytab.write_text(OLD)
        self.in_ad = OLD
        self.controllers = {"dc1.example.org": {}}  # what adcli info says besides the usual
        self.silent = set()
        self.issues = ""  # what sssctl finds anyway
        self.refuses = False  # whether sssctl doesn't accept the option
        self.adcli = "works"  # or: fails, fails after, does nothing, loses the keytab
        self.net = "works"  # or: refuses, forgets (only in adcli's hands)
        self.restarts = True
        self.calls, self.stdin, self.waits, self.krb5 = [], [], [], []

    # --- the files

    def files(self):
        return {path: path.read_bytes() if path.exists() else None for path in (self.sssd, self.smb, self.secrets, self.keytab)}

    def read(self, path):
        if not path.exists():
            raise FileNotFoundError(path)
        return {key.encode(): value.encode() for key, value in json.loads(path.read_text()).items()}

    def prepare(self, path, domain):
        path.parent.mkdir(exist_ok=True)
        database = json.loads(path.read_text()) if path.exists() else {}
        database.setdefault(f"{utils.SECRETS_PASSWORD}/{domain}", "placeholder")
        path.write_text(json.dumps(database))

    def store(self, password, domain="EXAMPLE"):
        self.prepare(self.secrets, domain)
        self.secrets.write_text(json.dumps(json.loads(self.secrets.read_text()) | {f"{utils.SECRETS_PASSWORD}/{domain}": password}))

    def make_right(self):
        self.sssd.write_text(SSSD + KEPT + "\n")
        self.smb.write_text("[global]\n" + "".join(f"{name} = {value}\n" for name, value in MEMBER.items()))
        self.store(OLD)

    # --- the tools

    def __call__(self, command, variables, stdin=""):
        self.calls.append(command)
        return getattr(self, command[0])(command, variables, stdin) or ""

    def testparm(self, command, _variables, _stdin):
        name = next(part.partition("=")[2] for part in command if part.startswith("--parameter-name="))
        text = Path(command[3] if len(command) > 3 else self.smb).read_text()
        found = {"security": "AUTO", "server role": "auto"}
        for line in text.partition("[homes]")[0].splitlines():
            key, equals, value = line.partition("=")
            if equals and line.strip()[0] not in "#;":
                found[key.strip()] = value.strip()
        return found.get(name, "") + "\n"

    def sssctl(self, _command, _variables, _stdin):
        issues = self.issues + (" not allowed" if self.refuses and KEPT in self.sssd.read_text() else "")
        if issues:
            raise failed("sssctl config-check", output=issues)

    def klist(self, _command, _variables, _stdin):
        return "   2 PC1$@EXAMPLE.ORG\n"

    def kinit(self, command, variables, _stdin):
        first, _, rest = variables["KRB5_CONFIG"].partition(":")
        self.krb5.append((Path(first).read_text(), rest, variables["SSSD_KRB5_LOCATOR_DISABLE"]))
        if self.keytab.read_text() != self.in_ad:
            raise failed("kinit", output="Preauthentication failed")

    def net_(self, command, stdin):
        private = next((Path(part.partition("private dir=")[2]) for part in command if "private dir=" in part), None)
        path = private / "secrets.tdb" if private else self.secrets
        database = json.loads(path.read_text())
        if "setdomainsid" in command:
            assert private, "only adcli sets the real one"
            database[f"{utils.SECRETS_SID}/EXAMPLE"] = "sid"
        elif self.net == "refuses" or f"{utils.SECRETS_SID}/EXAMPLE" not in database:
            raise failed("net changesecretpw", output="Unable to write the machine account password")
        else:
            database[f"{utils.SECRETS_PASSWORD}/EXAMPLE"] = stdin.strip()
        path.write_text(json.dumps(database))

    def adcli_update(self, command):
        assert list(utils.BACKUP_DIR.rglob("krb5.keytab")), "the files are backed up first"
        assert "--domain-controller=dc1.example.org" in command
        assert {"--add-samba-data", "--computer-password-lifetime=0"} <= set(command)
        if self.adcli == "does nothing":
            return
        if self.adcli == "fails":
            raise failed("adcli", 5, "Couldn't set password")
        self.in_ad = NEW if self.in_ad == OLD else f"{self.in_ad}er"
        if self.net == "works":
            assert json.loads(self.secrets.read_text())[f"{utils.SECRETS_PASSWORD}/EXAMPLE"], "net needs an entry"
            self.store(self.in_ad)
        if self.adcli == "loses the keytab":
            raise failed("adcli", 7, "Couldn't write keytab")
        self.keytab.write_text(self.in_ad)
        if self.adcli == "fails after":
            raise failed("adcli", 7, "Couldn't add a service name")

    def systemctl(self, command, _variables, _stdin):
        assert command == ["systemctl", "restart", "sssd.service"]
        if not self.restarts:
            raise failed("systemctl", output="start limit")

    def run(self, *start):
        return [command for command in self.calls if command[: len(start)] == list(start)]


def _adcli(pc, command, _variables, _stdin):
    if command[1] == "update":
        return pc.adcli_update(command)
    host = command[2].partition("=")[2]
    values = {"domain-name": "example.org", "domain-short": "EXAMPLE", "domain-controller-flags": "ldap kdc writable"}
    return "[domain]\n" + "".join(f"{key} = {value}\n" for key, value in (values | pc.controllers[host]).items())


def _net(pc, command, _variables, stdin):
    if command[1] == "ads":
        assert command == ["net", "ads", "testjoin", "-S", "dc1.example.org"]
        if json.loads(pc.secrets.read_text())[f"{utils.SECRETS_PASSWORD}/EXAMPLE"] != pc.in_ad:
            raise failed("net ads testjoin", 255, "Join to domain is not valid")
        return "Join is OK\n"
    pc.stdin.append(stdin)
    return pc.net_(command, stdin)


@pytest.fixture
def pc(tmp_path, monkeypatch):
    pc = PC(tmp_path)
    call = PC.__call__

    def run(self, command, variables, stdin=""):
        if command[0] in ("adcli", "net"):  # these names are also what a test sets
            self.calls.append(command)
            return {"adcli": _adcli, "net": _net}[command[0]](self, command, variables, stdin) or ""
        return call(self, command, variables, stdin)

    monkeypatch.setattr(PC, "__call__", run)
    monkeypatch.setattr(utils, "SSSD_CONFIG", pc.sssd)
    monkeypatch.setattr(utils, "SAMBA_CONFIG", pc.smb)
    monkeypatch.setattr(utils, "SAMBA_SECRETS", pc.secrets)
    monkeypatch.setattr(enrollment_utils, "KEYTAB", pc.keytab)
    monkeypatch.setattr(utils, "BACKUP_DIR", tmp_path / "backups")
    monkeypatch.setattr(utils, "RUNTIME_DIR", tmp_path / "run")
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc1")
    monkeypatch.setattr(module.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(
        password_module, "_is_outdated", lambda password, *_: password.decode() != pc.keytab.read_text()
    )
    return pc


def fixer(pc):
    return SambaPassword(pc, pc.read, pc.prepare, lambda domain: list(pc.controllers), lambda host: host not in pc.silent, pc.waits.append)


# --- looking ----------------------------------------------------------------------------------------------


def test_a_plain_sssd_join_needs_everything(pc):
    before = pc.files()
    assert fixer(pc).look() == SambaCopy(
        "PC1$", True, "domain/example.org",
        (
            SambaSetting("workgroup", "WORKGROUP", "EXAMPLE"), SambaSetting("realm", "", "EXAMPLE.ORG"),
            SambaSetting("security", "AUTO", "ads"), SambaSetting("server role", "standalone server", "member server"),
        ),
    )  # fmt: skip
    assert pc.files() == before


def test_nothing_to_fix(pc):
    pc.make_right()
    before = pc.files()
    assert fixer(pc).look().is_right
    assert fixer(pc).fix() is False
    assert pc.files() == before and not utils.BACKUP_DIR.exists()
    assert not pc.run("systemctl") and not pc.run("adcli", "update")


def test_an_outdated_copy_needs_a_new_password_only(pc):
    pc.make_right()
    pc.store("much older")
    assert fixer(pc).look() == SambaCopy("PC1$", True, "", ())


def test_a_copy_under_another_name_doesnt_count(pc):
    pc.make_right()
    pc.secrets.unlink()
    pc.store(OLD, "WORKGROUP")
    assert fixer(pc).look().password


def test_a_winbind_join_is_left_alone(pc):
    pc.sssd.unlink()
    before = pc.files()
    for call in (fixer(pc).look, fixer(pc).fix):
        with pytest.raises(NotJoinedWithSssd):
            call()
    assert pc.files() == before and not pc.calls


@pytest.mark.parametrize(("tool", "package"), [("adcli", "adcli"), ("net", "samba-common-bin"), ("sssctl", "sssd-tools")])
def test_a_missing_tool_is_named_with_its_package(pc, monkeypatch, tool, package):
    monkeypatch.setattr(module.shutil, "which", lambda name: None if name == tool else name)
    with pytest.raises(ToolMissing, match=f"{tool} isn't installed; install the package {package}"):
        fixer(pc).look()


def test_a_controller_that_can_be_used_is_chosen(pc):
    pc.controllers = {
        "silent.example.org": {}, "other.example.org": {"domain-name": "other.org"},
        "rodc.example.org": {"domain-controller-flags": "ldap kdc"}, "dc1.example.org": {},
    }  # fmt: skip
    pc.silent = {"silent.example.org"}
    assert fixer(pc).fix() is True
    assert not any("silent" in part for command in pc.calls for part in command)  # adcli would hang


def test_no_controller_answers(pc):
    pc.silent = set(pc.controllers)
    before = pc.files()
    with pytest.raises(NoControllerAnswers, match="example.org"):
        fixer(pc).fix()
    assert pc.files() == before


def test_a_samba_domain_controller_is_left_alone(pc):
    pc.smb.write_text("[global]\nserver role = active directory domain controller\n")
    with pytest.raises(SambaIsController):
        fixer(pc).look()


# --- correcting ---------------------------------------------------------------------------------------------


def test_everything_is_corrected(pc):
    assert fixer(pc).fix() is True
    assert pc.in_ad == NEW == pc.keytab.read_text()
    assert fixer(pc).look().is_right
    assert pc.sssd.read_text() == SSSD.replace("[domain/example.org]\n", f"[domain/example.org]\n{KEPT}\n")
    assert pc.sssd.stat().st_mode & 0o777 == 0o640
    text = pc.smb.read_text()
    assert "   workgroup = EXAMPLE\n;  security = user\n   server role = member server\n" in text
    assert text.startswith("# Sample file\n[global]\n") and text.endswith("[homes]\n   read only = yes\n")
    (backup,) = utils.BACKUP_DIR.iterdir()
    assert {path.name for path in backup.rglob("*") if path.is_file()} == {"sssd.conf", "smb.conf", "krb5.keytab"}
    assert len(pc.run("systemctl")) == 1


def test_kerberos_asks_only_the_controller_that_has_the_new_password(pc):
    fixer(pc).fix()
    ((config, more, no_plugin),) = pc.krb5
    assert "EXAMPLE.ORG = {" in config and "kdc = dc1.example.org" in config
    assert (more, no_plugin) == ("/etc/krb5.conf", "1")


def test_the_password_stays_if_only_sssd_has_to_be_told(pc):
    pc.make_right()
    pc.sssd.write_text(SSSD)
    assert fixer(pc).fix() is True
    assert pc.in_ad == OLD and KEPT in pc.sssd.read_text()
    assert pc.run("systemctl") and not pc.run("adcli", "update")


def test_the_rehearsal_never_touches_the_real_database(pc):
    pc.net = "refuses"
    before = pc.files()
    with pytest.raises(MachinePasswordNotChanged, match="Unable to write"):
        fixer(pc).fix()
    assert pc.files() == before and pc.in_ad == OLD
    assert not pc.run("adcli", "update")
    assert not any(secret.strip() in part for secret in pc.stdin if secret for command in pc.calls for part in command)


def test_issues_that_sssctl_found_before_dont_count(pc, caplog):
    pc.issues = "Attribute 'config_file_version' is not allowed"
    assert fixer(pc).fix() is True
    assert "already found issues" in caplog.text


@pytest.mark.parametrize("issues", ["", "config_file_version"])
def test_an_sssd_conf_that_is_refused_is_put_back(pc, issues):
    pc.refuses, pc.issues = True, issues
    before = pc.files()
    with pytest.raises(SssdConfigRefused, match="not allowed"):
        fixer(pc).fix()
    assert pc.files() == before and pc.in_ad == OLD


def test_a_file_in_conf_d_that_overrides_it(pc):
    (pc.sssd.parent / "conf.d" / "50.conf").write_text(f"[domain/example.org]\n{utils.SSSD_UPDATE_SAMBA} = false\n")
    before = pc.files()
    with pytest.raises(SssdConfigRefused, match=r"conf\.d"):
        fixer(pc).fix()
    assert pc.files() == before


def test_a_samba_setting_that_stays_wrong(pc, monkeypatch):
    testparm = PC.testparm
    monkeypatch.setattr(
        PC, "testparm", lambda self, command, *more: "OTHER" if "--parameter-name=realm" in command else testparm(self, command, *more)
    )
    before = pc.files()
    with pytest.raises(SambaSettingNotChanged, match="realm = EXAMPLE.ORG"):
        fixer(pc).fix()
    assert pc.files() == before


def test_without_a_backup_nothing_changes(pc, monkeypatch):
    def failing(*_paths):
        raise BackupFailed(path="x", reason="disk full")

    monkeypatch.setattr(module, "backup", failing)
    before = pc.files()
    with pytest.raises(BackupFailed):
        fixer(pc).fix()
    assert pc.files() == before


# --- adcli failing --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("adcli", "reason"), [("fails", "Couldn't set password"), ("does nothing", "adcli changed nothing")])
@pytest.mark.parametrize("had_copy", [False, True])
def test_adcli_fails_before_the_change(pc, adcli, reason, had_copy):
    if had_copy:
        pc.store("much older")
    pc.adcli = adcli
    before = pc.files()
    with pytest.raises(MachinePasswordNotChanged, match=reason):
        fixer(pc).fix()
    assert pc.files() == before
    assert not pc.run("systemctl")


def test_adcli_fails_after_everything_was_written(pc, caplog):
    pc.adcli = "fails after"
    assert fixer(pc).fix() is True
    assert "Couldn't add a service name" in caplog.text


def test_samba_has_no_copy_after_the_change(pc):
    pc.net = "forgets"
    with pytest.raises(MachinePasswordNotCopied, match="again. Don't put back"):
        fixer(pc).fix()
    assert pc.keytab.read_text() == NEW and KEPT in pc.sssd.read_text()  # nothing is put back
    assert pc.run("systemctl")
    assert fixer(pc).look().password  # and the next run corrects it
    pc.net = "works"
    assert fixer(pc).fix() is True


def test_the_keytab_doesnt_work_after_the_change(pc):
    pc.adcli = "loses the keytab"
    with pytest.raises(MachineKeytabNotWorking, match="Couldn't write keytab.*joined to the domain again"):
        fixer(pc).fix()
    assert json.loads(pc.secrets.read_text())[f"{utils.SECRETS_PASSWORD}/EXAMPLE"] == NEW  # nothing is put back
    assert len(pc.waits) == enrollment_utils.REREAD_TRIES - 1


@pytest.mark.parametrize("error", [KeyboardInterrupt, OSError])
def test_nothing_is_put_back_when_nobody_knows_how_far_adcli_came(pc, monkeypatch, error):
    update = PC.adcli_update

    def interrupted(self, command):
        update(self, command)
        raise error

    monkeypatch.setattr(PC, "adcli_update", interrupted)
    with pytest.raises(error):
        fixer(pc).fix()
    assert json.loads(pc.secrets.read_text())[f"{utils.SECRETS_PASSWORD}/EXAMPLE"] == NEW


def test_sssd_doesnt_restart(pc):
    pc.restarts = False
    with pytest.raises(SssdNotRestarted, match="systemctl restart sssd"):
        fixer(pc).fix()
    assert fixer(pc).look().is_right


# --- the one-time service (Q84) ---------------------------------------------------------------------------------


@pytest.fixture
def service(pc, monkeypatch):
    """What ``systemctl start`` does: it runs the service's program."""
    monkeypatch.setattr(module.signal, "signal", lambda *_: None)
    monkeypatch.setattr(module, "SambaPassword", lambda _run: fixer(pc))
    started = []

    def run(command, _variables):
        started.append(command)
        assert module.main() == 0

    yield run
    assert started == [["systemctl", "start", utils.SAMBA_PASSWORD_UNIT]]
    assert not list(utils.RUNTIME_DIR.iterdir())  # the answer is gone


def test_the_service_tells_the_daemon_that_it_changed_something(pc, service):
    assert module.run_service(service) is True


def test_the_service_tells_the_daemon_that_nothing_was_wrong(pc, service):
    pc.make_right()
    assert module.run_service(service) is False


def test_the_services_error_arrives_whole(pc, service):
    pc.adcli = "fails"
    with pytest.raises(MachinePasswordNotChanged, match="Couldn't set password") as raised:
        module.run_service(service)
    assert raised.value.values["account"] == "PC1$"  # so that each client can show it in its own language


def test_an_unexpected_error_has_no_details(pc, service, monkeypatch):
    monkeypatch.setattr(module, "SambaPassword", lambda _run: 1 / 0)
    with pytest.raises(InternalError):
        module.run_service(service)


def test_an_old_answer_isnt_taken_for_a_new_one():
    utils.RUNTIME_DIR.mkdir(exist_ok=True)
    (utils.RUNTIME_DIR / utils.SAMBA_PASSWORD_ANSWER).write_text('{"changed": true}')
    with pytest.raises(InternalError):
        module.run_service(lambda *_: "")


@pytest.fixture(autouse=True)
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "RUNTIME_DIR", tmp_path / "run")


# --- the parts ------------------------------------------------------------------------------------------------------


class FakeTdb(dict):
    def open(self, name, flags, mode):
        assert flags == os.O_RDWR | os.O_CREAT and mode == 0o600
        return self

    def transaction_start(self):
        pass

    transaction_commit = close = transaction_start


def test_the_entry_that_net_needs(tmp_path, monkeypatch):
    password, changed = b"SECRETS/MACHINE_PASSWORD/EXAMPLE", b"SECRETS/MACHINE_LAST_CHANGE_TIME/EXAMPLE"
    fake = FakeTdb()
    monkeypatch.setitem(sys.modules, "tdb", fake)
    module.make_entry(tmp_path / "private" / "secrets.tdb", "EXAMPLE")
    # Not the present time: a placeholder that stays must count as outdated (found in the lab).
    assert fake == {password: utils.PLACEHOLDER_PASSWORD, changed: b"\1\0\0\0"}
    fake.update({password: b"real\0", changed: b"1234"})
    module.make_entry(tmp_path / "private" / "secrets.tdb", "EXAMPLE")
    assert fake == {password: b"real\0", changed: b"1234"}
    monkeypatch.setitem(sys.modules, "tdb", None)
    with pytest.raises(TdbMissing):
        module.make_entry(tmp_path / "secrets.tdb", "EXAMPLE")


def test_a_controller_must_answer_on_every_port(monkeypatch):
    asked = []

    class Connection:
        def close(self):
            pass

    def connect(address, timeout):
        asked.append(address[1])
        if address == ("dc2", 464):
            raise TimeoutError
        return Connection()

    monkeypatch.setattr(module.socket, "create_connection", connect)
    assert module.answers("dc1") and asked == list(utils.CONTROLLER_PORTS)
    assert not module.answers("dc2")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", "[global]\nwork group = X\n"),
        ("[other]\na = 1\n", "[other]\na = 1\n\n[global]\nwork group = X\n"),
        ("[ Global ]\n\tWorkGroup=a\nb = 2", "[ Global ]\n\twork group = X\nb = 2"),
        ("[global]\n# workgroup = a\n[x]\nworkgroup = b\n", "[global]\nwork group = X\n# workgroup = a\n[x]\nworkgroup = b\n"),
        ("[global]\nworkgroup = a \\\n  b \\\n  c\nd = 1\n", "[global]\nwork group = X\nd = 1\n"),
        ("[global]\nd = a \\\n workgroup = b\n", "[global]\nwork group = X\nd = a \\\n workgroup = b\n"),
        ("[global]\nworkgroup = a\nworkgroup = b\n", "[global]\nwork group = X\nwork group = X\n"),
    ],
)
def test_setting_an_option_leaves_the_rest(text, expected):
    assert set_options(text, "global", {"work group": "X"}) == expected


def test_replacing_another_programs_file(tmp_path):
    path, link = tmp_path / "a.conf", tmp_path / "link.conf"
    path.write_text("old")
    path.chmod(0o604)
    link.symlink_to(path)
    replace_file(link, b"new")
    assert link.is_symlink() and path.read_text() == "new" and path.stat().st_mode & 0o777 == 0o604
    replace_file(tmp_path / "new.conf", b"x")
    assert (tmp_path / "new.conf").stat().st_mode & 0o777 == 0o644
    assert sorted(each.name for each in tmp_path.iterdir()) == ["a.conf", "link.conf", "new.conf"]
