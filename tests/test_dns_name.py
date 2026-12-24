"""``pardus-connector fix dns-hostname`` (#72): the machine's DNS name in Active Directory, with fake tools."""

import pytest

from pardus_connector import utils as root_utils
from pardus_connector.enrollment import kerberos, utils
from pardus_connector.enrollment.dns_name import DnsHostName, DnsName
from pardus_connector.errors import (
    BackupFailed,
    CommandFailed,
    ComputerAccountNotFound,
    ComputerNameMismatch,
    DnsHostNameNotChanged,
    DnsHostNameStillWrong,
    DnsHostNameUnexpected,
)

FQDN = "pc1.example.org"
KEYTAB = "   2 PC1$@EXAMPLE.ORG\n   2 host/pc1.example.org@EXAMPLE.ORG\n"
RECORD = "dn: CN=PC1,CN=Computers,DC=example,DC=org\n"


class Tools:
    """klist, kinit, ldapsearch and adcli. ``names`` are what ldapsearch finds, one after another; the last one stays."""

    def __init__(self, *names):
        self.names = list(names)
        self.adcli = None  # what adcli raises
        self.after_adcli = [FQDN]  # what ldapsearch finds after adcli ran
        self.calls = []

    def __call__(self, command, variables):
        self.calls.append(command)
        if command[0] == "kinit":
            kerberos.Path(command[command.index("-c") + 1]).write_text("ticket")
            return ""
        if command[0] == "klist":
            return KEYTAB
        if command[0] == "adcli":
            assert backups(), "the keytab is backed up first"
            if self.adcli is not None:
                raise self.adcli
            self.names = list(self.after_adcli)
            return ""
        assert command[0] == "ldapsearch"
        name = self.names.pop(0) if len(self.names) > 1 else self.names[0]
        if name is None:
            return ""  # no such account
        return RECORD + (f"dNSHostName: {name}\n" if name else "")

    def run(self, tool):
        return [command for command in self.calls if command[0] == tool]


def backups():
    return [path for path in root_utils.BACKUP_DIR.rglob("krb5.keytab")] if root_utils.BACKUP_DIR.exists() else []


@pytest.fixture(autouse=True)
def machine(tmp_path, monkeypatch):
    keytab = tmp_path / "krb5.keytab"
    keytab.write_text("keys")
    monkeypatch.setattr(utils, "KEYTAB", keytab)
    monkeypatch.setattr(root_utils, "BACKUP_DIR", tmp_path / "backups")
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc1")


def dns_host_name(tools, waits=None):
    return DnsHostName("dc1.example.org", tools, (waits if waits is not None else []).append)


@pytest.mark.parametrize("found", ["pc1", "", FQDN, "PC1.Example.ORG"])
def test_look(found):
    name = dns_host_name(Tools(found)).look()
    assert name == DnsName("PC1$", found, FQDN)
    assert name.is_right is (found.lower() == FQDN)


@pytest.mark.parametrize("found", ["pc1", "PC1", ""])
def test_a_short_or_missing_name_is_corrected(found):
    tools = Tools(found)
    assert dns_host_name(tools).fix() is True
    (command,) = tools.run("adcli")
    cache = next(c for c in command if c.startswith("--login-ccache=")).partition("=")[2]
    assert command[:2] == ["adcli", "update"]
    assert {
        "--domain=example.org", "--domain-controller=dc1.example.org", f"--host-fqdn={FQDN}",
        f"--computer-password-lifetime={utils.ADCLI_PASSWORD_LIFETIME}",
    } <= set(command)  # fmt: skip
    assert cache and not kerberos.Path(cache).exists()  # the ticket is gone afterwards
    (backup,) = backups()
    assert backup.read_text() == "keys"


def test_a_right_name_is_left_alone():
    tools = Tools("PC1.example.org")
    assert dns_host_name(tools).fix() is False
    assert tools.run("adcli") == [] and backups() == []


def test_an_account_that_isnt_there():
    tools = Tools(None)
    with pytest.raises(ComputerAccountNotFound) as error:
        dns_host_name(tools).fix()
    assert error.value.values == {"account": "PC1$", "controller": "dc1.example.org"}
    assert tools.run("adcli") == []


def test_another_name_is_left_to_a_domain_administrator():
    tools = Tools("pc1.other.example")
    with pytest.raises(DnsHostNameUnexpected):
        dns_host_name(tools).fix()
    assert tools.run("adcli") == []


def test_an_account_with_another_name_is_left_alone(monkeypatch):
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "laptop7")
    tools = Tools("pc1")
    with pytest.raises(ComputerNameMismatch):
        dns_host_name(tools).fix()
    assert tools.run("adcli") == []


@pytest.mark.parametrize(
    "output", ["Couldn't find domain controller", "Couldn't set dNSHostName: Insufficient access"]
)  # adcli failing, and AD refusing the change
def test_adcli_failing(output):
    tools = Tools("pc1")
    tools.adcli = CommandFailed(command="adcli update", status=1, output=output)
    with pytest.raises(DnsHostNameNotChanged) as error:
        dns_host_name(tools).fix()
    assert error.value.values == {"account": "PC1$", "expected": FQDN, "reason": output}


def test_no_change_without_a_backup(monkeypatch, tmp_path):
    (tmp_path / "a-file").write_text("")
    monkeypatch.setattr(root_utils, "BACKUP_DIR", tmp_path / "a-file" / "backups")
    tools = Tools("pc1")
    with pytest.raises(BackupFailed):
        dns_host_name(tools).fix()
    assert tools.run("adcli") == []


def test_it_waits_for_the_new_name():
    tools, waits = Tools("pc1"), []
    tools.after_adcli = ["pc1", "pc1", FQDN]
    assert dns_host_name(tools, waits).fix() is True
    assert waits == [utils.REREAD_WAIT] * 2


def test_a_name_that_stays_wrong():
    tools, waits = Tools("pc1"), []
    tools.after_adcli = ["pc1"]
    with pytest.raises(DnsHostNameStillWrong) as error:
        dns_host_name(tools, waits).fix()
    assert error.value.values == {"account": "PC1$", "found": "pc1", "expected": FQDN}
    assert len(waits) == utils.REREAD_TRIES - 1
