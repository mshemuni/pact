"""``pardus-connector fix dns-hostname`` (#72): the machine's DNS name in Active Directory, with fake tools."""

import base64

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
    ServiceNamesNotKept,
)

FQDN = "pc1.example.org"
KEYTAB = "   2 PC1$@EXAMPLE.ORG\n   2 host/pc1.example.org@EXAMPLE.ORG\n"
DN = "CN=PC1,CN=Computers,DC=example,DC=org"
SHORT_NAMES = ["host/PC1", "RestrictedKrbHost/PC1"]
FULL_NAMES = [f"host/{FQDN}", f"RestrictedKrbHost/{FQDN}"]


class Tools:
    """klist, kinit, ldapsearch and ldapmodify, with a directory that does what Samba's was seen to do."""

    def __init__(self, name, service_names=SHORT_NAMES):
        self.name = name  # the account's dNSHostName; None if there is no such account
        self.service_names = list(service_names)
        self.refuse = {}  # what ldapmodify raises for a change of an attribute, or with a value
        self.late = 0  # how many times ldapsearch still finds the old name after the change
        self.renames = True  # whether the service principal names change with the DNS name
        self.old = None
        self.calls = []
        self.changes = []

    def __call__(self, command, variables):
        self.calls.append(command)
        if command[0] == "kinit":
            kerberos.Path(command[command.index("-c") + 1]).write_text("ticket")
            return ""
        if command[0] == "klist":
            return KEYTAB
        assert kerberos.Path(variables["KRB5CCNAME"]).read_text() == "ticket"
        return {"ldapsearch": self.search, "ldapmodify": self.modify}[command[0]](command)

    def search(self, command):
        name = self.name
        if self.old is not None and self.late:
            self.late, name = self.late - 1, self.old
        if name is None:
            return ""
        lines = [f"dn: {DN}"] + ([f"dNSHostName: {name}"] if name else [])
        return "\n".join(lines + [f"servicePrincipalName: {service}" for service in self.service_names]) + "\n"

    def modify(self, command):
        assert backups(), "the keytab is backed up first"
        lines = [line.partition(":") for line in kerberos.Path(command[command.index("-f") + 1]).read_text().splitlines()]
        (_, _, dn), (_, _, kind), (change, _, attribute), *rest = lines
        attribute, values = attribute.strip(), [base64.b64decode(value[1:]).decode() for _, _, value in rest]
        assert (base64.b64decode(dn[1:]).decode(), kind) == (DN, " modify")
        assert {name for name, _, _ in rest} == {attribute}
        self.changes.append((change, attribute, values))
        for refused in {attribute, *values} & set(self.refuse):
            raise self.refuse[refused]
        if attribute == "dNSHostName":
            assert change == "replace"
            self.old, (self.name,) = self.name, values
            if self.renames and self.old:
                self.service_names = [
                    f"{service.partition('/')[0]}/{self.name}" if service.lower().endswith(f"/{self.old}".lower()) else service
                    for service in self.service_names
                ]
        else:
            assert (change, attribute) == ("add", "servicePrincipalName")
            there = [service.lower() for service in self.service_names + values]
            assert len(there) == len(set(there)), "a value that is there already is refused"
            self.service_names += values
        return ""

    def run(self, tool):
        return [command for command in self.calls if command[0] == tool]


def refusal(output="Insufficient access (50)"):
    return CommandFailed(command="ldapmodify", status=50, output=output)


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
    assert tools.name == FQDN and tools.changes[0] == ("replace", "dNSHostName", [FQDN])
    for command in tools.run("ldapmodify"):
        assert {"-Y", "GSSAPI", "-N", "minssf=56", "ldap://dc1.example.org"} <= set(command)
        change = kerberos.Path(command[command.index("-f") + 1])
        assert not change.parent.exists()  # the change and the ticket are gone afterwards
    (backup,) = backups()
    assert backup.read_text() == "keys"


def test_the_service_principal_names_are_kept():
    tools = Tools("pc1")
    assert dns_host_name(tools).fix() is True
    assert sorted(tools.service_names) == sorted(SHORT_NAMES + FULL_NAMES)
    assert tools.changes[1:] == [("add", "servicePrincipalName", [name]) for name in SHORT_NAMES]


def test_a_controller_that_leaves_the_service_principal_names_alone():
    tools = Tools("pc1")
    tools.renames = False
    assert dns_host_name(tools).fix() is True
    assert tools.service_names == [*SHORT_NAMES, FULL_NAMES[0]]


def test_no_service_principal_name_is_missing():
    tools = Tools("pc1", [*SHORT_NAMES, "HOST/PC1.example.org"])
    tools.renames = False
    assert dns_host_name(tools).fix() is True
    assert [attribute for _, attribute, _ in tools.changes] == ["dNSHostName"]


def test_service_principal_names_that_cant_be_added():
    tools = Tools("pc1")
    tools.refuse["servicePrincipalName"] = refusal()
    with pytest.raises(ServiceNamesNotKept) as error:
        dns_host_name(tools).fix()
    assert error.value.values == {
        "account": "PC1$", "expected": FQDN, "names": ", ".join(SHORT_NAMES), "reason": "Insufficient access (50)",
    }  # fmt: skip


def test_one_refused_service_principal_name_doesnt_cost_the_others():
    tools = Tools("pc1", ["ldap/PC1", *SHORT_NAMES])
    tools.refuse["ldap/PC1"] = refusal()
    with pytest.raises(ServiceNamesNotKept) as error:
        dns_host_name(tools).fix()
    assert error.value.values["names"] == "ldap/PC1"
    assert set(SHORT_NAMES) <= set(tools.service_names)


def test_a_right_name_is_left_alone():
    tools = Tools("PC1.example.org")
    assert dns_host_name(tools).fix() is False
    assert tools.changes == [] and backups() == []


def test_an_account_that_isnt_there():
    tools = Tools(None)
    with pytest.raises(ComputerAccountNotFound) as error:
        dns_host_name(tools).fix()
    assert error.value.values == {"account": "PC1$", "controller": "dc1.example.org"}
    assert tools.changes == []


def test_another_name_is_left_to_a_domain_administrator():
    tools = Tools("pc1.other.example")
    with pytest.raises(DnsHostNameUnexpected):
        dns_host_name(tools).fix()
    assert tools.changes == []


def test_an_account_with_another_name_is_left_alone(monkeypatch):
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "laptop7")
    tools = Tools("pc1")
    with pytest.raises(ComputerNameMismatch):
        dns_host_name(tools).fix()
    assert tools.changes == []


@pytest.mark.parametrize("output", ["Can't contact LDAP server (-1)", "Insufficient access (50)"])
def test_a_change_that_fails(output):  # the controller not answering, and refusing
    tools = Tools("pc1")
    tools.refuse["dNSHostName"] = refusal(output)
    with pytest.raises(DnsHostNameNotChanged) as error:
        dns_host_name(tools).fix()
    assert error.value.values == {"account": "PC1$", "expected": FQDN, "reason": output}
    assert tools.service_names == SHORT_NAMES


def test_no_change_without_a_backup(monkeypatch, tmp_path):
    (tmp_path / "a-file").write_text("")
    monkeypatch.setattr(root_utils, "BACKUP_DIR", tmp_path / "a-file" / "backups")
    tools = Tools("pc1")
    with pytest.raises(BackupFailed):
        dns_host_name(tools).fix()
    assert tools.changes == []


def test_it_waits_for_the_new_name():
    tools, waits = Tools("pc1"), []
    tools.late = 2
    assert dns_host_name(tools, waits).fix() is True
    assert waits == [utils.REREAD_WAIT] * 2
    assert sorted(tools.service_names) == sorted(SHORT_NAMES + FULL_NAMES)


def test_a_name_that_stays_wrong():
    tools, waits = Tools("pc1"), []
    tools.late = utils.REREAD_TRIES
    with pytest.raises(DnsHostNameStillWrong) as error:
        dns_host_name(tools, waits).fix()
    assert error.value.values == {"account": "PC1$", "found": "pc1", "expected": FQDN}
    assert len(waits) == utils.REREAD_TRIES - 1
    assert [attribute for _, attribute, _ in tools.changes] == ["dNSHostName"]
