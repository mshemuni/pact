"""Finding the CA, the template and the domain controller in Active Directory (#124), with fake tools."""

import base64
import re

import pytest
from conftest import DER, Authority
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from pardus_connector.connectors.enrolled import EnrolledCertificateSSO
from pardus_connector.daemon import wire
from pardus_connector.enrollment import kerberos, utils
from pardus_connector.enrollment.authorities import CaCertificate, Directory, Template, look_up
from pardus_connector.enrollment.authorities import Authority as Listed
from pardus_connector.enrollment.utils import Obstacle
from pardus_connector.errors import CommandFailed, DirectoryNotRead, MachineAccountMissing, NoControllerAnswers
from pardus_connector.frontends import authorities
from pardus_connector.frontends.texts import Texts

DC = "dc1.example.org"
CONFIGURATION = "CN=Configuration,DC=example,DC=org"
CLIENT, SERVER, ANY, SMARTCARD = "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.1", "2.5.29.37.0", "1.3.6.1.4.1.311.20.2.2"
MACHINE, DNS = 0x40, 0x08000000


def ldif(name, **attributes):
    """An entry as ldapsearch prints it: what isn't plain ASCII is in Base64."""
    lines = []
    for attribute, values in {"dn": f"CN={name},DC=x", "cn": name, **attributes}.items():
        for value in values if isinstance(values, list | tuple) else [values]:
            data = value if isinstance(value, bytes) else str(value).encode()
            plain = data.isascii() and data.decode().isprintable()
            attribute = attribute.replace("_", "-") if attribute.startswith("msPKI") else attribute
            lines.append(f"{attribute}: {data.decode()}" if plain else f"{attribute}:: {base64.b64encode(data).decode()}")
    return "\n".join(lines) + "\n\n"


def template(name="Machine8021X", flags=131680, names=DNS, purposes=(CLIENT, SERVER), **more):
    return ldif(name, flags=flags, msPKI_Certificate_Name_Flag=names, pKIExtendedKeyUsage=purposes, **more)


class Tools:
    """klist, kinit and ldapsearch, with an Active Directory for each controller."""

    def __init__(self, keytab):
        self.keytab = keytab
        self.configuration = f"dn:\nconfigurationNamingContext: {CONFIGURATION}\n\n"
        self.authorities = self.templates = ""
        self.failing = {}  # the controller, or a tool -> (status, output)
        self.calls = []

    def __call__(self, command, variables):
        self.calls.append(command)
        server = command[command.index("-H") + 1].removeprefix("ldap://") if "-H" in command else ""
        for each in (command[0], server):
            if each in self.failing:
                status, output = self.failing[each]
                raise CommandFailed(command=" ".join(command), status=status, output=output)
        if command[0] == "klist":
            return self.keytab
        if command[0] == "kinit":
            kerberos.Path(command[command.index("-c") + 1]).write_text("ticket")
            return ""
        assert kerberos.Path(variables["KRB5CCNAME"]).read_text() == "ticket"
        assert "minssf=56" in command and "GSSAPI" in command  # signed and encrypted, or not at all
        base = command[command.index("-b") + 1]
        if not base:
            return self.configuration
        assert base.endswith(f",CN=Public Key Services,CN=Services,{CONFIGURATION}")
        answer = self.authorities if base.startswith("CN=Enrollment Services,") else self.templates
        if answer is None:
            raise CommandFailed(command=" ".join(command), status=32, output="No such object (32)")
        return answer


@pytest.fixture
def tools(tmp_path, monkeypatch):
    path = tmp_path / "krb5.keytab"
    path.write_text("keys")
    monkeypatch.setattr(utils, "KEYTAB", path)
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc1")
    return Tools("KVNO Principal\n   2 PC1$@EXAMPLE.ORG\n   2 host/PC1@EXAMPLE.ORG\n")


@pytest.fixture
def look(tools):
    def look(controller="", controllers=(DC,), away=()):
        domains = []
        found = look_up(controller, tools, lambda domain: domains.append(domain) or controllers, lambda host: host not in away)
        assert domains == ([] if controller else ["example.org"])
        return found

    return look


def der(ca):
    return ca.certificate.public_bytes(DER)


def service(name="Example CA", host="ca1.example.org", certificate=(), templates=("Machine8021X",), **more):
    return ldif(name, dNSHostName=host, cACertificate=certificate, certificateTemplates=templates, **more)


# --- reading ----------------------------------------------------------------------------------


def test_a_ca_with_its_certificate_and_template(tools, look, ca):
    tools.authorities = service(certificate=der(ca), displayName="Example CA")
    tools.templates = template(displayName="Kablolu ağ (802.1X)")
    found = look()
    (authority,) = found.authorities
    (certificate,) = authority.certificates
    assert (found.controller, authority.host, authority.name, authority.label) == (DC, "ca1.example.org", "Example CA", "")
    not_for_users = (Obstacle.NOT_FOR_USERS, Obstacle.NO_PRINCIPAL_NAME)
    assert authority.templates == authority.fitting == (Template("Machine8021X", "Kablolu ağ (802.1X)", (), not_for_users),)
    assert x509.load_pem_x509_certificate(certificate.pem.encode()) == ca.certificate
    assert certificate.fingerprint.replace(":", "") == ca.certificate.fingerprint(hashes.SHA256()).hex().upper()
    assert certificate.subject == "CN=Example CA"
    assert wire.unpack_directory(wire.pack_directory(found)) == found


def test_only_reading_tools_run_and_the_ticket_is_deleted(tools, look):
    tools.authorities = service()
    look()
    assert {command[0] for command in tools.calls} == {"klist", "kinit", "ldapsearch"}
    (login,) = [command for command in tools.calls if command[0] == "kinit"]
    assert not kerberos.Path(login[login.index("-c") + 1]).exists()


def test_the_forest_says_where_its_configuration_is(tools, look):
    """The PC is in a child domain: the CAs are under the forest's root, which isn't the PC's own domain."""
    tools.keytab = "   2 PC1$@BRANCH.EXAMPLE.ORG\n"
    tools.authorities = service()
    assert look(controller=DC).authorities[0].name == "Example CA"
    asked = [command[command.index("-b") + 1] for command in tools.calls if command[0] == "ldapsearch"]
    assert asked[0] == "" and all(base.endswith(CONFIGURATION) for base in asked[1:])


def test_several_cas_in_order_and_names_with_special_characters(tools, look):
    tools.templates = template()
    tools.authorities = (
        service("Örnek Düzenleyen CA", "ca2.example.org", displayName="Örnek Düzenleyen CA")
        + service("Example, Inc. \\ CA #1 (new)", "ca1.example.org.")
        + service("A long nam-12345", "ca3.example.org", displayName="A long name of a CA")
    )
    found = look().authorities
    assert [(each.name, each.label, each.host) for each in found] == [
        ("A long nam-12345", "A long name of a CA", "ca3.example.org"),
        ("Example, Inc. \\ CA #1 (new)", "", "ca1.example.org"),
        ("Örnek Düzenleyen CA", "", "ca2.example.org"),
    ]


@pytest.mark.parametrize(
    ("options", "obstacles"),
    [
        ({}, ()),
        ({"purposes": (ANY,)}, ()),
        ({"purposes": ()}, ()),  # no list of purposes: every one is allowed
        ({"names": DNS | 0x10000000}, ()),
        ({"names": -1744830464}, ()),  # the same kind of number with its sign: 0x98000000
        ({"flags": 131616}, (Obstacle.NOT_FOR_COMPUTERS,)),
        ({"purposes": (SERVER,)}, (Obstacle.NO_CLIENT_AUTHENTICATION,)),
        ({"purposes": (SMARTCARD,)}, (Obstacle.NO_CLIENT_AUTHENTICATION,)),
        ({"names": 1}, (Obstacle.NO_DNS_NAME,)),  # whoever asks gives the name
        ({"names": "?"}, (Obstacle.NO_DNS_NAME,)),
        ({"msPKI_RA_Signature": 1}, (Obstacle.NEEDS_SIGNATURE,)),
        ({"flags": 0, "names": 0}, (Obstacle.NOT_FOR_COMPUTERS, Obstacle.NO_DNS_NAME)),
    ],
)
def test_which_templates_fit(tools, look, options, obstacles):
    tools.authorities, tools.templates = service(), template(**options)
    (found,) = look().authorities[0].templates
    assert found.obstacles == obstacles


@pytest.mark.parametrize(
    "options, obstacles",
    [
        ({}, ()),
        ({"names": 0x02000000 | 0x80000000}, ()),
        ({"purposes": ()}, ()),
        ({"flags": 131680}, (Obstacle.NOT_FOR_USERS,)),
        ({"names": DNS}, (Obstacle.NO_PRINCIPAL_NAME,)),
        ({"purposes": (SERVER,)}, (Obstacle.NO_CLIENT_AUTHENTICATION,)),
        ({"msPKI_RA_Signature": 1}, (Obstacle.NEEDS_SIGNATURE,)),
    ],
)
def test_which_templates_fit_people(tools, look, options, obstacles):
    tools.authorities = service(templates=["User8021X"])
    tools.templates = template("User8021X", **{"flags": 131642 & ~MACHINE, "names": 0x02000000} | options)
    (authority,) = look().authorities
    assert authority.templates[0].user_obstacles == obstacles
    assert [each.name for each in authority.fitting_users] == ([] if obstacles else ["User8021X"])


def test_templates_are_matched_without_case_and_unknown_ones_kept(tools, look):
    tools.authorities = service(templates=("machine8021x", "Deleted"))
    tools.templates = template() + template("NotOffered")
    (authority,) = look().authorities
    assert [(each.name, each.obstacles) for each in authority.templates] == [("Deleted", (Obstacle.UNKNOWN,)), ("Machine8021X", ())]


def test_a_ca_without_templates(tools, look):
    tools.authorities, tools.templates = service(templates=()), None
    assert look().authorities == (Listed("ca1.example.org", "Example CA"),)


def test_a_damaged_or_expired_certificate_is_left_out(tools, look, pki, ca, caplog):
    longer, old = Authority(pki, days_after=2000), Authority(pki, days_after=-1)
    tools.authorities = service(certificate=[b"\x30\x82damaged", der(old), der(ca), der(longer)])
    certificates = look().authorities[0].certificates
    assert [x509.load_pem_x509_certificate(each.pem.encode()) for each in certificates] == [longer.certificate, ca.certificate]
    assert len([line for line in caplog.messages if "ignoring a certificate of 'Example CA'" in line]) == 2


def test_an_attribute_with_an_option(tools, look, ca):
    tools.authorities = service(certificate=der(ca)).replace("cACertificate::", "cACertificate;binary::")
    assert len(look().authorities[0].certificates) == 1


@pytest.mark.parametrize("entry", [service(host=""), service(host="ca1 example"), service(host="-H evil"), service("x" * 300)])
def test_an_entry_that_cant_be_used_is_left_out(tools, look, entry, caplog):
    tools.authorities = entry + service("Other CA")
    assert [each.name for each in look().authorities] == ["Other CA"]
    assert "ignoring the certification authority" in caplog.text


# --- nothing found ----------------------------------------------------------------------------


@pytest.mark.parametrize("nothing", ["", None])
def test_no_ca_at_all(tools, look, nothing):
    tools.authorities = nothing
    assert look() == Directory(DC)


def test_no_controller(look):
    for options in ({"controllers": ()}, {"away": (DC,)}):
        with pytest.raises(NoControllerAnswers) as caught:
            look(**options)
        assert caught.value.values == {"domain": "example.org"}
    with pytest.raises(DirectoryNotRead) as caught:
        look(controller="dc9.example.org", away=("dc9.example.org",))
    assert caught.value.values == {"controller": "dc9.example.org", "reason": "it doesn't answer"}


def test_no_computer_account(tools, look):
    tools.keytab = ""
    with pytest.raises(MachineAccountMissing):
        look(controller=DC)


@pytest.mark.parametrize(
    ("failing", "status", "output"),
    [
        ("kinit", 1, "Preauthentication failed while getting initial credentials"),
        (DC, 124, "no answer within 25 seconds"),
        (DC, 50, "Insufficient access (50)"),
    ],
)
def test_a_controller_that_tells_nothing(tools, look, failing, status, output):
    tools.failing[failing] = (status, output)
    with pytest.raises(DirectoryNotRead) as caught:
        look()
    assert caught.value.values == {"controller": DC, "reason": output}


def test_the_next_controller_is_asked(tools, look):
    tools.authorities = service()
    tools.failing["dc2.example.org"] = (255, "Can't contact LDAP server (-1)")
    assert look(controllers=("dc3.example.org", "dc2.example.org", DC), away=("dc3.example.org",)).controller == DC
    with pytest.raises(DirectoryNotRead):  # the one that was given, and no other
        look(controller="dc2.example.org")


def test_a_controller_without_a_configuration(tools, look):
    tools.configuration = "dn:\n\n"
    with pytest.raises(DirectoryNotRead):
        look()


def test_there_is_an_end_to_it(tools, look, monkeypatch):
    monkeypatch.setattr(utils, "LOOKUP_TIMEOUT", -1)
    with pytest.raises(NoControllerAnswers):
        look()
    assert [command[0] for command in tools.calls] == ["klist"]


# --- choosing ---------------------------------------------------------------------------------

INFO = wire.unpack_connector(wire.pack_connector(EnrolledCertificateSSO))
FITS, OTHER, WEB = Template("Machine8021X"), Template("OtherPcs"), Template("Web", obstacles=(Obstacle.NOT_FOR_COMPUTERS,))
CERTIFICATE = CaCertificate("CN=Example CA", "2030-01-01T12:00:00+00:00", "AB:CD", "PEM1\n")
FIRST = Listed("ca1.example.org", "Example CA", "", (CERTIFICATE,), (FITS, WEB))
SECOND = Listed("ca2.example.org", "Second-12", "Second, with a long name", (CERTIFICATE,), (FITS, OTHER))
ALL = {"controller": DC, "ca_host": "ca1.example.org", "ca_name": "Example CA", "template": "Machine8021X", "issuer": b"PEM1\n"}


def choose(*listed, **settings):
    return authorities.choose(INFO, settings, Directory(DC, listed))


def test_the_connector_says_what_can_be_looked_up():
    assert set(INFO.from_directory) == set(ALL)
    assert authorities.missing(INFO, ALL) == []
    assert authorities.missing(INFO, ALL | {"ca_name": " ", "issuer": None}) == ["ca_name", "issuer"]


def test_the_only_one_is_taken():
    choice = choose(FIRST)
    assert (choice.settings, choice.authority, choice.open) == (ALL, FIRST, "")


def test_what_is_given_wins():
    given = {"controller": "dc7.example.org", "issuer": "/my/ca.pem", "template": "Mine"}
    assert choose(FIRST, **given).settings == {"ca_host": "ca1.example.org", "ca_name": "Example CA"}
    assert choose(FIRST, ca_host="elsewhere.example.org").settings == {"controller": DC}  # not in Active Directory


def test_with_two_cas_nothing_is_chosen():
    choice = choose(FIRST, SECOND)
    assert (choice.settings, choice.authority) == ({"controller": DC}, None)
    assert (choice.open, choice.options) == ("ca_name", ("Example CA", "Second-12"))


@pytest.mark.parametrize("given", [{"ca_name": "example ca"}, {"ca_host": "CA1.example.org"}])
def test_naming_the_ca_is_enough(given):
    choice = choose(FIRST, SECOND, **given)
    assert choice.open == "" and choice.settings == {key: value for key, value in ALL.items() if key not in given}


def test_with_two_templates_nothing_is_chosen():
    choice = choose(FIRST, SECOND, ca_name="Second, with a long name")
    assert (choice.open, choice.options, "template" in choice.settings) == ("template", ("Machine8021X", "OtherPcs"), False)
    assert choose(FIRST, SECOND, ca_host="ca2.example.org", template="OtherPcs").settings["ca_name"] == "Second-12"


def test_the_template_tells_which_ca():
    assert choose(FIRST, SECOND, template="otherpcs").authority == SECOND
    assert choose(FIRST, SECOND, template="Machine8021X").open == "ca_name"


def test_two_cas_of_the_same_name():
    twin = Listed("ca9.example.org", "Example CA", templates=(FITS,))
    choice = choose(FIRST, twin)
    assert (choice.open, choice.options) == ("ca_host", ("ca1.example.org", "ca9.example.org"))


def test_a_ca_without_a_fitting_template_doesnt_count():
    useless = Listed("ca3.example.org", "Users only", templates=(WEB,))
    assert choose(FIRST, useless).authority == FIRST
    assert choose(useless) == authorities.Choice({"controller": DC}) == choose()


def test_no_certificate_in_active_directory():
    assert "issuer" not in choose(Listed("ca1.example.org", "Example CA", templates=(FITS,))).settings


def test_every_valid_certificate_of_the_ca_counts():
    newer = CaCertificate("CN=Example CA", "2035-01-01T12:00:00+00:00", "EF", "PEM2\n")
    both = Listed("ca1.example.org", "Example CA", "", (newer, CERTIFICATE), (FITS,))
    assert choose(both).settings["issuer"] == b"PEM2\nPEM1\n"


# --- texts ------------------------------------------------------------------------------------


def test_what_was_found_is_shown():
    lines = authorities.found(Texts("en"), INFO, choose(FIRST))
    assert lines == [
        "CA host (ca_host): ca1.example.org",
        "CA name (ca_name): Example CA",
        "Certificate template (template): Machine8021X",
        f"Domain controller (controller): {DC}",
        "Issuing CA's certificate (issuer): CN=Example CA, valid until 2030-01-01, SHA-256 AB:CD",
    ]


def test_a_ca_is_shown_with_what_fits_and_on_request_the_rest():
    title, lines = authorities.authority(Texts("en"), FIRST)
    assert title == "Example CA"
    assert lines == ["Host: ca1.example.org", "Certificate: CN=Example CA, valid until 2030-01-01, SHA-256 AB:CD", "Template: Machine8021X"]  # fmt: skip
    assert authorities.authority(Texts("en"), FIRST, everything=True)[1][3:] == ["Doesn't fit: Web: it isn't for computers"]
    title, lines = authorities.authority(Texts("en"), Listed("h", "Short", "Long name", templates=(WEB,)))
    assert title == "Short (Long name)"
    assert lines[1:] == ["Certificate: Active Directory has none that is valid today", "Template: none is for logging a computer in to a network"]  # fmt: skip


def test_every_obstacle_has_a_text():
    everything = Listed("h", "CA", templates=tuple(Template(str(each), "Label", (each,)) for each in Obstacle))
    lines = authorities.authority(Texts("en"), everything, everything=True)[1]
    assert len([line for line in lines if re.fullmatch(r"Doesn't fit: [\w-]+ \(Label\): .+", line)]) == len(Obstacle)
