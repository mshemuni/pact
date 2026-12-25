"""Reading 802.1X settings from Group Policy (#125): which policies count, what they say, and the profiles they would give."""

import json
import struct
import sys

import pytest
from conftest import DER, PEM, Authority
from cryptography.hazmat.primitives import hashes
from fake_policies import (
    AUTHENTICATED,
    CLIENT,
    COMPUTERS,
    CONFIGURATION,
    DC,
    DOMAIN,
    EVERYONE,
    NESTED,
    OTHER_RIGHT,
    OTHERS,
    OU,
    PC,
    ROOT,
    UPPER,
    PolicyDirectory,
    ace,
    auto_enrollment,
    lan,
    lan_profile,
    one_x,
    peap,
    permissions,
    registry,
    site_answer,
    spaced,
    tls,
    trusted,
    validation,
    wlan,
    wlan_profile,
)

from pardus_connector.backends.utils import TargetKind
from pardus_connector.connectors.utils import EapMethod, Scope
from pardus_connector.daemon import wire
from pardus_connector.enrollment import kerberos
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.enrollment.kerberos import Account
from pardus_connector.errors import DirectoryNotRead, NoControllerAnswers
from pardus_connector.group_policy import files, utils
from pardus_connector.group_policy.networks import read_networks
from pardus_connector.group_policy.reader import look_up
from pardus_connector.group_policy.registry import read_registry
from pardus_connector.group_policy.scope import may_apply, read_site_answer
from pardus_connector.group_policy.utils import Fixer, Reason

WIRED, WIFI = TargetKind.WIRED, TargetKind.WIFI
SITE = f"CN=Merkez,CN=Sites,{CONFIGURATION}"


@pytest.fixture
def directory(tmp_path, monkeypatch):
    path = tmp_path / "krb5.keytab"
    path.write_text("keys")
    monkeypatch.setattr(enrollment_utils, "KEYTAB", path)
    monkeypatch.setattr(kerberos.socket, "gethostname", lambda: "pc1")
    monkeypatch.setattr(utils, "SYSTEM_CERTIFICATES", tmp_path / "ca-certificates.crt")
    return PolicyDirectory()


@pytest.fixture
def look(directory):
    def look(defaults=None, controllers=(DC,)):
        defaults = defaults or {}
        report = look_up(
            "", lambda connector, kind: defaults.get(connector, {}), directory, lambda domain: controllers, lambda host: True, directory.fetch
        )  # fmt: skip
        assert wire.unpack_policies(json.loads(json.dumps(wire.pack_policies(report)))) == report  # it arrives as it is
        return report

    return look


def names(report):
    """The policies with what is wrong with them, the strongest first."""
    return [(each.name, each.reason) for each in report.policies]


def said(problems, language="C"):
    return [f"{each.field}: {each.message(language)}" for each in problems]


def one(kind, text):
    _, (network,) = read_networks(kind, text)
    return network


# --- which policies are meant for this PC -------------------------------------------------------


def test_the_nearest_place_counts_most_and_there_the_last_link(directory, look):
    for place, name in ((SITE, "site"), (DOMAIN, "domain"), (OU, "ou")):
        directory.policy(f"{name} 2", place, wired=lan())
        directory.policy(f"{name} 1", place, wired=lan())
    report = look()
    later = Reason.OVERRIDDEN
    assert names(report) == [
        ("ou 2", None), ("ou 1", later), ("domain 2", later), ("domain 1", later), ("site 2", later), ("site 1", later),
    ]  # fmt: skip
    assert (report.controller, report.computer, report.site) == (DC, f"CN=PC1,{OU}", "Merkez")
    assert [each.policy.name for each in report.networks] == ["ou 2"]


def test_an_enforced_link_beats_the_others_and_the_farthest_one_most(directory, look):
    directory.policy("ou", wired=lan())
    directory.policy("ou enforced", wired=lan(), options=2)
    directory.policy("domain enforced", DOMAIN, wired=lan(), options=2)
    directory.policy("site enforced", SITE, wired=lan(), options=2)
    directory.policy("domain", DOMAIN, wired=lan())
    report = look()
    assert [name for name, _ in names(report)] == ["site enforced", "domain enforced", "ou enforced", "ou", "domain"]
    assert report.networks[0].policy.enforced


def test_a_place_that_takes_nothing_from_above_still_takes_what_is_enforced(directory, look):
    directory.entries[OU]["gPOptions"] = 1
    directory.policy("ou", wired=lan())
    directory.policy("domain", DOMAIN, wired=lan())
    directory.policy("site", SITE, wired=lan())
    directory.policy("enforced", DOMAIN, wired=lan(), options=2)
    assert names(look()) == [("enforced", None), ("ou", Reason.OVERRIDDEN), ("domain", Reason.BLOCKED), ("site", Reason.BLOCKED)]


def test_a_blocked_policy_isnt_used_even_alone(directory, look):
    directory.entries[OU]["gPOptions"] = 1
    directory.policy("domain", DOMAIN, wired=lan())
    report = look()
    assert names(report) == [("domain", Reason.BLOCKED)]
    assert report.networks == ()


def test_units_in_units(tmp_path, monkeypatch):
    assert Fixer.to_places(f"CN=PC1,OU=Lab,{UPPER}") == [f"OU=Lab,{UPPER}", UPPER, DOMAIN]
    assert Fixer.to_places(f"CN=PC1,CN=Computers,{DOMAIN}") == [DOMAIN]
    assert Fixer.to_places(rf"CN=PC\,1,OU=A\,OU\=B,OU=C\\,{DOMAIN}") == [rf"OU=A\,OU\=B,OU=C\\,{DOMAIN}", rf"OU=C\\,{DOMAIN}", DOMAIN]
    for strange in ("CN=PC1", "", None, "CN=PC1,OU=x"):
        with pytest.raises(ValueError):
            Fixer.to_places(strange)


def test_a_switched_off_link_doesnt_exist_and_a_policy_linked_twice_counts_once(directory, look):
    dn = directory.policy("both", DOMAIN, wired=lan())
    directory.link(dn, OU)
    directory.policy("off", wired=lan(), options=1)
    directory.policy("off and enforced", wired=lan(), options=3)
    report = look()
    assert names(report) == [("both", None)]
    assert report.policies[0].place == OU


@pytest.mark.parametrize(
    "aces, reason",
    [
        ([ace(AUTHENTICATED)], None),
        ([ace(EVERYONE)], None),
        ([ace(PC)], None),
        ([ace(COMPUTERS)], None),
        ([ace(NESTED)], None),  # a group in a group: tokenGroups has both
        ([ace(OTHERS)], Reason.NOT_ALLOWED),
        ([ace(OTHERS), ace(NESTED)], None),
        ([ace(NESTED, allow=False), ace(AUTHENTICATED)], Reason.NOT_ALLOWED),
        ([ace(OTHERS, allow=False), ace(AUTHENTICATED)], None),
        ([ace(AUTHENTICATED, right=None)], None),  # every such right
        ([ace(AUTHENTICATED, right=None, mask=0xF01FF)], None),  # all rights
        ([ace(AUTHENTICATED, right=None, allow=False, mask=0xF01FF), ace(PC)], Reason.NOT_ALLOWED),
        ([ace(AUTHENTICATED, right=None, mask=0x20094)], Reason.NOT_ALLOWED),  # only reading
        ([ace(AUTHENTICATED, right=OTHER_RIGHT)], Reason.NOT_ALLOWED),
        ([ace(AUTHENTICATED, flags=0x08)], Reason.NOT_ALLOWED),  # only for what is below it
        ([ace(AUTHENTICATED, kind=0x0B)], Reason.UNCLEAR),  # with a condition
        ([ace(OTHERS, kind=0x0B), ace(AUTHENTICATED)], None),
    ],
)
def test_the_groups_that_a_policy_is_limited_to(directory, look, aces, reason):
    directory.policy("limited", wired=lan(), aces=aces)
    report = look()
    assert names(report) == [("limited", reason)]
    assert len(report.networks) == (reason is None)


@pytest.mark.parametrize("descriptor", [b"", b"\x01", permissions()[:12], permissions(ace(PC))[:-20], permissions(ace(PC, kind=0x11)), b"\xff" * 80, ()])
def test_damaged_permissions_never_let_a_policy_in(directory, look, descriptor):
    directory.policy("damaged", wired=lan(), nTSecurityDescriptor=descriptor)
    report = look()
    assert names(report) in ([("damaged", Reason.UNCLEAR)], [("damaged", Reason.NOT_ALLOWED)])
    assert report.networks == ()


def test_an_empty_list_of_permissions_allows_nothing():
    assert not may_apply(permissions(), {PC})


def test_every_cut_of_a_permission_list_is_noticed():
    whole = permissions(ace(OTHERS, right=None), ace(PC))
    assert may_apply(whole, {PC})
    for length in range(len(whole)):
        with pytest.raises(ValueError):
            may_apply(whole[:length], {PC})


@pytest.mark.parametrize(
    "more, reason",
    [
        ({"flags": 2}, Reason.DISABLED),
        ({"flags": 3}, Reason.DISABLED),
        ({"flags": 1}, None),  # only the part for users
        ({"gPCFunctionalityVersion": 1}, Reason.DISABLED),
        ({"versionNumber": 0}, Reason.EMPTY),
        ({"versionNumber": 0x30000}, Reason.EMPTY),  # changed three times, but only for users
        ({"versionNumber": 0x30001}, None),
    ],
)
def test_policies_without_settings_for_computers(directory, look, more, reason):
    directory.policy("policy", wired=lan(), **more)
    assert names(look()) == [("policy", reason)]


def test_a_policy_that_cant_be_read_is_named(directory, look):
    gone = directory.policy("gone", wired=lan())
    del directory.entries[gone]
    directory.link("CN={AB},CN=Policies,CN=System,DC=other,DC=org", OU)
    directory.policy("here", DOMAIN, wired=lan())
    report = look()
    guid = gone.partition(",")[0][3:]
    assert names(report) == [(guid, Reason.UNREADABLE), ("{AB}", Reason.OTHER_DOMAIN), ("here", None)]


def test_a_place_that_cant_be_read_ends_it(directory, look):
    """Otherwise a policy could be missing, and a weaker one would seem to count."""
    directory.policy("domain", DOMAIN, wired=lan())
    del directory.entries[OU]
    directory.entries[directory.computer]["cn"] = "PC1"
    with pytest.raises(DirectoryNotRead, match=f"may not read {OU}"):
        look()


@pytest.mark.parametrize("missing", ["tokenGroups", "objectSid"])
def test_without_its_groups_nothing_is_guessed(directory, look, missing):
    del directory.entries[directory.computer][missing]
    with pytest.raises(DirectoryNotRead, match=r"which groups PC1\$ is in"):
        look()


def test_a_pc_without_an_account(directory, look):
    del directory.entries[directory.computer]
    with pytest.raises(DirectoryNotRead, match=r"no computer account named PC1\$"):
        look()


def test_the_next_controller_is_asked(directory, look):
    directory.failing["ldap://dc0.example.org"] = (255, "Can't contact LDAP server")
    assert look(controllers=("dc0.example.org", DC)).controller == DC
    with pytest.raises(NoControllerAnswers):
        look(controllers=())


# --- the PC's site ------------------------------------------------------------------------------


def test_a_pc_without_a_site(directory, look):
    directory.site = site_answer("")
    report = look()
    assert (report.site, report.problems) == ("", ())


@pytest.mark.parametrize("answer", [b"", site_answer(kind=19), site_answer()[:60], b"\x17\0" + bytes(22) + b"\xc0\x18"])
def test_a_site_that_isnt_told_is_said(directory, look, answer):
    directory.site = answer
    directory.policy("site", SITE, wired=lan())
    report = look()
    assert (report.site, report.policies) == (None, ())
    assert [each.field for each in report.problems] == ["site"]


def test_names_that_point_at_each_other_have_an_end():
    head = b"\x17\0" + bytes(22)
    for names_ in (b"\xc0\x18", b"\x01a\xc0\x18", b"\xc0\x1a\xc0\x18", b"\xc0", b"\x3fabc"):
        with pytest.raises(ValueError):
            read_site_answer(head + names_)


# --- what a policy says about cable -------------------------------------------------------------


def test_a_certificate_for_the_cable():
    name, (network,) = read_networks(WIRED, lan())
    assert name == "Kablolu ağ"
    assert (network.kind, network.method, network.logins) == (WIRED, EapMethod.TLS, (Scope.MACHINE,))
    assert (network.server_names, network.roots) == (("radius.example.org",), (ROOT,))
    assert (network.problems, network.unused) == ((), ())


def test_a_password_for_the_cable():
    privacy = "<PeapExtensions><IdentityPrivacy><EnableIdentityPrivacy>{}</EnableIdentityPrivacy>{}</IdentityPrivacy></PeapExtensions>"
    network = one(WIRED, lan(lan_profile(one_x(peap(more=privacy.format("true", "<AnonymousUserName>kim</AnonymousUserName>"))))))
    assert (network.method, network.anonymous_identity, network.problems, network.unused) == (EapMethod.PEAP, "kim", (), ())
    assert one(WIRED, lan(lan_profile(one_x(peap(more=privacy.format("true", "")))))).anonymous_identity == "anonymous"
    assert one(WIRED, lan(lan_profile(one_x(peap(more=privacy.format("false", "")))))).anonymous_identity == ""


@pytest.mark.parametrize(
    "mode, logins",
    [("machine", [Scope.MACHINE]), ("user", [Scope.USER]), ("machineOrUser", [Scope.MACHINE, Scope.USER]), ("", [Scope.MACHINE, Scope.USER])],
)
def test_who_logs_in(mode, logins):
    assert list(one(WIRED, lan(lan_profile(one_x(tls(), mode)))).logins) == logins


def test_only_the_first_wired_network_counts():
    _, found = read_networks(WIRED, lan(lan_profile(), lan_profile(one_x(peap()))))
    assert [each.method for each in found] == [EapMethod.TLS]


def test_a_network_that_somebody_exported_alone():
    """As ``netsh lan export profile`` and ``netsh wlan export profile`` write it."""
    assert one(WIRED, '\ufeff<?xml version="1.0"?>\r\n' + lan_profile()).method is EapMethod.TLS
    assert one(WIFI, wlan_profile()).ssids == ("Kurum",)


@pytest.mark.parametrize(
    "login, problem",
    [
        (one_x("", method=21), "login: pardus-connector doesn't support its login method EAP-TTLS"),
        (one_x("", method=99), "login: pardus-connector doesn't support its login method EAP 99"),
        (one_x("", method=13), "login: its login settings are only there in a binary form, which pardus-connector doesn't read"),
        (one_x(peap(inner=13)), "login: pardus-connector doesn't support its login method PEAP (EAP-TLS)"),
        (one_x(peap(inner=0)), "login: pardus-connector doesn't support its login method PEAP (?)"),
        (one_x(tls(source="<SmartCard/>")), "login: it uses smart cards, which pardus-connector doesn't support"),
        (one_x(tls(), "guest"), "login: PCs log in as a guest, which pardus-connector doesn't support"),
        (one_x(tls(), "nobody"), "network: it can't be understood: unknown authMode 'nobody'"),
        (one_x(peap(), method=13), "network: it can't be understood: its EAP settings contradict each other"),
        ("<OneX/>", "network: it can't be understood: it has no EAP settings"),
        (one_x("", method="x"), "network: it can't be understood: it doesn't say which EAP method it uses"),
        (one_x(tls(validation(roots=["12"]))), "network: it can't be understood: not a SHA-1 fingerprint: '12 '"),
        (one_x(tls(validation("radius[0-9].example.org"))), "server: the server name radius[0-9].example.org is a pattern, and pardus-connector needs whole names"),
    ],
)  # fmt: skip
def test_what_cant_be_used_is_said(login, problem):
    assert said(one(WIRED, lan(lan_profile(login))).problems) == [problem]


@pytest.mark.parametrize("method", [tls, peap])
@pytest.mark.parametrize(
    "server",
    [
        "", validation("", []), validation("", [ROOT]), validation(roots=[]),
        validation() + "<PerformServerValidation>false</PerformServerValidation>",
        validation() + "<Extensions><AcceptServerName>false</AcceptServerName></Extensions>",
        '<ServerValidation PerformServerValidation="0"/>',
    ],
)  # fmt: skip
def test_a_server_that_isnt_checked_enough_is_a_problem(method, server):
    """The check is never switched off here because a policy does, or because it lacks something."""
    network = one(WIRED, lan(lan_profile(one_x(method(server)))))
    assert "server" in {each.field for each in network.problems}


def test_several_names_and_several_roots():
    other = "F" * 40
    network = one(WIRED, lan(lan_profile(one_x(tls(validation("r1.example.org; r2.example.org;r1.example.org;", [ROOT, other, ROOT]))))))
    assert (network.server_names, network.roots, network.problems) == (("r1.example.org", "r2.example.org"), (ROOT, other), ())


def test_what_isnt_used_is_named():
    more = "<cacheUserData>true</cacheUserData><maxStart>3</maxStart><fallbackGuestAuth>true</fallbackGuestAuth>"
    more += "<singleSignOn><type>preLogon</type><maxDelay>10</maxDelay></singleSignOn>"
    eap = tls(more="<TLSExtensions><FilteringInfo><CAHashList><IssuerHash>ab</IssuerHash></CAHashList></FilteringInfo></TLSExtensions>")
    network = one(WIRED, lan(lan_profile(one_x(eap, more=more))))
    assert network.unused == ("cacheUserData: true", "maxStart: 3", "fallbackGuestAuth: true", "singleSignOn", "FilteringInfo")
    assert network.problems == ()


def test_a_cable_without_8021x_has_nothing_to_do():
    network = one(WIRED, lan(lan_profile(enabled="false")))
    assert (network.method, said(network.problems)) == (
        None, ["network: it doesn't use 802.1X, so pardus-connector has nothing to do for it"],
    )  # fmt: skip


# --- what a policy says about Wi-Fi ---------------------------------------------------------------


def test_wifi_networks():
    text = wlan(wlan_profile(), wlan_profile("Misafir", security="WPA", login=one_x(tls(), "user")))
    name, (first, second) = read_networks(WIFI, text)
    assert name == "Kablosuz ağlar"
    assert (first.label, first.ssids, first.method, first.problems, first.unused) == ("Kurum", ("Kurum",), EapMethod.PEAP, (), ())
    assert (second.ssids, second.method, second.logins, second.problems) == (("Misafir",), EapMethod.TLS, (Scope.USER,), ())


def test_wifi_names():
    ssids = f"<SSID><hex>{'Öğrenci'.encode().hex()}</hex></SSID><SSID><hex>41</hex><name>B</name></SSID><SSID><name> C </name></SSID>"
    assert one(WIFI, wlan(wlan_profile(ssids=ssids))).ssids == ("Öğrenci", "A", " C ")


@pytest.mark.parametrize("ssid, shown", [("<hex>ff41</hex>", "ff41"), (f"<name>{'x' * 33}</name>", "x" * 33), ("<name>a\nb</name>", "a b"), ("", "?")])
def test_a_wifi_name_that_cant_be_used(ssid, shown):
    network = one(WIFI, wlan(wlan_profile(ssids=f"<SSID>{ssid}</SSID>")))
    assert (network.ssids, said(network.problems)) == ((), [f"network: the Wi-Fi name {shown} can't be used"])


@pytest.mark.parametrize(
    "more, problem",
    [
        ({"hidden": "true"}, "it is a hidden network"),
        ({"kind": "IBSS"}, "it is an ad hoc network"),
        ({"security": "WPA3ENT192"}, "the Wi-Fi security WPA3ENT192"),
        ({"security": "open"}, "the Wi-Fi security open"),  # WEP with 802.1X
        ({"one": "false", "security": "WPA2PSK", "login": ""}, "it doesn't use 802.1X"),
    ],
)
def test_wifi_that_cant_be_used(more, problem):
    network = one(WIFI, wlan(wlan_profile(**more)))
    assert len(network.problems) == 1 and problem in said(network.problems)[0]


# --- texts that want to do harm ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "text, reason",
    [
        ("", "damaged XML"),
        ("<LANPolicy>", "damaged XML"),
        (lan()[:-30], "damaged XML"),
        (lan().replace("<name>", "<name>\x01"), "damaged XML"),
        ('<!DOCTYPE a [<!ENTITY b "bb"><!ENTITY c "&b;&b;">]><LANPolicy>&c;</LANPolicy>', "document type"),
        ('<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><LANPolicy>&b;</LANPolicy>', "document type"),
        ('<!DOCTYPE a SYSTEM "http://example.org/a.dtd"><LANPolicy/>', "document type"),
        ("<LANPolicy>&b;</LANPolicy>", "damaged XML"),
        ("<a>" * 100_000, "too many elements"),
        ("<LANPolicy>" + "<a/>" * 60_000 + "</LANPolicy>", "too many elements"),
        ("<LANPolicy>" + "x" * 5_000_000 + "</LANPolicy>", "longer than"),
        (wlan(), "starts with 'WLANPolicy'"),
    ],
)
def test_a_damaged_or_hostile_text(text, reason):
    with pytest.raises(ValueError, match=reason):
        read_networks(WIRED, text)


def test_too_many_networks():
    with pytest.raises(ValueError, match="more than 256 networks"):
        read_networks(WIFI, wlan(*["<WLANProfile/>"] * 300))


def test_a_policy_that_cant_be_read_is_shown_with_the_reason(directory, look):
    directory.policy("damaged", wired=lan()[:-30])
    directory.policy("weaker", DOMAIN, wired=lan())
    (network,) = look().networks  # as on Windows, the weaker one doesn't step in
    assert network.policy.name == "damaged"
    assert said(network.problems)[0].startswith("network: it can't be read: damaged XML")


# --- the policies together ---------------------------------------------------------------------------


def test_cable_and_wifi_each_have_their_strongest_policy(directory, look):
    directory.policy("wifi", DOMAIN, wireless=wlan(wlan_profile(), wlan_profile("Misafir")))
    directory.policy("cable", wired=lan())
    directory.policy("something else", options=2)
    report = look()
    assert [(each.policy.name, each.settings.kind, each.settings.ssids) for each in report.networks] == [
        ("cable", WIRED, ()), ("wifi", WIFI, ("Kurum",)), ("wifi", WIFI, ("Misafir",)),
    ]  # fmt: skip
    assert names(report) == [("something else", None), ("cable", None), ("wifi", None)]
    assert [each.name for each in report.networks] == ["Kablolu ağ", "Kablosuz ağlar", "Kablosuz ağlar"]


def test_a_policy_with_a_wmi_filter_may_not_be_meant_for_this_pc(directory, look):
    directory.policy("filtered", wired=lan(), gPCWQLFilter="[example.org;{AB};0]", pol=registry(auto_enrollment(7)))
    report = look()
    assert report.policies[0].filtered
    assert "WMI filter" in said(report.networks[0].problems)[0]
    assert ["WMI filter" in each for each in said(report.problems)] == [True]
    directory.policy("no filter", wired=lan(), gPCWQLFilter=" ")  # what Windows leaves when a filter is taken away
    assert [each.filtered for each in look().policies] == [True, False]


def test_the_old_form_of_a_wifi_policy_is_named(directory, look):
    directory.policy("old", old="binary")
    (network,) = look().networks
    assert said(network.problems) == ["network: it has only the old form for Windows XP, which pardus-connector doesn't read"]


def test_a_policy_that_only_says_it_has_networks(directory, look):
    directory.policy("cable", wired="")
    directory.policy("wifi", wireless=wlan(" "))
    assert [said(each.problems) for each in look().networks] == [["network: it has no network"]] * 2


# --- the registry: requesting certificates, and trusted CAs ----------------------------------------------


@pytest.mark.parametrize("flags, enrollment", [(7, True), (1, True), (0, False), (6, False), (0x8000, False), (0x8007, False)])
def test_whether_pcs_request_certificates_by_themselves(directory, look, flags, enrollment):
    directory.policy("weaker", DOMAIN, pol=registry(auto_enrollment(7 if not enrollment else 0)))
    directory.policy("enroll", pol=registry(("Software\\Other", "x", 1, b"y\0"), auto_enrollment(flags)))
    directory.policy("silent", pol=registry())
    report = look()
    assert (report.enrollment, report.enrollment_policy) == (enrollment, "enroll")


def test_a_policy_for_others_doesnt_say_whether_pcs_request_certificates(directory, look):
    directory.policy("others", pol=registry(auto_enrollment(7)), aces=[ace(OTHERS)])
    report = look()
    assert (report.enrollment, report.enrollment_policy, directory.fetched) == (None, "", [])


def test_files_that_cant_be_read_are_said(directory, look, monkeypatch):
    directory.policy("enroll", wired=lan(), pol=registry(auto_enrollment(7)))
    directory.failing["cifs/"] = (1, "Server not found in Kerberos database")
    report = look()
    assert report.enrollment is None and len(report.networks) == 1
    assert "Server not found in Kerberos database" in said(report.problems)[0]
    directory.failing.clear()
    monkeypatch.setattr(directory, "fetch", lambda *_: (_ for _ in ()).throw(OSError("no answer")))
    assert "no answer" in said(look().problems)[0]


def test_a_damaged_file_doesnt_hide_the_other_policies(directory, look):
    directory.policy("enroll", DOMAIN, pol=registry(auto_enrollment(7)))
    directory.policy("damaged", pol=registry(auto_enrollment(7))[:-5])
    report = look()
    assert (report.enrollment, report.enrollment_policy) == (True, "enroll")
    assert "Registry.pol of the policy damaged" in said(report.problems)[0]


def test_every_cut_of_a_registry_file_is_noticed():
    data = registry(auto_enrollment(7))
    assert read_registry(data).enrollment is True
    for length in range(len(data)):
        if length != 8:  # a file without an entry
            with pytest.raises(ValueError):
                read_registry(data[:length])
    with pytest.raises(ValueError):
        read_registry(data[:-12] + struct.pack("<I", 0xFFFFFFFF) + data[-8:])


# --- the profiles ------------------------------------------------------------------------------------


@pytest.fixture
def ca(pki):
    return Authority(pki, "Example Root")


def der(ca):
    return ca.certificate.public_bytes(DER)


def sha1(ca):
    return ca.certificate.fingerprint(hashes.SHA1()).hex().upper()


def enrollment_service(directory, ca, name="Example CA", templates=("Machine8021X", "User8021X")):
    """A CA for certificates, with a template for machines and one for users."""
    keys = f"CN=Public Key Services,CN=Services,{CONFIGURATION}"
    directory.entries[f"CN={name},CN=Enrollment Services,{keys}"] = {
        "objectClass": "pKIEnrollmentService", "cn": name, "dNSHostName": "ca1.example.org", "cACertificate": der(ca),
        "certificateTemplates": list(templates),
    }  # fmt: skip
    for template, flags, subject in (("Machine8021X", 0x40, 0x08000000), ("User8021X", 0, 0x02000000)):
        directory.entries[f"CN={template},CN=Certificate Templates,{keys}"] = {
            "objectClass": "pKICertificateTemplate", "cn": template, "flags": flags, "msPKI-Certificate-Name-Flag": subject,
            "pKIExtendedKeyUsage": CLIENT,
        }  # fmt: skip


def test_a_certificate_for_the_machine_and_its_users(directory, look, ca):
    enrollment_service(directory, ca)
    directory.policy("802.1X", wired=lan(lan_profile(one_x(tls(validation(roots=[sha1(ca)])), "machineOrUser"))))
    (network,) = look().networks
    machine, user = network.profiles
    given = {"ca_host": "ca1.example.org", "ca_name": "Example CA", "controller": DC, "server_name": "radius.example.org"}
    assert (machine.scope, machine.connector, machine.problems) == (Scope.MACHINE, "enrolled-certificate", ())
    assert machine.settings == given | {"template": "Machine8021X"}
    assert (user.scope, user.connector, user.problems) == (Scope.USER, "domain-login", ())
    assert user.settings == given | {"template": "User8021X", "credentials": "certificate"}
    for each in network.profiles:
        assert {name: [c.subject for c in certificates] for name, certificates in each.certificates.items()} == {
            "ca_cert": ["CN=Example Root"], "issuer": ["CN=Example Root"],
        }  # fmt: skip


def test_a_password_for_the_machine_and_its_users(directory, look, ca):
    directory.policy("roots", pol=registry(trusted(der(ca), before=[(3, b"x" * 20)])))
    privacy = "<IdentityPrivacy><EnableIdentityPrivacy>true</EnableIdentityPrivacy><AnonymousUserName>kim</AnonymousUserName></IdentityPrivacy>"
    login = one_x(peap(validation("r1.example.org;r2.example.org", [sha1(ca)]), more=privacy), "machineOrUser")
    directory.policy("wifi", wireless=wlan(wlan_profile(login=login)))
    (network,) = look().networks
    machine, user = network.profiles
    given = {"method": "peap-mschapv2", "anonymous_identity": "kim", "server_name": "r1.example.org;r2.example.org"}
    assert (machine.connector, machine.settings) == ("directory-service", given | {"credentials": "computer-account"})
    assert (user.connector, user.settings) == ("domain-login", given | {"credentials": "password"})
    assert machine.problems == user.problems == ()
    assert list(machine.certificates) == ["ca_cert"]


def test_the_settings_are_ones_that_the_connectors_take(directory, look, ca, pki):
    """A profile with them has no problem, so #129 can make it."""
    from pardus_connector.connectors.directory import DirectoryService
    from pardus_connector.connectors.domain_login import DomainLoginSSO
    from pardus_connector.connectors.enrolled import EnrolledCertificateSSO

    enrollment_service(directory, ca)
    directory.policy("wifi", wireless=wlan(wlan_profile(login=one_x(peap(validation(roots=[sha1(ca)])), "machineOrUser"))))
    directory.policy("cable", wired=lan(lan_profile(one_x(tls(validation(roots=[sha1(ca)])), "machineOrUser"))))
    connectors = {each.name: each for each in (DirectoryService, DomainLoginSSO, EnrolledCertificateSSO)}
    profiles = [profile for network in look().networks for profile in network.profiles]
    assert len(profiles) == 4
    for profile in profiles:
        paths = {}
        for name, certificates in profile.certificates.items():
            paths[name] = str(pki.write(f"{name}.pem", "".join(each.pem for each in certificates).encode()))
        connector = connectors[profile.connector]()
        assert said(connector.validate(connector.with_defaults(dict(profile.settings) | paths))) == []


@pytest.mark.parametrize("place", ["Certification Authorities", "AIA", "system"])
def test_where_the_trusted_cas_certificate_comes_from(directory, look, ca, pki, place):
    if place == "system":
        both = (Authority(pki, "Other"), ca)
        utils.SYSTEM_CERTIFICATES.write_bytes(b"".join(each.certificate.public_bytes(PEM) for each in both))
    else:
        where = f"CN=Example Root,CN={place},CN=Public Key Services,CN=Services,{CONFIGURATION}"
        directory.entries[where] = {"objectClass": "certificationAuthority", "cACertificate": [b"damaged", der(ca)]}
    directory.policy("wifi", wireless=wlan(wlan_profile(login=one_x(peap(validation(roots=[sha1(ca)]))))))
    (profile,) = look().networks[0].profiles
    assert [each.subject for each in profile.certificates["ca_cert"]] == ["CN=Example Root"]
    assert profile.problems == ()


def test_a_trusted_ca_without_its_certificate_is_a_problem(directory, look, ca):
    directory.policy("roots", pol=registry(trusted(der(ca))))
    directory.policy("wifi", wireless=wlan(wlan_profile(login=one_x(peap(validation(roots=[sha1(ca), ROOT]))))))
    (profile,) = look().networks[0].profiles
    assert [each.field for each in profile.problems] == ["ca_cert"] and ROOT in said(profile.problems)[0]
    assert len(profile.certificates["ca_cert"]) == 1


def test_an_expired_ca_is_a_problem(directory, look, monkeypatch, pki):
    old = pki.certificate(pki.key(), days_before=30, days_after=-1)
    directory.policy("roots", pol=registry(trusted(old.public_bytes(DER))))
    fingerprint = old.fingerprint(hashes.SHA1()).hex()
    directory.policy("wifi", wireless=wlan(wlan_profile(login=one_x(peap(validation(roots=[fingerprint]))))))
    (profile,) = look().networks[0].profiles
    assert said(profile.problems) == ["ca_cert: the trusted CA CN=pc1.example.org isn't valid today"]


def test_a_choice_of_cas_is_left_to_the_administrator(directory, look, ca):
    enrollment_service(directory, ca)
    enrollment_service(directory, ca, "Second CA")
    directory.policy("cable", wired=lan(lan_profile(one_x(tls(validation(roots=[sha1(ca)]))))))
    (profile,) = look().networks[0].profiles
    assert "template" not in profile.settings
    assert "Example CA, Second CA" in said(profile.problems)[0] and "[defaults enrolled-certificate]" in said(profile.problems)[0]
    (profile,) = look({"enrolled-certificate": {"ca_name": "Second CA", "check_server": True}}).networks[0].profiles
    assert (profile.settings["ca_name"], profile.settings["template"], profile.problems) == ("Second CA", "Machine8021X", ())
    assert "check_server" not in profile.settings  # only the CA comes from the defaults


def test_a_forest_without_a_fitting_template(directory, look, ca):
    enrollment_service(directory, ca, templates=["Machine8021X"])
    directory.policy("cable", wired=lan(lan_profile(one_x(tls(validation(roots=[sha1(ca)])), "machineOrUser"))))
    machine, user = look().networks[0].profiles
    assert machine.problems == ()
    assert "Active Directory has nothing that fits for: " in said(user.problems)[0] and "template" in said(user.problems)[0]
    assert "[defaults domain-login]" in said(user.problems)[0]


def test_nothing_is_asked_that_isnt_needed(directory, look, ca):
    directory.policy("elsewhere", wired=lan(), aces=[ace(OTHERS)])
    look()
    asked = [" ".join(command) for command in directory.commands]
    assert not any("Public Key Services" in each or "IEEE8023" in each or "kvno" in each for each in asked)
    assert not any("ldapmodify" in each for each in asked)


# --- the process that reads files ------------------------------------------------------------------------


ACCOUNT = Account("PC1$", "EXAMPLE.ORG")
PATH = "\\\\example.org\\sysvol\\example.org\\Policies\\{AB}\\Machine\\Registry.pol"


class Share:
    """impacket's connection to a share."""

    files = {("sysvol", "example.org\\Policies\\{AB}\\Machine\\Registry.pol"): [b"ab", b"c"]}

    def __init__(self, name, host, timeout):
        self.name = name

    def kerberosLogin(self, user, password, domain, useCache):  # noqa: N802
        if self.name == "refuses":
            raise RuntimeError("STATUS_ACCESS_DENIED")

    def getFile(self, share, path, callback):  # noqa: N802
        from impacket.smbconnection import SessionError

        if (share, path) not in self.files:
            raise SessionError(0xC0000022 if "secret" in path else 0xC000003A)
        for part in self.files[share, path]:
            callback(part)

    def close(self):
        pass


@pytest.fixture
def told(monkeypatch):
    pytest.importorskip("impacket", reason="needs python3-impacket")
    monkeypatch.setattr("impacket.smbconnection.SMBConnection", Share)

    def told(*paths, host="dc1"):
        events = []
        files.read_files({"host": host, "name": "PC1$", "realm": "EXAMPLE.ORG", "paths": list(paths)}, events.append)
        return "\n".join(map(json.dumps, events))

    return told


def test_files_on_the_share(told):
    missing = PATH.replace("AB", "CD")
    assert files.read_answer(told(PATH, missing), "", [PATH, missing]) == {PATH: b"abc", missing: None}


@pytest.mark.parametrize(
    "path, reason",
    [
        (PATH.replace("AB", "secret"), "SessionError"),
        ("\\\\dc1\\c$\\Windows\\x", "not a path of a policy"),
        ("\\\\dc1\\sysvol\\..\\..\\x", "not a path of a policy"),
        ("\\\\dc1\\sysvol\\a/b", "not a path of a policy"),
        ("/etc/passwd", "not a path of a policy"),
    ],
)
def test_a_file_that_cant_be_read_isnt_one_that_is_missing(told, path, reason):
    with pytest.raises(OSError, match=reason):
        files.read_answer(told(path), "", [path])


def test_a_file_that_is_too_large(told, monkeypatch):
    monkeypatch.setattr(utils, "REGISTRY_MAX", 2)
    with pytest.raises(OSError, match="larger than 2 bytes"):
        files.read_answer(told(PATH), "", [PATH])


def test_a_share_that_refuses(told):
    with pytest.raises(OSError, match="STATUS_ACCESS_DENIED"):
        files.read_answer(told(PATH, host="refuses"), "", [PATH])


@pytest.mark.parametrize("output", ["", "nonsense", "[]", '{"path": 1}', '{"path": "x", "data": "%"}', "3", '"failed"'])
def test_a_strange_answer_of_the_process(output):
    with pytest.raises(OSError, match="No module named 'impacket'"):
        files.read_answer(output, "Traceback:\nModuleNotFoundError: No module named 'impacket'\n", ["x"])


def test_the_real_process_ends(monkeypatch):
    with pytest.raises(OSError) as raised:
        files.fetch_files("127.0.0.1", ACCOUNT, ["not a path"], "/nonexistent/cache")
    assert "\n" not in str(raised.value)
    monkeypatch.setattr(utils, "FILES_COMMAND", [sys.executable, "-c", "import time; time.sleep(30)"])
    monkeypatch.setattr(utils, "FILES_TIMEOUT", 0.2)
    with pytest.raises(OSError, match="no answer within"):
        files.fetch_files("127.0.0.1", ACCOUNT, [PATH], "/nonexistent/cache")


def test_fingerprints_and_booleans():
    assert Fixer.to_fingerprint(spaced(ROOT)) == Fixer.to_fingerprint(ROOT.lower()) == ROOT
    assert [Fixer.to_boolean(text) for text in ("true", " 1 ", "false", "0")] == [True, True, False, False]
    for strange in ("", "yes", None, "TRUE"):
        with pytest.raises(ValueError):
            Fixer.to_boolean(strange)
