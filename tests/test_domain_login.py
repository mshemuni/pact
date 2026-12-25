"""Logging in to the network with the login to the PC (#113): the connector, the daemon and the PAM hook, with fakes."""

import io
import logging
import signal
from types import SimpleNamespace

import pytest
from fakes import Dummy, FakeBackend, extra_acl, needs_setfacl
from test_switching import ALICE, ANYONE, BOTH, BOB, CABLE, MACHINE, REFUSED, UIDS, WIFI, Logind, make, system  # noqa: F401

from pardus_connector import login_hook, machine_password, package_removal, utils
from pardus_connector.backends import State
from pardus_connector.connectors import EapMethod, InnerMethod, Login, Scope, discover
from pardus_connector.connectors import domain_login as domain_login_module
from pardus_connector.connectors.directory import DirectoryService
from pardus_connector.connectors.domain_login import DomainLoginSSO
from pardus_connector.connectors.password import UserPassword
from pardus_connector.daemon import service as service_module
from pardus_connector.daemon import utils as daemon_utils
from pardus_connector.daemon.access import Access, Caller
from pardus_connector.daemon.screen import Screen
from pardus_connector.daemon.service import OpenFile, Service
from pardus_connector.daemon.switching import Switcher
from pardus_connector.errors import AccessDenied, CommandFailed, InvalidProfile, LoginDomainUnknown, NoLogin
from pardus_connector.profiles import Profile, Profiles

ROOT = Caller(0)
FIRST, SECOND = "f1rst-login-pass", "s3cond-login-pass"
SETTINGS = {"check_server": False, "domain": "example.org"}
connector = DomainLoginSSO()


def messages(problems):
    return {p.field: p.message() for p in problems}


# --- the connector -----------------------------------------------------------------------------------------


def test_what_it_declares():
    assert discover()[utils.DOMAIN_LOGIN] is DomainLoginSSO
    assert issubclass(DomainLoginSSO, DirectoryService)
    assert DomainLoginSSO.scopes == {Scope.USER}
    fields = {f.name: f for f in DomainLoginSSO.fields}
    assert not {"identity", "password"} & set(fields)
    assert not any(f.secret for f in fields.values())
    assert not any(cls.from_login for name, cls in discover().items() if name != utils.DOMAIN_LOGIN)


def test_it_is_complete_before_anyone_has_logged_in():
    assert connector.validate({"check_server": False}) == []
    assert connector.build({"check_server": False}, Scope.USER) is None
    assert set(messages(connector.validate({}))) == {"ca_cert", "server_name"}  # the server is checked, as always


CA = {"ca_host": "ca1.example.org", "ca_name": "Example CA", "template": "User8021X", "controller": "dc1.example.org"}


@pytest.mark.parametrize(
    ("credentials", "given", "missing", "password", "certificate"),
    [
        (None, (), (), True, False),  # auto without a CA, as every profile from before #116
        ("auto", tuple(CA), (), True, True),
        ("auto", ("ca_host",), ("ca_name", "template", "controller", "issuer"), None, None),
        ("password", ("ca_host",), (), True, False),
        ("certificate", (), ("ca_host", "ca_name", "template", "controller", "issuer"), None, None),
        ("certificate", tuple(CA), (), False, True),
    ],
)
def test_the_ca_is_needed_for_certificates(ca, credentials, given, missing, password, certificate):
    settings = SETTINGS | {name: CA[name] for name in given} | ({"credentials": credentials} if credentials else {})
    if len(given) == len(CA):
        settings["issuer"] = ca.file
    assert set(messages(connector.validate(settings))) == set(missing)
    if not missing:
        assert (connector.uses_password(settings), connector.uses_certificate(settings)) == (password, certificate)
        assert connector.private_settings(settings) == ([] if password else ["credentials"])


def test_wrong_settings_of_the_ca(ca):
    wrong = {"ca_host": "a b", "template": " x", "key_size": 5, "renew_at": 100, "credentials": "both"}
    assert set(messages(connector.validate(SETTINGS | CA | {"issuer": ca.file} | wrong))) == set(wrong)


def test_an_ip_address_of_the_ca_only_stops_saving(ca):
    """With ``auto`` such a profile works with the password, so it is still applied (#128)."""
    settings = SETTINGS | CA | {"issuer": ca.file, "ca_host": "10.0.0.5"}
    assert connector.validate(settings) == []
    assert [problem.field for problem in connector.save_problems(settings)] == ["ca_host"]
    assert connector.save_problems(SETTINGS) == []


@pytest.mark.parametrize("domain", ["exa mple.org", "a@b", "EXAMPLE\\", "-x", ".org"])
def test_a_domain_that_makes_no_sense(domain):
    assert set(messages(connector.validate(SETTINGS | {"domain": domain}))) == {"domain"}


@pytest.mark.parametrize(
    ("name", "domain", "identity"),
    [
        ("alice@example.org", "other.org", "alice@example.org"),
        ("EXAMPLE\\alice", "other.org", "EXAMPLE\\alice"),
        ("alice", "other.org", "alice@other.org"),
        ("alice", None, "alice@joined.org"),
        ("alice", " ", "alice@joined.org"),
    ],
)
def test_the_name_sent_to_the_network(monkeypatch, name, domain, identity):
    monkeypatch.setattr(domain_login_module, "joined_domain", lambda: "joined.org")
    settings = {"check_server": False, "domain": domain, "method": "ttls-pap"}
    eap = connector.build_from_login(settings, Login("alice", name, FIRST))
    assert (eap.identity, eap.password, eap.person) == (identity, FIRST, "alice")
    assert (eap.method, eap.inner_method) == (EapMethod.TTLS, InnerMethod.PAP)


def test_a_short_name_without_any_domain(monkeypatch):
    monkeypatch.setattr(domain_login_module, "joined_domain", lambda: None)
    with pytest.raises(LoginDomainUnknown, match="alice logged in without a domain"):
        connector.build_from_login({"check_server": False}, Login("alice", "alice", FIRST))


def test_no_password_in_a_repr():
    login = Login("alice", "alice@example.org", FIRST)
    assert FIRST not in repr(login) + repr(connector.build_from_login(SETTINGS, login))


@pytest.mark.parametrize(
    ("sssd", "realm", "domain"),
    [
        (("lab", {"krb5_realm": "EXAMPLE.ORG"}), "", "example.org"),
        (("example.org", {}), "", "example.org"),
        (None, "EXAMPLE.ORG", "example.org"),
        (None, "", None),
    ],
)
def test_the_domain_the_pc_has_joined(monkeypatch, sssd, realm, domain):
    monkeypatch.setattr(machine_password, "sssd_domain", lambda: sssd)
    assert machine_password.joined_domain(lambda command, variables: f"{realm}\n") == domain


def test_a_pc_without_samba_has_no_known_domain(monkeypatch):
    def run(command, variables):
        raise CommandFailed(command="testparm", status=127, output="not found")

    monkeypatch.setattr(machine_password, "sssd_domain", lambda: None)
    assert machine_password.joined_domain(run) is None


# --- the daemon ------------------------------------------------------------------------------------------------


class Daemon:
    """The daemon without D-Bus. ``restart`` keeps the profiles, the connections and who is logged in."""

    def __init__(self):
        self.backend, self.logind, self.woken, self.announced = FakeBackend(), Logind(), 0, []
        self.clock_is_set = True  # from the network
        self.restart()

    def restart(self):
        connectors = {c.name: c for c in (Dummy, DomainLoginSSO, UserPassword)}
        self.profiles = Profiles(self.backend, connectors)
        switcher = Switcher(self.profiles, self.backend, Screen(self.logind), lambda *args: self.announced.append(args))
        self.profiles.connects = switcher.connects
        self.service = Service(self.profiles, Access(lambda caller, right: True), switcher, self.wake, clock_is_set=lambda: self.clock_is_set)  # fmt: skip

    def wake(self):
        self.woken += 1

    def add(self, owner=ANYONE, target=CABLE, connector="domain-login", **settings):
        profile = profile_for(owner, target, connector, **settings)
        self.service.save(Caller(UIDS[owner.user]) if owner.user else ROOT, profile, {})
        return profile

    def password(self, user, password=FIRST, name=None):
        """What the PAM hook sends once a password was right."""
        return self.service.log_in(ROOT, name or f"{user}@example.org" if name != user else name, password)

    def log_in(self, user, password=FIRST):
        """At the login screen: first the password, then the session."""
        self.password(user, password)
        self.service.settle()
        self.logind.log_in(user)
        return self.settle()

    def log_out(self, user):
        self.logind.log_out(user)
        return self.settle()

    def settle(self):
        self.backend.logins.clear()
        self.service.settle()
        return self.backend.in_use.get(CABLE)

    def stored(self, owner=ANYONE, target=CABLE):
        eap = self.backend.profiles.get((target, owner))
        return (eap.person, eap.identity, eap.password) if eap is not None else None


def profile_for(owner, target=CABLE, connector="domain-login", **settings):
    name = f"{target.kind}-{owner.user or 'users'}"
    settings = SETTINGS | settings if connector == "domain-login" else {"check_server": False} | settings
    return Profile(name=name, target=target, scope=owner.scope, user=owner.user, connector=connector, settings=settings)


@pytest.fixture(autouse=True)
def accounts(system, tmp_path, monkeypatch):  # noqa: F811
    """alice, bob and carol are in the domain, under short names too; root and dave are the PC's own."""
    import pwd

    monkeypatch.setitem(UIDS, "dave", 1003)
    by_name = pwd.getpwnam
    monkeypatch.setattr(pwd, "getpwnam", lambda name: by_name(name.removesuffix("@example.org").removeprefix("EXAMPLE\\")))
    names = {uid: name for name, uid in UIDS.items()}
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name=names[uid], pw_uid=uid, pw_gid=uid))
    passwd = tmp_path / "passwd"
    passwd.write_text("root:x:0:0::/root:/bin/bash\ndave:x:1003:1003::/home/dave:/bin/bash\n")
    monkeypatch.setattr(utils, "LOCAL_ACCOUNTS", passwd)


@pytest.fixture
def daemon():
    daemon = Daemon()
    daemon.service.save(ROOT, make(CABLE, MACHINE), {})
    return daemon


def test_before_anyone_logs_in_the_machine_is_connected_and_the_status_says_why(daemon):
    daemon.add()
    assert daemon.settle() == MACHINE and daemon.stored() is None
    status = daemon.service.status(ROOT, "wired-users")
    assert status.state is State.DISCONNECTED and status.reason == NoLogin.template
    (info,) = [i for i in daemon.service.profiles(ROOT) if i.name == "wired-users"]
    assert info.status == status and not info.broken


@pytest.mark.parametrize("owner", [ANYONE, ALICE])
def test_a_login_and_a_logout(daemon, owner):
    daemon.add(owner)
    assert daemon.log_in("alice") == owner
    assert daemon.stored(owner) == ("alice", "alice@example.org", FIRST)
    assert daemon.backend.logins == [(CABLE, owner)]
    assert daemon.settle() == owner and daemon.backend.logins == []
    assert daemon.log_out("alice") == MACHINE
    assert daemon.stored(owner) is None  # Q86
    assert FIRST not in daemon.backend.backed_up


def test_the_password_waits_for_the_session(daemon):
    daemon.add()
    before = daemon.woken
    assert daemon.password("alice") is True
    assert daemon.woken == before + 1
    assert daemon.settle() == MACHINE and daemon.stored() is None
    daemon.logind.log_in("alice")
    assert daemon.settle() == ANYONE


def test_a_session_that_never_starts(daemon, monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    daemon.add()
    now = [1000.0]
    monkeypatch.setattr(service_module.time, "monotonic", lambda: now[0])
    daemon.password("alice")
    assert daemon.service.settle() == daemon_utils.LOGIN_KEPT  # it looks again then, though nothing happens
    now[0] += daemon_utils.LOGIN_KEPT
    daemon.service.settle()
    assert daemon.service._logins == {}
    daemon.logind.log_in("alice")
    assert daemon.settle() == MACHINE
    assert "didn't get to the screen" in caplog.text and FIRST not in caplog.text


def test_the_name_as_it_was_typed(daemon):
    daemon.add()
    daemon.password("alice", name="EXAMPLE\\alice")
    daemon.logind.log_in("alice")
    daemon.settle()
    assert daemon.stored() == ("alice", "EXAMPLE\\alice", FIRST)


def test_two_people_in_turn(daemon):
    daemon.add()
    daemon.log_in("alice")
    daemon.log_out("alice")
    assert daemon.log_in("bob", SECOND) == ANYONE
    assert daemon.stored() == ("bob", "bob@example.org", SECOND)
    assert daemon.log_out("bob") == MACHINE and daemon.stored() is None


def test_two_people_at_once(daemon):
    """Nobody is on the network as somebody else (Q88)."""
    daemon.add()
    daemon.log_in("alice")
    daemon.logind.log_in("bob")  # without a password, such as with a fingerprint
    assert daemon.settle() == MACHINE
    assert daemon.stored()[0] == "alice"  # who is still logged in
    daemon.logind.go_back_to("alice")
    assert daemon.settle() == ANYONE
    daemon.logind.show_login_screen()
    daemon.password("bob", SECOND)
    assert daemon.settle() == ANYONE and daemon.stored()[0] == "alice"  # bob isn't at the screen yet
    daemon.logind.go_back_to("bob")
    assert daemon.settle() == ANYONE and daemon.stored()[0] == "bob"
    assert daemon.backend.logins == [(CABLE, ANYONE)]  # a login of bob's own
    daemon.logind.go_back_to("alice")
    assert daemon.settle() == MACHINE
    assert not {FIRST, SECOND} & set(daemon.backend.backed_up)


def test_every_network_of_the_person_gets_the_login(daemon):
    for target in BOTH:
        daemon.add(target=target)
    daemon.log_in("alice")
    assert daemon.stored(target=WIFI) == daemon.stored(target=CABLE) is not None
    daemon.log_out("alice")
    assert daemon.stored(target=WIFI) is daemon.stored(target=CABLE) is None


def test_ones_own_profile_comes_first(daemon):
    daemon.add()
    daemon.add(ALICE)
    assert daemon.log_in("alice") == ALICE
    assert daemon.stored(ANYONE) is None


def test_an_own_profile_with_another_connector_doesnt_get_the_login(daemon):
    daemon.add()
    daemon.add(ALICE, connector="user-password", identity="alice", password="typed")
    assert daemon.log_in("alice") == ALICE
    assert daemon.stored(ANYONE) is None and daemon.stored(ALICE) == (None, "alice", "typed")


# --- accounts and callers that get nothing ------------------------------------------------------------------------


def test_only_root_passes_on_a_login(daemon, caplog):
    daemon.add()
    with pytest.raises(AccessDenied):
        daemon.service.log_in(Caller(UIDS["alice"]), "alice@example.org", FIRST)
    assert daemon.service._logins == {} and FIRST not in caplog.text


@pytest.mark.parametrize("user", ["dave", "root", "nobody-knows"])
def test_the_pcs_own_accounts_and_unknown_ones(daemon, user):
    daemon.add()
    assert daemon.password(user, name=user) is False
    assert daemon.service._logins == {}


def test_a_local_account_stays_on_the_machines_connection(daemon):
    daemon.add()
    assert daemon.log_in("dave") == MACHINE and daemon.stored() is None


def test_when_the_local_accounts_cant_be_read_nobody_is_taken_for_a_domain_user(daemon, monkeypatch, tmp_path):
    daemon.add()
    monkeypatch.setattr(utils, "LOCAL_ACCOUNTS", tmp_path / "missing")
    assert daemon.password("alice") is False


def test_without_a_profile_that_uses_it_nothing_is_kept(daemon):
    assert daemon.password("alice") is False and daemon.service._logins == {}


def test_without_a_password(daemon):
    daemon.add()
    assert daemon.password("alice", "") is False
    daemon.logind.log_in("alice")
    assert daemon.settle() == MACHINE
    with pytest.raises(NoLogin):
        daemon.service.connect(ROOT, "wired-users")


# --- refusals, and changed passwords --------------------------------------------------------------------------------


@pytest.fixture
def refused(daemon):
    """alice is logged in, and the network refused her password."""
    daemon.add()
    daemon.backend.errors[CABLE, ANYONE] = REFUSED
    assert daemon.log_in("alice") == MACHINE
    assert daemon.backend.logins == [(CABLE, ANYONE), (CABLE, MACHINE)]
    return daemon


def test_after_a_refusal_the_machine_is_connected_and_the_user_is_told(refused, caplog):
    status = refused.service.status(ROOT, "wired-users")
    assert status.state is State.FAILED and status.refused
    assert "lock the screen" in DomainLoginSSO.after_refusal
    assert [name for name, *_ in refused.announced] == ["wired-users"]


def test_the_same_password_isnt_tried_again(refused):
    for _ in range(3):  # each unlock sends it once more
        refused.password("alice")
        assert refused.settle() == MACHINE
        assert refused.backend.logins == []


def test_another_password_is_tried_once(refused):
    refused.password("alice", SECOND)
    assert refused.settle() == MACHINE
    assert refused.backend.logins == [(CABLE, ANYONE), (CABLE, MACHINE)]
    assert refused.settle() == MACHINE and refused.backend.logins == []


def test_unlocking_with_the_right_password(refused):
    refused.backend.errors.clear()
    refused.password("alice", SECOND)
    assert refused.settle() == ANYONE and refused.stored()[2] == SECOND


def test_a_new_login_tries_the_same_password_again(refused):
    refused.log_out("alice")
    refused.backend.errors.clear()
    assert refused.log_in("alice") == ANYONE


def test_a_new_password_doesnt_interrupt_a_connection(daemon):
    daemon.add()
    daemon.log_in("alice")
    daemon.password("alice", SECOND)
    assert daemon.settle() == ANYONE
    assert daemon.stored()[2] == SECOND and daemon.backend.logins == []


def test_the_switch_asks_again_and_refuses_the_old_password(daemon):
    """wpa_supplicant still has the old one, as with the computer account (#108)."""
    daemon.add()
    daemon.log_in("alice")
    daemon.password("alice", SECOND)
    daemon.settle()
    daemon.backend.refused_again.add(CABLE)
    assert daemon.settle() == ANYONE and daemon.backend.logins == [(CABLE, ANYONE)]
    daemon.backend.refused_again.add(CABLE)
    daemon.settle()
    assert daemon.backend.logins == []  # only once


def test_an_expired_password_is_changed_at_the_login_screen(daemon):
    """The hook sends the old one first, then the new one, and only then the session starts (seen in the lab)."""
    daemon.add()
    daemon.password("alice", FIRST)
    daemon.settle()
    daemon.password("alice", SECOND)
    daemon.logind.log_in("alice")
    assert daemon.settle() == ANYONE and daemon.stored()[2] == SECOND
    assert daemon.backend.logins == [(CABLE, ANYONE)]


# --- the daemon restarts, or something goes wrong ----------------------------------------------------------------------


def test_a_restart_keeps_the_connection_of_whoever_is_logged_in(daemon):
    daemon.add()
    daemon.log_in("alice")
    daemon.restart()
    assert daemon.settle() == ANYONE and daemon.backend.logins == []
    assert daemon.stored()[2] == FIRST


def test_after_a_power_cut_the_password_is_deleted(daemon):
    daemon.add()
    daemon.log_in("alice")
    daemon.logind = Logind()
    daemon.backend.in_use = {CABLE: MACHINE}  # a person's connection never starts by itself
    daemon.restart()
    assert daemon.settle() == MACHINE and daemon.stored() is None


def test_nothing_is_deleted_while_logind_doesnt_answer(daemon):
    daemon.add()
    daemon.log_in("alice")

    def broken():
        raise OSError("no answer")

    daemon.service._switcher._screen._sessions = broken
    assert daemon.settle() == ANYONE and daemon.stored()[2] == FIRST


def test_a_login_while_networkmanager_isnt_there_yet_is_used_later(daemon, monkeypatch):
    daemon.add()
    down = CommandFailed(command="nmcli", status=8, output="NetworkManager is not running")

    def apply(*args, **options):
        raise down

    with monkeypatch.context() as patch:
        patch.setattr(daemon.backend, "apply", apply)
        daemon.log_in("alice")
        assert daemon.stored() is None
    assert daemon.settle() == ANYONE


def test_an_unknown_domain_is_logged_once(daemon, monkeypatch, caplog):
    monkeypatch.setattr(domain_login_module, "joined_domain", lambda: None)
    daemon.add(domain=None)
    daemon.password("alice", name="alice")
    daemon.logind.log_in("alice")
    assert daemon.settle() == MACHINE
    daemon.settle()
    assert caplog.text.count("logged in without a domain") == 1 and FIRST not in caplog.text


def test_no_password_in_any_log(daemon, caplog):
    caplog.set_level(logging.DEBUG)
    daemon.add()
    daemon.log_in("alice")
    daemon.password("alice", SECOND)
    daemon.backend.errors[CABLE, ANYONE] = REFUSED
    daemon.log_out("alice")
    daemon.log_in("alice")
    assert FIRST not in caplog.text and SECOND not in caplog.text


# --- changing such a profile ----------------------------------------------------------------------------------------------


def test_new_settings_keep_the_login(daemon):
    daemon.add()
    daemon.log_in("alice")
    daemon.add(method="ttls-pap")
    assert daemon.settle() == ANYONE
    assert daemon.stored() == ("alice", "alice@example.org", FIRST)
    assert daemon.backend.profiles[CABLE, ANYONE].method is EapMethod.TTLS
    assert daemon.service.apply(ROOT, "wired-users") is False


def test_another_connector_never_gets_the_logins_password(daemon):
    daemon.add()
    daemon.log_in("alice")
    with pytest.raises(InvalidProfile, match="password: required"):
        daemon.add(connector="user-password", identity="users")
    daemon.add(connector="user-password", identity="users", password="typed")
    assert daemon.stored() == (None, "users", "typed")
    assert FIRST not in daemon.backend.backed_up


def test_a_typed_password_is_never_taken_for_a_login(daemon):
    daemon.add(connector="user-password", identity="users", password="typed")
    daemon.logind.log_in("alice")
    assert daemon.settle() == ANYONE
    daemon.add()
    assert daemon.stored() is None
    assert daemon.settle() is None  # nothing is in use, so NetworkManager connects the machine's by itself
    assert "typed" in daemon.backend.backed_up


def test_deleting_or_moving_it_keeps_no_copy_of_the_password(daemon):
    daemon.add()
    daemon.log_in("alice")
    moved = profile_for(ANYONE, WIFI)
    daemon.service.save(ROOT, Profile(name="wired-users", target=WIFI, scope=moved.scope, connector=moved.connector, settings=moved.settings), {})  # fmt: skip
    assert daemon.stored() is None
    daemon.password("alice")
    daemon.settle()
    assert daemon.stored(target=WIFI) is not None
    daemon.service.delete(ROOT, "wired-users")
    assert daemon.stored(target=WIFI) is None and FIRST not in daemon.backend.backed_up


@needs_setfacl
def test_the_ca_certificate_is_readable_for_the_person_while_they_are_logged_in(daemon, tmp_path):
    """NetworkManager versions with the fix for CVE-2025-9615 read it as the person the connection is limited to (#90)."""
    ca = tmp_path / "ca.pem"
    ca.write_text("certificate")
    profile = profile_for(ANYONE, check_server=True, server_name="radius.example.org")
    with ca.open("rb") as file:
        daemon.service.save(ROOT, profile, {"ca_cert": OpenFile(ca.name, file.fileno())})
    (copy,) = (utils.FILES_DIR / "wired-users").iterdir()
    assert extra_acl(copy) == []
    daemon.log_in("alice")
    assert f"user:{UIDS['alice']}:r--" in extra_acl(copy)
    daemon.log_out("alice")
    assert extra_acl(copy) == []


def test_removing_the_package_deletes_the_password(daemon):
    daemon.add()
    daemon.log_in("alice")
    package_removal.forget_logins(daemon.profiles)
    assert daemon.stored() is None and daemon.backend.profiles.keys() == {(CABLE, MACHINE)}
    assert FIRST not in daemon.backend.backed_up


# --- the PAM hook -----------------------------------------------------------------------------------------------------------


@pytest.fixture
def hook(monkeypatch, daemon):
    """The hook as PAM runs it after a right password. ``sent`` is what the daemon gets."""
    daemon.add()
    world = SimpleNamespace(sent=[], alarms=[], logged=[], environ={"PAM_TYPE": "auth", "PAM_SERVICE": "gdm-password", "PAM_USER": "alice@example.org", "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/evil"}, error=None)  # fmt: skip

    def pass_on(user, password):
        if world.error is not None:
            raise world.error
        world.sent.append((user, password))

    def run(password=f"{FIRST}\0", **environ):
        world.environ |= environ
        data = password.encode() if isinstance(password, str) else password
        monkeypatch.setattr(login_hook.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data)))
        assert login_hook.main() == 0
        return world.sent

    world.run = run
    monkeypatch.setattr(login_hook.os, "environ", world.environ)
    monkeypatch.setattr(login_hook.os, "geteuid", lambda: 0)
    monkeypatch.setattr(login_hook, "pass_on", pass_on)
    monkeypatch.setattr(login_hook.syslog, "syslog", lambda priority, text: world.logged.append(text))
    monkeypatch.setattr(login_hook.syslog, "openlog", lambda *args: None)
    monkeypatch.setattr(signal, "alarm", world.alarms.append)
    return world


@pytest.mark.parametrize("kind", ["auth", "password"])
@pytest.mark.parametrize("service", ["gdm-password", "lightdm"])
def test_the_hook_passes_on_a_login(hook, kind, service):
    assert hook.run(PAM_TYPE=kind, PAM_SERVICE=service) == [("alice@example.org", FIRST)]
    assert hook.alarms == [utils.LOGIN_HOOK_TIMEOUT]
    assert hook.environ == {}  # neither the bus nor a library can be chosen for it


@pytest.mark.parametrize(
    "environ",
    [{"PAM_SERVICE": name} for name in ("sudo", "su", "sshd", "polkit-1", "login", "")]
    + [{"PAM_TYPE": name} for name in ("account", "open_session", "close_session")]
    + [{"PAM_USER": ""}],
)
def test_the_hook_ignores_everything_else(hook, environ):
    assert hook.run(**environ) == [] and hook.logged == []


@pytest.mark.parametrize("password", ["", "\0"])
def test_the_hook_without_a_password(hook, password):
    assert hook.run(password) == []


def test_the_hook_does_nothing_without_a_profile_that_uses_it(hook, daemon):
    daemon.service.delete(ROOT, "wired-users")
    assert hook.run() == []


def test_the_hook_knows_a_profile_from_before_the_mark(hook):
    """Files of connectors that use the login say so (#122). One that was stored before that, or written by hand, doesn't."""
    path = utils.PROFILE_DIR / "wired-users.ini"
    path.write_text(path.read_text().replace(f"{utils.LOGIN_KEY} = yes\n", ""))
    assert utils.LOGIN_KEY not in path.read_text()
    assert hook.run() == [("alice@example.org", FIRST)]


def test_the_hook_does_nothing_if_not_run_by_root(hook, monkeypatch):
    monkeypatch.setattr(login_hook.os, "geteuid", lambda: 1000)
    assert hook.run() == []


def test_a_broken_profile_doesnt_stop_the_hook(hook):
    (utils.PROFILE_DIR / "a-broken.ini").write_bytes(b"\xff not a profile")
    assert hook.run() == [("alice@example.org", FIRST)]


@pytest.mark.parametrize("error", [RuntimeError(FIRST), OSError(5, FIRST), ImportError("gi")])
def test_whatever_goes_wrong_the_login_goes_on(hook, error):
    hook.error = error
    hook.run()
    assert hook.logged == [f"the login could not be passed on for the network: {type(error).__name__}"]


def test_a_password_that_isnt_text(hook):
    hook.run(b"\xff\xfe" + FIRST.encode())
    assert hook.sent == [] and len(hook.logged) == 1 and FIRST not in hook.logged[0]
