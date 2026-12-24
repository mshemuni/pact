"""Tests for profiles (#28), with a dummy connector and a fake backend: nothing touches the system."""

import dataclasses
import logging
import os
import pwd
import subprocess
import stat
from pathlib import Path

import pytest
from fakes import Dummy, FakeBackend, Keyed, MachineOnly, extra_acl, needs_setfacl

from pardus_connector import utils
from pardus_connector.backends import Owner, State, Target
from pardus_connector.connectors import EapSettings, Scope
from pardus_connector.connectors.none import NoAuth
from pardus_connector.errors import AuthenticationFailed, InvalidProfile, ProfileNotFound
from pardus_connector.profiles import Profile, Profiles

PASSWORD = "s3cret-pass"
NEW_PASSWORD = "n3w-s3cret"
WIRED = Target.wired("eno1")
WIFI = Target.wifi("Corp")


@pytest.fixture(autouse=True)
def directories(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "PROFILE_DIR", tmp_path / "etc" / "profiles")
    monkeypatch.setattr(utils, "FILES_DIR", tmp_path / "lib" / "files")
    monkeypatch.setattr(utils, "BACKUP_DIR", tmp_path / "backups")


@pytest.fixture
def backend():
    return FakeBackend()


@pytest.fixture
def profiles(backend):
    return Profiles(backend, {"dummy": Dummy, "keyed": Keyed, "machine-only": MachineOnly, "none": NoAuth})


@pytest.fixture
def ca_cert(tmp_path):
    path = tmp_path / "home" / "ca.pem"
    path.parent.mkdir()
    path.write_bytes(b"CA one")
    return path


def make(name="office", target=WIRED, scope=Scope.MACHINE, user=None, connector="dummy", **settings):
    values = {"identity": "host/pc1.example.org", "password": PASSWORD} | settings
    values = {key: value for key, value in values.items() if value is not None}
    return Profile(name=name, target=target, scope=scope, user=user, connector=connector, settings=values)


def profile_file(name="office"):
    return Path(utils.PROFILE_DIR) / f"{name}.ini"


def all_files(root):
    return [path for path in Path(root).rglob("*") if path.is_file()]


def fields(error):
    return {problem.field: problem.template for problem in error.value.problems}


# --- saving and loading ---------------------------------------------------------------


def test_save_writes_the_profile_and_applies_it(profiles, backend, ca_cert):
    assert profiles.save(make(ca_cert=str(ca_cert), retries=3)) is True

    (copy,) = all_files(utils.FILES_DIR)
    assert profile_file().read_text() == (
        "[profile]\n"
        "wired = eno1\n"
        "scope = machine\n"
        "connector = dummy\n"
        "\n"
        "[settings]\n"
        "identity = host/pc1.example.org\n"
        f"ca_cert = {copy}\n"
        "retries = 3\n"
        "\n"
    )
    applied = backend.profiles[(WIRED, Owner.machine())]
    assert applied.password == PASSWORD and applied.ca_cert == copy and applied.check_server is True


def test_load_gives_the_saved_profile_back_without_its_secret(profiles, ca_cert):
    profiles.save(make(ca_cert=str(ca_cert), check_server=False, retries=3))
    loaded = profiles.load("office")
    (copy,) = all_files(utils.FILES_DIR)
    assert loaded == make(ca_cert=str(copy), check_server=False, retries=3, password=None)
    assert loaded.settings["check_server"] is False and loaded.settings["retries"] == 3


def test_user_profiles_are_saved_with_their_user(profiles, backend):
    profiles.save(make("alice-wifi", WIFI, Scope.USER, "alice"))
    profiles.save(make("anyone-wifi", WIFI, Scope.USER))

    assert "wifi = Corp\nscope = user\nuser = alice\n" in profile_file("alice-wifi").read_text()
    assert "user" not in profile_file("anyone-wifi").read_text().split("[settings]")[0].replace("scope = user", "")
    assert profiles.load("alice-wifi").owner == Owner.for_user("alice")
    assert profiles.load("anyone-wifi").owner == Owner.for_user()
    assert set(backend.profiles) == {(WIFI, Owner.for_user("alice")), (WIFI, Owner.for_user())}


def test_files_are_root_only(profiles, ca_cert):
    profiles.save(make(ca_cert=str(ca_cert)))
    (copy,) = all_files(utils.FILES_DIR)
    for path in (profile_file(), copy):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for directory in (Path(utils.PROFILE_DIR), copy.parent):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_no_secret_in_any_file_or_log(profiles, tmp_path, ca_cert, caplog):
    with caplog.at_level(logging.DEBUG):
        profiles.save(make(ca_cert=str(ca_cert)))
        profiles.save(make(ca_cert=str(ca_cert), identity="other@example.org", password=NEW_PASSWORD))
        with pytest.raises(InvalidProfile) as raised:
            profiles.save(make(identity="", password=PASSWORD))
        profiles.delete("office")

    for path in all_files(tmp_path):
        content = path.read_bytes()
        assert PASSWORD.encode() not in content and NEW_PASSWORD.encode() not in content, path
    for text in (caplog.text, str(raised.value), repr(make())):
        assert PASSWORD not in text and NEW_PASSWORD not in text


def test_saving_again_changes_nothing(profiles, backend, ca_cert):
    assert profiles.save(make(ca_cert=str(ca_cert))) is True
    assert profiles.save(make(ca_cert=str(ca_cert))) is False
    assert profiles.apply("office") is False
    assert not Path(utils.BACKUP_DIR).exists()


def test_a_changed_profile_is_backed_up_first(profiles):
    profiles.save(make())
    old = profile_file().read_text()

    assert profiles.save(make(identity="other@example.org")) is True

    (backup,) = Path(utils.BACKUP_DIR).iterdir()
    saved = backup / profile_file().relative_to(profile_file().anchor)
    assert saved.read_text() == old
    assert "identity = other@example.org" in profile_file().read_text()


def test_names_and_all(profiles):
    profiles.save(make("b-office"))
    profiles.save(make("a-wifi", WIFI))
    (Path(utils.PROFILE_DIR) / "notes.txt").write_text("not a profile")
    (Path(utils.PROFILE_DIR) / ".hidden.ini").write_text("[profile]\n")
    assert profiles.names() == ["a-wifi", "b-office"]
    assert [p.name for p in profiles.all()] == ["a-wifi", "b-office"]


def test_no_directory_means_no_profiles(profiles):
    assert profiles.names() == [] and profiles.all() == []


def test_repr_hides_the_settings():
    assert "settings" not in repr(make()) and PASSWORD not in repr(make())


# --- checking -------------------------------------------------------------------------------


def test_nothing_is_saved_or_applied_when_settings_have_problems(profiles, backend, tmp_path):
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make(identity="", password="", ca_cert=str(tmp_path / "missing.pem"), retries="many"))

    assert fields(raised) == {
        "identity": "required",
        "password": "required",
        "ca_cert": "must be an existing file",
        "retries": "must be a number",
    }
    assert raised.value.values == {"name": "office"}
    assert not profile_file().exists() and not Path(utils.FILES_DIR).exists()
    assert backend.calls == []


def test_problems_with_the_profile_and_its_settings_are_listed_together(profiles):
    bad = make("../escape", scope=Scope.USER, user="a:b", connector="machine-only", identity="")
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(bad)
    assert set(fields(raised)) == {"name", "scope", "user", "identity"}
    assert not Path(utils.PROFILE_DIR).exists() and not Path(utils.FILES_DIR).exists()


def test_unknown_connector(profiles):
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make(connector="missing"))
    (problem,) = raised.value.problems
    assert problem.message() == "no connector named missing is installed"


def test_a_machine_profile_has_no_user(profiles):
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make(user="alice"))
    assert fields(raised) == {"user": "only a user profile has a user"}


def test_check_lists_problems_without_changing_anything(profiles, backend):
    assert profiles.check(make()) == []
    assert [p.field for p in profiles.check(make(identity=""))] == ["identity"]
    assert backend.calls == [] and not Path(utils.PROFILE_DIR).exists()


def test_invalid_profile_message(profiles):
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make(identity=""))
    assert str(raised.value) == "profile office can't be used as it is: identity: required"


# --- one profile per target and owner (Q46) -----------------------------------------------------


def test_a_target_has_one_machine_profile(profiles):
    profiles.save(make("office"))
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make("office-2"))
    (problem,) = raised.value.problems
    assert (problem.field, problem.message()) == ("target", "this network already has a machine profile: office")
    profiles.save(make("office", identity="other@example.org"))  # the same profile may change
    profiles.save(make("wifi", WIFI))  # another target


def test_a_target_has_one_profile_per_user_and_one_for_any_user(profiles):
    profiles.save(make("machine"))
    profiles.save(make("alice", scope=Scope.USER, user="alice"))
    profiles.save(make("bob", scope=Scope.USER, user="bob"))
    profiles.save(make("anyone", scope=Scope.USER))

    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make("alice-2", scope=Scope.USER, user="alice"))
    assert raised.value.problems[0].message() == "this network already has a profile for user alice: alice"
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make("anyone-2", scope=Scope.USER))
    assert raised.value.problems[0].message() == "this network already has a profile for any user: anyone"


# --- secrets (Q44) ------------------------------------------------------------------------------------


def test_apply_reuses_the_stored_secret(profiles, backend):
    profiles.save(make())
    loaded = profiles.load("office")
    assert "password" not in loaded.settings

    assert profiles.check(loaded) == []
    assert profiles.apply(loaded) is False  # nothing changed, the password included
    assert backend.profiles[(WIRED, Owner.machine())].password == PASSWORD


def test_a_given_secret_replaces_the_stored_one(profiles, backend):
    profiles.save(make())
    loaded = profiles.load("office")
    assert profiles.apply(dataclasses.replace(loaded, settings=loaded.settings | {"password": NEW_PASSWORD})) is True
    assert backend.profiles[(WIRED, Owner.machine())].password == NEW_PASSWORD


def test_without_a_stored_secret_it_must_be_given_again(profiles, backend):
    profiles.save(make())
    backend.profiles.clear()  # e.g. someone deleted the NetworkManager profile
    with pytest.raises(InvalidProfile) as raised:
        profiles.apply("office")
    assert fields(raised) == {"password": "required"}


def test_stored_secrets_belong_to_their_owner(profiles, backend):
    profiles.save(make("machine"))
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make("alice", scope=Scope.USER, user="alice", password=None))
    assert fields(raised) == {"password": "required"}  # the machine's password isn't borrowed


# --- copied files (Q42) -------------------------------------------------------------------------------


def test_files_are_copied_and_the_copies_used(profiles, backend, ca_cert):
    profiles.save(make(ca_cert=str(ca_cert)))
    (copy,) = all_files(utils.FILES_DIR)
    assert copy.parent == Path(utils.FILES_DIR) / "office"
    assert copy.name.startswith("ca_cert-") and copy.suffix == ".pem"
    assert copy.read_bytes() == b"CA one"
    assert backend.profiles[(WIRED, Owner.machine())].ca_cert == copy

    ca_cert.unlink()  # the original may go
    assert profiles.apply("office") is False


def test_a_changed_file_gets_a_new_copy_and_the_old_one_is_backed_up(profiles, backend, ca_cert):
    profiles.save(make(ca_cert=str(ca_cert)))
    (old,) = all_files(utils.FILES_DIR)
    ca_cert.write_bytes(b"CA two")

    assert profiles.save(make(ca_cert=str(ca_cert))) is True

    (new,) = all_files(utils.FILES_DIR)
    assert new != old and new.read_bytes() == b"CA two"
    assert backend.profiles[(WIRED, Owner.machine())].ca_cert == new
    backups = [path for path in all_files(utils.BACKUP_DIR) if path.name == old.name]
    assert [path.read_bytes() for path in backups] == [b"CA one"]


def test_the_copy_is_what_gets_checked(profiles, backend, ca_cert):
    ca_cert.write_bytes(b"bad")
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make(ca_cert=str(ca_cert)))
    assert fields(raised) == {"ca_cert": "not a CA certificate"}
    assert all_files(utils.FILES_DIR) == []  # the copy made for the check is gone
    assert backend.calls == []


def test_an_unreadable_file_is_reported(profiles, ca_cert, monkeypatch):
    real = Path.read_bytes

    def refuse(path):
        if path == ca_cert:
            raise PermissionError(13, "Permission denied")
        return real(path)

    monkeypatch.setattr(Path, "read_bytes", refuse)
    with pytest.raises(InvalidProfile) as raised:
        profiles.save(make(ca_cert=str(ca_cert)))
    assert fields(raised) == {"ca_cert": "must be a readable file"}


# --- failures (Q39) -------------------------------------------------------------------------------------


def test_a_failed_change_keeps_the_previous_file_and_copies(profiles, backend, ca_cert):
    profiles.save(make(ca_cert=str(ca_cert)))
    old_text = profile_file().read_text()
    (old_copy,) = all_files(utils.FILES_DIR)
    old_settings = backend.profiles[(WIRED, Owner.machine())]
    ca_cert.write_bytes(b"CA two")
    backend.fail = True

    with pytest.raises(AuthenticationFailed):
        profiles.save(make(ca_cert=str(ca_cert), identity="other@example.org"))

    assert profile_file().read_text() == old_text
    assert all_files(utils.FILES_DIR) == [old_copy]
    assert backend.profiles[(WIRED, Owner.machine())] == old_settings


def test_moving_a_profile_to_another_network_removes_the_old_connection(profiles, backend):
    profiles.save(make(name="office", target=WIRED))
    assert profiles.save(make(name="office", target=WIFI)) is True
    assert list(backend.profiles) == [(WIFI, Owner.machine())]
    assert profiles.load("office").target == WIFI


def test_a_failed_move_keeps_the_old_network_and_its_connection(profiles, backend, ca_cert):
    profiles.save(make(name="office", target=WIRED))
    path = Path(utils.PROFILE_DIR) / "office.ini"
    before = path.read_bytes()
    backend.fail = True
    with pytest.raises(AuthenticationFailed):
        profiles.save(make(name="office", target=WIFI, ca_cert=ca_cert))
    assert path.read_bytes() == before
    assert list(backend.profiles) == [(WIRED, Owner.machine())]
    assert not list(Path(utils.FILES_DIR).rglob("ca_cert*"))


def test_a_failed_first_save_keeps_the_new_profile(profiles, backend, ca_cert):
    backend.fail = True
    with pytest.raises(AuthenticationFailed):
        profiles.save(make(ca_cert=str(ca_cert)))
    assert profile_file().exists()
    assert len(all_files(utils.FILES_DIR)) == 1
    assert (WIRED, Owner.machine()) in backend.profiles


# --- no authentication ----------------------------------------------------------------------------------


def test_a_profile_without_authentication_removes_the_backend_profile(profiles, backend, ca_cert):
    profiles.save(make(ca_cert=str(ca_cert)))
    assert profiles.save(Profile(name="office", target=WIRED, scope=Scope.MACHINE, connector="none")) is True
    assert backend.profiles == {}
    assert backend.calls[-1] == ("remove", WIRED, Owner.machine())
    assert not (Path(utils.FILES_DIR) / "office").exists()  # its copies went, after a backup
    assert profile_file().read_text() == "[profile]\nwired = eno1\nscope = machine\nconnector = none\n\n[settings]\n\n"


# --- deleting -------------------------------------------------------------------------------------------


def test_delete_removes_the_file_the_backend_profile_and_the_copies(profiles, backend, ca_cert):
    profiles.save(make(ca_cert=str(ca_cert)))
    old_text = profile_file().read_text()

    assert profiles.delete("office") is True

    assert not profile_file().exists() and not (Path(utils.FILES_DIR) / "office").exists()
    assert backend.profiles == {}
    backed_up = {path.name: path for path in all_files(utils.BACKUP_DIR)}
    assert backed_up["office.ini"].read_text() == old_text
    assert any(name.startswith("ca_cert-") for name in backed_up)
    assert profiles.delete("office") is False
    assert profiles.delete("../etc/passwd") is False


def test_a_broken_profile_can_be_deleted(profiles, backend):
    Path(utils.PROFILE_DIR).mkdir(parents=True, mode=0o700)
    profile_file().write_text("not ini at all")
    assert profiles.delete("office") is True
    assert not profile_file().exists() and backend.calls == []


# --- reading files written by hand ----------------------------------------------------------------------


def write(text, name="office"):
    Path(utils.PROFILE_DIR).mkdir(parents=True, mode=0o700, exist_ok=True)
    profile_file(name).write_text(text)
    profile_file(name).chmod(0o600)


def test_a_hand_written_profile_with_typed_values(profiles):
    write("[profile]\nwifi = Corp Wi-Fi\nscope = user\nuser = alice@example.org\nconnector = dummy\n"
          "[settings]\nidentity = alice@example.org\ncheck_server = No\nretries = 2.5\n")  # fmt: skip
    profile = profiles.load("office")
    assert profile.target == Target.wifi("Corp Wi-Fi")
    assert profile.owner == Owner.for_user("alice@example.org")
    assert profile.settings == {"identity": "alice@example.org", "check_server": False, "retries": 2.5}


def test_percent_signs_are_plain_text(profiles):
    write("[profile]\nwired = eno1\nscope = machine\nconnector = dummy\n[settings]\nidentity = 100%user\n")
    assert profiles.load("office").settings["identity"] == "100%user"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("no sections here", {"file"}),
        ("[settings]\nidentity = a\n", {"file"}),
        ("[profile]\nwired = eno1\nwifi = Corp\nscope = machine\nconnector = dummy\n", {"target"}),
        ("[profile]\nscope = machine\nconnector = dummy\n", {"target"}),
        ("[profile]\nwired = eno1\nscope = everyone\nconnector = dummy\n", {"scope"}),
        ("[profile]\nwired = eno1\nconnector = dummy\n", {"scope"}),
        ("[profile]\nwired = eno1\nscope = machine\nuser = alice\nconnector = dummy\n", {"user"}),
        ("[profile]\nwired = eno1\nscope = user\nuser = a b\nconnector = dummy\n", {"user"}),
        ("[profile]\nwired = eno1\nscope = machine\n", {"connector"}),
        ("[profile]\nwired = eno1\nscope = machine\nconnector = dummy\ncolour = blue\n", {"colour"}),
        ("[profile]\nwired = eno1\nscope = machine\nconnector = dummy\n[extra]\n", {"file"}),
        ("[profile]\nwired = eno1\nscope = machine\nconnector = dummy\n[settings]\npassword = hunter2-x\n", {"password"}),
        ("[profile]\nwired = eno1\nwired = eno2\n", {"file"}),
        ("[profile]\n[profile]\n", {"file"}),
    ],
)  # fmt: skip
def test_broken_files_list_their_problems(profiles, text, expected):
    write(text)
    with pytest.raises(InvalidProfile) as raised:
        profiles.load("office")
    assert set(fields(raised)) == expected


def test_a_secret_in_a_hand_written_file_is_refused_and_never_shown(profiles, caplog):
    write("[profile]\nwired = eno1\nscope = machine\nconnector = dummy\n[settings]\npassword = hunter2-x\n"
          "this line hunter2-y is broken\n")  # fmt: skip
    with caplog.at_level(logging.DEBUG), pytest.raises(InvalidProfile) as raised:
        profiles.load("office")
    profiles.all()
    assert fields(raised) == {"file": "can't be read: {reason}"}
    assert raised.value.problems[0].values == {"reason": "line 7 isn't 'name = value'"}
    for text in (str(raised.value), caplog.text):
        assert "hunter2" not in text


def test_files_others_could_change_are_refused(profiles, tmp_path):
    write("[profile]\nwired = eno1\nscope = machine\nconnector = dummy\n[settings]\nidentity = a\n")
    profile_file().chmod(0o620)
    with pytest.raises(InvalidProfile) as raised:
        profiles.load("office")
    assert fields(raised) == {"file": "must be a regular file that only root can change"}

    profile_file().chmod(0o600)
    Path(utils.PROFILE_DIR).chmod(0o777)
    with pytest.raises(InvalidProfile):
        profiles.load("office")
    Path(utils.PROFILE_DIR).chmod(0o700)

    profile_file().unlink()
    elsewhere = tmp_path / "elsewhere.ini"
    elsewhere.write_text("[profile]\nwired = eno1\nscope = machine\nconnector = dummy\n")
    elsewhere.chmod(0o600)
    profile_file().symlink_to(elsewhere)
    with pytest.raises(InvalidProfile):
        profiles.load("office")


def test_not_utf8(profiles):
    write("")
    profile_file().write_bytes(b"[profile]\nwired = \xff\n")
    with pytest.raises(InvalidProfile) as raised:
        profiles.load("office")
    assert raised.value.problems[0].values == {"reason": "not UTF-8 text"}


def test_all_skips_broken_profiles_and_logs_them(profiles, caplog):
    profiles.save(make("good"))
    write("no sections here", name="broken")
    with caplog.at_level(logging.ERROR):
        assert [p.name for p in profiles.all()] == ["good"]
    assert "profile broken can't be used as it is" in caplog.text


def test_missing_profiles(profiles):
    for name in ("office", "../etc/passwd", ""):
        with pytest.raises(ProfileNotFound):
            profiles.load(name)
        with pytest.raises(ProfileNotFound):
            profiles.apply(name)


# --- status -------------------------------------------------------------------------------------------------


def test_status_and_the_active_profile(profiles):
    profiles.save(make("machine"))
    profiles.save(make("alice", scope=Scope.USER, user="alice"))
    profiles.save(make("wifi", WIFI, Scope.USER))

    assert profiles.status("machine").state is State.CONNECTED
    assert profiles.status("alice").state is State.DISCONNECTED
    assert profiles.active(WIRED).name == "machine"
    assert profiles.active(WIFI) is None
    assert profiles.active(Target.wired("eno2")) is None


def test_connectors_default_to_the_installed_ones(backend):
    assert {"none", "user-password", "certificate"} <= set(Profiles(backend).connectors)


def test_file_modes_respect_a_restrictive_umask(profiles):
    old = os.umask(0o077)
    try:
        profiles.save(make())
    finally:
        os.umask(old)
    assert stat.S_IMODE(profile_file().stat().st_mode) == 0o600


# --- NetworkManager versions that check a user's files (CVE-2025-9615, #83) ----------------------------------

UNREADABLE_KEY = "NetworkManager here doesn't let a user's connection use a private key only root can read; use a username and password profile instead"  # fmt: skip


@pytest.fixture
def key(tmp_path):
    path = tmp_path / "keys" / "key.pem"
    path.parent.mkdir()
    path.write_bytes(b"a private key")
    return str(path)


def keyed(key, **overrides):
    return make(**{"connector": "keyed", "scope": Scope.USER, "user": "alice", "key": key} | overrides)


def test_a_users_private_key_is_refused_where_networkmanager_checks(profiles, backend, key):
    backend.checked_files = True
    assert [(p.field, p.message()) for p in profiles.check(keyed(key))] == [("key", UNREADABLE_KEY)]
    with pytest.raises(InvalidProfile) as caught:
        profiles.save(keyed(key))
    assert fields(caught) == {"key": UNREADABLE_KEY}
    assert profiles.names() == [] and backend.profiles == {}
    assert all_files(utils.FILES_DIR) == []  # nor is the key copied


def test_a_stored_one_can_no_longer_be_applied(profiles, backend, key):
    """Such as after NetworkManager was updated. ``pardus-connector check`` lists it, as ``check`` finds it."""
    profiles.save(keyed(key))
    backend.checked_files = True
    with pytest.raises(InvalidProfile) as caught:
        profiles.apply("office")
    assert fields(caught) == {"key": UNREADABLE_KEY}
    assert [p.field for p in profiles.check(profiles.load("office"))] == ["key"]


@pytest.mark.parametrize("checked", [False, None], ids=["no check", "can't tell"])
def test_a_users_private_key_is_used_where_networkmanager_doesnt_check(profiles, backend, key, checked, caplog):
    backend.checked_files = checked
    assert profiles.check(keyed(key)) == []
    assert profiles.save(keyed(key)) is True
    unclear = "it isn't known whether NetworkManager lets alice's connection use a private key" in caplog.text
    assert unclear is (checked is None)


@pytest.mark.parametrize(
    "whose", [{"scope": Scope.MACHINE, "user": None}, {"scope": Scope.USER, "user": None}], ids=["machine", "any user"]
)
def test_machine_and_any_user_profiles_may_have_a_private_key(profiles, backend, key, whose):
    """Their connections aren't limited to a user, so NetworkManager doesn't check them."""
    backend.checked_files = True
    assert profiles.save(keyed(key, **whose)) is True
    assert ("checks_private_files",) not in backend.calls


def test_profiles_without_a_private_key_dont_ask(profiles, backend, key, ca_cert):
    """A CA certificate is public: users may read it (Q59). Making that so is another issue."""
    backend.checked_files = True
    assert profiles.save(keyed(None, ca_cert=str(ca_cert))) is True
    assert profiles.save(make(name="other", target=WIFI, scope=Scope.USER, user="alice", ca_cert=str(ca_cert))) is True
    assert ("checks_private_files",) not in backend.calls


# --- who may read the copies (#90) ---------------------------------------------------------------------------

UIDS = {"alice": 61000, "bob": 61001}  # accounts that don't exist here: setfacl takes any user ID
ALICE_READS = ["user:61000:r--", "mask::r--"]
ALICE_PASSES = ["user:61000:--x", "mask::--x"]


@pytest.fixture
def accounts(monkeypatch):
    def getpwnam(name):
        if name not in UIDS:
            raise KeyError(name)
        return type("Account", (), {"pw_uid": UIDS[name], "pw_name": name})

    monkeypatch.setattr(pwd, "getpwnam", getpwnam)


def users(**overrides):
    return make(**{"scope": Scope.USER, "user": "alice"} | overrides)


def copies(name="office"):
    """The profile's copies by field: ``{"ca_cert": path, ...}``."""
    return {path.name.partition("-")[0]: path for path in (Path(utils.FILES_DIR) / name).iterdir()}


@needs_setfacl
def test_a_user_reads_the_public_certificates_of_their_own_profile(profiles, accounts, ca_cert, key):
    profiles.save(keyed(key, ca_cert=str(ca_cert)))
    found = copies()
    assert extra_acl(found["ca_cert"]) == ALICE_READS
    assert extra_acl(found["key"]) == []  # a private key stays root's (Q59)
    assert stat.S_IMODE(found["key"].stat().st_mode) == 0o600
    assert extra_acl(found["ca_cert"].parent) == ALICE_PASSES  # she gets in, but can't list it
    assert stat.S_IMODE(Path(utils.FILES_DIR).stat().st_mode) == 0o711  # everyone passes, nobody lists
    assert extra_acl(Path(utils.FILES_DIR)) == []
    assert found["ca_cert"].stat().st_uid == os.getuid()  # root still owns it, so she can't change it


@needs_setfacl
@pytest.mark.parametrize("whose", [{"scope": Scope.MACHINE, "user": None}, {"scope": Scope.USER, "user": None}], ids=["machine", "any user"])  # fmt: skip
def test_machine_and_any_user_copies_stay_root_only(profiles, accounts, ca_cert, whose):
    profiles.save(make(ca_cert=str(ca_cert), **whose))
    found = copies()
    assert extra_acl(found["ca_cert"]) == [] and extra_acl(found["ca_cert"].parent) == []
    assert stat.S_IMODE(found["ca_cert"].stat().st_mode) == 0o600


@needs_setfacl
def test_a_profile_given_to_someone_else(profiles, accounts, ca_cert):
    profiles.save(users(ca_cert=str(ca_cert)))
    profiles.save(users(ca_cert=str(ca_cert), user="bob"))
    assert extra_acl(copies()["ca_cert"]) == ["user:61001:r--", "mask::r--"]  # Alice can't any more
    profiles.save(make(ca_cert=str(ca_cert)))  # the machine's now
    assert extra_acl(copies()["ca_cert"]) == [] and extra_acl(copies()["ca_cert"].parent) == []


@needs_setfacl
def test_copies_made_before_get_it_at_the_next_apply(profiles, backend, accounts, ca_cert):
    profiles.save(users(ca_cert=str(ca_cert)))
    copy = copies()["ca_cert"]
    subprocess.run(["setfacl", "--remove-all", str(copy), str(copy.parent)], check=True)  # as before #90
    calls = len(backend.calls)
    assert profiles.apply("office") is False  # nothing to reconnect
    assert extra_acl(copy) == ALICE_READS and extra_acl(copy.parent) == ALICE_PASSES
    assert [call for call in backend.calls[calls:] if call[0] == "connect"] == []


@needs_setfacl
def test_the_previous_access_comes_back_with_the_previous_settings(profiles, backend, accounts, ca_cert):
    """Q39: Bob's login fails, so the profile stays Alice's, and so does the copy."""
    profiles.connects = lambda target, owner: True  # as when Bob is at the screen
    profiles.save(users(ca_cert=str(ca_cert)))
    backend.errors[WIRED, Owner.for_user("bob")] = AuthenticationFailed(interface="eno1", reason="rejected")
    with pytest.raises(AuthenticationFailed):
        profiles.save(users(ca_cert=str(ca_cert), user="bob"))
    assert profiles.load("office").user == "alice"
    assert extra_acl(copies()["ca_cert"]) == ALICE_READS


@needs_setfacl
def test_an_account_the_system_doesnt_know(profiles, accounts, ca_cert, caplog):
    profiles.save(users(ca_cert=str(ca_cert), user="carol@corp.example"))
    assert extra_acl(copies()["ca_cert"]) == []
    assert "the system doesn't know user carol@corp.example" in caplog.text


def test_without_setfacl_the_profile_is_still_saved(profiles, accounts, ca_cert, monkeypatch, caplog):
    monkeypatch.setattr(utils, "SETFACL", "no-such-setfacl")
    assert profiles.save(users(ca_cert=str(ca_cert))) is True
    assert "could not set who may read its copies" in caplog.text
