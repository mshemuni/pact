"""Tests for the files the package installs (#37): they must agree with the code."""

import configparser
import re
import tomllib
import xml.etree.ElementTree as ElementTree
from pathlib import Path

from pardus_connector import login_hook, user_enrollment
from pardus_connector import utils as root_utils
from pardus_connector.daemon import utils
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.frontends.utils import APP_NAME
from pardus_connector.gui import utils as gui_utils

SYSTEM = Path(__file__).parents[1] / "system"
LANG = "{http://www.w3.org/XML/1998/namespace}lang"


def read_unit(name):
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read(SYSTEM / name, encoding="utf-8")
    return parser


def test_the_polkit_actions_are_the_ones_the_daemon_asks_for():
    root = ElementTree.parse(SYSTEM / f"{utils.BUS_NAME}.policy").getroot()
    actions = {
        action.get("id"): {item.tag: item.text for item in action.find("defaults")} for action in root.iter("action")
    }
    assert actions == {
        utils.OWN_PROFILES: {"allow_any": "auth_self_keep", "allow_inactive": "yes", "allow_active": "yes"},
        utils.ALL_PROFILES: dict.fromkeys(("allow_any", "allow_inactive", "allow_active"), "auth_admin_keep"),
    }


def test_the_password_prompts_are_in_english_and_turkish():
    root = ElementTree.parse(SYSTEM / f"{utils.BUS_NAME}.policy").getroot()
    for action in root.iter("action"):
        for tag in ("description", "message"):
            texts = {item.get(LANG): item.text for item in action.findall(tag)}
            assert set(texts) == {None, "tr"}
            assert all(texts.values())


def test_only_root_can_have_the_name_and_everyone_can_call_it():
    root = ElementTree.parse(SYSTEM / f"{utils.BUS_NAME}.conf").getroot()
    rules = [(dict(policy.attrib), rule.tag, dict(rule.attrib)) for policy in root.iter("policy") for rule in policy]
    assert rules == [
        ({"user": "root"}, "allow", {"own": utils.BUS_NAME}),
        ({"context": "default"}, "allow", {"send_destination": utils.BUS_NAME}),
    ]


def test_the_daemon_starts_at_boot_and_when_it_is_called():
    unit = read_unit("pardus-connector.service")
    assert unit["Install"]["WantedBy"] == "multi-user.target"
    assert unit["Service"]["BusName"] == utils.BUS_NAME
    assert unit["Service"]["ExecStart"].endswith(" -m pardus_connector.daemon")
    assert unit["Service"]["Restart"] == "on-failure"
    assert unit["Service"]["KillMode"] == "mixed"  # nmcli may finish
    activation = read_unit(f"{utils.BUS_NAME}.service")["D-BUS Service"]
    assert (activation["Name"], activation["SystemdService"]) == (utils.BUS_NAME, "pardus-connector.service")


def test_the_daemon_may_write_where_it_keeps_its_files():
    service = read_unit("pardus-connector.service")["Service"]
    writable = [Path("/etc") / service["ConfigurationDirectory"], Path("/var/lib") / service["StateDirectory"]]
    writable += [Path("/run") / name for name in service["RuntimeDirectory"].split()]
    writable += [Path(path) for path in re.split(r"\s+-?", service["ReadWritePaths"].lstrip("-"))]
    assert service["RuntimeDirectoryPreserve"] == "yes"  # the logins that failed
    for path in (
        root_utils.PROFILE_DIR, root_utils.FILES_DIR, root_utils.CERTIFICATES_DIR, root_utils.RUNTIME_DIR,
        root_utils.USER_TASKS_DIR, root_utils.BACKUP_DIR,
    ):  # fmt: skip
        assert any(path.is_relative_to(directory) for directory in writable), path


def test_certificates_are_renewed_every_day_and_after_the_pc_was_off():
    timer = read_unit("pardus-connector-renew.timer")
    assert timer["Timer"]["OnCalendar"] == "daily"
    assert timer["Timer"]["Persistent"] == "yes"
    assert timer["Timer"]["RandomizedDelaySec"]
    assert timer["Install"]["WantedBy"] == "timers.target"
    service = read_unit("pardus-connector-renew.service")["Service"]
    assert service["Type"] == "oneshot"
    assert service["ExecStart"].endswith(" -m pardus_connector.cli certificate renew --due")


def test_users_pass_through_the_state_directory_but_nothing_else_is_open():
    """#90: a named user reaches their profile's public certificates; everything else stays root-only."""
    service = read_unit("pardus-connector.service")["Service"]
    assert service["StateDirectoryMode"] == "0711"  # pass, but not list
    assert service["RuntimeDirectoryMode"] == "0700"
    assert service["UMask"] == "0077"
    assert root_utils.FILES_DIR.parent == Path("/var/lib") / service["StateDirectory"]


def test_the_one_time_service_may_write_what_the_daemon_may_not():
    """#109, Q84: the daemon stays restricted, and starts a service for Samba's copy of the password."""
    unit = read_unit(root_utils.SAMBA_PASSWORD_UNIT)
    assert "Install" not in unit  # only the daemon starts it
    service = unit["Service"]
    assert service["Type"] == "oneshot"
    assert service["ExecStart"].endswith(" -m pardus_connector.samba_password")
    assert service["KillMode"] == "mixed"  # adcli may finish
    assert service["ProtectSystem"] == "strict"
    writable = [Path(path) for path in re.split(r"\s+-?", service["ReadWritePaths"].lstrip("-"))]
    for path in (
        root_utils.SSSD_CONFIG, root_utils.SAMBA_CONFIG, root_utils.SAMBA_SECRETS, enrollment_utils.KEYTAB,
        root_utils.BACKUP_DIR, root_utils.RUNTIME_DIR,
    ):  # fmt: skip
        assert any(path.is_relative_to(directory) for directory in writable), path
    install = (SYSTEM.parent / "debian" / "pardus-connector.install").read_text()
    assert f"system/{root_utils.SAMBA_PASSWORD_UNIT} usr/lib/systemd/system/" in install


def test_a_users_own_systemd_starts_the_program_that_asks_the_ca():
    """#116: when the daemon changes the user's file, and only while there is one."""
    file = f"{root_utils.USER_TASKS_DIR}/%U"
    path = read_unit("pardus-connector-user.path")
    assert dict(path["Path"]) == {"PathModified": file}
    assert path["Install"]["WantedBy"] == "default.target"  # of every user, also in a text console
    unit = read_unit("pardus-connector-user.service")
    assert unit["Unit"]["ConditionPathExists"] == file and "Install" not in unit
    service = unit["Service"]
    assert service["Type"] == "oneshot"
    assert service["ExecStart"].endswith(f" -I -m {user_enrollment.__spec__.name}")
    # At the logout, it still tells the daemon the CA's answer, which nobody else knows, but not for too long.
    assert service["KillMode"] == "mixed"
    assert sum(enrollment_utils.TELL_AGAIN) < int(service["TimeoutStopSec"]) <= 30
    install = (SYSTEM.parent / "debian" / "pardus-connector.install").read_text()
    for name in ("pardus-connector-user.path", "pardus-connector-user.service"):
        assert f"system/{name} usr/lib/systemd/user/" in install


def pam_profile():
    """The PAM profile's fields; the lines of Auth and Password are lists."""
    fields, field = {}, None
    for line in (SYSTEM / "pardus-connector.pam-config").read_text(encoding="utf-8").splitlines():
        if line.startswith("\t"):
            fields[field].append(line.split())
        else:
            field, _, value = line.partition(":")
            fields[field] = value.strip() or []
    return fields


def test_the_pam_hook_runs_for_domain_users_at_the_login_screen_only():
    profile = pam_profile()
    assert profile["Default"] == "yes"  # Q90
    assert (profile["Auth-Type"], profile["Password-Type"]) == ("Additional", "Primary")
    assert profile["Auth"] == profile["Password"]
    services = ":".join(root_utils.LOGIN_SERVICES)
    others, local, hook = profile["Auth"]
    assert others[2:] == ["pam_succeed_if.so", "quiet", "service", "notin", services]
    assert local[2:] == ["pam_localuser.so"]
    assert hook[:4] == ["optional", "pam_exec.so", "expose_authtok", "quiet"]
    assert hook[4:] == ["/usr/bin/python3", "-I", "-m", login_hook.__spec__.name]


def test_the_pam_guards_jump_only_when_they_succeed():
    """As PAM's own profiles do. So no failure of theirs can become the result of a login or of a changed password."""
    others, local, _ = pam_profile()["Auth"]
    assert [others[:2], local[:2]] == [["[success=2", "default=ignore]"], ["[success=1", "default=ignore]"]]


def test_the_pam_hook_is_between_winbind_and_sssd():
    """After SSSD's module a password change is over, and before winbind's pam_exec would ask for a password itself."""
    assert 128 < int(pam_profile()["Priority"]) < 192


def test_the_daemon_finds_connectors_from_other_packages():
    """#122: their packages activate the trigger, as docs/connectors.md says, and it restarts the daemon."""
    debian = SYSTEM.parent / "debian"
    triggers = [line.split() for line in (debian / "pardus-connector.triggers").read_text().splitlines() if not line.startswith("#")]
    assert triggers == [["interest-noawait", "pardus-connector-connectors"]]
    script = (debian / "pardus-connector.postinst").read_text()
    condition, command = re.search(r'if \[ "\$1" = "triggered" \](.*); then\n\t(.*)\n', script).groups()
    assert "is-active pardus-connector.service" in condition  # an administrator may have stopped it
    assert command.startswith("deb-systemd-invoke restart pardus-connector.service")


def test_purging_knows_the_profiles_with_a_login():
    """pardus-connector's code is gone by then, so the script has the names itself (#113, #122)."""
    script = (SYSTEM.parent / "debian" / "pardus-connector.postrm").read_text()
    assert f'profile.get("connector", "").strip() == "{root_utils.DOMAIN_LOGIN}"' in script
    assert f'profile.get("{root_utils.LOGIN_KEY}", "").strip() == "yes"' in script


def test_the_menu_entry():
    """What people type into the menu's search has to find it (#118), and its name is what the desktop knows the window by."""
    entry = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    entry.optionxform = str
    entry.read(SYSTEM / f"{gui_utils.APP_ID}.desktop", encoding="utf-8")
    values = entry["Desktop Entry"]
    assert values["Name"] == APP_NAME and "Name[tr]" not in values  # the same in Turkish (Q95)
    assert values["Icon"] == gui_utils.APP_ID and (SYSTEM / f"{gui_utils.APP_ID}.svg").is_file()
    assert "network" in values["Keywords"].split(";")
    assert {"ağ", "network"} <= set(values["Keywords[tr]"].split(";"))  # a Turkish desktop doesn't look at the others
    for name in ("GenericName", "Comment", "Keywords"):
        assert values[f"{name}[tr]"] != values[name]
    scripts = tomllib.loads((SYSTEM.parent / "pyproject.toml").read_text())["project"]["scripts"]
    assert scripts[values["Exec"]] == "pardus_connector.gui.__main__:main"
    install = (SYSTEM.parent / "debian" / "pardus-connector-gui.install").read_text()
    assert f"system/{gui_utils.APP_ID}.desktop usr/share/applications/" in install
    assert f"system/{gui_utils.APP_ID}.svg usr/share/icons/hicolor/scalable/apps/" in install


def test_nothing_else_needs_gtk():
    """A PC with only the daemon and the command has no GTK, so nothing outside ``gui`` may load it."""
    package = SYSTEM.parent / "src" / "pardus_connector"
    for path in package.rglob("*.py"):
        if path.parent.name != "gui":
            text = path.read_text(encoding="utf-8")
            assert "Gtk" not in text and "pardus_connector.gui" not in text, path


def test_nothing_else_needs_textual():
    """The same for the terminal view (#119): nothing outside ``tui`` may load it, nor polkit's library."""
    package = SYSTEM.parent / "src" / "pardus_connector"
    for path in package.rglob("*.py"):
        if path.parent.name != "tui":
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"^\s*(import|from) (textual|rich)\b", text, re.M) and "PolkitAgent" not in text, path
            assert "pardus_connector.tui" not in text, path
