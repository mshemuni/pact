"""A dummy connector and a fake backend, shared by the tests: nothing touches the system."""

import contextlib
import shutil
import subprocess
from pathlib import Path

import pytest

from pardus_connector.backends import Backend, State, Status
from pardus_connector.connectors import Connector, EapSettings, Field, FieldKind, Login, Scope
from pardus_connector.errors import AuthenticationFailed, AuthenticationTimeout, CommandFailed


class Dummy(Connector):
    name = "dummy"
    label = "Dummy"
    scopes = frozenset({Scope.MACHINE, Scope.USER})
    fields = (
        Field("identity", FieldKind.TEXT, "Identity"),
        Field("password", FieldKind.TEXT, "Password", secret=True),
        Field("ca_cert", FieldKind.FILE, "CA certificate", required=False),
        Field("check_server", FieldKind.BOOLEAN, "Check the server", required=False, default=True),
        Field("retries", FieldKind.NUMBER, "Retries", required=False),
    )

    def validate(self, settings):
        problems = super().validate(settings)
        ca_cert = settings.get("ca_cert")
        if ca_cert and not any(p.field == "ca_cert" for p in problems):
            try:
                if Path(ca_cert).read_bytes() == b"bad":
                    problems.append(self.problem("ca_cert", "not a CA certificate"))
            except OSError:
                problems.append(self.problem("ca_cert", "can't be read"))
        return problems

    def build(self, settings, scope):
        values = self.with_defaults(settings)
        check = bool(values["ca_cert"]) and values["check_server"]
        return EapSettings(
            method="ttls",
            inner_method="pap",
            identity=values["identity"],
            password=values["password"],
            ca_cert=values["ca_cert"],
            server_name="radius.example.org" if check else None,
            check_server=check,
        )


def acl(path):
    """The ACL of a file, as ``getfacl`` gives it, with user IDs: ``["user::rw-", "user:61000:r--", ...]``."""
    result = subprocess.run(["getfacl", "--omit-header", "--numeric", "--", str(path)], capture_output=True, text=True, check=True)  # fmt: skip
    return [line for line in result.stdout.splitlines() if line]


def extra_acl(path):
    """The entries beyond root's own, the group's and others': who else may read or pass."""
    return [line for line in acl(path) if line.startswith(("user:", "mask:")) and not line.startswith("user::")]


needs_setfacl = pytest.mark.skipif(shutil.which("setfacl") is None, reason="needs setfacl, from the package acl")


class Keyed(Dummy):
    """Dummy with a private key file (#83). The key isn't used: only that it is private counts."""

    name = "keyed"
    fields = (*Dummy.fields, Field("key", FieldKind.FILE, "Private key", required=False, private=True))


class MachineOnly(Dummy):
    name = "machine-only"
    scopes = frozenset({Scope.MACHINE})


class FakeBackend(Backend):
    """Keeps EapSettings in memory, and which profile each target uses.

    Like the NetworkManager backend, a failed change goes back (Q39).
    """

    def __init__(self):
        self.profiles = {}  # (target, owner) -> EapSettings
        self.in_use = {}  # target -> the owner whose profile is in use, or "other" for a profile that isn't ours
        self.away = set()  # targets with the cable out or out of range
        self.busy = set()  # Wi-Fi targets in range while the device uses another network
        self.errors = {}  # (target, owner) -> the error of its next logins
        self.fail = False  # every login fails
        self.calls = []
        self.logins = []  # (target, owner) of every login that was tried
        self.failures = {}  # (target, owner) -> the error of its last login, if it failed
        self.refused_again = set()  # targets whose network refused a login that NetworkManager didn't notice
        self.refused_files = set()  # client certificates that every network refuses
        self.retries = False  # NetworkManager tries a login that failed again at once, and for ever
        self.backed_up = []  # the passwords that a backup has
        self.around = []  # what networks() says
        self.checked_files = None  # what checks_private_files() says (#83)

    def apply(self, target, owner, settings, connect=True):
        self.calls.append(("apply", target, owner))
        key = (target, owner)
        old = self.profiles.get(key)
        if old == settings:
            return False
        if old is not None and settings.person is None:
            self.backed_up.append(old.password)
        was_in_use = self.in_use.get(target) == owner
        self.profiles[key] = settings
        if connect:
            try:
                self.connect(target, owner)
            except (AuthenticationFailed, CommandFailed):
                if old is not None:
                    self.profiles[key] = old
                    if was_in_use:
                        self.in_use[target] = owner
                raise
        return True

    def checks_private_files(self):
        self.calls.append(("checks_private_files",))
        return self.checked_files

    def connect(self, target, owner):
        self.calls.append(("connect", target, owner))
        assert (target, owner) in self.profiles
        if target in self.away:
            return False
        self.logins.append((target, owner))
        self.refused_again.discard(target)
        error = self.errors.get((target, owner))
        if error is None and getattr(self.profiles[target, owner], "client_cert", None) in self.refused_files:
            error = AuthenticationFailed(interface=target.name, reason="rejected")
        if error is None and self.fail:
            error = AuthenticationFailed(interface=target.name, reason="rejected")
        if error is not None:
            self.in_use.pop(target, None)
            self.failures[target, owner] = error
            raise error
        self.failures.pop((target, owner), None)
        self.in_use[target] = owner
        return True

    def autoconnect(self, target, owner):
        """A login that NetworkManager starts by itself, such as when the cable is plugged in."""
        self.away.discard(target)
        with contextlib.suppress(AuthenticationFailed, AuthenticationTimeout, CommandFailed):
            self.connect(target, owner)

    def disconnect(self, target, owner):
        self.calls.append(("disconnect", target, owner))
        if self.in_use.get(target) == owner:
            del self.in_use[target]

    def can_connect(self, target):
        return target not in self.away | self.busy

    def remove(self, target, owner, back_up=True):
        self.calls.append(("remove", target, owner))
        if (target, owner) in self.profiles:
            self.backed_up.append(self.profiles[target, owner].password) if back_up else None
        if self.in_use.get(target) == owner:
            del self.in_use[target]
        return self.profiles.pop((target, owner), None) is not None

    def status(self, target, owner):
        if (target, owner) not in self.profiles:
            return Status(State.NOT_CONFIGURED)
        if self.in_use.get(target) == owner:
            return Status(State.CONNECTED, refused=target in self.refused_again)
        failure = self.failures.get((target, owner))
        if failure is not None:
            state = State.CONNECTING if self.retries else State.FAILED
            return Status(state, str(failure), refused=isinstance(failure, AuthenticationFailed))
        return Status(State.DISCONNECTED)

    def networks(self):
        return self.around

    def stored_secrets(self, target, owner):
        settings = self.profiles.get((target, owner))
        names = ("password", "private_key_password")
        return {name: getattr(settings, name) for name in names if settings and getattr(settings, name)}

    def stored_login(self, target, owner):
        eap = self.profiles.get((target, owner))
        return Login(eap.person, eap.identity, eap.password or "", eap.client_cert, eap.private_key) if eap else None
