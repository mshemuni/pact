"""A dummy connector and a fake backend, shared by the tests: nothing touches the system."""

from pathlib import Path

from pact.backends import Backend, State, Status
from pact.connectors import Connector, EapSettings, Field, FieldKind, Scope
from pact.errors import AuthenticationFailed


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


class MachineOnly(Dummy):
    name = "machine-only"
    scopes = frozenset({Scope.MACHINE})


class FakeBackend(Backend):
    """Keeps EapSettings in memory. Like the NetworkManager backend, a failed change goes back (Q39)."""

    def __init__(self):
        self.profiles = {}  # (target, owner) -> EapSettings
        self.fail = False
        self.calls = []

    def apply(self, target, owner, settings):
        self.calls.append(("apply", target, owner))
        key = (target, owner)
        old = self.profiles.get(key)
        if old == settings:
            return False
        self.profiles[key] = settings
        if self.fail:
            if old is not None:
                self.profiles[key] = old
            raise AuthenticationFailed(interface=target.name, reason="rejected")
        return True

    def remove(self, target, owner):
        self.calls.append(("remove", target, owner))
        return self.profiles.pop((target, owner), None) is not None

    def status(self, target, owner):
        if (target, owner) not in self.profiles:
            return Status(State.NOT_CONFIGURED)
        return Status(State.CONNECTED if owner.scope is Scope.MACHINE else State.DISCONNECTED)

    def stored_secrets(self, target, owner):
        settings = self.profiles.get((target, owner))
        names = ("password", "private_key_password")
        return {name: getattr(settings, name) for name in names if settings and getattr(settings, name)}
