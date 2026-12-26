"""A client for the front ends' tests, which does what the daemon does without a bus."""

import dataclasses
import os
import pwd
import threading

from fakes import Dummy, FakeBackend, MachineOnly

from pardus_connector.backends import Network, State, Status, Target
from pardus_connector.client import Directory, DnsName, ProfileInfo
from pardus_connector.connectors import Field, FieldKind, Scope
from pardus_connector.connectors.ca import CA_FIELDS
from pardus_connector.daemon import wire
from pardus_connector.errors import AccessDenied, InvalidProfile
from pardus_connector.group_policy.reader import PolicyReport
from pardus_connector.presets import Presets
from pardus_connector.profiles import Profile, Profiles, one_per_field
from pardus_connector.samba_password import SambaCopy, SambaSetting

SECRET = "s3cret-pass"
CABLE, CORP = Target.wired("eno1"), Target.wifi("Corp")
FINE, REFUSED = Status(State.CONNECTED), Status(State.FAILED, "the login was refused", refused=True)
ME = pwd.getpwuid(os.getuid()).pw_name


class Colourful(Dummy):
    """A connector the CLI knows nothing about, with field names that pardus-connector's own options have too."""

    name = "colourful"
    label = "Colourful"
    fields = (
        Field("colour", FieldKind.CHOICE, "Colour", choices=("red", "blue")),
        Field("user", FieldKind.TEXT, "Remote user", required=False),
        Field("private_key_password", FieldKind.TEXT, "PIN", required=False, secret=True),
    )

    def build(self, settings, scope):
        return None


class FromCa(MachineOnly):
    """Like the real connector whose certificate comes from the organization's CA, but it asks no CA."""

    name = "from-ca"
    fields = (*CA_FIELDS, Field("server_name", FieldKind.TEXT, "Server name"))
    from_directory = tuple(field.name for field in CA_FIELDS)

    def validate(self, settings):  # the issuer's certificate can be its content, for the daemon to store
        return [p for p in super().validate(settings) if not (p.field == "issuer" and isinstance(settings.get("issuer"), bytes))]

    def build(self, settings, scope):
        return None


class FakeClient:
    """Does what the daemon does, without a bus. ``own`` tells which profiles are the caller's."""

    def __init__(self, own=lambda profile: profile.user == ME):
        self.backend = FakeBackend()
        self.store = Profiles(self.backend, {c.name: c for c in (Colourful, Dummy, FromCa, MachineOnly)}, lambda *_: True)
        self.own = own
        self.sent = []
        self.calls = []
        self.fail = None  # raised by every method
        self.enrolled = []  # CertificateInfo
        self.renewed = True
        self.renewals = []
        self.cleared = []
        self.dns = DnsName("PC1$", "pc1", "pc1.example.org")
        self.dns_fixes = 0
        self.samba = SambaCopy("PC1$", True, "domain/example.org", (SambaSetting("workgroup", "", "EXAMPLE"),))
        self.samba_fixes = 0
        self.directory = Directory("dc1.example.org")  # what Active Directory has (#124)
        self.asked = []  # the controllers that were asked for it
        self.report = PolicyReport("dc1.example.org", "CN=PC1,DC=example,DC=org", "")  # what Group Policy says (#125)
        self.presets = Presets(lambda: self.store.connectors)  # what an administrator set in SETTINGS_FILE (#128)
        self.seen = [Network(Target.wired("eno1"), True), Network(Target.wifi("Corp"), True, True)]  # the networks (#117)

    def _called(self, what):
        self.calls.append(what)
        if self.fail:
            raise self.fail

    def connectors(self):
        self._called("connectors")
        return [wire.unpack_connector(wire.pack_connector(c)) for c in self.store.connectors.values()]

    def profiles(self):
        self._called("profiles")
        return [
            ProfileInfo(p.name, self.own(p), False, p.target, p.scope, p.user, p.connector, self.store.status(p))
            for p in self.store.all()
        ]

    def networks(self):
        self._called("networks")
        return self.seen

    def status(self, name):
        self._called("status")
        return self.store.status(name)

    def defaults(self, connector, kind):
        self._called("defaults")
        return self.presets.get(self.store.connectors[connector], kind)

    def _locks(self, profile):
        return self.presets.problems(self.store.connectors[profile.connector], profile.target.kind, profile.settings)

    def read(self, name):
        self._called("read")
        return self.store.load(name)

    def check(self, profile):
        self._called("check")
        return one_per_field([*self.store.check(profile), *self._locks(profile)])

    def save(self, profile):
        self._called("save")
        self.sent.append(profile)
        problems = one_per_field([*self.store.check(profile), *self._locks(profile)])
        if problems:
            raise InvalidProfile(problems, name=profile.name)
        return self.store.save(profile)

    def apply(self, name):
        self._called("apply")
        return self.store.apply(name)

    def delete(self, name):
        self._called("delete")
        return self.store.delete(name)

    def connect(self, name):
        self._called("connect")
        profile = self.store.load(name)
        return self.backend.connect(profile.target, profile.owner)

    def certificates(self):
        self._called("certificates")
        return self.enrolled

    def renew(self, only_due=False):
        self._called("renew")
        self.renewals.append(only_due)
        return self.renewed

    def clear_request(self, profile, user=""):
        self._called("clear_request")
        self.cleared.append((profile, user))

    def authorities(self, controller=""):
        self._called("authorities")
        self.asked.append(controller)
        if isinstance(self.directory, Exception):
            raise self.directory
        return self.directory

    def policies(self, controller=""):
        self._called("policies")
        self.asked.append(controller)
        if isinstance(self.report, Exception):
            raise self.report
        return self.report

    def dns_name(self):
        self._called("dns_name")
        return self.dns

    def fix_dns_name(self):
        self._called("fix_dns_name")
        self.dns_fixes += 1
        changed = not self.dns.is_right
        self.dns = dataclasses.replace(self.dns, found=self.dns.expected)
        return changed

    def samba_password(self):
        self._called("samba_password")
        return self.samba

    def fix_samba_password(self):
        self._called("fix_samba_password")
        self.samba_fixes += 1
        return True


# --- for the front ends that fill the screen: the GUI and the TUI ----------------------------------------------


class FrontendClient(FakeClient):
    """Counts passwords: ``asked_for`` has each call that an administrator's password would be needed for."""

    def __init__(self):
        super().__init__()
        self.statuses = {}
        self.asked_for = []
        self.handlers = []
        self.going_on = threading.Event()  # what takes a while waits for it
        self.going_on.set()
        self.store.status = lambda profile: self.statuses.get(getattr(profile, "name", profile), FINE)

    def on_changed(self, handler):
        self.handlers.append(handler)
        return lambda: self.handlers.remove(handler)

    def _needs(self, name, what):
        if not any(info.name == name and info.own for info in FakeClient.profiles(self)):
            self.asked_for.append(what)

    def read(self, name):
        self._needs(name, "read")
        return super().read(name)

    def connect(self, name):
        self.going_on.wait(10)
        return super().connect(name)


class Quiet:
    """The client that never has anybody asked for a password."""

    def __init__(self, client):
        self._client = client
        self.refused = []

    def __getattr__(self, name):
        return getattr(self._client, name)

    def read(self, name):
        if not any(info.name == name and info.own for info in self._client.profiles()):
            self.refused.append(name)
            raise AccessDenied
        return self._client.read(name)


class Asking:
    """The other client. ``calls`` has everything it was used for, as each of these may ask somebody for a password."""

    def __init__(self, client):
        self._client = client
        self.calls = []

    def __getattr__(self, name):
        self.calls.append(name)
        return getattr(self._client, name)


def store(client, name="office", target=CABLE, user=ME, scope=Scope.USER, **settings):
    settings = {"identity": "alice", "password": SECRET, **settings}
    client.store.save(Profile(name=name, target=target, scope=scope, user=user, connector="dummy", settings=settings))
