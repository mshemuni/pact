"""Reading what Group Policy says about 802.1X, and which profile each network would give (todo.md 1.6, #125).

``look_up()`` only reads, with the machine's ticket, and changes nothing on the PC:

1. which policies are meant for this PC (``scope``);
2. for cable and for Wi-Fi, what the strongest one says (``networks``). As on
   Windows, only that one counts: policies aren't merged (MS-GPWL 3.2.5);
3. whether PCs request certificates by themselves (``registry``), and the
   certificates of the CAs that the policies name by their fingerprints;
4. the profiles. Nobody is there to type a password, so they use the computer
   account, a certificate that pardus-connector requests, or the login to the PC.
"""

import dataclasses
import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from pardus_connector import ca_settings
from pardus_connector.backends.utils import TargetKind
from pardus_connector.certificates import load_certificate
from pardus_connector.connectors import Problem
from pardus_connector.connectors.ca import CA_FIELDS
from pardus_connector.connectors.utils import CERTIFICATE_CREDENTIALS, COMPUTER_ACCOUNT, PASSWORD_CREDENTIALS, EapMethod, Scope
from pardus_connector.enrollment.authorities import CaCertificate, Directory, describe, read_configuration, read_directory
from pardus_connector.enrollment.controllers import ask, can_be_read, find_controllers
from pardus_connector.enrollment.kerberos import Account, Runner, read_entries, run_tool
from pardus_connector.errors import CommandFailed
from pardus_connector.group_policy import utils
from pardus_connector.group_policy.files import Fetcher, fetch_files
from pardus_connector.group_policy.networks import NetworkSettings, read_networks
from pardus_connector.group_policy.registry import RegistrySettings, read_registry
from pardus_connector.group_policy.scope import GroupPolicy, read_scope
from pardus_connector.group_policy.utils import Reason
from pardus_connector.i18n import N_

log = logging.getLogger(__name__)

# An administrator's defaults (#128) for a connector, by its name, on a kind of network.
Defaults = Callable[[str, TargetKind], Mapping[str, object]]


@dataclass(frozen=True)
class PlannedProfile:
    """A profile that a policy would give."""

    scope: Scope  # the machine's, or any user's
    connector: str
    settings: Mapping[str, object] = field(default_factory=dict, hash=False)  # without the files that Active Directory has
    certificates: Mapping[str, tuple[CaCertificate, ...]] = field(default_factory=dict, hash=False)  # those files, by setting
    problems: tuple[Problem, ...] = ()  # why it can't be made yet


@dataclass(frozen=True)
class PolicyNetwork:
    """A network that a policy sets up."""

    policy: GroupPolicy
    settings: NetworkSettings
    name: str = ""  # what the policy's settings for this kind of network are called
    profiles: tuple[PlannedProfile, ...] = ()

    @property
    def problems(self) -> tuple[Problem, ...]:
        return self.settings.problems


@dataclass(frozen=True)
class PolicyReport:
    """What the domain's policies say to this PC."""

    controller: str
    computer: str  # where the PC's account is
    site: str | None  # empty without one, None if it isn't known
    networks: tuple[PolicyNetwork, ...] = ()
    policies: tuple[GroupPolicy, ...] = ()  # all that are linked to a place this PC is in, the strongest first
    enrollment: bool | None = None  # whether PCs request certificates by themselves; None if no policy says it
    enrollment_policy: str = ""  # the name of the policy that says it
    problems: tuple[Problem, ...] = ()  # what couldn't be found out


def look_up(
    controller: str = "",
    defaults: Defaults = lambda connector, kind: {},
    run: Runner = run_tool,
    find: Callable[[str], Iterable[str]] = find_controllers,
    is_there: Callable[[str], bool] = can_be_read,
    fetch: Fetcher = fetch_files,
) -> PolicyReport:
    """Ask ``controller``, or else the first domain controller in DNS that can tell. Raises what ``ask()`` does."""
    return ask(controller, lambda host, account, cache: _Reader(host, account, cache, defaults, run, fetch).read(), run, find, is_there)


@dataclass
class _Reader:
    controller: str
    account: Account
    cache: str
    defaults: Defaults
    run: Runner
    fetch: Fetcher
    problems: list[Problem] = field(default_factory=list)

    def read(self) -> PolicyReport:
        domain = ",".join(f"DC={part}" for part in self.account.domain.split("."))
        configuration = read_configuration(self.controller, self.cache, self.run)
        scope = read_scope(self.account, domain, configuration, self.controller, self.cache, self.run)
        if scope.site is None:
            self.problems.append(Problem("site", N_("the domain controller doesn't tell which site this PC is in, so policies for a site are missing here")))

        networks, used = [], set()
        for kind in TargetKind:
            strongest = next((each for each in scope.policies if each.reason is None and kind in each.kinds), None)
            if strongest is not None:
                used.add(strongest.guid)
                networks += self._networks(kind, strongest)
        policies = tuple(
            dataclasses.replace(each, reason=Reason.OVERRIDDEN)
            if each.reason is None and each.kinds and each.guid not in used else each
            for each in scope.policies
        )  # fmt: skip

        registry = self._registry([each for each in policies if each.reason in (None, Reason.OVERRIDDEN)])
        says = next(((each, found) for each, found in registry if found.enrollment is not None), None)
        if says and says[0].filtered:
            message = N_("the policy {policy} says whether PCs request certificates by themselves, but it has a WMI filter, a condition that only Windows can check, so it may not be meant for this PC")
            self.problems.append(Problem("policy", message, {"policy": says[0].name}))
        roots = self._roots(networks, configuration, [root for _, found in registry for root in found.roots])
        directory = None
        if any(each.settings.method is EapMethod.TLS for each in networks):
            directory = read_directory(self.controller, self.cache, self.run)
        return PolicyReport(
            self.controller, scope.computer, scope.site,
            tuple(dataclasses.replace(each, profiles=self._profiles(each, roots, directory)) for each in networks),
            policies, says[1].enrollment if says else None, says[0].name if says else "", tuple(self.problems),
        )  # fmt: skip

    # --- reading ------------------------------------------------------------------------------

    def _entries(self, place: tuple[str, str, str], policy: GroupPolicy) -> list[str]:
        """What a policy has there. Nothing if there is no such place."""
        base, kind, attribute = place
        try:
            entries = read_entries(
                base.format(policy=policy.dn), f"(objectClass={kind})", [attribute], self.controller, self.cache, self.run
            )
        except CommandFailed as error:
            if error.values["status"] == utils.LDAP_NO_SUCH_OBJECT:
                return []
            raise
        # Not Entry.text(), which makes one line of it.
        return [value.decode(errors="replace") for entry in entries for value in entry.values(attribute)[:1]]

    def _networks(self, kind: TargetKind, policy: GroupPolicy) -> list[PolicyNetwork]:
        """The networks of one policy. One without any is given too, with the reason."""

        def nothing(message: str, **values: object) -> list[PolicyNetwork]:
            return [PolicyNetwork(policy, NetworkSettings(kind, problems=(Problem("network", message, values),)))]

        texts = self._entries(utils.WIRED if kind is TargetKind.WIRED else utils.WIRELESS, policy)
        if not texts:
            if kind is TargetKind.WIFI and self._entries(utils.WIRELESS_OLD, policy):
                return nothing(N_("it has only the old form for Windows XP, which pardus-connector doesn't read"))
            return nothing(N_("it has no network"))
        try:
            name, found = read_networks(kind, texts[0])  # Windows takes the first one too
        except ValueError as error:
            log.warning("the Group Policy %r can't be read: %s", policy.name, error)
            return nothing(N_("it can't be read: {reason}"), reason=str(error))
        if not found:
            return nothing(N_("it has no network"))
        if policy.filtered:
            problem = Problem("policy", N_("it has a WMI filter, a condition that only Windows can check, so it may not be meant for this PC"))
            found = [dataclasses.replace(each, problems=(problem, *each.problems)) for each in found]
        return [PolicyNetwork(policy, each, name) for each in found]

    def _registry(self, policies: list[GroupPolicy]) -> list[tuple[GroupPolicy, RegistrySettings]]:
        """What the policies set in the registry, the strongest first. What can't be read is a problem, not the end."""
        wanted = [each for each in policies if each.has_registry and each.path]
        if not wanted:
            return []
        paths = {each.guid: each.path + utils.REGISTRY_FILE for each in wanted}
        try:
            self.run(["kvno", "-c", self.cache, f"cifs/{self.controller}"], {})
            files = self.fetch(self.controller, self.account, paths.values(), self.cache)
        except (CommandFailed, OSError) as error:
            reason = error.values["output"] if isinstance(error, CommandFailed) else str(error)
            message = N_("the files of the policies can't be read, so it isn't known whether PCs request certificates by themselves: {reason}")
            self.problems.append(Problem("files", message, {"reason": reason}))
            return []
        found = []
        for policy in wanted:
            data = files.get(paths[policy.guid])
            if data is None:
                continue
            try:
                found.append((policy, read_registry(data)))
            except ValueError as error:
                message = N_("the file Registry.pol of the policy {policy} can't be read: {reason}")
                self.problems.append(Problem("files", message, {"policy": policy.name, "reason": str(error)}))
        return found

    def _roots(
        self, networks: Iterable[PolicyNetwork], configuration: str, given: Iterable[x509.Certificate]
    ) -> dict[str, x509.Certificate]:  # fmt: skip
        """The certificates to the fingerprints in the policies: from the policies themselves, from Active Directory, or this PC's."""
        wanted = {fingerprint for each in networks for fingerprint in each.settings.roots}
        found: dict[str, x509.Certificate] = {}

        def take(certificates: Iterable[x509.Certificate | None]) -> bool:
            for each in certificates:
                if each is not None and (name := each.fingerprint(hashes.SHA1()).hex().upper()) in wanted:  # noqa: S303
                    found.setdefault(name, each)
            return len(found) == len(wanted)

        def listed() -> Iterable[x509.Certificate | None]:
            entries = read_entries(
                utils.PUBLIC_KEY_SERVICES.format(configuration=configuration), "(cACertificate=*)", ["cACertificate"],
                self.controller, self.cache, self.run,
            )  # fmt: skip
            return [load_certificate(data) for entry in entries for data in entry.values("cACertificate")]

        if take(given):
            return found
        try:
            if take(listed()):
                return found
        except CommandFailed as error:
            log.warning("can't read the CAs of the forest at %s: %s", self.controller, error)
        try:
            take(x509.load_pem_x509_certificates(utils.SYSTEM_CERTIFICATES.read_bytes()))
        except (OSError, *utils.UNREADABLE_ERRORS) as error:
            log.warning("can't read this PC's own certificates of CAs: %s", error)
        return found

    # --- the profiles -------------------------------------------------------------------------

    def _profiles(
        self, network: PolicyNetwork, roots: Mapping[str, x509.Certificate], directory: Directory | None
    ) -> tuple[PlannedProfile, ...]:  # fmt: skip
        settings = network.settings
        if settings.method is None:
            return ()
        common: dict[str, object] = {}
        if settings.server_names:
            common["server_name"] = ";".join(settings.server_names)  # NetworkManager takes such a list
        certificates, problems = {}, []
        for fingerprint in settings.roots:
            if fingerprint not in roots:
                message = N_("no certificate with the SHA-1 fingerprint {fingerprint} was found in the policies, in Active Directory or on this PC. The policy trusts it for the RADIUS server")
                problems.append(Problem("ca_cert", message, {"fingerprint": fingerprint}))
                continue
            described = describe(roots[fingerprint])
            if not described.is_valid:
                problems.append(Problem("ca_cert", N_("the trusted CA {subject} isn't valid today"), {"subject": described.subject}))
            certificates["ca_cert"] = (*certificates.get("ca_cert", ()), described)
        planned = []
        for scope in settings.logins:
            connector, own = _login(settings, scope)
            profile = PlannedProfile(scope, connector, own | common, dict(certificates), tuple(problems))
            if settings.method is EapMethod.TLS and directory is not None:
                profile = self._with_ca(profile, settings.kind, directory)
            planned.append(profile)
        return tuple(planned)

    def _with_ca(self, profile: PlannedProfile, kind: TargetKind, directory: Directory) -> PlannedProfile:
        """With the CA and the template: an administrator's defaults first, and what is missing from Active Directory."""
        names = [each.name for each in CA_FIELDS]
        given = {name: value for name, value in self.defaults(profile.connector, kind).items() if name in names}
        choice = ca_settings.choose(names, given, directory, for_users=profile.scope is Scope.USER)
        settings = {**profile.settings, **given, **{name: value for name, value in choice.settings.items() if name != "issuer"}}
        certificates, problems = dict(profile.certificates), list(profile.problems)
        if "issuer" in choice.settings and choice.authority is not None:
            certificates["issuer"] = choice.authority.certificates
        missing = ca_settings.missing(names, settings | certificates)
        if choice.open:
            message = N_("more than one fits: {options}. The settings file on this PC can name one, in [defaults {connector}]")
            values = {"options": ", ".join(choice.options), "connector": profile.connector}
            problems.append(Problem(choice.open, message, values))
        elif missing:
            message = N_("Active Directory has nothing that fits for: {names}. The settings file on this PC can name it, in [defaults {connector}]")
            values = {"names": ", ".join(missing), "connector": profile.connector}
            problems.append(Problem(missing[0], message, values))
        return dataclasses.replace(profile, settings=settings, certificates=certificates, problems=tuple(problems))


def _login(settings: NetworkSettings, scope: Scope) -> tuple[str, dict[str, object]]:
    """The connector for a login without anybody typing, and the settings that make it that login."""
    if settings.method is EapMethod.TLS:
        if scope is Scope.MACHINE:
            return "enrolled-certificate", {}
        return "domain-login", {"credentials": CERTIFICATE_CREDENTIALS}
    credentials = {Scope.MACHINE: COMPUTER_ACCOUNT, Scope.USER: PASSWORD_CREDENTIALS}[scope]
    own: dict[str, object] = {"credentials": credentials, "method": "peap-mschapv2"}
    if settings.anonymous_identity:
        own["anonymous_identity"] = settings.anonymous_identity
    return "directory-service" if scope is Scope.MACHINE else "domain-login", own
