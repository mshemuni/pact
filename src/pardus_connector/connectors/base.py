"""The auth connector base class and the EAP settings a connector produces (todo.md 2.2).

A connector knows one way to authenticate and turns its settings into
``EapSettings``. It never touches NetworkManager: a backend applies the result.
"""

import importlib.metadata
import logging
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar

from pardus_connector import utils
from pardus_connector.connectors.utils import (
    ENTRY_POINT_GROUP,
    INNER_METHODS,
    SECRET_NAMES,
    Checker,
    EapMethod,
    FieldKind,
    InnerMethod,
    Scope,
)
from pardus_connector.errors import NoLogin, PardusConnectorError
from pardus_connector.i18n import N_, translate
from pardus_connector.passwords import StoredPassword

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Field:
    """One setting a connector declares. The CLI, TUI and GUI build their forms from these (2.3).

    ``label`` and ``help`` are English source texts, marked with ``N_()``.
    Each client translates them into its user's language, in the connector's
    gettext domain (Q41). A ``secret`` field's value is never logged or shown back.

    A ``private`` file field holds a private key, or may, such as a PKCS#12
    file. Its copy stays readable only by root (Q59), so NetworkManager
    versions that check a user's access refuse it in a named user's
    connection (CVE-2025-9615, #83).

    A secret is only kept in the backend's profile, as ``EapSettings`` has it, but for ``Connector.own_password``.
    So it needs the same name as there (``utils.SECRET_NAMES``), and ``build``
    has to pass it on unchanged: the next ``apply`` gets it back from there.
    """

    name: str
    kind: FieldKind
    label: str
    help: str = ""
    required: bool = True
    secret: bool = False
    private: bool = False
    default: object = None
    choices: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", FieldKind(self.kind))
        if (self.kind is FieldKind.CHOICE) != bool(self.choices):
            raise ValueError(f"field {self.name!r}: choices are given if and only if the kind is 'choice'")
        if self.private and self.kind is not FieldKind.FILE:
            raise ValueError(f"field {self.name!r}: only a file can be private")


@dataclass(frozen=True)
class Problem:
    """Something wrong with one setting.

    ``template`` is an English source text marked with ``N_()``, in gettext
    ``domain``. ``values`` fill in its ``{name}`` placeholders and are never
    translated. Neither ever contains the setting's value, which may be a secret.
    Each client shows it in its user's language with ``message(language)`` (Q41).

    With ``locked``, the setting differs from the value that an administrator
    locked it to (#128). A stored profile keeps working with it.
    """

    field: str
    template: str
    values: Mapping[str, object] = field(default_factory=dict, hash=False)
    domain: str = utils.TEXT_DOMAIN
    locked: bool = False

    def message(self, language: str | None = None) -> str:
        """The message in ``language`` (``"en"``, ``"tr"``, …); English when ``None``."""
        return translate(self.template, language, self.domain, self.values)


@dataclass(frozen=True)
class EapSettings:
    """What a backend needs to set up 802.1X, independent of NetworkManager.

    The RADIUS server's certificate is checked against ``ca_cert`` and
    ``server_name``. Leaving them out needs ``check_server=False``: turning the
    check off must be an explicit, visible choice (todo.md 1.5).

    With ``person``, the password is the one that account logged in to the PC
    with (#113), or the certificate is that person's (#116). Then only they may
    use the connection, and no copy of it is ever kept.

    Secrets are left out of ``repr``, so they can't leak into logs.
    """

    method: EapMethod
    identity: str
    inner_method: InnerMethod | None = None
    anonymous_identity: str | None = None
    password: str | None = field(default=None, repr=False)
    client_cert: Path | None = None
    private_key: Path | None = None
    private_key_password: str | None = field(default=None, repr=False)
    ca_cert: Path | None = None
    server_name: str | None = None
    check_server: bool = True
    person: str | None = None

    def __post_init__(self) -> None:
        # Accept plain strings, as connectors read them from settings.
        object.__setattr__(self, "method", EapMethod(self.method))
        if self.inner_method is not None:
            object.__setattr__(self, "inner_method", InnerMethod(self.inner_method))
        for name in ("client_cert", "private_key", "ca_cert"):
            value = getattr(self, name)
            if isinstance(value, str):
                object.__setattr__(self, name, Path(value))

        if not self.identity:
            raise ValueError("an identity is required")
        if self.method is EapMethod.TLS:
            if self.client_cert is None or self.private_key is None:
                raise ValueError("TLS needs a client certificate and a private key")
            if self.inner_method is not None or self.password is not None:
                raise ValueError("TLS takes no inner method and no password")
        else:
            if self.inner_method not in INNER_METHODS[self.method]:
                allowed = ", ".join(sorted(INNER_METHODS[self.method]))
                raise ValueError(f"{self.method.upper()} needs one of these inner methods: {allowed}")
            if not self.password:
                raise ValueError(f"{self.method.upper()} needs a password")
        if self.check_server and (self.ca_cert is None or not self.server_name):
            raise ValueError(
                "checking the RADIUS server needs a CA certificate and a server name; "
                "set check_server=False to turn the check off"
            )


@dataclass(frozen=True)
class Login:
    """Somebody's login to the PC, for a connector that logs in to the network with it (#113).

    It has their password, or the certificate that pardus-connector requested for them (#116).
    """

    person: str  # the account, as the system names it
    name: str  # the name they logged in with; with a certificate, their principal name
    password: str = field(default="", repr=False)
    client_cert: Path | None = None
    private_key: Path | None = None


class Connector(ABC):
    """Base class of every auth connector (todo.md 1.3, 2.2).

    A subclass sets ``name``, ``label``, ``scopes`` and ``fields``, and
    implements ``build``. It may extend ``validate`` with its own checks by
    calling ``super().validate(settings)`` first, and reports its own
    problems with ``self.problem()``.

    Its texts (``label``, field labels and help, problem templates) are
    English, marked with ``N_()``. A connector from another package sets
    ``domain`` to its own gettext domain and ships its own translations (Q41).

    To be found, a connector is listed in the ``pardus_connector.connectors`` entry-point
    group, under its ``name``.
    """

    name: ClassVar[str]  # stable id, e.g. "user-password"
    label: ClassVar[str]  # shown in the front ends; English, marked with N_()
    scopes: ClassVar[frozenset[Scope]]
    fields: ClassVar[tuple[Field, ...]] = ()
    # What a user can do when the network refuses their profile, such as give a new password (#81). English,
    # marked with N_(), with {profile} for the profile's name. Empty when there is nothing to tell.
    after_refusal: ClassVar[str] = ""
    # Whether it logs in to the network with a person's login to the PC (#113). Then ``build`` gives nothing, and
    # ``build_from_login`` is called when somebody logs in. Their connection exists only until they log out.
    from_login: ClassVar[bool] = False
    # The fields that a front end can fill in with what Active Directory lists about its CAs (#124), of ``controller``,
    # ``ca_host``, ``ca_name``, ``template`` and ``issuer``.
    from_directory: ClassVar[tuple[str, ...]] = ()
    domain: ClassVar[str] = utils.TEXT_DOMAIN  # gettext domain of the texts above

    def __init__(self) -> None:
        cls = type(self)
        for attribute in ("name", "label", "scopes"):
            if not getattr(cls, attribute, None):
                raise TypeError(f"{cls.__name__} must set {attribute!r}")
        names = [f.name for f in cls.fields]
        if len(names) != len(set(names)):
            raise TypeError(f"{cls.__name__} declares a field name twice")
        for f in cls.fields:
            if f.secret and f.name not in SECRET_NAMES:
                raise TypeError(f"{cls.__name__} can't call a secret {f.name!r}: only {', '.join(SECRET_NAMES)} can be stored")
        if cls.from_login and set(cls.scopes) != {Scope.USER}:
            raise TypeError(f"{cls.__name__} uses a person's login, so its only scope is 'user'")

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        """Return every problem found, at most one per field (Q37). An empty list means valid."""
        problems = []
        declared = {f.name for f in self.fields}
        for key in settings:
            if key not in declared:
                problems.append(Problem(key, N_("unknown setting")))
        for f in self.fields:
            problem = self._check_field(f, settings.get(f.name))
            if problem:
                problems.append(problem)
        return problems

    def problem(self, field_name: str, template: str, **values: object) -> Problem:
        """A problem with one of this connector's settings, in this connector's gettext domain."""
        return Problem(field_name, template, values, type(self).domain)

    def with_defaults(self, settings: Mapping[str, object]) -> dict[str, object]:
        """Every declared field's value, with its ``default`` where the value is missing or blank.

        Settings that aren't declared are left out. For ``build``, which gets
        only settings that ``validate`` accepted.
        """
        return {f.name: f.default if self.is_missing(settings.get(f.name)) else settings[f.name] for f in self.fields}

    @staticmethod
    def is_missing(value: object) -> bool:
        """``True`` for a value that counts as not given: ``None``, or blank text."""
        return value is None or (Checker.is_text(value) and not value.strip())

    @staticmethod
    def _check_field(f: Field, value: object) -> Problem | None:
        """The base checks, whose texts are pardus-connector's own."""
        if Connector.is_missing(value):
            return Problem(f.name, N_("required")) if f.required else None
        if f.kind is FieldKind.TEXT and not Checker.is_text(value):
            return Problem(f.name, N_("must be text"))
        if f.secret and Checker.is_text(value) and not Checker.is_secret(value):
            return Problem(f.name, N_("can't hold control characters, or start or end with a space"))
        if f.kind is FieldKind.NUMBER and not Checker.is_number(value):
            return Problem(f.name, N_("must be a number"))
        if f.kind is FieldKind.BOOLEAN and not Checker.is_boolean(value):
            return Problem(f.name, N_("must be yes or no"))
        if f.kind is FieldKind.CHOICE and value not in f.choices:
            return Problem(f.name, N_("must be one of: {choices}"), {"choices": ", ".join(f.choices)})
        if f.kind is FieldKind.FILE and not Checker.is_file(value):
            return Problem(f.name, N_("must be an existing file"))
        return None

    def scope_problems(self, settings: Mapping[str, object], scope: Scope) -> list[Problem]:
        """The problems that ``validate`` can't see, because they depend on whom the profile is for.

        Called with ``validate``, also by a check that changes nothing, so it
        only looks. Most connectors have none.
        """
        return []

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        """What stops a profile from being saved, although a stored one with these settings is still applied.

        For settings that turned out not to work, or only on some networks:
        refusing them in ``validate`` could take a PC off the network. Called
        after ``validate``. Most connectors have none.
        """
        return []

    def has_given_secrets(self, settings: Mapping[str, object]) -> bool:
        """Whether the secrets stored for a profile with these settings are ones that a person gave.

        If not, such as with a password the connector gets itself, they are
        never used again for changed settings.
        """
        return True

    def own_password(self, settings: Mapping[str, object]) -> StoredPassword | None:
        """Where ``password`` is kept, for a connector whose connections don't use it (Q98). It gets no other secret back.

        ``None`` for all others: the backend's profile has their secrets.
        """
        return None

    def private_settings(self, settings: Mapping[str, object]) -> list[str]:
        """The settings that make a connection use a private key, which only root can read (Q59).

        NetworkManager versions that check a user's access refuse that in a
        connection for one person (#83).
        """
        return [f.name for f in self.fields if f.private and not self.is_missing(settings.get(f.name))]

    def uses_password(self, settings: Mapping[str, object]) -> bool:
        """Whether a connector with ``from_login`` takes the password of a login to the PC. Otherwise it never gets one."""
        return True

    def waiting_for_login(self, settings: Mapping[str, object]) -> type[PardusConnectorError]:
        """Why a profile with ``from_login`` has no connection yet, as the error that says so."""
        return NoLogin

    def prepare(self, settings: Mapping[str, object]) -> None:
        """Get what ``build`` needs and the settings don't hold, such as a certificate from a CA.

        It is called right before ``build``, whenever a profile is applied. It
        may take minutes, and raises a ``PardusConnectorError`` if it fails. Most connectors
        need nothing.
        """

    @abstractmethod
    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings | None:
        """Return the EAP settings to apply, or ``None`` for no 802.1X ("No authentication" mode).

        Called only with settings that ``validate`` accepted and a scope in ``scopes``.
        """

    def build_from_login(self, settings: Mapping[str, object], login: Login) -> EapSettings | None:
        """Return the EAP settings for somebody who logged in to the PC. Only for a connector with ``from_login``.

        ``None`` if these settings don't use such a login, for example after they were changed.
        """
        raise NotImplementedError(f"{type(self).__name__} doesn't use the login to the PC")


def discover() -> dict[str, type[Connector]]:
    """Find every connector listed in the ``pardus_connector.connectors`` entry-point group.

    A connector that can't be loaded or created, or isn't a ``Connector``, is
    logged and skipped, so one broken third-party package can't stop pardus-connector.
    """
    found: dict[str, type[Connector]] = {}
    for entry_point in importlib.metadata.entry_points(group=ENTRY_POINT_GROUP):
        try:
            cls = entry_point.load()
        except Exception:
            log.exception("skipping connector %r: it could not be loaded", entry_point.name)
            continue
        if not (isinstance(cls, type) and issubclass(cls, Connector)):
            log.error("skipping connector %r: it is not a Connector", entry_point.name)
            continue
        if getattr(cls, "name", None) != entry_point.name:
            log.error("skipping connector %r: its name is %r", entry_point.name, getattr(cls, "name", None))
            continue
        if entry_point.name in found:
            log.error("skipping connector %r: the name is already taken", entry_point.name)
            continue
        try:
            cls()
        except Exception:
            log.exception("skipping connector %r: it is incomplete", entry_point.name)
            continue
        found[entry_point.name] = cls
    return found
