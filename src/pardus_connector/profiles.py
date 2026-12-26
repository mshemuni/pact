"""Profiles: which connector and settings a network uses, and for whom (todo.md 2.6).

A profile ties one target (a wired interface or a Wi-Fi network) to one
connector and its settings, for the machine or for users (Q46): one named
local account, or any user. A target has at most one machine profile, one
profile per named user and one any-user profile. Each gets its own profile in
the backend (Q45).

Each profile is one root-only INI file in ``utils.PROFILE_DIR`` (Q43), named
after the profile, e.g. ``/etc/pardus-connector/profiles/office.ini``::

    [profile]
    wired = eno1
    scope = machine
    connector = certificate

    [settings]
    identity = host/pc1.example.org
    client_cert = /var/lib/pardus-connector/files/office/client_cert-0123456789abcdef.pem
    check_server = yes

A Wi-Fi profile has ``wifi = <SSID>`` instead of ``wired``. A user profile has
``scope = user`` and ``user = <account>``; without ``user`` it is for any user.

- **Secrets (Q44)** are never written to these files. They go only into the
  backend's profile. A later ``apply`` without them, such as the daily run,
  gets them back from there with ``Backend.stored_secrets``. A connector's
  secret field gets back the stored secret of the same ``EapSettings`` field
  (``password``, ``private_key_password``). A password that no connection
  uses, such as for an EST server, is kept by pardus-connector itself instead
  (Q98, ``Connector.own_password``, ``pardus_connector.passwords``).
- **Files (Q42)** a profile refers to are copied into a root-only directory,
  ``utils.FILES_DIR/<profile>/``, and the backend uses the copies, so nobody can
  swap or delete them behind pardus-connector's back. A copy is named after its content's
  hash, so applying the same file again changes nothing. ``save`` writes the
  copies' paths into the profile, so the original files may then go.
- Every changed or deleted file is backed up first (1.10).
- **Logins to the PC (#113, #116):** a connector with ``from_login`` has no
  settings to connect with until somebody logs in. ``apply`` with their
  ``Login``, which has their password or their certificate, makes the backend's
  profile, and ``forget_login`` deletes it when they log out. It is never backed up.
  Its file is marked, for the PAM hook, and for when the connector's package is gone.
"""

import configparser
import dataclasses
import hashlib
import io
import logging
import os
import pwd
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pardus_connector import ini, utils
from pardus_connector.backends import Backend, Network, Owner, Status, Target
from pardus_connector.backends import utils as backends_utils
from pardus_connector.backends.utils import State, TargetKind
from pardus_connector.backup import backup
from pardus_connector.connectors import Connector, EapSettings, Login, Problem, discover
from pardus_connector.connectors.utils import FieldKind, Scope
from pardus_connector.errors import CommandFailed, InvalidProfile, NoLogin, PardusConnectorError, ProfileNotFound
from pardus_connector.files import share, write_file
from pardus_connector.i18n import N_
from pardus_connector.passwords import delete_unused
from pardus_connector.utils import Checker, Fixer

log = logging.getLogger(__name__)

# Builds a profile's EAP settings from its connector and settings, in place of the connector's own build().
Build = Callable[[Connector, Mapping[str, object]], EapSettings | None]


@dataclass(frozen=True, kw_only=True)
class Profile:
    """One profile. ``settings`` are the connector's settings, by field name.

    ``user`` is for user profiles only: a local account, or ``None`` for any
    user. ``settings`` may hold secrets, so it is left out of ``repr``.
    """

    name: str
    target: Target
    scope: Scope
    connector: str
    settings: Mapping[str, object] = field(default_factory=dict, repr=False, hash=False)
    user: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "scope", Scope(self.scope))
        object.__setattr__(self, "settings", dict(self.settings))

    @property
    def owner(self) -> Owner:
        """Who the profile is for. Raises ``ValueError`` if ``scope`` and ``user`` don't go together."""
        return Owner(self.scope, self.user)


class Profiles:
    """pardus-connector's profiles: stored in ``utils.PROFILE_DIR``, applied through ``backend``.

    ``connectors`` maps connector names to classes; by default the installed
    ones (``discover()``). ``connects`` tells whether applying a profile also
    connects with it now. The daemon knows who is at the screen (#41); by
    default, only machine profiles do. The directories are read from ``utils``
    on each call.
    """

    def __init__(
        self,
        backend: Backend,
        connectors: Mapping[str, type[Connector]] | None = None,
        connects: Callable[[Target, Owner], bool] = lambda target, owner: owner.scope is Scope.MACHINE,
    ) -> None:
        self.connects = connects
        self._backend = backend
        self._connectors = dict(connectors) if connectors is not None else None

    @property
    def connectors(self) -> dict[str, type[Connector]]:
        if self._connectors is None:
            self._connectors = discover()
        return self._connectors

    # --- reading ---------------------------------------------------------------

    def names(self) -> list[str]:
        """The names of every stored profile, sorted."""
        directory = Path(utils.PROFILE_DIR)
        if not directory.is_dir():
            return []
        names = []
        for path in directory.iterdir():
            if not path.name.endswith(utils.PROFILE_SUFFIX):
                continue
            name = path.name.removesuffix(utils.PROFILE_SUFFIX)
            if Checker.is_profile_name(name):
                names.append(name)
            else:
                log.warning("ignoring %s: not a valid profile name", path)
        return sorted(names)

    def load(self, name: str) -> Profile:
        """The stored profile ``name``, without secrets.

        Raises ``ProfileNotFound``, or ``InvalidProfile`` listing every problem
        with the file.
        """
        profile, problems = self._parse(name)
        if problems:
            raise InvalidProfile(problems, name=name)
        assert profile is not None
        return profile

    def all(self) -> list[Profile]:
        """Every stored profile that can be read. Those that can't are logged and skipped."""
        profiles = []
        for name in self.names():
            try:
                profiles.append(self.load(name))
            except InvalidProfile as error:
                log.error("skipping %s", error)
            except ProfileNotFound:
                pass  # deleted meanwhile
        return profiles

    def inspect(self, name: str) -> tuple[Profile | None, list[Problem]]:
        """The stored profile ``name`` and the problems with its file, for a profile that ``load`` may refuse.

        The profile is ``None`` when the file doesn't say which network or whom
        it is for. Raises ``ProfileNotFound``.
        """
        return self._parse(name)

    # --- changing ----------------------------------------------------------------

    def check(self, profile: Profile) -> list[Problem]:
        """Every problem that would stop ``profile`` being saved or applied, at most one per setting (Q37).

        Secrets missing from ``profile.settings`` count as given when the
        backend has them stored. The connector's ``save_problems`` don't stop
        a stored profile from being applied.
        """
        connector, settings, problems = self._prepare(profile)
        if connector is not None:
            found = [*self._found(profile, connector, settings), *connector.save_problems(settings)]
            problems = one_per_field([*problems, *found])
        return problems

    def save(self, profile: Profile) -> bool:
        """Check ``profile``, store it and apply it. Return whether anything changed.

        Its secrets go only to the backend (Q44) and its files are copied
        (Q42). If the backend fails on a profile it already had, it puts the
        previous settings back (Q39), and so does this: the old file and
        copies stay. A new profile is kept, as the backend keeps its new
        profile. The same goes for a connector that can't get what it needs,
        such as a certificate that someone has to approve first. When the profile is now for another network or owner, its
        backend profile for the old one is removed once the new one works, and
        kept if it doesn't.
        Raises ``InvalidProfile``, or the connector's or the backend's errors.
        """
        return self._apply(profile, write=True)

    def apply(
        self, profile: Profile | str, build: Build | None = None, connect: bool = True, login: Login | None = None
    ) -> bool:
        """Apply a profile, or the stored profile of that name, through the backend. Return whether anything changed.

        Copies its files (Q42), gets missing secrets back from the backend
        (Q44), checks it, builds its EAP settings, and calls
        ``Backend.apply()``, or ``Backend.remove()`` when the connector builds
        none (no authentication). ``build`` builds them instead of the
        connector, for example with an older certificate (#73); then the
        connector doesn't ``prepare`` anything. With ``connect=False`` a
        connection in use stays as it is, and the settings count from its next
        login on (#108). ``login`` is for a connector that uses the login to the
        PC; without it, the one that is stored counts. Raises ``ProfileNotFound``,
        ``InvalidProfile``, or the connector's or the backend's errors.
        """
        if isinstance(profile, str):
            profile = self.load(profile)
        return self._apply(profile, write=False, build=build, connect=connect, login=login)

    def uses_login(self, profile: Profile) -> bool:
        """Whether the profile logs in to the network with a person's login to the PC (#113).

        If the package with its connector was removed, the stored profile's
        file still tells. The password in its connection has to go at the
        logout all the same (#122).
        """
        cls = self.connectors.get(profile.connector)
        return cls.from_login if cls is not None else self._is_marked(profile.name)

    def uses_password(self, profile: Profile) -> bool:
        """Whether that takes the password they logged in with."""
        cls = self.connectors.get(profile.connector)
        return cls is not None and cls.from_login and cls().uses_password(profile.settings)

    def stored_login(self, profile: Profile) -> Login | None:
        """The login to the PC that the profile is used with now, or ``None``."""
        return self._backend.stored_login(profile.target, profile.owner) if self.uses_login(profile) else None

    def forget_login(self, profile: Profile) -> bool:
        """Delete the backend profile made from somebody's login to the PC, and so their password (Q86). Return whether there was one."""
        removed = self._backend.remove(profile.target, profile.owner, back_up=False)
        self._share_stored(profile.name)
        return removed

    def networks(self) -> list[Network]:
        """The networks to choose from for a profile (#117)."""
        return self._backend.networks()

    def checks_private_files(self) -> bool | None:
        """Whether the backend refuses a private key only root can read in a connection for one person (#83).

        ``None`` when it can't be told.
        """
        return self._backend.checks_private_files()

    def delete(self, name: str) -> bool:
        """Delete a stored profile, its backend profile and its copied files. Return whether it existed.

        A profile whose file is broken is deleted too. Its backend profile is
        left alone, though, if the file doesn't say which one it is.
        """
        path = self._path(name)
        if path is None or not (path.exists() or path.is_symlink()):
            return False
        profile, problems = self._parse(name)
        if profile is not None:
            self._backend.remove(profile.target, profile.owner, back_up=not self.uses_login(profile))
        else:
            log.warning("profile %s can't be read, so its backend profile, if any, is left alone", name)
        backup(path)
        path.unlink()
        self._prune(name, set())
        self.forget_passwords()
        log.info("deleted profile %s", name)
        return True

    # --- status ----------------------------------------------------------------------

    def status(self, profile: Profile | str) -> Status:
        """The state of a profile's backend profile. One that waits for a login to the PC says so."""
        if isinstance(profile, str):
            profile = self.load(profile)
        status = self._backend.status(profile.target, profile.owner)
        if status.state is State.NOT_CONFIGURED and profile.connector in self.connectors and self.uses_login(profile):
            return Status(State.DISCONNECTED, self.waiting_for_login(profile).template)
        return status

    def waiting_for_login(self, profile: Profile) -> type[PardusConnectorError]:
        """Why a profile that uses a login to the PC has no connection yet, as the error that says so."""
        cls = self.connectors.get(profile.connector)
        return cls().waiting_for_login(profile.settings) if cls is not None else NoLogin

    def active(self, target: Target) -> Profile | None:
        """The stored profile in use on ``target`` (connected or connecting), if any."""
        for profile in self.all():
            if profile.target == target and self._backend.status(target, profile.owner).state in backends_utils.IN_USE:
                return profile
        return None

    # --- applying ----------------------------------------------------------------------

    def _apply(
        self, profile: Profile, write: bool, build: Build | None = None, connect: bool = True, login: Login | None = None
    ) -> bool:
        connector, settings, problems = self._prepare(profile)
        if connector is None or problems:
            # Nothing is copied for a profile that is wrong as a whole, e.g. with a bad name.
            if connector is not None:
                problems = one_per_field([*problems, *connector.validate(settings)])
            raise InvalidProfile(problems, name=profile.name)

        settings, created, used, problems = self._copy_files(profile.name, connector, settings)
        problems = one_per_field([*problems, *self._found(profile, connector, settings)])
        if problems:
            _delete(created)
            raise InvalidProfile(problems, name=profile.name)

        target, owner = profile.target, profile.owner
        was_from_login = self._was_from_login(profile)
        if was_from_login:
            if connector.from_login:
                login = login or self._backend.stored_login(target, owner)
            else:  # the password of a login to the PC is used for nothing else, and not backed up
                self._backend.remove(target, owner, back_up=False)
        existed = self._backend.status(target, owner).state is not State.NOT_CONFIGURED
        self._share(profile, connector, settings, login)  # before the backend uses the copies
        path = self._path(profile.name)
        assert path is not None
        moved_from, old_text, wrote = None, None, False
        if write:
            if path.exists():
                old, _ = self._parse(profile.name)
                if old is not None and (old.target, old.owner) != (target, owner):
                    moved_from = old
            text = self._render(dataclasses.replace(profile, settings=settings), connector)
            old_text = _read_text(path)
            if text != old_text:
                if old_text is not None:
                    backup(path)
                write_file(path, text.encode())
                wrote = True
                log.info("saved profile %s", profile.name)
        changed = wrote or bool(created)
        own, password = connector.own_password(settings), profile.settings.get("password")
        if write and own is not None and not Connector.is_missing(password):
            # Before it is needed. It stays even if the rest fails: whoever entered it means it to be used from now on.
            changed |= own.write(str(password))

        try:
            if login is not None and connector.from_login:
                eap = connector.build_from_login(settings, login)
                if eap is not None:  # whatever the connector says: only they may use it, and no copy of it is kept
                    eap = dataclasses.replace(eap, person=login.person)
            elif build is None:
                connector.prepare(settings)
                eap = connector.build(settings, profile.scope)
            else:
                eap = build(connector, settings)
            if eap is None:
                changed |= self._backend.remove(target, owner, back_up=not was_from_login)
                self._share(profile, connector, settings)  # nobody is logged in with it any more
            else:
                changed |= self._backend.apply(target, owner, eap, connect=connect and self.connects(target, owner))
        except PardusConnectorError:
            if moved_from is not None and not existed:
                self._undo_move(target, owner)
            if existed or moved_from is not None:  # the backend is back at the previous settings (Q39)
                if wrote:
                    if old_text is None:
                        path.unlink(missing_ok=True)
                    else:
                        write_file(path, old_text.encode())
                    log.info("put the previous file of profile %s back", profile.name)
                _delete(created)
                self.forget_passwords()
                self._share_stored(profile.name)  # and so is who may read the copies
            else:
                self._prune(profile.name, used)
                if write:
                    self.forget_passwords()
            raise
        self._prune(profile.name, used)
        if write:
            self.forget_passwords()
        if moved_from is not None:
            log.info("profile %s was for %s and %s before", profile.name, moved_from.target, moved_from.owner)
            changed |= self._backend.remove(moved_from.target, moved_from.owner, back_up=not self.uses_login(moved_from))
        if changed:
            log.info("applied profile %s", profile.name)
        else:
            log.debug("profile %s is up to date", profile.name)
        return changed

    def _was_from_login(self, profile: Profile) -> bool:
        """Whether the backend's profile, if there is one, has the password of a login to the PC."""
        try:
            stored, _ = self._parse(profile.name)
        except ProfileNotFound:
            return False
        return stored is not None and (stored.target, stored.owner) == (profile.target, profile.owner) and self.uses_login(stored)

    def _is_marked(self, name: str) -> bool:
        """Whether a stored profile's file says that it uses a login to the PC. Its connector does, if it is installed."""
        path = self._path(name)
        parser = ini.new_parser()
        try:
            parser.read_string(ini.read_safely(path) if path is not None else "")
        except (ini.UnsafeFile, OSError, UnicodeDecodeError, configparser.Error):
            return False
        return parser.get(utils.PROFILE_SECTION, utils.LOGIN_KEY, fallback="").strip() == "yes"

    def _undo_move(self, target: Target, owner: Owner) -> None:
        """Remove the backend profile that a moved profile just got and that doesn't work. Never raises."""
        try:
            self._backend.remove(target, owner)
        except PardusConnectorError as error:
            log.error("could not remove the profile for %s and %s again: %s", target, owner, error)

    def _prepare(self, profile: Profile) -> tuple[Connector | None, dict[str, object], list[Problem]]:
        """The profile's connector, its settings with stored secrets filled in, and the problems with the profile as a whole."""
        problems = []
        if not Checker.is_profile_name(profile.name):
            problems.append(
                Problem(
                    "name",
                    N_("must be 1 to {max} letters, digits, '.', '_' or '-', starting with a letter or digit"),
                    {"max": utils.PROFILE_NAME_MAX},
                )
            )
        cls = self.connectors.get(profile.connector)
        if cls is None:
            problems.append(Problem("connector", N_("no connector named {connector} is installed"), {"connector": profile.connector}))  # fmt: skip
        elif profile.scope not in cls.scopes:
            problems.append(Problem("scope", N_("not supported by this connector")))
        owner = None
        if profile.user is not None and profile.scope is Scope.MACHINE:
            problems.append(Problem("user", N_("only a user profile has a user")))
        elif profile.user is not None and not Checker.is_user_name(profile.user):
            problems.append(Problem("user", N_("not a valid user name")))
        else:
            owner = profile.owner
            problem = self._conflict(profile, owner)
            if problem:
                problems.append(problem)

        settings = dict(profile.settings)
        if cls is None:
            return None, settings, problems
        connector = cls()
        missing = [f.name for f in connector.fields if f.secret and Connector.is_missing(settings.get(f.name))]
        own = connector.own_password(settings)
        if own is not None:
            password = own.read() if "password" in missing else None
            settings |= {"password": password} if password is not None else {}
        elif missing and owner is not None and self._has_given_secrets(profile, owner):
            stored = self._backend.stored_secrets(profile.target, owner)
            settings |= {name: stored[name] for name in missing if stored.get(name)}
        return connector, settings, problems

    def forget_passwords(self) -> None:
        """Delete the passwords kept by pardus-connector itself that no stored profile uses any more (Q98).

        None is deleted while it can't be told what a profile uses: its file
        is damaged, or its connector's package isn't installed at the moment.
        """
        used = set()
        for name in self.names():
            try:
                profile, _ = self._parse(name)
            except ProfileNotFound:
                continue
            cls = self.connectors.get(profile.connector) if profile is not None else None
            if profile is None or cls is None:
                log.debug("it can't be told whether profile %s uses a stored password, so none is deleted", name)
                return
            own = cls().own_password(profile.settings)
            if own is not None:
                used.add(own.id)
        delete_unused(used)

    def _has_given_secrets(self, profile: Profile, owner: Owner) -> bool:
        """Whether the secrets the backend has stored were given by a person, and not found by the connector itself."""
        try:
            stored, _ = self._parse(profile.name)
        except ProfileNotFound:
            return True
        if stored is None or (stored.target, stored.owner) != (profile.target, owner):
            return True
        if self.uses_login(stored):
            return False
        cls = self.connectors.get(stored.connector)
        return cls is None or cls().has_given_secrets(stored.settings)

    def _found(self, profile: Profile, connector: Connector, settings: Mapping[str, object]) -> list[Problem]:
        """Every problem with the connector's settings for this profile."""
        return [
            *connector.validate(settings),
            *connector.scope_problems(settings, profile.scope),
            *self._unreadable(profile, connector, settings),
        ]

    def _unreadable(self, profile: Profile, connector: Connector, settings: Mapping[str, object]) -> list[Problem]:
        """A problem for each private key of a named user's profile, where the backend needs the user to read it (#83).

        Copies of private keys stay readable only by root (Q59). Machine and
        any-user profiles aren't limited to a user, so they aren't checked,
        except for one that is limited to whoever logs in to the PC (#116).
        When the backend can't tell, the profile is let through, so an
        unclear answer never blocks a profile that would work.
        """
        if profile.scope is not Scope.USER or (profile.user is None and not connector.from_login):
            return []
        fields = connector.private_settings(settings)
        if not fields:
            return []
        checked = self._backend.checks_private_files()
        if checked is None:
            log.warning("profile %s: it isn't known whether NetworkManager lets %s's connection use a private key only root can read", profile.name, profile.user or "a person")  # fmt: skip
        if not checked:
            return []
        message = N_("NetworkManager here doesn't let a user's connection use a private key only root can read; use a username and password profile instead")  # fmt: skip
        return [Problem(name, message) for name in fields]

    def _conflict(self, profile: Profile, owner: Owner) -> Problem | None:
        """A problem if another stored profile already covers the same target and owner (Q46)."""
        for name in self.names():
            if name == profile.name:
                continue
            other, _ = self._parse(name)
            if other is None or other.target != profile.target or other.owner != owner:
                continue
            if owner.scope is Scope.MACHINE:
                return Problem("target", N_("this network already has a machine profile: {other}"), {"other": name})
            if owner.user is None:
                return Problem("target", N_("this network already has a profile for any user: {other}"), {"other": name})
            return Problem(
                "target", N_("this network already has a profile for user {user}: {other}"), {"user": owner.user, "other": name}
            )  # fmt: skip
        return None

    # --- copied files (Q42) -----------------------------------------------------------------

    def _copy_files(
        self, name: str, connector: Connector, settings: Mapping[str, object]
    ) -> tuple[dict[str, object], list[Path], set[Path], list[Problem]]:
        """Copy the files the settings refer to.

        Return the settings pointing at the copies, the copies made now, every
        copy in use, and the files that couldn't be read. A file that doesn't
        exist is left as it is, for ``validate`` to report.
        """
        directory = Path(utils.FILES_DIR) / name
        result, created, used, problems = dict(settings), [], set(), []
        for f in connector.fields:
            value = settings.get(f.name)
            if f.kind is not FieldKind.FILE or Connector.is_missing(value) or not Checker.is_file(value):
                continue
            source = Path(value)  # type: ignore[arg-type]
            try:
                data = source.read_bytes()
            except OSError:
                problems.append(Problem(f.name, N_("must be a readable file")))
                continue
            copy = directory / f"{f.name}-{hashlib.sha256(data).hexdigest()[:16]}{Fixer.to_suffix(source)}"
            if not copy.exists():
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                write_file(copy, data)
                created.append(copy)
                log.info("copied %s for profile %s to %s", source, name, copy)
            used.add(copy)
            result[f.name] = str(copy)
        return result, created, used, problems

    def _share(
        self, profile: Profile, connector: Connector, settings: Mapping[str, object], login: Login | None = None
    ) -> None:
        """Let a named user read the public certificates among their profile's copies, and nobody else (#90).

        Its private keys stay readable only by root (Q59), and so does every
        copy of a machine or any-user profile. Copies of a profile that is
        now someone else's become theirs. Those of an any-user profile are
        for the person whose ``login`` it has, who alone may use it then (Q88).
        """
        uid = self._reader(profile, login)
        public = set()
        if uid is not None:
            for f in connector.fields:
                value = settings.get(f.name)
                if f.kind is FieldKind.FILE and not f.private and not Connector.is_missing(value):
                    public.add(Path(value))  # type: ignore[arg-type]
        _share_copies(profile.name, uid, public)

    def _share_stored(self, name: str) -> None:
        """``_share`` for the stored profile, such as when its previous file was put back."""
        profile, _ = self._parse(name)
        cls = self.connectors.get(profile.connector) if profile is not None else None
        if profile is None or cls is None:
            _share_copies(name, None, set())  # nobody can be told
        else:
            self._share(profile, cls(), profile.settings, self.stored_login(profile))

    @staticmethod
    def _reader(profile: Profile, login: Login | None) -> int | None:
        """The user ID of the account that may read the profile's public certificates, or ``None``."""
        user = profile.user or (login.person if login is not None else None)
        if profile.scope is not Scope.USER or user is None:
            return None
        try:
            return pwd.getpwnam(user).pw_uid
        except (KeyError, ValueError):
            log.warning("profile %s: the system doesn't know user %s, so its copies stay readable only by root until the next apply", profile.name, user)  # fmt: skip
            return None

    def _prune(self, name: str, keep: set[Path]) -> None:
        """Delete the profile's copies that aren't in ``keep``, after a backup."""
        directory = Path(utils.FILES_DIR) / name
        if not directory.is_dir():
            return
        old = [path for path in directory.iterdir() if path not in keep]
        if old:
            backup(*old)
            _delete(old)
        if not keep:
            try:
                directory.rmdir()
            except OSError:
                log.warning("could not remove %s", directory)

    # --- the INI file (Q43) ------------------------------------------------------------------

    @staticmethod
    def _path(name: str) -> Path | None:
        if not Checker.is_profile_name(name):
            return None
        return Path(utils.PROFILE_DIR) / f"{name}{utils.PROFILE_SUFFIX}"

    def _parse(self, name: str) -> tuple[Profile | None, list[Problem]]:
        """Read a stored profile. Return it, or ``None`` if its target or owner can't be told, and its problems.

        Raises ``ProfileNotFound``.
        """
        path = self._path(name)
        try:
            if path is None:
                raise FileNotFoundError
            text = ini.read_safely(path)
        except FileNotFoundError:
            raise ProfileNotFound(name=name) from None
        except ini.UnsafeFile:
            return None, [Problem(utils.PROFILE_FILE_FIELD, N_("must be a regular file that only root can change"))]
        except (OSError, UnicodeDecodeError) as error:
            return None, [Problem(utils.PROFILE_FILE_FIELD, N_("can't be read: {reason}"), {"reason": ini.reason(error)})]

        parser = ini.new_parser()
        try:
            parser.read_string(text, source=str(path))
        except configparser.Error as error:
            return None, [Problem(utils.PROFILE_FILE_FIELD, N_("can't be read: {reason}"), {"reason": ini.reason(error)})]

        problems = [
            Problem(utils.PROFILE_FILE_FIELD, N_("unknown section [{section}]"), {"section": section})
            for section in parser.sections()
            if section not in (utils.PROFILE_SECTION, utils.SETTINGS_SECTION)
        ]
        if not parser.has_section(utils.PROFILE_SECTION):
            return None, [*problems, Problem(utils.PROFILE_FILE_FIELD, N_("the [profile] section is missing"))]
        header = parser[utils.PROFILE_SECTION]
        problems += [Problem(key, N_("unknown setting")) for key in header if key not in utils.PROFILE_KEYS]

        target = None
        kinds = [kind for kind in TargetKind if header.get(kind.value, "").strip()]
        if len(kinds) != 1:
            problems.append(Problem("target", N_("give exactly one of wired or wifi")))
        else:
            try:
                target = Target(kinds[0], header[kinds[0].value].strip())
            except ValueError:
                problems.append(Problem(kinds[0].value, N_("not a valid interface or network name")))

        scope = None
        if not header.get("scope", "").strip():
            problems.append(Problem("scope", N_("required")))
        else:
            try:
                scope = Scope(header["scope"].strip())
            except ValueError:
                choices = ", ".join(scope.value for scope in Scope)
                problems.append(Problem("scope", N_("must be one of: {choices}"), {"choices": choices}))

        user = header.get("user", "").strip() or None
        if user is not None and scope is Scope.MACHINE:
            problems.append(Problem("user", N_("only a user profile has a user")))
        elif user is not None and not Checker.is_user_name(user):
            problems.append(Problem("user", N_("not a valid user name")))

        connector_name = header.get("connector", "").strip()
        if not connector_name:
            problems.append(Problem("connector", N_("required")))
        cls = self.connectors.get(connector_name)
        fields = {f.name: f for f in cls.fields} if cls else {}

        settings: dict[str, object] = {}
        for key, value in (parser[utils.SETTINGS_SECTION] if parser.has_section(utils.SETTINGS_SECTION) else {}).items():
            f = fields.get(key)
            if f is not None and f.secret:
                if value.strip():
                    problems.append(Problem(key, N_("a secret can't be kept in a profile file")))
                continue
            settings[key] = _typed(f.kind, value) if f is not None else value

        known = target is not None and scope is not None and not any(p.field == "user" for p in problems)
        if not known or not connector_name:
            return None, problems
        return Profile(name=name, target=target, scope=scope, user=user, connector=connector_name, settings=settings), problems  # type: ignore[arg-type]

    @staticmethod
    def _render(profile: Profile, connector: Connector) -> str:
        """The profile as INI text, without its secrets (Q44)."""
        parser = ini.new_parser()
        header = {profile.target.kind.value: profile.target.name, "scope": profile.scope.value}
        if profile.user is not None:
            header["user"] = profile.user
        header["connector"] = profile.connector
        if connector.from_login:
            header[utils.LOGIN_KEY] = "yes"
        parser[utils.PROFILE_SECTION] = header
        secret = {f.name for f in connector.fields if f.secret}
        parser[utils.SETTINGS_SECTION] = {
            key: _text(value) for key, value in profile.settings.items() if key not in secret and value is not None
        }
        output = io.StringIO()
        parser.write(output)
        return output.getvalue()


# --- helpers ---------------------------------------------------------------------------------


def _read_text(path: Path) -> str | None:
    try:
        return ini.read_safely(path)
    except FileNotFoundError:
        return None
    except (ini.UnsafeFile, OSError, UnicodeDecodeError):
        return ""  # different from any profile, so it is replaced (after a backup)


def _share_copies(name: str, uid: int | None, public: set[Path]) -> None:
    """Let ``uid`` read the copies of profile ``name`` that are in ``public``, and nobody but root the others.

    A failure is only logged: where NetworkManager doesn't read the files as
    the user, nothing needs it.
    """
    directory = Path(utils.FILES_DIR) / name
    if not directory.is_dir():
        return
    try:
        os.chmod(utils.FILES_DIR, utils.SHARED_DIR_MODE)  # others may pass, but not list the profiles
        for path in sorted(directory.iterdir()):
            share(path, uid if path in public else None)
        share(directory, uid if public else None)
    except (OSError, CommandFailed) as error:
        log.error("profile %s: could not set who may read its copies: %s", name, error)
        return
    if public:
        log.debug("profile %s: user ID %s may read %s", name, uid, ", ".join(sorted(path.name for path in public)))


def _delete(paths: Iterable[Path]) -> None:
    for path in paths:
        path.unlink(missing_ok=True)


def _typed(kind: FieldKind, text: str) -> object:
    """An INI value as its field's type. Text that doesn't convert is kept, for ``validate`` to report."""
    try:
        if kind is FieldKind.BOOLEAN:
            return Fixer.to_boolean(text)
        if kind is FieldKind.NUMBER:
            return Fixer.to_number(text)
    except ValueError:
        pass
    return text


def _text(value: object) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def one_per_field(problems: Iterable[Problem]) -> list[Problem]:
    """The first problem of each field (Q37)."""
    seen: set[str] = set()
    result = []
    for problem in problems:
        if problem.field not in seen:
            seen.add(problem.field)
            result.append(problem)
    return result
