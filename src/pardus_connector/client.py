"""How the CLI, TUI and GUI talk to pardus-connector's daemon (todo.md 2.4).

A client runs as the user. It opens certificates and keys itself and passes
them open, so the daemon never opens a file on a user's word (Q42). The
daemon's errors come back as the same ``PardusConnectorError`` classes, and each front end
shows them in its user's language.

A call waits for its answer, which can take minutes: someone may have to type a
password, and a login that nobody answers takes 75 seconds. A front end with a
window calls it from a thread of its own.
"""

import dataclasses
import logging
import os
from collections.abc import Callable
from typing import TYPE_CHECKING

from pardus_connector.backends import Network, Status
from pardus_connector.backends.utils import State, TargetKind
from pardus_connector.connectors import Connector, Problem
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.daemon import utils, wire
from pardus_connector.daemon.wire import CertificateInfo, CertificateTask, ConnectorInfo, ProfileInfo
from pardus_connector.enrollment.authorities import Directory
from pardus_connector.enrollment.dns_name import DnsName
from pardus_connector.enrollment.utils import Outcome, Trouble
from pardus_connector.errors import PardusConnectorError, PyGObjectMissing, ServiceUnavailable
from pardus_connector.group_policy.reader import PolicyReport
from pardus_connector.presets import Defaults
from pardus_connector.profiles import Profile
from pardus_connector.samba_password import SambaCopy

if TYPE_CHECKING:
    from gi.repository import Gio, GLib

log = logging.getLogger(__name__)

__all__ = ["CertificateInfo", "CertificateTask", "Client", "ConnectorInfo", "Defaults", "Directory", "DnsName", "Network", "ProfileInfo", "SambaCopy"]


# GLib closes a connection that nobody holds, and a handler would then hear nothing, without any error.
_LISTENING: set[tuple["Gio.DBusConnection", int]] = set()


class Client:
    """pardus-connector's daemon, as Python methods. Every method raises ``PardusConnectorError``.

    ``interactive=False`` refuses at once what would need a password, for
    scripts. ``connection`` is the system bus unless a test gives another.
    """

    def __init__(self, connection: "Gio.DBusConnection | None" = None, interactive: bool = True) -> None:
        self._connection = connection
        self._interactive = interactive
        self._connectors: dict[str, ConnectorInfo] | None = None

    # --- for everyone ------------------------------------------------------------------

    def connectors(self) -> list[ConnectorInfo]:
        """The installed connectors, with the fields each front end builds its form from (2.3)."""
        (connectors,) = self._call("ListConnectors")
        return [wire.unpack_connector(connector) for connector in connectors]

    def profiles(self) -> list[ProfileInfo]:
        """Every profile with its status, without its settings."""
        (profiles,) = self._call("ListProfiles")
        return [wire.unpack_info(profile) for profile in profiles]

    def status(self, name: str) -> Status:
        state, reason, refused = self._call("GetStatus", "(s)", name)
        return Status(State(state), reason, refused)

    def networks(self) -> list[Network]:
        """The networks to choose from for a profile: the cable interfaces, then the Wi-Fi networks in range, the strongest first.

        It can take some seconds, as the PC may look for Wi-Fi networks first.
        """
        (networks,) = self._call("ListNetworks")
        return [wire.unpack_network(network) for network in networks]

    def defaults(self, connector: str, kind: TargetKind) -> Defaults:
        """What an administrator set for new profiles with this connector on this kind of network (#128).

        A form starts with its ``values``, and shows those of its ``locked``
        settings without letting anyone change them. With ``problems``, no
        profile can be saved. A default for a file is its path, which
        ``save`` opens as this user, like any other.
        """
        (defaults,) = self._call("GetDefaults", "(ss)", connector, TargetKind(kind).value)
        return wire.unpack_defaults(defaults)

    def certificates(self) -> list[CertificateInfo]:
        """The certificates that pardus-connector requests itself, and how renewing them goes: the machine's and one's own.

        Administrators see everybody's.
        """
        (certificates,) = self._call("ListCertificates")
        return [wire.unpack_certificate(certificate) for certificate in certificates]

    # --- for your own profiles, or with an administrator's password -------------------------------

    def read(self, name: str) -> Profile:
        """A profile with its settings, without its secrets. Saving it again keeps the stored ones."""
        (profile,) = self._call("ReadProfile", "(s)", name)
        return wire.unpack_profile(profile)

    def check(self, profile: Profile) -> list[Problem]:
        """Every problem that would stop ``save``."""
        (problems,) = self._send("CheckProfile", profile)
        return [wire.unpack_problem(problem) for problem in problems]

    def save(self, profile: Profile) -> bool:
        """Store and apply a profile. Return whether anything changed."""
        return self._send("SaveProfile", profile)[0]

    def apply(self, name: str) -> bool:
        """Apply a stored profile again. Return whether anything changed."""
        return self._call("ApplyProfile", "(s)", name)[0]

    def delete(self, name: str) -> bool:
        return self._call("DeleteProfile", "(s)", name)[0]

    def connect(self, name: str) -> bool:
        """Try to connect with a profile now. Return ``False`` if its network isn't there: no cable, or out of range.

        For your own profiles, while you are at the screen.
        """
        return self._call("Connect", "(s)", name)[0]

    # --- with an administrator's password ----------------------------------------------------------------

    def renew(self, only_due: bool = False) -> bool:
        """Renew the certificates that pardus-connector requests itself. Return whether there is a new one.

        Those of users are only requested when they are at the screen.
        """
        return self._call("RenewCertificates", "(b)", only_due)[0]

    def clear_request(self, profile: str, user: str = "") -> None:
        """End the certificate request that a profile waits for, after looking at the CA. ``user`` is whose it is, if not the machine's."""
        self._call("ClearCertificateRequest", "(ss)", profile, user)

    def authorities(self, controller: str = "") -> Directory:
        """The certification authorities that Active Directory lists (#124), at ``controller`` or whichever answers.

        For administrators. ``pardus_connector.frontends.authorities`` makes a profile's settings of them.
        """
        (directory,) = self._call("GetAuthorities", "(s)", controller)
        return wire.unpack_directory(directory)

    def policies(self, controller: str = "") -> PolicyReport:
        """What Group Policy says about 802.1X (#125), at ``controller`` or whichever answers. It changes nothing.

        For administrators.
        """
        (report,) = self._call("GetPolicies", "(s)", controller)
        return wire.unpack_policies(report)

    def dns_name(self) -> DnsName:
        """The machine's DNS name in Active Directory, and the one it must be."""
        (name,) = self._call("GetDnsName")
        return wire.unpack_dns_name(name)

    def fix_dns_name(self) -> bool:
        """Give the machine its full name in Active Directory. Return whether it was changed: ``False`` if it was right."""
        return self._call("FixDnsName")[0]

    def samba_password(self) -> SambaCopy:
        """What has to be changed so that Samba has a copy of the machine's password, and keeps it."""
        (copy,) = self._call("GetSambaPassword")
        return wire.unpack_samba_copy(copy)

    def fix_samba_password(self) -> bool:
        """Correct Samba's copy, which can change the machine's password. Return whether anything was changed."""
        return self._call("FixSambaPassword")[0]

    # --- for the program that asks the CA for a user's certificate (pardus_connector/user_enrollment.py) ---------------

    def certificate_tasks(self) -> list[CertificateTask]:
        """What this user's program is to ask the CA."""
        (tasks,) = self._call("ListCertificateTasks")
        return [wire.unpack_task(task) for task in tasks]

    def begin_certificate_request(self, task: str, user_name: str) -> bytes:
        """The certificate request to send to the CA, in DER. ``user_name`` is the principal name that Active Directory has."""
        return bytes(self._call("BeginCertificateRequest", "(ss)", task, user_name)[0])

    def end_certificate_request(
        self, task: str, outcome: Outcome | Trouble, certificate: bytes = b"", request_id: str = "", reason: str = ""
    ) -> None:
        """What came of the task. Raises why there is no new certificate."""
        self._call("EndCertificateRequest", "(ssayss)", task, outcome.value, certificate, request_id, reason[: utils.REASON_MAX])

    # --- listening ----------------------------------------------------------------------------------

    def on_login_failed(self, handler: Callable[[str, PardusConnectorError, bool], None]) -> Callable[[], None]:
        """Call ``handler`` when a person's login fails while the daemon connects them. Return how to stop that.

        It gets the profile's name, the error, and whether the machine's
        connection is in use instead. It is called from the GLib main loop of
        the thread that calls this, so that thread must run one.
        """

        def receive(profile: str, machine_connected: bool, _text: str, plain: wire.Plain) -> None:
            handler(profile, wire.unpack_error(plain.pop("name"), plain), machine_connected)

        return self._listen("LoginFailed", receive)

    def on_changed(self, handler: Callable[[], None]) -> Callable[[], None]:
        """Call ``handler`` when a profile was created, changed or deleted, or its status may be another one (#117).

        Return how to stop that. It doesn't say what changed: ask for
        ``profiles()`` again. It comes at most once a second. As with
        ``on_login_failed``, this thread must run a GLib main loop, and calls
        ``handler`` in it. ``profiles()`` takes a moment, so a window asks for
        it in another thread.
        """
        return self._listen("Changed", handler)

    def _listen(self, signal: str, handler: Callable[..., None]) -> Callable[[], None]:
        """Call ``handler`` with the values of each such signal of the daemon. Return how to stop that."""
        Gio, _GLib = _pygobject()

        def receive(_connection, _sender, _path, _interface, _signal, parameters, *_data):  # type: ignore[no-untyped-def]
            handler(*parameters.unpack())

        connection = self._bus()
        subscription = connection.signal_subscribe(
            utils.BUS_NAME, utils.INTERFACE, signal, utils.OBJECT_PATH, None, Gio.DBusSignalFlags.NONE, receive
        )
        listening = (connection, subscription)
        _LISTENING.add(listening)

        def stop() -> None:
            if listening in _LISTENING:
                _LISTENING.remove(listening)
                connection.signal_unsubscribe(subscription)

        return stop

    # --- calling ------------------------------------------------------------------------------------

    def _send(self, method: str, profile: Profile) -> tuple:
        """Call a method that takes a profile, with its files open. A file's setting can also be its content (``bytes``)."""
        Gio, GLib = _pygobject()

        settings = {key: value for key, value in profile.settings.items() if value is not None}
        descriptors, files = Gio.UnixFDList(), {}
        for name in self._file_fields(profile.connector):
            path = settings.get(name)
            if Connector.is_missing(path):
                continue
            if isinstance(path, bytes):
                del settings[name]
                with open(os.memfd_create(name), "wb") as file:
                    file.write(path)
                    file.flush()
                    files[name] = (f"{name}.pem", descriptors.append(file.fileno()))  # the list has its own descriptor
                continue
            settings[name] = os.fspath(path)  # type: ignore[arg-type]
            try:
                fd = os.open(settings[name], os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
            except (OSError, ValueError):
                # Perhaps one of the daemon's own copies, from read(). The daemon knows, and refuses any other path.
                continue
            try:
                files[name] = (os.path.basename(settings.pop(name)), descriptors.append(fd))
            finally:
                os.close(fd)  # the list has its own
        try:
            plain = wire.variants(wire.pack_profile(dataclasses.replace(profile, settings=settings)))
        except TypeError as error:
            raise ValueError(f"a setting has a value of the wrong type: {error}") from None
        return self._call(method, GLib.Variant("(a{sv}a{s(sh)})", (plain, files)), descriptors=descriptors)

    def _file_fields(self, connector: str) -> list[str]:
        if self._connectors is None:
            self._connectors = {info.name: info for info in self.connectors()}
        info = self._connectors.get(connector)
        return [field.name for field in info.fields if field.kind is FieldKind.FILE] if info is not None else []

    def _bus(self) -> "Gio.DBusConnection":
        Gio, GLib = _pygobject()

        if self._connection is None:
            try:
                self._connection = Gio.bus_get_sync(Gio.BusType.SYSTEM)
            except GLib.Error as error:
                raise ServiceUnavailable(reason=error.message) from None
        return self._connection

    def _call(
        self, method: str, arguments: "GLib.Variant | str | None" = None, *values: object, descriptors: object = None
    ) -> tuple:
        Gio, GLib = _pygobject()

        message = Gio.DBusMessage.new_method_call(utils.BUS_NAME, utils.OBJECT_PATH, utils.INTERFACE, method)
        if isinstance(arguments, str):
            arguments = GLib.Variant(arguments, values)
        if arguments is not None:
            message.set_body(arguments)
        if descriptors is not None and descriptors.get_length():  # type: ignore[attr-defined]
            message.set_unix_fd_list(descriptors)
        if self._interactive:
            message.set_flags(Gio.DBusMessageFlags.ALLOW_INTERACTIVE_AUTHORIZATION)
        try:
            answer, _serial = self._bus().send_message_with_reply_sync(
                message, Gio.DBusSendMessageFlags.NONE, utils.CALL_TIMEOUT * 1000, None
            )
        except GLib.Error as error:
            raise ServiceUnavailable(reason=error.message) from None
        body = answer.get_body()
        content = body.unpack() if body is not None else ()
        if answer.get_message_type() is Gio.DBusMessageType.ERROR:
            raise _error(answer.get_error_name(), content)
        return content


def _pygobject():  # type: ignore[no-untyped-def]
    """``Gio`` and ``GLib``. Imported only when needed, so ``pardus-connector --help`` works without PyGObject."""
    try:
        from gi.repository import Gio, GLib
    except ImportError as error:  # not installed, or built for another Python version
        raise PyGObjectMissing(reason=str(error)) from None
    return Gio, GLib


def _error(name: str, content: tuple) -> PardusConnectorError:
    """The error the daemon raised, or ``ServiceUnavailable`` for one from the bus itself."""
    if name.startswith(utils.ERROR_PREFIX) and len(content) == 2 and isinstance(content[1], dict):
        return wire.unpack_error(name, content[1])
    return ServiceUnavailable(reason=str(content[0]) if content else name)
