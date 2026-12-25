"""The daemon's D-Bus side: requests in, answers out, through Gio (Q34).

The main loop only takes requests. Each one runs in its own thread, because it
may wait for a password, for its turn, or for a login that can take 100
seconds. Status is still answered meanwhile. ``utils.REQUESTS_MAX`` stops one
user from filling the daemon with requests.
"""

import logging
import math
import os
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable
from typing import Any

from gi.repository import Gio, GLib

from pardus_connector.backends.utils import TargetKind
from pardus_connector.daemon import utils, wire
from pardus_connector.daemon.access import Caller
from pardus_connector.daemon.service import OpenFile, Service
from pardus_connector.daemon.utils import Checker, Right
from pardus_connector.enrollment.utils import Checker as EnrollmentChecker
from pardus_connector.errors import InternalError, PardusConnectorError, TooManyRequests

log = logging.getLogger(__name__)


class Polkit:
    """Asks polkit whether a caller may do something, as ``pardus_connector.daemon.access.Authorize``."""

    def __init__(self, connection: Gio.DBusConnection) -> None:
        self._connection = connection

    def __call__(self, caller: Caller, right: Right) -> bool:
        if caller.uid == 0:
            return True  # as polkit itself says, but also without polkit
        request = str(uuid.uuid4())
        # The caller is named by its connection, not its process ID, which could be reused.
        subject = ("system-bus-name", {"name": GLib.Variant("s", caller.bus_name)})
        arguments = GLib.Variant("((sa{sv})sa{ss}us)", (subject, right.value, {}, int(caller.interactive), request))
        try:
            answer = self._call("CheckAuthorization", arguments, "((bba{ss}))", utils.PROMPT_TIMEOUT * 1000)
        except GLib.Error as error:
            if error.matches(Gio.io_error_quark(), Gio.IOErrorEnum.TIMED_OUT):
                log.warning("nobody answered the password prompt for %s", caller)
                self._cancel(request)
            else:
                log.error("can't ask polkit about %s: %s", caller, error.message)
            return False
        ((allowed, _challenge, _details),) = answer.unpack()
        return allowed

    def _cancel(self, request: str) -> None:
        try:
            self._call("CancelCheckAuthorization", GLib.Variant("(s)", (request,)), None, -1)
        except GLib.Error as error:
            log.info("the password prompt could not be closed: %s", error.message)

    def _call(self, method: str, arguments: GLib.Variant, answer: str | None, timeout: int) -> GLib.Variant:
        answer_type = GLib.VariantType(answer) if answer else None
        return self._connection.call_sync(
            *utils.POLKIT, method, arguments, answer_type, Gio.DBusCallFlags.NONE, timeout, None
        )


class Pacer:
    """Does ``work`` soon after ``wake``, but at most once in ``pause`` seconds, and always once after the last ``wake``.

    Any thread may call ``wake``. ``work`` runs in the main loop.
    """

    def __init__(self, work: Callable[[], None], pause: float) -> None:
        self._work = work
        self._pause = pause
        # Only the main loop uses these two.
        self._last = -math.inf
        self._is_coming = False

    def wake(self) -> None:
        GLib.idle_add(self._woken)

    def _woken(self) -> bool:
        if not self._is_coming:
            self._is_coming = True
            wait = self._last + self._pause - time.monotonic()
            if wait > 0:
                GLib.timeout_add(math.ceil(wait * 1000), self._run)
            else:
                self._run()
        return GLib.SOURCE_REMOVE

    def _run(self) -> bool:
        self._is_coming = False
        self._last = time.monotonic()
        self._work()
        return GLib.SOURCE_REMOVE


class Server:
    """Offers a ``Service`` on a D-Bus connection.

    ``announce_change`` tells every front end that there is another list of
    profiles, or another status, to ask for (#117). Any thread may call it.
    """

    def __init__(self, connection: Gio.DBusConnection) -> None:
        self._connection = connection
        self.announce_change = Pacer(self._emit_changed, utils.CHANGED_PAUSE).wake
        self._service: Service  # from start()
        self._waiting: Counter[int] = Counter()  # requests by user ID; only the main loop uses it
        self._methods: dict[str, Callable[..., GLib.Variant]] = {
            "ListConnectors": self._list_connectors,
            "ListProfiles": self._list_profiles,
            "ListNetworks": self._list_networks,
            "GetDefaults": self._get_defaults,
            "GetStatus": self._get_status,
            "ReadProfile": self._read_profile,
            "CheckProfile": self._check_profile,
            "SaveProfile": self._save_profile,
            "ApplyProfile": self._apply_profile,
            "DeleteProfile": self._delete_profile,
            "Connect": self._connect,
            "ListCertificates": self._list_certificates,
            "RenewCertificates": self._renew_certificates,
            "ClearCertificateRequest": self._clear_certificate_request,
            "GetAuthorities": self._get_authorities,
            "GetPolicies": self._get_policies,
            "GetDnsName": self._get_dns_name,
            "FixDnsName": self._fix_dns_name,
            "GetSambaPassword": self._get_samba_password,
            "FixSambaPassword": self._fix_samba_password,
            "LogIn": self._log_in,
            "ListCertificateTasks": self._list_certificate_tasks,
            "BeginCertificateRequest": self._begin_certificate_request,
            "EndCertificateRequest": self._end_certificate_request,
        }

    def start(self, service: Service) -> None:
        self._service = service
        interface = Gio.DBusNodeInfo.new_for_xml(utils.BUS_XML).interfaces[0]
        self._connection.register_object(utils.OBJECT_PATH, interface, self._called, None, None)

    def announce(self, profile: str, error: PardusConnectorError, machine_connected: bool) -> None:
        """Tell every front end that a person's login failed, as ``pardus_connector.daemon.switching.Announce``."""
        name, text, plain = wire.pack_error(error)
        details = wire.variants(plain | {"name": name})
        self._emit("LoginFailed", GLib.Variant("(sbsa{sv})", (profile, machine_connected, text, details)))

    def _emit_changed(self) -> None:
        # Everyone on the PC gets it, so it doesn't say what changed.
        self._emit("Changed", None)

    def _emit(self, signal: str, parameters: GLib.Variant | None) -> None:
        try:
            self._connection.emit_signal(None, utils.OBJECT_PATH, utils.INTERFACE, signal, parameters)
        except GLib.Error as problem:
            log.error("can't send the signal %s: %s", signal, problem.message)

    # --- requests ------------------------------------------------------------------------

    def _called(self, _connection, sender, _path, _interface, method, parameters, invocation) -> None:  # type: ignore[no-untyped-def]
        """A request came in. First ask the bus who sent it."""

        def known(connection, result):  # type: ignore[no-untyped-def]
            try:
                (uid,) = connection.call_finish(result).unpack()
            except GLib.Error as error:
                log.info("the sender of a request is gone: %s", error.message)
                return
            flags = invocation.get_message().get_flags()
            interactive = bool(flags & Gio.DBusMessageFlags.ALLOW_INTERACTIVE_AUTHORIZATION)
            self._start(Caller(uid, sender, interactive), method, parameters, invocation)

        self._connection.call(
            *utils.DBUS, "GetConnectionUnixUser", GLib.Variant("(s)", (sender,)), GLib.VariantType("(u)"),
            Gio.DBusCallFlags.NONE, -1, None, known,
        )  # fmt: skip

    def _start(self, caller: Caller, method: str, parameters: GLib.Variant, invocation: Gio.DBusMethodInvocation) -> None:
        if caller.uid != 0 and self._waiting[caller.uid] >= utils.REQUESTS_MAX:
            log.warning("%s has too many requests waiting", caller)
            self._refuse(invocation, TooManyRequests())
            return
        self._waiting[caller.uid] += 1

        def run() -> None:
            try:
                self._answer(caller, method, parameters, invocation)
            finally:
                GLib.idle_add(done)

        def done() -> bool:
            self._waiting[caller.uid] -= 1
            if not self._waiting[caller.uid]:
                del self._waiting[caller.uid]
            return GLib.SOURCE_REMOVE

        threading.Thread(target=run, name=method, daemon=True).start()

    def _answer(self, caller: Caller, method: str, parameters: GLib.Variant, invocation: Gio.DBusMethodInvocation) -> None:
        opened: list[int] = []
        try:
            arguments = list(parameters.unpack())
            if method in ("CheckProfile", "SaveProfile"):
                arguments = [
                    wire.unpack_profile(arguments[0]),
                    _open_files(arguments[1], invocation.get_message().get_unix_fd_list(), opened),
                ]
            answer = self._methods[method](caller, *arguments)
        except PardusConnectorError as error:
            self._refuse(invocation, error)
        except wire.BadRequest as error:
            invocation.return_dbus_error(utils.INVALID_ARGS, str(error))
        except Exception:
            log.exception("%s: %s failed", caller, method)
            self._refuse(invocation, InternalError())
        else:
            invocation.return_value(answer)
        finally:
            for fd in opened:
                os.close(fd)

    def _refuse(self, invocation: Gio.DBusMethodInvocation, error: PardusConnectorError) -> None:
        """Answer with an error that carries everything a client needs to show it in its own language."""
        name, text, plain = wire.pack_error(error)
        message = invocation.get_message()
        if message.get_flags() & Gio.DBusMessageFlags.NO_REPLY_EXPECTED:
            return
        answer = message.new_method_error_literal(name, text)
        answer.set_body(GLib.Variant("(sa{sv})", (text, wire.variants(plain))))
        try:
            self._connection.send_message(answer, Gio.DBusSendMessageFlags.NONE)
        except GLib.Error as problem:
            log.error("can't send an answer: %s", problem.message)

    # --- methods -----------------------------------------------------------------------------

    def _list_connectors(self, caller: Caller) -> GLib.Variant:
        return _dictionaries(wire.pack_connector(connector) for connector in self._service.connectors(caller))

    def _list_profiles(self, caller: Caller) -> GLib.Variant:
        return _dictionaries(wire.pack_info(info) for info in self._service.profiles(caller))

    def _list_networks(self, caller: Caller) -> GLib.Variant:
        return _dictionaries(wire.pack_network(network) for network in self._service.networks(caller))

    def _get_defaults(self, caller: Caller, connector: str, network: str) -> GLib.Variant:
        if network not in set(TargetKind):
            raise wire.BadRequest("the network must be wired or wifi")
        defaults = self._service.defaults(caller, connector, TargetKind(network))
        return GLib.Variant("(a{sv})", (wire.variants(wire.pack_defaults(defaults)),))

    def _get_status(self, caller: Caller, name: str) -> GLib.Variant:
        status = self._service.status(caller, name)
        return GLib.Variant("(ssb)", (status.state.value, status.reason, status.refused))

    def _read_profile(self, caller: Caller, name: str) -> GLib.Variant:
        return GLib.Variant("(a{sv})", (wire.variants(wire.pack_profile(self._service.read(caller, name))),))

    def _check_profile(self, caller: Caller, profile: Any, files: dict[str, OpenFile]) -> GLib.Variant:
        return _dictionaries(wire.pack_problem(problem) for problem in self._service.check(caller, profile, files))

    def _save_profile(self, caller: Caller, profile: Any, files: dict[str, OpenFile]) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.save(caller, profile, files),))

    def _apply_profile(self, caller: Caller, name: str) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.apply(caller, name),))

    def _delete_profile(self, caller: Caller, name: str) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.delete(caller, name),))

    def _connect(self, caller: Caller, name: str) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.connect(caller, name),))

    def _list_certificates(self, caller: Caller) -> GLib.Variant:
        return _dictionaries(wire.pack_certificate(info) for info in self._service.certificates(caller))

    def _renew_certificates(self, caller: Caller, only_due: bool) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.renew(caller, only_due),))

    def _clear_certificate_request(self, caller: Caller, profile: str, user: str) -> GLib.Variant:
        self._service.clear_request(caller, profile, user)
        return GLib.Variant("()", ())

    def _list_certificate_tasks(self, caller: Caller) -> GLib.Variant:
        return _dictionaries(wire.pack_task(task) for task in self._service.certificate_tasks(caller))

    def _begin_certificate_request(self, caller: Caller, task: str, user_name: str) -> GLib.Variant:
        if not Checker.is_principal_name(user_name):
            raise wire.BadRequest("the user name must be a principal name, such as alice@example.org")
        return GLib.Variant("(ay)", (self._service.begin_certificate_request(caller, task, user_name),))

    def _end_certificate_request(
        self, caller: Caller, task: str, outcome: str, certificate: list[int], request_id: str, reason: str
    ) -> GLib.Variant:
        if len(certificate) > utils.CERTIFICATE_MAX or len(reason) > utils.REASON_MAX:
            raise wire.BadRequest("the CA's answer is too long")
        if request_id and not Checker.is_request_id(request_id):
            raise wire.BadRequest("the CA's number for a request has only digits")
        self._service.end_certificate_request(
            caller, task, wire.unpack_outcome(outcome), bytes(certificate), request_id, reason
        )
        return GLib.Variant("()", ())

    def _get_authorities(self, caller: Caller, controller: str) -> GLib.Variant:
        return _dictionary(wire.pack_directory(self._service.authorities(caller, _controller(controller))))

    def _get_policies(self, caller: Caller, controller: str) -> GLib.Variant:
        return _dictionary(wire.pack_policies(self._service.policies(caller, _controller(controller))))

    def _get_dns_name(self, caller: Caller) -> GLib.Variant:
        return _dictionary(wire.pack_dns_name(self._service.dns_name(caller)))

    def _fix_dns_name(self, caller: Caller) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.fix_dns_name(caller),))

    def _get_samba_password(self, caller: Caller) -> GLib.Variant:
        return _dictionary(wire.pack_samba_copy(self._service.samba_password(caller)))

    def _fix_samba_password(self, caller: Caller) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.fix_samba_password(caller),))

    def _log_in(self, caller: Caller, user: str, password: str) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.log_in(caller, user, password),))


def _controller(name: str) -> str:
    """The domain controller to ask, which becomes an argument of ldapsearch. Empty for whichever answers."""
    if name and not EnrollmentChecker.is_host_name(name):
        raise wire.BadRequest("the domain controller must be a host name")
    return name


def _dictionary(item: Any) -> GLib.Variant:
    return GLib.Variant("(a{sv})", (wire.variants(item),))


def _dictionaries(items: Any) -> GLib.Variant:
    return GLib.Variant("(aa{sv})", (wire.variants_of(items),))


def _open_files(
    given: dict[str, tuple[str, int]], descriptors: Gio.UnixFDList | None, opened: list[int]
) -> dict[str, OpenFile]:
    """The open files that came with a request, by setting. Each descriptor is added to ``opened``, to be closed."""
    files = {}
    for setting, (name, index) in given.items():
        if descriptors is None or not 0 <= index < descriptors.get_length():
            raise wire.BadRequest(f"no open file was sent for {setting}")
        fd = descriptors.get(index)
        opened.append(fd)
        files[setting] = OpenFile(name, fd)
    return files
