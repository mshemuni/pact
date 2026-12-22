"""The daemon's D-Bus side: requests in, answers out, through Gio (Q34).

The main loop only takes requests. Each one runs in its own thread, because it
may wait for a password, for its turn, or for a login that can take 100
seconds. Status is still answered meanwhile. ``utils.REQUESTS_MAX`` stops one
user from filling the daemon with requests.
"""

import logging
import os
import threading
import uuid
from collections import Counter
from collections.abc import Callable
from typing import Any

from gi.repository import Gio, GLib

from pact.daemon import utils, wire
from pact.daemon.access import Caller, Right
from pact.daemon.service import OpenFile, Service
from pact.errors import InternalError, PactError, TooManyRequests

log = logging.getLogger(__name__)

_DBUS = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")
_POLKIT = ("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority")

# A profile is a dictionary: name, wired or wifi, scope, user, connector and settings.
# Files are passed open, by setting, each with its name: an a{s(sh)}.
XML = f"""
<node>
  <interface name="{utils.INTERFACE}">
    <method name="ListConnectors"><arg name="connectors" type="aa{{sv}}" direction="out"/></method>
    <method name="ListProfiles"><arg name="profiles" type="aa{{sv}}" direction="out"/></method>
    <method name="GetStatus">
      <arg name="name" type="s" direction="in"/>
      <arg name="state" type="s" direction="out"/>
      <arg name="reason" type="s" direction="out"/>
    </method>
    <method name="ReadProfile">
      <arg name="name" type="s" direction="in"/>
      <arg name="profile" type="a{{sv}}" direction="out"/>
    </method>
    <method name="CheckProfile">
      <arg name="profile" type="a{{sv}}" direction="in"/>
      <arg name="files" type="a{{s(sh)}}" direction="in"/>
      <arg name="problems" type="aa{{sv}}" direction="out"/>
    </method>
    <method name="SaveProfile">
      <arg name="profile" type="a{{sv}}" direction="in"/>
      <arg name="files" type="a{{s(sh)}}" direction="in"/>
      <arg name="changed" type="b" direction="out"/>
    </method>
    <method name="ApplyProfile">
      <arg name="name" type="s" direction="in"/>
      <arg name="changed" type="b" direction="out"/>
    </method>
    <method name="DeleteProfile">
      <arg name="name" type="s" direction="in"/>
      <arg name="deleted" type="b" direction="out"/>
    </method>
    <method name="Connect">
      <arg name="name" type="s" direction="in"/>
      <arg name="connected" type="b" direction="out"/>
    </method>
    <method name="ListCertificates"><arg name="certificates" type="aa{{sv}}" direction="out"/></method>
    <method name="RenewCertificates">
      <arg name="only_due" type="b" direction="in"/>
      <arg name="renewed" type="b" direction="out"/>
    </method>
    <method name="ClearCertificateRequest">
      <arg name="profile" type="s" direction="in"/>
    </method>
    <method name="GetDnsName"><arg name="name" type="a{{sv}}" direction="out"/></method>
    <method name="FixDnsName"><arg name="changed" type="b" direction="out"/></method>
    <signal name="LoginFailed">
      <arg name="profile" type="s"/>
      <arg name="machine_connected" type="b"/>
      <arg name="text" type="s"/>
      <arg name="error" type="a{{sv}}"/>
    </signal>
  </interface>
</node>
"""


class Polkit:
    """Asks polkit whether a caller may do something, as ``pact.daemon.access.Authorize``."""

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
            *_POLKIT, method, arguments, answer_type, Gio.DBusCallFlags.NONE, timeout, None
        )


class Server:
    """Offers a ``Service`` on a D-Bus connection."""

    def __init__(self, connection: Gio.DBusConnection) -> None:
        self._connection = connection
        self._service: Service  # from start()
        self._waiting: Counter[int] = Counter()  # requests by user ID; only the main loop uses it
        self._methods: dict[str, Callable[..., GLib.Variant]] = {
            "ListConnectors": self._list_connectors,
            "ListProfiles": self._list_profiles,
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
            "GetDnsName": self._get_dns_name,
            "FixDnsName": self._fix_dns_name,
        }

    def start(self, service: Service) -> None:
        self._service = service
        interface = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]
        self._connection.register_object(utils.OBJECT_PATH, interface, self._called, None, None)

    def announce(self, profile: str, error: PactError, machine_connected: bool) -> None:
        """Tell every front end that a person's login failed, as ``pact.daemon.switching.Announce``."""
        name, text, plain = wire.pack_error(error)
        details = wire.variants(plain | {"name": name})
        try:
            self._connection.emit_signal(
                None, utils.OBJECT_PATH, utils.INTERFACE, "LoginFailed",
                GLib.Variant("(sbsa{sv})", (profile, machine_connected, text, details)),
            )  # fmt: skip
        except GLib.Error as problem:
            log.error("can't announce a failed login: %s", problem.message)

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
            *_DBUS, "GetConnectionUnixUser", GLib.Variant("(s)", (sender,)), GLib.VariantType("(u)"),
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
        except PactError as error:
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

    def _refuse(self, invocation: Gio.DBusMethodInvocation, error: PactError) -> None:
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

    def _get_status(self, caller: Caller, name: str) -> GLib.Variant:
        status = self._service.status(caller, name)
        return GLib.Variant("(ss)", (status.state.value, status.reason))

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

    def _clear_certificate_request(self, caller: Caller, profile: str) -> GLib.Variant:
        self._service.clear_request(caller, profile)
        return GLib.Variant("()", ())

    def _get_dns_name(self, caller: Caller) -> GLib.Variant:
        return _dictionary(wire.pack_dns_name(self._service.dns_name(caller)))

    def _fix_dns_name(self, caller: Caller) -> GLib.Variant:
        return GLib.Variant("(b)", (self._service.fix_dns_name(caller),))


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
