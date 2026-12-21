"""The conversation with an AD CS certification authority, over MS-ICPR (todo.md 1.4, Q23).

This runs as a process of its own, ``python3 -I -m pact.enrollment.icpr``, which
``pact.enrollment.adcs`` starts and ends. A CA that doesn't answer, or an answer
that upsets impacket, then can't hold up or harm the daemon.

It reads one JSON object from standard input: ``host`` and ``authority`` (the
CA), ``controller`` (a domain controller), ``user`` and ``realm``, and either
``csr`` (base64) and ``template`` or ``request_id``. ``KRB5CCNAME`` is the path of
the ticket cache, which already holds the ticket for the CA's host. If impacket
doesn't find it, as with a CA in another domain, it asks the controller. It writes one JSON object per line:

- ``{"sending": true}``, right before the request is sent. If this is missing,
  the CA never got the request;
- ``{"answer": {…}}``, the CA's answer as it is; ``adcs`` makes sense of it;
- ``{"failed": "…"}``, what went wrong, in English.

The private key never comes here.

The structures below and the way they are filled in follow certipy
(https://github.com/ly4k/Certipy, ``certipy/lib/req.py`` and
``certipy/lib/rpc.py``), which has this notice:

    MIT License

    Copyright (c) 2021 ly4k

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.
"""

import base64
import json
import socket
import sys
from collections.abc import Callable, Mapping

from impacket.dcerpc.v5 import epm, rpcrt
from impacket.dcerpc.v5.dtypes import DWORD, LPWSTR, NULL, PBYTE, ULONG
from impacket.dcerpc.v5.ndr import NDRCALL, NDRSTRUCT
from impacket.dcerpc.v5.transport import DCERPCStringBinding, DCERPCTransport
from impacket.hresult_errors import ERROR_MESSAGES
from impacket.uuid import uuidtup_to_bin

from pact.enrollment import utils

# The interface ICertPassage, and the port where a server tells on which port an interface is.
ICPR = uuidtup_to_bin(("91ae6020-9e3c-11cf-8d7c-00aa00c091be", "0.0"))
ENDPOINT_MAPPER_PORT = 135


class CERTTRANSBLOB(NDRSTRUCT):
    """Bytes and their number (MS-WCCE 2.2.2.2)."""

    structure = (("cb", ULONG), ("pb", PBYTE))


class CertServerRequest(NDRCALL):
    """Request a certificate, or ask about an earlier request (MS-ICPR 3.1.4.1)."""

    opnum = 0
    structure = (
        ("dwFlags", DWORD),
        ("pwszAuthority", LPWSTR),
        ("pdwRequestId", DWORD),
        ("pctbAttribs", CERTTRANSBLOB),
        ("pctbRequest", CERTTRANSBLOB),
    )


class CertServerRequestResponse(NDRCALL):
    """impacket finds this class by its name."""

    structure = (
        ("pdwRequestId", DWORD),
        ("pdwDisposition", ULONG),
        ("pctbCert", CERTTRANSBLOB),
        ("pctbEncodedCert", CERTTRANSBLOB),
        ("pctbDispositionMessage", CERTTRANSBLOB),
        ("ErrorCode", ULONG),
    )


class Transport(DCERPCTransport):
    """TCP. Unlike impacket's own, it notices when the other side hangs up, instead of reading on forever."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__(host, port)
        self.set_connect_timeout(utils.CONNECT_TIMEOUT)
        self._socket: socket.socket | None = None

    def connect(self) -> int:
        self._socket = socket.create_connection(self.get_addr(), timeout=self.get_connect_timeout())
        return 1

    def disconnect(self) -> int:
        if self._socket is not None:
            self._socket.close()
        return 1

    def get_socket(self) -> socket.socket | None:
        return self._socket

    def send(self, data, forceWriteAndx=0, forceRecv=0) -> None:
        self._socket.sendall(data)

    def recv(self, forceRecv=0, count=0) -> bytes:
        received = b""
        while not received or len(received) < count:
            part = self._socket.recv(count - len(received) if count else 8192)
            if not part:
                raise ConnectionError("the connection was closed")
            received += part
        return received


def find_port(host: str) -> int:
    """The TCP port on which the CA's interface is right now."""
    transport = Transport(host, ENDPOINT_MAPPER_PORT)
    try:
        dce = transport.get_dce_rpc()
        dce.connect()
        binding = epm.hept_map(host, ICPR, protocol="ncacn_ip_tcp", dce=dce)
    finally:
        transport.disconnect()
    return int(DCERPCStringBinding(binding).get_endpoint())


def connect(task: Mapping[str, str]) -> rpcrt.DCERPC_v5:
    """Log in to the CA with the machine's ticket. Everything after that is encrypted."""
    transport = Transport(task["host"], find_port(task["host"]))
    transport.set_kerberos(True, kdcHost=task["controller"])
    transport.set_credentials(task["user"], "", task["realm"])
    dce = transport.get_dce_rpc()
    dce.set_auth_type(rpcrt.RPC_C_AUTHN_GSS_NEGOTIATE)
    dce.set_auth_level(rpcrt.RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
    dce.connect()
    dce.bind(ICPR)
    # The CA may take its time to answer. Whoever started this process sets the limit; this is for when they are gone.
    transport.get_socket().settimeout(utils.CA_TIMEOUT)
    return dce


def build_call(task: Mapping[str, str]) -> CertServerRequest:
    """The call that requests a certificate, or asks about the request ``request_id``."""
    call = CertServerRequest()
    call["dwFlags"] = 0
    call["pwszAuthority"] = task["authority"] + "\0"
    if "request_id" in task:
        call["pdwRequestId"] = int(task["request_id"])
        call["pctbAttribs"] = _blob(b"")
        call["pctbRequest"] = _blob(b"")
    else:
        call["pdwRequestId"] = 0
        call["pctbAttribs"] = _blob(f"CertificateTemplate:{task['template']}\0".encode("utf-16le"))
        call["pctbRequest"] = _blob(base64.b64decode(task["csr"]))
    return call


def read_response(response: CertServerRequestResponse) -> dict[str, object]:
    """The CA's answer, in what JSON can hold."""
    disposition, status = response["pdwDisposition"], response["ErrorCode"]
    return {
        "request_id": response["pdwRequestId"],
        "disposition": disposition,
        "status": status,
        "message": _bytes(response["pctbDispositionMessage"]).decode("utf-16le", errors="replace"),
        "explanation": _explain(status or disposition),
        "certificate": base64.b64encode(_bytes(response["pctbEncodedCert"])).decode(),
    }


def talk(task: Mapping[str, str], tell: Callable[[dict[str, object]], None]) -> None:
    """Do the task, and ``tell`` what happens."""
    try:
        dce = connect(task)
        call = build_call(task)
        tell({"sending": True})
        # checkError=False: impacket would turn an answer that says no into an exception, without the CA's words.
        tell({"answer": read_response(dce.request(call, checkError=False))})
        dce.disconnect()
    except Exception as error:  # impacket raises all kinds for a damaged answer
        tell({"failed": f"{type(error).__name__}: {error}"})


def _blob(data: bytes) -> CERTTRANSBLOB:
    blob = CERTTRANSBLOB()
    blob["cb"] = len(data)
    blob["pb"] = data or NULL
    return blob


def _bytes(blob: CERTTRANSBLOB) -> bytes:
    data = b"".join(blob["pb"]) if blob["cb"] else b""
    if len(data) != blob["cb"]:
        raise ValueError("a damaged answer")
    return data


def _explain(code: int) -> str:
    """What Windows calls an error code; empty if it isn't known."""
    return ": ".join(ERROR_MESSAGES.get(code, ()))


def main() -> None:
    output = sys.stdout
    sys.stdout = sys.stderr  # nothing but the lines described above may get in between

    def tell(event: dict[str, object]) -> None:
        print(json.dumps(event), file=output, flush=True)

    talk(json.load(sys.stdin), tell)


if __name__ == "__main__":
    main()
