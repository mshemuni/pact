"""The conversation with an AD CS certification authority, with a fake one that speaks RPC over TCP.

The fake has no Kerberos, so here the client logs in without it.
"""

import base64
import json
import socket
import sys
import threading

import pytest

from pardus_connector.enrollment.adcs import talk_to_ca

pytest.importorskip("impacket", reason="needs python3-impacket")

from impacket.dcerpc.v5 import epm, rpcrt  # noqa: E402
from impacket.uuid import uuidtup_to_bin  # noqa: E402

from pardus_connector.enrollment import icpr, utils  # noqa: E402

ICPR = ("91ae6020-9e3c-11cf-8d7c-00aa00c091be", "0.0")
EPM = ("e1af8308-5d1f-11c9-91a4-08002b14a0fa", "3.0")

TASK = {
    "host": "127.0.0.1",
    "authority": "Örnek CA",
    "controller": "127.0.0.1",
    "user": "PC1$",
    "realm": "EXAMPLE.ORG",
}
REQUEST = TASK | {"template": "Machine8021X", "csr": base64.b64encode(b"\x30\x03req").decode()}


class FakeCa(rpcrt.DCERPCServer):
    """Answers one kind of call with ``reply(data)``."""

    def __init__(self, interface, opnum, reply):
        super().__init__()
        self.daemon = True
        self.addCallbacks(interface, "", {opnum: reply})
        self.start()

    @property
    def port(self):
        return self.getListenPort()


def answer(disposition, certificate=b"", message="", status=0, number=42):
    response = icpr.CertServerRequestResponse()
    response["pdwRequestId"] = number
    response["pdwDisposition"] = disposition
    response["pctbCert"] = icpr._blob(b"chain")
    response["pctbEncodedCert"] = icpr._blob(certificate)
    response["pctbDispositionMessage"] = icpr._blob(message.encode("utf-16le"))
    response["ErrorCode"] = status
    return response.getData()


@pytest.fixture
def ask(monkeypatch):
    """Do a task with a CA that gives the answer ``data``; returns what was told and the calls the CA got."""

    def run(data, task=REQUEST):
        calls = []

        def reply(call):
            calls.append(icpr.CertServerRequest(call))
            return data

        server = FakeCa(ICPR, 0, reply)

        def connect(_task):
            transport = icpr.Transport("127.0.0.1", server.port)
            transport.set_connect_timeout(5)
            dce = transport.get_dce_rpc()
            dce.connect()
            dce.bind(uuidtup_to_bin(utils.ICPR_INTERFACE))
            return dce

        monkeypatch.setattr(icpr, "connect", connect)
        told = []
        icpr.talk(task, told.append)
        json.dumps(told)
        return told, calls

    return run


def test_a_request(ask):
    certificate = bytes(range(256)) * 5
    told, [call] = ask(answer(3, certificate, "Issued\0"))
    assert told[0] == {"sending": True}
    assert told[1:] == [
        {
            "answer": {
                "request_id": 42,
                "disposition": 3,
                "status": 0,
                "message": "Issued\0",
                "explanation": "",
                "certificate": base64.b64encode(certificate).decode(),
            }
        }
    ]
    assert (call["dwFlags"], call["pdwRequestId"]) == (0, 0)
    assert call["pwszAuthority"] == "Örnek CA\0"
    assert icpr._bytes(call["pctbAttribs"]).decode("utf-16le") == "CertificateTemplate:Machine8021X\0"
    assert icpr._bytes(call["pctbRequest"]) == b"\x30\x03req"


def test_asking_about_an_earlier_request(ask):
    told, [call] = ask(answer(5, message="Taken Under Submission"), TASK | {"request_id": "42"})
    assert told[1]["answer"]["disposition"] == 5
    assert told[1]["answer"]["certificate"] == ""
    assert call["pdwRequestId"] == 42
    assert (icpr._bytes(call["pctbAttribs"]), icpr._bytes(call["pctbRequest"])) == (b"", b"")


@pytest.mark.parametrize(("disposition", "status"), [(0x80094012, 0), (0, 0x80094012)])
def test_a_refusal(ask, disposition, status):
    told, _ = ask(answer(disposition, message="Denied", status=status))
    result = told[1]["answer"]
    assert (result["disposition"], result["status"], result["message"]) == (disposition, status, "Denied")
    assert result["explanation"].startswith("CERTSRV_E_TEMPLATE_DENIED: ")


@pytest.mark.parametrize("length", [0, 1, 7, 12, 40, 60, -3])
def test_a_damaged_answer(ask, length):
    told, calls = ask(answer(3, b"certificate", "Issued")[:length])
    assert len(calls) == 1
    assert told[0] == {"sending": True}
    assert list(told[1]) == ["failed"]


def test_a_ca_that_hangs_up(monkeypatch):
    """impacket's own transport would read on forever."""
    server = socket.create_server(("127.0.0.1", 0))

    def hang_up():
        connection, _ = server.accept()
        connection.recv(4096)
        connection.close()

    threading.Thread(target=hang_up, daemon=True).start()
    monkeypatch.setattr(utils, "ENDPOINT_MAPPER_PORT", server.getsockname()[1])
    told = []
    icpr.talk(REQUEST, told.append)
    assert told == [{"failed": "ConnectionError: the connection was closed"}]


def test_finding_the_port(monkeypatch):
    def tower(port):
        def floor(cls, **values):
            item = cls()
            for name, value in values.items():
                item[name] = value
            return item.getData()

        interface = floor(epm.EPMRPCInterface, InterfaceUUID=uuidtup_to_bin(utils.ICPR_INTERFACE)[:16], MajorVersion=0, MinorVersion=0)
        syntax = floor(epm.EPMRPCDataRepresentation, DataRepUuid=b"\0" * 16, MajorVersion=2, MinorVersion=0)
        protocol = floor(epm.EPMProtocolIdentifier, ProtIdentifier=epm.FLOOR_RPCV5_IDENTIFIER)
        address = floor(epm.EPMHostAddr, Ip4addr=socket.inet_aton("127.0.0.1"))
        result = epm.EPMTower()
        result["NumberOfFloors"] = 5
        result["Floors"] = interface + syntax + protocol + floor(epm.EPMPortAddr, IpPort=port) + address
        return result.getData()

    def reply(_data):
        entry = epm.twr_p_t()
        data = tower(49777)
        entry["tower_length"] = len(data)
        entry["tower_octet_string"] = data
        response = epm.ept_mapResponse()
        response["num_towers"] = 1
        response["ITowers"].append(entry)
        response["status"] = 0
        return response.getData()

    server = FakeCa(EPM, 3, reply)
    monkeypatch.setattr(utils, "ENDPOINT_MAPPER_PORT", server.port)
    assert icpr.find_port("127.0.0.1") == 49777


def test_everything_is_encrypted(monkeypatch):
    """The login is by Kerberos and the level is the one that also encrypts."""
    used = {}

    class Dce:
        def __getattr__(self, name):
            return lambda *values: used.update({name: values})

    monkeypatch.setattr(icpr, "find_port", lambda host: 1)
    monkeypatch.setattr(icpr.Transport, "get_dce_rpc", lambda self: used.update(transport=self) or Dce())
    monkeypatch.setattr(icpr.Transport, "get_socket", lambda self: Dce())
    icpr.connect(TASK)
    assert used["set_auth_type"] == (rpcrt.RPC_C_AUTHN_GSS_NEGOTIATE,)
    assert used["set_auth_level"] == (rpcrt.RPC_C_AUTHN_LEVEL_PKT_PRIVACY,)
    assert used["transport"].get_kerberos()
    assert used["transport"].get_credentials()[:3] == ("PC1$", "", "EXAMPLE.ORG")


def test_the_real_process(monkeypatch):
    """Nothing listens on the endpoint mapper's port of this address, so nothing is sent."""
    assert utils.ICPR_COMMAND == [sys.executable, "-I", "-m", "pardus_connector.enrollment.icpr"]
    exchange = talk_to_ca(REQUEST | {"host": "127.0.0.2"}, "/nonexistent")
    assert not exchange.sent
    assert "Error" in exchange.reason
