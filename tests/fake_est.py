"""An EST server on this machine, with real TLS (#120). It answers as Debian's ``estserver`` does, and worse if a test says so."""

import base64
import contextlib
import hashlib
import http.server
import re
import ssl
import threading
from dataclasses import dataclass, field

from conftest import DER
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID

USER, PASSWORD = "estuser", "s3cret-pass"
CERTIFICATES = "application/pkcs7-mime; smime-type=certs-only"


@dataclass
class Seen:
    """A request that the server got."""

    method: str
    path: str
    login: str = field(default="", repr=False)
    certificate: x509.Certificate | None = None  # that the client logged in with
    csr: bytes = b""


class EstServer:
    """``ca`` issues the certificates, ``own_ca`` the server's own."""

    def __init__(self, pki, ca, own_ca, tls=ssl.TLSVersion.TLSv1_3, trusted=None, name="localhost"):
        self.ca, self.own_ca = ca, own_ca
        self.users = {USER: PASSWORD}
        self.challenges = ['Basic realm="estrealm"']  # what it wants from somebody without a login; empty: nothing
        self.lets_in_certificates = True  # so that they need no password
        self.answers = []  # taken instead of a certificate, one after the other: (status, headers, body), or "break"
        self.issue = {}  # options for the certificates
        self.issued = []  # each certificate, with its request
        self.seen = []
        key = pki.key()
        certificate = own_ca.issue(key, names=(name,), usage=ExtendedKeyUsageOID.SERVER_AUTH)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = tls
        context.load_cert_chain(pki.cert_file(certificate, "server.pem"), pki.key_file(key, "server-key.pem"))
        context.load_verify_locations((trusted or ca).file)
        context.verify_mode = ssl.CERT_OPTIONAL
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                server.answer(self)

            do_POST = do_GET

            def log_message(self, *_):
                pass

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def finish_request(self, request, address):
                with contextlib.suppress(OSError), context.wrap_socket(request, server_side=True) as connection:
                    super().finish_request(connection, address)

        self._server = Server(("127.0.0.1", 0), Handler)
        self.address = f"localhost:{self._server.server_port}"
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def requests(self):
        """What came with a certificate request, each as its operation."""
        return [each.path.rpartition("/")[2] for each in self.seen if each.csr]

    def answer(self, handler):
        body = handler.rfile.read(int(handler.headers.get("Content-Length", 0)))
        given = handler.connection.getpeercert(binary_form=True)
        certificate = x509.load_der_x509_certificate(given) if given else None
        seen = Seen(handler.command, handler.path, handler.headers.get("Authorization", ""), certificate, base64.b64decode(body))
        self.seen.append(seen)
        if handler.path.endswith("/cacerts"):
            return self.send(handler, 200, {"Content-Type": "application/pkcs7-mime"}, pem(self.ca.certificate))
        assert handler.headers["Content-Type"] == "application/pkcs10"
        if self.challenges and not (certificate is not None and self.lets_in_certificates):
            if not seen.login:
                return self.send(handler, 401, {"WWW-Authenticate": self.challenges})
            if not self.knows(seen):
                return self.send(handler, 401, {}, b"Error 401: Unauthorized\n")
        answer = self.answers.pop(0) if self.answers else "issue"
        if answer == "break":
            return handler.connection.close()
        if answer == "issue":
            request = x509.load_der_x509_csr(seen.csr)
            names = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            options = {"names": names.get_values_for_type(x509.DNSName)} | self.issue
            self.issued.append((self.ca.issue(request, **options), request))
            answer = 200, {"Content-Type": CERTIFICATES}, pem(self.issued[-1][0])
        return self.send(handler, *answer)

    def knows(self, seen):
        """Whether somebody's login is right."""
        scheme, _, rest = seen.login.partition(" ")
        if scheme == "Basic":
            user, _, password = base64.b64decode(rest).decode().partition(":")
            return self.users.get(user) == password
        found = re.findall(r'(\w+)=(?:"((?:[^"\\]|\\.)*)"|([^,\s]+))', rest)
        values = {key: re.sub(r"\\(.)", r"\1", quoted) or plain for key, quoted, plain in found}
        name = {"SHA-256": "sha256"}.get(values.get("algorithm"), "md5")

        def digest(*parts):
            return hashlib.new(name, ":".join(parts).encode()).hexdigest()

        user = values["username"].encode("latin-1").decode()
        secret = digest(user, values["realm"], self.users.get(user, "?"))
        middle = [values["nonce"]] + ([values["nc"], values["cnonce"], values["qop"]] if "qop" in values else [])
        return values["uri"] == seen.path and values["response"] == digest(secret, *middle, digest(seen.method, seen.path))

    @staticmethod
    def send(handler, status, headers, body=b""):
        handler.send_response(status)
        for name, value in headers.items():
            for each in value if isinstance(value, list) else [value]:
                handler.send_header(name, each)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)


def pem(*certificates):
    """Certificates as EST sends them: PKCS#7 in base64, without the lines of PEM around it."""
    return base64.encodebytes(pkcs7.serialize_certificates(list(certificates), DER))
