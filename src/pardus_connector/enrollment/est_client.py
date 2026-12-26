"""The conversation with an EST server, over HTTPS (RFC 7030, todo.md 1.8, Q96).

This runs as a process of its own, ``python3 -I -m pardus_connector.enrollment.est_client``, which
``pardus_connector.enrollment.est`` starts and ends; ``pardus_connector.enrollment.exchange``
says what it reads and writes. Its task has ``host`` and ``port``, ``path``,
``ca`` (the certificates that the server's own has to lead to, as PEM text),
and what it may log in with: ``certificate`` and ``key`` (files), ``user`` and
``password``. With ``csr`` (base64) it requests a certificate, and without it
only finds out whether the server lets it in.

The server's certificate is checked before anything is sent, against ``ca`` and
the host's name, and nothing turns that off. The user name and the password are
sent only if the server asks for them, and only once: a server may lock an
account after a few wrong ones.
"""

import base64
import hashlib
import http.client
import json
import secrets
import ssl
import sys
from collections.abc import Callable, Iterable, Mapping
from urllib.request import parse_http_list, parse_keqv_list

from pardus_connector.enrollment import utils

Tell = Callable[[dict[str, object]], None]


def talk(task: Mapping[str, object], tell: Tell) -> None:
    """Do the task, and ``tell`` what happens."""
    try:
        answer, challenges = ask(task, tell)
        login = None
        if answer["status"] == http.client.UNAUTHORIZED and task.get("password"):
            method = "POST" if "csr" in task else "GET"
            login = authorization(challenges, method, str(task["path"]), str(task["user"]), str(task["password"]))
        if login is not None:
            tell({"sending": False})  # the server wants a login first, so it didn't take the request
            answer, challenges = ask(task, tell, login)
            answer["logged_in"] = not _is_stale(challenges)
        tell({"answer": answer})
    except ssl.SSLError as error:
        if _is_about_the_login(error.reason or ""):
            # The server didn't take the PC's certificate. With TLS 1.3 that shows only after the request was sent.
            tell({"sending": False})
        tell({"failed": _why(error)})
    except Exception as error:  # whatever a damaged answer leads to
        tell({"failed": _why(error)})


def ask(task: Mapping[str, object], tell: Tell, login: str | None = None) -> tuple[dict[str, object], list[str]]:
    """Send the request over a new connection. Return the server's answer, and what logins it takes."""
    connection = http.client.HTTPSConnection(
        str(task["host"]), int(str(task["port"])), timeout=utils.CONNECT_TIMEOUT, context=tls(task)
    )
    try:
        connection.connect()  # with the check of the server's certificate
        # The CA may take its time to answer. Whoever started this process sets the limit; this is for when they are gone.
        connection.sock.settimeout(utils.CA_TIMEOUT)
        headers = {"User-Agent": "pardus-connector", "Accept": "*/*"} | ({"Authorization": login} if login else {})
        if "csr" in task:
            headers |= {"Content-Type": "application/pkcs10", "Content-Transfer-Encoding": "base64"}
            body = base64.encodebytes(base64.b64decode(str(task["csr"])))
            tell({"sending": True})
            connection.request("POST", str(task["path"]), body, headers)
        else:
            connection.request("GET", str(task["path"]), headers=headers)
        response = connection.getresponse()
        data = response.read(utils.EST_ANSWER_MAX + 1)
        if len(data) > utils.EST_ANSWER_MAX:
            raise ValueError("the answer is too long")
        answer: dict[str, object] = {
            "status": response.status,
            "phrase": response.reason,
            "type": response.headers.get_content_type(),
            "retry_after": response.headers.get("Retry-After", ""),
            "location": response.headers.get("Location", ""),
            "body": base64.b64encode(data).decode(),
        }
        return answer, response.headers.get_all("WWW-Authenticate") or []
    finally:
        connection.close()


def tls(task: Mapping[str, object]) -> ssl.SSLContext:
    """How the connection is made: the server is always checked, for its name too."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # it has both checks turned on
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # The file may hold the CA right above the server's certificate, without the root above that.
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    context.load_verify_locations(cadata=str(task["ca"]))
    if task.get("certificate"):
        context.load_cert_chain(str(task["certificate"]), str(task["key"]))
    return context


# --- logging in with a user name and a password -------------------------------------------------------


def authorization(challenges: Iterable[str], method: str, path: str, user: str, password: str) -> str | None:
    """The login for the best of what the server takes: Digest (RFC 7616) before Basic (RFC 7617). ``None`` if neither."""
    offers = {}
    for challenge in challenges:
        scheme, _, rest = challenge.strip().partition(" ")
        if scheme.lower() == "basic":
            offers["basic"] = {}
        elif scheme.lower() == "digest":
            values = parse_keqv_list([item for item in parse_http_list(rest) if "=" in item])
            algorithm = values.get("algorithm", "MD5").upper()
            ways = [way.strip() for way in values.get("qop", "auth").split(",")]
            if algorithm in utils.DIGEST_ALGORITHMS and "auth" in ways and "nonce" in values:
                offers[algorithm] = values
    for algorithm, name in utils.DIGEST_ALGORITHMS.items():  # the best first
        if algorithm in offers:
            return _digest(offers[algorithm], algorithm, name, method, path, user, password)
    if "basic" in offers:
        return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
    return None


def _digest(
    challenge: Mapping[str, str], algorithm: str, name: str, method: str, path: str, user: str, password: str
) -> str:
    def digest(*parts: str) -> str:
        return hashlib.new(name, ":".join(parts).encode(), usedforsecurity=False).hexdigest()

    realm, nonce, count, own = challenge.get("realm", ""), challenge["nonce"], "00000001", secrets.token_hex(16)
    secret, what = digest(user, realm, password), digest(method, path)
    values = {"username": user, "realm": realm, "nonce": nonce, "uri": path}
    if "qop" in challenge:
        values |= {"response": digest(secret, nonce, count, own, "auth", what), "cnonce": own}
    else:  # RFC 2069
        values["response"] = digest(secret, nonce, what)
    if "opaque" in challenge:
        values["opaque"] = challenge["opaque"]
    quoted = [f'{key}="{_quoted(value)}"' for key, value in values.items()]
    plain = ["qop=auth", f"nc={count}"] if "qop" in challenge else []
    plain += [f"algorithm={algorithm}"] if "algorithm" in challenge else []
    return "Digest " + ", ".join(quoted + plain)


def _quoted(text: str) -> str:
    # http.client writes headers in Latin-1, and servers expect UTF-8 (RFC 7616, charset).
    return text.replace("\\", "\\\\").replace('"', '\\"').encode().decode("latin-1")


def _is_stale(challenges: Iterable[str]) -> bool:
    """Whether the server only wants the same login once more, because it took too long."""
    return any("stale=true" in challenge.lower().replace(" ", "").replace('"', "") for challenge in challenges)


def _is_about_the_login(reason: str) -> bool:
    """Whether the server ended the connection while logging in. After any other alert, it may have the request."""
    return "ALERT" in reason and any(word in reason for word in utils.TLS_LOGIN_ALERTS)


def _why(error: Exception) -> str:
    if isinstance(error, ssl.SSLCertVerificationError):
        return f"the server's certificate can't be trusted: {error.verify_message or error}"
    if isinstance(error, TimeoutError):
        return "the server doesn't answer"
    if isinstance(error, OSError) and error.strerror:
        return error.strerror
    return f"{type(error).__name__}: {error}"


def main() -> None:
    output = sys.stdout
    sys.stdout = sys.stderr  # nothing but the events may get in between

    def tell(event: dict[str, object]) -> None:
        print(json.dumps(event), file=output, flush=True)

    talk(json.load(sys.stdin), tell)


if __name__ == "__main__":
    main()
