r"""Reading policies' files from a domain controller's share, with the machine's Kerberos ticket.

As with the CA (``pardus_connector.enrollment.icpr``), impacket runs in a process of its
own, so an answer that upsets it can't hold up or harm the daemon. The process
gets a task as JSON and gives JSON back:

    {"host": "dc1.example.org", "name": "PC1$", "realm": "EXAMPLE.ORG", "paths": ["\\\\example.org\\sysvol\\…"]}
    {"path": "\\\\example.org\\sysvol\\…", "data": "…"}      one line for each file; "data" is null if there is none
    {"failed": "why it ended"}

``KRB5CCNAME`` names the ticket cache, which already holds the ticket for the
share. impacket could get it itself, but not every Kerberos server accepts how
it asks (Samba's doesn't).
"""

import base64
import binascii
import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping

from pardus_connector.enrollment.kerberos import Account
from pardus_connector.enrollment.utils import Fixer
from pardus_connector.group_policy import utils

# Gives the files at these paths, by path: ``None`` for one that doesn't exist. Raises ``OSError`` with the reason.
Fetcher = Callable[[str, Account, Iterable[str], str], dict[str, bytes | None]]


def fetch_files(controller: str, account: Account, paths: Iterable[str], cache: str) -> dict[str, bytes | None]:
    """Read files from the controller's share, for at most ``utils.FILES_TIMEOUT`` seconds."""
    task = {"host": controller, "name": account.name, "realm": account.realm, "paths": list(paths)}
    try:
        process = subprocess.run(
            utils.FILES_COMMAND, input=json.dumps(task), capture_output=True, encoding="utf-8", errors="replace",
            env=dict(os.environ) | {"LC_ALL": "C.UTF-8", "KRB5CCNAME": cache}, timeout=utils.FILES_TIMEOUT, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise OSError(f"no answer within {utils.FILES_TIMEOUT} seconds") from None
    return read_answer(process.stdout, process.stderr, task["paths"])


def read_answer(output: str, errors: str, paths: list[str]) -> dict[str, bytes | None]:
    """What the process told. Raises ``OSError`` if a file is missing in it."""
    files: dict[str, bytes | None] = {}
    reason = (errors.strip().splitlines() or ["it ended without an answer"])[-1]  # such as a missing python3-impacket
    for line in output.splitlines():
        try:
            event = json.loads(line)
            if "failed" in event:
                reason = str(event["failed"])
            else:
                data = event["data"]
                files[event["path"]] = None if data is None else base64.b64decode(data, validate=True)
        except (ValueError, TypeError, KeyError, binascii.Error):
            continue
    if not files.keys() >= set(paths):
        raise OSError(Fixer.to_line(reason))
    return files


def read_files(task: Mapping, tell: Callable[[Mapping[str, object]], None]) -> None:
    """In the process: log in to the share and read each file."""
    from impacket.nt_errors import STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND
    from impacket.smbconnection import SessionError, SMBConnection

    try:
        connection = SMBConnection(task["host"], task["host"], timeout=utils.CONNECT_TIMEOUT)
        connection.kerberosLogin(task["name"], "", task["realm"], useCache=True)
        for path in task["paths"]:
            where = utils.SHARE_PATH.fullmatch(path)
            if where is None or ".." in path:
                raise ValueError(f"not a path of a policy: {path!r}")
            parts, size = [], 0

            def take(part: bytes, parts: list[bytes] = parts) -> None:
                nonlocal size
                size += len(part)
                if size > utils.REGISTRY_MAX:
                    raise ValueError(f"a file is larger than {utils.REGISTRY_MAX} bytes")
                parts.append(part)

            try:
                connection.getFile(where[1], where[2], take)
            except SessionError as error:
                if error.getErrorCode() not in (STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND):
                    raise
                tell({"path": path, "data": None})
            else:
                tell({"path": path, "data": base64.b64encode(b"".join(parts)).decode()})
        connection.close()
    except Exception as error:  # impacket raises all kinds
        tell({"failed": f"{type(error).__name__}: {error}"})


def main() -> None:
    output = sys.stdout
    sys.stdout = sys.stderr  # nothing but the lines described above may get in between
    read_files(json.load(sys.stdin), lambda event: print(json.dumps(event), file=output, flush=True))


if __name__ == "__main__":
    main()
