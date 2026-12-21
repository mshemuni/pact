"""What wpa_supplicant logged about a login: the only record of why 802.1X failed (#29)."""

import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass

SupplicantLog = Callable[[float], str]


@dataclass(frozen=True)
class Result:
    returncode: int
    stdout: str
    stderr: str


def run_command(command: list[str], stdin: str | None = None) -> Result:
    """Run a command without a shell, in English so its output can be parsed.

    The locale is ``C.UTF-8``: in plain ``C``, nmcli prints every non-ASCII
    character as ``?``, in names, paths and secrets alike.
    """
    env = {name: value for name, value in os.environ.items() if name != "LANGUAGE"}
    process = subprocess.run(
        command, input=stdin, capture_output=True, encoding="utf-8", env={**env, "LC_ALL": "C.UTF-8"}, check=False
    )
    return Result(process.returncode, process.stdout, process.stderr)


def read_supplicant_log(since: float) -> str:
    """What wpa_supplicant wrote to the journal since ``since``, in seconds since the epoch."""
    run_command(["journalctl", "--sync"])  # so the latest messages are in it
    options = ["--quiet", "--no-pager", "--output", "cat", "--unit", "wpa_supplicant", "--since", f"@{since:.6f}"]
    return run_command(["journalctl", *options]).stdout


def refusal(messages: str, device: str) -> str | None:
    """Why 802.1X was refused on ``device``, or ``None`` if it wasn't, e.g. when nobody answered.

    NetworkManager reports both the same way. These messages are part of
    wpa_supplicant's control interface.
    """
    started, reason = False, "the login was refused"
    for line in messages.split("\n"):
        interface, _, event = line.partition(": ")
        if interface != device:
            continue
        if event.startswith("CTRL-EVENT-EAP-STARTED"):
            started = True
        elif event.startswith("CTRL-EVENT-EAP-TLS-CERT-ERROR"):
            reason = f"the server's certificate was not accepted ({_cert_error(event)})"
        elif event.startswith("CTRL-EVENT-EAP-FAILURE") and started:
            return reason  # without a start, wpa_supplicant only gave up waiting
    return None


def _cert_error(event: str) -> str:
    """The text in ``err='…'`` at the end of wpa_supplicant's certificate error."""
    return event.partition(" err='")[2].removesuffix("'") or "unknown error"
