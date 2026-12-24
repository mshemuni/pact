"""What wpa_supplicant logged about a login: the only record of why 802.1X failed (#29)."""

import logging
import os
import subprocess
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass

from pardus_connector.backends import utils

log = logging.getLogger(__name__)

# Both take a time in seconds since the epoch, and give the messages since then. The log also takes when to stop.
SupplicantLog = Callable[[float, float], str]
SupplicantFeed = Callable[[float], AbstractContextManager[Iterable[str]]]


@dataclass(frozen=True)
class Result:
    returncode: int
    stdout: str
    stderr: str


def run_command(command: list[str], stdin: str | None = None) -> Result:
    """Run a command without a shell, in English so its output can be parsed.

    The locale is ``C.UTF-8``: in plain ``C``, nmcli prints every non-ASCII
    character as ``?``, in names, paths and secrets alike.

    Output that isn't UTF-8 is no error: nmcli's editor echoes a long password
    in lines of a fixed width, and may cut a character in two there (#108).
    """
    given = None if stdin is None else stdin.encode()
    process = subprocess.run(command, input=given, capture_output=True, env=_environment(), check=False)
    return Result(process.returncode, _text(process.stdout), _text(process.stderr))


def checks_private_files() -> bool | None:
    """Whether NetworkManager reads a named user's certificates and keys as that user (CVE-2025-9615, #83).

    It asks NetworkManager's helper whether it knows the command for that,
    without arguments, so no file is read. A backported fix keeps the old
    version number, so the version can't tell. ``None`` when this can't tell
    either. The helper on disk is the one the next start of NetworkManager
    uses, so an update that the running NetworkManager doesn't have yet
    counts too: its profiles would stop working at the next restart.
    """
    helper = next((path for path in utils.NM_DAEMON_HELPERS if path.is_file()), None)
    if helper is None:
        return None
    try:
        result = run_command([str(helper)], utils.HELPER_READ_AS_USER + "\0")
    except OSError as error:
        log.warning("can't run %s: %s", helper, error)
        return None
    if result.returncode == utils.HELPER_MISSING_ARGUMENTS:
        return True
    if result.returncode == utils.HELPER_UNKNOWN_COMMAND:
        return False
    log.warning("%s gave exit status %d, so it isn't known whether NetworkManager checks a user's files", helper, result.returncode)  # fmt: skip
    return None


def read_supplicant_log(since: float, until: float) -> str:
    """What wpa_supplicant wrote to the journal from ``since`` until ``until``, when the login ended."""
    run_command(["journalctl", "--sync"])  # so the latest messages are in it
    return run_command([*_journal(since), "--until", f"@{until + utils.JOURNAL_DELAY:.6f}"]).stdout


@contextmanager
def follow_supplicant_log(since: float) -> Iterator[Iterable[str]]:
    """What wpa_supplicant writes to the journal from ``since`` on, line by line as it comes.

    The lines end with the ``with`` block, or before that if the journal can't be read.
    """
    try:
        process = subprocess.Popen(
            [*_journal(since), "--no-tail", "--follow"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            encoding="utf-8", errors="replace", env=_environment(),
        )  # fmt: skip
    except OSError as error:
        log.warning("can't follow wpa_supplicant's messages, so a refusal takes longer to notice: %s", error)
        yield ()
        return
    try:
        yield process.stdout or ()
    finally:
        process.terminate()
        process.wait()


def refuses_us(reason: str | None) -> bool:
    """Whether what ``refusal`` said means that the network refused this machine's login (#73).

    Not when this machine didn't accept the server: that says nothing about its own certificate.
    """
    return bool(reason) and not str(reason).startswith(utils.SERVER_NOT_ACCEPTED)


def refusal(messages: Iterable[str], device: str, ended: bool = False) -> str | None:
    """Why 802.1X was refused on ``device``, or ``None`` if it wasn't, e.g. when nobody answered.

    NetworkManager reports both the same way. ``messages`` are lines of
    wpa_supplicant's control interface. It reads no further than the first
    refusal, so they may still be coming in.

    With ``ended``, they are all the messages of a login that has failed, and a
    missing success counts too (Q80, #73). A RADIUS policy refuses a certificate
    only after the TLS handshake, and wpa_supplicant 2.10 drops that refusal
    without a message. What shows is that this machine accepted the server's
    certificate, and then nothing. A server that stopped answering at that
    moment looks the same, and counts as a refusal as well.
    """
    started, accepted, reason = False, False, "the login was refused"
    for line in messages:
        interface, _, event = line.rstrip("\n").partition(": ")
        if interface != device:
            continue
        if event.startswith("CTRL-EVENT-EAP-STARTED"):
            started = True
        elif event.startswith("CTRL-EVENT-EAP-PEER-CERT depth=0 "):  # the server's own; the CA's have a higher one
            accepted = True
        elif event.startswith("CTRL-EVENT-EAP-SUCCESS"):
            accepted = False  # that login worked, so what comes later is another
        elif event.startswith("CTRL-EVENT-EAP-TLS-CERT-ERROR"):
            accepted = False  # its name, for example, is only checked after the message above
            reason = f"{utils.SERVER_NOT_ACCEPTED} ({_cert_error(event)})"
        elif event.startswith("CTRL-EVENT-EAP-FAILURE") and started:
            return reason  # without a start, wpa_supplicant only gave up waiting
    return utils.NO_SUCCESS if ended and accepted else None


def _journal(since: float) -> list[str]:
    return ["journalctl", "--quiet", "--no-pager", "--output", "cat", "--unit", "wpa_supplicant", "--since", f"@{since:.6f}"]


def _text(output: bytes) -> str:
    return output.decode(errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def _environment() -> dict[str, str]:
    return {name: value for name, value in os.environ.items() if name != "LANGUAGE"} | {"LC_ALL": "C.UTF-8"}


def _cert_error(event: str) -> str:
    """The text in ``err='…'`` at the end of wpa_supplicant's certificate error."""
    return event.partition(" err='")[2].removesuffix("'") or "unknown error"
