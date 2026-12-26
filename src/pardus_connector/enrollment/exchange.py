"""Talking to a CA in a process of its own (todo.md 1.6).

A CA that doesn't answer, or an answer that upsets a library, then can't hold
up or harm the daemon. The process gets its task as one JSON object on standard
input, because everybody can read a program's arguments. It writes one JSON
object per line:

- ``{"sending": true}``, right before a request is sent. If this is missing,
  the CA never got it. ``{"sending": false}`` takes it back, once the CA surely
  didn't take the request;
- ``{"answer": {…}}``, the CA's answer as it is;
- ``{"failed": "…"}``, what went wrong, in English.
"""

import json
import os
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from pardus_connector.enrollment import utils
from pardus_connector.enrollment.utils import Fixer


@dataclass(frozen=True)
class Exchange:
    """What came of a conversation with the CA."""

    sent: bool  # whether the request may have reached the CA
    answer: Mapping[str, object] | None = field(default=None, repr=False)
    reason: str = ""  # what went wrong, if there is no answer


def run_process(command: Sequence[str], task: Mapping[str, object], variables: Mapping[str, str] | None = None) -> Exchange:
    """Give ``task`` to a process, for at most ``utils.CA_TIMEOUT`` seconds. The task may hold a secret; nothing here logs it."""
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace", env=dict(os.environ) | {"LC_ALL": "C.UTF-8"} | dict(variables or {}),
        )  # fmt: skip
    except OSError as error:
        return Exchange(sent=False, reason=error.strerror or str(error))
    with process:
        late = False
        try:
            output, errors = process.communicate(json.dumps(task), timeout=utils.CA_TIMEOUT)
        except subprocess.TimeoutExpired:
            late = True
            process.kill()
            # Reads the rest too, so a "sending" from the last moment isn't missed.
            output, errors = process.communicate()
        except BaseException:
            process.kill()
            raise
    return _read_exchange(output, errors, late)


def _read_exchange(output: str, errors: str, late: bool) -> Exchange:
    """What the process told, line by line."""
    sent, answer, reason = False, None, ""
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue  # cut off when the process was stopped
        if not isinstance(event, dict):
            continue
        if "sending" in event:
            sent = event["sending"] is not False
        answer = event.get("answer", answer)
        reason = event.get("failed", reason)
    if answer is None and not reason:
        if late:
            reason = f"no answer within {utils.CA_TIMEOUT} seconds"
        else:
            # The last line of a traceback says what was wrong, such as a missing python3-impacket.
            reason = (errors.strip().splitlines() or ["it ended without an answer"])[-1]
    return Exchange(sent, answer, Fixer.to_line(reason))
