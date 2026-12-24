"""Asking for a password in a terminal.

On a desktop, polkit's own window asks. In a text console or over SSH nobody
would, and polkit would refuse at once, so ``pardus-connector`` starts polkit's terminal
agent, as ``systemctl`` does. With ``--fallback`` it stays out of the way of a
desktop's window.
"""

import logging
import os
import select
import subprocess
import sys
import termios

from pardus_connector.cli import utils

log = logging.getLogger(__name__)


class Agent:
    """polkit's terminal agent, for this process only. ``start`` may be called more than once."""

    def __init__(self) -> None:
        self._process: subprocess.Popen | None = None
        self._terminal: list | None = None
        self._tried = False

    def start(self) -> None:
        """Start the agent and wait until polkit knows it. Never raises: without it, polkit refuses what needs a password."""
        if self._tried or os.geteuid() == 0:  # root needs no password
            return
        self._tried = True
        try:
            self._terminal = termios.tcgetattr(sys.stdin.fileno())
        except (OSError, ValueError, termios.error):
            self._terminal = None
        ready, notify = os.pipe()
        try:
            self._process = subprocess.Popen(
                [utils.AGENT, "--fallback", "--process", str(os.getpid()), "--notify-fd", str(notify)],
                pass_fds=[notify],
            )
        except OSError as error:
            log.debug("could not start %s: %s", utils.AGENT, error)
        finally:
            os.close(notify)
        if self._process is not None:
            select.select([ready], [], [], utils.AGENT_TIMEOUT)  # the agent closes its end when it is ready, or ends
        os.close(ready)

    def stop(self) -> None:
        """Stop the agent, and show what is typed again if it was stopped while someone was typing a password."""
        if self._process is None:
            return
        self._process.terminate()
        try:
            self._process.wait(utils.AGENT_TIMEOUT)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()
        self._process = None
        if self._terminal is not None:
            try:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, self._terminal)
            except (OSError, ValueError, termios.error):
                pass
