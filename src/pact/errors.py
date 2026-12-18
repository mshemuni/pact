"""pact's errors. Every failure is a ``PactError`` (todo.md 1.9)."""

from typing import ClassVar


class _Values(dict):
    """Shows a placeholder for a value the caller didn't give, instead of failing."""

    def __missing__(self, key: str) -> str:
        return f"<{key}?>"


class PactError(Exception):
    """Base class of every pact error.

    Each client shows an error in its own language, so an error carries a
    ``code`` and its ``values``, not only a finished sentence (todo.md 3.5).
    ``str(error)`` is the English message, for logs, which are always in
    English (Q29).

    Values never hold a password, key or other secret: they end up in logs
    and are sent to every client.
    """

    code: ClassVar[str] = "pact-error"
    template: ClassVar[str] = "pact failed"

    def __init__(self, **values: object) -> None:
        self.values: dict[str, object] = values
        super().__init__(self.template.format_map(_Values(values)))


class AuthenticationFailed(PactError):
    """802.1X authentication was refused. Values: ``interface``, ``reason``."""

    code = "authentication-failed"
    template = "802.1X authentication failed on {interface}: {reason}"


class AuthenticationTimeout(PactError):
    """The switch or access point didn't answer in time. Values: ``interface``, ``seconds``."""

    code = "authentication-timeout"
    template = "802.1X authentication on {interface} got no answer within {seconds} seconds"


class CommandFailed(PactError):
    """A system tool such as ``nmcli`` failed. Values: ``command``, ``status``, ``output``.

    ``output`` is the tool's error output. pact never passes secrets as
    arguments, so the command line is safe to show.
    """

    code = "command-failed"
    template = "{command} failed with exit status {status}: {output}"


class BackupFailed(PactError):
    """A system file couldn't be backed up, so the change must not go ahead. Values: ``path``, ``reason``."""

    code = "backup-failed"
    template = "could not back up {path}, so it was not changed: {reason}"
