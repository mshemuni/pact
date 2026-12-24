"""What every command shares: the daemon's client, the language, and printing."""

import threading
from collections.abc import Callable, Iterable, Sequence
from typing import TypeVar

import click

from pardus_connector.backends import Status
from pardus_connector.backends.utils import TargetKind
from pardus_connector.cli.agent import Agent
from pardus_connector.cli.utils import Fixer
from pardus_connector.client import Client, ConnectorInfo, ProfileInfo
from pardus_connector.connectors import Problem
from pardus_connector.connectors.utils import Scope
from pardus_connector.errors import InvalidProfile, PardusConnectorError
from pardus_connector.i18n import N_, translate
from pardus_connector.profiles import Profile

Answer = TypeVar("Answer")


class App:
    """One run of ``pardus-connector``. ``terminal`` tells whether someone is there to answer questions."""

    def __init__(self, client: Client, language: str, terminal: bool, agent: Agent | None = None) -> None:
        self.client = client
        self.language = language
        self.terminal = terminal
        self._agent = agent
        self._connectors: dict[str, ConnectorInfo] | None = None

    # --- asking the daemon -----------------------------------------------------------------

    def call(self, function: Callable[..., Answer], *arguments: object) -> Answer:
        """Call the client. Ctrl+C ends the wait, which GLib alone doesn't allow."""
        answers: list[Answer] = []
        errors: list[BaseException] = []

        def work() -> None:
            try:
                answers.append(function(*arguments))
            except BaseException as error:  # noqa: BLE001 - raised again below
                errors.append(error)

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        thread.join()
        if errors:
            raise errors[0]
        return answers[0]

    def ask_daemon(self, function: Callable[..., Answer], *arguments: object) -> Answer:
        """Call a method that polkit may ask a password for."""
        if self.terminal and self._agent is not None:
            self._agent.start()
        return self.call(function, *arguments)

    def change(self, function: Callable[..., Answer], *arguments: object) -> Answer:
        """Call a method that may wait for a login."""
        if self.terminal:
            self.say(N_("Working; a login can take a minute or two…"), err=True)
        try:
            return self.ask_daemon(function, *arguments)
        except KeyboardInterrupt:
            self.say(N_("Stopped waiting. pardus-connector's service may still finish the change."), err=True)
            raise

    def connectors(self) -> dict[str, ConnectorInfo]:
        """The installed connectors by name, asked for once."""
        if self._connectors is None:
            self._connectors = {info.name: info for info in self.call(self.client.connectors)}
        return self._connectors

    def close(self) -> None:
        if self._agent is not None:
            self._agent.stop()

    # --- printing ----------------------------------------------------------------------------------

    def text(self, text: str, **values: object) -> str:
        """One of pardus-connector's texts in the user's language."""
        return translate(text, self.language, values=values or None)

    def echo(self, text: str, err: bool = False) -> None:
        """Print a finished text, whose lines are made safe for the terminal."""
        click.echo("\n".join(Fixer.to_printable(line) for line in text.split("\n")), err=err)

    def say(self, text: str, err: bool = False, **values: object) -> None:
        """Print one of pardus-connector's texts in the user's language."""
        self.echo(self.text(text, **values), err=err)

    def table(self, titles: Sequence[str], rows: Iterable[Sequence[str]]) -> None:
        lines = [[Fixer.to_printable(cell) for cell in row] for row in ([self.text(t) for t in titles], *rows)]
        widths = [max(len(line[i]) for line in lines) for i in range(len(titles))]
        for line in lines:
            click.echo("  ".join(cell.ljust(width) for cell, width in zip(line, widths, strict=True)).rstrip())

    def error(self, error: PardusConnectorError) -> None:
        """An error, with every problem of an invalid profile and its setting (Q37)."""
        self.echo(self.text(N_("Error: {message}"), message=error.message(self.language)), err=True)
        if isinstance(error, InvalidProfile):
            self.problems(error.problems, err=True)

    def problems(self, problems: Iterable[Problem], err: bool = False) -> None:
        for problem in problems:
            self.echo(f"  {problem.field}: {problem.message(self.language)}", err=err)

    # --- describing ----------------------------------------------------------------------------------

    def network(self, profile: Profile | ProfileInfo) -> str:
        if profile.target is None:
            return "?"
        template = N_("{name} (cable)") if profile.target.kind is TargetKind.WIRED else N_("{name} (Wi-Fi)")
        return self.text(template, name=profile.target.name)

    def owner(self, profile: Profile | ProfileInfo) -> str:
        if profile.scope is None:
            return "?"
        if profile.scope is Scope.MACHINE:
            return self.text(N_("the machine"))
        return profile.user if profile.user is not None else self.text(N_("any user"))

    def state(self, status: Status | None) -> str:
        return self.text(status.state) if status is not None else self.text(N_("unknown"))
