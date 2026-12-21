"""Run ``pact``: ``python3 -m pact.cli`` or the installed command."""

import gettext
import os
import sys
from collections.abc import Sequence

import click

from pact import utils as root_utils
from pact.cli import utils
from pact.cli.agent import Agent
from pact.cli.app import App
from pact.cli.commands import build
from pact.client import Client
from pact.errors import PactError
from pact.i18n import N_, resolve_language

# Click's own texts, for xgettext. Click translates them with gettext's default domain, which run() sets to pact's.
_CLICK_TEXTS = (
    N_("Usage:"),
    N_("Options"),
    N_("Commands"),
    N_("Show this message and exit."),
    N_("Error: {message}"),
    N_("Try '{command} {option}' for help."),
    N_("Missing command."),
    N_("Missing argument"),
    N_("No such command {name!r}."),
    N_("No such option: {name}"),
    N_("Option {name!r} does not take a value."),
    N_("Option {name!r} requires an argument."),
    N_("Error: {e.message}"),
)


def main() -> None:
    """The installed command ``pact``."""
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
    terminal = sys.stdin.isatty() and sys.stderr.isatty()  # questions go to standard error
    code = run(sys.argv[1:], Client(interactive=terminal), terminal, Agent())
    try:
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())  # Python flushes once more at exit
    sys.exit(code)


def run(arguments: Sequence[str], client: Client, terminal: bool, agent: Agent | None = None) -> int:
    """Run one command and return its exit code."""
    setting = _language_option(arguments)
    try:
        language, wrong = resolve_language(setting), False
    except ValueError:
        language, wrong = resolve_language(), True
    os.environ["LANGUAGE"] = language  # for Click and polkit's agent
    gettext.bindtextdomain(root_utils.TEXT_DOMAIN, str(root_utils.LOCALE_DIR))
    gettext.textdomain(root_utils.TEXT_DOMAIN)

    app = App(client, language, terminal, agent)
    try:
        if wrong:
            raise click.UsageError(app.text(N_("--language must be auto, en or tr")))
        code = build(app).main(list(arguments), prog_name="pact", standalone_mode=False)
        return code if isinstance(code, int) else utils.SUCCESS
    except click.UsageError as error:
        _show_usage_error(app, error)
        return error.exit_code
    except click.exceptions.Exit as error:
        return error.exit_code
    except (click.Abort, KeyboardInterrupt):
        app.say(N_("Aborted."), err=True)
        return utils.FAILURE
    except PactError as error:
        app.error(error)
        return utils.FAILURE
    except BrokenPipeError:  # such as `pact list | head -1`
        return utils.FAILURE
    finally:
        app.close()


def _show_usage_error(app: App, error: click.UsageError) -> None:
    """As Click does, but all of it in the user's language."""
    if error.ctx is not None:
        app.echo(error.ctx.get_usage(), err=True)
        app.echo(app.text(N_("Try '{command} {option}' for help."), command=error.ctx.command_path, option="--help"), err=True)  # fmt: skip
        app.echo("", err=True)
    if isinstance(error, click.NoSuchOption):
        message = app.text(N_("No such option: {name}"), name=error.option_name)
        if error.possibilities:
            message += " " + app.text(N_("Did you mean {options}?"), options=", ".join(sorted(error.possibilities)))
    else:
        message = error.format_message()
    app.say(N_("Error: {message}"), err=True, message=message)


def _language_option(arguments: Sequence[str]) -> str | None:
    """The value of ``--language``, which comes before the command."""
    arguments = list(arguments)
    if arguments and arguments[0].startswith("--language="):
        return arguments[0].partition("=")[2]
    if len(arguments) > 1 and arguments[0] == "--language":
        return arguments[1]
    return None


if __name__ == "__main__":
    main()
