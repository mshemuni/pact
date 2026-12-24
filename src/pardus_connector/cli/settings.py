"""A connector's settings on the command line.

The daemon lists each connector's fields (todo.md 2.3), and this turns them
into options, so a third-party connector needs no code here. A field
``server_name`` gives ``--server-name TEXT``. A secret gives ``--ask-password``,
which takes no value: every local user can read a command's arguments, so a
secret is typed when asked for, or comes on standard input.
"""

from collections.abc import Iterable, Mapping
from pathlib import Path

import click

from pardus_connector.cli import utils
from pardus_connector.cli.app import App
from pardus_connector.cli.utils import Checker, Fixer
from pardus_connector.client import ConnectorInfo
from pardus_connector.connectors import Connector, Field, Problem
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.errors import InvalidProfile, PardusConnectorError
from pardus_connector.i18n import N_

class SettingOption(click.Option):
    """An option for a field. ``key`` is where its value is kept: never the name of one of the CLI's own options."""

    def __init__(self, flag: str, key: str, **attributes: object) -> None:
        super().__init__([flag, "value"], **attributes)  # type: ignore[arg-type]
        self.name = key


class Command(click.Command):
    """A command that doesn't repeat extra arguments: one could be a password someone tried to give."""

    def __init__(self, *arguments: object, app: App, **attributes: object) -> None:
        attributes["context_settings"] = {"allow_extra_args": True}
        super().__init__(*arguments, **attributes)  # type: ignore[arg-type]
        self.app = app

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        rest = super().parse_args(ctx, args)
        if rest and not ctx.resilient_parsing:
            ctx.fail(self.app.text(N_("too many arguments")))
        return rest


class SettingsCommand(Command):
    """A command that also takes an option for every field of the installed connectors.

    All connectors' options are accepted while reading the command line, and
    the daemon refuses those that the profile's connector doesn't have.
    """

    def __init__(self, *arguments: object, app: App, **attributes: object) -> None:
        super().__init__(*arguments, app=app, **attributes)
        self._options: list[click.Parameter] | None = None
        self._error: PardusConnectorError | None = None

    def get_params(self, ctx: click.Context) -> list[click.Parameter]:
        params = super().get_params(ctx)
        if self._options is None:
            taken = {flag for param in params for flag in param.opts}
            try:
                self._options = list(_options(self.app, taken))
            except PardusConnectorError as error:  # --help still works without the daemon
                self._options, self._error = [], error
        return [*params, *self._options]

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        try:
            return super().parse_args(ctx, args)
        except click.UsageError:
            if self._error is not None:  # perhaps an option that the daemon would have told about
                raise self._error from None
            raise

    def invoke(self, ctx: click.Context) -> object:
        if self._error is not None:
            raise self._error
        return super().invoke(ctx)

    def format_options(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        """pardus-connector's own options first, then each connector's."""
        records = [param.get_help_record(ctx) for param in super().get_params(ctx)]
        with formatter.section(self.app.text(N_("Options"))):
            formatter.write_dl([record for record in records if record is not None])
        if self._error is not None:
            formatter.write_paragraph()
            formatter.write_text(self.app.text(N_("The connectors' options are missing here: {reason}"), reason=self._error.message(self.app.language)))  # fmt: skip
            return
        flags = {param.name: param.opts[0] for param in self.get_params(ctx) if isinstance(param, SettingOption)}
        for info in self.app.connectors().values():
            rows = []
            for field in info.fields:
                if field.secret:
                    rows.append((flags[utils.ASKED_PREFIX + field.name], describe(self.app, info, field)))
                else:
                    rows.append((f"{flags[utils.GIVEN_PREFIX + field.name]} {_metavar(self.app, field)}", describe(self.app, info, field)))  # fmt: skip
            if rows:
                title = self.app.text(N_("Settings of {connector}"), connector=info.name)
                with formatter.section(title):
                    formatter.write_dl(rows)


def _options(app: App, taken: set[str]) -> Iterable[click.Parameter]:
    """One option per field name, whichever connectors have it."""
    seen = set()
    for info in app.connectors().values():
        for field in info.fields:
            key = (utils.ASKED_PREFIX if field.secret else utils.GIVEN_PREFIX) + field.name
            if key in seen:
                continue
            seen.add(key)
            prefix = "--ask-" if field.secret else "--"
            flag = prefix + field.name.replace("_", "-")
            if flag in taken:  # pardus-connector's own option, or a field with nearly the same name
                flag = f"{prefix}setting-{field.name}"
            taken.add(flag)
            if field.secret:
                yield SettingOption(flag, key, is_flag=True)
            else:
                yield SettingOption(flag, key, metavar=_metavar(app, field))


def _metavar(app: App, field: Field) -> str:
    return "|".join(field.choices) if field.choices else app.text(utils.METAVARS[field.kind])


def describe(app: App, info: ConnectorInfo, field: Field) -> str:
    """A field's label and help, and whether it is required or has a default."""
    label = info.text(field.label, app.language).rstrip(".") + "."
    notes = []
    if field.required:
        notes.append(app.text(N_("required")))
    if field.default is not None:
        notes.append(app.text(N_("default: {default}"), default=shown(app, field.default)))
    note = f"[{'; '.join(notes)}]" if notes else ""
    return " ".join(part for part in (label, info.text(field.help, app.language), note) if part)


def shown(app: App, value: object) -> str:
    """A setting's value for people."""
    if isinstance(value, bool):
        return app.text(N_("yes")) if value else app.text(N_("no"))
    return str(value)


# --- reading what was given ------------------------------------------------------------------


def given(app: App, info: ConnectorInfo, options: Mapping[str, object]) -> dict[str, object]:
    """The settings given as options, each with its field's type. Raises ``InvalidProfile`` listing the wrong ones."""
    fields = {field.name: field for field in info.fields}
    settings: dict[str, object] = {}
    problems = []
    for key, value in options.items():
        if not key.startswith(utils.GIVEN_PREFIX) or value is None:
            continue
        name = key.removeprefix(utils.GIVEN_PREFIX)
        field = fields.get(name)
        if field is None or field.secret:
            problems.append(Problem(name, N_("unknown setting")))
            continue
        try:
            settings[name] = typed(app, field, str(value))
        except ValueError:
            problems.append(_wrong(field))
    if problems:
        raise InvalidProfile(problems, name=options.get("name"))
    return settings


def typed(app: App, field: Field, text: str) -> object:
    """What was typed, as the field's type. Raises ``ValueError``."""
    if field.kind is FieldKind.BOOLEAN:
        word = text.strip().lower()
        for value in (True, False):
            if word == shown(app, value).lower():
                return value
        return Fixer.to_boolean(text)
    if field.kind is FieldKind.NUMBER:
        return Fixer.to_number(text)
    if field.kind is FieldKind.CHOICE and text not in field.choices:
        raise ValueError("not one of the choices")
    if field.kind is FieldKind.FILE and text.strip():
        return str(Path(text).expanduser()) if text.startswith("~") else text
    return text


def _wrong(field: Field) -> Problem:
    if field.kind is FieldKind.BOOLEAN:
        return Problem(field.name, N_("must be yes or no"))
    if field.kind is FieldKind.NUMBER:
        return Problem(field.name, N_("must be a number"))
    return Problem(field.name, N_("must be one of: {choices}"), {"choices": ", ".join(field.choices)})


def secrets(app: App, info: ConnectorInfo, options: Mapping[str, object], from_stdin: bool) -> dict[str, object]:
    """The secrets asked for with ``--ask-…`` or given on standard input."""
    fields = {field.name: field for field in info.fields if field.secret}
    asked = [key.removeprefix(utils.ASKED_PREFIX) for key, value in options.items() if key.startswith(utils.ASKED_PREFIX) and value]
    unknown = [Problem(name, N_("unknown setting")) for name in asked if name not in fields]
    if unknown:
        raise InvalidProfile(unknown, name=options.get("name"))
    if from_stdin:
        if asked:
            raise click.UsageError(app.text(N_("--secrets-stdin and the --ask options can't be used together")))
        if app.terminal:  # it would show what is typed
            raise click.UsageError(app.text(N_("--secrets-stdin is for scripts; in a terminal, use the --ask options")))
        return _from_stdin(app, fields)
    if asked and not app.terminal:
        raise click.UsageError(app.text(N_("nobody can be asked for a secret here; use --secrets-stdin")))
    return {name: ask(app, info, fields[name]) for name in asked}


def _from_stdin(app: App, fields: Mapping[str, Field]) -> dict[str, object]:
    """``field=value`` lines. An error names only the line, because the line may hold a secret."""
    found: dict[str, object] = {}
    data = click.get_binary_stream("stdin").read()
    for number, line in enumerate(data.split(b"\n"), start=1):
        line = line.removesuffix(b"\r")
        if not line.strip():
            continue
        name, equals, value = line.partition(b"=")
        try:
            field, secret = name.decode().strip(), value.decode()
        except UnicodeDecodeError:
            field, secret = "", ""
        if not equals or field not in fields or field in found or not secret:
            names = ", ".join(sorted(fields)) or "-"
            raise click.UsageError(app.text(N_("line {line} of standard input must be SETTING=VALUE, once for each of: {names}"), line=number, names=names))  # fmt: skip
        found[field] = secret
    return found


# --- asking -------------------------------------------------------------------------------------------


def ask(app: App, info: ConnectorInfo, field: Field) -> object:
    """Ask for one setting until the answer fits. A secret isn't shown while it is typed."""
    label = info.text(field.label, app.language)
    if field.help:
        app.echo(info.text(field.help, app.language), err=True)
    if field.choices:
        label += f" ({', '.join(field.choices)})"
    while True:
        answer = click.prompt(Fixer.to_printable(label), hide_input=field.secret, err=True, type=str)
        if Connector.is_missing(answer):
            continue
        if field.secret:
            if Checker.is_secret(answer):
                return answer
            app.say(N_("can't hold control characters, or start or end with a space"), err=True)
            continue
        try:
            return typed(app, field, answer)
        except ValueError:
            app.echo(_wrong(field).message(app.language), err=True)
