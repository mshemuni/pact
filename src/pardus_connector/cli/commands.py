"""The commands of ``pardus-connector``.

They are built for each run, in the user's language: Click takes help texts
when a command is made.
"""

import dataclasses
import os
import pwd
import shlex
from collections.abc import Mapping

import click

from pardus_connector import utils as root_utils
from pardus_connector.backends import Target
from pardus_connector.backends import utils as backends_utils
from pardus_connector.backends.utils import State
from pardus_connector.cli import utils
from pardus_connector.cli.app import App
from pardus_connector.cli.settings import Command, SettingsCommand, ask, describe, given, secrets
from pardus_connector.client import ConnectorInfo, Defaults, Directory, ProfileInfo
from pardus_connector.connectors import Connector, Problem
from pardus_connector.connectors.utils import Scope
from pardus_connector.enrollment import utils as enrollment_utils
from pardus_connector.errors import InvalidProfile, NoCertificateRequest, PardusConnectorError, ProfileNotFound
from pardus_connector.frontends import authorities
from pardus_connector.frontends import fields as shared_fields
from pardus_connector.frontends import notices, policies
from pardus_connector.frontends import utils as frontends_utils
from pardus_connector.frontends.utils import Checker, Fixer
from pardus_connector.i18n import N_
from pardus_connector.profiles import Profile

def build(app: App) -> click.Group:
    """The command ``pardus-connector`` with its subcommands."""
    _ = app.text
    metavar = _(N_("[OPTIONS]"))
    name = click.argument("name", metavar=_(N_("NAME")))
    any_name = click.argument("name", metavar=_(N_("[NAME]")), required=False)

    @click.group(
        help=_(N_("Manage 802.1X network authentication.")),
        options_metavar=metavar,
        subcommand_metavar=_(N_("COMMAND [ARGUMENTS]...")),
    )
    # main() reads it before the commands are built. Here it is only documented.
    @click.option(
        "--language", metavar="auto|en|tr", expose_value=False,
        help=_(N_("The language of this command's output. By default, the one in the settings files, or else the system's.")),
    )  # fmt: skip
    def main() -> None:
        pass

    def command(name: str, help: str, cls: type[Command] = Command):  # type: ignore[no-untyped-def]
        return main.command(name, cls=cls, app=app, help=_(help), options_metavar=metavar)

    # --- looking ------------------------------------------------------------------------------

    @command("list", N_("List every profile and its status."))
    def list_() -> None:
        infos = app.call(app.client.profiles)
        if not infos:
            app.say(N_("There are no profiles."))
            return
        app.table(
            (N_("NAME"), N_("NETWORK"), N_("FOR"), N_("CONNECTOR"), N_("STATUS")),
            [
                (
                    info.name,
                    app.texts.network(info.target),
                    app.texts.owner(info),
                    info.connector or "?",
                    _(N_("{state} (broken file)"), state=app.texts.state(info.status)) if info.broken else app.texts.state(info.status),
                )
                for info in infos
            ],
        )

    @command("status", N_("Show the status of one profile, or of all."))
    @any_name
    def status(name: str | None) -> None:
        if name is not None:
            found = app.call(app.client.status, name)
            app.echo(app.texts.status(found))
            info = _find(app, name) if found.refused else None
            what_to_do = _what_to_do(app, dataclasses.replace(info, status=found)) if info is not None else None
            if what_to_do:
                app.echo(what_to_do)
            return
        infos = app.call(app.client.profiles)
        if not infos:
            app.say(N_("There are no profiles."))
            return
        app.table(
            (N_("NAME"), N_("STATUS"), N_("REASON")),
            [(info.name, app.texts.state(info.status), app.texts.reason(info.status)) for info in infos],
        )
        for info in infos:
            what_to_do = _what_to_do(app, info)
            if what_to_do:
                app.echo(f"{info.name}: {what_to_do}")

    @command("show", N_("Show a profile's settings, without its secrets."))
    @name
    def show(name: str) -> None:
        profile = app.ask_daemon(app.client.read, name)
        info = app.connectors().get(profile.connector)
        label = info.text(info.label, app.language) if info is not None else profile.connector
        app.say(N_("Name: {name}"), name=profile.name)
        app.say(N_("Network: {network}"), network=app.texts.network(profile.target))
        app.say(N_("For: {owner}"), owner=app.texts.owner(profile))
        app.say(N_("Connector: {label} ({connector})"), label=label, connector=profile.connector)
        fields = {field.name: field for field in info.fields} if info is not None else {}
        for key, value in profile.settings.items():
            field = fields.get(key)
            if field is None or field.secret:  # the daemon never sends a secret; don't rely on it
                continue
            app.echo(f"{info.text(field.label, app.language)} ({key}): {app.texts.value(value)}")  # type: ignore[union-attr]

    @command("connectors", N_("List the installed connectors, or one connector's settings."))
    @any_name
    def connectors(name: str | None) -> None:
        if name is None:
            app.table(
                (N_("CONNECTOR"), N_("DESCRIPTION"), N_("FOR")),
                [
                    (info.name, info.text(info.label, app.language), app.texts.scopes(info))
                    for info in app.connectors().values()
                ],
            )
            return
        info = _connector(app, name, None)
        app.echo(f"{info.text(info.label, app.language)} ({info.name})")
        app.say(N_("For: {owner}"), owner=app.texts.scopes(info))
        for field in info.fields:
            secret = " (" + _(N_("secret")) + ")" if field.secret else ""
            choices = f" ({', '.join(field.choices)})" if field.choices else ""
            app.echo(f"  {field.name}{secret}{choices}: {describe(app, info, field)}")

    # --- changing -----------------------------------------------------------------------------

    def profile_options(function):  # type: ignore[no-untyped-def]
        for option in reversed(
            [
                click.option("--wired", metavar=_(N_("INTERFACE")), help=_(N_("The cable network on this interface, such as eno1."))),
                click.option("--wifi", metavar="SSID", help=_(N_("The Wi-Fi network with this name."))),
                click.option("--machine", is_flag=True, help=_(N_("The profile is for the machine itself."))),
                click.option("--user", metavar=_(N_("USER")), help=_(N_("The profile is for this user."))),
                click.option("--any-user", is_flag=True, help=_(N_("The profile is for every user without one of their own."))),
                click.option("--connector", metavar=_(N_("CONNECTOR")), help=_(N_("The way to authenticate; `pardus-connector connectors` lists them."))),
                click.option("--secrets-stdin", is_flag=True, help=_(N_("Read secrets from standard input, as SETTING=VALUE lines."))),
                click.option("--yes", is_flag=True, help=_(N_("Take what Active Directory has for the CA's missing settings without asking."))),
            ]
        ):  # fmt: skip
            function = option(function)
        return function

    @command(
        "create",
        N_("Create a profile and apply it. It is for you, unless you say for whom. In a terminal, you are asked for the settings that are missing."),
        cls=SettingsCommand,
    )  # fmt: skip
    @name
    @profile_options
    def create(name: str, connector: str | None, secrets_stdin: bool, yes: bool, **options: object) -> None:
        target, owner = _target(app, options), _owner(app, options)
        if target is None:
            raise click.UsageError(_(N_("give the network with --wired or --wifi")))
        if connector is None:
            names = ", ".join(app.connectors())
            raise click.UsageError(_(N_("give the connector with --connector: {names}"), names=names))
        if _find(app, name) is not None:
            raise click.UsageError(_(N_("there is already a profile named {name}; use `pardus-connector change`"), name=name))
        info = _connector(app, connector, name)
        scope, user = owner if owner is not None else (Scope.USER, _me())
        settings = given(app, info, options)
        defaults = _defaults(app, info, target, name)
        taken = {key: value for key, value in defaults.values.items() if key not in settings}
        _say_defaults(app, info, defaults, taken)
        settings = taken | settings | secrets(app, info, options, secrets_stdin)
        settings |= _looked_up(app, info, settings, yes)
        if app.terminal:
            for field in info.fields:
                if field.required and Connector.is_missing(settings.get(field.name)):
                    settings[field.name] = ask(app, info, field)
        profile = Profile(name=name, target=target, scope=scope, user=user, connector=connector, settings=settings)
        profile = _complete(app, info, profile)
        try:
            app.change(app.client.save, profile)
        except (*backends_utils.LOGIN_ERRORS, *frontends_utils.NO_CERTIFICATE_ERRORS) as error:
            app.error(error)
            if _find(app, name) is not None:
                if isinstance(error, frontends_utils.NO_CERTIFICATE_ERRORS):
                    app.say(N_("The profile is stored, and pardus-connector asks for its certificate again every day. `pardus-connector certificate` shows how that goes."), err=True)  # fmt: skip
                else:
                    app.say(N_("The profile is stored. Correct it with `pardus-connector change`, or remove it with `pardus-connector delete`."), err=True)
            raise click.exceptions.Exit(utils.FAILURE) from None
        app.say(N_("Created profile {name} for {owner}."), name=name, owner=app.texts.owner(profile))
        _say_status(app, name)

    @command(
        "change",
        N_("Change the given settings of a profile and apply it. Everything else stays, stored secrets included."),
        cls=SettingsCommand,
    )
    @name
    @profile_options
    @click.option(
        "--clear", metavar=_(N_("SETTING")), multiple=True,
        help=_(N_("Remove an optional setting, such as server_name. Can be given more than once.")),
    )  # fmt: skip
    def change(name: str, connector: str | None, secrets_stdin: bool, yes: bool, clear: tuple[str, ...], **options: object) -> None:  # fmt: skip
        target, owner = _target(app, options), _owner(app, options)
        settings_given = any(value is not None and value is not False for value in options.values())
        if not (target or owner or connector or secrets_stdin or clear or settings_given):
            raise click.UsageError(_(N_("nothing to change was given")))
        old = app.ask_daemon(app.client.read, name)
        info = _connector(app, connector or old.connector, name)
        fields = {field.name: field for field in info.fields}
        settings = dict(old.settings)
        if info.name != old.connector:
            settings = shared_fields.kept(settings, _connector(app, old.connector, name), info)
        for key in clear:
            field = fields.get(key)
            if field is None:
                raise InvalidProfile([Problem(key, N_("unknown setting"))], name=name)
            if field.secret:
                raise click.UsageError(_(N_("a stored secret can only be replaced, not cleared: {name}"), name=key))
            settings.pop(key, None)
        new = given(app, info, options)
        defaults = _defaults(app, info, target or old.target, name)
        settings |= new | secrets(app, info, options, secrets_stdin)
        scope, user = owner if owner is not None else (old.scope, old.user)
        profile = Profile(
            name=name, target=target or old.target, scope=scope, user=user, connector=info.name, settings=settings
        )
        profile = _locked(app, info, profile, defaults, {*new, *clear})
        profile = _completed_from_directory(app, info, profile, defaults, yes)
        profile = _complete(app, info, profile)
        changed = app.change(app.client.save, profile)
        app.say(N_("Changed profile {name}.") if changed else N_("Profile {name} was already like this."), name=name)
        _say_status(app, name)

    @command("apply", N_("Apply a stored profile again."))
    @name
    def apply(name: str) -> None:
        changed = app.change(app.client.apply, name)
        app.say(N_("Applied profile {name}.") if changed else N_("Profile {name} is up to date."), name=name)
        _say_status(app, name)

    @command("connect", N_("Try to connect with a profile now."))
    @name
    def connect(name: str) -> int:
        if app.change(app.client.connect, name):
            app.say(N_("Connected with profile {name}."), name=name)
            return utils.SUCCESS
        app.say(N_("The network of profile {name} isn't there: the cable is out, or the Wi-Fi network is out of range."), name=name, err=True)  # fmt: skip
        return utils.FAILURE

    @command("delete", N_("Delete a profile."))
    @name
    @click.option("--yes", is_flag=True, help=_(N_("Delete without asking.")))
    def delete(name: str, yes: bool) -> int:
        info = _find(app, name)
        if info is None:
            raise ProfileNotFound(name=name)
        if not yes:
            if not app.terminal:
                raise click.UsageError(_(N_("nobody can be asked here; use --yes to delete the profile")))
            if not _confirm(app, info):
                app.say(N_("Nothing was deleted."), err=True)
                return utils.FAILURE
        if not app.ask_daemon(app.client.delete, name):
            raise ProfileNotFound(name=name)
        app.say(N_("Deleted profile {name}."), name=name)
        return utils.SUCCESS

    # --- certificates that pardus-connector requests itself ------------------------------------------------------

    @main.group(
        "certificate",
        help=_(N_("Show the certificates that pardus-connector requested itself: when they expire, and how renewing them goes.")),
        invoke_without_command=True,
        options_metavar=metavar,
        subcommand_metavar=_(N_("[COMMAND] [ARGUMENTS]...")),
    )
    @click.pass_context
    def certificate(ctx: click.Context) -> None:
        if ctx.invoked_subcommand is not None:
            return
        infos = app.call(app.client.certificates)
        if not infos:
            app.say(N_("No profile uses a certificate that pardus-connector requests itself."))
        for number, info in enumerate(infos):
            if number:
                app.echo("")
            title, lines = notices.certificate(app.texts, info)
            app.echo(title)
            for line in lines:
                app.echo(f"  {line}")

    @certificate.command(
        "renew", cls=Command, app=app, options_metavar=metavar,
        help=_(N_("Renew the certificates now, and use the new ones. The old ones stay in use until then.")),
    )  # fmt: skip
    @click.option("--due", is_flag=True, help=_(N_("Renew only those that need it, as the daily run does.")))
    def renew(due: bool) -> None:
        infos = app.call(app.client.certificates)
        if not due and not infos:
            app.say(N_("No profile uses a certificate that pardus-connector requests itself."))
            return
        users = not due and any(info.user for info in infos)
        if app.change(app.client.renew, due):
            app.say(N_("The certificate was renewed."))
        elif not users:
            app.say(N_("No certificate needs to be renewed yet."))
        if users:
            app.say(N_("The certificates of users are renewed while their user is at the screen and the domain can be reached."))

    @certificate.command(
        "authorities", cls=Command, app=app, options_metavar=metavar,
        help=_(N_("List the certification authorities in Active Directory, with the templates for logging a computer in to a network.")),
    )  # fmt: skip
    @click.option("--all", "everything", is_flag=True, help=_(N_("Also list the templates that don't fit, and why.")))
    @click.option("--controller", metavar=_(N_("HOST")), default="", help=_(N_("Ask this domain controller. Without it, the first one that answers is asked.")))  # fmt: skip
    def list_authorities(everything: bool, controller: str) -> None:
        directory = _directory(app, controller)
        app.say(N_("Domain controller: {controller}"), controller=directory.controller)
        if not directory.authorities:
            app.say(N_("Active Directory lists no certification authority, or this PC may not see it."))
            return
        for item in directory.authorities:
            title, lines = authorities.authority(app.texts, item, everything)
            app.echo("")
            app.echo(title)
            for line in lines:
                app.echo(f"  {line}")
        app.echo("")
        app.say(N_("Whether this PC may use a template is only known for sure when it asks the CA."))

    @certificate.command(
        "clear", cls=Command, app=app, options_metavar=metavar,
        help=_(N_("End a certificate request that got no clear answer, so that pardus-connector can make another. First look at the CA: if it issued a certificate for the request, revoke it.")),
    )  # fmt: skip
    @any_name
    @click.option("--user", metavar=_(N_("USER")), help=_(N_("The request is for the certificate of this user.")))
    def clear(name: str | None, user: str | None) -> None:
        pending = [
            info for info in app.call(app.client.certificates)
            if info.requested and (name is None or name in info.profiles) and (user is None or _same_account(info.user, user))
        ]  # fmt: skip
        if len(pending) > 1:
            names = ", ".join(info.profiles[0] + (f" --user {info.user}" if info.user else "") for info in pending)
            raise click.UsageError(_(N_("several requests are pending; give the profile of one: {names}"), names=names))
        if pending:
            name, user = name or pending[0].profiles[0], pending[0].user
        elif name is None:
            raise NoCertificateRequest
        app.ask_daemon(app.client.clear_request, name, user or "")
        if user:
            app.say(N_("The request is over. pardus-connector makes another while {user} is at the screen and the domain can be reached."), user=user)  # fmt: skip
        else:
            app.say(N_("The request is over. pardus-connector requests another certificate in its daily run, or now with `pardus-connector certificate renew`."))

    # --- Group Policy (todo.md 1.6) ------------------------------------------------------------------

    @command(
        "policy",
        N_("Show what Group Policy in Active Directory says about 802.1X, and which profiles it would give. It changes nothing."),
    )
    @click.option("--all", "everything", is_flag=True, help=_(N_("Also list the policies that aren't about cable or Wi-Fi.")))
    @click.option("--controller", metavar=_(N_("HOST")), default="", help=_(N_("Ask this domain controller. Without it, the first one that answers is asked.")))  # fmt: skip
    def show_policies(everything: bool, controller: str) -> None:
        report = app.ask_daemon(app.client.policies, _controller(app, controller))
        connectors = app.connectors()
        for line in policies.summary(app.texts, report):
            app.echo(line)
        for item in report.networks:
            app.echo("")
            _say_part(app, policies.network(app.texts, item), "")
            for each in item.profiles:
                _say_part(app, policies.profile(app.texts, each, connectors), "  ")
        app.echo("")
        if not report.networks:
            app.say(N_("No policy for this PC is about cable or Wi-Fi."))
        others = policies.others(app.texts, report, everything)
        if others:
            app.say(N_("Policies that aren't used:"))
            for line in others:
                app.echo(f"  {line}")
        app.say(N_("This only shows the policies. No profile was made or changed."))

    # --- fixing known problems (todo.md 1.5) ---------------------------------------------------------

    @main.group(
        "fix",
        help=_(N_("Correct a known problem outside pardus-connector, after asking. Each needs an administrator.")),
        options_metavar=metavar,
        subcommand_metavar=_(N_("COMMAND [ARGUMENTS]...")),
    )
    def fix() -> None:
        pass

    @fix.command(
        "dns-hostname", cls=Command, app=app, options_metavar=metavar,
        help=_(N_("Give this machine its full DNS name in Active Directory, where it has only its short name or none. The certificate's name is taken from there.")),
    )  # fmt: skip
    @click.option("--yes", is_flag=True, help=_(N_("Correct it without asking.")))
    def dns_hostname(yes: bool) -> int:
        found = app.ask_daemon(app.client.dns_name)
        if found.is_right:
            app.say(N_("Active Directory already has {name} as the DNS name of {account}. Nothing was changed."), name=found.found, account=found.account)  # fmt: skip
            return utils.SUCCESS
        app.say(
            N_("The DNS name of {account} in Active Directory is {found}, but must be {expected}."),
            account=found.account, found=found.found or "-", expected=found.expected,
        )  # fmt: skip
        if not yes:
            if not app.terminal:
                raise click.UsageError(_(N_("nobody can be asked here; use --yes to correct it")))
            if not _yes(app, app.text(N_("Change it in Active Directory to {expected}?"), expected=found.expected)):
                app.say(N_("Nothing was changed."), err=True)
                return utils.FAILURE
        if app.ask_daemon(app.client.fix_dns_name):
            app.say(N_("Active Directory now has {expected} as the DNS name of {account}. Request the certificate with `pardus-connector certificate renew`."), expected=found.expected, account=found.account)  # fmt: skip
        else:
            app.say(N_("Active Directory already has {name} as the DNS name of {account}. Nothing was changed."), name=found.expected, account=found.account)  # fmt: skip
        return utils.SUCCESS

    @fix.command(
        "samba-password", cls=Command, app=app, options_metavar=metavar,
        help=_(N_("Give Samba a current copy of this machine's password, which logging in with the computer account needs on a machine joined with SSSD. This can change the password in Active Directory.")),
    )  # fmt: skip
    @click.option("--yes", is_flag=True, help=_(N_("Correct it without asking.")))
    def samba_password(yes: bool) -> int:
        copy = app.ask_daemon(app.client.samba_password)
        if copy.is_right:
            app.say(N_("Samba has a current copy of the password of {account}, and SSSD keeps it so. Nothing was changed."), account=copy.account)  # fmt: skip
            return utils.SUCCESS
        app.say(N_("To give Samba a current copy of the password of {account}, this will be changed:"), account=copy.account)
        if copy.password:
            app.say(N_("- the password of {account} in Active Directory: it gets a new one, which is written to {keytab} and {database}"), account=copy.account, keytab=enrollment_utils.KEYTAB, database=root_utils.SAMBA_SECRETS)  # fmt: skip
        if copy.section:
            app.say(N_("- {path}: {name} = true in [{section}], so that SSSD keeps the copy current"), path=root_utils.SSSD_CONFIG, name=root_utils.SSSD_UPDATE_SAMBA, section=copy.section)  # fmt: skip
        for each in copy.settings:
            app.say(N_("- {path}: {name} = {expected} (now: {found})"), path=root_utils.SAMBA_CONFIG, name=each.name, expected=each.expected, found=each.found or "-")  # fmt: skip
        if copy.password or copy.section:
            app.say(N_("SSSD is restarted afterwards. The files are backed up first."))
        else:
            app.say(N_("The files are backed up first."))
        if not yes:
            if not app.terminal:
                raise click.UsageError(_(N_("nobody can be asked here; use --yes to correct it")))
            if not _yes(app, _(N_("Change all of this?"))):
                app.say(N_("Nothing was changed."), err=True)
                return utils.FAILURE
        app.ask_daemon(app.client.fix_samba_password)
        app.say(N_("Samba has a current copy of the password of {account} now, and SSSD keeps it so."), account=copy.account)
        return utils.SUCCESS

    # --- checking --------------------------------------------------------------------------------

    @command(
        "check",
        N_("Look for problems, and change nothing. Without a name, it checks the profiles you may change without an administrator's password."),
    )  # fmt: skip
    @any_name
    def check(name: str | None) -> int:
        left_out: list[str] = []
        infos = app.call(app.client.profiles)
        if name is not None:
            names = [name]
        else:
            names = [info.name for info in infos if info.own or os.geteuid() == 0]
            left_out = [info.name for info in infos if info.name not in names]
        found = False
        for each in names:
            try:
                problems = app.ask_daemon(app.client.check, app.ask_daemon(app.client.read, each))
            except InvalidProfile as error:
                problems = list(error.problems)
            except PardusConnectorError as error:
                if name is not None:
                    raise
                app.say(N_("{name}: could not be checked"), name=each)
                app.error(error)
                found = True
                continue
            wrong = [problem for problem in problems if not problem.locked]
            if wrong:
                found = True
                app.say(N_("{name}: has problems"), name=each)
                app.problems(wrong)
            else:
                app.say(N_("{name}: no problems found"), name=each)
            warning = notices.lock_warning(app.texts, each, problems)
            if warning:
                app.echo(warning, err=True)
            info = next((info for info in infos if info.name == each), None)
            what_to_do = _what_to_do(app, info) if info is not None else None
            if what_to_do:
                app.say(N_("Warning: the network refused the last login with {name}. {what_to_do}"), err=True, name=each, what_to_do=what_to_do)  # fmt: skip
        if name is None and not names:
            app.say(N_("You have no profiles to check."))
        if left_out:
            app.say(N_("Not checked, because that needs an administrator: {names}"), names=", ".join(left_out))
        _warn_about_certificates(app)
        for warning in notices.group_warnings(app.texts):
            app.echo(warning, err=True)
        return utils.FAILURE if found else utils.SUCCESS

    return main


# --- what the commands share ---------------------------------------------------------------------


def _me() -> str:
    """The account running the command."""
    return pwd.getpwuid(os.getuid()).pw_name


def _same_account(name: str, other: str) -> bool:
    """Whether both name the same account, such as ``alice`` and ``alice@example.org``."""
    try:
        return name == other or pwd.getpwnam(name).pw_uid == pwd.getpwnam(other).pw_uid
    except (KeyError, ValueError):
        return False


def _find(app: App, name: str) -> ProfileInfo | None:
    return next((info for info in app.call(app.client.profiles) if info.name == name), None)


def _what_to_do(app: App, info: ProfileInfo) -> str | None:
    """What the user can do about a profile whose last login the network refused (#81), or ``None``."""
    return app.texts.what_to_do(info, app.connectors().get(info.connector or "")) if info.is_refused else None


def _connector(app: App, connector: str, profile: str | None) -> ConnectorInfo:
    info = app.connectors().get(connector)
    if info is not None:
        return info
    if profile is None:
        raise click.UsageError(app.text(N_("no connector named {connector} is installed"), connector=connector))
    problem = Problem("connector", N_("no connector named {connector} is installed"), {"connector": connector})
    raise InvalidProfile([problem], name=profile)


def _target(app: App, options: dict[str, object]) -> Target | None:
    """The network given with ``--wired`` or ``--wifi``, taken out of ``options``."""
    wired, wifi = options.pop("wired"), options.pop("wifi")
    if wired is not None and wifi is not None:
        raise click.UsageError(app.text(N_("give only one of --wired and --wifi")))
    try:
        if wired is not None:
            return Target.wired(str(wired))
        if wifi is not None:
            return Target.wifi(str(wifi))
    except ValueError:
        raise click.UsageError(app.text(N_("not a valid interface or network name"))) from None
    return None


def _owner(app: App, options: dict[str, object]) -> tuple[Scope, str | None] | None:
    """Whom the profile is for, if that was given, taken out of ``options``."""
    machine, user, any_user = options.pop("machine"), options.pop("user"), options.pop("any_user")
    if sum((bool(machine), user is not None, bool(any_user))) > 1:
        raise click.UsageError(app.text(N_("give only one of --machine, --user and --any-user")))
    if machine:
        return Scope.MACHINE, None
    if any_user:
        return Scope.USER, None
    if user is None:
        return None
    if not Checker.is_user_name(user):  # an empty one would mean any user
        raise click.UsageError(app.text(N_("not a valid user name")))
    return Scope.USER, str(user)


def _defaults(app: App, info: ConnectorInfo, target: Target, name: str) -> Defaults:
    """What an administrator set for new profiles (#128). Raises ``InvalidProfile`` if no profile can be saved now."""
    defaults = app.call(app.client.defaults, info.name, target.kind)
    if defaults.problems:
        raise InvalidProfile(defaults.problems, name=name)
    return defaults


def _locked(app: App, info: ConnectorInfo, profile: Profile, defaults: Defaults, touched: set[str]) -> Profile:
    """A changed profile with the values that an administrator has locked since it was saved (Q104).

    Only the daemon can tell which ones differ, as it alone can read a
    profile's copies of files. What the user just gave stays, for the daemon to refuse.
    """
    if not defaults.locked:
        return profile
    differing = {problem.field for problem in app.ask_daemon(app.client.check, profile)}
    taken = {key: defaults.values[key] for key in sorted((defaults.locked & differing) - touched)}
    if taken:
        app.say(N_("An administrator locked these settings, so the profile gets their values:"))
        for line in notices.from_administrator(app.texts, info, defaults, taken):
            app.echo(f"  {line}")
    return dataclasses.replace(profile, settings={**profile.settings, **taken})


def _completed_from_directory(app: App, info: ConnectorInfo, profile: Profile, defaults: Defaults, yes: bool) -> Profile:
    """A changed profile with the CA's settings that it lacks, such as after ``--clear ca_host`` or with another connector."""
    settings = dict(profile.settings)
    taken = {key: defaults.values[key] for key in authorities.missing(info, settings) if key in defaults.values}
    _say_defaults(app, info, defaults, taken)
    settings |= taken
    settings |= _looked_up(app, info, settings, yes)
    return dataclasses.replace(profile, settings=settings)


def _say_defaults(app: App, info: ConnectorInfo, defaults: Defaults, taken: Mapping[str, object]) -> None:
    if taken:
        app.say(N_("Set by an administrator, for new profiles:"))
        for line in notices.from_administrator(app.texts, info, defaults, taken):
            app.echo(f"  {line}")


def _controller(app: App, name: str) -> str:
    if name and not enrollment_utils.Checker.is_host_name(name):
        raise click.UsageError(app.text(N_("the domain controller must be a host name, such as dc1.example.org")))
    return name


def _directory(app: App, controller: str) -> Directory:
    return app.ask_daemon(app.client.authorities, _controller(app, controller))


def _say_part(app: App, part: tuple[str, list[str]], indent: str) -> None:
    title, lines = part
    app.echo(indent + title)
    for line in lines:
        app.echo(f"{indent}  {line}")


def _looked_up(app: App, info: ConnectorInfo, settings: Mapping[str, object], yes: bool) -> dict[str, object]:
    """What Active Directory has for the CA's settings that are missing (#124), once the user has seen it and agreed.

    Where there is a choice, they are told to give the option. If Active
    Directory can't be asked, the settings can still be typed in.
    """
    if not authorities.missing(info, settings):
        return {}
    controller = settings.get("controller")
    try:
        directory = _directory(app, "" if Connector.is_missing(controller) else str(controller))
    except frontends_utils.LOOKUP_ERRORS as error:
        app.say(N_("The missing settings of the CA couldn't be looked up: {reason}"), reason=error.message(app.language), err=True)  # fmt: skip
        return {}
    choice = authorities.choose(info, settings, directory)
    if choice.open:
        option, options = f"--{choice.open.replace('_', '-')}", ", ".join(map(shlex.quote, choice.options))
        raise click.UsageError(app.text(N_("Active Directory has more than one that fits; choose with {option}: {options}. `pardus-connector certificate authorities` shows them."), option=option, options=options))  # fmt: skip
    if choice.authority is None:
        app.say(N_("Active Directory lists no CA that fits, or this PC may not see it. `pardus-connector certificate authorities --all` shows what there is."), err=True)  # fmt: skip
        return {}
    app.say(N_("Found in Active Directory, at {controller}:"), controller=directory.controller)
    for line in authorities.found(app.texts, info, choice):
        app.echo(f"  {line}")
    if "template" in choice.settings:
        app.say(N_("Whether this PC may use the template is only known for sure when it asks the CA."))
    if not yes:
        if not app.terminal:
            raise click.UsageError(app.text(N_("nobody can be asked here; use --yes to take these settings, or give your own")))
        if not _yes(app, app.text(N_("Use these settings?"))):
            app.say(N_("Nothing was stored. You can give your own with the options."), err=True)
            raise click.exceptions.Exit(utils.FAILURE)
    return dict(choice.settings)


def _complete(app: App, info: ConnectorInfo, profile: Profile) -> Profile:
    """In a terminal, ask for the settings that turn out to be needed, such as the password of an encrypted key.

    Which ones are needed can depend on the others, and only the daemon knows
    the stored secrets, so it is asked after each round. A setting that was
    given but is wrong is an error, not a question.
    """
    if not app.terminal:
        return profile
    fields = {field.name: field for field in info.fields}
    while True:
        problems = app.ask_daemon(app.client.check, profile)
        if not problems:
            return profile
        if any(p.field not in fields or not Connector.is_missing(profile.settings.get(p.field)) for p in problems):
            raise InvalidProfile(problems, name=profile.name)
        app.problems(problems, err=True)
        answers = {p.field: ask(app, info, fields[p.field]) for p in problems}
        profile = dataclasses.replace(profile, settings={**profile.settings, **answers})


def _confirm(app: App, info: ProfileInfo) -> bool:
    """Ask whether to delete a profile."""
    question = app.text(N_("Delete profile {name}, {network}, for {owner}?"), name=info.name, network=app.texts.network(info.target), owner=app.texts.owner(info))  # fmt: skip
    return _yes(app, question)


def _yes(app: App, question: str) -> bool:
    """Ask yes or no, in the user's language or in English. The default is no."""
    yes, no = app.text(N_("yes")), app.text(N_("no"))
    while True:
        answer = click.prompt(
            Fixer.to_printable(f"{question} [{yes}/{no}]"), default="", show_default=False, err=True
        )
        word = answer.strip().lower()
        if word in ("yes", "y", yes, yes[0]):
            return True
        if word in ("", "no", "n", no, no[0]):
            return False


def _say_status(app: App, name: str) -> None:
    """How a profile does after a change. That it can't be told is no failure of the change."""
    try:
        status = app.call(app.client.status, name)
    except PardusConnectorError:
        return
    if status.state is not State.NOT_CONFIGURED:  # "no authentication" has nothing to connect with
        app.say(N_("Status: {status}"), status=app.texts.status(status))


def _warn_about_certificates(app: App) -> None:
    try:
        infos = app.call(app.client.certificates)
    except PardusConnectorError as error:  # what was checked is still worth showing
        app.error(error)
        return
    for warning in notices.certificate_warnings(app.texts, infos):
        app.echo(warning, err=True)
