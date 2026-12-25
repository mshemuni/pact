"""What the GUI's window and the TUI's main screen do with the profiles (#118, #119).

``Desk`` knows which profile is shown, asks the daemon, and decides what
people hear about it. It draws nothing: a ``View`` does. So both front ends
behave the same, and a password is asked for at the same places.
"""

from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from pardus_connector.client import CertificateInfo, Client, ConnectorInfo, ProfileInfo
from pardus_connector.errors import AccessDenied, AuthenticationFailed, InvalidProfile, PardusConnectorError
from pardus_connector.frontends import pages
from pardus_connector.frontends.form import Form, Result, first_to_show, save, to_give_again, with_secrets
from pardus_connector.frontends.pages import Known, Page
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.frontends.work import Worker
from pardus_connector.i18n import N_
from pardus_connector.profiles import Profile


class View(Protocol):
    """What draws the desk."""

    def show_list(self, infos: Sequence[ProfileInfo], chosen: str | None) -> None:
        """Show these profiles in the list, with one of them chosen."""

    def show_page(self, page: Page) -> None:
        """Show a profile's page. A new password that is being typed stays."""

    def show_text(self, text: str, button: str = "", pressed: Callable[[], None] | None = None) -> None:
        """Show a text in place of a profile, with a button that does something about it."""

    def show_state(self) -> None:
        """Show what can be used now (``is_free``, ``info``), and whether something is going on (``busy``)."""

    def tell(self, text: str, problem: bool = False) -> None:
        """Say what happened. An empty text takes that away."""

    def confirm(self, question: str, yes: str, no: str, confirmed: Callable[[], None]) -> None:
        """Ask before something is lost."""

    def open_form(self, form: Form) -> None: ...

    def close_form(self) -> None: ...

    def forget_secrets(self) -> None:
        """Empty the fields for new passwords."""

    def place_keyboard(self, must: bool) -> None:
        """Let the keyboard get to a new password that is asked for, or else the list. If not ``must``, only if nothing has it."""


class Desk:
    """The profiles, and what can be done with them.

    ``quiet`` is a client that never has anybody asked for a password, for
    what a front end asks by itself. ``me`` is the account of whoever uses it.
    """

    def __init__(self, client: Client, quiet: Client, texts: Texts, me: str, view: View, worker: Worker) -> None:
        self.client, self.quiet, self.texts, self.me, self.worker = client, quiet, texts, me, worker
        self._view = view
        self.connectors: dict[str, ConnectorInfo] = {}
        self.profiles: dict[str, ProfileInfo] = {}
        self.certificates: Sequence[CertificateInfo] = ()
        self.chosen: str | None = None  # the profile that is shown
        self.known: dict[str, Known] = {}  # the settings that were read, of the chosen profile only
        self.form: Form | None = None  # the one that is open
        self.loaded = False
        self.loading = self._load_again = False
        self.busy = False
        self._refused = False  # the network refused what was just asked for, so its new password comes next (Q70)
        self._was_saved = False  # a form just closed, and what had the keyboard is gone with it

    @property
    def info(self) -> ProfileInfo | None:
        """The chosen profile."""
        return self.profiles.get(self.chosen or "")

    @property
    def is_free(self) -> bool:
        """Whether something can be changed now."""
        return self.loaded and not self.busy and self.form is None

    # --- the profiles ----------------------------------------------------------------------------------

    def load(self) -> None:
        """Ask for the profiles. If that is going on already, ask again afterwards, as something may have changed meanwhile."""
        if self.loading:
            self._load_again = True
            return
        self.loading, self._load_again = True, False
        self.worker.start(self._read, self.chosen, done=self._loaded, failed=self._not_loaded)

    def _read(self, name: str | None) -> tuple[dict[str, ConnectorInfo], list[ProfileInfo], list[CertificateInfo], dict[str, Known]]:
        """Everything that is shown. ``name`` is the profile that is shown now."""
        connectors = {info.name: info for info in self.quiet.connectors()}  # a package can bring another one meanwhile
        profiles = self.quiet.profiles()
        try:
            certificates = self.quiet.certificates()
        except PardusConnectorError:
            certificates = []
        info = next((info for info in profiles if info.name == name), None)
        if info is None and not self.loaded:
            info = first_to_show(profiles, connectors)
        known = {}
        # Somebody else's settings are only read again if they were shown: each refusal is written to the log.
        if info is not None and (info.own or self._was_read(info.name)):
            known[info.name] = _settings(self.quiet, info.name)
        return connectors, profiles, certificates, known

    def _was_read(self, name: str) -> bool:
        known = self.known.get(name)
        return known is not None and known.profile is not None

    def _loaded(self, answer: tuple[dict[str, ConnectorInfo], list[ProfileInfo], list[CertificateInfo], dict[str, Known]]) -> None:
        self.connectors, profiles, self.certificates, known = answer
        self.profiles = {info.name: info for info in profiles}
        first, self.loaded, self.loading = not self.loaded, True, False
        if self.chosen not in self.profiles and not self._load_again:  # or it may be a new one, which this answer is too old for
            chosen = first_to_show(profiles, self.connectors)
            self.chosen = chosen.name if chosen is not None else None
        self.known = {name: each for name, each in (self.known | known).items() if name == self.chosen}
        self._view.show_list(profiles, self.chosen)
        self._show_chosen()
        if self._load_again:
            self.load()
        elif self.form is None:
            info = self.info
            asks = info is not None and bool(to_give_again(info, self.connectors.get(info.connector or "")))
            self._view.place_keyboard(must=first or self._was_saved or (self._refused and asks))
            self._refused = self._was_saved = False

    def _not_loaded(self, error: PardusConnectorError) -> None:
        self.loading = False
        if self.loaded:
            self._view.tell(self.texts.error(error), problem=True)
        else:
            self._view.show_text(self.texts.error(error), self.texts.text(N_("Try again")), self.load)
            self._view.place_keyboard(must=False)
        if self._load_again:
            self.load()

    def choose(self, name: str) -> None:
        """Show a profile."""
        if name == self.chosen:
            return
        self.chosen, self.known = name, {}
        self._show_chosen()

    def _show_chosen(self) -> None:
        """Show the chosen profile, and read its settings if that needs no password."""
        self._view.show_state()
        if self.form is not None:
            return
        info = self.info
        if info is None and self.chosen is not None:  # one that was just created
            self._view.show_text(self.texts.text(N_("Reading…")))
        elif info is None:
            text = N_("There are no profiles yet. A profile tells this PC how to log in to a network.")
            self._view.show_text(self.texts.text(text), self.texts.text(N_("New profile")), self.create)
        elif info.name in self.known or not info.own:
            self._show_page(info, self.known.get(info.name, Known()))
        else:
            self._show_page(info, None)
            self.worker.start(_settings, self.quiet, info.name, done=lambda known: self._settings_read(info.name, known), failed=self._failed)

    def _show_page(self, info: ProfileInfo, known: Known | None) -> None:
        connector = self.connectors.get(info.connector or "")
        self._view.show_page(pages.page(self.texts, info, connector, self.certificates, known))

    def _settings_read(self, name: str, known: Known) -> None:
        if name != self.chosen or name not in self.profiles:  # somebody chose another one meanwhile
            return
        self.known = {name: known}
        self._show_page(self.profiles[name], known)

    # --- waiting for an answer -----------------------------------------------------------------------------

    def _work(self, function: Callable[..., Any], *arguments: object, done: Callable[[Any], None]) -> None:
        """Have the daemon do something that can take a while. Meanwhile everything can be looked at, but nothing else can be changed."""
        self._view.tell("")
        self._set_busy(True)

        def finished(answer: object) -> None:
            self._set_busy(False)
            done(answer)
            self.load()

        def failed(error: PardusConnectorError) -> None:
            self._refused = isinstance(error, AuthenticationFailed)
            self._set_busy(False)
            self._failed(error)
            self.load()

        self.worker.start(function, *arguments, done=finished, failed=failed)

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self._view.show_state()

    def _failed(self, error: PardusConnectorError) -> None:
        self._view.tell(self._explain(error, self.texts.error(error)), problem=True)

    def _explain(self, error: PardusConnectorError, text: str) -> str:
        """The ``text`` of an error, with everything that is wrong with a profile."""
        problems = error.problems if isinstance(error, InvalidProfile) else ()
        return "\n".join([text, *(f"{problem.field}: {problem.message(self.texts.language)}" for problem in problems)])

    def _tell(self, text: str, problem: bool = False, **values: object) -> None:
        self._view.tell(self.texts.text(text, **values), problem)

    # --- what somebody can do with the chosen profile ---------------------------------------------------------

    def connect(self) -> None:
        name = self.chosen

        def done(connected: bool) -> None:
            if connected:
                self._tell(N_("Connected with profile {name}."), name=name)
            else:
                self._tell(N_("The network of profile {name} isn't there: the cable is out, or the Wi-Fi network is out of range."), problem=True, name=name)  # fmt: skip

        self._work(self.client.connect, name, done=done)

    def apply(self) -> None:
        name = self.chosen
        self._work(
            self.client.apply, name,
            done=lambda changed: self._tell(N_("Applied profile {name}.") if changed else N_("Profile {name} is up to date."), name=name),
        )  # fmt: skip

    def delete(self) -> None:
        info = self.profiles[self.chosen or ""]
        question = self.texts.text(N_("Delete profile {name}, {network}, for {owner}?"), name=info.name, network=self.texts.network(info.target), owner=self.texts.owner(info))  # fmt: skip

        def confirmed() -> None:
            self._work(self.client.delete, info.name, done=lambda _deleted: self._tell(N_("Deleted profile {name}."), name=info.name))

        self._view.confirm(Fixer.to_printable(question), self.texts.text(N_("Delete")), self.texts.text(N_("Cancel")), confirmed)

    def show_settings(self) -> None:
        """Read the settings of a profile that isn't one's own, which an administrator's password is needed for."""
        name = str(self.chosen)
        self._work(_settings, self.client, name, True, done=lambda known: self._settings_read(name, known))

    def give_again(self, secrets: Mapping[str, str]) -> None:
        """Save new secrets after the network refused the old ones, and connect with them (Q70)."""
        name = str(self.chosen)

        def send() -> Result:
            profile = self.client.read(name)
            info = self.connectors[profile.connector]
            form = Form(self.texts, self.connectors, self.me, self.profiles.values(), profile)
            form.open(info, self.client.defaults(info.name, profile.target.kind))
            return save(self.client, with_secrets(form, secrets), self.quiet)

        def done(result: Result) -> None:
            if result.stored:
                self._view.forget_secrets()
                self._tell(N_("Changed profile {name}."), name=name)
            elif result.error is not None and not result.marks:
                self._failed(result.error)
            else:
                self._failed(InvalidProfile(result.marks.values(), name=name))

        self._work(send, done=done)

    # --- the form ----------------------------------------------------------------------------------------------

    def create(self) -> None:
        """Open the form for a new profile."""
        if self.is_free:
            self._edit(None)

    def change(self) -> None:
        """Open the form for the chosen profile, once its settings are read."""
        self._work(self.client.read, self.chosen, done=self._edit)

    def _edit(self, profile: Profile | None) -> None:
        self._view.tell("")
        self.form = Form(self.texts, self.connectors, self.me, self.profiles.values(), profile)
        self._view.open_form(self.form)
        self._view.show_state()

    def saved(self, result: Result) -> None:
        """The profile in the form is stored now."""
        form = self._close_form()
        self._was_saved = True
        profile = form.profile()
        self.chosen, self.known = form.name, {}
        self._show_chosen()
        if result.error is not None:
            reason = self._explain(result.error, result.error.message(self.texts.language))
            self._tell(N_("Profile {name} is stored, but it doesn't work yet: {reason}"), problem=True, name=form.name, reason=reason)
        elif form.old is None:
            self._tell(N_("Created profile {name} for {owner}."), name=form.name, owner=self.texts.owner(profile))
        else:
            self._tell(N_("Changed profile {name}."), name=form.name)
        self.load()

    def cancelled(self) -> None:
        """Somebody gave up on the form."""
        self._close_form()
        self._show_chosen()
        self._view.place_keyboard(must=True)

    def _close_form(self) -> Form:
        assert self.form is not None
        form, self.form = self.form, None
        self._view.close_form()
        return form


def _settings(client: Client, name: str, asked: bool = False) -> Known:
    """A profile's settings, and where they differ from what an administrator locked (#128).

    If they may not be read, there are none, unless somebody ``asked`` for them.
    """
    try:
        profile = client.read(name)
        return Known(profile, [problem for problem in client.check(profile) if problem.locked])
    except InvalidProfile as error:
        return Known(problems=error.problems)
    except AccessDenied:
        if asked:
            raise
        return Known()
