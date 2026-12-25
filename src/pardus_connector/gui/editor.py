"""The form for a new profile, and for changing one."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace

from gi.repository import GLib, Gtk

from pardus_connector.backends import Network, Owner, Target, TargetKind
from pardus_connector.client import Client, Defaults, Directory
from pardus_connector.connectors import Connector
from pardus_connector.enrollment.utils import Checker
from pardus_connector.errors import PardusConnectorError
from pardus_connector.frontends import authorities
from pardus_connector.frontends.form import Form, Marks, Result, save
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer, Place
from pardus_connector.gui import inputs, utils, widgets
from pardus_connector.gui.work import Worker
from pardus_connector.i18n import N_


class Editor(Gtk.Box):
    """A form with its buttons. ``done`` is called once the profile is stored, and ``cancelled`` when somebody gives up."""

    def __init__(
        self, texts: Texts, client: Client, worker: Worker, form: Form, me: str, choose_file: inputs.ChooseFile,
        done: Callable[[Result], None], cancelled: Callable[[], None],
    ) -> None:  # fmt: skip
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.form = form
        self._texts, self._client, self._worker, self._me = texts, client, worker, me
        self._choose_file, self._done = choose_file, done
        self._networks: list[Network] = []
        self._opening = 0  # the number of the last request for an administrator's defaults
        self._named = False  # whether the person gave the name themself
        self._suggesting = False
        self._looking = form.target is None  # whether there is no network to choose yet
        self._waits = 0  # for how many answers it waits before anything can be saved
        _ = texts.text

        self.name = Gtk.Entry(activates_default=True, max_length=64)
        self.name.connect("changed", lambda _entry: self._name_typed())
        self.network = inputs.Choice([], None, self._network_chosen)
        self.ssid = Gtk.Entry(activates_default=True, visible=False, placeholder_text=_(N_("The Wi-Fi network's name")))
        self.ssid.connect("changed", lambda _entry: self._ssid_typed())
        widgets.name_it(self.ssid, _(N_("The Wi-Fi network's name")))
        self.owner = inputs.Choice([], None, self._owner_chosen)
        self.connector = inputs.Choice([(name, info.text(info.label, texts.language)) for name, info in form.connectors.items()], None, self._open)
        self.places = {
            Place.NETWORK: inputs.Row(_(N_("Network")), self.network),
            Place.OWNER: inputs.Row(_(N_("For")), self.owner),
            Place.CONNECTOR: inputs.Row(_(N_("Connector")), self.connector, _(N_("The way to log in to the network."))),
        }
        if form.old is None:
            help = _(N_("What pardus-connector calls the profile: letters without accents, digits, '.', '_' and '-'."))
            self.places[Place.NAME] = inputs.Row(_(N_("Name")), self.name, help)
        self.places[Place.NETWORK].insert_child_after(self.ssid, self.network)
        self.settings: dict[str, inputs.Row] = {}

        profile = widgets.box(*self.places.values(), vertical=True, spacing=utils.SPACE)
        self._settings = widgets.box(vertical=True, spacing=utils.SPACE)
        self._lookup = widgets.box(vertical=True, spacing=utils.SMALL)
        self.look_up = widgets.text_button(_(N_("Look them up")), self._ask_directory)
        self.look_up.set_halign(Gtk.Align.START)
        self.options: inputs.Choice | None = None  # between what Active Directory has, if there is a choice
        title = _(N_("New profile")) if form.old is None else _(N_("Change {name}"), name=form.name)
        self._content = widgets.box(
            widgets.label(title, "pc-title"),
            widgets.section(_(N_("Profile")), profile),
            widgets.section(_(N_("Settings")), widgets.box(self._settings, self._lookup, vertical=True, spacing=utils.SPACE)),
            vertical=True, spacing=utils.MARGIN,
        )  # fmt: skip

        self.message = Gtk.Label(xalign=0, wrap=True, hexpand=True, accessible_role=Gtk.AccessibleRole.ALERT)
        self.spinner = Gtk.Spinner(visible=False)
        self.cancel = widgets.text_button(_(N_("Cancel")), cancelled)
        self.save = widgets.text_button(_(N_("Save")), self._save, "suggested-action")
        bar = widgets.box(self.spinner, self.message, self.cancel, self.save, spacing=utils.SPACE)
        for side in ("top", "bottom", "start", "end"):
            getattr(bar, f"set_margin_{side}")(utils.SPACE)
        self._page = widgets.page(self._content)
        for widget in (self._page, Gtk.Separator(), bar):
            self.append(widget)

        self._offer_networks()
        self._open(form.first_connector())
        if self._looking:
            self._wait(_(N_("Looking for networks…")))
        worker.start(client.networks, done=self._networks_found, failed=lambda error: self._networks_found([], error))

    # --- the network ------------------------------------------------------------------------------

    def _networks_found(self, networks: Sequence[Network], error: PardusConnectorError | None = None) -> None:
        # One that says it has no 802.1X is nothing for a profile. Its name can still be typed in.
        self._networks = [each for each in networks if each.is_8021x is not False]
        if self._looking:
            before, self._looking = self._kind, False
            self._answered()
            self.form.target = self.form.first_network(self._networks)
            self._offer_networks()
            self._target_changed(before)
        else:
            self._offer_networks()
        if error is not None:
            self._say(self._texts.error(error))

    def _offer_networks(self) -> None:
        """What to choose from: what there is now, the profile's own, and any Wi-Fi network by its name."""
        _, target = self._texts.text, self.form.target
        if self._looking:
            self.network.offer([(None, _(N_("Looking for networks…")))], None)
            return
        options: list[tuple[object, str]] = []
        for each in self._networks:
            name = self._texts.network(each.target)
            if each.target.kind is TargetKind.WIRED and not each.available:
                name = _(N_("{network}: the cable is out"), network=name)
            options.append((each.target, name))
        typed = self.ssid.get_visible()
        if target is not None and not typed and target not in dict(options):
            options.insert(0, (target, self._texts.network(target)))
        options.append((None, _(N_("Another Wi-Fi network…"))))
        self.network.offer(options, None if typed or target is None else target)
        self.ssid.set_visible(self.network.value is None)

    def _network_chosen(self, target: object) -> None:
        before = self._kind
        self.ssid.set_visible(target is None)
        if isinstance(target, Target):
            self.form.target = target
            self._target_changed(before)
        else:
            self._ssid_typed()
            self.ssid.grab_focus()

    def _ssid_typed(self) -> None:
        if not self.ssid.get_visible():
            return
        before = self._kind
        try:
            self.form.target = Target.wifi(self.ssid.get_text())
        except ValueError:  # empty or too long
            self.form.target = None
        self._target_changed(before)

    @property
    def _kind(self) -> TargetKind:
        """The kind of network, for which an administrator can have set something of its own."""
        if self.form.target is not None:
            return self.form.target.kind
        return TargetKind.WIRED if self._looking else TargetKind.WIFI

    def _target_changed(self, before: TargetKind) -> None:
        if self.form.old is None and not self._named:
            self.form.name = self.form.suggested_name() if self.form.target is not None else ""
            self._suggesting = True
            self.name.set_text(self.form.name)
            self._suggesting = False
        if self._kind is not before and self.form.connector is not None:
            self._open(self.form.connector.name)

    def _name_typed(self) -> None:
        if not self._suggesting:
            self._named, self.form.name = True, self.name.get_text()
            self.places[Place.NAME].mark("")

    # --- whom it is for -----------------------------------------------------------------------------

    def _offer_owners(self) -> None:
        mine = Owner.for_user(self._me)
        options = []
        for owner in self.form.owners():
            text = self._texts.text(N_("{user} (you)"), user=self._me) if owner == mine else self._texts.owner(owner)
            options.append((owner, text))
        self.owner.offer(options, self.form.owner)
        self._explain_owner()

    def _owner_chosen(self, owner: object) -> None:
        assert isinstance(owner, Owner)
        self.form.choose_owner(owner)
        self._explain_owner()

    def _explain_owner(self) -> None:
        text = "" if self.form.is_mine else self._texts.text(N_("Saving it needs an administrator's password."))
        self.places[Place.OWNER].note(text)

    # --- the connector and its settings ----------------------------------------------------------------

    def _open(self, name: object) -> None:
        """Get what an administrator set for this connector, and show its settings."""
        self._opening += 1
        number = self._opening
        self._wait(self._texts.text(N_("Reading…")))
        kind = self._kind

        def show(defaults: Defaults, error: PardusConnectorError | None = None) -> None:
            self._answered()
            if number != self._opening:  # another one was chosen meanwhile
                return
            self.form.open(self.form.connectors[str(name)], defaults)
            if self.connector.value != name:
                self.connector.offer(list(zip(self.connector.values, self.connector.texts, strict=True)), name)
            self._offer_owners()
            self._show_settings()
            problems = [f"{Fixer.to_printable(p.field)}: {p.message(self._texts.language)}" for p in defaults.problems]
            if error is not None:
                problems.append(self._texts.error(error))
            if problems:
                self._say(" ".join(problems))

        if name not in self.form.connectors:
            self._answered()
            self._say(self._texts.text(N_("no connector named {connector} is installed"), connector=name))
            return
        self._worker.start(self._client.defaults, name, kind, done=show, failed=lambda error: show(Defaults(), error))

    def _show_settings(self) -> None:
        form = self.form
        assert form.connector is not None
        widgets.clear(self._settings)
        self.settings = {}
        for each in form.connector.fields:
            row = inputs.setting(
                self._texts, form.connector, each, form.values[each.name], self._taker(each.name), self._choose_file,
                locked=each.name in form.locked, stored=form.has_stored(each.name),
            )  # fmt: skip
            self.settings[each.name] = row
            self._settings.append(row)
        if not self.settings:
            self._settings.append(widgets.label(self._texts.text(N_("This connector has no settings."))))
        self._offer_lookup()

    def _taker(self, name: str) -> inputs.Changed:
        def take(value: object) -> None:
            self.form.give(name, value)
            self.settings[name].mark("")

        return take

    # --- what Active Directory has (#124) ----------------------------------------------------------------

    def _offer_lookup(self, *about: Gtk.Widget) -> None:
        """Offer to look up what is still missing, or show what came of it."""
        widgets.clear(self._lookup)
        parts = list(about)
        if self.form.missing_from_directory() and not about:
            text = N_("Active Directory may know the settings of the CA. Looking them up needs an administrator's password.")
            parts = [widgets.label(self._texts.text(text)), self.look_up]
        for part in parts:
            self._lookup.append(part)
        self._lookup.set_visible(bool(parts))

    def _ask_directory(self) -> None:
        controller = self.form.values.get("controller")
        name = str(controller) if not Connector.is_missing(controller) and Checker.is_host_name(controller) else ""
        self._lock(self._texts.text(N_("Asking Active Directory…")))
        self._worker.start(self._client.authorities, name, done=self._directory_read, failed=self._directory_not_read)

    def _directory_not_read(self, error: PardusConnectorError) -> None:
        self._unlock()
        self._say(self._texts.text(N_("The missing settings of the CA couldn't be looked up: {reason}"), reason=error.message(self._texts.language)))

    def _directory_read(self, directory: Directory) -> None:
        self._unlock()
        self._fill_in(directory)

    def _fill_in(self, directory: Directory, taken: Mapping[str, object] | None = None) -> None:
        """Fill in what Active Directory has, and ask where there is a choice. Nothing is saved before somebody presses Save.

        ``taken`` is what was filled in before they chose.
        """
        assert self.form.connector is not None
        _, connector = self._texts.text, self.form.connector
        choice = self.form.look_up(directory)
        self.options = None
        self._show_settings()
        choice = replace(choice, settings={**(taken or {}), **choice.settings})
        about = []
        if choice.settings:
            about.append(widgets.label(_(N_("Found in Active Directory, at {controller}:"), controller=directory.controller)))
            about += [widgets.label(Fixer.to_printable(line), "pc-help", selectable=True) for line in authorities.found(self._texts, connector, choice)]
        if choice.open:
            name = connector.text(self.form.field(choice.open).label, self._texts.language)

            def choose(value: object) -> None:
                if value is not None:
                    self.form.give(choice.open, value)
                    # Not at once, because it takes away what was just used.
                    GLib.idle_add(self._fill_in, directory, {**choice.settings, choice.open: value})

            options = [(None, _(N_("Choose one…"))), *((each, each) for each in choice.options)]
            self.options = inputs.Choice(options, None, choose)
            about.append(inputs.Row(name, self.options, _(N_("Active Directory has more than one that fits."))))
        elif choice.authority is None:
            about.append(widgets.label(_(N_("Active Directory lists no CA that fits, or this PC may not see it. `pardus-connector certificate authorities --all` shows what there is."))))  # fmt: skip
        elif "template" in choice.settings:
            about.append(widgets.label(_(N_("Whether this PC may use the template is only known for sure when it asks the CA."))))
        self._offer_lookup(*about)

    # --- saving -------------------------------------------------------------------------------------------

    def _save(self) -> None:
        self._mark({})
        self._lock(self._texts.text(N_("Working; a login can take a minute or two…")))
        self._worker.start(save, self._client, self.form, done=self._saved, failed=lambda error: self._saved(Result(error=error)))

    def _saved(self, result: Result) -> None:
        self._unlock()
        if result.stored:
            self._done(result)
            return
        self.save.grab_focus()
        if result.marks:
            self._mark(result.marks)
        elif result.error is not None:
            self._say(self._texts.error(result.error))

    def _mark(self, marks: Marks) -> None:
        """Mark every line that is wrong (Q37), and go to the first."""
        language, first, others = self._texts.language, None, []
        rows = [((place, ""), row) for place, row in self.places.items()]
        rows += [((Place.SETTING, name), row) for name, row in self.settings.items()]
        for key, row in rows:
            problem = marks.get(key)
            row.mark(problem.message(language) if problem is not None else "")
            first = first or (row if problem is not None else None)
        for key, problem in marks.items():
            if key not in dict(rows):
                others.append(f"{Fixer.to_printable(problem.field)}: {problem.message(language)}")
        if first is not None:
            others.insert(0, self._texts.text(N_("Nothing was saved. Correct what is marked.")))
            first.focus.grab_focus()
            widgets.scroll_to(self._page, first)
        self._say(" ".join(others))

    # --- waiting -------------------------------------------------------------------------------------------

    def _say(self, text: str, busy: bool = False) -> None:
        """Say something beside the buttons."""
        self.message.set_label(text)
        self.spinner.set_visible(busy)
        self.spinner.set_spinning(busy)

    def _wait(self, text: str) -> None:
        """Wait for an answer while the form can be filled in, but not saved."""
        self._waits += 1
        self.save.set_sensitive(False)
        self._say(text, busy=True)

    def _answered(self) -> None:
        self._waits -= 1
        if not self._waits:
            self.save.set_sensitive(True)
            if self.spinner.get_visible():
                self._say("")

    def _lock(self, text: str) -> None:
        """Wait for an answer while nothing can be changed."""
        self._content.set_sensitive(False)
        self.cancel.set_sensitive(False)
        self._wait(text)

    def _unlock(self) -> None:
        self._answered()
        self._content.set_sensitive(True)
        self.cancel.set_sensitive(True)
