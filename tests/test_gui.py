"""The window (#118), with a fake client on a virtual screen."""

import os
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest
from display import display, inside, wait_for  # noqa: F401 - a fixture
from fake_client import ME, SECRET, FakeClient
from fakes import Dummy
from test_i18n import TR_PO, compile_po

from pardus_connector import utils as root_utils
from pardus_connector.backends import Network, State, Status, Target
from pardus_connector.client import CertificateInfo, Directory, ProfileInfo
from pardus_connector.connectors import Problem, Scope
from pardus_connector.enrollment.authorities import Authority, CaCertificate, Template
from pardus_connector.errors import AccessDenied, AuthenticationFailed, InvalidProfile, ServiceUnavailable
from pardus_connector.frontends.texts import Texts
from pardus_connector.profiles import Profile

CABLE, CORP = Target.wired("eno1"), Target.wifi("Corp")
FINE, REFUSED = Status(State.CONNECTED), Status(State.FAILED, "the login was refused", refused=True)

# A warning from GTK is a mistake in the window.
pytestmark = [pytest.mark.usefixtures("display"), pytest.mark.filterwarnings("error::Warning")]


@pytest.fixture(autouse=True)
def system(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "BACKUP_DIR", "SETTINGS_FILE", "LOCALE_DIR"):
        monkeypatch.setattr(root_utils, name, tmp_path / name)
    monkeypatch.setattr("pardus_connector.ini.read_safely", lambda path, **options: path.read_text())


class GuiClient(FakeClient):
    """Counts passwords: ``asked_for`` has each call that an administrator's password would be needed for."""

    def __init__(self):
        super().__init__()
        self.statuses = {}
        self.asked_for = []
        self.handlers = []
        self.going_on = threading.Event()  # what takes a while waits for it
        self.going_on.set()
        self.store.status = lambda profile: self.statuses.get(getattr(profile, "name", profile), FINE)

    def on_changed(self, handler):
        self.handlers.append(handler)
        return lambda: self.handlers.remove(handler)

    def _needs(self, name, what):
        if not any(info.name == name and info.own for info in FakeClient.profiles(self)):
            self.asked_for.append(what)

    def read(self, name):
        self._needs(name, "read")
        return super().read(name)

    def connect(self, name):
        self.going_on.wait(10)
        return super().connect(name)


@pytest.fixture
def client():
    return GuiClient()


class Quiet:
    """The client that never has anybody asked for a password."""

    def __init__(self, client):
        self._client = client
        self.refused = []

    def __getattr__(self, name):
        return getattr(self._client, name)

    def read(self, name):
        if not any(info.name == name and info.own for info in self._client.profiles()):
            self.refused.append(name)
            raise AccessDenied
        return self._client.read(name)


class Asking:
    """The other client. ``calls`` has everything it was used for, as each of these may ask somebody for a password."""

    def __init__(self, client):
        self._client = client
        self.calls = []

    def __getattr__(self, name):
        self.calls.append(name)
        return getattr(self._client, name)


@pytest.fixture
def gui(client):
    """Open the window, and wait until it shows the profiles."""
    from pardus_connector.gui.window import Window

    windows = []

    def open_window(language="en", loaded=True, **options):
        gui = SimpleNamespace(asking=Asking(client), quiet=Quiet(client), files=[], questions=[], agrees=True)

        def confirm(_window, question, _yes, _no, confirmed):
            gui.questions.append(question)
            if gui.agrees:
                confirmed()

        gui.window = Window(
            gui.asking, gui.quiet, Texts(language), ME, confirm=confirm,
            choose_file=lambda _window, _title, chosen: chosen(gui.files.pop(0)), **options,
        )  # fmt: skip
        windows.append(gui.window)
        gui.window.present()
        gui.window.listen()
        if loaded:
            wait_for(lambda: gui.window._loaded and at_rest(gui.window))
        return gui

    yield open_window
    for window in windows:
        window.close()
        assert client.handlers == []


def at_rest(window):
    """Whether the window waits for nothing."""
    pending = window.editor is not None and window.editor._waits
    reading = window.chosen in window.profiles and window.profiles[window.chosen].own and window.chosen not in window.known
    return not (window._loading or window._busy or pending or reading)


def store(client, name="office", target=CABLE, user=ME, scope=Scope.USER, **settings):
    settings = {"identity": "alice", "password": SECRET, **settings}
    client.store.save(Profile(name=name, target=target, scope=scope, user=user, connector="dummy", settings=settings))


def shown(widget):
    """Every text that can be read in a widget."""
    from gi.repository import Gtk

    return [each.get_label() for each in inside(widget, Gtk.Label) if each.get_label() and each.get_mapped()]


def listed(window):
    """What the list shows, from top to bottom."""
    lines = []
    for row in window.sidebar.rows:
        lines += shown(row.get_header()) if row.get_header() is not None else []
        lines += shown(row)
    return lines


def press(window, button):
    """Press a button, and wait for what comes of it."""
    assert button.get_sensitive()
    button.emit("clicked")
    wait_for(lambda: at_rest(window))


def open_form(gui, connector="dummy"):
    press(gui.window, gui.window.new_button)
    editor = gui.window.editor
    if editor.connector.value != connector:
        editor.connector.choose(connector)
        wait_for(lambda: at_rest(gui.window))
    return editor


def fill(editor, **values):
    for name, value in values.items():
        editor.settings[name].content.set_text(value)


# --- the list and the profile ------------------------------------------------------------------------------


def test_without_a_profile(gui):
    window = gui().window
    assert window.pages.get_visible_child_name() == "empty"
    assert "There are no profiles yet" in shown(window.pages)[0]
    assert window.new_button.get_sensitive() and not window.delete_button.get_sensitive()
    press(window, window.empty_button)
    assert window.editor is not None


def test_the_list(gui, client):
    store(client, "pc", CORP, None, Scope.MACHINE)
    store(client)
    store(client, "all", CABLE, None)
    client.statuses["pc"] = Status(State.FAILED, "no answer")
    window = gui().window
    assert listed(window) == ["eno1 (cable)", "all", "any user, connected", "office", f"{ME}, connected", "Corp (Wi-Fi)", "pc", "the machine, failed"]  # fmt: skip
    assert window.chosen == "office"  # one's own


def test_ones_own_profile(gui, client):
    store(client, identity="alice@example.org")
    gui = gui()
    texts = shown(gui.window.details)
    assert texts[:2] == ["office", "connected"]
    assert texts[texts.index("Network") : texts.index("Settings")] == ["Network", "eno1 (cable)", "For", ME, "Connector", "Dummy"]
    assert "alice@example.org" in texts and SECRET not in " ".join(texts) and "Password" not in texts
    assert client.asked_for == []


def test_somebody_elses_settings_need_a_password(gui, client):
    """Looking at a profile asks for nothing. Only its button does, and the log gets no refusal for every look."""
    store(client, "pc", CABLE, None, Scope.MACHINE, identity="host/pc1")
    gui = gui()
    from gi.repository import Gtk

    assert client.asked_for == [] and gui.quiet.refused == []
    assert "Only administrators can see the settings of this profile." in shown(gui.window.details)
    (button,) = [each for each in inside(gui.window.details, Gtk.Button) if each.get_label() == "Show the settings"]
    press(gui.window, button)
    assert client.asked_for == ["read"] and gui.quiet.refused == ["pc"]  # it is read again quietly, and refused by this fake
    gui.quiet.read = client.read
    press(gui.window, [each for each in inside(gui.window.details, Gtk.Button) if each.get_label() == "Show the settings"][0])
    assert "host/pc1" in shown(gui.window.details)


def test_nobody_is_asked_for_a_password_before_a_click(gui, client):
    store(client)
    store(client, "wifi", CORP)
    store(client, "pc", CABLE, None, Scope.MACHINE)
    gui = gui()
    for number in (1, 2, 0):
        gui.window.sidebar.list.select_row(gui.window.sidebar.rows[number])
        wait_for(lambda: at_rest(gui.window))
    client.handlers[0]()
    wait_for(lambda: at_rest(gui.window))
    assert gui.asking.calls == ["on_changed"]


def test_settings_that_come_too_late(gui, client, monkeypatch):
    """Somebody has chosen another profile meanwhile."""
    store(client)
    store(client, "wifi", CORP, identity="bob")
    window, late, read = gui().window, threading.Event(), client.read

    def slowly(self, name):
        if name == "wifi":
            late.wait(10)
        try:
            return read(name)
        finally:
            answered.append(name)

    answered = []
    monkeypatch.setattr(Quiet, "read", slowly)
    for number in (1, 0):
        window.sidebar.list.select_row(window.sidebar.rows[number])
    wait_for(lambda: at_rest(window))
    late.set()
    wait_for(lambda: "wifi" in answered)
    later = []
    window.worker.start(time.sleep, 0.05, done=later.append, failed=later.append)  # what it says comes after that answer
    wait_for(lambda: later)
    assert window.chosen == "office" and "alice" in shown(window.details) and "bob" not in shown(window.details)


def test_a_change_while_the_window_is_reading(gui, client, monkeypatch):
    store(client)
    window, was_read, late, profiles = gui().window, threading.Event(), threading.Event(), client.profiles

    def slowly(self):
        infos = profiles()
        was_read.set()
        late.wait(10)
        return infos

    monkeypatch.setattr(Quiet, "profiles", slowly, raising=False)
    window.load()
    assert was_read.wait(10)
    client.statuses["office"] = Status(State.DISCONNECTED, "the cable is out")
    client.handlers[0]()
    late.set()
    wait_for(lambda: "disconnected: the cable is out" in shown(window.details))


def test_ones_own_settings_from_another_pc(gui, client, monkeypatch):
    store(client)
    read = client.read
    monkeypatch.setattr(Quiet, "read", lambda self, name: (_ for _ in ()).throw(AccessDenied()))
    window = gui().window
    assert "Showing the settings needs your password." in shown(window.details)
    monkeypatch.setattr(Quiet, "read", lambda self, name: read(name))
    window.show_settings()
    wait_for(lambda: at_rest(window))
    assert "alice" in shown(window.details)


def test_choosing_a_profile(gui, client):
    store(client)
    store(client, "wifi", CORP, identity="bob")
    window = gui().window
    window.sidebar.list.select_row(window.sidebar.rows[1])
    wait_for(lambda: at_rest(window))
    assert window.chosen == "wifi" and "bob" in shown(window.details) and "alice" not in shown(window.details)


def test_what_changes_from_outside(gui, client):
    store(client)
    window = gui().window
    row = window.sidebar.rows[0]
    client.statuses["office"] = Status(State.DISCONNECTED, "the cable is out")
    client.handlers[0]()
    wait_for(lambda: "disconnected: the cable is out" in shown(window.details))
    assert window.sidebar.rows == [row]  # the same row, so that the focus stays
    client.store.delete("office")
    client.handlers[0]()
    wait_for(lambda: window.pages.get_visible_child_name() == "empty")
    assert not window.change_button.get_sensitive()


def test_a_broken_profile(gui, client, monkeypatch):
    problems = [Problem("identity", "required")]
    monkeypatch.setattr(client, "profiles", lambda: [ProfileInfo("bad", own=False, broken=True)])

    def read(name):
        raise InvalidProfile(problems, name=name)

    monkeypatch.setattr(client, "read", read)
    window = gui().window
    assert listed(window) == ["Unknown network", "bad", "?, unknown (broken file)"]
    window.show_settings()
    wait_for(lambda: at_rest(window))
    assert "identity: required" in shown(window.details)
    press(window, window.change_button)
    assert window.editor is None and window.notice.text == "Profile bad can't be used as it is\nidentity: required"


def test_certificates(gui, client):
    store(client)
    client.enrolled = [
        CertificateInfo("Example CA", ("office",), ME, "2027-01-20T14:05:00+00:00", "2026-12-30T14:05:00+00:00"),
        CertificateInfo("Example CA", ("other",)),
    ]
    texts = shown(gui().window.details)
    assert f"Certificate of {ME} from Example CA, for office" in texts and not any("for other" in text for text in texts)
    assert any(text.startswith("Expires: 2027-01-20") for text in texts)


def test_a_lock_that_a_stored_profile_differs_from(gui, client):
    store(client)
    root_utils.SETTINGS_FILE.write_text("[defaults]\nidentity = locked\n[locked]\nsettings = identity\n")
    assert any("differs from what an administrator locked: identity" in text for text in shown(gui().window.details))


def test_names_that_hold_markup_or_control_characters(gui, client):
    store(client, target=Target.wifi("<b>x</b>\x1b[1m"))
    texts = shown(gui().window)
    assert texts.count("<b>x</b>\\x1b[1m (Wi-Fi)") == 2


# --- when the daemon doesn't answer --------------------------------------------------------------------------


def test_the_service_not_running(gui, client):
    client.fail = ServiceUnavailable(reason="not there")
    window = gui(loaded=False).window
    wait_for(lambda: not window._loading)
    assert "not there" in shown(window.pages)[0] and not window.new_button.get_sensitive()
    client.fail = None
    store(client)
    window.empty_button.emit("clicked")
    wait_for(lambda: window._loaded and at_rest(window))
    assert window.pages.get_visible_child_name() == "details"
    client.fail = ServiceUnavailable(reason="gone again")
    window.load()
    wait_for(lambda: not window._loading)
    assert "gone again" in window.notice.text and "office" in shown(window.details)


def test_a_mistake_in_the_program_does_not_make_the_window_wait_for_ever(gui, client, monkeypatch, caplog):
    store(client)
    window = gui().window
    monkeypatch.setattr(client, "apply", lambda name: 1 / 0)
    press(window, window.apply_button)
    assert "Something went wrong" in window.notice.text and "ZeroDivisionError" in caplog.text


# --- what the buttons do ------------------------------------------------------------------------------------------


def test_connecting_leaves_the_window_usable(gui, client):
    store(client)
    store(client, "wifi", CORP)
    window = gui().window
    client.going_on.clear()
    window.connect_button.emit("clicked")
    wait_for(lambda: window.working.get_mapped())
    assert not any(button.get_sensitive() for button in (window.new_button, window.connect_button, window.apply_button, window.change_button, window.delete_button))  # fmt: skip
    window.sidebar.list.select_row(window.sidebar.rows[1])
    wait_for(lambda: "Corp (Wi-Fi)" in shown(window.details))
    client.going_on.set()
    wait_for(lambda: at_rest(window))
    assert window.notice.text == "Connected with profile office." and not window.working.get_visible()
    assert window.connect_button.get_sensitive()


def test_connecting_without_the_network(gui, client):
    store(client)
    client.backend.away.add(CABLE)
    window = gui().window
    press(window, window.connect_button)
    assert "isn't there" in window.notice.text
    press(window, window.notice.close)
    assert window.notice.text == ""


def test_a_refused_login(gui, client, monkeypatch):
    store(client)
    window = gui().window

    def connect(name):
        raise AuthenticationFailed(target="eno1", reason="rejected")

    monkeypatch.setattr(client, "connect", connect)
    press(window, window.connect_button)
    assert "rejected" in window.notice.text


def test_applying(gui, client):
    store(client)
    window = gui().window
    press(window, window.apply_button)
    assert window.notice.text == "Profile office is up to date."


def test_deleting_asks_first(gui, client):
    store(client)
    gui = gui()
    gui.agrees = False
    press(gui.window, gui.window.delete_button)
    assert gui.questions == [f"Delete profile office, eno1 (cable), for {ME}?"] and client.store.names() == ["office"]
    gui.agrees = True
    press(gui.window, gui.window.delete_button)
    assert client.store.names() == [] and gui.window.notice.text == "Deleted profile office."
    assert gui.window.pages.get_visible_child_name() == "empty"


# --- after the network refused a password (Q70) -----------------------------------------------------------------------


@pytest.fixture
def refused(client, monkeypatch):
    monkeypatch.setattr(Dummy, "after_refusal", "Use `pardus-connector change {profile}`.")
    store(client, "a-first")
    store(client, "office", CORP)
    client.statuses["office"] = REFUSED


def test_a_refused_profile_is_shown_and_asks_for_the_new_password(gui, client, refused):
    window = gui().window
    assert window.chosen == "office"
    texts = shown(window.details)
    assert "failed: the login was refused" in texts and "New password" in texts
    assert not any("pardus-connector change" in text for text in texts)  # that is for a terminal
    entry = window.details.secrets["password"]
    assert window.get_focus() is entry or window.get_focus().is_ancestor(entry)
    assert not window.details.send.get_sensitive()
    entry.set_text("half-typ")
    client.handlers[0]()  # something changed meanwhile
    wait_for(lambda: at_rest(window))
    assert window.details.secrets["password"] is entry and entry.get_text() == "half-typ"
    entry.set_text("new-pass")
    client.statuses["office"] = FINE
    press(window, window.details.send)
    assert client.sent[-1].settings == {"identity": "alice", "password": "new-pass"}
    assert window.notice.text == "Changed profile office." and window.details.secrets == {}
    assert "New password" not in shown(window.details) and client.asked_for == []


def test_the_new_password_is_wrong_too(gui, client, refused, monkeypatch):
    window = gui().window

    def save(profile):
        raise AuthenticationFailed(target="Corp", reason="rejected")

    monkeypatch.setattr(client, "save", save)
    window.details.secrets["password"].set_text("wrong")
    press(window, window.details.send)
    assert "rejected" in window.notice.text and window.details.secrets["password"].get_text() == "wrong"
    window.details.secrets["password"].set_text(" x ")
    press(window, window.details.send)
    assert "password: can't hold control characters" in window.notice.text


def test_a_refused_profile_without_a_password(gui, client, refused, monkeypatch):
    """Such as one with the login to the PC: the connector says what to do."""
    monkeypatch.setattr(Dummy, "fields", tuple(field for field in Dummy.fields if not field.secret))
    window = gui().window
    assert "Use `pardus-connector change office`." in shown(window.details) and window.details.secrets == {}


# --- the keyboard ---------------------------------------------------------------------------------------------------------------


def has_focus(window, widget):
    focus = window.get_focus()
    return focus is not None and focus.get_mapped() and (focus is widget or focus.is_ancestor(widget))


def test_the_keyboard_starts_in_the_list(gui, client):
    store(client)
    window = gui().window
    assert has_focus(window, window.sidebar.rows[0])


def test_the_keyboard_starts_at_the_button_if_there_is_no_profile(gui, client):
    window = gui().window
    assert has_focus(window, window.new_button)


def test_a_button_keeps_the_keyboard(gui, client):
    """It can't be used while the daemon works."""
    store(client)
    window = gui().window
    window.connect_button.grab_focus()
    press(window, window.connect_button)
    assert has_focus(window, window.connect_button)


def test_the_keyboard_after_the_form(gui, client):
    store(client)
    gui = gui()
    editor = open_form(gui)
    editor.cancel.grab_focus()
    press(gui.window, editor.cancel)
    assert has_focus(gui.window, gui.window.sidebar.rows[0])
    editor = open_form(gui)
    fill(editor, identity="alice", password=SECRET)
    editor.name.set_text("another")
    editor.save.grab_focus()
    press(gui.window, editor.save)
    assert gui.window.chosen == "another" and has_focus(gui.window, gui.window.sidebar.list.get_selected_row())


def test_the_password_gets_the_keyboard_once_connecting_was_refused(gui, client, monkeypatch):
    monkeypatch.setattr(Dummy, "after_refusal", "Use `pardus-connector change {profile}`.")
    store(client)
    window = gui().window

    def refuse(name):
        client.statuses[name] = REFUSED
        raise AuthenticationFailed(interface="eno1", reason=REFUSED.reason)

    monkeypatch.setattr(client, "connect", refuse)
    press(window, window.connect_button)
    assert has_focus(window, window.details.secrets["password"])
    window.sidebar.focus()
    client.handlers[0]()  # something changed by itself, which doesn't move it
    wait_for(lambda: at_rest(window))
    assert has_focus(window, window.sidebar.rows[0])


def test_the_password_gets_the_keyboard_once_the_form_was_saved_and_refused(gui, client, monkeypatch):
    """Seen on Pardus: nothing had it, so what was typed went nowhere."""
    monkeypatch.setattr(Dummy, "after_refusal", "Use `pardus-connector change {profile}`.")
    save = client.save

    def refuse(profile):
        save(profile)
        client.statuses[profile.name] = REFUSED
        raise AuthenticationFailed(interface="eno1", reason=REFUSED.reason)

    monkeypatch.setattr(client, "save", refuse)
    gui = gui()
    editor = open_form(gui)
    fill(editor, identity="alice", password=SECRET)
    editor.save.grab_focus()
    press(gui.window, editor.save)
    assert "is stored, but it doesn't work yet" in gui.window.notice.text
    assert has_focus(gui.window, gui.window.details.secrets["password"])


# --- the form ----------------------------------------------------------------------------------------------------------------


def test_a_new_profile(gui, client):
    gui = gui()
    editor = open_form(gui)
    assert editor.network.texts == ["eno1 (cable)", "Corp (Wi-Fi)", "Another Wi-Fi network…"]
    assert editor.owner.texts == [f"{ME} (you)", "the machine", "any user"]
    assert editor.name.get_text() == "eno1"
    assert not gui.window.sidebar.get_sensitive() and not gui.window.new_button.get_sensitive()
    fill(editor, identity="alice", password=SECRET)
    press(gui.window, editor.save)
    (sent,) = client.sent
    assert (sent.name, sent.target, sent.scope, sent.user, sent.connector) == ("eno1", CABLE, Scope.USER, ME, "dummy")
    assert sent.settings == {"identity": "alice", "password": SECRET}
    assert gui.window.editor is None and gui.window.chosen == "eno1" and "alice" in shown(gui.window.details)
    assert gui.window.notice.text == f"Created profile eno1 for {ME}." and gui.window.new_button.get_sensitive()
    assert client.asked_for == []


def test_the_name_follows_the_network_until_somebody_types_one(gui, client):
    editor = open_form(gui())
    editor.network.choose(CORP)
    assert editor.name.get_text() == "Corp" and editor.form.name == "Corp"
    editor.name.set_text("mine")
    editor.network.choose(CABLE)
    assert editor.name.get_text() == "mine" and editor.form.name == "mine"


def test_a_wifi_network_that_is_not_in_the_list(gui, client):
    gui = gui()
    editor = open_form(gui)
    assert not editor.ssid.get_visible()
    editor.network.choose(None)
    assert editor.ssid.get_visible() and editor.form.target is None
    wait_for(lambda: at_rest(gui.window))  # an administrator can have set something else for Wi-Fi
    fill(editor, identity="alice", password=SECRET)
    press(gui.window, editor.save)
    from pardus_connector.frontends.utils import Place

    assert editor.places[Place.NETWORK].problem.get_label() == "required" and client.sent == []
    editor.ssid.set_text("Hidden")
    wait_for(lambda: at_rest(gui.window))
    assert editor.name.get_text() == "Hidden"
    press(gui.window, editor.save)
    assert client.sent[0].target == Target.wifi("Hidden")


def test_networks_to_choose_from(gui, client):
    client.seen = [Network(CABLE, False), Network(CORP, True, True), Network(Target.wifi("Cafe"), True, False)]
    editor = open_form(gui())
    assert editor.network.texts == ["eno1 (cable): the cable is out", "Corp (Wi-Fi)", "Another Wi-Fi network…"]  # the cafe has no 802.1X
    assert editor.form.target == CORP


def test_without_any_network(gui, client):
    client.seen = []
    editor = open_form(gui())
    assert editor.ssid.get_visible() and editor.save.get_sensitive()


def test_the_networks_cannot_be_read(gui, client, monkeypatch):
    def networks():
        raise ServiceUnavailable(reason="no NetworkManager")

    monkeypatch.setattr(client, "networks", networks)
    editor = open_form(gui())
    editor.ssid.set_text("Corp")
    assert editor.form.target == CORP


def test_everything_wrong_is_marked_and_the_first_gets_the_focus(gui, client):
    gui = gui()
    editor = open_form(gui)
    editor.name.set_text("no/name")
    press(gui.window, editor.save)
    from gi.repository import Gtk

    from pardus_connector.frontends.utils import Place

    assert "must be 1 to 64 letters" in editor.places[Place.NAME].problem.get_label()
    assert {name: row.problem.get_label() for name, row in editor.settings.items() if row.problem.get_visible()} == {"identity": "required", "password": "required"}  # fmt: skip
    assert editor.message.get_label() == "Nothing was saved. Correct what is marked."
    assert editor.settings["identity"].focus.has_css_class("error")
    assert gui.window.get_focus().is_ancestor(editor.name)
    assert Gtk.test_accessible_has_state(editor.settings["identity"].focus, Gtk.AccessibleState.INVALID)
    fill(editor, identity="alice")
    assert not editor.settings["identity"].problem.get_visible() and editor.settings["password"].problem.get_visible()
    assert not editor.settings["identity"].focus.has_css_class("error")
    assert not Gtk.test_accessible_has_state(editor.settings["identity"].focus, Gtk.AccessibleState.INVALID)
    assert editor.settings["password"].about.startswith("required")
    assert editor.places[Place.NETWORK].about.startswith("eno1 (cable).")


def test_what_is_wrong_can_be_seen_with_the_first_mark(gui, client):
    """The text under the input too, not only the input with the focus."""
    gui = gui()
    gui.window.set_default_size(700, 360)
    editor = open_form(gui)
    row = editor.settings["identity"]
    press(gui.window, editor.save)

    def in_view():
        found, place = row.compute_bounds(editor._page)
        return found and row.problem.get_mapped() and place.get_y() >= 0 and place.get_y() + place.get_height() <= editor._page.get_height()

    wait_for(in_view)


def test_what_a_file_is_called(display, tmp_path):
    """pardus-connector's own copy has a name that nobody knows, and says the same as on the profile's page."""
    from pardus_connector.gui.inputs import FileInput

    own, copy = tmp_path / "ca.pem", root_utils.FILES_DIR / "office" / "ca_cert-f04d.pem"
    copy.parent.mkdir(parents=True)
    for path in (own, copy):
        path.write_text("a certificate")
    taken = []
    chooser = FileInput(Texts("en"), None, "CA certificate", str(copy), taken.append, lambda *_: None)
    assert chooser._shown.get_label() == "stored by pardus-connector" and chooser.clear.get_sensitive()
    chooser.take(str(own))
    assert chooser._shown.get_label() == "ca.pem" and chooser.button.get_tooltip_text() == str(own)
    chooser.take(None)
    assert chooser._shown.get_label() == "Choose a file…" and not chooser.clear.get_sensitive()
    assert taken == [str(own), None]


def test_changing_a_profile(gui, client):
    store(client)
    gui = gui()
    press(gui.window, gui.window.change_button)
    editor = gui.window.editor
    assert editor.settings["identity"].content.get_text() == "alice" and editor.settings["password"].content.get_text() == ""
    assert "Leave it empty to keep the stored one." in shown(editor.settings["password"])
    from pardus_connector.frontends.utils import Place

    assert Place.NAME not in editor.places
    fill(editor, identity="bob")
    press(gui.window, editor.save)
    assert "password" not in client.sent[-1].settings and client.backend.profiles[CABLE, client.sent[-1].owner].password == SECRET
    assert gui.window.notice.text == "Changed profile office." and "bob" in shown(gui.window.details)


def test_giving_up(gui, client):
    store(client)
    gui = gui()
    press(gui.window, gui.window.change_button)
    fill(gui.window.editor, identity="bob")
    press(gui.window, gui.window.editor.cancel)
    assert gui.window.editor is None and "alice" in shown(gui.window.details) and client.sent == []


def test_a_new_profile_that_does_not_work(gui, client, monkeypatch):
    gui = gui()
    editor = open_form(gui)
    saved = client.save

    def save(profile):
        saved(profile)
        raise AuthenticationFailed(target="eno1", reason="rejected")

    monkeypatch.setattr(client, "save", save)
    fill(editor, identity="alice", password="wrong")
    press(gui.window, editor.save)
    assert gui.window.editor is None and gui.window.chosen == "eno1"
    assert gui.window.notice.text.startswith("Profile eno1 is stored, but it doesn't work yet: ") and "rejected" in gui.window.notice.text


def test_a_change_that_does_not_work_stays_in_the_form(gui, client, monkeypatch):
    store(client)
    gui = gui()
    press(gui.window, gui.window.change_button)

    def save(profile):
        raise AuthenticationFailed(target="eno1", reason="rejected")

    monkeypatch.setattr(client, "save", save)
    fill(gui.window.editor, identity="bob")
    press(gui.window, gui.window.editor.save)
    editor = gui.window.editor
    assert "rejected" in editor.message.get_label() and editor.settings["identity"].content.get_text() == "bob"
    assert editor.save.get_sensitive() and editor.cancel.get_sensitive()


def test_a_profile_for_the_machine_says_that_it_needs_a_password(gui, client):
    from pardus_connector.backends import Owner

    gui = gui()
    editor = open_form(gui)
    text = "Saving it needs an administrator's password."
    assert text not in shown(editor)
    editor.owner.choose(Owner.machine())
    wait_for(lambda: text in shown(editor))
    fill(editor, identity="host/pc1", password=SECRET)
    press(gui.window, editor.save)
    assert client.sent[0].scope is Scope.MACHINE and client.sent[0].user is None


def test_another_connector(gui, client):
    gui = gui()
    editor = open_form(gui)
    fill(editor, identity="alice")
    editor.connector.choose("colourful")
    wait_for(lambda: at_rest(gui.window))
    assert list(editor.settings) == ["colour", "user", "pin"]
    assert editor.settings["colour"].content.texts == ["Not chosen", "red", "blue"]
    editor.settings["colour"].content.choose("blue")
    press(gui.window, editor.save)
    assert client.sent[0].settings == {"colour": "blue"}


def test_locked_settings_are_shown_and_cannot_be_changed(gui, client):
    from gi.repository import Gtk

    root_utils.SETTINGS_FILE.write_text("[defaults]\nidentity = everybody@example.org\n[locked]\nsettings = identity\n")
    gui = gui()
    editor = open_form(gui)
    row = editor.settings["identity"]
    assert "everybody@example.org" in shown(row) and "Locked by an administrator" in shown(row) and not inside(row, Gtk.Entry)
    fill(editor, password=SECRET)
    press(gui.window, editor.save)
    assert client.sent[0].settings["identity"] == "everybody@example.org"


def test_the_administrators_file_is_wrong(gui, client):
    root_utils.SETTINGS_FILE.write_text("not a settings file")
    gui = gui()
    editor = open_form(gui)
    assert str(root_utils.SETTINGS_FILE) in editor.message.get_label()
    fill(editor, identity="alice", password=SECRET)
    press(gui.window, editor.save)
    assert client.sent == [] and str(root_utils.SETTINGS_FILE) in editor.message.get_label()


def test_files(gui, client, tmp_path):
    path = tmp_path / "ca.pem"
    path.write_text("x")
    gui = gui()
    editor = open_form(gui, "from-ca")
    row = editor.settings["issuer"]
    assert "Choose a file…" in shown(row) and not row.content.clear.get_sensitive()
    gui.files.append(str(path))
    press(gui.window, row.content.button)
    assert "ca.pem" in shown(row) and editor.form.values["issuer"] == str(path)
    press(gui.window, row.content.clear)
    assert "Choose a file…" in shown(row) and editor.form.values["issuer"] is None


def test_looking_up_the_ca(gui, client):
    certificate = CaCertificate("CN=Example CA", "2031-01-01T00:00:00+00:00", "AB:CD", "PEM\n")
    authority = Authority("ca1.example.org", "Example CA", "", (certificate,), (Template("One"), Template("Two")))
    client.directory = Directory("dc1.example.org", (authority,))
    gui = gui()
    editor = open_form(gui, "from-ca")
    fill(editor, server_name="radius.example.org")
    press(gui.window, editor.look_up)
    assert editor.settings["ca_host"].content.get_text() == "ca1.example.org"
    assert editor.options.texts == ["Choose one…", "One", "Two"]
    editor.options.choose("One")
    wait_for(lambda: editor.form.values["template"] == "One" and editor.options is None)
    texts = shown(editor)
    assert any("SHA-256 AB:CD" in text for text in texts)  # to compare it, also after the choice
    assert "from Active Directory" in shown(editor.settings["issuer"])
    press(gui.window, editor.save)
    assert client.sent[0].settings["issuer"] == b"PEM\n" and client.sent[0].settings["template"] == "One"


def test_active_directory_cannot_be_asked(gui, client):
    client.directory = AccessDenied()
    gui = gui()
    editor = open_form(gui, "from-ca")
    press(gui.window, editor.look_up)
    assert "couldn't be looked up" in editor.message.get_label() and editor.save.get_sensitive()
    client.directory = Directory("dc1.example.org")
    press(gui.window, editor.look_up)
    assert any("lists no CA that fits" in text for text in shown(editor))


# --- for everybody -------------------------------------------------------------------------------------------------------


def test_every_control_has_a_name(gui, client):
    """For screen readers: an icon alone says nothing."""
    from gi.repository import Gtk

    store(client)
    gui = gui()
    window = gui.window
    open_form(gui, "from-ca")
    named = [window.new_button, window.connect_button, window.apply_button, window.change_button, window.delete_button, window.notice.close]
    named += [row.focus for row in window.editor.settings.values()] + [window.sidebar.list, *window.sidebar.rows]
    for widget in named:
        assert Gtk.test_accessible_has_property(widget, Gtk.AccessibleProperty.LABEL), widget
    for button in named[:6]:
        assert button.get_tooltip_text()


def test_every_icon_exists(gui):
    from gi.repository import Gdk, Gtk

    from pardus_connector.gui import utils

    theme = Gtk.IconTheme.get_for_display(Gdk.Display.get_default())
    names = [value for name, value in vars(utils).items() if name.endswith("_ICON")]
    names += [*utils.STATE_ICONS.values(), *utils.NETWORK_ICONS.values()]
    assert [name for name in names if not theme.has_icon(name)] == []
    assert set(utils.STATE_ICONS) == set(State)


def test_in_turkish(gui, client, refused):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    gui = gui("tr")
    texts = shown(gui.window)
    assert "Corp (kablosuz)" in texts
    assert "New password" not in texts and "Settings" not in texts and "Network" not in texts
    editor = open_form(gui)
    english = {"New profile", "Profile", "Settings", "Name", "Network", "For", "Connector", "Save", "Cancel"}
    assert not english & set(shown(gui.window))
    press(gui.window, editor.save)
    assert editor.settings["identity"].problem.get_label() == "zorunlu"


def test_starting_it_again_brings_the_window_to_the_front(client, monkeypatch):
    from pardus_connector.gui.app import App

    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nowhere")  # not the one of whoever runs the tests
    store(client)
    app = App(client, client, Texts("en"), ME)
    app.register()
    app.activate()
    (window,) = app.get_windows()
    wait_for(lambda: window._loaded and at_rest(window))
    assert client.handlers == [window.load] and "office" in shown(window.details)
    app.activate()
    assert app.get_windows() == [window]
    window.close()
    assert app.get_windows() == [] and client.handlers == []


def test_the_password_for_somebody_elses_settings_is_not_given(gui, client, monkeypatch):
    store(client, "pc", scope=Scope.MACHINE, user=None)
    window = gui().window
    monkeypatch.setattr(client, "read", lambda name: (_ for _ in ()).throw(AccessDenied()))
    window.show_settings()
    wait_for(lambda: at_rest(window))
    assert window.notice.text == "This needs a password that wasn't given, or you aren't allowed to do it."
    from gi.repository import Gtk

    assert "Show the settings" in [button.get_label() for button in inside(window.details, Gtk.Button)]


def test_without_a_screen():
    environment = {name: value for name, value in os.environ.items() if name not in ("DISPLAY", "WAYLAND_DISPLAY", "GDK_BACKEND")}
    environment |= {"LANGUAGE": "en", "LANG": "en_US.UTF-8"}
    result = subprocess.run([sys.executable, "-m", "pardus_connector.gui"], env=environment, capture_output=True, text=True, timeout=30)
    assert result.returncode == 1
    assert result.stderr.splitlines()[-1] == "There is no screen here to show the window on. In a terminal, use `pardus-connector`."


def test_warnings_are_shown_at_once(gui):
    assert gui(warnings=["Warning: x"]).window.notice.text == "Warning: x"


def test_closing_while_something_goes_on(gui, client):
    store(client)
    gui = gui()
    client.going_on.clear()
    gui.window.connect_button.emit("clicked")
    gui.window.close()
    client.going_on.set()
    wait_for(lambda: "connect" in client.calls)
    wait_for(lambda: True)
    assert gui.window.notice.text == ""
