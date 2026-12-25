"""The full-screen terminal view (#119), with a fake client in Textual's test mode, which needs no terminal."""

import ast
import asyncio
import contextlib
import functools
import importlib
import inspect
import os
import pty
import re
import select
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fake_client import CABLE, CORP, FINE, ME, REFUSED, SECRET, Asking, FrontendClient, Quiet, store
from fakes import Dummy
from test_i18n import TR_PO, compile_po

from pardus_connector import utils as root_utils
from pardus_connector.backends import Network, Owner, State, Status, Target
from pardus_connector.client import CertificateInfo, Directory
from pardus_connector.connectors import Scope
from pardus_connector.enrollment.authorities import Authority, CaCertificate, Template
from pardus_connector.errors import AccessDenied, AuthenticationFailed, ServiceUnavailable
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Place

pytest.importorskip("textual")

from pardus_connector.tui import app as tui_app  # noqa: E402
from pardus_connector.tui import utils, widgets  # noqa: E402
from pardus_connector.tui.dialogs import ChooseFile, Confirm, Password  # noqa: E402

TUI = Path(tui_app.__file__).parent

# Such as one about a widget that never ended, which somebody would see in the terminal after quitting.
pytestmark = pytest.mark.filterwarnings("error::Warning")


@pytest.fixture(autouse=True)
def system(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "BACKUP_DIR", "SETTINGS_FILE", "LOCALE_DIR"):
        monkeypatch.setattr(root_utils, name, tmp_path / name)
    monkeypatch.setattr("pardus_connector.ini.read_safely", lambda path, **options: path.read_text())
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("NO_COLOR", raising=False)


def in_terminal(function):
    """Runs a test that waits for the view."""

    @functools.wraps(function)
    def run(*arguments, **options):
        asyncio.run(asyncio.wait_for(function(*arguments, **options), 40))

    return run


class Person:
    """Somebody at the terminal: what they press, and what they see."""

    def __init__(self, app, pilot, asking, quiet):
        self.app, self.pilot, self.asking, self.quiet = app, pilot, asking, quiet
        self.main, self.desk = app.main, app.main.desk

    @property
    def lines(self):
        return [strip.text.rstrip() for strip in self.app.screen._compositor.render_strips()]

    @property
    def text(self):
        """Everything on the screen, with single spaces. A line that is wrapped at its side stays wrapped."""
        return "\n".join(" ".join(line.split()) for line in self.lines)

    @property
    def editor(self):
        return self.main.editor

    @property
    def keys(self):
        """What the last line offers."""
        return [key for key, _text, _action in self.main.bar.keys]

    async def until(self, condition, seconds=10):
        end = time.monotonic() + seconds
        while not condition():
            assert time.monotonic() < end, f"timed out:\n{self.text}"
            await self.pilot.pause(0.005)

    def is_at_rest(self):
        """Whether the view waits for nothing."""
        desk = self.desk
        pending = self.editor is not None and (not self.editor.is_mounted or self.editor.filling.waits)
        reading = desk.info is not None and desk.info.own and desk.chosen not in desk.known
        return desk.loaded and not (desk.loading or desk.busy or pending or reading)

    async def rest(self):
        await self.until(self.is_at_rest)
        await self.pilot.pause()
        await self.until(self.is_at_rest)
        await self.pilot.pause()

    async def press(self, *keys):
        await self.pilot.press(*keys)
        await self.rest()

    async def type(self, text):
        await self.pilot.press(*("space" if c == " " else c for c in text))
        await self.pilot.pause()

    async def click(self, widget):
        assert await self.pilot.click(widget)
        await self.pilot.pause()
        await self.rest()

    async def open_form(self, connector="dummy"):
        self.main.set_focus(None)
        await self.press("n")
        if self.editor.connector.chosen != connector:
            self.editor.connector.choose(connector)
            await self.until(lambda: self.editor.form.connector.name == connector)
            await self.rest()
        return self.editor

    async def fill(self, **values):
        for name, value in values.items():
            self.editor.inputs[name].focus()
            await self.pilot.pause()
            await self.type(value)


@pytest.fixture
def client():
    return FrontendClient()


@pytest.fixture
def tui(client):
    """Start the view, and wait until it shows the profiles."""

    @contextlib.asynccontextmanager
    async def start(language="en", size=(80, 24), loaded=True, **options):
        asking, quiet = Asking(client), Quiet(client)

        def listen(app):
            return client.on_changed(lambda: app.hand_over(lambda _none: app.main.desk.load(), None))

        app = tui_app.App(asking, quiet, Texts(language), ME, listen=listen, **options)
        async with app.run_test(size=size) as pilot:
            person = Person(app, pilot, asking, quiet)
            if loaded:
                await person.rest()
            yield person
        assert client.handlers == []

    return start


# --- the list and the profile ------------------------------------------------------------------------------


@in_terminal
async def test_without_a_profile(tui):
    async with tui() as person:
        assert "There are no profiles yet" in person.text and person.keys == ["n", "q"]
        assert person.app.focused is person.main.nothing_button
        await person.press("enter")
        assert person.editor is not None


@in_terminal
async def test_the_list(tui, client):
    store(client, "pc", CORP, None, Scope.MACHINE)
    store(client)
    store(client, "all", CABLE, None)
    client.statuses["pc"] = Status(State.FAILED, "no answer")
    async with tui() as person:
        shown = [line.partition("│")[0].strip() for line in person.lines[1:9]]
        assert shown == ["eno1 (cable)", "all", "any user, connected", "office", f"{ME}, connected", "Corp (Wi-Fi)", "pc", "the machine, failed"]  # fmt: skip
        assert person.desk.chosen == "office" and person.main.sidebar.name_there == "office"  # one's own
        assert person.app.focused is person.main.sidebar


@in_terminal
async def test_ones_own_profile(tui, client):
    store(client, identity="alice@example.org")
    async with tui() as person:
        text = person.text
        for each in ("Network eno1 (cable)", f"For {ME}", "Connector Dummy", "Identity alice@example.org"):
            assert each in text
        assert SECRET not in text and "Password" not in text and client.asked_for == []


@in_terminal
async def test_moving_through_the_list(tui, client):
    """The networks between the profiles are passed over, and nobody is asked for a password."""
    store(client)
    store(client, "wifi", CORP, identity="bob")
    store(client, "pc", CORP, None, Scope.MACHINE)
    async with tui() as person:
        await person.press("down")
        assert person.desk.chosen == "pc" and "Only administrators can see the settings" in " ".join(person.text.split())
        await person.press("down")
        assert person.desk.chosen == "wifi" and "Identity bob" in person.text
        await person.pilot.click(person.main.sidebar, offset=(3, 2))
        await person.rest()
        assert person.desk.chosen == "office" and "Identity alice" in person.text
        assert person.asking.calls == [] and client.asked_for == []


@in_terminal
async def test_somebody_elses_settings_need_a_password(tui, client):
    store(client, "pc", CABLE, None, Scope.MACHINE, identity="host/pc1")
    async with tui() as person:
        assert client.asked_for == []
        person.quiet.read = client.read
        await person.click(person.main.details.settings_button)
        assert client.asked_for[0] == "read" and "host/pc1" in person.text


@in_terminal
async def test_a_connector_that_is_installed_meanwhile(tui, client):
    """#122: the daemon restarts, and says so. The form then offers it."""
    from fakes import Dummy

    class Campus(Dummy):
        name, label = "campus", "Campus account"

    async with tui() as person:
        client.store.connectors["campus"] = Campus
        client.handlers[0]()
        await person.until(lambda: "campus" in person.desk.connectors)
        del client.store.connectors["campus"]
        client.handlers[0]()
        await person.until(lambda: "campus" not in person.desk.connectors)


@in_terminal
async def test_what_changes_from_outside(tui, client):
    store(client)
    async with tui() as person:
        client.statuses["office"] = Status(State.DISCONNECTED, "the cable is out")
        client.handlers[0]()
        await person.until(lambda: "disconnected: the cable is out" in person.text)
        assert person.main.sidebar.highlighted == 1
        client.store.delete("office")
        client.handlers[0]()
        await person.until(lambda: "There are no profiles yet" in person.text)
        assert person.keys == ["n", "q"] and person.app.focused is person.main.nothing_button
        store(client)
        client.handlers[0]()
        await person.until(lambda: "Identity alice" in person.text)
        assert person.app.focused is person.main.sidebar


@in_terminal
async def test_certificates(tui, client):
    store(client)
    client.enrolled = [
        CertificateInfo("Example CA", ("office",), ME, "2027-01-20T14:05:00+00:00", "2026-12-30T14:05:00+00:00"),
        CertificateInfo("Example CA", ("other",)),
    ]
    async with tui(size=(120, 40)) as person:
        assert f"Certificate of {ME} from Example CA, for office" in person.text and "for other" not in person.text
        assert "Expires: 2027-01-20" in person.text


@in_terminal
async def test_names_that_hold_markup_or_control_characters(tui, client):
    """Anyone nearby can choose a Wi-Fi network's name."""
    name = "[red]x[/] [/y]\x1b[1m"
    store(client, target=Target.wifi(name))
    client.seen = [Network(Target.wifi(name), True, True)]
    async with tui(size=(120, 30)) as person:
        shown = r"[red]x[/] [/y]\x1b[1m (Wi-Fi)"
        assert shown in person.text and person.lines[1].startswith(r" [red]x[/] [/y]\x1b[1m")
        await person.press("d")
        assert f"Delete profile office, {shown}, for {ME}?" in person.text
        await person.press("escape")
        await person.open_form()
        assert f"[{shown}" in person.text
        await person.press("ctrl+s", "enter")


# --- when the daemon doesn't answer --------------------------------------------------------------------------


@in_terminal
async def test_the_service_not_running(tui, client):
    client.fail = ServiceUnavailable(reason="not there")
    async with tui(loaded=False) as person:
        await person.until(lambda: "not there" in person.text)
        assert person.keys == ["q"]
        await person.pilot.press("n")  # which can't be used yet
        assert person.editor is None
        client.fail = None
        store(client)
        assert person.app.focused is person.main.nothing_button
        await person.press("enter")
        assert "Identity alice" in person.text and person.app.focused is person.main.sidebar
        client.fail = ServiceUnavailable(reason="gone again")
        person.desk.load()
        await person.until(lambda: "gone again" in person.text)
        assert "Identity alice" in person.text


@in_terminal
async def test_a_mistake_in_the_program_does_not_make_it_wait_for_ever(tui, client, monkeypatch, caplog):
    store(client)
    async with tui() as person:
        monkeypatch.setattr(client, "apply", lambda name: 1 / 0)
        await person.press("a")
        assert "Something went wrong" in person.text and "ZeroDivisionError" in caplog.text


# --- what the keys do -------------------------------------------------------------------------------------------------


@in_terminal
async def test_connecting_leaves_the_rest_usable(tui, client):
    store(client)
    store(client, "wifi", CORP, identity="bob")
    async with tui() as person:
        client.going_on.clear()
        await person.pilot.press("c")
        await person.until(lambda: "Working; a login can take a minute or two" in person.text)
        assert person.keys == ["q"]
        await person.pilot.press("d", "n", "a")  # which can't be used now
        assert person.editor is None and person.app.screen is person.main
        await person.pilot.press("down")
        await person.until(lambda: "Identity bob" in person.text)
        client.going_on.set()
        await person.rest()
        assert "Connected with profile office." in person.text and "Working" not in person.text
        assert person.keys == ["n", "c", "a", "e", "d", "q"]


@in_terminal
async def test_connecting_without_the_network(tui, client):
    store(client)
    client.backend.away.add(CABLE)
    async with tui() as person:
        await person.press("c")
        assert "isn't there" in person.text
        await person.press("escape")
        assert not person.main.notice.display


@in_terminal
async def test_the_keys_can_be_clicked(tui, client):
    store(client)
    async with tui() as person:
        apply = next(key for key in person.main.bar.children if key.key == "a")
        await person.click(apply)
        assert "Profile office is up to date." in person.text
        await person.click(person.main.notice.close_button)
        assert "up to date" not in person.text


@in_terminal
async def test_a_long_message_can_be_read_to_its_end(tui, client, monkeypatch):
    """Such as one with a whole command: what matters is at its end."""
    store(client)

    def apply(name):
        raise ServiceUnavailable(reason="word " * 400 + "the end")

    monkeypatch.setattr(client, "apply", apply)
    async with tui() as person:
        await person.press("a")
        assert "the end" not in person.text and "office" in person.text
        person.main.notice.scroll.focus()
        await person.pilot.press("end")
        await person.until(lambda: "the end" in person.text)


@in_terminal
async def test_deleting_asks_first(tui, client):
    store(client)
    async with tui() as person:
        await person.press("d")
        assert isinstance(person.app.screen, Confirm) and f"Delete profile office, eno1 (cable), for {ME}?" in person.text
        await person.press("enter")  # which means no
        assert client.store.names() == ["office"] and person.app.screen is person.main
        await person.press("d", "escape")
        assert client.store.names() == ["office"]
        await person.press("d", "tab", "enter")
        assert client.store.names() == [] and "Deleted profile office." in person.text


# --- after the network refused a password (Q70) -----------------------------------------------------------------------


@pytest.fixture
def refused(client, monkeypatch):
    monkeypatch.setattr(Dummy, "after_refusal", "Use `pardus-connector change {profile}`.")
    store(client, "a-first")
    store(client, "office", CORP)
    client.statuses["office"] = REFUSED


@in_terminal
async def test_a_refused_profile_is_shown_and_asks_for_the_new_password(tui, client, refused):
    async with tui() as person:
        assert person.desk.chosen == "office" and "The network refused the login." in person.text
        assert "pardus-connector change" not in person.text  # that is for a command line
        entry = person.main.details.secrets["password"]
        assert person.app.focused is entry and person.main.details.send.disabled and person.keys == ["Enter", "Esc"]
        await person.type("new")
        client.statuses["office"] = Status(State.FAILED, "refused once more", refused=True)  # something changed meanwhile
        client.handlers[0]()
        await person.until(lambda: "refused once more" in person.text)
        assert person.main.details.secrets["password"] is entry and entry.value == "new" and person.app.focused is entry
        assert "[•••" in person.text and "[new" not in person.text
        client.statuses["office"] = FINE
        await person.type("-pass")
        await person.press("enter")
        assert client.sent[-1].settings == {"identity": "alice", "password": "new-pass"}
        assert "Changed profile office." in person.text and person.main.details.secrets == {} and client.asked_for == []
        assert person.app.focused is person.main.sidebar


@in_terminal
async def test_letters_are_typed_where_somebody_types(tui, client, refused):
    """They are keys elsewhere, and the last line only shows those that work."""
    async with tui() as person:
        await person.type("nd")
        assert person.main.details.secrets["password"].value == "nd" and person.editor is None and person.app.screen is person.main
        await person.press("escape")
        assert person.app.focused is person.main.sidebar and person.keys == ["n", "c", "a", "e", "d", "q"]
        await person.press("n")
        assert person.editor is not None and person.keys == ["Ctrl+S", "Esc"]


@in_terminal
async def test_the_password_gets_the_keyboard_once_connecting_was_refused(tui, client, monkeypatch):
    monkeypatch.setattr(Dummy, "after_refusal", "Use `pardus-connector change {profile}`.")
    store(client)

    def refuse(name):
        client.statuses[name] = REFUSED
        raise AuthenticationFailed(interface="eno1", reason=REFUSED.reason)

    monkeypatch.setattr(client, "connect", refuse)
    async with tui() as person:
        await person.press("c")
        await person.until(lambda: person.app.focused is person.main.details.secrets.get("password"))
        assert "the login was refused" in person.text


# --- the form ----------------------------------------------------------------------------------------------------------------


@in_terminal
async def test_a_new_profile(tui, client):
    async with tui() as person:
        editor = await person.open_form()
        assert editor.network.texts == ["eno1 (cable)", "Corp (Wi-Fi)", "Another Wi-Fi network…"]
        assert editor.owner.texts == [f"{ME} (you)", "the machine", "any user"] and editor.name_entry.value == "eno1"
        await person.fill(identity="alice", password=SECRET)
        assert SECRET not in person.text
        await person.press("ctrl+s")
        (sent,) = client.sent
        assert (sent.name, sent.target, sent.scope, sent.user, sent.connector) == ("eno1", CABLE, Scope.USER, ME, "dummy")
        assert sent.settings == {"identity": "alice", "password": SECRET}
        assert person.editor is None and person.desk.chosen == "eno1" and "Identity alice" in person.text
        assert f"Created profile eno1 for {ME}." in person.text and client.asked_for == []
        assert person.app.focused is person.main.sidebar


@in_terminal
async def test_only_with_the_keyboard(tui, client):
    """From the first key to the saved profile, as in a text console without a mouse."""
    async with tui() as person:
        await person.press("n")
        await person.press("enter")
        await person.press("down", "enter")
        assert person.editor.form.target == CORP and person.editor.name_entry.value == "Corp"
        await person.press("tab", "tab", "enter")
        await person.press("down", "enter")
        assert person.editor.form.connector.name == "dummy"
        await person.press("tab", "tab")
        await person.type("alice")
        await person.press("tab")
        await person.type(SECRET)
        await person.press("enter")
        assert client.sent[0].target == CORP and client.sent[0].settings == {"identity": "alice", "password": SECRET}


@in_terminal
async def test_the_name_follows_the_network_until_somebody_types_one(tui, client):
    async with tui() as person:
        editor = await person.open_form()
        editor.network.choose(CORP)
        await person.rest()
        assert editor.name_entry.value == "Corp" and editor.form.name == "Corp"
        editor.name_entry.focus()
        await person.press("end")
        await person.type("2")
        editor.network.choose(CABLE)
        await person.rest()
        assert editor.name_entry.value == "Corp2" and editor.form.name == "Corp2"


@in_terminal
async def test_a_wifi_network_that_is_not_in_the_list(tui, client):
    async with tui() as person:
        editor = await person.open_form()
        assert not editor.ssid.parent.display
        editor.network.choose(None)
        await person.rest()
        assert person.app.focused is editor.ssid and editor.form.target is None
        await person.press("ctrl+s")
        assert editor.places[Place.NETWORK].problem.text == "required" and client.sent == []
        assert editor.places[Place.NAME].problem.display and person.app.focused is editor.ssid
        await person.type("Hidden")
        await person.rest()
        assert editor.name_entry.value == "Hidden" and editor.form.target == Target.wifi("Hidden")
        assert not editor.places[Place.NETWORK].problem.display and not editor.places[Place.NAME].problem.display


@in_terminal
async def test_everything_wrong_is_marked_and_the_first_gets_the_keyboard(tui, client):
    async with tui() as person:
        editor = await person.open_form()
        editor.name_entry.value = "no/name"
        await person.press("ctrl+s")
        assert "must be 1 to 64 letters" in editor.places[Place.NAME].problem.text
        assert {name: row.problem.text for name, row in editor.settings.items() if row.problem.display} == {"identity": "required", "password": "required"}  # fmt: skip
        assert "Nothing was saved. Correct what is marked." in person.text and person.app.focused is editor.name_entry
        await person.fill(identity="alice")
        assert not editor.settings["identity"].problem.display and editor.settings["password"].problem.display


@in_terminal
async def test_a_password_is_not_asked_for_only_to_find_mistakes(tui, client):
    """Over SSH, polkit asks for one even for one's own profiles."""
    async with tui() as person:
        await person.open_form()
        person.asking.calls.clear()
        await person.press("ctrl+s")
        assert "Nothing was saved" in person.text and person.asking.calls == [] and "check" in client.calls


@in_terminal
async def test_what_is_wrong_can_be_seen_with_the_first_mark(tui, client):
    """Wherever the end of the terminal is, also right between the input and what is wrong with it."""
    for height in range(12, 19):
        async with tui(size=(80, height)) as person:
            editor = await person.open_form()
            await person.press("ctrl+s")
            await person.until(lambda: "required" in person.text)
            assert person.app.focused is editor.inputs["identity"] and "Identity [" in person.text


@in_terminal
async def test_changing_a_profile(tui, client):
    store(client)
    async with tui() as person:
        await person.press("e")
        editor = person.editor
        assert editor.inputs["identity"].value == "alice" and editor.inputs["password"].value == ""
        assert "Leave it empty to keep the stored one." in person.text and Place.NAME not in editor.places
        editor.inputs["identity"].value = "bob"
        await person.press("ctrl+s")
        assert "password" not in client.sent[-1].settings and client.backend.profiles[CABLE, client.sent[-1].owner].password == SECRET
        assert "Changed profile office." in person.text and "Identity bob" in person.text


@in_terminal
async def test_giving_up(tui, client):
    store(client)
    async with tui() as person:
        await person.press("e")
        await person.fill(identity="x")
        await person.press("escape")
        assert person.editor is None and "Identity alice" in person.text and client.sent == []
        assert person.app.focused is person.main.sidebar


@in_terminal
async def test_giving_up_before_the_answers_come(tui, client, monkeypatch):
    """#140: they are for a form that isn't there any more, and ended the program."""
    going_on = threading.Event()
    for name in ("networks", "defaults"):
        monkeypatch.setattr(client, name, lambda *a, answer=getattr(client, name): (going_on.wait(10), answer(*a))[1])
    async with tui() as person:
        await person.pilot.press("n")
        await person.until(lambda: "Looking for networks…" in person.text)
        given_up = person.editor
        await person.pilot.press("escape")
        await person.until(lambda: person.editor is None)
        going_on.set()
        await person.until(lambda: not [each for each in threading.enumerate() if each.name.endswith("(work)")])
        await person.rest()
        assert given_up.inputs == {} and given_up.filling.waits  # it heard of none of them
        assert (await person.open_form()).network.chosen == CABLE


async def steps(number):
    """Let the view go on for so many steps, which is less than it needs to draw the form."""
    for _ in range(number):
        await asyncio.sleep(0)


@in_terminal
async def test_giving_up_while_the_form_is_being_drawn(tui, client):
    """#140: at some of these moments, Textual didn't find the parts of a list any more, and ended the program."""
    async with tui() as person:
        for number in range(20):
            person.desk.create()
            await steps(number)
            person.desk.cancelled()
            await person.rest()
            assert person.app.is_running and person.editor is None, number


@in_terminal
async def test_other_settings_while_the_ones_before_are_being_drawn(tui, client):
    """#140: as when the networks bring another kind of network, or somebody chooses another connector."""
    async with tui() as person:
        editor = await person.open_form("colourful")
        for number in range(12):
            editor.filling.choose_connector("dummy")
            await person.until(lambda: "identity" in editor.inputs)
            editor.filling.choose_connector("colourful")
            await person.until(lambda: "colour" in editor.inputs)
            await steps(number)
            editor.show_settings({})
            await person.rest()
            assert person.app.is_running and "This connector has no settings." in person.text, number


@pytest.mark.parametrize("number", [2, 6, 8])  # before the lists are there, and before each of their parts is filled in
@in_terminal
async def test_quitting_while_the_form_is_being_drawn(tui, client, number):
    async with tui() as person:
        person.desk.create()
        await steps(number)
        person.app.exit()


@in_terminal
async def test_nothing_can_be_given_up_while_it_is_being_saved(tui, client, monkeypatch):
    going_on, save = threading.Event(), client.save
    monkeypatch.setattr(client, "save", lambda profile: (going_on.wait(10), save(profile))[1])
    async with tui() as person:
        await person.open_form()
        await person.fill(identity="alice", password=SECRET)
        await person.pilot.press("ctrl+s")
        await person.until(lambda: "Working" in person.text)
        await person.pilot.press("escape", "ctrl+s", "q", "n")
        for key in person.main.bar.children:
            await person.pilot.click(key)
        assert person.editor is not None and person.app.is_running
        going_on.set()
        await person.rest()
        assert person.editor is None and len(client.sent) == 1


@in_terminal
async def test_a_new_profile_that_does_not_work(tui, client, monkeypatch):
    saved = client.save

    def save(profile):
        saved(profile)
        raise AuthenticationFailed(target="eno1", reason="rejected")

    monkeypatch.setattr(client, "save", save)
    async with tui() as person:
        await person.open_form()
        await person.fill(identity="alice", password="wrong")
        await person.press("ctrl+s")
        assert person.editor is None and person.desk.chosen == "eno1" and "is stored, but it doesn't work yet" in person.text


@in_terminal
async def test_a_new_profile_with_a_wrong_password(tui, client, monkeypatch):
    """The next thing to do is typing the right one."""
    monkeypatch.setattr(Dummy, "after_refusal", "Use `pardus-connector change {profile}`.")
    saved = client.save

    def save(profile):
        saved(profile)
        client.statuses["eno1"] = REFUSED
        raise AuthenticationFailed(target="eno1", reason="rejected")

    monkeypatch.setattr(client, "save", save)
    async with tui() as person:
        await person.open_form()
        await person.fill(identity="alice", password="wrong")
        await person.press("ctrl+s")
        await person.until(lambda: "refused the login" in person.text)
        assert person.app.focused is person.main.details.secrets["password"]


@in_terminal
async def test_a_change_that_does_not_work_stays_in_the_form(tui, client, monkeypatch):
    store(client)

    def save(profile):
        raise AccessDenied

    monkeypatch.setattr(client, "save", save)
    async with tui() as person:
        await person.press("e")
        await person.press("ctrl+s")
        assert person.editor is not None and person.main.bar.display
        assert "This needs a password that wasn't given" in " ".join(person.editor.message.text.split())
        assert person.app.focused is person.editor.save


@in_terminal
async def test_a_profile_for_the_machine_says_that_it_needs_a_password(tui, client):
    async with tui() as person:
        editor = await person.open_form()
        assert "administrator's password" not in person.text
        editor.owner.choose(Owner.machine())
        await person.until(lambda: "Saving it needs an administrator's password." in person.text)


@in_terminal
async def test_every_kind_of_setting(tui, client):
    """A connector from another package needs no code here."""
    async with tui() as person:
        editor = await person.open_form("colourful")
        assert editor.inputs["colour"].texts == ["Not chosen", "red", "blue"]
        editor.inputs["colour"].choose("blue")
        await person.press("ctrl+s")
        assert client.sent[0].settings == {"colour": "blue"}
        editor = await person.open_form()
        await person.fill(identity="alice", password=SECRET, retries="3")
        assert editor.inputs["check_server"].text == "yes"
        editor.inputs["check_server"].choose(False)
        editor.name_entry.value = "second"
        await person.rest()
        await person.press("ctrl+s")
        assert client.sent[1].settings["check_server"] is False and client.sent[1].settings["retries"] == 3


@in_terminal
async def test_locked_settings_are_shown_and_cannot_be_changed(tui, client):
    root_utils.SETTINGS_FILE.write_text("[defaults]\nidentity = everybody@example.org\n[locked]\nsettings = identity\n")
    async with tui() as person:
        editor = await person.open_form()
        assert "everybody@example.org" in person.text and "Locked by an administrator" in person.text and "identity" not in editor.inputs
        await person.fill(password=SECRET)
        await person.press("ctrl+s")
        assert client.sent[0].settings["identity"] == "everybody@example.org"


@in_terminal
async def test_a_file_is_chosen_from_the_folders(tui, client, tmp_path):
    folder = tmp_path / "[b]certificates"
    folder.mkdir()
    (folder / "ca.pem").write_text("x")
    (tmp_path / ".hidden").mkdir()
    async with tui() as person:
        editor = await person.open_form("from-ca")
        file = editor.inputs["issuer"]
        assert file.clear.disabled
        file.button.press()
        await person.until(lambda: isinstance(person.app.screen, ChooseFile) and "[b]certificates" in person.text)
        assert ".hidden" not in person.text
        await person.pilot.press("down")
        while "[b]certificates" not in str(person.app.screen.files.cursor_node.label):
            await person.pilot.press("down")
        await person.pilot.press("enter")
        await person.until(lambda: "ca.pem" in person.text)
        await person.pilot.press("down", "enter")
        await person.until(lambda: person.app.screen is person.main)
        assert file.entry.value == editor.form.values["issuer"] == str(folder / "ca.pem")
        file.button.press()  # begins where the file is
        await person.until(lambda: isinstance(person.app.screen, ChooseFile) and "ca.pem" in person.text)
        person.app.screen.up.press()
        await person.until(lambda: "PROFILE_DIR" in person.text or "[b]certificates" in person.lines[-10] or person.app.screen.files.path == tmp_path)
        await person.pilot.press("escape")
        await person.until(lambda: person.app.screen is person.main)
        file.clear.press()
        await person.until(lambda: editor.form.values["issuer"] is None)
        assert file.entry.value == "" and file.clear.disabled


@in_terminal
async def test_a_path_is_typed(tui, client):
    async with tui() as person:
        editor = await person.open_form("from-ca")
        editor.inputs["issuer"].entry.focus()
        await person.type("~/ca.pem")
        assert editor.form.values["issuer"] == "~/ca.pem" and not editor.inputs["issuer"].clear.disabled
        await person.press(*["backspace"] * 8)
        assert editor.form.values["issuer"] is None and editor.inputs["issuer"].clear.disabled


@in_terminal
async def test_a_file_that_pardus_connector_keeps(tui, client, tmp_path):
    """Its own copy has a name that nobody knows. It isn't typed in, and stays unless somebody gives another one."""
    path = tmp_path / "ca.pem"
    path.write_text("x")
    store(client, ca_cert=str(path))
    async with tui() as person:
        await person.press("e")
        file = person.editor.inputs["ca_cert"]
        assert file.entry.value == "" and file.entry.placeholder == "stored by pardus-connector" and not file.clear.disabled
        kept = person.editor.form.values["ca_cert"]
        await person.press("ctrl+s")
        assert kept.startswith(str(root_utils.FILES_DIR)) and client.sent[-1].settings["ca_cert"] == kept


@in_terminal
async def test_looking_up_the_ca(tui, client):
    certificate = CaCertificate("CN=Example CA", "2031-01-01T00:00:00+00:00", "AB:CD", "PEM\n")
    authority = Authority("ca1.example.org", "Example CA", "", (certificate,), (Template("One"), Template("Two")))
    client.directory = Directory("dc1.example.org", (authority,))
    async with tui(size=(100, 60)) as person:
        editor = await person.open_form("from-ca")
        await person.fill(server_name="radius.example.org")
        await person.click(editor.look_up)
        assert editor.inputs["ca_host"].value == "ca1.example.org"
        assert editor.options.texts == ["Choose one…", "One", "Two"] and person.app.focused is editor.options
        editor.options.choose("One")
        await person.until(lambda: editor.form.values["template"] == "One" and editor.options is None)
        await person.rest()
        assert "SHA-256 AB:CD" in person.text and "from Active Directory" in editor.inputs["issuer"].entry.placeholder
        assert person.app.focused is editor.save
        await person.press("enter")
        assert client.sent[0].settings["issuer"] == b"PEM\n" and client.sent[0].settings["template"] == "One"


@pytest.mark.parametrize("dialog", ["question", "files", "password"])
@in_terminal
async def test_quitting_from_a_dialog(tui, client, dialog):
    store(client)
    async with tui() as person:
        if dialog == "question":
            await person.press("d")
        elif dialog == "files":
            (await person.open_form("from-ca")).inputs["issuer"].button.press()
        else:
            person.app.push_screen(Password(person.app.texts, FakeRequest(person.app)))
        await person.until(lambda: person.app.screen is not person.main)
        await person.pilot.press("ctrl+q")
        await person.until(lambda: person.app._exit)


# --- polkit's questions ------------------------------------------------------------------------------------------------------


class FakeRequest:
    """One of polkit's questions, as the dialog knows it."""

    def __init__(self, app, users=("alice",), password=SECRET):
        self.app, self.message, self.users, self.password = app, "Authentication is needed for [b]that[/b]", list(users), password
        self.began, self.answers = [], []

    def _tell(self, what, *given):
        threading.Thread(target=lambda: self.app.hand_over(lambda _none: getattr(self.view, what)(*given), None)).start()

    def begin(self, user, view):
        self.began.append(user)
        self.view = view
        self._tell("show_prompt", "Password: ", True)

    def answer(self, text):
        self.answers.append(text)
        if text == self.password:
            self._tell("close")
        else:
            self._tell("show_wrong")
            self._tell("show_prompt", "Password: ", True)

    def cancel(self):
        self.answers.append(None)
        self._tell("close")


async def ask(person, request):
    person.app.push_screen(Password(person.app.texts, request))
    await person.until(lambda: isinstance(person.app.screen, Password) and not person.app.screen.entry.disabled)
    return person.app.screen


@in_terminal
async def test_polkit_asks_inside_the_view(tui, client):
    store(client)
    async with tui() as person:
        before = person.text
        request = FakeRequest(person.app)
        dialog = await ask(person, request)
        assert "Authentication is needed for [b]that[/b]" in person.text and "Password of alice" in person.text
        assert "Password:" not in person.text and person.app.focused is dialog.entry
        await person.type("wrong")
        assert "wrong" not in person.text
        await person.pilot.press("enter")
        await person.until(lambda: "That wasn't right. Try again." in person.text and not dialog.entry.disabled)
        assert dialog.entry.value == ""
        await person.type(SECRET)
        await person.pilot.press("enter")
        await person.until(lambda: person.app.screen is person.main)
        await person.pilot.pause()
        assert request.answers == ["wrong", SECRET] and person.text == before
        await person.press("n")  # and the view goes on
        assert person.editor is not None


@in_terminal
async def test_nobody_answers_polkit(tui, client):
    async with tui() as person:
        request = FakeRequest(person.app)
        await ask(person, request)
        await person.pilot.press("escape")
        await person.until(lambda: person.app.screen is person.main)
        assert request.answers == [None]
        await person.press("n")
        assert person.editor is not None


@in_terminal
async def test_one_of_several_administrators(tui, client):
    async with tui() as person:
        request = FakeRequest(person.app, ("alice", "bob"))
        dialog = await ask(person, request)
        assert "Whose password" in person.text and dialog.users.texts == ["alice", "bob"]
        dialog.users.choose("bob")
        await person.until(lambda: request.began == ["alice", "bob"])
        await person.pilot.press("escape")
        await person.until(lambda: person.app.screen is person.main)


@in_terminal
async def test_another_question_of_pam(tui, client):
    """Such as one for a second factor, which can be read while it is typed."""
    async with tui() as person:
        dialog = await ask(person, FakeRequest(person.app))
        dialog.show_text("Look at your phone")
        dialog.show_prompt("Code:", False)
        await person.type("123")
        assert "Look at your phone" in person.text and "Code:" in person.text and "[123" in person.text
        await person.pilot.press("escape")
        await person.until(lambda: person.app.screen is person.main)


@in_terminal
async def test_a_question_that_is_over_while_another_one_is_shown(tui, client):
    async with tui() as person:
        first, second = FakeRequest(person.app), FakeRequest(person.app)
        await ask(person, first)
        await ask(person, second)
        first._tell("close")
        await person.pilot.pause(0.05)
        assert isinstance(person.app.screen, Password)
        await person.pilot.press("escape")
        await person.until(lambda: person.app.screen is person.main)


# --- for everybody -------------------------------------------------------------------------------------------------------


@in_terminal
async def test_in_turkish(tui, client, refused):
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    english = {"New", "profile", "Profile", "Settings", "Name", "Network", "For", "Connector", "Save", "Cancel", "Quit", "Delete", "Back", "file", "Folder"}

    def words(person):
        """Those on the screen, below the program's name."""
        return set(re.findall(r"\w+", person.text.partition("\n")[2]))

    async with tui("tr") as person:
        assert "Corp (kablosuz)" in person.text and not english & words(person)
        editor = await person.open_form()
        assert not english & words(person)
        await person.press("ctrl+s")
        assert editor.settings["identity"].problem.text == "zorunlu"
        editor.inputs["ca_cert"].button.press()
        await person.until(lambda: isinstance(person.app.screen, ChooseFile))
        assert not english & (words(person) - {"file"})
        await person.pilot.press("escape")
        await person.until(lambda: person.app.screen is person.main)
        await ask(person, FakeRequest(person.app))
        assert "Password of" not in person.text
        await person.pilot.press("escape")
        await person.until(lambda: person.app.screen is person.main)


@in_terminal
async def test_the_smallest_terminal(tui, client):
    """Every key and every button can be seen at 80 × 24, in Turkish too, whose words are longer."""
    compile_po(TR_PO, root_utils.LOCALE_DIR, "tr")
    store(client)
    for language in ("en", "tr"):
        async with tui(language) as person:
            assert len(person.keys) == 6 and all(key.region.right <= 80 and key.region.width for key in person.main.bar.children)
            editor = await person.open_form()
            for button in (editor.save, editor.cancel):
                assert button.region.width == len(button.text) + 4 + 2 and button.region.right <= 80 and button.region.bottom <= 23
            editor.inputs["ca_cert"].clear.scroll_visible(animate=False)
            await person.pilot.pause()
            assert editor.inputs["ca_cert"].clear.region.right <= 80


@in_terminal
async def test_what_is_chosen_can_be_seen(tui, client, monkeypatch):
    """With colours it is on another background, and without them it is underlined."""
    store(client)
    store(client, "wifi", CORP)

    def looks(person, widget, line=0):
        x, y = widget.content_region.offset
        return person.app.screen.get_style_at(x + 3, y + line)

    async with tui() as person:
        office, wifi = looks(person, person.main.sidebar, 1), looks(person, person.main.sidebar, 4)
        assert (office.color, office.bgcolor) == (wifi.bgcolor, wifi.color) or office.bgcolor != wifi.bgcolor
    monkeypatch.setenv("NO_COLOR", "1")
    async with tui() as person:
        assert looks(person, person.main.sidebar, 1).underline and looks(person, person.main.sidebar, 1).bold and not looks(person, person.main.sidebar, 4).underline
        editor = await person.open_form("from-ca")
        await person.pilot.pause()
        assert looks(person, editor.network).underline and not looks(person, editor.owner).underline
        editor.inputs["issuer"].button.press()
        await person.until(lambda: isinstance(person.app.screen, ChooseFile))
        await person.pilot.pause()
        await person.until(lambda: looks(person, person.app.screen.files).underline)
        assert not looks(person, person.app.screen.files, 1).underline
        await person.pilot.press("escape")
        await person.until(lambda: person.app.screen is person.main)
        editor.save.focus()
        await person.pilot.pause()
        assert looks(person, editor.save).underline and not looks(person, editor.cancel).underline


@in_terminal
async def test_warnings_are_shown_at_once(tui):
    async with tui(warnings=["Warning: x", "Warning: y"]) as person:
        assert person.main.notice.label.text == "Warning: x\nWarning: y"


@in_terminal
async def test_quitting_while_something_goes_on(tui, client):
    """It doesn't wait for a login that nobody answers."""
    store(client)
    client.going_on.clear()
    began = time.monotonic()
    async with tui() as person:
        await person.pilot.press("c")
        await person.until(lambda: person.desk.busy)
        await person.pilot.press("q")
    assert time.monotonic() - began < 8
    client.going_on.set()


def test_every_state_has_a_look():
    assert set(utils.STATE_STYLES) == set(State)


def test_no_name_is_one_of_textuals_own():
    """An attribute ``_closed`` of a dialog once made the whole view stop: Textual has one, which says whether a screen still runs."""
    assigned = re.compile(r"self\.(\w+)(?:\s*:[^=\n]+)?\s*=[^=]")
    allowed = {"highlighted", "value", "label", "display", "disabled", "placeholder", "password", "can_focus"}  # these are meant to be Textual's
    for path in TUI.glob("*.py"):
        if path.stem in ("__main__", "agent", "listening"):
            continue
        module = importlib.import_module(f"pardus_connector.tui.{path.stem}")
        for name, each in inspect.getmembers(module, inspect.isclass):
            bases = [base for base in each.__mro__ if base.__module__.startswith("textual")]
            if each.__module__ != module.__name__ or not bases:
                continue
            theirs = {key for base in bases for key in vars(base)}
            theirs |= {key for base in bases for key in assigned.findall(inspect.getsource(base))}
            assert set(assigned.findall(inspect.getsource(each))) & theirs <= allowed, name


def test_texts_are_shown_as_they_are():
    """Neither as markup nor as what a terminal would obey. Names are made harmless earlier too, but not every text is a name."""
    text = "[b]x[/b]\x1b[2J"
    shown = r"[b]x[/b]\x1b[2J"
    assert widgets.plain(f"{text}\nb").plain == f"{shown}\nb" and widgets.line(text).plain == shown
    assert widgets.Button(text, lambda: None).label.plain == f"[ {shown} ]"
    assert widgets.Choice([(1, text)], 1, print).texts == [shown]


def test_every_text_is_only_shown():
    """Textual reads a ``str`` as markup in many places, and a network's name can hold some. So its own widgets for texts are only used in one file."""
    for path in TUI.glob("*.py"):
        names = {alias.name for node in ast.walk(ast.parse(path.read_text())) if isinstance(node, ast.ImportFrom) and node.module == "textual.widgets" for alias in node.names}
        assert path.stem == "widgets" or not names & {"Button", "Label", "Select", "Checkbox", "RadioButton"}, path


# --- the program ------------------------------------------------------------------------------------------------------------


def environment(**more):
    kept = {name: value for name, value in os.environ.items() if name not in ("LANGUAGE", "LC_ALL", "NO_COLOR")}
    return kept | {"LANG": "en_US.UTF-8", "TERM": "xterm-256color", "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/nowhere"} | more


def test_without_a_terminal():
    result = subprocess.run(
        [sys.executable, "-m", "pardus_connector.tui"], env=environment(), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 1
    assert result.stderr.splitlines()[-1] == "There is no terminal here to show the view in. For scripts, use `pardus-connector`."


class Terminal:
    """A real pseudo-terminal with a program in it."""

    def __init__(self, *command, **more):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execvpe(command[0], command, environment(**more))
        self.output = b""

    def read_until(self, pattern, seconds=20):
        end = time.monotonic() + seconds
        while not re.search(pattern, self.output):
            assert time.monotonic() < end, self.output[-3000:]
            if select.select([self.fd], [], [], 0.1)[0]:
                try:
                    self.output += os.read(self.fd, 65536)
                except OSError:  # it ended
                    break
        assert re.search(pattern, self.output), self.output[-3000:]

    def end(self):
        with contextlib.suppress(OSError):
            while select.select([self.fd], [], [], 5)[0] and (more := os.read(self.fd, 65536)):
                self.output += more
        _pid, status = os.waitpid(self.pid, 0)
        os.close(self.fd)
        return os.waitstatus_to_exitcode(status)


def test_the_whole_program_in_a_terminal():
    """There is no system bus here, which it says, and it leaves the terminal as it was."""
    pytest.importorskip("gi")
    terminal = Terminal(sys.executable, "-m", "pardus_connector.tui")
    terminal.read_until(b"Try again")
    os.write(terminal.fd, b"q")
    terminal.read_until(rb"\x1b\[\?1049l")  # back from the full screen
    assert terminal.end() == 0
    assert b"Traceback" not in terminal.output


@pytest.mark.parametrize(
    ("term", "button", "ends"),
    [("xterm-256color", rb"\[ Try", False), ("linux", rb"\x1b\[30;107m\[ Try", True), ("vt100", rb"\x1b\[1;4[;\d]*m\[ Try", True)],
    ids=["xterm", "linux", "vt100"],
)
def test_other_terminals(term, button, ends):
    """What has the keyboard is black on white in a text console, and underlined where there are no colours.

    These have only one screen. It is emptied at the end, or the shell's next line would be in the middle of the view.
    """
    pytest.importorskip("gi")
    terminal = Terminal(sys.executable, "-m", "pardus_connector.tui", TERM=term, COLORTERM="")
    terminal.read_until(button)
    os.write(terminal.fd, b"q")
    assert terminal.end() == 0
    assert terminal.output.endswith(b"\x1b[H\x1b[2J") is ends


def test_what_libraries_write_does_not_get_into_the_view():
    """polkit's helper writes to standard error, where Textual draws. It is shown once the view is gone."""
    code = """
import os, sys
from pardus_connector.tui.__main__ import errors_kept
with errors_kept():
    os.write(2, b"from a library\\n")
    print("from Python", file=sys.stderr)
    sys.__stderr__.write("the view\\n")
    sys.__stderr__.flush()
print("after it", file=sys.stderr, flush=True)
"""
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert (result.returncode, result.stderr.splitlines()) == (0, ["the view", "from a library", "from Python", "after it"])


@pytest.mark.parametrize(("term", "has"), [("xterm-256color", True), ("linux", True), ("vt100", False), ("no-such-terminal", True)])
def test_terminals_without_colours(term, has):
    code = "from pardus_connector.tui.utils import Checker; print(Checker.has_colours())"
    result = subprocess.run([sys.executable, "-c", code], env=environment(TERM=term), capture_output=True, text=True, timeout=30)
    assert result.stdout.strip() == str(has), result.stderr


def test_hearing_the_daemon(client, monkeypatch):
    """Its signals come in a thread of its own, which ends with the view."""
    pytest.importorskip("gi")
    monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nowhere")
    heard, threads = [], []

    def on_changed(handler):
        threads.append(threading.current_thread())
        client.handlers.append(handler)
        return lambda: None

    monkeypatch.setattr(client, "on_changed", on_changed)

    class View:
        class main:  # noqa: N801
            class desk:  # noqa: N801
                load = staticmethod(lambda: heard.append("load"))

        @staticmethod
        def hand_over(take, what):
            take(what)

    stop = tui_app.listen(client)(View)
    end = time.monotonic() + 10
    while not client.handlers and time.monotonic() < end:
        time.sleep(0.005)
    client.handlers[0]()
    stop()
    assert heard == ["load"] and threads[0] is not threading.current_thread() and not threads[0].is_alive()
