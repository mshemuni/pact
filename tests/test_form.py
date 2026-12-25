"""A profile while somebody fills it in (#118), which the GUI and the TUI share. Nothing here needs a display."""

import pytest
from fake_client import ME, SECRET, FakeClient
from fakes import Dummy

from pardus_connector import utils as root_utils
from pardus_connector.backends import Network, Owner, State, Status, Target, TargetKind
from pardus_connector.client import ConnectorInfo, Defaults, Directory, ProfileInfo
from pardus_connector.connectors import Field, FieldKind, Problem, Scope
from pardus_connector.enrollment.authorities import Authority, CaCertificate, Template
from pardus_connector.errors import AccessDenied, AuthenticationFailed, CertificateRequestWaiting
from pardus_connector.frontends.form import Form, first_to_show, save, to_give_again, with_secrets
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer, Place
from pardus_connector.profiles import Profile

CABLE, CORP = Target.wired("eno1"), Target.wifi("Corp")
MINE, MACHINE, ANYONE = Owner.for_user(ME), Owner.machine(), Owner.for_user()


@pytest.fixture(autouse=True)
def system(tmp_path, monkeypatch):
    for name in ("PROFILE_DIR", "FILES_DIR", "BACKUP_DIR", "SETTINGS_FILE"):
        monkeypatch.setattr(root_utils, name, tmp_path / name)
    monkeypatch.setattr("pardus_connector.ini.read_safely", lambda path, **options: path.read_text())


@pytest.fixture
def client():
    return FakeClient()


def form_for(client, profile=None, connector=None, kind=TargetKind.WIRED):
    """A form as a front end opens it."""
    connectors = {info.name: info for info in client.connectors()}
    form = Form(Texts("en"), connectors, ME, client.profiles(), profile)
    name = connector or form.first_connector()
    form.open(connectors[name], client.defaults(name, kind))
    client.calls.clear()
    return form


def store(client, name="office", target=CABLE, owner=MINE, **settings):
    settings = {"identity": "alice", "password": SECRET, **settings}
    client.store.save(Profile(name=name, target=target, scope=owner.scope, user=owner.user, connector="dummy", settings=settings))
    return client.read(name)


def messages(marks):
    return {name or str(place): problem.message() for (place, name), problem in marks.items()}


def new(client, **settings):
    form = form_for(client, connector="dummy")
    form.target, form.name = CABLE, "office"
    for name, value in ({"identity": "alice", "password": SECRET} | settings).items():
        form.give(name, value)
    return form


# --- opening ------------------------------------------------------------------------------------------


def test_a_new_form_has_the_administrators_defaults_and_is_blank_otherwise(client):
    root_utils.SETTINGS_FILE.write_text("[defaults]\nserver_name = radius.example.org\nca_host = ca1.example.org\n[locked]\nsettings = server_name\n")
    form = form_for(client, connector="from-ca")
    assert form.values["server_name"] == "radius.example.org" and form.values["ca_host"] == "ca1.example.org"
    assert form.values["ca_name"] is None
    assert form.locked == {"server_name"}
    with pytest.raises(ValueError):
        form.give("server_name", "other.example.org")
    assert form.settings() == {"server_name": "radius.example.org", "ca_host": "ca1.example.org"}


def test_a_changed_profile_keeps_what_it_has_blank(client):
    """The defaults are for new profiles. Only what is locked counts for a stored one too (Q104)."""
    profile = store(client)
    form = form_for(client, profile)
    form.open(form.connector, Defaults({"identity": "default", "check_server": True}, frozenset({"check_server"})))
    assert form.values["identity"] == "alice"
    assert form.values["check_server"] is True and "check_server" in form.settings()
    form.open(form.connector, Defaults({"ca_cert": "/etc/ca.pem"}))
    assert form.values["ca_cert"] is None


def test_another_connector_keeps_what_was_typed_and_what_the_profile_has(client):
    profile = store(client)
    form = form_for(client, profile)
    form.give("identity", "bob")
    form.open(form.connectors["colourful"], Defaults({"colour": "red"}))
    assert form.values == {"colour": "red", "user": None, "private_key_password": None}  # as for a new profile
    form.give("colour", "blue")
    form.open(form.connectors["dummy"], Defaults())
    assert form.values["identity"] == "bob"
    form.open(form.connectors["colourful"], Defaults({"colour": "red"}))
    assert form.values["colour"] == "blue"
    form.open(form.connectors["machine-only"], Defaults({"identity": "default"}))
    assert form.values["identity"] == "bob"


def test_what_was_emptied_stays_empty(client):
    form = form_for(client, store(client))
    form.give("identity", None)
    form.open(form.connector, Defaults({"identity": "default"}))
    assert form.values["identity"] is None


def connector(*fields, name="other", scopes=(Scope.USER,)):
    return ConnectorInfo(name, name, frozenset(scopes), fields, "pardus-connector")


def test_a_choice_that_the_connector_does_not_have_is_dropped():
    one = connector(Field("method", FieldKind.CHOICE, "Method", choices=("a", "b")), name="one")
    two = connector(Field("method", FieldKind.CHOICE, "Method", choices=("b", "c")), name="two")
    form = Form(Texts("en"), {"one": one, "two": two}, ME)
    form.open(one, Defaults())
    form.give("method", "a")
    form.open(two, Defaults({"method": "c"}))
    assert form.values["method"] == "c"
    form.open(one, Defaults())
    assert form.values["method"] == "a"


def test_a_switch_that_nobody_touched_is_off():
    fields = (Field("needed", FieldKind.BOOLEAN, "Needed"), Field("has_default", FieldKind.BOOLEAN, "Default", required=False, default=True))
    form = Form(Texts("en"), {}, ME)
    form.open(connector(*fields), Defaults())
    assert form.settings() == {"needed": False}  # and the other one is left to its default


def test_the_first_connector(client):
    form = form_for(client)
    assert form.connector.name == "colourful"  # the first that can be for a user
    infos = {info.name: info for info in (connector(name="a"), connector(name="user-password"))}
    assert Form(Texts("en"), infos, ME).first_connector() == "user-password"
    assert Form(Texts("en"), {"m": connector(name="m", scopes=(Scope.MACHINE,))}, ME).first_connector() == "m"
    assert Form(Texts("en"), {}, ME).first_connector() == ""


# --- whom it is for ---------------------------------------------------------------------------------------


def test_owners(client):
    form = form_for(client, connector="dummy")
    assert form.owners() == [MINE, MACHINE, ANYONE] and form.owner == MINE and form.is_mine
    form.open(form.connectors["machine-only"], Defaults())
    assert form.owners() == [MACHINE] and form.owner == MACHINE and not form.is_mine
    form.open(form.connectors["dummy"], Defaults())
    assert form.owner == MINE  # what was chosen comes back
    form.choose_owner(ANYONE)
    form.open(form.connectors["dummy"], Defaults())
    assert form.owner == ANYONE and not form.is_mine


def test_a_profile_of_somebody_else_can_stay_theirs(client):
    form = form_for(client, store(client, owner=Owner.for_user("bob")))
    assert form.owner == Owner.for_user("bob") and form.owners()[-1] == Owner.for_user("bob") and not form.is_mine
    form.choose_owner(MINE)
    assert not form.is_mine  # it is still theirs until it is saved
    assert Owner.for_user("bob") not in form_for(client).owners()


# --- the network and the name ------------------------------------------------------------------------------


def test_the_first_network_has_no_profile_yet(client):
    cable, wifi, out = Network(CABLE, True), Network(CORP, True, True), Network(Target.wired("eno2"), False)
    assert form_for(client).first_network([cable, wifi]) == CABLE
    assert form_for(client).first_network([out, wifi]) == CORP
    store(client)
    assert form_for(client).first_network([cable, wifi]) == CORP
    assert form_for(client).first_network([cable, out]) == out.target
    assert form_for(client).first_network([cable]) == CABLE
    assert form_for(client).first_network([]) is None


@pytest.mark.parametrize(
    ("network", "name"),
    [
        ("eno1", "eno1"), ("Ofis Ağı (3. kat)", "Ofis-Agi-3.-kat"), ("ığüşöçİĞÜŞÖÇ", "igusocIGUSOC"), ("  -_x", "x"),
        ("无线", "network"), ("a/../b", "a-..-b"), ("x" * 90, "x" * 64), ("<b>\x1b[31m", "b-31m"),
    ],
)  # fmt: skip
def test_to_profile_name(network, name):
    assert Fixer.to_profile_name(network) == name
    assert root_utils.Checker.is_profile_name(name)


def test_the_suggested_name_is_free(client):
    store(client, "eno1")
    store(client, "eno1-2", CORP)
    form = form_for(client)
    form.target = CABLE
    assert form.suggested_name() == "eno1-3"
    store(client, "x" * 64, Target.wifi("y"))
    form = form_for(client)
    form.target = Target.wifi("x" * 32)
    assert form.suggested_name() == "x" * 32
    form._names.add("x" * 32)
    assert form.suggested_name() == "x" * 32 + "-2"


# --- what is wrong --------------------------------------------------------------------------------------------


def test_everything_that_is_wrong_is_marked_at_once(client):
    """Q37: also what only the daemon can tell."""
    form = form_for(client, connector="dummy")
    form.name = "no/name"
    form.give("password", " with spaces ")
    result = save(client, form, client)
    assert not result.stored and result.error is None and "save" not in client.calls
    assert messages(result.marks) == {
        "name": "must be 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit",
        "target": "required",
        "identity": "required",
        "password": "can't hold control characters, or start or end with a space",
    }


def test_what_only_the_daemon_can_tell(client, monkeypatch):
    monkeypatch.setattr(client, "check", lambda profile: [Problem("ca_cert", "from the daemon"), Problem("identity", "from the daemon")])
    form = form_for(client, connector="dummy")
    form.target, form.name = CABLE, "office"
    assert messages(save(client, form, client).marks) == {"identity": "required", "password": "required", "ca_cert": "from the daemon"}


def test_nobody_types_a_password_for_a_form_with_a_mistake(client):
    form = new(client, identity=None)
    form.choose_owner(MACHINE)
    assert messages(save(client, form, client).marks) == {"identity": "required"}
    assert client.calls == []


def test_the_daemon_not_answering_leaves_what_is_known(client):
    form = new(client, identity=None)
    client.fail = AccessDenied()
    assert messages(save(client, form, client).marks) == {"identity": "required"}


def test_names(client):
    store(client)
    form = new(client)
    assert messages(form.wrong()) == {"name": "there is already a profile with this name"}
    form.name = ""
    assert messages(form.wrong()) == {"name": "required"}


def test_settings_that_cannot_be_read(client):
    fields = (
        Field("size", FieldKind.NUMBER, "Size"), Field("colour", FieldKind.CHOICE, "Colour", choices=("red", "blue")),
        Field("on", FieldKind.BOOLEAN, "On"), Field("rest", FieldKind.TEXT, "Rest", required=False),
    )  # fmt: skip
    form = Form(Texts("en"), {}, ME)
    form.open(connector(*fields), Defaults())
    form.target, form.name = CABLE, "x"
    for name, value in {"size": "many", "colour": "green", "on": "perhaps", "rest": "  "}.items():
        form.give(name, value)
    assert messages(form.wrong()) == {"size": "must be a number", "colour": "must be one of: red, blue", "on": "must be yes or no"}
    assert form.settings() == {}
    for name, value in {"size": "2048", "colour": "red", "on": True, "rest": "text"}.items():
        form.give(name, value)
    assert form.wrong() == {} and form.settings() == {"size": 2048, "colour": "red", "on": True, "rest": "text"}


def test_where_the_daemons_problems_belong(client):
    form = new(client)
    problems = [Problem(name, "wrong") for name in ("target", "scope", "connector", "name", "identity", "/etc/x.ini", "user")]
    assert set(form.marks(problems)) == {
        (Place.NETWORK, ""), (Place.OWNER, ""), (Place.CONNECTOR, ""), (Place.NAME, ""), (Place.SETTING, "identity"), (Place.FORM, "/etc/x.ini"),
    }  # fmt: skip
    form.open(form.connectors["colourful"], Defaults())  # has a setting called "user"
    assert set(form.marks([Problem("user", "wrong")])) == {(Place.SETTING, "user")}


def test_nothing_is_saved_while_the_administrators_file_is_wrong(client):
    root_utils.SETTINGS_FILE.write_text("not a settings file")
    form = form_for(client, connector="from-ca")
    assert form.defaults.problems
    form.target = CABLE
    result = save(client, form, client)
    assert any(place is Place.FORM for place, _ in result.marks) and client.calls == []


# --- saving ----------------------------------------------------------------------------------------------------


def test_save_a_new_profile(client):
    form = new(client)
    assert save(client, form, client).stored and client.calls == ["save"]
    (sent,) = client.sent
    assert sent == Profile(name="office", target=CABLE, scope=Scope.USER, user=ME, connector="dummy", settings=sent.settings)
    assert sent.settings == {"identity": "alice", "password": SECRET}


def test_an_empty_password_keeps_the_stored_one(client):
    form = form_for(client, store(client))
    assert form.has_stored("password") and not form.has_stored("identity")
    form.give("identity", "bob")
    assert save(client, form, client).stored
    assert "password" not in client.sent[-1].settings
    assert client.backend.profiles[CABLE, MINE].password == SECRET and client.backend.profiles[CABLE, MINE].identity == "bob"
    form.open(form.connectors["colourful"], Defaults())
    assert not form.has_stored("private_key_password")  # nothing is stored for another connector's


def test_the_daemons_problems_are_marked(client):
    store(client, "pc", owner=MACHINE)
    form = new(client)
    form.choose_owner(MACHINE)
    result = save(client, form, client)
    assert not result.stored and messages(result.marks) == {"target": "this network already has a machine profile: pc"}


@pytest.mark.parametrize("error", [AuthenticationFailed(target="eno1", reason="refused"), CertificateRequestWaiting(source="ca", request="7")])
def test_a_new_profile_stays_after_a_failed_login(client, monkeypatch, error):
    saved = client.save

    def failing(profile):
        saved(profile)
        raise error

    monkeypatch.setattr(client, "save", failing)
    result = save(client, new(client), client)
    assert result.stored and result.error is error
    form = form_for(client, client.read("office"))
    result = save(client, form, client)
    assert not result.stored and result.error is error  # a changed one is as it was before


def test_other_errors(client):
    form = new(client)
    client.fail = AccessDenied()
    result = save(client, form, client)
    assert not result.stored and result.error is client.fail and not result.marks


# --- what Active Directory has ---------------------------------------------------------------------------------------

CERTIFICATE = CaCertificate("CN=Example CA", "2031-01-01T00:00:00+00:00", "AB:CD", "PEM\n")


def test_look_up(client):
    form = form_for(client, connector="from-ca")
    form.target, form.name = CABLE, "pc"
    form.give("server_name", "radius.example.org")
    assert form.missing_from_directory() == ["ca_host", "ca_name", "template", "controller", "issuer"]
    templates = (Template("One"), Template("Two"))
    directory = Directory("dc1.example.org", (Authority("ca1.example.org", "Example CA", "", (CERTIFICATE,), templates),))
    choice = form.look_up(directory)
    assert (choice.open, choice.options) == ("template", ("One", "Two"))
    assert form.values["template"] is None and form.values["ca_host"] == "ca1.example.org"
    form.give(choice.open, "Two")
    assert not form.look_up(directory).open
    assert form.missing_from_directory() == []
    assert form.settings()["issuer"] == b"PEM\n" and form.wrong() == {}
    assert save(client, form, client).stored


# --- after the network refused somebody (Q70) ------------------------------------------------------------------------------

REFUSED = Status(State.FAILED, "refused", refused=True)


def info(name, own=True, status=REFUSED, connector="dummy", scope=Scope.USER):
    return ProfileInfo(name, own, False, CABLE, scope, ME if own else None, connector, status)


def test_to_give_again(client, monkeypatch):
    monkeypatch.setattr(Dummy, "after_refusal", "Enter the new one.")
    dummy = {each.name: each for each in client.connectors()}["dummy"]
    assert [field.name for field in to_give_again(info("a"), dummy)] == ["password"]
    assert to_give_again(info("a", own=False), dummy) == []
    assert to_give_again(info("a", status=Status(State.FAILED, "no answer")), dummy) == []
    assert to_give_again(info("a"), None) == []
    monkeypatch.setattr(Dummy, "after_refusal", "")
    assert to_give_again(info("a"), {each.name: each for each in client.connectors()}["dummy"]) == []


def test_first_to_show(client, monkeypatch):
    monkeypatch.setattr(Dummy, "after_refusal", "Enter the new one.")
    connectors = {each.name: each for each in client.connectors()}
    fine = Status(State.CONNECTED)
    others, mine = info("all", own=False), info("b", status=fine)
    no_password = info("c", connector="gone")
    assert first_to_show([others, mine, no_password, info("d")], connectors).name == "d"
    assert first_to_show([others, mine, no_password], connectors).name == "c"
    assert first_to_show([others, mine], connectors).name == "b"
    assert first_to_show([others], connectors).name == "all"
    assert first_to_show([], connectors) is None


def test_with_secrets(client):
    form = with_secrets(form_for(client, store(client)), {"password": "new"})
    assert form.settings()["password"] == "new"
    assert "password" not in with_secrets(form_for(client, client.read("office")), {"password": ""}).settings()


def test_a_new_password_brings_what_was_locked_since(client):
    profile = store(client)
    root_utils.SETTINGS_FILE.write_text("[defaults]\nidentity = locked\n[locked]\nsettings = identity\n")
    form = with_secrets(form_for(client, profile), {"password": "new"})
    assert save(client, form, client).stored
    assert client.sent[-1].settings == {"identity": "locked", "password": "new"}


def test_it_logs_no_secret(client, caplog):
    form = new(client)
    save(client, form, client)
    assert SECRET not in caplog.text + repr(form.profile())
