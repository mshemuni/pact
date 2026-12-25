import ast
import gettext
import logging
import os
import re
import shutil
import string
import subprocess
from pathlib import Path

import pytest

from pardus_connector import utils
from pardus_connector.backends import State
from pardus_connector.connectors import Connector, Field, FieldKind, Problem, Scope
from pardus_connector.connectors.password import UserPassword
from pardus_connector.connectors.server import SERVER_FIELDS
from pardus_connector.errors import AuthenticationFailed, AuthenticationTimeout, BackupFailed, OnlyTheirOwn
from pardus_connector.i18n import N_, resolve_language, translate, translate_reason, translator

ROOT = Path(__file__).resolve().parents[1]
POT = ROOT / "po" / "pardus-connector.pot"
TR_PO = ROOT / "po" / "tr.po"


def need(tool):
    if shutil.which(tool) is None:
        pytest.skip(f"needs {tool} (gettext)")


def compile_po(po: Path, locale_dir: Path, language: str, domain: str = "pardus-connector") -> Path:
    need("msgfmt")
    mo = locale_dir / language / "LC_MESSAGES" / f"{domain}.mo"
    mo.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["msgfmt", "--check", "--output-file", str(mo), str(po)], check=True)
    return mo


def msgids(po: Path) -> list[str]:
    """The texts to translate in a .po or .pot file written with --no-wrap, without the header."""
    found = re.findall(r'^msgid "(.*)"$', po.read_text(encoding="utf-8"), flags=re.M)
    return [ast.literal_eval(f'"{text}"') for text in found if text]


def placeholders(text: str) -> set[str]:
    return {name for _, name, _, _ in string.Formatter().parse(text) if name is not None}


@pytest.fixture
def locale_dir(tmp_path, monkeypatch):
    directory = tmp_path / "locale"
    directory.mkdir()
    monkeypatch.setattr(utils, "LOCALE_DIR", directory)
    return directory


@pytest.fixture
def turkish(locale_dir):
    compile_po(TR_PO, locale_dir, "tr")
    return locale_dir


# --- choosing the language ------------------------------------------------------


@pytest.mark.parametrize(
    ("setting", "environ", "language"),
    [
        # 1. the setting wins
        ("en", {"LANG": "tr_TR.UTF-8"}, "en"),
        ("tr", {"LANG": "en_US.UTF-8"}, "tr"),
        (" TR ", {}, "tr"),
        # 2. auto: the locale, if it is English or Turkish
        ("auto", {"LANG": "tr_TR.UTF-8"}, "tr"),
        (None, {"LANG": "tr_TR.UTF-8"}, "tr"),
        ("auto", {"LANG": "tr"}, "tr"),
        ("auto", {"LANG": "en_GB.UTF-8"}, "en"),
        ("auto", {"LC_MESSAGES": "tr_TR.UTF-8", "LANG": "en_US.UTF-8"}, "tr"),
        ("auto", {"LC_ALL": "", "LANG": "tr_TR.UTF-8"}, "tr"),  # an empty variable counts as unset
        ("auto", {"LANGUAGE": "de:tr", "LANG": "en_US.UTF-8"}, "tr"),  # LANGUAGE is a list, in order
        # 3. otherwise English
        ("auto", {"LANG": "de_DE.UTF-8"}, "en"),
        ("auto", {"LC_ALL": "de_DE.UTF-8", "LANG": "tr_TR.UTF-8"}, "en"),  # LC_ALL overrides LANG
        ("auto", {"LANGUAGE": "de", "LANG": "tr_TR.UTF-8"}, "en"),  # LANGUAGE replaces the locale's language
        ("auto", {"LANGUAGE": "tr", "LANG": "C"}, "en"),  # the C locale ignores LANGUAGE, as gettext does
        ("auto", {"LANGUAGE": "tr"}, "en"),  # no locale at all is the C locale
        ("auto", {"LANG": "C.UTF-8"}, "en"),
        ("auto", {"LANG": "POSIX"}, "en"),
        ("auto", {}, "en"),
    ],
)
def test_resolve_language(setting, environ, language):
    assert resolve_language(setting, environ) == language


def test_resolve_language_reads_the_process_environment(monkeypatch):
    for name in ("LANGUAGE", "LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    assert resolve_language() == "tr"


@pytest.mark.parametrize("setting", ["de", "turkish", "en_US"])
def test_unknown_setting_is_refused(setting):
    with pytest.raises(ValueError, match="unknown language setting"):
        resolve_language(setting, {})


# --- translating -------------------------------------------------------------------------


def test_n_marks_without_translating():
    assert N_("required") == "required"


def test_error_message_in_turkish(turkish):
    error = AuthenticationTimeout(interface="eno1", seconds=75)
    assert error.message("tr") == "eno1 üzerindeki 802.1X kimlik doğrulaması 75 saniye içinde yanıt alamadı"


@pytest.mark.parametrize(
    ("reason", "text"),
    [
        ("the login was refused", "oturum açma isteği reddedildi"),
        ("the server's certificate was not accepted (certificate has expired)", "sunucunun sertifikası kabul edilmedi (certificate has expired)"),
        ("Carrier/link changed", "kablo takıldı ya da çıkarıldı"),  # ours, before NetworkManager's
        ("The Wi-Fi network could not be found", "Wi-Fi ağı bulunamadı"),
        ("IP configuration could not be reserved (no available address, timeout, etc.)", "IP yapılandırması alınamadı (adres yok ya da zaman aşımı)"),
        ("something new (whatever)", "something new (whatever)"),
        ("(none)", "(none)"),
        ("", ""),
    ],
)  # fmt: skip
def test_reasons_in_turkish(turkish, tmp_path, reason, text):
    """NetworkManager's own texts come from its own translation, if it is installed."""
    po = tmp_path / "NetworkManager.po"
    po.write_text("\n".join([
        'msgid ""', 'msgstr "Content-Type: text/plain; charset=UTF-8\\n"',
        'msgid "Carrier/link changed"', 'msgstr "Operatör/bağlantı değişti"',
        'msgid "The Wi-Fi network could not be found"', 'msgstr "Wi-Fi ağı bulunamadı"',
        'msgid "IP configuration could not be reserved (no available address, timeout, etc.)"',
        'msgstr "IP yapılandırması alınamadı (adres yok ya da zaman aşımı)"', ""]), encoding="utf-8")  # fmt: skip
    subprocess.run(["msgfmt", "--output-file", str(turkish / "tr" / "LC_MESSAGES" / "NetworkManager.mo"), str(po)], check=True)
    assert translate_reason(reason, "tr") == text
    assert translate_reason(reason) == translate_reason(reason, "en") == reason


def test_a_refused_login_in_turkish(turkish):
    error = AuthenticationFailed(interface="eno1", reason="the login was refused")
    assert str(error) == "802.1X authentication failed on eno1: the login was refused"
    assert error.message("tr") == "eno1 üzerinde 802.1X kimlik doğrulaması başarısız oldu: oturum açma isteği reddedildi"
    assert AuthenticationFailed(interface="eno1").message() == "802.1X authentication failed on eno1: <reason?>"


def test_what_to_do_after_a_refusal_in_turkish(turkish):
    text = UserPassword.after_refusal
    assert translate(text, None, values={"profile": "office"}) == "If your password changed, enter the new one in the program Pardus Connector, or with `pardus-connector change office --ask-password`."  # fmt: skip
    assert translate(text, "tr", values={"profile": "office"}) == "Parolanız değiştiyse yenisini Pardus Connector programında ya da `pardus-connector change office --ask-password` ile girin."  # fmt: skip


def test_a_value_used_twice_in_turkish(turkish):
    assert OnlyTheirOwn(user="alice").message("tr") == "alice için profili yalnızca alice oluşturabilir"


def test_str_of_an_error_stays_english_for_logs(turkish, monkeypatch):
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    error = BackupFailed(path="/etc/sssd/sssd.conf", reason="disk full")
    english = "could not back up /etc/sssd/sssd.conf, so it was not changed: disk full"
    assert str(error) == english
    assert error.message() == english
    assert error.message("en") == english


def test_values_are_never_translated(turkish):
    # "connected" is a text in the catalog, but as a value it must stay as it is.
    # Only the reason for a failed login is one of our own texts (#118).
    error = AuthenticationFailed(interface="connected", reason="rejected")
    assert error.message("tr") == "connected üzerinde 802.1X kimlik doğrulaması başarısız oldu: rejected"


def test_problem_message_in_turkish(turkish):
    problem = Problem("inner", N_("must be one of: {choices}"), {"choices": "mschapv2, pap"})
    assert problem.message("tr") == "şunlardan biri olmalı: mschapv2, pap"
    assert problem.message() == "must be one of: mschapv2, pap"


class Thing(Connector):
    name = "thing"
    label = N_("Thing")
    scopes = frozenset({Scope.USER})
    fields = (Field("colour", FieldKind.CHOICE, N_("Colour"), choices=("red", "blue")),)
    domain = "pardus-connector-thing"

    def build(self, settings, scope):
        return None


def test_validate_problems_in_turkish(turkish):
    problems = Thing().validate({"colour": "green", "size": 3})
    assert [(p.field, p.message("tr")) for p in problems] == [
        ("size", "bilinmeyen ayar"),
        ("colour", "şunlardan biri olmalı: red, blue"),
    ]


def test_a_connector_translates_its_own_texts_in_its_own_domain(turkish, tmp_path):
    po = tmp_path / "pardus-connector-thing.po"
    po.write_text(
        'msgid ""\nmsgstr "Content-Type: text/plain; charset=UTF-8\\n"\n\n'
        'msgid "Colour"\nmsgstr "Renk"\n\n'
        'msgid "{colour} is out of stock"\nmsgstr "{colour} stokta yok"\n',
        encoding="utf-8",
    )
    compile_po(po, turkish, "tr", domain="pardus-connector-thing")
    thing = Thing()

    own = thing.problem("colour", N_("{colour} is out of stock"), colour="red")
    assert own.domain == "pardus-connector-thing"
    assert own.message("tr") == "red stokta yok"
    assert translate(Thing.fields[0].label, "tr", Thing.domain) == "Renk"
    # The base checks stay in pardus-connector's domain, even in another package's connector.
    (required,) = thing.validate({})
    assert required.domain == "pardus-connector"
    assert required.message("tr") == "zorunlu"


def test_a_borrowed_field_is_translated_too(turkish, locale_dir):
    """#122: a connector from another package can use pardus-connector's own fields, whose texts its catalog doesn't have."""
    help = SERVER_FIELDS[0].help
    assert translate(help, "tr", "pardus-connector-thing") == translate(help, "tr") != help  # without a catalog
    po = locale_dir / "thing.po"
    po.write_text('msgid ""\nmsgstr "Content-Type: text/plain; charset=UTF-8\\n"\n\nmsgid "required"\nmsgstr "gerekli"\n', encoding="utf-8")
    compile_po(po, turkish, "tr", domain="pardus-connector-thing")
    assert translate(help, "tr", "pardus-connector-thing") == translate(help, "tr")
    assert translate("required", "tr", "pardus-connector-thing") == "gerekli"  # its own come first
    assert translate("required", "tr") == "zorunlu"


def test_states_in_turkish(turkish):
    assert translate(State.CONNECTED, "tr") == "bağlı"
    assert translate(State.NOT_CONFIGURED, "tr") == "yapılandırılmamış"


def test_missing_catalog_falls_back_to_english(locale_dir):
    assert translate("required", "tr") == "required"
    assert isinstance(translator("tr"), gettext.NullTranslations)


def test_unknown_language_falls_back_to_english(turkish):
    assert translate("required", "de") == "required"


def test_broken_translation_falls_back_to_english(locale_dir, tmp_path, caplog):
    po = tmp_path / "broken.po"
    po.write_text(
        'msgid ""\nmsgstr "Content-Type: text/plain; charset=UTF-8\\n"\n\n'
        'msgid "hello {name}"\nmsgstr "merhaba {name"\n',
        encoding="utf-8",
    )
    compile_po(po, locale_dir, "tr", domain="broken")
    with caplog.at_level(logging.WARNING):
        assert translate("hello {name}", "tr", "broken", {"name": "Ali"}) == "hello Ali"
    assert "broken" in caplog.text


def test_a_missing_value_shows_a_placeholder():
    assert translate("on {interface}: {reason}", None, values={"interface": "eno1"}) == "on eno1: <reason?>"


def test_without_values_braces_are_left_alone():
    assert translate("use {braces} as they are") == "use {braces} as they are"


# --- the catalogs ---------------------------------------------------------------------------


def test_pot_is_up_to_date(tmp_path):
    need("xgettext")
    fresh = tmp_path / "pardus-connector.pot"
    sources = sorted(str(path) for path in (ROOT / "src").rglob("*.py"))
    subprocess.run(
        ["xgettext", "--language=Python", "--keyword=N_", "--from-code=UTF-8", "--no-wrap",
         "--output", str(fresh), *sources],
        check=True,
    )  # fmt: skip
    assert set(msgids(POT)) == set(msgids(fresh)), "run the xgettext command in CONTRIBUTING.md"


def test_every_marked_text_is_found():
    """xgettext doesn't look into f-strings, so a text that is marked in one would stay in English."""
    marked = {
        node.args[0].value
        for path in (ROOT / "src").rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "N_"
        and node.args and isinstance(node.args[0], ast.Constant)
    }  # fmt: skip
    assert marked - set(msgids(POT)) == set()


def test_turkish_translates_every_text(tmp_path):
    texts = msgids(POT)
    assert texts, "po/pardus-connector.pot is empty"
    assert set(msgids(TR_PO)) == set(texts), "run the msgmerge command in CONTRIBUTING.md"

    with open(compile_po(TR_PO, tmp_path, "tr"), "rb") as mo:
        catalog = gettext.GNUTranslations(mo)
    for text in texts:
        translated = catalog.gettext(text)
        assert translated != text, f"not translated: {text!r}"
        assert placeholders(translated) == placeholders(text), f"placeholders differ: {text!r}"


def test_tr_po_has_nothing_fuzzy_or_untranslated():
    need("msgfmt")
    result = subprocess.run(
        ["msgfmt", "--check", "--statistics", "--output-file", "/dev/null", str(TR_PO)],
        capture_output=True,
        text=True,
        env={**os.environ, "LC_ALL": "C"},
        check=True,
    )
    assert re.fullmatch(r"\d+ translated messages?\.\n", result.stderr), result.stderr
