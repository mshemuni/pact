"""Translations, through gettext (todo.md 3.5).

pardus-connector's texts are written in English and translated by whoever shows them:
each client into its own user's language, because the daemon runs with the
system's locale (Q41). Logs are never translated (Q29).

- Mark a text defined at import time (a field label, an error template) with
  ``N_()``, so ``xgettext`` finds it. ``N_()`` returns the text unchanged.
- Show a marked text with ``translate()``. Values are filled in after
  translating and are never translated themselves.
- A connector from another package names its own gettext domain, so its
  ``.deb`` can ship its own translations.
"""

import gettext
import logging
import os
from collections.abc import Mapping

from pardus_connector import utils

log = logging.getLogger(__name__)


def N_(text: str) -> str:
    """Mark ``text`` for translation without translating it."""
    return text


class _Values(dict):
    """Shows a placeholder for a value the caller didn't give, instead of failing."""

    def __missing__(self, key: str) -> str:
        return f"<{key}?>"


def _language_part(value: str) -> str:
    """``tr_TR.UTF-8`` → ``tr``; ``C.UTF-8`` → ``c``."""
    return value.split(".", 1)[0].split("@", 1)[0].split("_", 1)[0].strip().lower()


def resolve_language(setting: str | None = utils.AUTO_LANGUAGE, environ: Mapping[str, str] | None = None) -> str:
    """The language to speak: ``"en"`` or ``"tr"`` (Q27).

    1. The setting, when it is ``"en"`` or ``"tr"``. Clients get it from
       ``--language`` or the settings files (``pardus_connector.settings.choose_language()``).
    2. Otherwise (``"auto"`` or ``None``), the locale, if it is English or Turkish.
    3. Otherwise English.

    The locale is read as gettext reads it: ``LANGUAGE`` (a list such as
    ``de:tr``) comes first, then the first of ``LC_ALL``, ``LC_MESSAGES`` and
    ``LANG`` that is set. In the ``C`` or ``POSIX`` locale, or with none set,
    ``LANGUAGE`` is ignored, as gettext does.

    Raises ``ValueError`` for a setting other than ``auto``, ``en`` or ``tr``.
    """
    choice = (setting or utils.AUTO_LANGUAGE).strip().lower()
    if choice in utils.LANGUAGES:
        return choice
    if choice != utils.AUTO_LANGUAGE:
        raise ValueError(f"unknown language setting {setting!r}: use auto, " + ", ".join(utils.LANGUAGES))

    env = os.environ if environ is None else environ
    locale = next((env[name] for name in utils.LOCALE_VARIABLES if env.get(name)), "")
    if _language_part(locale) in ("", "c", "posix"):
        return utils.DEFAULT_LANGUAGE
    candidates = [part for part in env.get("LANGUAGE", "").split(":") if part] or [locale]
    for candidate in candidates:
        language = _language_part(candidate)
        if language in utils.LANGUAGES:
            return language
    return utils.DEFAULT_LANGUAGE


def translator(language: str | None, domain: str = utils.TEXT_DOMAIN) -> gettext.NullTranslations:
    """The translations of ``domain`` into ``language``.

    English, an unknown language or a missing catalog give a translator that
    returns the English text unchanged. What another package's catalog doesn't
    have is looked for in pardus-connector's own: its connector may use
    pardus-connector's fields (#122).
    """
    if not language or language == utils.DEFAULT_LANGUAGE:
        return gettext.NullTranslations()
    found = gettext.translation(domain, localedir=utils.LOCALE_DIR, languages=[language], fallback=True)
    if domain != utils.TEXT_DOMAIN:
        found.add_fallback(gettext.translation(utils.TEXT_DOMAIN, localedir=utils.LOCALE_DIR, languages=[language], fallback=True))
    return found


def translate(
    text: str,
    language: str | None = None,
    domain: str = utils.TEXT_DOMAIN,
    values: Mapping[str, object] | None = None,
) -> str:
    """``text`` in ``language`` (English when ``None``), with ``values`` filled in.

    Without ``values`` the text is returned as it is. With ``values``, its
    ``{name}`` placeholders are filled in, and a value that wasn't given shows
    as ``<name?>``. A translation that can't be filled in falls back to English.
    """
    translated = translator(language, domain).gettext(text)
    if values is None:
        return translated
    try:
        return translated.format_map(_Values(values))
    except (ValueError, IndexError, KeyError, AttributeError, TypeError):
        log.warning("the %s translation of %r in domain %s is broken; using English", language, text, domain)
        return text.format_map(_Values(values))


def translate_reason(reason: str, language: str | None = None) -> str:
    """Why a login failed or a device is as it is, in ``language``.

    The network backend also passes on what NetworkManager says, in English. If
    pardus-connector has no translation of that, NetworkManager's own is used. A
    detail in brackets at the end, such as OpenSSL's words, stays as it is.
    """
    text, bracket, detail = reason.partition(" (")
    for part, rest in ((reason, ""), (text, bracket + detail)):
        for domain in utils.REASON_DOMAINS:
            translated = translate(part, language, domain) if part else ""  # "" would give the catalog's header
            if translated != part:
                return translated + rest
    return reason
