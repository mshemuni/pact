# Contributing to pact

pact's design and the decisions behind it are in [todo.md](todo.md). This file lists the code conventions that every contribution follows, including new connectors.

Names in the examples (`TIMEOUT`, `number`, `is_ip`, `eap_method`, `string`, `name`, …) only illustrate the convention; they aren't real pact APIs.

## Packages and `utils.py`

- Code is organized in **packages**, and a package may have **subpackages**.
- Every package and subpackage has a **`utils.py`**, which holds:
  - static values, as module-level **UPPERCASE** constants (for example `TIMEOUT = 30`);
  - two classes, **`Fixer`** and **`Checker`**, that contain **only `@staticmethod`s**.

The root `Fixer` and `Checker` in `src/pact/utils.py` start empty. Methods are added when a feature needs them.

### `Fixer`

A `Fixer` method takes a value, fixes it and returns it. For example, a `Fixer.number(value)` would turn `" 42 "` into `42`.

If the value can't be fixed, the method raises **`ValueError`**. It never quietly returns a value it couldn't fix.

### `Checker`

A `Checker` method takes a value and returns a `bool`. For example, a `Checker.is_ip(value)` would say whether `value` is an IP address.

It **never raises**. Wrong input, including the wrong type, returns `False`.

### Subpackages

A subpackage's `Fixer` and `Checker` **subclass the parent package's** `Fixer` and `Checker`. They inherit the parent's methods and add their own:

```python
# pact/connectors/utils.py
from pact.utils import Checker as _Checker, Fixer as _Fixer

class Fixer(_Fixer):          # inherits the parent's methods, adds its own
    @staticmethod
    def eap_method(value) -> str: ...

class Checker(_Checker):
    @staticmethod
    def is_eap_method(value) -> bool: ...
```

### Rules

1. **A parent's `utils.py` never imports from its subpackages.** Each subpackage imports its parent's `utils`, so an import in the other direction would be circular.

2. **Static methods have no `cls`.** When a method calls another one by class name, it always gets that class's version, even when it is called through a subclass:

   ```python
   # pact/utils.py
   class Fixer:
       @staticmethod
       def string(value) -> str: ...

       @staticmethod
       def name(value) -> str:
           return Fixer.string(value).lower()   # always pact.utils.Fixer.string

   # pact/connectors/utils.py
   class Fixer(_Fixer):
       @staticmethod
       def string(value) -> str: ...            # not used by Fixer.name()
   ```

   In `pact.connectors.utils`, `Fixer.name(x)` still calls the parent's `string()`. This is an accepted limitation of static-only classes. If a subclass needs a method to use its own override, it overrides that method too.

## Translations

pact speaks English and Turkish (`todo.md` 3.5). Texts are written in English and translated with gettext; the Turkish translations are in `po/tr.po`.

- **Mark every text a person reads.** A text defined at import time, such as a field label, a connector's `label`, an error `template` or a problem, is wrapped in `N_()` from `pact.i18n`. `N_()` returns the text unchanged; it only lets `xgettext` find it.
- **Translate where the text is shown.** The daemon runs with the system's language, while each user may use another one. So the daemon sends texts as they are, and each client shows them with `translate(text, language, domain, values)`, `error.message(language)` or `problem.message(language)`.
- **Put values in placeholders.** Write `N_("must be one of: {choices}")` and pass the value separately, never an f-string. Values are filled in after translating and are never translated. They never hold a secret.
- **Never translate logs.** Log messages and `str(error)` stay in English.
- **Report a connector's own problems with `self.problem(field, N_("…"), **values)`**, so they carry the connector's gettext domain.
- **A connector from another package** sets `domain` to its own gettext domain and installs its own `.mo` files under `/usr/share/locale/<language>/LC_MESSAGES/<domain>.mo`. The base checks of `Connector.validate()` stay in pact's domain.

After adding or changing a text, update the template and the Turkish file, then translate whatever `msgmerge` marks as new or fuzzy:

```bash
xgettext --language=Python --keyword=N_ --from-code=UTF-8 --add-comments=Translators: --add-location=file --no-wrap --package-name=pact --package-version=0.1.0 --copyright-holder="the pact authors" --msgid-bugs-address=https://github.com/mshemuni/pact/issues --output=po/pact.pot $(find src -name '*.py' | sort)
```

```bash
msgmerge --update --no-wrap --backup=none po/tr.po po/pact.pot
```

```bash
msgfmt --check --statistics --output-file=/dev/null po/tr.po
```

The tests fail when `po/pact.pot` is out of date, or when `po/tr.po` misses a text, has a fuzzy one, or changes a placeholder.

## Tests

```bash
python3 -m pytest
```

The tests never touch the system. Those in `tests/test_bus.py` run the daemon and its client on a private D-Bus bus. They need PyGObject and `dbus-daemon`, and are skipped without them, so run them on Pardus 25 or Debian 13 (`python3-gi`, `dbus`, `python3-pytest`, `python3-cryptography`) before changing `src/pact/daemon/` or `src/pact/client.py`.
