# Contributing to pardus-connector

To write a connector in a package of your own, follow [the guide](docs/connectors.md) ([Turkish](docs/connectors.tr.md)) instead of this file.

pardus-connector's design and the decisions behind it are in [todo.md](todo.md). This file lists the code conventions that every contribution follows, including new connectors.

Names in the examples (`TIMEOUT`, `number`, `is_ip`, `eap_method`, `string`, `name`, …) only illustrate the convention; they aren't real pardus-connector APIs.

## Packages and `utils.py`

- Code is organized in **packages**, and a package may have **subpackages**.
- Every package and subpackage has a **`utils.py`**, which holds:
  - static values, as module-level **UPPERCASE** constants (for example `TIMEOUT = 30`), and enums;
  - two classes, **`Fixer`** and **`Checker`**, that contain **only `@staticmethod`s**.

The root `Fixer` and `Checker` in `src/pardus_connector/utils.py` start empty. Methods are added when a feature needs them.

**Every constant and every enum goes in the package's `utils.py`, never in the module that uses it**, private `_NAME` ones included. The module imports it from there. A value that two packages need is defined once, in the `utils.py` that both can import (see rule 1 below). Values that change while pardus-connector runs, such as a lock, aren't constants and stay in their module. This doesn't apply to tests.

### `Fixer`

A `Fixer` method takes a value, fixes it and returns it. For example, a `Fixer.number(value)` would turn `" 42 "` into `42`.

If the value can't be fixed, the method raises **`ValueError`**. It never quietly returns a value it couldn't fix.

### `Checker`

A `Checker` method takes a value and returns a `bool`. For example, a `Checker.is_ip(value)` would say whether `value` is an IP address.

It **never raises**. Wrong input, including the wrong type, returns `False`.

### Subpackages

A subpackage's `Fixer` and `Checker` **subclass the parent package's** `Fixer` and `Checker`. They inherit the parent's methods and add their own:

```python
# pardus_connector/connectors/utils.py
from pardus_connector.utils import Checker as _Checker, Fixer as _Fixer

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
   # pardus_connector/utils.py
   class Fixer:
       @staticmethod
       def string(value) -> str: ...

       @staticmethod
       def name(value) -> str:
           return Fixer.string(value).lower()   # always pardus_connector.utils.Fixer.string

   # pardus_connector/connectors/utils.py
   class Fixer(_Fixer):
       @staticmethod
       def string(value) -> str: ...            # not used by Fixer.name()
   ```

   In `pardus_connector.connectors.utils`, `Fixer.name(x)` still calls the parent's `string()`. This is an accepted limitation of static-only classes. If a subclass needs a method to use its own override, it overrides that method too.

## Translations

pardus-connector speaks English and Turkish (`todo.md` 3.5). Texts are written in English and translated with gettext; the Turkish translations are in `po/tr.po`.

- **Mark every text a person reads.** A text defined at import time, such as a field label, a connector's `label`, an error `template` or a problem, is wrapped in `N_()` from `pardus_connector.i18n`. `N_()` returns the text unchanged; it only lets `xgettext` find it.
- **Translate where the text is shown.** The daemon runs with the system's language, while each user may use another one. So the daemon sends texts as they are, and each client shows them with `translate(text, language, domain, values)`, `error.message(language)` or `problem.message(language)`.
- **Put values in placeholders.** Write `N_("must be one of: {choices}")` and pass the value separately, never an f-string. Values are filled in after translating and are never translated, with one exception: the reason why a login failed, which is one of our own texts or NetworkManager's (`translate_reason()`). They never hold a secret.
- **Never translate logs.** Log messages and `str(error)` stay in English.
- **Report a connector's own problems with `self.problem(field, N_("…"), **values)`**, so they carry the connector's gettext domain.
- **A connector from another package** sets `domain` to its own gettext domain and installs its own `.mo` files under `/usr/share/locale/<language>/LC_MESSAGES/<domain>.mo`. The base checks of `Connector.validate()` stay in pardus-connector's domain.

After adding or changing a text, update the template and the Turkish file, then translate whatever `msgmerge` marks as new or fuzzy:

```bash
xgettext --language=Python --keyword=N_ --from-code=UTF-8 --add-comments=Translators: --add-location=file --no-wrap --package-name=pardus-connector --package-version=0.3.0 --copyright-holder="the pardus-connector authors" --msgid-bugs-address=https://github.com/mshemuni/pardus-connector/issues --output=po/pardus-connector.pot $(find src -name '*.py' | sort)
```

```bash
msgmerge --update --no-wrap --backup=none po/tr.po po/pardus-connector.pot
```

```bash
msgfmt --check --statistics --output-file=/dev/null po/tr.po
```

The tests fail when `po/pardus-connector.pot` is out of date, or when `po/tr.po` misses a text, has a fuzzy one, or changes a placeholder.

## Development venv

pardus-connector needs PyGObject (the module `gi`), which `pip install -e .` doesn't install: on Pardus it comes from the package `python3-gi`. There are two ways to have it in a venv.

**With the system's PyGObject**, on Pardus 25 or Debian 13. It only works with the system's own Python version, and the venv must see the system's packages:

```bash
sudo apt install python3-venv python3-gi python3-textual gir1.2-gtk-4.0 gir1.2-polkit-1.0 xvfb
```

```bash
/usr/bin/python3 -m venv --system-site-packages .venv
```

```bash
.venv/bin/pip install -e ".[dev]" "click==8.1.8"
```

**With any other Python**, such as one from pyenv, pip compiles PyGObject. That needs a C compiler and the development files of GObject introspection, cairo and libffi:

```bash
sudo apt install gcc pkg-config libgirepository1.0-dev libcairo2-dev libffi-dev gir1.2-gtk-4.0 gir1.2-polkit-1.0 xvfb
```

The tests of the window need GTK 4.12 or later and Xvfb, a screen that nobody sees. They start it themselves and never open a window on yours. Without them, such as on Debian 12 with its GTK 4.8, these tests are skipped; CI runs them all. The tests of the terminal view need Textual, and those of its password questions also `gir1.2-polkit-1.0`. They need no terminal.

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -e ".[dev,tui]" "click==8.1.8" "PyGObject==3.50.0" "textual==2.1.2" "rich==13.9.4"
```

These are the versions in Pardus 25. Keep PyGObject at exactly 3.50.0: with 3.50.2, the daemon leaves every file a client sends open, and `test_no_file_stays_open` fails (#65). PyGObject 3.51 and newer also need other development files (`girepository-2.0`). The tests of the CLI don't run with Click 8.2 or newer.

Requesting certificates from AD CS needs impacket. On Pardus it is the package `python3-impacket`, which the first kind of venv sees. In the other kind, install it without its own dependencies, as it asks for a `cryptography` that is too old for pardus-connector:

```bash
.venv/bin/pip install --no-deps "impacket==0.12.0"
```

```bash
.venv/bin/pip install pyasn1 pyasn1_modules pycryptodomex six
```

The command `pardus-connector` also needs the daemon on the system bus, and says that the service can't be reached without it. `tests/test_bus.py` runs the daemon and its client on a private bus instead, so it needs no installed daemon.

## Tests

```bash
python3 -m pytest
```

The tests never touch the system. Those in `tests/test_bus.py` run the daemon and its client on a private D-Bus bus. They need PyGObject and `dbus-daemon`, and are skipped without them, so run them in a venv set up as above, or on Pardus 25 or Debian 13 (`python3-gi`, `dbus`, `python3-pytest`, `python3-cryptography`), before changing `src/pardus_connector/daemon/` or `src/pardus_connector/client.py`.

Those in `tests/test_icpr.py` talk to a fake AD CS on this machine. They need impacket and are skipped without it, as are some in `tests/test_group_policy.py`. So install it before changing `src/pardus_connector/enrollment/` or `src/pardus_connector/group_policy/`.

GitHub runs every test on each pull request and on `main` (`.github/workflows/ci.yml`): with Python 3.13 in a Debian 13 container with the system's packages, and with Python 3.12 in a venv as described above. A skipped test fails the run there, as every package is installed. The same workflow builds the package, and a `v*` tag attaches it to a GitHub release. The tests are written for an ordinary user, not `root`, and for any umask.

## The connector guide and its example

`docs/connectors.md` and `docs/connectors.tr.md` explain how to write a connector (#122), with the package in `examples/pardus-connector-campus`. When you change what connectors can do or use, change both guides and the example too. `tests/test_guide.py` checks that:

- both languages have the same sections and the same code;
- code with a file name is in that file of the example;
- the names the guide allows exist, and the example uses no others;
- the example's own tests pass, and its package depends on this version of pardus-connector.

CI also builds the example's package and installs it next to pardus-connector.

## Debian package

The package is built with Debian's Python tooling (`debian/`, `dh-python`, `pybuild`), for Pardus 25 and Debian 13. The build runs every test, so it also needs what they need. On a Pardus 25 or Debian 13 machine:

```bash
sudo apt install build-essential devscripts equivs lintian
```

```bash
mk-build-deps --install --remove --root-cmd sudo debian/control
```

```bash
dpkg-buildpackage -us -uc -b
```

```bash
lintian --info ../pardus-connector_0.3.0_all.deb
```

The package is `../pardus-connector_0.3.0_all.deb`; `../pact_0.3.0_all.deb` is the empty one that brings it to PCs with `pact` 0.1.0. Without such a machine, build it in a clean Debian 13 container, e.g. `podman run --rm -it -v "$PWD":/src:ro docker.io/library/debian:trixie`, with the same commands on a copy of `/src`.

- The units and the D-Bus and polkit files come from `system/`, through `debian/pardus-connector.install`. The Turkish `.mo` file and the shell completion for bash, zsh and fish are made during the build, in `debian/rules`.
- `debian/pardus-connector.postrm` deletes pardus-connector's connections when the package is purged. pardus-connector's code is gone by then, so it finds them as `profile_uuid` in `src/pardus_connector/backends/networkmanager.py` names them, from the profiles left in `/etc/pardus-connector/profiles`: change both together.
- `debian/pardus-connector.postinst` runs `src/pardus_connector/upgrade.py` when the package is installed for the first time, which takes over what `pact` 0.1.0 left (#100). The constants `OLD_…` in `src/pardus_connector/utils.py` have its names. Apart from those, the name `pact` stays only in the text that connections' UUIDs are made from: another text would give every PC new connections next to its old ones.
- Packages with connectors activate the trigger in `debian/pardus-connector.triggers`, and `debian/pardus-connector.postinst` then restarts the service. The guide names that trigger, so don't rename it.
- The version in `debian/changelog` follows `pyproject.toml`.
