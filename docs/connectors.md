# Writing a connector

A connector is one way to log in to a network with 802.1X, such as a username and a password. This guide shows how to write one in a package of your own, without changing pardus-connector. It is also available [in Turkish](connectors.tr.md).

> **Before version 1.0, pardus-connector promises nothing to connectors from other packages. An update may break yours.** So let your package depend on the versions of pardus-connector that you tested it with, as [below](#the-debian-package).

The guide walks through [`examples/pardus-connector-campus`](../examples/pardus-connector-campus), a package with two connectors for the network of a campus that doesn't exist:

- `campus-account`: students log in with their student number and a password.
- `campus-login`: whoever logs in to the PC is logged in to the network too.

You need to know some Python and what 802.1X is. Copy the example's folder to begin.

## What a connector does

A connector has three jobs:

1. It says which **settings** it needs. The command, the window and the terminal view make their forms from that, so you write no user interface.
2. It **checks** what somebody filled in.
3. It turns that into **`EapSettings`**: the login method, the name, the password or certificate, and how the RADIUS server is checked.

pardus-connector does the rest. It stores the profile, gives the settings to NetworkManager, connects, decides whose connection is in use, asks for permission, makes backups and shows errors. So a connector never talks to NetworkManager and never changes a file of the system.

**Your code runs as root**, in pardus-connector's service. Keep this in mind:

- Never run a setting's value as a command, and never trust a file more than you have to.
- A new object is made for each task, sometimes in another thread. So keep nothing in it.
- The service can't see home directories, and may only write to its own directories. The system's files are read-only for it.

## Name, label and scopes

```python src/campus_connector/account.py
class CampusAccount(Connector):
    name = "campus-account"
    label = N_("Campus account")
    domain = utils.TEXT_DOMAIN
    scopes = frozenset({Scope.USER})
```

- `name` is what profiles and commands call it. Never change it later, because stored profiles have it.
- `label` is what people see, in English. `N_()` marks it for [translation](#translations), and `domain` says where the translations are.
- `scopes` says whom a profile can be for: `Scope.MACHINE` is the PC itself, `Scope.USER` is a person or everybody who uses the PC.

## Settings

```python src/campus_connector/account.py
    fields = (
        Field(
            "number",
            FieldKind.TEXT,
            N_("Student number"),
            help=N_("The eight digits on your student card."),
        ),
        Field("password", FieldKind.TEXT, N_("Password"), secret=True),
        utils.REALM,
        *SERVER_FIELDS,
    )
```

Each `Field` has a name, a kind and a label. The kind decides what a form shows and what your code gets:

| Kind | In a form | Your code gets |
|---|---|---|
| `FieldKind.TEXT` | a line to type in | `str` |
| `FieldKind.NUMBER` | a line to type in | `int` or `float` |
| `FieldKind.BOOLEAN` | a switch | `bool` |
| `FieldKind.CHOICE` | a list of `choices` | one of `choices` |
| `FieldKind.FILE` | a file to choose | the path of pardus-connector's own copy |

These are optional:

- `help`: a sentence under the field.
- `required=False`: it can stay empty.
- `default`: what counts while it is empty.
- `secret=True`: a password. See [below](#secrets-and-private-keys).
- `private=True`: a file with a private key.

`SERVER_FIELDS` are pardus-connector's own three settings for the check of the RADIUS server: `ca_cert`, `server_name` and `check_server`. Use them in every connector. They are translated already.

An administrator can give each setting a default value or lock it, and your connector does nothing for that. With this in `/etc/pardus-connector/pardus-connector.ini`, students only type their number and their password:

```ini
[defaults campus-account]
realm = campus.example.edu
server_name = radius.campus.example.edu
ca_cert = /etc/pardus-connector/campus-ca.pem
```

## Checking the settings

```python src/campus_connector/account.py
    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings) + server_problems(settings)
        wrong = {problem.field for problem in problems}
        if "number" not in wrong and not Checker.is_student_number(settings["number"]):
            problems.append(self.problem("number", N_("must have {count} digits"), count=utils.NUMBER_LENGTH))
        return problems
```

`validate()` returns everything that is wrong, at most one `Problem` for each field. An empty list means that the settings are right.

- `super().validate()` finds what is missing, unknown or of the wrong kind. Always call it first.
- `server_problems()` asks for the CA and the server's name, unless somebody turned the check off.
- `self.problem()` makes a problem of your own. Values go into placeholders such as `{count}`, never into the text itself. Never put a setting's value there: it could be a password.

`validate()` doesn't raise an exception for wrong settings, and it only looks: it changes nothing and doesn't use the network.

It is also called for stored profiles, each time they are applied. So if a new version of your connector is stricter, it could take PCs off the network. Put such a check into `save_problems()`: that only stops a profile from being saved.

```python src/campus_connector/account.py
    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return server_save_problems(settings)
```

`server_save_problems()` refuses a `ca_cert` that is no certificate. For a check that depends on whom the profile is for, there is `scope_problems()`.

## Building the EAP settings

```python src/campus_connector/account.py
    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        values = self.with_defaults(settings)
        return campus_settings(values, values["number"], values["password"])
```

```python src/campus_connector/account.py
def campus_settings(values: Mapping[str, object], user: str, password: str) -> EapSettings:
    """How the campus network lets somebody in. ``values`` has the other settings, defaults included."""
    realm = values["realm"]
    return EapSettings(
        method=EapMethod.PEAP,
        inner_method=InnerMethod.MSCHAPV2,
        identity=f"{user}@{realm}",
        anonymous_identity=f"anonymous@{realm}",
        password=password,
        ca_cert=values["ca_cert"],
        server_name=values["server_name"],
        check_server=values["check_server"],
    )
```

`build()` only gets settings that `validate()` accepted. `with_defaults()` fills in what was left empty. The same settings must always give the same result, because pardus-connector compares it with what NetworkManager has.

These methods are possible:

| `method` | Needs |
|---|---|
| `EapMethod.PEAP` | `InnerMethod.MSCHAPV2` and a password |
| `EapMethod.TTLS` | `InnerMethod.PAP` or `InnerMethod.MSCHAPV2`, and a password |
| `EapMethod.TLS` | `client_cert` and `private_key`, no password |

- `identity` is the name that logs in. `anonymous_identity` is sent instead of it before the connection is encrypted, so that nobody nearby can read the name.
- **Always let the server be checked.** Without the check, anybody can set up a network with the same name and collect passwords. So `EapSettings` refuses to be made without `ca_cert` and `server_name`, unless `check_server` is `False`. Only a person may choose that, never your code.
- `None` instead of `EapSettings` means no 802.1X.

## Secrets and private keys

A secret is only kept in NetworkManager's connection, which only root can read. It is never written to the profile's file. When the profile is applied again, pardus-connector gets it back from there. From this follow three rules:

- A secret is called `password` or `private_key_password`, as in `EapSettings`. A connector with another name for a secret isn't loaded.
- `build()` passes it on unchanged. Otherwise the changed one comes back the next time and is changed once more.
- It is never written to a log, an error or a `Problem`.

Files that people choose are copied to a directory of pardus-connector, and `build()` gets the path of the copy. With `private=True`, only root can read it. Some versions of NetworkManager refuse such a key in the connection of a single user. pardus-connector says so then, and your connector does nothing for that.

For your own log, use `logging.getLogger(__name__)`, in English. It is in `journalctl -u pardus-connector`.

## Optional parts

### What to do after a refusal

```python src/campus_connector/account.py
    after_refusal = N_(
        "If you have a new campus password, enter it in the program Pardus Connector, "
        "or with `pardus-connector change {profile} --ask-password`."
    )
```

People see this text when the network refuses their login. With it, the window and the terminal view also ask for the new password at once. Leave it out if a new password wouldn't help.

### Using the login to the PC

```python src/campus_connector/login.py
class CampusLogin(Connector):
    name = "campus-login"
    label = N_("Campus login (single sign-on)")
    domain = utils.TEXT_DOMAIN
    scopes = frozenset({Scope.USER})
    fields = (utils.REALM, *SERVER_FIELDS)
    from_login = True
```

```python src/campus_connector/login.py
    def build(self, settings: Mapping[str, object], scope: Scope) -> None:
        return None  # nobody has logged in yet

    def build_from_login(self, settings: Mapping[str, object], login: Login) -> EapSettings:
        # What was typed at the login screen: ayse, ayse@example.edu or EXAMPLE\ayse.
        user = login.name.rpartition("\\")[2].partition("@")[0]
        return campus_settings(self.with_defaults(settings), user, login.password)
```

With `from_login = True`, `build()` gives nothing, and `build_from_login()` is called when somebody logs in at the screen or unlocks it. `login.name` is what they typed, `login.person` is the account's name on this PC, and `login.password` is their password.

- Only accounts from outside the PC count, such as those of a domain. The password of an account of the PC itself is never passed on.
- The connection is only for that person. pardus-connector deletes it with the password when they log out, and never backs it up.
- The only scope is `Scope.USER`.
- Return `None` if you can't use a login.

### Getting something first

`prepare()` is called right before `build()`, each time a profile is applied. It can get what the settings don't have, such as a certificate from a CA. It may take minutes. If it fails, it raises an error of your own:

```python
class TicketOfficeClosed(PardusConnectorError):
    code = "ticket-office-closed"
    template = N_("{office} gave no certificate: {reason}")
    domain = utils.TEXT_DOMAIN
```

`raise TicketOfficeClosed(office="ca.campus.example.edu", reason="…")` then shows the text in each user's language. `EnrolledCertificateSSO` in `src/pardus_connector/connectors/enrolled.py` is a connector that does this.

## Translations

pardus-connector speaks English and Turkish. Write each text in English inside `N_()`, and translate it in `po/tr.po`. These commands collect the texts and add the new ones to that file:

```bash
sudo apt install gettext
```

```bash
xgettext --language=Python --keyword=N_ --from-code=UTF-8 --add-location=file --no-wrap --output=messages.pot src/campus_connector/*.py
```

```bash
msgmerge --update --no-wrap --backup=none po/tr.po messages.pot
```

The package installs the translations as `/usr/share/locale/tr/LC_MESSAGES/pardus-connector-campus.mo`. The file's name is the connector's `domain`. A text without a translation is shown in English, unless pardus-connector has one for it.

## Being found

pardus-connector finds connectors through a Python entry point:

```toml pyproject.toml
[project.entry-points."pardus_connector.connectors"]
campus-account = "campus_connector.account:CampusAccount"
campus-login = "campus_connector.login:CampusLogin"
```

The name on the left must be the connector's `name`, and no other connector may have it. So begin yours with the name of your organization. A connector that can't be loaded is skipped, and the service's log says why.

## Tests

A connector needs neither a network nor pardus-connector's service to be tested:

```python tests/test_campus.py
def test_an_account():
    connector = CampusAccount()
    assert connector.validate(ACCOUNT) == []
    eap = connector.build(ACCOUNT, Scope.USER)
    assert (eap.identity, eap.anonymous_identity) == ("20260001@campus.example.edu", "anonymous@campus.example.edu")
    assert eap.password == "s3cret" and "s3cret" not in repr(eap)
```

Run them on Pardus 25 with pardus-connector installed, in the folder of your package:

```bash
sudo apt install python3-venv python3-setuptools python3-pytest
```

```bash
python3 -m venv --system-site-packages .venv
```

```bash
.venv/bin/pip install --no-build-isolation --no-deps -e .
```

```bash
.venv/bin/python -m pytest
```

## The Debian package

The folder `debian` of the example has everything for a package. Two things are special to a connector. The first is in `debian/control`, the versions that you tested with:

```text debian/control
 pardus-connector (>= 0.3.0),
 pardus-connector (<< 0.4),
```

The second is `debian/pardus-connector-campus.triggers`. The service only looks for connectors when it starts. This line has it restart when your package is installed, upgraded or removed. Its connections stay up meanwhile:

```text debian/pardus-connector-campus.triggers
activate-noawait pardus-connector-connectors
```

Build the package, which also runs its tests:

```bash
sudo apt install build-essential debhelper dh-python gettext pybuild-plugin-pyproject python3-all
```

```bash
dpkg-buildpackage -us -uc -b
```

Install it:

```bash
sudo apt install ../pardus-connector-campus_1.0_all.deb
```

This now shows your connector with its settings:

```bash
pardus-connector connectors campus-account
```

If it isn't there, the service's log says why:

```bash
journalctl -u pardus-connector -n 30
```

If somebody removes your package, their profiles stay. Connections that exist go on working, except one from a login to the PC, which ends at the logout as always. Such a profile can only be deleted, until the package is installed again.

## Names you can use

Only use these. Everything else in pardus-connector is its own, and changes more often. Before version 1.0, these may change too.

| Module | Names |
|---|---|
| `pardus_connector.connectors` | `Connector`, `Field`, `FieldKind`, `Problem`, `Scope`, `EapSettings`, `EapMethod`, `InnerMethod`, `Login`, `discover` |
| `pardus_connector.connectors.server` | `SERVER_FIELDS`, `server_problems`, `server_save_problems` |
| `pardus_connector.errors` | `PardusConnectorError` |
| `pardus_connector.i18n` | `N_` |

Of `Connector`, you can use and override:

- the attributes `name`, `label`, `domain`, `scopes`, `fields`, `after_refusal` and `from_login`;
- the methods `validate`, `scope_problems`, `save_problems`, `prepare`, `build` and `build_from_login`.

Only use, but don't override, `problem`, `with_defaults` and `is_missing`.

pardus-connector is under the license AGPL-3.0-or-later, and so is the example.
