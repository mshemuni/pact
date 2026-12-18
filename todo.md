# pact — design & todo

**pact** (Pardus Connectivity) manages 802.1X network authentication on Linux (Pardus).

- Repository: https://github.com/mshemuni/pact
- License: AGPL-3.0
- Language: Python ≥ 3.12
- Target: Pardus 25 (Debian 13)
- Distribution: `.deb` packages only (no PyPI). Working name `pact`.

Items marked **Decided** were agreed on. Items marked **Proposed** are suggestions waiting for an answer; each one has a matching entry under [Open questions](#open-questions).

---

## 1. Scope

### 1.1 Front ends — Decided
pact has three user interfaces:

| Interface | Library | Why |
|---|---|---|
| **CLI**: command line | Click | Chosen by Claude; the user left it open. Options can be built at run time from each connector's declared fields (2.3), which Typer's type-hint style makes awkward. Click is mature, has shell completion, and is packaged in Debian. |
| **TUI**: full-screen terminal UI | Textual | Needs complex widgets and mouse clicks in the terminal. |
| **GUI**: desktop window | GTK 4, through PyGObject | No tray icon is wanted, and GTK 4 has no tray icon support anyway. Plain GTK 4, without libadwaita (Q21). |

**GUI look — Decided (Q21):** the GUI looks like Pardus's native GTK apps. The reference is Pardus's "Bilgisayarım" app (`pardus-mycomputer`, GTK 3): a header bar with icon buttons, a sidebar list, and a main area divided into sections.

That means **plain GTK 4 without libadwaita**. A libadwaita app always draws its own Adwaita style and ignores the system GTK theme, so it wouldn't pick up the Pardus theme the way the reference app does. For the record: most Pardus Python apps are still GTK 3 (27 of the 32 repositories found on 2026-12-18), and 4 of the 5 GTK 4 ones (e.g. Parental Control) use libadwaita. If the GUI should follow those instead, switching to libadwaita is easy: `gir1.2-adw-1` 1.7.6 is in Debian 13.

**Proposed:** the layout follows the reference. The sidebar lists the network interfaces and profiles, and the main area shows each interface's status in sections.

### 1.2 Authentication modes — Decided

| # | Mode | Machine auth | User auth | EAP method (Proposed) |
|---|------|:---:|:---:|---|
| 1 | No authentication (no cert, no login) | — | — | none: 802.1X turned off on the interface (Wi-Fi: see Q17) |
| 2 | Login (username + password) | yes | yes | PEAP-MSCHAPv2 or EAP-TTLS/PAP |
| 3 | Certificate | yes | yes | EAP-TLS |
| 4 | LDAP (directory: RADIUS, Active Directory, …) | yes | yes | PEAP-MSCHAPv2 or EAP-TTLS/PAP (see 1.5) |
| 5 | Single sign-on (domain login or enrolled certificate) | yes (certificate) | yes | EAP-TLS, or PEAP/TTLS with the login password (see 1.6) |

- **Machine auth**: the device itself authenticates, at boot, before anyone logs in.
- **User auth**: the logged-in person authenticates.

### 1.3 Extensibility — Decided
Authentication methods are **connectors**. There is an abstract base connector, and pact ships concrete ones (`UserPassword`, `DirectoryService`, `SingleSignOn`, …). Other developers can write new connectors without changing pact itself.

### 1.4 Existing code — Decided
The user has existing code that is known to work. It will be shared, and the base classes will be designed around it.

### 1.5 LDAP mode
**Decided:** "LDAP" means authenticating against the organization's directory infrastructure: a RADIUS server backed by Active Directory, LDAP and similar.

**Connector name — Decided (Q13):** `DirectoryService`. The client never speaks LDAP, and the mode also covers Active Directory, FreeIPA and other directories, so `LDAP` would mislead whoever writes or reads the code. `ActiveDirectory` is too narrow, and a bare `Directory` is easily confused with a filesystem folder. The front ends label it "Directory service (LDAP / Active Directory)" so users still find it under the name they know.

**Proposed:**
- The client never speaks LDAP itself. It sends EAP to the switch or access point, and the RADIUS server (e.g. FreeRADIUS, Microsoft NPS) checks the credentials against the directory.
- EAP method: PEAP-MSCHAPv2 (the usual choice with Active Directory) or EAP-TTLS/PAP (the RADIUS server does an LDAP bind).
- Identities: a user is `user@realm` or `DOMAIN\user`; a machine is `host/<hostname>.<domain>` (its Active Directory computer account).
- Like Login, it is password-based, so the `DirectoryService` connector can extend `UserPassword` and add the directory specifics: identity format, domain, machine account.
- The RADIUS server's certificate must be validated (CA certificate + server name). Without that, a fake access point can capture the password hashes. Turning validation off must be an explicit, visible choice.

**Machine credentials — Decided (Q12):** both sources are supported, chosen per profile:
- (a) the Active Directory computer account of a domain-joined device;
- (b) a machine username and password configured in pact.

**Machine credentials — Proposed:**
- (b) is stored so that only root can read it.
- For (a), the computer account password changes automatically: by default SSSD changes it every 30 days and winbind every 7. So pact reads it each time it connects and never keeps a copy.
- PEAP-MSCHAPv2 and EAP-TTLS/PAP need the password itself, not Kerberos keys.
  - Samba's `secrets.tdb` holds the password for winbind joins. It also holds it for SSSD joins when `ad_update_samba_machine_account_password = true` keeps Samba's copy updated.
  - A plain SSSD join keeps only Kerberos keys in `/etc/krb5.keytab`. At most its RC4 key (equal to the NT hash) works, for PEAP only, and many domains have RC4 turned off.

**Join setups — Decided (Q22):** pact supports both **SSSD** (the main case) and **Samba winbind**.

**Join setups — Proposed:**
- *winbind*: pact reads the machine password from Samba's `secrets.tdb` using Samba's own Python module (`python3-tdb`, in Debian 13).
- *SSSD*: works only if Samba's copy of the password exists and stays current, which needs two things:
  - the join stores it: `adcli join --add-samba-data`, or `adcli update --add-samba-data` afterwards;
  - `ad_update_samba_machine_account_password = true` in `sssd.conf` keeps it updated when SSSD changes the password.

  pact checks both. If either is missing, it logs it and raises an error that says what to change (1.9).
- Pardus Domain Joiner, Pardus's own join tool, supports both SSSD and winbind joins. Its source doesn't mention `--add-samba-data` or `ad_update_samba_machine_account_password`, so its SSSD joins most likely lack Samba's copy of the password. What pact does about that: Q25.
- No RC4-key fallback, since many domains are turning RC4 off. On a plain SSSD join, machine auth should use an enrolled machine certificate instead (1.6): cepces gets it with the machine's Kerberos keytab, so no password is needed.

### 1.6 Single sign-on mode
**Decided:** SSO means pact gets the network credentials without the user typing them. There are two kinds:
1. **Domain login**: a domain user logs in through Kerberos/SSSD, and that login is used for 802.1X.
2. **Enrolled certificate**: a certificate obtained automatically from Active Directory Certificate Services (AD CS), or through SCEP or EST.

**Proposed:**
- *Domain login* is user-only, because a machine has no login. Machine SSO is the enrolled-certificate kind.
- *Domain login*: no common EAP method accepts a Kerberos ticket, so the ticket can't be handed to the supplicant directly. There are two ways around that. **Decided (Q14):** pact supports both, plus an automatic choice between them:
  - **password**: a PAM hook passes the login password to the pact daemon, which uses it for PEAP-MSCHAPv2 or EAP-TTLS, as in LDAP mode. The password stays in memory only and is dropped at logout.
  - **certificate**: the Kerberos login is used to enroll a user certificate from AD CS, and then EAP-TLS is used. No password is handled.
  - **auto**: the certificate way where AD CS is available, the password way otherwise.
- *Domain login*, further proposals:
  - Each profile has a setting `password` / `certificate` / `auto`, defaulting to `auto`. `auto` uses the certificate way when the profile has an AD CS enrollment source and enrollment succeeds, and falls back to the password way otherwise.
  - The PAM hook (e.g. `pam_exec` with `expose_authtok`) hands the password only to the daemon, over its local API. The daemon accepts it only from root, and never logs it or writes it to disk.
  - Tools for enrolling *machine* certificates from AD CS are well established. Enrolling a *user* certificate with the user's own Kerberos ticket is less common and needs checking; see the `certmonger-session` note in 1.8.
- *Enrolled certificate*: works for machine and user, then EAP-TLS, as in Certificate mode. Certificates must be renewed before they expire.
- SSO adds no new EAP method, only a new way to get credentials. So the SSO connectors reuse existing ones and add the step that obtains the credential:
  - `DomainLoginSSO` extends `DirectoryService`
  - `EnrolledCertificateSSO` extends `Certificate`, with pluggable enrollment sources: AD CS, SCEP, EST

### 1.7 Network types
**Decided:** both **wired** and **wireless**.

**Proposed:**
- *Wired*: 802.1X settings on an Ethernet connection (plain `wpa_supplicant` uses its wired driver). A profile binds to an interface. When authentication fails or times out, a switch may block the port or move it to a guest VLAN / MAC-based bypass (MAB). pact doesn't fall back to an unauthenticated link; see 1.9.
- *Wireless*: WPA2-Enterprise and WPA3-Enterprise. A profile binds to an SSID. The supplicant handles roaming between access points.
- A device can use both at once (e.g. a docked laptop). Each interface gets its own profile, and machine/user switching applies to all of them.

### 1.8 Reuse existing tools
**Decided (Q15):** don't reinvent the wheel. If a service or package already does a job, pact uses it instead of building its own.

What exists in Debian 13 (checked 2026-12-18):

| Job | Tool | Debian 13 package |
|---|---|---|
| Run the 802.1X / EAP exchange | wpa_supplicant | `wpasupplicant` 2.10 |
| Manage network connections | NetworkManager, used through libnm (Proposed, instead of parsing `nmcli` output) | `network-manager` 1.52, `gir1.2-nm-1.0` |
| Join AD; machine account | realmd, adcli, SSSD, Samba winbind | `realmd` 0.17.1, `adcli` 0.9.2, `sssd` 2.10.1, `winbind` 4.22 |
| Track and renew certificates; SCEP enrollment | certmonger, with its `scep-submit` helper | `certmonger` 0.79.20 |
| EST enrollment | libest's `estclient` | `libest-utils` 3.2.0 |
| Join Pardus to AD | Pardus Domain Joiner (`pardus-lib-domain-joiner`, GPL-3.0), with a GUI and a CLI | Pardus 25 repository. Joins with SSSD (realmd/adcli) or winbind. |
| AD CS enrollment | cepces, a certmonger helper | **Not packaged** in any Debian release and not on PyPI. Upstream (github.com/openSUSE/cepces) is active. Q23. |
| CLI | Click | `python3-click` 8.1.8 (PyPI: 8.5.1) |
| TUI | Textual | `python3-textual` 2.1.2 (PyPI: 8.2.8). pact uses this one (Q24). |
| GUI | GTK 4 through PyGObject | `python3-gi` 3.50, `gir1.2-gtk-4.0` 4.18 |

Notes:
- `libpardus`, a Pardus GTK helper library, isn't in the Pardus 25 repository, was last changed in 2024 and has no license, so pact doesn't use it.
- certmonger has no EST helper, so for EST pact drives `estclient`. Renewal can still go through certmonger by wrapping `estclient` as a certmonger CA helper.
- certmonger has a per-user session mode (`certmonger-session`) that runs as the logged-in user. It may allow enrolling a *user* certificate with the user's own Kerberos ticket (the certificate way in 1.6). This needs testing.

### 1.9 Failures
**Decided (Q16):** when 802.1X fails or the switch doesn't answer, pact **logs it and raises an error**. It never quietly keeps the link up without 802.1X.

**Proposed:**
- The same rule applies to wireless.
- Logs go to the systemd journal. The daemon's output under systemd lands there automatically, so nothing new is needed (1.8). An entry names the interface, profile, connector, EAP method and the reason NetworkManager or wpa_supplicant gives. It never contains a password, key or other secret.
- Errors are exception classes under one base class, `PactError`, for example `AuthenticationFailed` and `AuthenticationTimeout`. The daemon passes them on to the clients: the CLI prints the message and exits with a non-zero status; the TUI and GUI show it.

---

## 2. Architecture — Proposed

All of section 2 is a proposal until open question Q6 is answered.

### 2.1 Don't reimplement 802.1X
Linux already has a supplicant (`wpa_supplicant`) that runs the EAP exchange, usually managed by NetworkManager. Pardus uses NetworkManager. pact **configures and controls** the supplicant; it does not speak EAP itself.

### 2.2 Two plugin points

| Abstraction | Job | Examples |
|---|---|---|
| **Auth connector** | Provides credentials and turns them into EAP settings | `NoAuth`, `UserPassword`, `Certificate`, `DirectoryService`, `SingleSignOn` |
| **Supplicant backend** | Applies EAP settings to a network interface and reports status | `NetworkManager` (D-Bus or `nmcli`), plain `wpa_supplicant`, `systemd-networkd` |

They stay separate, so a new connector never has to contain NetworkManager code.

Connector interface (sketch):
- name
- which scopes it supports (machine, user, or both)
- configuration fields: name, type, required, secret
- `validate(config)`
- `build_eap_settings(config)`, returning settings a backend can apply

Backend interface (sketch):
- `apply(profile, interface)`
- `remove(interface)`
- `status(interface)`

### 2.3 Self-describing connectors
Each connector declares its configuration fields. The CLI, TUI and GUI build their input forms from that list. A new connector therefore works in all three front ends without any UI code.

### 2.4 Daemon + thin clients
- Machine auth has to work at boot with system-wide secrets that only root can read.
- User auth switches identity when a user logs in, and back to machine auth when they log out.

So:
- a **privileged daemon** (root) holds all logic, secrets and the backends;
- the **CLI, TUI and GUI are thin clients** that talk to the daemon over D-Bus or a Unix socket, all through the same API.

### 2.5 Package layout (sketch)
```
pact/
  utils.py
  core/
    connectors/   base.py, none.py, password.py, certificate.py, directory_service.py, sso.py
    backends/     base.py, networkmanager.py, wpa_supplicant.py
    profiles.py   machine/user profiles, scope, switching
  daemon/         root service + API
  cli/
  tui/
  gui/
```
Third-party connectors are discovered through Python entry points, so they can be installed as separate packages.

---

## 3. Code conventions

### 3.1 Packages and `utils.py` — Decided
- Code is organized in **packages**. A package may have **subpackages**.
- Every package and subpackage has a **`utils.py`**.
- `utils.py` holds **static values** as module-level **UPPERCASE** constants.
- `utils.py` holds two classes that contain **only `@staticmethod`s**:
  - **`Fixer`** takes a value, fixes it and returns it. Example: `Fixer.number(value)` converts str, float, int, bool or list to a number.
  - **`Checker`** takes a value and returns a `bool`. Example: `Checker.is_ip(value)`.
- A subpackage's `Fixer` and `Checker` **subclass the parent package's** `Fixer` and `Checker`.

```python
# pact/utils.py
TIMEOUT = 30

class Fixer:
    @staticmethod
    def number(value) -> int | float: ...

class Checker:
    @staticmethod
    def is_ip(value) -> bool: ...

# pact/connectors/utils.py
from pact.utils import Checker as _Checker, Fixer as _Fixer

class Fixer(_Fixer):          # inherits number(), adds its own
    @staticmethod
    def eap_method(value) -> str: ...

class Checker(_Checker):
    @staticmethod
    def is_eap_method(value) -> bool: ...
```

### 3.2 Rules that follow from 3.1 — Decided
- A parent's `utils.py` **never imports from its subpackages**. Each child imports its parent's `utils`, so the reverse would be a circular import.
- Static methods have no `cls`. When one method calls another by class name (`Fixer.string(...)`), it gets the parent's version even when called from a subclass. This is an accepted limitation, to be documented.

### 3.3 Fixer / Checker behavior
**Decided:**
- `Fixer` raises `ValueError` when a value can't be fixed. It never silently returns an unfixed value.
- `Checker` never raises. Wrong input returns `False`.
- `Fixer.number`:
  - `bool` → `0` / `1`
  - `int` / `float` → unchanged
  - `str` → stripped, parsed as `int`, otherwise as `float`
  - `list` / `tuple` with exactly one element → that element converted
  - empty `list` / `tuple`, or more than one element → `ValueError`. Raising was chosen over taking the first element, because silently dropping values would hide bad input.
  - anything else → `ValueError`

### 3.4 Project setup and distribution
**Decided:**
- Target: Pardus 25 (Debian 13).
- `requires-python = ">=3.12"`. Development uses Python 3.12.
- **Distribution: `.deb` packages only, no PyPI (Q20).** This replaces the PyPI plan from Q9.
- **Working name (Q19):** `pact`, for the package, the import package and the command, for now. The final name is chosen later. Renaming the import package changes every import: that's mechanical, but the work grows with the code.
- The TUI uses Debian 13's own Textual (`python3-textual` 2.1.2) and is written against its API (Q24).
- `src/` layout: `src/pact/…` (Q9). It still helps without PyPI: tests run against the installed package, so a file missing from the package is caught before it ships.

**Constraints found (2026-12-18):**
- The name `pact` is free in Debian 13 and in the Pardus 25 repository: no package, no `/usr/bin/pact`, no Python module of that name.
- `pact-python`, a contract-testing tool on PyPI, also installs an import package called `pact`. It isn't packaged in Debian, so it only matters in a development venv: don't install it there.

**Proposed:**
- Pardus 25's system Python is 3.13 and the `.deb` always runs on it. Development uses 3.12, so tests run on both.
- `pyproject.toml`; tests with `pytest` in `tests/`.
- Packaging uses Debian's standard Python tooling (a `debian/` directory with `dh-python` / `pybuild`) rather than custom scripts (1.8).
- Split into binary packages, so a machine that only needs the daemon and CLI doesn't pull in GTK:
  - `pact`: the daemon, the CLI, the connectors and the system files: systemd service, D-Bus policy, and the PAM hook as a `pam-auth-update` profile (Debian's standard way to add to the PAM stack);
  - `pact-tui`: adds the TUI; depends on `python3-textual`;
  - `pact-gui`: adds the GUI; depends on `python3-gi` and `gir1.2-gtk-4.0`.
- Every runtime dependency is a Debian 13 package, used at the version Debian 13 ships (as with Textual, Q24).
- CI (GitHub Actions) runs the tests inside a Debian 13 container with those system packages, builds the `.deb` files and attaches them to a GitHub release. Getting them into the Pardus repository is a separate step.
- In a development venv, a constraints file pins Debian 13's versions. PyGObject compiles under pip and needs system development packages (GObject introspection and cairo headers), so the GUI may be easier to develop in a Debian 13 / Pardus 25 VM or container.

---

## 4. Workflow — Decided

### 4.1 Issues first
No code is written directly. Every change starts as a GitHub issue on `mshemuni/pact` and is solved later. The PR that solves an issue says `Closes #N`.

### 4.2 "Ship it"
When the user says **"ship"** or **"ship it"** (plain words, not the `/ship` command):
1. Test the code locally.
2. Create a new branch.
3. Commit and push to that branch.
4. Open a pull request.
5. Merge the pull request. Merge method: squash, by default (Q8).
6. Delete the branch.

If the tests fail, stop and report instead of merging.

### 4.3 This file
- `todo.md` is committed to the repo.
- Every decision gets a line in [History](#history), newest first.
- Every choice still to be made goes under [Open questions](#open-questions). Once answered, it moves into the design and gets a History line.

---

## 5. Todo

### Now
- [ ] Share the existing working code (user)
- [ ] Answer the open questions
- [ ] Create the first GitHub issues (drafted, not created yet):
  - [ ] Ignore `.idea/` in `.gitignore` (the line is commented out at the moment)
  - [ ] Project scaffolding: `pyproject.toml`, `src/pact/`, pytest, a smoke test
  - [ ] Document the package and `utils.py` convention in `CONTRIBUTING.md`
  - [ ] Root `pact/utils.py`: base `Fixer` and `Checker`, `Fixer.number` + tests (needs scaffolding)
- [x] Link the local folder to the GitHub repo

### Later (after the open questions are answered)
- [ ] Abstract auth connector base class
- [ ] Abstract supplicant backend base class + NetworkManager backend
- [ ] Machine / user profiles and identity switching on login and logout
- [ ] Daemon and its API
- [ ] Connectors: `NoAuth`, `UserPassword`, `Certificate`, `DirectoryService`, `SingleSignOn`
- [ ] Certificate enrollment sources (AD CS, SCEP, EST) and renewal
- [ ] Domain-login SSO: the PAM hook (password way), user certificate enrollment (certificate way) and the `auto` choice
- [ ] Choose the final package and import names (`pact` is free in Debian 13 and Pardus 25; Pardus's own apps are named `pardus-*`)
- [ ] Debian packaging (`debian/`, `dh-python`), split into `pact`, `pact-tui` and `pact-gui`
- [ ] System files in the `.deb`: systemd service, D-Bus policy, PAM hook through `pam-auth-update`
- [ ] CI: tests in a Debian 13 container, build the `.deb` files, attach them to GitHub releases
- [x] Check which runtime dependencies are packaged in Debian 13 (results in 1.8)
- [ ] Get cepces onto Pardus 25 for AD CS enrollment (Q23)
- [ ] Test user certificate enrollment through `certmonger-session` with the user's Kerberos ticket
- [ ] Logging to the journal and the `PactError` exception classes
- [ ] CLI
- [ ] TUI
- [ ] GUI
- [ ] Connector developer guide

---

## Open questions

Numbers are never reused. An answered question leaves this table and gets a History line.

| # | Question | Options | Current default |
|---|---|---|---|
| Q6 | Confirm the **architecture** in section 2: separate connectors and backends; root daemon + thin clients. | yes / change | as in section 2 |
| Q7 | **Daemon ↔ client communication** | D-Bus / Unix socket | D-Bus |
| Q8 | **Merge method** when shipping | squash / merge commit / rebase | squash |
| Q17 | **"No authentication" on Wi-Fi**: does pact manage non-802.1X Wi-Fi? | (a) no: pact removes its 802.1X settings and leaves open/WPA-Personal networks to NetworkManager; (b) yes: pact also manages open and WPA-Personal networks | (a) |
| Q23 | **cepces** (AD CS enrollment) isn't packaged for Debian or on PyPI. How does it get onto Pardus 25? | (a) package it as its own `.deb` (and offer it to Debian/Pardus); (b) bundle it inside pact's `.deb`; (c) install it from upstream during setup | (a) |
| Q25 | **SSSD joins without Samba's password copy** (likely the case for Pardus Domain Joiner): the computer-account option can't work on them as they are. What does pact do? | (a) only report it: log + error (Q16); (b) offer a command that fixes it: set `ad_update_samba_machine_account_password = true` and run `adcli update --add-samba-data`; (c) fix it automatically; (d) also propose the change to Pardus Domain Joiner (GPL-3.0) | (b) + (d) |

---

## History

Newest first.

- **2026-12-18**: Answered Q20: distribution is `.deb` packages only, no PyPI. This reverses the PyPI part of Q9; the `src/` layout stays. Checked that `pact` is free in Debian 13 and Pardus 25. Proposed `dh-python` packaging split into `pact` / `pact-tui` / `pact-gui`, the PAM hook through `pam-auth-update`, and CI that tests and builds the `.deb` files in a Debian 13 container.
- **2026-12-18**: Answered Q19: keep `pact` as the working name for now; the final PyPI and import names are chosen later, before the first PyPI release. Added a todo item for it.
- **2026-12-18**: Dropped Q18: `Checker.is_ip` was only an example of a `Checker` method, not a planned method. Checker methods are added when a feature needs them.
- **2026-12-18**: Answered Q21: the GUI looks like Pardus's native GTK apps (reference: "Bilgisayarım"), which means plain GTK 4 without libadwaita, since libadwaita ignores the system theme. Found Pardus Domain Joiner (SSSD or winbind) in the Pardus 25 repository; its SSSD joins likely lack Samba's password copy, so opened Q25. Ruled out `libpardus` (not in the repository, no license).
- **2026-12-18**: Answered Q24: the TUI uses the system's Textual package (Debian 13: 2.1.2) and is written against its API. Proposed applying the same to every runtime dependency, keeping PyPI extras on the same major version, and testing against Debian 13's versions.
- **2026-12-18**: Answered Q22: the computer-account option supports SSSD (the main case) and Samba winbind. Proposed reading `secrets.tdb` with `python3-tdb`; for SSSD, requiring Samba's copy of the password (`--add-samba-data` + `ad_update_samba_machine_account_password = true`); no RC4 fallback, with plain SSSD joins using an enrolled machine certificate instead.
- **2026-12-18**: Answered Q16: when wired 802.1X fails or the switch doesn't answer, pact logs it and raises an error; no unauthenticated fallback. Proposed the same for wireless, logging to the systemd journal without secrets, and a `PactError` exception hierarchy (section 1.9).
- **2026-12-18**: Answered Q15: don't reinvent the wheel; when a service or package exists, use it. Checked Debian 13: wpa_supplicant, NetworkManager/libnm, realmd, adcli, SSSD, winbind, certmonger (SCEP), libest (EST), Click, Textual and GTK 4 are packaged; cepces (AD CS) is not. Opened Q23 (getting cepces) and Q24 (Textual version).
- **2026-12-18**: Answered Q14: domain-login SSO supports all of: the password way (a PAM hook hands the login password to the daemon), the certificate way (the Kerberos login enrolls a user certificate from AD CS) and an automatic choice between them. Proposed a per-profile `password` / `certificate` / `auto` setting, defaulting to `auto`.
- **2026-12-18**: Answered Q13: the user left the connector name to Claude, which chose `DirectoryService` over `LDAP`. The mode is still called LDAP, and the front ends label it "Directory service (LDAP / Active Directory)".
- **2026-12-18**: Answered Q12: in LDAP mode, machine credentials come from either the AD computer account of a domain-joined device or a username/password configured in pact, chosen per profile. Found that PEAP/TTLS need the computer account's password itself, which only Samba's `secrets.tdb` reliably holds. Opened Q22 (which domain join setups to support).
- **2026-12-18**: Answered Q10: the TUI uses Textual (complex widgets and mouse clicks); the GUI uses GTK 4 with no tray icon. The CLI library was left to Claude, which chose Click because options can be built at run time from connector fields. Proposed making the TUI and GUI optional extras, and opened Q21 (plain GTK 4 or libadwaita).
- **2026-12-18**: Answered Q9: pact will be published on PyPI, so it uses the `src/` layout. Found that `pact` is taken on PyPI, that `pact-python` uses the same import name, and that Debian 13 blocks system-wide `pip install`. Opened Q19 (names) and Q20 (installing the system parts).
- **2026-12-18**: Answered Q5: `Fixer.number` converts a one-element list to a number. For more than one element the user left the choice to Claude, which chose `ValueError` over taking the first element. Since raising was accepted, the error rules (`Fixer` raises `ValueError`, `Checker` never raises) are now decided. Moved the `is_ip` default into its own question, Q18.
- **2026-12-18**: Answered Q4: the target is Pardus 25 (Debian 13), with Python ≥ 3.12 (this replaces the earlier ≥ 3.11 default). Proposed testing on 3.12 and 3.13, because Pardus 25's system Python is 3.13.
- **2026-12-18**: Answered Q3: pact supports both wired and wireless 802.1X. Added the proposed details (section 1.7) and opened Q16 and Q17.
- **2026-12-18**: Answered Q2: SSO is either a domain user's login (Kerberos/SSSD) or a certificate obtained from AD CS or through SCEP/EST. Added the proposed details (section 1.6) and opened Q14 and Q15.
- **2026-12-18**: Answered Q1: "LDAP" means directory-backed authentication, a RADIUS server with Active Directory, LDAP and similar behind it. Added the proposed client-side details (section 1.5) and opened Q12 and Q13.
- **2026-12-18**: Decided (Q11): `todo.md` is committed to the repo. Shipped it as the first change through the "ship it" workflow.
- **2026-12-18**: Linked the local folder to the GitHub repo: `main` tracks `origin/main`.
- **2026-12-18**: Created `todo.md` for design, todo, open questions and this log.
- **2026-12-18**: Drafted the first four issues: `.idea/` in `.gitignore`, scaffolding, the `CONTRIBUTING.md` convention, and root `utils.py`. Not created on GitHub yet.
- **2026-12-18**: Proposed defaults, waiting for confirmation: `Fixer` raises `ValueError`, `Checker` never raises, `number(list)` accepts only a one-element list, `is_ip` accepts IPv4 and IPv6, Python ≥ 3.11, `src/` layout.
- **2026-12-18**: Decided the package convention: every package and subpackage has a `utils.py` with static-only `Fixer` and `Checker` classes and UPPERCASE constants, and subpackage classes subclass the parent's.
- **2026-12-18**: Decided what "ship it" means: test, branch, commit, push, PR, merge, delete the branch. Squash merge proposed as the default.
- **2026-12-18**: Decided to work issue-first: no direct implementation; create GitHub issues, solve them later.
- **2026-12-18**: Repository is `mshemuni/pact` ("Pardus Connectivity", AGPL-3.0). It has only the initial commit. The local folder isn't linked to it yet.
- **2026-12-18**: Started the project. Scope: 802.1X management on Linux; CLI, TUI and GUI; modes none, login, certificate and LDAP, each for machine and user; abstract connectors open to third parties. Proposed the architecture in section 2.
