# pact — design & todo

**pact** (Pardus Connectivity) manages 802.1X network authentication on Linux (Pardus).

- Repository: https://github.com/mshemuni/pact
- License: AGPL-3.0
- Language: Python

Items marked **Decided** were agreed on. Items marked **Proposed** are suggestions waiting for an answer; each one has a matching entry under [Open questions](#open-questions).

---

## 1. Scope

### 1.1 Front ends — Decided
pact has three user interfaces:
- **CLI**: command line
- **TUI**: full-screen terminal UI
- **GUI**: desktop window

### 1.2 Authentication modes — Decided

| # | Mode | Machine auth | User auth | EAP method (Proposed) |
|---|------|:---:|:---:|---|
| 1 | No authentication (no cert, no login) | — | — | none: 802.1X turned off on the interface |
| 2 | Login (username + password) | yes | yes | PEAP-MSCHAPv2 or EAP-TTLS/PAP |
| 3 | Certificate | yes | yes | EAP-TLS |
| 4 | LDAP | yes | yes | see open question Q1 |
| 5 | Single sign-on | ? | ? | see open question Q2 |

- **Machine auth**: the device itself authenticates, at boot, before anyone logs in.
- **User auth**: the logged-in person authenticates.

### 1.3 Extensibility — Decided
Authentication methods are **connectors**. There is an abstract base connector, and pact ships concrete ones (`UserPassword`, `LDAP`, `SingleSignOn`, …). Other developers can write new connectors without changing pact itself.

### 1.4 Existing code — Decided
The user has existing code that is known to work. It will be shared, and the base classes will be designed around it.

---

## 2. Architecture — Proposed

All of section 2 is a proposal until open question Q6 is answered.

### 2.1 Don't reimplement 802.1X
Linux already has a supplicant (`wpa_supplicant`) that runs the EAP exchange, usually managed by NetworkManager. Pardus uses NetworkManager. pact **configures and controls** the supplicant; it does not speak EAP itself.

### 2.2 Two plugin points

| Abstraction | Job | Examples |
|---|---|---|
| **Auth connector** | Provides credentials and turns them into EAP settings | `NoAuth`, `UserPassword`, `Certificate`, `LDAP`, `SingleSignOn` |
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
    connectors/   base.py, none.py, password.py, certificate.py, ldap.py, sso.py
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

### 3.3 Fixer / Checker behavior — Proposed (Q5)
- `Fixer` raises `ValueError` when a value can't be fixed. It never silently returns an unfixed value.
- `Checker` never raises. Wrong input returns `False`.
- `Fixer.number`:
  - `bool` → `0` / `1`
  - `int` / `float` → unchanged
  - `str` → stripped, parsed as `int`, otherwise as `float`
  - `list` / `tuple` with exactly one element → that element converted
  - anything else → `ValueError`
- `Checker.is_ip`: `True` for a valid IPv4 or IPv6 address string, `False` for everything else.

### 3.4 Project setup — Proposed (Q4, Q9)
- `pyproject.toml`; tests with `pytest` in `tests/`.
- `requires-python = ">=3.11"`: Pardus 23 is based on Debian 12, whose system Python is 3.11, and the daemon runs on the system Python.
- `src/` layout: `src/pact/…`.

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
  - [ ] Root `pact/utils.py`: `Fixer.number`, `Checker.is_ip` + tests (needs scaffolding)
- [x] Link the local folder to the GitHub repo

### Later (after the open questions are answered)
- [ ] Abstract auth connector base class
- [ ] Abstract supplicant backend base class + NetworkManager backend
- [ ] Machine / user profiles and identity switching on login and logout
- [ ] Daemon and its API
- [ ] Connectors: `NoAuth`, `UserPassword`, `Certificate`, `LDAP`, `SingleSignOn`
- [ ] CLI
- [ ] TUI
- [ ] GUI
- [ ] Connector developer guide

---

## Open questions

| # | Question | Options | Current default |
|---|---|---|---|
| Q1 | What does **LDAP** do on the client? In 802.1X, LDAP usually sits behind the RADIUS server; the client sends EAP. | (a) PEAP/TTLS with credentials checked against LDAP on the server; (b) the client looks up the user in LDAP; (c) the client fetches certificates from LDAP; (d) something else | — |
| Q2 | What does **single sign-on** mean here? | (a) reuse desktop login credentials (Kerberos/SSSD); (b) get a certificate through an enrollment portal (SCEP/EST); (c) something else | — |
| Q3 | **Wired, wireless, or both?** Wired 802.1X differs in timeouts and fallback to MAC address auth (MAB). | wired / wireless / both | — |
| Q4 | Which **Pardus versions** must be supported? This sets the minimum Python version. | Pardus 23 (Python 3.11) and newer / newer only | Python ≥ 3.11 |
| Q5 | What should **`Fixer.number(list)`** do, and is the error behavior right? | one-element list only / sum / first element / something else | one-element list only; `Fixer` raises `ValueError`; `Checker` never raises |
| Q6 | Confirm the **architecture** in section 2: separate connectors and backends; root daemon + thin clients. | yes / change | as in section 2 |
| Q7 | **Daemon ↔ client communication** | D-Bus / Unix socket | D-Bus |
| Q8 | **Merge method** when shipping | squash / merge commit / rebase | squash |
| Q9 | **Source layout** | `src/pact/` / `pact/` at repo root | `src/pact/` |
| Q10 | **UI libraries** | CLI: Typer / Click / argparse; TUI: Textual / urwid; GUI: PySide6 (Qt) / GTK 4 | Typer, Textual, PySide6 |

---

## History

Newest first.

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
