# pardus-connector — design & todo

**pardus-connector** (called `pact`, for Pardus Connectivity, until 0.2.0) manages 802.1X network authentication on Linux (Pardus).

- Repository: https://github.com/mshemuni/pardus-connector (`mshemuni/pact` until 2026-12-24)
- License: AGPL-3.0
- Language: Python ≥ 3.12
- Target: Pardus 25 (Debian 13)
- Distribution: `.deb` packages only (no PyPI).

Items marked **Decided** were decided by the user. Where a decision is Claude's reading of an answer rather than the user's own words, it says *(Claude's reading of the answer)*. Items marked **Proposed** are Claude's suggestions and are **not decided**: the main choices among them are listed under [Open questions](#open-questions), and any Proposed item still needs the user's yes before it is built.

---

## 1. Scope

### 1.1 Front ends — Decided
pardus-connector has three user interfaces:

| Interface | Library | Why |
|---|---|---|
| **CLI**: command line | Click | Chosen by Claude; the user left it open. Options can be built at run time from each connector's declared fields (2.3), which Typer's type-hint style makes awkward. Click is mature, has shell completion, and is packaged in Debian. |
| **TUI**: full-screen terminal UI | Textual | Needs complex widgets and mouse clicks in the terminal. |
| **GUI**: desktop window | GTK 4, through PyGObject | No tray icon is wanted, and GTK 4 has no tray icon support anyway. Plain GTK 4, without libadwaita (Q21). |

**GUI look — Decided (Q21):** the GUI looks like Pardus's native GTK apps. The reference is Pardus's "Bilgisayarım" app (`pardus-mycomputer`, GTK 3): a header bar with icon buttons, a sidebar list, and a main area divided into sections.

That means **plain GTK 4 without libadwaita** *(Claude's reading of the answer)*. A libadwaita app always draws its own Adwaita style and ignores the system GTK theme, so it wouldn't pick up the Pardus theme the way the reference app does. For the record: most Pardus Python apps are still GTK 3 (27 of the 32 repositories found on 2026-12-18), and 4 of the 5 GTK 4 ones (e.g. Parental Control) use libadwaita. If the GUI should follow those instead, switching to libadwaita is easy: `gir1.2-adw-1` 1.7.6 is in Debian 13.

**Who uses the GUI — Decided (Q48):** an ordinary user, most probably a domain user, who is neither a local administrator nor a domain administrator. The GUI must work for them. What they may do without an administrator's password is in 2.4 (Q51).

**Proposed:** the CLI and TUI follow the same rule, because the daemon decides by who is calling, not by which front end they use (2.4).

**What an administrator can do in the GUI — Decided (Q94):** everything about profiles, also the machine's and the any-user ones, after entering an administrator's password. The certificates are shown, while renewing them and `fix` stay in the CLI. The TUI (#119) covers the same.

**Proposed (#118's implementation, Claude's choices), the GUI:**
- *Passwords are asked for only after a click.* What the window reads by itself, such as when it opens or something changed, goes through a client that never lets polkit ask. So the settings of the machine's and other people's profiles are read only after "Show the settings", or when they are changed.
- *The form* is a page in the main area, and the list can't be used meanwhile. It starts with the first network that is available and that the user has no profile for, with the connector `user-password`, and with a name made from the network's. Wi-Fi networks in range without 802.1X aren't offered, but any name can be typed.
- *Mistakes:* all of them are marked at once, and the first one gets the keyboard. For a profile that isn't one's own, those that can be found without the daemon come first, so nobody types an administrator's password for a form that can't be saved.
- *After a refused login*, new secrets are asked for in the profile's page, if its connector has any and says what to do after a refusal. The other settings stay as they are. When the window opens, a refused profile of one's own is the first one shown.
- *The keyboard* always has a place: after a login that was refused, the new password; after the form, the list; after a button, the same button. Each input tells a screen reader its name, its help and what is wrong with it.
- *Certificates* are a section in the page of the profile that uses them.
- *Names:* the program is `pardus-connector-gui`, and its app ID, menu entry and icon are `tr.org.pardus.connector.gui`. A second start brings the open window to the front.
- *GTK 4.12 or later* is needed, for its dialogs and for scrolling to a mistake. Pardus 25 has 4.18.
- *Unused objects (found with #119, 2026-12-25):* Python ends them in whichever thread it is at the moment. In one that asks the daemon, that ended widgets while GTK used others, and GTK 4.18 then sometimes ended the whole program. So Python does it only in GTK's own thread now, after an answer arrived (`gui/work.py`).
- *Profiles that can't be changed on the PC (#129):* one place in the window (`Window.show_state`) says which buttons can be used for the shown profile, and one in the TUI (`Main.show_keys`) which keys. #129 needs a mark on such a profile and a condition there; neither program has them yet.
- **Tried on a copy of the Pardus 25 VM (2026-12-25), in Turkish:** an ordinary user at the screen found the program in the menu by "network" and "ag", created a profile with a wrong password, entered the right one, was connected, entered a new one after it was changed on the server, and deleted the profile, all without an administrator's password. For the machine's profile, Pardus's window asked for the administrator's. That password wasn't typed; what comes after it was tried with a polkit rule in the VM that allows it. A real Wi-Fi card hasn't been tried.

**Proposed (#119's implementation, Claude's choices), the TUI:**
- *The same as the GUI:* what to ask the daemon, when a password is asked for, what is said about it, and how the form behaves are decided in `frontends/` for both. Only the drawing is each one's own.
- *Passwords:* the program is polkit's agent itself, only for what it does. polkit asks it over D-Bus, the view shows the question, and polkit's own library and helper check the answer, so pardus-connector never decides whether a password is right. A desktop's agent goes first. It asks three times, as `sudo` does, and if several accounts will do, it asks whose password it is. So the view never has to step aside, which `pkttyagent` would have needed. **Found (2026-12-25):** a Python subclass of polkit's `Listener` crashes in PyGObject 3.50, so the D-Bus object is written with Gio.
- *Calls to the daemon* run in threads that don't keep the program from ending, the same as in the GUI, not in Textual's worker threads as Q34 says. **Measured (2026-12-25):** with Textual's, quitting waits until the call that is going on has ended, 8 seconds in the test and up to minutes for a login. With these it took half a second. The daemon finishes the change either way.
- *Checking a form* never asks for a password. Over SSH, polkit would otherwise ask for one only to find that a field is empty.
- *What libraries write to standard error*, such as polkit's helper, is kept and shown after quitting, because Textual draws the view there.
- *Plain terminals:* a state is always a word too. What is chosen has other colours, and is underlined where the terminal says it has none. A text console has only one screen, so it is emptied after quitting.
- *Keys:* the last line shows only those that can be used now, and they can be clicked. `n`, `c`, `a`, `e`, `d` and `q` are the actions, Ctrl+S saves a form, Esc gives up, and Ctrl+Q and Ctrl+C quit.
- *Hidden files* aren't in the folders to choose from. Their path can be typed.
- **Tried on a copy of the Pardus 25 VM (2026-12-25), in Turkish:** in a text console, an ordinary user created a profile with a wrong password, entered the right one, connected, changed the profile and deleted it, all without a password for polkit. Over SSH at 80 × 24, another one created, changed and deleted theirs after giving their own password, also after a wrong one and after giving up, with the view intact. Also tried: two administrators to choose from, polkit started again meanwhile, the mouse, a terminal without colours, and quitting while it connects.

**Name in the menu — Decided (Q95):** "Pardus Connector", also in Turkish, because it is a name *(Claude's reading of the answer)*.

**Proposed:** the layout follows the reference. The sidebar lists the network interfaces and profiles, and the main area shows each interface's status in sections.

**Proposed (#58's implementation, Claude's choices), the CLI:**
- Commands: `list`, `status`, `show`, `connectors`, `create`, `change`, `apply`, `connect`, `delete` and `check`. Exit codes: 0 for success, 1 for a failure or a problem found, 2 for wrong usage. The `netdev` warning (Q54) doesn't change the exit code.
- A field `server_name` becomes the option `--server-name`. A field with the name of one of pardus-connector's own options, such as `user`, becomes `--setting-user`.
- A secret is never an argument. `--ask-<field>` asks for it, and `--secrets-stdin` reads `SETTING=VALUE` lines for scripts. An error never repeats an extra argument or an input line, because it may be a secret typed in the wrong place.
- In a terminal, `create` and `change` also ask for settings that the daemon finds missing, such as the password of an encrypted key.
- In a text console or over SSH, where no window can ask for a password, `pardus-connector` starts polkit's own terminal agent (`pkttyagent`, in `polkitd`), as `systemctl` does.
- Control characters in names are shown as escapes: any user can choose a network name, and it must not control an administrator's terminal.
- Ctrl+C stops waiting; the daemon may still finish the change.
- `check` without a name covers the caller's own profiles, and every profile for `root`.

### 1.2 Authentication modes — Decided

| # | Mode | Machine auth | User auth | EAP method (Proposed) |
|---|------|:---:|:---:|---|
| 1 | No authentication (no cert, no login) | — | — | none: pardus-connector removes its own 802.1X settings from the interface (wired or Wi-Fi) |
| 2 | Login (username + password) | yes | yes | PEAP-MSCHAPv2 or EAP-TTLS/PAP |
| 3 | Certificate | yes | yes | EAP-TLS |
| 4 | LDAP (directory: RADIUS, Active Directory, …) | yes | yes | PEAP-MSCHAPv2 or EAP-TTLS/PAP (see 1.5) |
| 5 | Single sign-on (domain login or enrolled certificate) | yes (certificate) | yes | EAP-TLS, or PEAP/TTLS with the login password (see 1.6) |

- **Machine auth**: the device itself authenticates, at boot, before anyone logs in.
- **User auth**: the logged-in person authenticates.

### 1.3 Extensibility — Decided
Authentication methods are **connectors**. There is an abstract base connector, and pardus-connector ships concrete ones (`UserPassword`, `DirectoryService`, `SingleSignOn`, …). Other developers can write new connectors without changing pardus-connector itself.

**Decided (Q99):** before version 1.0, pardus-connector promises nothing to connectors from other packages: an update may break them. The developer guide (#122) says so, and such a package depends on the versions of pardus-connector that it was tested with.

**Proposed (#122's implementation)** *(Claude's choices)*:
- **Guide and example:** `docs/connectors.md` and `docs/connectors.tr.md` walk through `examples/pardus-connector-campus`, a package with two connectors for a campus that doesn't exist: `campus-account` (a student number and a password) and `campus-login` (the login to the PC). `tests/test_guide.py` keeps both languages, the code and the example in step. The guide lists the names a connector may use. An update may still change them before 1.0.
- **Restart:** connectors are only looked for when the daemon starts. A package with a connector activates the dpkg trigger `pardus-connector-connectors`, and `postinst` restarts the daemon, but not one that an administrator has stopped. A file trigger on `dist-packages` would need nothing from those packages, but would restart the daemon for every Python package.
- **Logins:** the file of a profile whose connector has `from_login` says `uses_login = yes`. The PAM hook and `postrm` go by that, because neither loads connectors: the hook has to be quick, and at a purge pardus-connector's code is gone. Files without it still count if they name `domain-login`.
- **Removed packages:** their profiles stay and say that the connector isn't installed. Such a profile can only be deleted. Its connection goes on working, but one from a login still goes at the logout, as Q86 says. The mark in the file also keeps its password out of the backups.
- **Mistakes in a connector:** one that isn't complete, that has `from_login` and a scope other than users, or whose secret has another name than `password` or `private_key_password` (nothing would keep it) isn't loaded, and the log says why. If one fails at a login, the other profiles still get that login.
- **Front ends:** they ask for the connectors each time, so an open window has a new one without a restart.
- **Texts:** what another package's catalog doesn't have is looked for in pardus-connector's own, so borrowed fields such as `SERVER_FIELDS` are translated.

### 1.4 Existing code
**Decided:** pardus-connector's base classes are designed around the existing code, which is known to work.

The existing code is a pilot package, `pardus-8021x` 0.3.0 ("Pardus NAC"), running at one organization on Pardus 25. Its files are kept locally in `data/`, which git ignores because they contain that organization's internal settings.

What it does:
- **Scope:** machine authentication only, using **EAP-TLS**, on wired and Wi-Fi. It needs a domain-joined machine with a machine keytab (`/etc/krb5.keytab`).
- **Enrollment:** gets a machine certificate from **AD CS over RPC** (MS-ICPR), authenticating with the machine's Kerberos keytab (`kinit -k`). The RPC client is `certipy-ad` 5.1.0, installed with pinned dependencies into a venv under `/opt` from bundled wheels (offline install).
- **AD check:** reads the computer object over LDAP (GSSAPI) to confirm its `dNSHostName`. If allowed, it *writes* to AD to replace a short `dNSHostName` with the FQDN, then waits for replication (Q26).
- **Validation before use:** the chain to the issuing CA, the key matching the certificate, the Client Authentication EKU, the validity dates, and a DNS SAN equal to the machine's FQDN. A certificate issued with only the short name is kept aside for revocation review and not used, and the request is retried once.
- **Certificate store:** each enrollment gets its own root-only directory, and a `current` symlink is switched atomically to the validated one. A `pending` marker records a request in flight. If a result is unclear, automatic retries stop until someone checks the CA, so no duplicate certificates are issued.
- **NetworkManager:** creates or updates system profiles through `nmcli` with:
  - a deterministic UUID, derived from `machine-id` and the interface;
  - identity `host/<fqdn>`;
  - the CA bundle, and `domain-match` on the RADIUS server name;
  - an authentication timeout.

  Wi-Fi uses WPA-EAP (RSN) and can pin the trusted root CAs by SHA-1 fingerprint.
- **Group Policy (GPO):** the pilot reads none. Its notes tell an administrator to copy the trusted roots for cable and Wi-Fi out of the organization's Windows policies by hand. The CA, the template and the domain controller are typed into its INI file; pardus-connector looks them up (#124, #125).
- **Commands:**
  - `check`: read-only;
  - `apply`;
  - `status`;
  - `import-pfx`: adopts an existing PFX;
  - `wifi-pilot`: a one-off with organization values hard-coded.
- **Renewal:** a systemd timer runs `apply` daily, with a random delay. A new certificate is requested once `renew_at` percent of the current one's lifetime has passed (#75).
- **Configuration:** one INI file holding:
  - domain, realm and DC;
  - CA host, CA name and certificate template;
  - CA files and the RADIUS server name;
  - interface, plus overrides for the machine account and FQDN;
  - renewal window, key size, autoconnect and the Wi-Fi settings.
- **Messages** are in Turkish (Q27).

**Proposed: what pardus-connector takes from it:**
- It is the reference implementation of a machine `EnrolledCertificateSSO` with an **AD CS (RPC)** enrollment source (1.6), on both wired and Wi-Fi.
- **Decided (Q23):** pardus-connector replaces `certipy-ad` with its **own AD CS RPC client**, built on `python3-impacket` (RPC transport, endpoint mapper, Kerberos from `kinit -k`) and `python3-cryptography` (key and CSR). certipy defines the MS-ICPR request calls itself on top of impacket, in a few hundred lines, and its code is MIT-licensed, so pardus-connector can follow it, keeping certipy's copyright notice on adapted parts. certipy targets impacket 0.13, while the Pardus repository has 0.12, so the parts pardus-connector uses must be checked against 0.12. This drops the venv, the bundled wheels and the penetration-testing dependencies.
- Its certificate store (generation directories, atomic `current` switch, `pending` marker, no automatic retry after an unclear result) becomes pardus-connector's store for every certificate-based connector.
- Its validation list becomes pardus-connector's check before any certificate is activated.
- Its `check` / `apply` / `status` / `import-pfx` split becomes the shape of the CLI: a read-only check, and an `apply` that can safely run again.
- Deterministic NetworkManager profile UUIDs keep repeated `apply` runs from creating duplicates.
- Its INI fields become the settings that the AD CS source and the Certificate connector declare (2.3).
- Nothing organization-specific lives in code. Names, fingerprints and paths come only from configuration; the pilot hard-codes some of them for `wifi-pilot`.
- It confirms the point in 1.5: on an SSSD join, machine auth works without the machine password by using an enrolled certificate.

**Pilot machines — Decided (Q28):** fresh installs only. pardus-connector doesn't import the pilot's settings, certificate store or NetworkManager profiles.

**Proposed (not decided):**
- pardus-connector's package declares `Conflicts: pardus-8021x`, so the two can't be installed together. The pilot's renewal timer and pardus-connector would otherwise both manage certificates and profiles.
- `check` warns if the pilot's NetworkManager profiles are still present, because two 802.1X profiles on one interface compete. It suggests removing them, asking yes/no as in Q31.

**Short `dNSHostName` — Decided (Q26):** pardus-connector keeps the repair, since it works. *How* it is done is decided (Q30, below). *When* it runs is decided (Q31, below).
- Why it's needed: the AD CS machine template builds the certificate's DNS name from the computer object's `dNSHostName`. A short value produces a short-name certificate, which can't be used (1.4).
- Why the machine may do it itself: AD lets every computer account change its own `dNSHostName` ("Validated write to DNS host name"), as long as the domain part matches the AD domain or an allowed DNS suffix. That's why the pilot can fix it with the machine keytab and no admin rights.
- Without access to the CA there is no other way. The certificate name comes from AD, so the value in AD has to be fixed. Changing the template needs CA admin rights, and letting the request supply its own name is a known AD CS weakness (ESC1).

**How — Decided (Q79): way 1, `ldapmodify`** with the machine's own ticket (`kinit -k`), as the pilot does it. This replaces Q30, which had chosen way 2, `adcli update --login-ccache=<that cache> --host-fqdn=<fqdn>`.
- **Why not adcli:** it doesn't work on a PC joined under its short name, as Ahenk joins them (found in the test lab, 2026-12-24). adcli 0.9.2 ignores `--host-fqdn` when AD already has a name, unless the keytab has the full name too, and after such a join it has only `host/PC1`. It exits with 0 and changes nothing. `--add-service-principal` doesn't help: AD refuses the full name there while `dNSHostName` is short.
- **The service principal names:** when the DNS name changes, the lab's controller (Samba) also renames the ones that have the old name, so `host/PC1` becomes `host/pc1.example.org`, even if the same request lists both. The keytab has keys only for the short ones, so they are added again afterwards, which AD lets a computer account do itself. Whether Microsoft's AD renames them too isn't known; the code only adds what is missing.
- `ldapmodify` is in `ldap-utils`, which the package already recommends for `ldapsearch`. Neither the machine password nor the keytab changes.

**Prevention — Decided (Q32):** pardus-connector can't prevent a short `dNSHostName`. pardus-connector runs after Ahenk, and Ahenk is what joins the machine to the domain. The fix (Q79) handles it. **Decided (Q33):** no change is proposed to the Ahenk project.

**When — Decided (Q31):** never automatically. When pardus-connector finds a short `dNSHostName`, it reports it and **asks yes/no** before fixing it.

**Proposed (not decided):**
- Where a person can answer (the CLI in a terminal, the TUI, the GUI), pardus-connector asks, defaulting to *no*.
- Where nobody can answer (the daemon's renewal timer, a CLI without a terminal), pardus-connector never fixes it. It logs the problem and suggests `pardus-connector fix dns-hostname` (the Q25 pattern).
- `pardus-connector fix dns-hostname` asks yes/no too.
- The pilot's `repair_short_dns` setting is dropped, since it only existed to allow the automatic fix.
- Keep the pilot's wait-and-re-read for AD replication after the change.

**Proposed (#72's implementation, `pardus_connector.enrollment.dns_name`, `pardus-connector fix dns-hostname`):**
- The command shows the name AD has and the one it must have, then asks yes/no, defaulting to *no*. Without a terminal it changes nothing unless `--yes` is given. If the name is already right, it says so and changes nothing.
- The daemon does the work, for an administrator (`all-profiles`). It asks the domain controller of the first `enrolled-certificate` profile by name; without such a profile it refuses (`NoDomainController`).
- Only a missing or a short `dNSHostName` is changed. A name that is neither the short nor the full name may have been set on purpose, so pardus-connector leaves it to a domain administrator. pardus-connector also refuses when the computer account's name isn't the machine's short name.
- Before the change, `/etc/krb5.keytab` is backed up (1.10), as #72 asks, although nothing writes to it any more. The old name and service principal names go to the journal.
- Afterwards the name is read again at that controller, up to 6 times, 5 seconds apart. Success is reported only when the value is right. Then the service principal names that are missing are added one at a time, so that a refused one doesn't cost the others; those that AD refuses are named in an error (`ServiceNamesNotKept`).
- The `DnsHostNameWrong` message names the command, so the daily run's log suggests it.
- **Decided (Q67), option (a):** the daemon may not write `/etc/krb5.keytab`. With `ldapmodify` it doesn't need to.

### 1.5 LDAP mode
**Decided:** "LDAP" means authenticating against the organization's directory infrastructure: a RADIUS server backed by Active Directory, LDAP and similar.

**Connector name — Decided (Q13):** `DirectoryService`. The client never speaks LDAP, and the mode also covers Active Directory, FreeIPA and other directories, so `LDAP` would mislead whoever writes or reads the code. `ActiveDirectory` is too narrow, and a bare `Directory` is easily confused with a filesystem folder. The front ends label it "Directory service (LDAP / Active Directory)" so users still find it under the name they know.

**Proposed:**
- The client never speaks LDAP itself. It sends EAP to the switch or access point, and the RADIUS server (e.g. FreeRADIUS, Microsoft NPS) checks the credentials against the directory.
- EAP method: PEAP-MSCHAPv2 (the usual choice with Active Directory) or EAP-TTLS/PAP (the RADIUS server does an LDAP bind).
- Identities: a user is `user@realm` or `DOMAIN\user`; a machine is `host/<hostname>.<domain>` (its Active Directory computer account).
- Like Login, it is password-based, so the `DirectoryService` connector can extend `UserPassword` and add the directory specifics: identity format, domain, machine account.
- The RADIUS server's certificate must be validated (CA certificate + server name). Without that, a fake access point can capture the password hashes. Turning validation off must be an explicit, visible choice.
  - A `ca_cert` that holds no certificate is refused when a profile is saved, by `server_save_problems()` in `connectors/server.py`; a stored profile is still applied (#138). Proposed: while the server isn't checked, the file isn't looked at, because NetworkManager doesn't get it then.

**Machine credentials — Decided (Q12):** both sources are supported, chosen per profile *(Claude's reading of the answer)*:
- (a) the Active Directory computer account of a domain-joined device;
- (b) a machine username and password configured in pardus-connector.

**Machine credentials — Proposed:**
- (b) is stored so that only root can read it.
- For (a), the computer account password changes automatically: by default SSSD changes it every 30 days and winbind every 7. pardus-connector reads it from the system when it applies the profile and stores the current value in its root-only NetworkManager profile (Q38). After a password change, the stored copy is out of date until pardus-connector updates the profile. ~~Proposed: every `apply`, including the daily timer, compares the two and updates the profile~~: replaced by Q82, below.
- **When the password changes — Decided (Q82, #108):** the daemon watches `secrets.tdb` and updates the stored password within seconds, without dropping a working connection. It compares the two again when it starts and in the daily run, and after a refusal it reads the password again and retries once, only if it has changed.
- **Proposed (#108's implementation):** the connector `directory-service` (`pardus_connector.connectors.directory`), and `pardus_connector.machine_password`, which reads the computer account's password.
  - *Is Samba's copy current?* On SSSD joins, its Kerberos key (AES) is compared with the keytab's newest key. Dates can't tell: `adcli update --service-name=…` gives the newest key a new date without changing the password. If the comparison isn't possible, the password is used, and the network decides.
  - *Odd characters:* winbind's passwords are 120 random Unicode characters, and about 11% have a control character or a space at an end, which nmcli's editor can't take. Those are stored as bytes, in `802-1x.password-raw`. An entered password with such characters is still refused.
  - *A switch that asks again:* wpa_supplicant keeps the old password until the next connection. If the switch asks a connected PC to log in again and refuses the old password, NetworkManager 1.52 doesn't notice and says "connected". The daemon therefore follows wpa_supplicant's own `EAP` signal, and then connects once with the new password. In the lab, the PC was back after about 10 seconds.
  - Which profiles still have such a retry is kept in `/run/pardus-connector/untried-passwords.json` (names only), so a restarted daemon knows it too.
- PEAP-MSCHAPv2 and EAP-TTLS/PAP need the password itself, not Kerberos keys.
  - Samba's `secrets.tdb` holds the password for winbind joins. It also holds it for SSSD joins when `ad_update_samba_machine_account_password = true` keeps Samba's copy updated.
  - A plain SSSD join keeps only Kerberos keys in `/etc/krb5.keytab`. At most its RC4 key (equal to the NT hash) works, for PEAP only, and many domains have RC4 turned off.

**Join setups — Decided (Q22):** pardus-connector supports both **SSSD** (the main case) and **Samba winbind**.

**Join setups — Proposed:**
- *winbind*: pardus-connector reads the machine password from Samba's `secrets.tdb` using Samba's own Python module (`python3-tdb`, in Debian 13).
- *SSSD*: works only if Samba's copy of the password exists and stays current, which needs two things:
  - the join stores it: `adcli join --add-samba-data`, or `adcli update --add-samba-data` afterwards;
  - `ad_update_samba_machine_account_password = true` in `sssd.conf` keeps it updated when SSSD changes the password.

  pardus-connector checks both. If either is missing, it logs it and raises an error that says what to change (1.9).
- Pardus Domain Joiner, Pardus's own join tool, supports both SSSD and winbind joins. Its source doesn't mention `--add-samba-data` or `ad_update_samba_machine_account_password`, so its SSSD joins most likely lack Samba's copy of the password.
- The machines pardus-connector targets are joined with **Ahenk** (the Lider Ahenk agent), not Pardus Domain Joiner. Ahenk joins with `realm join` (SSSD + adcli) and writes `sssd.conf` from its own template, which doesn't set `ad_update_samba_machine_account_password`. Re-registering through Ahenk rewrites `sssd.conf`, so a fix made there can be undone later.

**Missing Samba password copy — Decided (Q25):** not a blocker:
- Certificate-based machine auth needs only the keytab; the existing code works this way (1.4).
- When the computer-account *password* option meets a join without Samba's copy, pardus-connector **reports it** (log + error, 1.9) and **suggests a fix subcommand**, every time it finds the problem.
- The subcommand fixes it: it sets `ad_update_samba_machine_account_password = true` in the domain's section of `sssd.conf` and runs `adcli update --domain=… --domain-controller=… --computer-password-lifetime=0 --add-samba-data`. It backs up `sssd.conf`, `smb.conf`, `secrets.tdb` and the keytab first (1.10).
  - *Seen in the lab (adcli 0.9.2, Samba 4.22, SSSD 2.10.1), for #108 and #109:*
    - According to adcli's manual, `--add-samba-data` writes nothing while the password is 30 days old or younger. `--computer-password-lifetime=0` forces a new password in AD.
    - With `--login-ccache=…` and the machine's own ticket, the password may not be changed ("Access denied"). Without it, adcli logs in from the keytab, and that works.
    - Without `--domain-controller`, adcli may choose a controller that is down, and then waits minutes for it.
    - It exits with 0 even when Samba's `net` could not store the password.
    - `net` stores it only if `smb.conf` makes the PC a member of the domain: `workgroup`, `realm`, `security = ads`, and a `server role` that isn't `standalone server`, which is Debian's default. With `workgroup` alone it fails.
    - `net` only updates an entry that `secrets.tdb` already has. After a plain `realm join` there is none.
    - adcli writes Samba's copy before the keytab.
    - `sssctl config-check` already fails on the `sssd.conf` that such a join leaves (`config_file_version`).
    - With the option set, SSSD's own password change updates Samba's copy (tried with the clocks 40 days ahead).
  - **Decided (Q83):** if `workgroup` in `smb.conf` is wrong, the subcommand corrects it too, and shows that before asking. `smb.conf` is then backed up as well.
  - **Decided (Q84):** the daemon can't write these files and stays restricted. It starts a separate one-time systemd service that may.
  - **Proposed (#109's implementation, `pardus_connector.samba_password`):**
    - *`smb.conf`:* besides `workgroup` (Q83), the command also corrects `realm`, `security` and `server role`, because `net` needs all four. Each is shown before asking. **Decided (Q85):** that is wanted, also on a PC that shares folders itself, where Samba then acts as a member of the domain. If Samba is a domain controller there, nothing is changed.
    - *The password* is only changed if Samba has no current copy. If only a setting is wrong, only that is corrected.
    - *The controller:* the first one in DNS that answers on the ports for Kerberos, LDAP and password changes, and isn't read-only.
    - *Rehearsal:* before the password changes, `net` writes a random one into a temporary copy of `secrets.tdb`. If it can't, nothing has happened yet.
    - *Starter entry:* it is dated 1970, so that it counts as outdated if `net` fails to replace it.
    - *`sssctl`:* only issues that the change adds count.
    - *Going back:* until adcli runs, and if the keytab is unchanged and still works afterwards, every file is put back. Otherwise nothing is.
    - *Afterwards,* the machine logs in with the keytab at the same controller, and `net ads testjoin` logs in with Samba's copy.
    - *The service* `pardus-connector-samba-password.service` leaves its answer in `/run/pardus-connector`. Other changes to profiles wait meanwhile.
    - `adcli`, `samba-common-bin` and `sssd-tools` are suggested by the package, not recommended: a PC joined with `realm join` has them.

**Proposed:** this becomes the general pattern for known, fixable problems:
1. `check` (and every `apply`) detects the problem.
2. The error names the exact command that fixes it.
3. A root-only `pardus-connector fix <problem>` subcommand does the fix and verifies it.
4. Where a person is present, pardus-connector may offer to run the fix right away, asking yes/no first, as decided for the `dNSHostName` fix (Q31).

Q26's default (an explicit admin command for the AD `dNSHostName` repair) fits the same pattern.
- No RC4-key fallback, since many domains are turning RC4 off. On a plain SSSD join, machine auth should use an enrolled machine certificate instead (1.6): pardus-connector's own AD CS RPC client (Q23) gets it with the machine's Kerberos keytab, so no password is needed.

### 1.6 Single sign-on mode
**Decided:** SSO means pardus-connector gets the network credentials without the user typing them. There are two kinds:
1. **Domain login**: a domain user logs in through Kerberos/SSSD, and that login is used for 802.1X.
2. **Enrolled certificate**: a certificate obtained automatically from Active Directory Certificate Services (AD CS), or through SCEP or EST.

SCEP and EST are standard ways to request a certificate, mostly from CAs other than AD CS. With AD CS nobody types a password for it: the PC asks with its computer account, or a domain user with the ticket from their login (#116). A SCEP or EST server usually wants a password with a PC's first request, and an administrator types that one when they create the profile.

**Proposed:**
- *Domain login* is user-only, because a machine has no login. Machine SSO is the enrolled-certificate kind.
- *Domain login*: no common EAP method accepts a Kerberos ticket, so the ticket can't be handed to the supplicant directly. There are two ways around that. **Decided (Q14):** pardus-connector supports both, plus an automatic choice between them:
  - **password**: a PAM hook passes the login password to the pardus-connector daemon, which uses it for PEAP-MSCHAPv2 or EAP-TTLS, as in LDAP mode. It is stored in pardus-connector's root-only NetworkManager profile while the user is logged in (Q38), and removed at logout (Q86).
  - **certificate**: the Kerberos login is used to enroll a user certificate from AD CS, and then EAP-TLS is used. No password is handled.
  - **auto**: the certificate way where AD CS is available, the password way otherwise.
- *Domain login*, further proposals:
  - Each profile has a setting `password` / `certificate` / `auto`, defaulting to `auto`. `auto` uses the certificate way when the profile has an AD CS enrollment source and enrollment succeeds, and falls back to the password way otherwise.
  - The PAM hook (e.g. `pam_exec` with `expose_authtok`) hands the password only to the daemon, over its local API. The daemon accepts it only from root and never logs it. The only place it is written is that root-only profile (Q38).
  - Tools for enrolling *machine* certificates from AD CS are well established. Enrolling a *user* certificate with the user's own Kerberos ticket is less common, but it works: pardus-connector's own RPC client (Q23) uses the user's ticket just as it uses the machine's (#116, tried in the lab on 2026-12-25). The other option, `certmonger-session`, doesn't fit (1.8).
- *Domain login*, the password way (#113), as the user approved with the draft:
  - **Decided (Q86):** the password is deleted from the NetworkManager profile at logout, and also when the daemon starts and that user isn't logged in, such as after a power cut.
  - **Decided (Q87):** a full name is sent to the network as PAM gives it. If PAM gives only `alice`, it is `alice@<domain>`, with the PC's domain unless the profile names another.
  - **Decided (Q88):** while an any-user connection holds someone's password, only that person may use it, until they log out. Otherwise another user of the PC could be on the network as them.
  - **Decided (Q89):** only the login screen and its unlock (GDM, LightDM) pass on a password, not `sudo`, `su`, SSH or polkit.
  - **Decided (Q90):** installing the package turns the PAM hook on. Without a `domain-login` profile it does nothing, and it never blocks or refuses a login.
  - **Decided (Q91, 2026-12-25):** no fingerprint support for now, so the hook stays on `pam_exec`. That leaves a known limit on a PC that takes a fingerprint at the same login as the password (`libpam-fprintd` in `common-auth`; GDM's own fingerprint login is separate): a fingerprint gives no password, so `pam_exec` asks a domain user for one ("Password:"). Enter goes on without it, and pardus-connector then gets none. `pam-auth-update` turns the hook off where that isn't wanted.
- **Proposed (#113's implementation)** *(Claude's choices)*:
  - The connector is `domain-login` (`DomainLoginSSO`), a subclass of `DirectoryService` with its method and server settings, plus `domain` for Q87. It sets `from_login`: `build()` gives nothing, so the profile has no connection, and `build_from_login()` is called when somebody logs in. A connector from another package can do the same since #122 (1.3).
  - The hook, `pardus_connector.login_hook`, calls the D-Bus method `LogIn`, which only root may call. It waits 3 seconds at most, and ends itself after 5. It looks for a profile that uses the login before it reads the password.
  - The daemon keeps the password in memory for at most 2 minutes, until the person's session is at the screen (about 9 seconds in the lab). Only then is it written to NetworkManager. It is dropped for an account in `/etc/passwd`, or without such a profile.
  - `connection.permissions` limits the connection to the account that logged in (Q88), also where a profile is for any user. The switcher uses such a connection for that person only. If somebody else logs in meanwhile, their login replaces it, and the first person is on the machine's connection until they unlock the screen again.
  - No backup is made of a connection with a login's password: `/var/backups` would keep it after the logout, against Q86. When such a profile gets another connector, the connection is deleted first, so the password is used for nothing else.
  - The same password again changes nothing, so a refused one isn't repeated at each unlock, which could lock the account. A new password doesn't interrupt a connection that works.
  - The PAM profile's guards skip other services and local accounts before `pam_exec` runs, because `pam_exec` with `expose_authtok` asks for a password itself when there is none. They jump only on success, as PAM's own profiles do.
  - Its priority is 160: after winbind's (192) and before SSSD's (128). SSSD ends a password change with `sufficient`, so the hook must come before it to get the new password. `libpam-sss` depends on `libpam-pwquality`, which has asked for it by then. On a winbind PC nothing may have asked yet, so there the hook is skipped, and a password changed at the login screen is used from the next unlock on.
  - Removing the package takes the hook out of PAM first, and deletes connections with a login's password, as no daemon is left to do it at logout.
- **How PAM, GDM and SSSD behave** (lab, Pardus 25.2, GDM 48, SSSD 2.10.1, 2026-12-24): `pam_exec` runs only after a right password, as root, at login and at unlock, also while the domain can't be reached. `PAM_USER` is what was typed, such as `ayse@lab.test` or `LAB\ayse`. An expired password is sent first as the old one, then as the new one, and only then does the session start.
- *Domain login*, the certificate way (#116):
  - **Decided (Q92):** a small program in the user's session, running as that user, asks the CA with the user's ticket. So the daemon never gets the ticket.
  - **Decided (Q93):** a user's certificate and key stay on the PC after the logout, readable only by root. They are used only while that person is logged in.
  - **Decided (Q103):** they are deleted once the certificate has expired and its person isn't logged in. The person gets a new one at their next login. Built with #130.
- **As drafted in #116**, which the user said to start *(Claude's reading of the answer)*:
  - The setting is `credentials`: `auto` (the default), `password` or `certificate`. The settings of the CA are those of `enrolled-certificate`. Without a CA, `auto` is the password way, so profiles from before #116 don't change.
  - `auto` uses the certificate if there is one to use, and otherwise the password, also while the CA is still being asked. If the network refuses the certificate, the machine's connection comes back (Q56), and the password isn't tried.
  - With `certificate`, no password is kept. Until there is a certificate, the machine's connection stays in use.
  - The daemon makes the key and never hands it out (Q59). Only the certificate request goes to the program that asks the CA, and only the CA's answer comes back.
  - The certificate must have the user principal name (UPN) that AD has for the account, such as `alice@example.org`. That is also the name for the network. For an account without one, nothing is requested.
  - A certificate is renewed once `renew_at` is reached: at a login, and once a day while its person is logged in. If the network refuses the new one, the one before is put back (#73).
  - Where NetworkManager checks file access (#83), `certificate` is refused with #83's message, and `auto` uses the password.
  - `pardus-connector certificate` and `pardus-connector check` show users their own certificate, and administrators everybody's.
- **Proposed (#116's implementation)** *(Claude's choices)*:
  - **Starting the program:** the daemon (`pardus_connector.daemon.user_certificates`) knows when there is something to ask. It then changes the file `/run/pardus-connector-users/<user ID>`, which holds nothing. The person's own systemd watches that file (`pardus-connector-user.path`, turned on for every user) and starts the program (`pardus-connector-user.service`, `pardus_connector.user_enrollment`), which ends when it is done. So nothing of pardus-connector keeps running in a session, and the daemon runs nothing as a user. The desktop's autostart isn't enough, because it runs only at the login.
  - **What the two say to each other:** the D-Bus methods `ListCertificateTasks`, `BeginCertificateRequest` and `EndCertificateRequest`. The daemon knows from the bus who calls, has something to ask only for somebody who is logged in at the PC, and checks the certificate itself. The tickets for the CA and the domain controller are in a file of the program's own, which systemd deletes when it ends. The ticket must be that person's own, not one of a `kinit` for somebody else.
  - **When the CA is asked:** once the connections are right, and never while one is being changed, because that could cut off the CA's answer. If the CA couldn't be asked, the program is started again after 3, 10, 30, 120 and 600 seconds, and then every half hour. Once the CA has answered, whatever it said, it isn't asked again before the next login, the next unlock or the daily run.
  - **An unclear end**, such as a cable pulled out between the request and the answer, is handled as the machine's (#62): no other certificate is requested until an administrator has looked at the CA and used `pardus-connector certificate clear --user <user>`. After a certificate that failed pardus-connector's checks, it takes a `pardus-connector certificate renew`.
  - **At the logout** the program ends at once, except between the request and the answer. Then it has 20 seconds after logind's own 10, because the person's next login waits for it.
  - **Stores:** each combination of CA, template and person has its own, next to the machine's (#63), with the person's name in the file `person`. What #73 notes about refusals is the same for both (`pardus_connector.enrollment.requested`).
  - **A connection that works isn't interrupted** for a new certificate. The next connection uses it.
  - **Administrators** are `root` and the members of the group `sudo` here. Somebody whom only a polkit rule makes an administrator sees their own certificates alone.
  - `pardus-connector certificate renew` also has users' certificates renewed, but not before the person is at the screen, because it takes their ticket.
  - Removing the package deletes the connection of whoever is logged in, as with a password. Purging it deletes the certificates and keys. They never get to `/var/backups/pardus-connector`.
  - **Known limits:**
    - The users must be in the domain of the controller that the profile names.
    - After an account got another UPN in AD, an administrator has to use `pardus-connector certificate renew`.
    - A person who never logs out keeps the old certificate in use until it expires. Then the network refuses it, and the new one is used after a short interruption.
    - Users who are logged in while the package is installed get a certificate from their next login on.
    - On a winbind PC, the separator between domain and user must be `\`, winbind's own default.
    - A store without any certificate stays, such as that of somebody whose request the CA refused. It holds no key, only what happened.
- **Proposed (#130's implementation)** *(Claude's choices)*:
  - The daily run (`renew --due`) deletes, before it has anything renewed. `pardus-connector certificate renew` by hand doesn't.
  - A person's whole store goes at once, when none of its certificates is valid any more. The current one alone doesn't count, because a network may have refused it, and the one before is in use.
  - It stays while they are logged in anywhere on the PC (also behind another session, or over SSH), while a request is open, and after a certificate that failed a check, until an administrator uses `pardus-connector certificate renew`.
  - The stores are found by their files, not by the profiles. So those that no profile uses any more go too.
  - Whether the clock is set from the network is what systemd's `timedatectl` says, whichever program sets it. Where nothing does, such as behind a firewall without a time server, nothing is deleted, and the log says so.
  - No connection is changed and no request is begun meanwhile, so a login at the same moment is safe. The store is first moved aside in one step. After a power cut it is there as a whole, or the next run deletes the rest.
- **How the ticket of a domain login behaves** (lab, Pardus 25.2, SSSD 2.10.1 and winbind, 2026-12-25):
  - It is in `/tmp/krb5cc_<user ID>_<random>` with SSSD, and in `/tmp/krb5cc_<user ID>` with winbind. `KRB5CCNAME` names the file, also for the programs that the person's systemd starts, with GDM and with Xfce and LightDM. With LightDM, a script of the package `dbus-x11` hands it on, which Pardus's desktops depend on.
  - Unlocking the screen renews it, and it stays after the logout.
  - It has the name of the account, also where the UPN is another one, such as `mehmet` with `mehmet.demir@lab.test`. So the UPN has to be read from AD, which the ticket allows.
  - After a login without the domain there is no usable ticket. With SSSD one comes 1 to 2 seconds after the domain is back, with winbind only at the next unlock.
- *Enrolled certificate*: works for machine and user, then EAP-TLS, as in Certificate mode. Certificates must be renewed before they expire. AD CS can be reached two ways: over RPC (MS-ICPR), which every AD CS offers and which the existing code uses (1.4), or through the optional CEP/CES web services, which is all `cepces` speaks.
- **As approved in #61, #62 and #63**, by accepting the drafted defaults *(Claude's reading of the answer)*:
  - ~~renewal starts 30 days before expiry, adjustable, or when a third of a short lifetime is left~~: replaced by #75, below;
  - for the first request, the PC must already reach the domain and the CA; pardus-connector reports it if it can't;
  - with an expired certificate on a blocked 802.1X port, pardus-connector says so and keeps trying daily;
  - machine certificates only for now; user certificates get their own issue.
- **When to renew — Decided (2026-12-22, #75):** once a set share of the certificate's lifetime has passed, by default 90%, adjustable.
- **Proposed (#75's implementation):**
  - the setting is `renew_at`, in percent: more than 0 and less than 100, decimals allowed (such as `0.5`); renewal is due once `start + renew_at% × (end − start)` has passed;
  - profiles that share a certificate renew it at the smallest `renew_at` among them;
  - a profile that still has `renew_days` is refused with a message that names `renew_at`; there is no migration.
- **Proposed (#61's implementation):** the certificate store, `pardus_connector.certificate_store`, in `/var/lib/pardus-connector/certificates/`:
  - The key is stored before the request is sent, in the request's own directory. `begin()` writes the `pending` marker, `finish()` checks the CA's certificate and switches, and `cancel()` ends a request without a certificate and deletes its key.
  - The certificate must be signed directly by one of the CAs in the issuing CA's file, and that CA must be valid today. Revocation isn't checked.
  - If pardus-connector stops after the certificate arrived, it goes on with the stored one. The request stays pending if the CA's answer isn't a certificate, or if the issuing CA's file can't be read.
  - Certificates that failed a check go to `rejected/`. No certificate is ever deleted, and `previous` points to the one used before.
- **Proposed (#62's implementation):** the enrollment sources, `pardus_connector.enrollment`, with AD CS as the first:
  - `EnrollmentSource.enroll()` holds the steps that every source shares; a source only says how to log in, request and fetch.
  - The settings are the domain controller, the CA's host and name, the template, the issuing CA's file and the key size (2048 to 8192 bits). The computer account and the domain come from the machine's keytab, and the full name from the host name and that domain.
  - The tools are `klist`, `kinit`, `kvno` and `ldapsearch`. `kvno` gets the ticket for the CA, because Samba's Kerberos server refuses the way impacket asks for one.
  - Only a request that surely never left the machine, or that the CA refused, is ended. These count as a refusal: the CA's own "denied" or error code for the request, and, for a call that failed, "access denied", "invalid argument" (a wrong CA name) and the errors of the certificate services (`0x8009xxxx`). Everything else is unclear.
  - A request that waits for approval is asked about again by the next `enroll()`, at the same CA only. Asking may fail without harm.
  - The request holds only the machine's name as its subject, and no other names: the template takes those from AD.
  - The conversation with the CA may take 100 seconds, as in the pilot, and each tool 25.
- **Proposed (#63's implementation):** the connector `enrolled-certificate` (`pardus_connector.connectors.enrolled`) and the renewal (`pardus_connector.enrollment.machine`, `Service.renew()`):
  - Profiles share a certificate when their CA's host, CA's name and template are the same. Each such combination has its own store, `/var/lib/pardus-connector/certificates/<id>/`, so asking another CA never touches the certificate in use. Where the other settings differ, renewal uses those of the first profile by name, and the smallest `renew_at` (#75).
  - Applying a profile requests a certificate only if there is none or it has expired. A new profile whose request fails stays stored, and the daily run goes on with it.
  - The identity is `host/<full name>` unless the profile says otherwise.
  - The daily run (`system/pardus-connector-renew.timer`, with a random delay of up to an hour) calls `pardus-connector certificate renew --due`. It renews what is due and then applies every profile that uses such a certificate, so a profile that missed a new certificate gets it the next day. Other changes don't wait while the CA is asked.
  - If a network refuses the new certificate, that profile goes back to the old one (Q39). The next daily run tries the same new certificate again and requests no other. Each try takes the network down until the old one is back.
  - After a certificate that failed pardus-connector's own checks, the daily run requests no other until an administrator runs `pardus-connector certificate renew`. Otherwise the CA would issue an unusable certificate every day.
  - Renewal is overdue two days after it was due, or at the end if that comes first. `pardus-connector check` warns then, without failing.
  - Everyone may see `pardus-connector certificate`. Renewing and clearing a request take an administrator.
  - ~~Known limit: a profile that isn't in use when the new certificate comes gets it untested, so the old one isn't put back if the network refuses it later~~: solved by #73, below.
- **Proposed (#73's implementation):** a later refusal of a new certificate (`Service.settle()`, `pardus_connector.enrollment.machine`):
  - `renewal.json` also notes which profiles got the current certificate without a login (`untested`), and the certificate each profile last logged in with (`worked`). Both survive restarts of the daemon and the PC. A profile without that note, such as one from before #73, goes back to the certificate before the current one.
  - A profile is untested when, after it is applied, it isn't connected. The first time it is seen connected, that ends.
  - Each time the daemon looks at the networks (on every NetworkManager event, so also for logins NetworkManager starts by itself), it looks at the untested profiles. A refused login puts the profile back on the last certificate it logged in with, if that one is still valid, connects with it if it should be in use, and logs why. It then counts as refused, as during the renewal: `pardus-connector certificate` and `pardus-connector check` show it, and the next daily run tries the new one again.
  - Only a refusal of this machine counts: not a network that doesn't answer, and not this machine refusing the server's certificate. The reason is read from wpa_supplicant's messages after NetworkManager's signal, so the daemon is woken again once it is known.
  - **Decided (Q80):** a login that ended without a success after this machine had accepted the server's certificate counts as refused, for every kind of profile *(Claude's reading)*. A RADIUS policy refuses a certificate only after the TLS handshake, and wpa_supplicant 2.10 drops that refusal without a message. A RADIUS server that stops answering at that very moment looks the same, and counts too. This is only judged once the login is over, from its own messages, so a user's login isn't cut short by it.
  - A refusal also counts while NetworkManager is already trying the profile again, which it may do at once and for ever, such as after a user logged out.
  - No loops: if there is no valid certificate to go back to, or the old one is refused too, pardus-connector logs it and stops following the profile. With the old one refused too, the backend goes back to the new one (Q39), and it stays there.
  - `pardus-connector certificate` lists the profiles that haven't logged in with the current certificate yet.
- SSO adds no new EAP method, only a new way to get credentials. So the SSO connectors reuse existing ones and add the step that obtains the credential:
  - `DomainLoginSSO` extends `DirectoryService`
  - `EnrolledCertificateSSO` extends `Certificate`, with pluggable enrollment sources: AD CS, SCEP, EST
  - **Decided (Q97):** EST (#120) and SCEP (#121) are connectors of their own, next to `enrolled-certificate`, so that a form has only the settings that count.
  - **Decided (Q98):** the password for such a server stays on the PC, readable only by root, so that the PC can get a new certificate by itself even after the old one has expired. Where it is kept is in 2.6. That has two limits (found 2026-12-25): with an expired certificate the PC must reach the server without 802.1X, such as over another network, and the server must take the same password again. The SCEP service of AD CS (NDES) by default takes one for a single request, within 60 minutes; its setting `UseSinglePassword` changes that.
  - **Proposed (#120's implementation, Claude's choices), EST:**
    - *The connector* is `est-certificate`, for the machine only. What it has in common with `enrolled-certificate` is in the base class `RequestedCertificate`. A person gives the server, its CA, the issuing CA, a user name and a password; and, only if needed, the label (an extra part of the server's address), the machine's name, the identity, the key size and the time of renewal.
    - *The machine's name* is the full host name. If the PC has only a short one, the domain comes from its computer account's key, and without a domain the short name is used. `dns_name` takes the place of all that. The request has it as the subject's common name and as a DNS name.
    - *Renewing* is logged in with the certificate in use, and needs no password unless the server asks for one as well, as Debian's `estserver` does by default. After the certificate has expired, or when the machine has another name, a first certificate is requested with the password. The key is new each time.
    - *The password* goes only to a server whose certificate leads to `est_ca` and has the server's name, only after the server asked for it, and once. A refused one is marked and never sent again until somebody enters one, so that the daily run doesn't lock an account. Digest (SHA-256, then MD5) comes before Basic. No proxy is used and no redirection followed.
    - *A request that waits for approval* has no number with EST. The stored request is sent again each day, which is what EST wants (RFC 7030, 4.2.3), and the CA issues one certificate. Any other request whose result isn't known is never sent again: `estserver` issues a second certificate for it (tried 2026-12-26).
    - *The PC's clock* may be up to a day behind when a new certificate is checked, for every CA. `estserver` issues certificates that are valid from that very second. In the lab a PC whose clock was a second or so behind refused a good one, and then asked for no other until an administrator renewed it. The network's server checks the dates anyway.
    - *After the PC gets another name*, its certificate has the old one until the next renewal, or until `pardus-connector certificate renew`. With AD CS it is the same.
    - *Not supported:* the server's list of attributes that a request should have (`/csrattrs`), and the link between the request and the TLS connection (`tls-unique`), which TLS 1.3 doesn't have. A server that insists on one of them should refuse the request, and its text is shown then (not tried).
  - **Proposed (#121's implementation, Claude's choices), SCEP:**
    - *The connector* is `scep-certificate`, for the machine only. A person gives the server's web address and the issuing CA, mostly a password (challenge password), and, only if needed, the server's own certificate, the machine's name, the identity, the key size and the time of renewal. The names, and what a renewal asks for, are as with EST; both share `NamedSource`.
    - *Whom a request is encrypted for* decides who can read the password, as SCEP mostly runs over plain HTTP. #121 wanted every certificate accepted that leads to the issuing CA. That isn't enough: each PC has one, and somebody between the PC and the server could send theirs. So it must be the issuing CA's own certificate, or one from this CA that is marked for handling requests ("Certificate Request Agent", as NDES's are, or `cmcRA`), or the one that an administrator gave (`scep_cert`). Otherwise nothing is sent. If the server sends certificates of its own, the CA's isn't used, as the server couldn't read it.
    - *Renewing* is signed with the certificate in use, without the password (RFC 8894, 2.4). If the server refuses that, as Debian's `scepserver` does, the password goes along the second time. If it says that it doesn't renew, a first certificate is requested. This can't give two certificates: the server refused the first request.
    - *A refusal* doesn't say whether the password was wrong: SCEP has one answer for everything. The error names both, and the password isn't marked as refused. There is no account that could be locked, as SCEP knows no user names.
    - *A password that works once*, NDES's default: renewing goes on without it, but after the certificate has expired, somebody has to enter a new one.
    - *A request that waits for approval* is sent again each day with the same key, which gives it the same number. The standard recommends that over asking for the old one (RFC 8894, 5.2). Any other request whose result isn't known is never sent again.
    - *AES* is used, or 3DES if the server says that it has no AES. A server that has nothing better than SHA-1 isn't supported.
    - *An `https` address* works if the PC itself trusts the server's certificate. There is no setting for its CA, because `pki` has none, and the password doesn't depend on it.
    - *Not supported:* an identifier for one of several CAs behind the same address, which `pki` can't send, and a password with both kinds of quotes in it, which its options file can't hold.
    - *Not tried:* NDES itself, only a stand-in. That NDES's certificates are marked as said above is from Microsoft's documentation.
- **Settings from the domain:** before #124, an administrator typed the CA, the template and the domain controller, and brought the certificates as files. Three issues change that:
  - **From AD (#124):** AD CS lists its CAs in AD, with their host, name, certificate and templates. The machine's ticket and `ldapsearch` are enough to read them (tried with Samba's AD in the lab). Built for `enrolled-certificate`; a user's certificate (`domain-login`) still needs its settings typed in or among the defaults.
    - **Decided (Q101):** pardus-connector looks them up once, when an administrator creates or changes a profile. They see what was found, and it is stored in the profile. If the organization moves its CA, somebody has to change the profile.
    - Proposed: a default in pardus-connector's settings file (2.6) comes before what AD says, and AD fills in what the file leaves out.
    - **Proposed (#124's implementation, Claude's choices):**
      - The controllers come from DNS. The first one that answers is asked, whichever site it is in, or only the one that was given. It says itself where the forest's configuration is, so a PC in a child domain finds the CAs too.
      - Everything is read over a connection that Kerberos signs and encrypts, or not at all. So the issuing CA's certificate can be taken from there. It is shown with its subject, end date and SHA-256 fingerprint. Of several, all that are valid today are stored.
      - A template fits if it is for computers, allows client authentication, takes the DNS name from AD and needs nobody else's signature. Whether this PC may use it shows only when the CA is asked, and the texts say so. A template's larger minimum key size isn't taken over.
      - With one CA and one template that fit, they are proposed. With more, nothing is chosen, and the person gives the option. A CA without a fitting template doesn't count. What was given, or is a default, always wins and narrows the choice.
      - AD doesn't tell "there is no CA" from "this PC may not see it", so the text names both. No controller that answers, and a controller that can't be read, are told apart from that.
      - Only `kinit` and `ldapsearch` run as processes of their own, each with a time limit, instead of the whole lookup as #124 says. After 60 seconds no other controller is tried.
      - The machine's keytab is needed, as for the certificate itself. A PC that joined with winbind and has no keytab can't look anything up, nor request a certificate.
    - **Tried in a copy of the lab (2026-12-25)**, with entries like those of AD CS added to Samba's AD: on an SSSD join and a winbind join, `create` with only the RADIUS server's name and CA made a profile that got its certificate and logged in. With two CAs, and with two templates, nothing was chosen. A profile from before read the same and still connected. Not tried: a real AD CS, and a forest with a child domain.
  - **From Group Policy (#125 reads the policies, #129 makes the profiles):** the wired and wireless policies have the EAP method, the trusted roots, the server name and the Wi-Fi's name. The auto-enrollment policy only tells a PC to request a certificate by itself; the request still goes to the CA, as today.
    - **Decided (Q102):** pardus-connector does with the policies what Windows does: it creates and updates the profiles by itself, and nobody has to do anything on the PC. So a mistake in a policy, or in reading it, reaches every PC.
    - What Windows does, by Microsoft's documentation (looked up 2026-12-25): it reads the policies again about every 90 minutes, plus up to 30. Wi-Fi profiles from a policy are read-only and always come before the PC's and the users' own. Not found there: the same for cable, and what becomes of a profile once its policy is gone.
    - Proposed, following from that: a profile from a policy can't be changed or deleted on the PC, and it replaces one that was made by hand for the same network, which is backed up. A policy names no person, so it gives machine and any-user profiles (Q69 stays as it is).
    - Proposed, unlike Windows: if the network refuses what a new policy says, the profile that worked before comes back, as with a new certificate (#73).
    - Proposed: nobody is there to pick a CA or a template, so for these profiles they are looked up whenever the policies are read. If more than one fits and the settings file names none, pardus-connector doesn't guess: it requests nothing and says so.
    - **Decided (Q105):** this is on from the start, as on Windows, on every PC in a domain. So an update of the package can replace a profile that somebody made by hand, as soon as the domain has a policy for the same network.
    - Proposed: the settings file can turn it off for a PC.
  - **Which PCs may use 802.1X — the user's point (2026-12-25):** not every PC is authorized. A domain group, an OU or a GPO could say which ones are, or all of them are.
    - A Windows domain already says so in three places. The **policy**: it is linked to the whole domain or to an OU, and can be limited to a group, so a PC that isn't meant gets no 802.1X settings. The **CA**: the template's permissions say who may request a certificate. The **RADIUS server**: it can let in only the members of a group. Only that last one is a protection, because whoever has root on a PC can change everything on it.
    - **Decided (Q106):** pardus-connector knows it from Group Policy alone, as Windows does. A PC with a policy gets its profiles, and one without gets none. Somebody can still make a profile by hand, and then the CA and the network decide.
    - Proposed: a PC that loses its policy is treated as on Windows. If the CA or the network refuses the PC, the message says that it may not be authorized.
    - **Found (2026-12-25, Samba's source, 4.21.3 and 4.22; not tried):** Samba's `get_gpo_list` respects domains, OUs, enforced links and blocked inheritance, but not a policy's limit to a group. It never looks at the right "Apply Group Policy", only at the right to read, and it gives a PC the rights of the system itself. So a policy for one group would seem to be for every PC in its OU. pardus-connector has to check that right itself (#125).
    - **Tried for #125 (2026-12-25, lab, Samba's AD, SSSD join):** the PC reads the policies with its own ticket and plain `ldapsearch`, as #124 does, in 0.3 seconds. The policies were made by hand, with the text of Microsoft's example ([MS-GPWL 4.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpwl/28c5b916-3ee0-480c-a5eb-0f8570b36861)); none was made by Windows.
      - The PC's groups, nested ones too, come from the attribute `tokenGroups`. With them and the policy's permissions, all cases came out right: a member, a member through another group, not a member, a denial, an enforced policy, blocked inheritance, and a WMI filter that is there.
      - Samba's `get_gpo_list` couldn't log in on this join in three tries, since Samba isn't set up there. So Proposed: pardus-connector works out the list itself, and `python3-samba` isn't needed.
      - A policy's files, such as `Registry.pol`, can be read from the controller's share with the same ticket and `python3-impacket`.
      - By Microsoft's specification, only the one policy with the highest precedence counts, for cable and for Wi-Fi each. They aren't merged. A policy that is switched off or empty doesn't count.
      - **Answered (2026-12-25), which policy wins if several are linked to the same OU:** the last one in `gPLink`, as in Samba's code ([Microsoft, Group Policy scope](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-scope)). Claude had noted before that only a Windows PC could tell, because the text of MS-GPOL 3.2.5.1.5 reads the other way.
    - **Proposed (#125's implementation, Claude's choices):**
      - `pardus-connector policy` shows it, for administrators only. It reads, and changes nothing. The package is `group_policy/`.
      - *Which policies count:* the PC's OUs, its domain and its site, with enforced links, blocked inheritance and the right "Apply Group Policy". A denial wins if it comes first in the policy's permissions, as Windows orders them. Permissions that can't be understood count as "not meant for this PC". If a place can't be read, there is an error, because a policy could be missing.
      - The strongest policy counts alone, also if it is damaged or can't be used: a weaker one doesn't step in, as on Windows.
      - A policy with a WMI filter is shown with "may not be meant for this PC". pardus-connector can't check the filter.
      - The PC's site comes from the domain controller's answer to the question that Windows PCs ask too. If it isn't told, that is said, and the policies of the site are missing.
      - Policies of another domain, which can be linked too, are named but not read.
      - *Safety:* the permissions and the XML are read in the service itself, with limits on size, number and depth, and without document types. The issue's text wanted a process of its own for all of it. Only the share has one, since impacket reads it. Without `python3-impacket`, only the files are missing.
      - *Profiles:* EAP-TLS gives `enrolled-certificate` for the PC and `domain-login` with a certificate for users. PEAP with MSCHAPv2 gives `directory-service` with the computer account and `domain-login` with the password. The CA and the template come from the settings file or from #124's lookup; for users, only templates for people count.
      - *Named as not usable:* other EAP methods, smart cards, guest logins, hidden and ad hoc networks, Wi-Fi security other than WPA and WPA2, server names that are patterns, and the old form for Windows XP. Also a policy that switches off the check of the RADIUS server, or names no server or no CA. Other settings that pardus-connector doesn't use, such as timers, are listed.
      - A trusted CA is only a SHA-1 fingerprint in the policy. Its certificate is looked for in the policies, then in AD, then among this PC's own.
      - Several server names are joined with `;`. That NetworkManager takes such a list isn't tried with a login yet; #129 needs it.
      - Not handled: a setting that an administrator locked on the PC and that differs from the policy (#129).
    - **Tried in the lab (2026-12-25)**, on an SSSD join, with policies made by hand after Microsoft's specification: in 0.75 seconds the right policy for cable and Wi-Fi, with CA, template and profiles. When the winning policy was taken away again and again, the right one followed each time, down to one for the site.
    - **Not tried:** policies made by Windows, a winbind join, and a forest with a child domain. #125 stays open until it was tried with real policies.

### 1.7 Network types
**Decided:** both **wired** and **wireless**.

**Scope — Decided (Q17):** pardus-connector is **not a network manager**; it only handles **802.1X**. Open and WPA-Personal Wi-Fi, and every other network setting, stay with NetworkManager. "No authentication" means pardus-connector removes its own 802.1X settings and leaves the connection to NetworkManager.

**Proposed:**
- *Wired*: 802.1X settings on an Ethernet connection (plain `wpa_supplicant` uses its wired driver). A profile binds to an interface. When authentication fails or times out, a switch may block the port or move it to a guest VLAN / MAC-based bypass (MAB). pardus-connector doesn't fall back to an unauthenticated link; see 1.9.
- *Wireless*: WPA2-Enterprise and WPA3-Enterprise. A profile binds to an SSID. The supplicant handles roaming between access points.
- A device can use both at once (e.g. a docked laptop). Each interface gets its own profile, and machine/user switching applies to all of them.
- Profiles that pardus-connector creates use automatic IP settings (DHCP/SLAAC), as the pilot does. Anything else (static IP, routes, bonding) is configured in NetworkManager, not in pardus-connector.

### 1.8 Reuse existing tools
**Decided (Q15):** don't reinvent the wheel. If a service or package already does a job, pardus-connector uses it instead of building its own.

**Decided (Q23): where dependencies come from,** in this order:
1. **The Pardus repositories only.** For Pardus 25 that means `yirmibes` (Pardus's own packages) and `yirmibes-deb` (Debian 13 packages, at the same versions).
2. **Our own code,** when nothing in the Pardus repositories does the job.
3. **Bundled wheel files,** only when there is no other choice.

What exists (checked 2026-12-18). Every package below is in Pardus 25's `yirmibes-deb` at the version shown:

| Job | Tool | Debian 13 package |
|---|---|---|
| Run the 802.1X / EAP exchange | wpa_supplicant | `wpasupplicant` 2.10 |
| Manage network connections | NetworkManager, through `nmcli` (Decided, 1.10) | `network-manager` 1.52 |
| Talk to the daemon over D-Bus | Gio/GDBus through PyGObject (Decided, Q34) | `python3-gi` 3.50, `gir1.2-glib-2.0` 2.84 |
| Join AD; machine account | realmd, adcli, SSSD, Samba winbind | `realmd` 0.17.1, `adcli` 0.9.2, `sssd` 2.10.1, `winbind` 4.22 |
| SCEP enrollment | strongSwan's `pki` (proposed for #121). certmonger, the first plan, is **not used**, see below. | `strongswan-pki` and `libstrongswan-extra-plugins` 6.0.1 |
| EST enrollment | pardus-connector's own client (Q96), with Python's HTTPS and `python3-cryptography` | `python3-cryptography` 43.0.0. libest's `estclient` (`libest-utils` 3.2.0) is **not used**, see below. |
| Join Pardus to AD | Pardus Domain Joiner (`pardus-lib-domain-joiner`, GPL-3.0), with a GUI and a CLI | Pardus 25 repository. Joins with SSSD (realmd/adcli) or winbind. |
| Join Pardus to AD (used by the target machines) | Ahenk, the Lider Ahenk agent (LGPL-3.0) | Not in the Pardus 25 repositories (`yirmibes`, `yirmibes-deb`). Joins with `realm join` (SSSD + adcli). |
| AD CS enrollment over RPC | pardus-connector's own client (Q23), on `python3-impacket` 0.12 and `python3-cryptography` 43 | `python3-impacket` 0.12.0. The existing code's `certipy-ad` is **not used**: it isn't in the Pardus repositories and needs impacket 0.13 and cryptography 42. |
| AD CS enrollment over CEP/CES web services | cepces, a certmonger helper | Not in the Pardus repositories. **Not needed:** every AD CS answers over RPC, which pardus-connector's own client covers. |
| Find out which GPOs apply to a PC, and read them | Proposed for #125: pardus-connector's own list, with `ldapsearch` as for #124, and `python3-impacket` for the files on the share. Samba's Python modules (`samba.gp`) were the first plan, but their list ignores a limit to a group and couldn't log in on an SSSD join (1.6). `samba-gpupdate` needs `cepces` to request certificates, so it doesn't replace pardus-connector's own client. | `ldap-utils`, `python3-impacket` 0.12.0 |
| Kerberos and LDAP from the machine account | `klist`, `kinit`, `kvno`, `ldapsearch` with GSSAPI | `krb5-user` 1.21.3, `ldap-utils` 2.6.10, `libsasl2-modules-gssapi-mit`; `python3-gssapi` 1.9.0 |
| Certificate checks | python cryptography, `openssl` | `python3-cryptography` 43.0.0, `openssl` |
| CLI | Click | `python3-click` 8.1.8 (PyPI: 8.5.1) |
| TUI | Textual | `python3-textual` 2.1.2 (PyPI: 8.2.8). pardus-connector uses this one (Q24). |
| GUI | GTK 4 through PyGObject | `python3-gi` 3.50, `gir1.2-gtk-4.0` 4.18 |

Notes:
- `libpardus`, a Pardus GTK helper library, isn't in the Pardus 25 repository, was last changed in 2024 and has no license, so pardus-connector doesn't use it.
- For EST, the first plan was to drive libest's `estclient`, as certmonger has no EST helper. But it takes the password only as an argument, which every local user can read, and its manual calls it an example program (found 2026-12-25). **Decided (Q96):** so pardus-connector gets an EST client of its own (#120).
- For SCEP, the first plan was certmonger's service. Tried on 2026-12-26 in Debian 13 against Debian's own SCEP server (`scep`), it lost the certificate that the server had issued: that server encrypts its answer with DES, and certmonger couldn't read it, also with OpenSSL's old algorithms turned on. `getcert list` showed no reason either. It would also have kept the password in files of its own while a request is open.
- **Proposed (#121):** strongSwan's `pki --scep` instead. It read the answers of that server, takes the password from a file and not only as an argument, and can also renew. The other tools don't fit: `scepclient` (package `scep`) takes the password only as an argument, and `python3-cryptography` 43 can't build SCEP's messages.
- Found on the way: strongSwan's `pki` also does EST, and by its help can take that password from a file too (not tried). It was overlooked when Q96 was asked. The client of #120 works and tells apart more cases, such as whether a refused login was the password's fault, so there is no plan to replace it.
- certmonger has a per-user session mode (`certmonger-session`) that runs as the logged-in user. It doesn't fit the certificate way in 1.6 (found 2026-12-25): certmonger has no helper for AD CS over RPC, and the user could read the private key, which Q59 rules out.

### 1.9 Failures
**Decided (Q16):** when 802.1X fails or the switch doesn't answer, pardus-connector **logs it and raises an error**. It never quietly keeps the link up without 802.1X.

**Proposed:**
- The same rule applies to wireless.
- Logs go to the systemd journal. The daemon's output under systemd lands there automatically, so nothing new is needed (1.8). An entry names the interface, profile, connector, EAP method and the reason NetworkManager or wpa_supplicant gives. It never contains a password, key or other secret.
- Errors are exception classes under one base class, `PardusConnectorError`, for example `AuthenticationFailed` and `AuthenticationTimeout`. The daemon passes them on to the clients: the CLI prints the message and exits with a non-zero status; the TUI and GUI show it.

### 1.10 Changing the system
**Decided:**
1. pardus-connector avoids changing system files by hand as much as possible; it uses the system's own tools.
2. Network changes go through **`nmcli`**.
3. Whenever a system file is going to be modified, pardus-connector first makes a **backup copy**.

**Secrets — Decided (Q38):** secrets (passwords, a private key's password) are **stored in pardus-connector's NetworkManager profile**, a root-only file, as NetworkManager does by default for system profiles. That covers machine auth at boot and the domain-login password alike. They never appear in `nmcli` arguments, which every local user can read. Instead pardus-connector writes them by feeding `nmcli connection edit` on its standard input. Checked on Pardus 25.2 (#29): it works for every printable character tried. pardus-connector refuses control characters, which the editor takes as editing keys, and reads each secret back, because the editor doesn't report every problem. Only the password for an EST or SCEP server is kept elsewhere (Q98, 2.6).

**Who else can read them (found 2026-12-21):** the file is root-only, but NetworkManager itself shows a system profile's secrets to anyone allowed to change system profiles. Debian's rule allows that, without a password, to logged-in members of the groups `sudo` and `netdev`. Ordinary and domain users aren't in them unless someone adds them. Seen in Debian's packaging source and on a Pardus 23 machine. Pardus 25.2 ships the same rule (read there in #29, not tried with a logged-in user). **Decided (Q54):** pardus-connector accepts this. Ordinary users stay out of `netdev`, and `check` warns when someone is in it without being an administrator. pardus-connector doesn't change the rule, which covers every system connection.

**Proposed (not decided):**
- Rule 3 applies whether pardus-connector edits a file itself or runs a tool that changes it. pardus-connector backs up the files it knows the tool will touch, for example:
  - `pam-auth-update` changes `/etc/pam.d/common-*`;
  - `adcli update` can change `/etc/krb5.keytab`, and with `--add-samba-data` also Samba's `secrets.tdb`;
  - `nmcli` writes profiles under `/etc/NetworkManager/system-connections/`.
- **Backup location — Decided (Q40): `/var/backups/pardus-connector`**, Debian's usual place for backups. Each change gets `/var/backups/pardus-connector/<date-time>/<original path>`.
  - **Decided (Q47):** backups are kept, and only root can read them. Some hold secrets (keytab, `secrets.tdb`, NetworkManager profiles, private keys). Q47 asked about profiles' copied files; applying the answer to every backup is *(Claude's reading of the answer)*.
  - **Decided (Q60):** backups are kept indefinitely, with no limit on their number, also those of an ordinary user's changes.
  - Proposed: owner and permissions are kept inside that root-only directory, and each change is logged with its backup path.
- **Failed change — Decided (Q39): re-apply the previous settings.** When a changed profile fails to connect, pardus-connector puts the previous settings back through `nmcli`, then logs it and raises the error (Q16). The machine stays on its last working 802.1X profile and can still be reached. `nmcli device checkpoint`, which the pilot's install guide uses for manual testing, isn't used: it waits for someone to confirm the change and otherwise rolls it back.
  - Proposed: pardus-connector reads the profile's current settings, secrets included, before changing it. That is the same read `apply` does to compare. On a first `apply` there is no earlier pardus-connector profile to go back to. Removing the new one would leave the link without 802.1X (Q16), so pardus-connector keeps it and only logs and raises the error.
- Where no tool exists, pardus-connector edits the file with a format-aware writer (never `sed`), after the backup, and checks the result with the owner's checker where one exists. Example: no tool sets `ad_update_samba_machine_account_password` (Q25), so pardus-connector writes it into `sssd.conf`, runs `sssctl config-check` (`sssd-tools`, in the Pardus repositories), then restarts SSSD.
- `nmcli` output is read in its terse, script-friendly form (`-t` / `-g`), as the pilot does.
- Files installed by pardus-connector's own package (systemd units, D-Bus and polkit policies, the `pam-auth-update` profile) are managed by dpkg, not edited at run time.

---

## 2. Architecture

**Decided (Q6):** the architecture in this section:
- pardus-connector doesn't reimplement 802.1X (2.1);
- auth connectors and supplicant backends are separate plugin points (2.2);
- connectors describe their own settings (2.3);
- a root daemon serves thin CLI, TUI and GUI clients (2.4);
- clients talk to the daemon over **D-Bus** (Q7).

Still **not decided**: the interface sketches in 2.2 and the file names in 2.5 (Proposed, to be settled when the issues are written; the flat layout is decided, Q36), and the D-Bus details in 2.4. The connector and backend issues are #17 and #18.

### 2.1 Don't reimplement 802.1X
Linux already has a supplicant (`wpa_supplicant`) that runs the EAP exchange, usually managed by NetworkManager. Pardus uses NetworkManager. pardus-connector **configures and controls** the supplicant; it does not speak EAP itself.

### 2.2 Two plugin points

| Abstraction | Job | Examples |
|---|---|---|
| **Auth connector** | Provides credentials and turns them into EAP settings | `NoAuth`, `UserPassword`, `Certificate`, `DirectoryService`, `SingleSignOn` |
| **Supplicant backend** | Applies EAP settings to a network interface and reports status | `NetworkManager` (through `nmcli`, 1.10), plain `wpa_supplicant`, `systemd-networkd` |

They stay separate, so a new connector never has to contain NetworkManager code.

**Proposed:** NetworkManager is the first and, for now, only backend, since Pardus uses it. The others in the table are examples of what the backend plug-in point allows.

Connector interface (sketch, Proposed):
- name
- which scopes it supports (machine, user, or both)
- configuration fields: name, type, required, secret
- `validate(config)`: **Decided (Q37):** returns every problem it finds, one per field, so a form can mark each wrong field at once and the CLI prints them all. An empty list means the settings are valid.
- `build_eap_settings(config)`, returning settings a backend can apply

Backend interface (sketch, Proposed):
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
- the **CLI, TUI and GUI are thin clients** that talk to the daemon through the same API, over **D-Bus** (Decided, Q7).

**D-Bus — Proposed (not decided):**
- The daemon is on the **system bus** as `tr.org.pardus.connector`, following Pardus's `tr.org.pardus.<app>` naming. The name is Proposed (#100): the package's name without the repeated `pardus`, which the prefix has already.
- It runs as a systemd service of `Type=dbus`, with a D-Bus activation file, so a client call starts it if it isn't running. It also starts at boot (Decided, below). Its D-Bus policy file ships in the `pardus-connector` package.
- **What an ordinary user may do — Decided (Q51):** without an administrator's password, they see every status and create, change, delete and connect their own user profiles. Machine profiles, any-user profiles and other users' profiles need an administrator.
  - **Decided (Q69):** a profile for a named user is created only by that user, never by an administrator or `root`, also not with a password (#80). See 2.6.
- **Authorization through polkit** (`polkitd` 126, in the Pardus repositories) enforces that:
  - whatever Q51 leaves to an administrator, and `pardus-connector fix`, needs admin authentication (`auth_admin_keep`);
  - a profile is the caller's own when its account has the caller's user ID, taken from the bus, never from what the client says;
  - the PAM hook's password handoff is accepted only from a root caller, checked through the bus.
  - The policy file follows Pardus's naming: `tr.org.pardus.connector.policy`.
- **Failed logins — Decided (Q58):** the daemon follows NetworkManager's state changes and remembers the last 802.1X result, so status can say "failed". Asking NetworkManager afterwards is too late: on Pardus 25 it clears the reason as soon as a connection fails (#29).
  - **Decided:** the daemon therefore starts at boot, not only when a client calls it. Otherwise it would miss a login that fails before anyone opens pardus-connector.
  - **Decided:** logins NetworkManager starts by itself count too, not only those from `apply`.
  - Proposed: a refusal and no answer are told apart as `apply` does, by wpa_supplicant's messages in the journal.
  - Proposed: results are kept in memory. After the daemon restarts, a profile has none until its next login. Changing a profile forgets its last result.
- **Files an ordinary user picks** (certificate, private key): the client opens the file as that user and passes the open file to the daemon, never a path. The daemon runs as root, so given a path it would copy files the user can't read, such as another user's private key.
  - **Decided (Q66), option (a):** the daemon doesn't protect itself against PyGObject versions that leave every file a client sends open (3.50.2, and by their source 3.52 to 3.56). Pardus 25 has 3.50.0, which doesn't (#65). This is looked at again when Pardus gets such a version: `test_no_file_stays_open` fails with it.
- Errors travel as D-Bus error names such as `tr.org.pardus.connector.Error.AuthenticationFailed`, carrying their values, so clients translate them (3.5).
- **Proposed (#37's implementation, Claude's choices):**
  - Interface `tr.org.pardus.connector` at `/tr/org/pardus/connector`: `ListConnectors`, `ListProfiles`, `GetStatus`, `ReadProfile`, `CheckProfile`, `SaveProfile`, `ApplyProfile` and `DeleteProfile`, and since #41 `Connect` and the signal `LoginFailed`. A profile travels as a dictionary with the profile file's own words (`wired`, `scope`, `connector`, …), and files as open files by setting. Front ends use `pardus_connector.client.Client`, not D-Bus itself.
  - The daemon starts before NetworkManager, so it also sees a login that fails at once at boot, such as one with a wrong key password.
  - One user can have 16 requests waiting; root has no limit. A password prompt closes after 5 minutes. A client waits up to 15 minutes for an answer.
  - A profile whose file can't be read belongs to nobody, so changing or deleting it needs an administrator.
  - An account the system doesn't know keeps the name it was given. Since #80 nobody can create a profile for one, because it has no user ID that could be the caller's, but a stored one can still be changed. A comma can't be part of an account's name, because `nmcli` would make two users of it.
  - Saving a profile for another network or person removes its old connection, once the new one works. If it doesn't work, everything stays as it was.
  - The daemon reads `/etc/pardus-connector/pardus-connector.ini` when it starts, so a new cable prefix needs `systemctl restart pardus-connector`. The defaults and locks in it are read each time instead (#128).
  - The system files are in `system/`; the package installs them.
- **Proposed (#117's implementation, Claude's choices), what the GUI and the TUI both need:**
  - *The signal `Changed`* says that there is another list of profiles, or another status, to ask for. Everyone on the PC gets it, so it carries nothing. It comes at most once a second, and always once after the last change. `Client.on_changed()` listens for it.
  - It is sent when a profile was created, changed or deleted (also when its first login failed, as the profile stays), when a device has another state or connection, when a login's result or its reason is known, when a NetworkManager profile was added or deleted, and when NetworkManager or the daemon has started again. Looking first whether a pardus-connector profile is concerned would take `nmcli`, so it can come without any difference in the list. Looking for Wi-Fi networks sends none.
  - *The method `ListNetworks`* gives the cable interfaces, then the Wi-Fi networks in range, the strongest first, each with whether it is available and, for Wi-Fi, whether it uses 802.1X. Everyone may call it. A change doesn't wait for it.
  - Interfaces that NetworkManager leaves alone (`unmanaged`) aren't in it, because a profile for one would never be used. Docker's virtual cables are such. Access points with the same name are one network, which uses 802.1X if any of them does.
  - Left out are hidden networks, and names that a profile can't have, such as one that isn't UTF-8. So a form still needs a field to type a name.
  - `nmcli` looks for Wi-Fi networks again if its list is older than 30 seconds. How long that takes on a real Wi-Fi card isn't measured.
  - **Tried on a copy of the Pardus 25 VM (2026-12-25):** another ordinary user's program got the signal when `alice` created a profile, when the network refused a login, and about 6 seconds after a cable was pulled out, which is when NetworkManager itself reports it. `ListNetworks` gave the cables and a simulated Wi-Fi network with 802.1X. A real Wi-Fi card hasn't been tried.
- **Proposed (#128's implementation, Claude's choices):** *the method `GetDefaults`* takes a connector and a kind of network (`wired` or `wifi`). It gives the values for a new profile's form, the names of the locked settings, and what is wrong if no profile can be saved now. Everyone may call it, as everyone may read the file. A problem from `CheckProfile` or `SaveProfile` has `locked` when the setting only differs from a locked value, so front ends can tell it from a real one.
- **Proposed (#124's implementation, Claude's choices):** *the method `GetAuthorities`* takes a domain controller, or an empty text for whichever answers, and gives the CAs in AD with their certificates and templates. Only administrators may call it, because it uses the machine's ticket. It changes nothing, and no change waits for it. `ListConnectors` says which of a connector's settings can be filled in from there. What is taken, and when somebody has to choose, is in `frontends/authorities.py`, the same for the CLI, the TUI and the GUI.
- **Proposed (#125's implementation, Claude's choices):** *the method `GetPolicies`* takes a domain controller, or an empty text for whichever answers, and gives what Group Policy says about 802.1X, with the profiles that it would give (1.6). Only administrators may call it. It changes nothing.
- **Decided (Q34): Gio/GDBus through PyGObject**, in the daemon, CLI, TUI and GUI. It's already a dependency (`python3-gi`, `gir1.2-glib-2.0`), so pardus-connector needs no D-Bus library of its own. The Textual TUI makes its D-Bus calls from Textual worker threads.
  - **Proposed (#119's implementation, Claude's choice), other than decided there:** the TUI uses threads of its own instead of Textual's, because quitting would wait for the call that is going on (1.1).

### 2.5 Package layout
**Decided (Q36): flat.** Packages sit directly under `pardus_connector/`, with no `core/` level. The file names inside are a sketch (Proposed).
```
pardus_connector/
  utils.py
  connectors/     base.py, none.py, password.py, certificate.py, directory_service.py, sso.py
  backends/       base.py, networkmanager.py, logins.py (failed logins), supplicant.py
  profiles.py     machine/user profiles, scope
  presets.py      an administrator's defaults for new profiles, and locked settings (#128)
  certificates.py, certificate_store.py   checks on certificates; the ones pardus-connector requested itself
  passwords.py    the passwords for servers that issue certificates (Q98)
  daemon/         root service + API: access.py (who may do what), service.py, bus.py, wire.py,
                  screen.py (who is at the screen), switching.py
  client.py       how the CLI, TUI and GUI talk to the daemon
  enrollment/     asks a CA for certificates: the machine's (machine.py) and users' (user.py), from AD CS (adcs.py) or
                  an EST server (est.py; est_client.py is the process that talks to it, #120) or a SCEP server
                  (scep.py, with strongSwan's pki, #121); finds the domain
                  controllers in DNS (controllers.py) and the CAs in Active Directory (authorities.py, #124)
  ca_settings.py  fills in a profile's CA from what Active Directory lists
  group_policy/   what Group Policy says about 802.1X (#125): scope.py (which policies are meant for this PC),
                  networks.py (their XML), registry.py and files.py (`Registry.pol`), reader.py (all of it, as profiles)
  user_enrollment.py   asks the CA for a user's certificate, in their own session (#116)
  login_hook.py   gives the daemon the password of a domain login; PAM runs it (#113)
  upgrade.py      takes over what `pact` 0.1.0 left; only the package's `postinst` runs it
  frontends/      what the CLI, TUI and GUI share, without Click (#117): texts.py (what networks, owners and
                  statuses are called), fields.py (typed text to a setting's value), notices.py (warnings),
                  authorities.py (the CAs that Active Directory lists), policies.py (what Group Policy says),
                  form.py (a profile's form without a screen: owners, defaults, locks, mistakes; #118);
                  and what the GUI and the TUI do alike (#119): desk.py (the profiles, and what is done with
                  them), pages.py (what is shown of one), filling.py (filling in the form), inputs.py (what the
                  form asks for each setting), work.py (calls to the daemon in a thread)
  cli/            the command `pardus-connector`: commands.py, settings.py (options from the connectors' fields),
                  app.py (client, printing), agent.py (password prompt in a terminal)
  tui/            the same program in a terminal (#119): app.py, main.py (the screen and its keys), sidebar.py,
                  details.py (one profile), editor.py (the form), dialogs.py, widgets.py, agent.py (polkit's
                  questions), listening.py (GLib's loop, in a thread)
  gui/            the program Pardus Connector (#118): app.py, window.py (the window and its buttons),
                  sidebar.py, details.py (one profile), editor.py and inputs.py (the form), dialogs.py,
                  work.py (hands answers to GTK's loop), widgets.py
```
Third-party connectors are discovered through Python entry points, so they can ship as separate `.deb` packages. `docs/connectors.md` says how, and `examples/` has such a package (1.3).

### 2.6 Profiles
A profile ties one target (a wired interface or a Wi-Fi SSID) to one connector and its settings, for machine or user scope. The issue is #28.

The answers below were given by approving the drafted issues with the defaults proposed for Q41–Q44 ("Yes, create them", 2026-12-18) *(Claude's reading of the answer)*.

- **Storage — Decided (Q43):** one INI file per profile in `/etc/pardus-connector/profiles/`, root-only (`0600`), read and written with `configparser`. The pilot used INI, the standard library reads and writes it, and an admin or a management tool can deploy a profile as a plain file. Changing or deleting a file backs it up first (1.10).
- **Secrets — Decided (Q44):** a profile's secrets live only in its NetworkManager profile (Q38). pardus-connector's own files never hold them. A later `apply`, such as the daily run, reuses the stored ones. If someone deletes the NetworkManager profile, the secret must be entered again.
  - **Exception — Decided (Q98):** the password for an EST (#120) or SCEP (#121) server, which stays on the PC. NetworkManager keeps only secrets that a connection itself uses, so this one goes into a file of pardus-connector's own, readable only by root *(Claude's reading of the answer)*.
  - Proposed for that file: it is under `/var/lib/pardus-connector`, as the private keys are, and never the profile's file (Q49). It is never backed up, because backups stay for ever (Q60). It goes when the last profile that uses it is deleted or gets another connector, and when the package is purged.
  - Proposed (#120's implementation, Claude's choices): `passwords.py` keeps one file for each server and user name, in `/var/lib/pardus-connector/passwords`, so a password never goes to another server than it was entered for. With another server or user name, the form asks for it again. Changing it alone is a change, and a wrong one stays stored (marked as refused) if the profile does. The daily run deletes what profiles deleted by hand have left. While a profile's file is damaged or its connector isn't installed, nothing is deleted. A connector says with `own_password()` that its password is kept there; the guide for connectors doesn't offer that yet. With SCEP (#121) there is one for each server and `dns_name`, as a password is often good for one name only. `pki` gets it in a file that is only in memory.
- **Files — Decided (Q42):** files a profile refers to (CA certificate, client certificate, private key) are copied into a root-only directory under `/var/lib/pardus-connector/` when the profile is applied, and NetworkManager uses the copies, so nobody can swap or delete them behind pardus-connector's back.
- **NetworkManager profiles — Decided (Q45):** every pardus-connector profile gets its own NetworkManager profile, with its own settings and secrets: a target's machine profile and each of its user profiles. Switching between machine and user only changes which one is active, so no secret is ever overwritten. This changes #18's backend, which kept one NetworkManager profile per target: its profile ID and name now include the scope and, for a user profile, the user.
- **Who a user profile is for — Decided (Q46):** one named account, or any user, which covers everyone without a profile of their own (e.g. domain-login SSO later). A target has at most one machine profile, one profile per named user and one any-user profile. The account can be a local or a domain one, since most users are probably domain users (Q48) *(Claude's reading of the answers)*.
  - **Decided (Q60):** one cable profile and one Wi-Fi profile per user, whatever the interface or SSID. So a user can't keep their own login for two Wi-Fi networks. Solved in #51.
  - **Decided (Q62, Q63):** there is no exception. Nobody gets a second one, also not from an administrator, and `root` is a user like any other. This replaces the first answer to Q62, which let an administrator give a user more. Solved in #54.
  - Proposed (#54's implementation, as drafted in the issue): accounts the system doesn't know, such as when the domain can't be reached, are compared by name. Whoever already has several keeps them and can change or delete them. Applying a stored profile never fails because of the limit.
  - **Decided:** any other type of connection, such as a hotspot, is managed by NetworkManager itself, not by pardus-connector. A user may have those as well.
  - **Decided (Q64):** an administrator doesn't set up profiles for users. Each user creates their own, with an administrator walking them through the steps or the UI helping. An administrator never makes a profile that uses the administrator's own certificate or files and expects a user to use it. So a user profile stays its user's to change and delete, as today. Root isn't used on the PCs: they are managed through Active Directory.
  - **Decided (Q68):** after a user's password changed and the network refuses the old one, a tray icon could open a window that asks for the new password. pardus-connector has no tray icon (Q10), so it logs that the user must log in again.
  - **Decided (Q70), option (c):** a new login doesn't bring a new password to a `user-password` profile, whose password the user typed in. So the log and the error also say to enter it with `pardus-connector change <profile> --ask-password` or in the GUI, and the GUI, once the user opens it, shows the failed profile and asks for the password. #81, and #118 for the GUI.
    - **Decided (#81, approved as drafted in the issue):** when a user profile's login is refused, the daemon's log says what to do, and `pardus-connector status` and `pardus-connector check` show the same next to it. Only a refusal counts: a network that doesn't answer gets no password hint, and neither does a machine profile. For a domain-login profile it will say to log in again, once that connector exists.
    - Proposed (#81's implementation, Claude's choices): each connector says what to do in its own `after_refusal` text, so a domain-login connector brings its own. `GetStatus` and `ListProfiles` now tell a refusal from no answer, and `ListConnectors` carries `after_refusal`. `pardus-connector check` shows it as a warning, which doesn't change its exit status, as its certificate warnings don't. The `LoginFailed` error itself is unchanged.
    - **Decided (Q72), option (a):** the text doesn't mention the GUI until the GUI exists. Then `after_refusal` names it too. Done with #118.
  - **Decided (Q69):** only the logged-in user can create a profile for themselves. An administrator, `root` included, can't create one for another named user. Machine and any-user profiles are still an administrator's (Q51). #80
  - **Decided (#80, approved as drafted in the issue):** changing a profile so that it is for another named user counts as creating, and is refused the same way. "Logged in" means what it means for one's own profiles (`own-profiles`): at the screen without a password, or remotely with one's own password. Changing and deleting a user's existing profile stay as they were. The error names the user: "only alice can create a profile for alice". Profile files put into `/etc/pardus-connector/profiles/` by hand aren't covered (Q43).
  - **Decided (2026-12-22, after the #90 test):** so moving another user's profile to oneself needs both: the administrator right, to change someone else's profile, and being the new owner. Only a user who is also an administrator can take someone else's profile. The user decided to keep it that way.
  - Proposed (#80's implementation, Claude's choices): the daemon refuses before polkit is asked, so no password prompt comes up for something no password allows, and checks again when it is the change's turn. The error is an `AccessDenied`, as `OnlyTheirOwn`. `pardus-connector check` refuses such a profile too, as it needs the same rights as saving.
- **Replaced copies — Decided (Q47):** when a copied file is replaced or its profile is deleted, the old copy is backed up and the backup is kept, readable only by root (1.10).
- **Secrets in a profile file — Decided (Q49):** a profile file with a secret written into it is refused until the secret is removed. Chosen by Claude; the user left it open ("Use common sense"). Using the secret would break Q44, and ignoring it would leave a password lying in the file. The NetworkManager profile isn't touched, so the machine stays connected.
- **Connection names — Decided (Q50):** Wi-Fi uses the SSID, and cable uses the organization's prefix. **Decided (Q52):** they name the connection as users see it: the SSID, or `<prefix>-<interface>` such as `<prefix>-eno1`. The profile file still names the interface (`wired = eno1`). **Decided (Q55):** the name also says who the connection is for: the machine name for machine authentication, never a user name, and the user name for user authentication. So `Corp (pc1)` and `<prefix>-eno1 (pc1)` for the machine `pc1`, `Corp (alice)` and `<prefix>-eno1 (alice)` for the user `alice`.
  - As approved in #36: the prefix is a setting, `cable_prefix` under `[connections]` in pardus-connector's system-wide settings file `/etc/pardus-connector/pardus-connector.ini`, not part of the code, because nothing organization-specific lives in code (1.4). Without one, pardus-connector uses `pardus-connector`. The file is optional and holds no secrets. Whatever is wrong with it is logged and the default is used, so a bad setting never keeps a machine off the network.
  - As approved in #36: an any-user profile, which has no user name, adds `(users)`.
  - As approved in #40: the machine name is the short host name (`pc1`, not `pc1.example.org`), as the system gives it. Without a usable one, such as `localhost`, it is `machine`, so a missing name never keeps a machine off the network.
  - pardus-connector finds its NetworkManager profiles by UUID, never by name, so a new prefix or machine name renames them at the next `apply`, without reconnecting.
- **Defaults for the forms — Decided (2026-12-25, with Q101):** an administrator can put default values, such as the CA's address, into the settings file. The TUI and the GUI fill them into the form when it opens, and leave a setting without a default blank. When an address changes, only the file has to be changed for the forms to show the new one. Built with #128, for the CLI too, with #118 for the GUI, and with #119 for the TUI.
  - Proposed: it is the same file as for the cable prefix, `/etc/pardus-connector/pardus-connector.ini`, with the sections `[defaults]`, `[defaults wired]` and `[defaults wifi]`, because the pilot has a RADIUS server name and roots of its own for Wi-Fi. A default never holds a secret or a private key, because everyone may read the file.
  - Proposed: a profile stores the value it was saved with. So a new default changes what the forms show, never an existing profile. `pardus-connector create` uses the defaults too, and shows them.
  - **Proposed (#128's implementation, Claude's choices):** a default goes by the setting's name, for every connector that has it. A blank one counts as none. One for a secret or a private key, or one that doesn't fit the setting, is logged without its value and ignored. A file's default is its whole path, and a missing file is logged. The log says it once, until something else is wrong.
  - Found with #128: `domain-login` takes a file that names a CA as the wish for certificates, and then also needs `issuer`. `credentials = password` among the defaults avoids that.
  - **Decided (Q107):** a connector can have a section of its own too, such as `[defaults domain-login]`, which comes before the others. A machine's and a user's certificate normally have different templates, and so each can have its default. Built with #124.
  - Proposed (Claude's choices for Q107): the order is `[defaults <connector>]`, then `[defaults wired]` or `[defaults wifi]`, then `[defaults]`. There is no section for a connector on one kind of network. A section for a connector that isn't installed, or a setting that it doesn't have, is logged and ignored. A lock counts for the connectors that have a default, and the log names those that have none.
- **Locked settings — Proposed (the user's idea, 2026-12-25: "We might need another settings were the admin locks the change to default address"):** the same file can also lock a setting to its default. The form shows it, but nobody can change it there.
  - Why it makes sense: ordinary users create their own profiles without an administrator (Q51), and can turn off the check of the RADIUS server there today. A fake access point can then capture their password (1.5). With `check_server`, `server_name` and `ca_cert` locked, pardus-connector doesn't let them. It can't stop a connection that somebody makes in NetworkManager itself.
  - Proposed: the daemon enforces it when a profile is saved, because a lock only in the forms could be passed by with the CLI or over D-Bus. It counts for administrators too: they change the file instead.
  - Proposed: a lock never stops a stored profile from being applied, so it never takes a PC off the network.
  - **Decided (Q104):** profiles that have another value than the locked one stay as they are and keep working. `pardus-connector check` names them, and whoever changes such a profile next gets the locked value.
  - **Proposed (#128's implementation, Claude's choices):**
    - The daemon refuses another value; the front ends fill in the locked one. `change` does so for each locked setting that differs, and says so. An option for a locked setting is refused, unless it is the locked value.
    - A locked file goes by its content, because profiles have copies of their files (Q42). A new CA certificate under the same path is therefore another value.
    - A lock without any value is logged and ignored. But if the default of a locked setting is wrong, or the whole file can't be read or others could change it, no profile can be created or changed until it is corrected. Otherwise a typo would lift the lock. Stored profiles keep working.
- **IP addresses for `ca_host` and `controller` — Proposed (#128, tried 2026-12-25 with a Samba domain in a container):** they are refused when a profile is saved, with a text that says to use the name. Kerberos has no ticket for the address of a CA's host (`kvno`: "Server not found in Kerberos database"). For the domain controller, a machine's certificate (`ldapsearch`) works with an address only where reverse DNS gives its name and `rdns` isn't off. A stored profile with an address is still applied, because it may work, or connect with the password (`domain-login`).
- **Unsafe profile files — Decided (Q53):** a profile file that someone other than root could change is refused.
- **As approved in #37:** a named user's NetworkManager profile is limited to that user (`connection.permissions`). Without it, any logged-in user can connect with it and be on the network as that person. NetworkManager then also lets that user read and change the profile directly, their own password included. Checked on Pardus 25: another user can't see, connect or change it.
  - **Decided (Q59, changed 2026-12-21):** no user may read a private key, also not the one of their own profile. Public certificates may be read. #50 is closed as not planned. Today every copy is readable only by root (Q42), so private keys already follow this.
    - A certificate file that also holds its key (PKCS#12, or a PEM file with both) counts as private *(Claude's reading of the answer)*.
    - NetworkManager versions with the fix for CVE-2025-9615 check that a private connection's user can access its certificates and keys. A user's certificate profile is therefore expected to stop working there. Pardus 25 has 1.52.1, without the fix.
    - Found in NetworkManager's source while working on #83 (its NEWS and the commits of the fix on `nm-1-52`): the fix is in 1.52.2, 1.54.3, 1.56 and 1.58. At every activation of a connection whose `connection.permissions` names a user, NetworkManager reads `ca-cert`, `client-cert`, `private-key` and their `phase2-` versions through `nm-daemon-helper read-file-as-user`, as that user. If one can't be read, the device fails with `CONFIG_FAILED` and the journal says "could not read files for private connection … owned by user …". A blob isn't read. So the CA certificate must be readable by the user too, and a named user's password profile that checks the server would fail as well. Debian's security tracker marks trixie "ignored" for this CVE.
    - **Decided (2026-12-22, option (a) of three: readable, refused, or a blob):** a named user can read the public certificates of their own profile, such as its CA certificate, so their password profile that checks the server keeps working where NetworkManager checks. Private keys stay readable only by root *(Claude's reading of "User can read public certificates": "their own profile" is from Q59)*. #90, on #50's plan without the keys.
      - Proposed (#90's implementation, Claude's choices, on the issue as drafted, which the user said to start): each copy that isn't from a `private` field, such as the CA certificate, gets an ACL entry that lets the profile's user read it, set with `setfacl` (package `acl`, which Pardus 25 installs through `colord` and `libsane1`; pardus-connector's package should still depend on it, #70). The profile's directory of copies lets that user pass but not list it. `/var/lib/pardus-connector` (`StateDirectoryMode=0711`) and `/var/lib/pardus-connector/files` let anyone pass but not list; everything in them is still root-only. Root still owns every copy. Who may read is set at every save and apply, before NetworkManager uses the copies, so older copies get it at the next apply without reconnecting, and a profile given to someone else is theirs alone. When the previous settings are put back (Q39), so is who may read. An account the system doesn't know gets nothing, and pardus-connector logs it. If `setfacl` fails, pardus-connector logs it and goes on, as NetworkManager without the check doesn't need it. Backups keep the ACL that `cp` copies, but `/var/backups/pardus-connector` is root-only (`0700`), so nobody else gets to them (Q47).
  - **Decided (Q65):** pardus-connector's package gets no version limit on NetworkManager. A limit wouldn't catch a fix that Debian or Pardus backports to an older version, it would hold back a security fix that protects every user, and it would block upgrades. Instead, where NetworkManager has the check, pardus-connector refuses a named user's certificate profile with an error that says why and suggests a password profile. Machine, any-user and password profiles keep working. #83
    - Proposed (#83): pardus-connector tests for the check itself, not the version number. If the test can't tell, pardus-connector goes on as today and logs it.
    - Proposed (#83's implementation, Claude's choices): pardus-connector asks NetworkManager's helper whether it knows `read-file-as-user`, without arguments, so it reads no file and nothing on the network changes: exit status 2 means it does, 1 that it doesn't, anything else or no helper that it can't tell. The test is cheap, so it runs each time it is needed, and nothing is remembered. The helper on disk is the one the next start of NetworkManager uses, so an update that the running NetworkManager doesn't have yet counts too. Connector fields that hold a private key, or may, are marked `private`: the certificate connector's `client_cert` (a PKCS#12 file holds the key too) and `private_key`. Each of them that a named user's profile sets gets a problem, on check, save and apply, so `pardus-connector check` lists stored profiles that are affected. The throwaway connection the issue mentioned isn't needed.
    - To check later: a certificate held in the NetworkManager connection itself (a blob) instead of a file. `nmcli` can't set one, but the D-Bus API can. It might keep the key root-only and still work with the fix.
- **When the network refuses the user — Decided (Q56):** pardus-connector goes back to the machine connection. That connection is authenticated too, so this isn't the fallback Q16 rules out.
  - As approved in #41: pardus-connector logs the error and announces it on the bus, for the front ends to show. Without a machine profile for that network there is nothing to go back to, so Q16 applies: pardus-connector logs and raises the error, and the PC stays off that network.
  - As approved in #41: pardus-connector doesn't try a refused user again until they log in again, their profile changes or they ask for it, because repeating an expired password can lock a domain account.
  - **Measured on Pardus 25.2 (2026-12-21):** `connection.auth-retries` 1 alone isn't enough. wpa_supplicant repeats a refused password after 60 seconds, within pardus-connector's 75-second limit, so the RADIUS server got it twice. With a 45-second limit for user profiles it gets it once. That was on cable. On Wi-Fi, 45 seconds are not short enough: the access point got the password twice, 14 seconds apart.
  - **Decided (Q61):** pardus-connector gives up on a user's login at the first refusal, as wpa_supplicant's messages in the journal show it, instead of waiting the 45 seconds. They stay as the upper limit for a network that doesn't answer. The machine's own logins keep 75 seconds and NetworkManager's retries.
  - **Measured with #48 (Pardus 25.2):** the password is sent once, on cable and on Wi-Fi, and the PC is back on the machine's connection about 5 seconds after the login started.
  - Proposed (#48's implementation, Claude's choices): the backend follows the journal with `journalctl --follow` while a user's login runs, and ends the login with `nmcli connection down`. NetworkManager then sees no failed login, so the backend notes the result for the status itself. If the journal can't be followed, pardus-connector waits the 45 seconds and logs why.
- **Two people logged in at once — Decided (Q57):** the connection follows the person at the screen. If Alice locks the screen and Bob logs in, Bob's connection is used, and Alice's again when she returns. The network drops for a moment each time.
- **Switching back at logout (found 2026-12-21):** NetworkManager leaves a connection up at logout when root started it, even one limited to that user, so pardus-connector must switch back itself (`nm-manager.c`, 1.52).
- **Switching — as approved in #41:** the daemon works out which connection each network should use whenever something may have changed, and when it starts, and switches only if it is the wrong one. Nobody at the screen: the machine's. Someone with their own profile: theirs. Someone without one: the any-user profile, or else the machine's. User profiles keep autoconnect off, so without the daemon the machine's connection is used. Changing the machine's profile while a user is connected doesn't disconnect them: the new settings are tried when they are next used, and the old ones aren't put back then.
- **Proposed (#41's implementation, Claude's choices):**
  - The daemon listens to NetworkManager's and logind's D-Bus signals instead of running `nmcli monitor`, whose text is made for people.
  - While the login screen or an empty console is in front, whoever was there before still counts as long as they are logged in, because some desktops lock the screen that way. logind doesn't tell when they log out then, so the daemon looks every 5 seconds. After a daemon start with nobody in front, the latest login counts.
  - A login that nobody answered may be tried again once the cable or Wi-Fi network has been away, as another port may answer. A refusal may not. A cable pulled out during a login is neither.
  - Failed logins are kept in `/run/pardus-connector/failed-logins.json` until the PC restarts, so a daemon that restarts or keeps crashing doesn't repeat a password. A try counts as refused until its result is there.
  - On a cable, the person's profile replaces any other connection, also one that isn't pardus-connector's. On Wi-Fi, pardus-connector never takes the card from another network.
  - Without a machine profile, the user's connection is taken down when they leave, and NetworkManager decides what follows. That can be Pardus's own default cable profile, which has no 802.1X; pardus-connector itself never connects it.
  - Changes run one at a time. In each round, networks that go back to the machine's connection come first, but a logout during a login that nobody answers waits for it, up to 45 seconds.
  - An administrator's `Connect` with another profile is a try: afterwards the right connection for whoever is at the screen comes back.
- **Proposed (#28's implementation):**
  - File layout: a `[profile]` section with `wired = <interface>` or `wifi = <SSID>`, `scope`, `user` (user profiles; left out for any user) and `connector`, and a `[settings]` section with the connector's settings by field name. Booleans are written `yes`/`no`. `%` is plain text, and keys keep their case.
  - A copy is named after its content's hash (`/var/lib/pardus-connector/files/<profile>/<field>-<hash>.<ext>`), so applying the same file again changes nothing, and a failed change can go back to the old copy. `save` writes the copies' paths into the profile, so the original files may go. The connector checks the copy, so what is checked is what NetworkManager uses.
  - A connector's secret field gets back the stored secret with the same `EapSettings` name (`password`, `private_key_password`). A secret field with another name must be given at every `apply`.
  - Read errors never quote the file's content.
  - If the backend fails on a profile it already had, the old profile file and copies are put back, as the backend puts its old settings back (Q39). A new profile is kept.

---

## 3. Code conventions

### 3.1 Packages and `utils.py` — Decided
- Code is organized in **packages**. A package may have **subpackages**.
- Every package and subpackage has a **`utils.py`**.
- `utils.py` holds **static values** as module-level **UPPERCASE** constants.
- **Every constant and every enum lives in its package's `utils.py`**, never in the module that uses it, private `_NAME` ones included (#86). A value used in two packages is defined once, in the `utils.py` that both can import. Values that change at run time, such as a lock or a set of listeners, aren't constants and stay in their module. Tests aren't covered.
  - **Decided (Q71), option (a):** `SERVER_FIELDS` stays in `connectors/server.py`, as an exception to this rule. It is built from `Field`, which `connectors/base.py` defines, so moving it into `connectors/utils.py` would make an import loop.
- `utils.py` holds two classes that contain **only `@staticmethod`s**:
  - **`Fixer`** takes a value, fixes it and returns it. Example: `Fixer.number(value)` converts str, float, int, bool or list to a number.
  - **`Checker`** takes a value and returns a `bool`. Example: `Checker.is_ip(value)`.
  - `number` and `is_ip` are only examples. Neither is implemented: the root `Fixer` and `Checker` start empty and get methods when a feature needs them.
- A subpackage's `Fixer` and `Checker` **subclass the parent package's** `Fixer` and `Checker`.

```python
# pardus_connector/utils.py
TIMEOUT = 30

class Fixer:
    @staticmethod
    def number(value) -> int | float: ...

class Checker:
    @staticmethod
    def is_ip(value) -> bool: ...

# pardus_connector/connectors/utils.py
from pardus_connector.utils import Checker as _Checker, Fixer as _Fixer

class Fixer(_Fixer):          # inherits number(), adds its own
    @staticmethod
    def eap_method(value) -> str: ...

class Checker(_Checker):
    @staticmethod
    def is_eap_method(value) -> bool: ...
```

### 3.2 Rules that follow from 3.1 — Decided
Both rules are part of the convention and go into `CONTRIBUTING.md`.
- A parent's `utils.py` **never imports from its subpackages**. Each child imports its parent's `utils`, so the reverse would be a circular import.
- Static methods have no `cls`. When one method calls another by class name (`Fixer.string(...)`), it gets the parent's version even when called from a subclass. This is an accepted limitation, to be documented.

### 3.3 Fixer / Checker behavior
**Decided:**
- `Fixer` raises `ValueError` when a value can't be fixed. It never silently returns an unfixed value. *(Claude's reading of the answer)*
- `Checker` never raises. Wrong input returns `False`. *(Claude's reading of the answer)*
- **`Fixer.number` was only an example (2026-12-18)**, and pardus-connector may never need it, so it isn't implemented. If it is ever needed, Q5's answer gives its behavior:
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
- **License — Decided (Q35): `AGPL-3.0-or-later`**, the GNU AGPL v3 in `LICENSE` or any later version. `pyproject.toml` states it as its SPDX `license`. The Debian copyright file and any per-file headers will say the same.
- **Name — Decided (Q74, Q75):** `pardus-connector`, for everything: the Debian packages, the command, the import package (`pardus_connector`), the D-Bus name, polkit actions, systemd units, folders, the gettext domain and the connectors' entry-point group (`pardus_connector.connectors`). Until 0.2.0 it had the working name `pact` (Q19). The rename and upgrading from `pact` are below (#100).
- The TUI uses Debian 13's own Textual (`python3-textual` 2.1.2) and is written against its API (Q24).
- Every runtime dependency comes from the Pardus repositories, at the version they ship (Q23, Q24). Bundled wheels are a last resort (1.8).
- `src/` layout: `src/pardus_connector/…` (Q9; Claude's reading of "we want PyPI"). It still helps without PyPI: tests run against the installed package, so a file missing from the package is caught before it ships.

**Constraints found (2026-12-18):**
- The name `pardus-connector` is free in Debian 13 and in the Pardus 25 repository (checked 2026-12-24): no package of that name in either, and in Debian 13 no file or directory `pardus-connector` or `pardus_connector`.

**Proposed:**
- Pardus 25's system Python is 3.13 and the `.deb` always runs on it. Development uses 3.12, so tests run on both.
- `pyproject.toml`; tests with `pytest` in `tests/`.
- Packaging uses Debian's standard Python tooling (a `debian/` directory with `dh-python` / `pybuild`) rather than custom scripts (1.8).
- Split into binary packages, so a machine that only needs the daemon and CLI doesn't pull in GTK:
  - `pardus-connector`: the daemon, the CLI, the connectors and the system files: systemd service, D-Bus policy, and the PAM hook as a `pam-auth-update` profile (Debian's standard way to add to the PAM stack);
  - `pardus-connector-tui`: adds the TUI; depends on `python3-textual`. As built with #119, it has the Python package `pardus_connector.tui` and the command, and also depends on `python3-gi`, on `gir1.2-polkit-1.0` for its password questions, and on exactly its own version of `pardus-connector`. As for the GUI, a test and CI make sure that `pardus-connector` alone brings no Textual;
  - `pardus-connector-gui`: adds the GUI; depends on `python3-gi` and `gir1.2-gtk-4.0`. As built with #118, it has the Python package `pardus_connector.gui`, the command, the menu entry and the icon, and depends on exactly its own version of `pardus-connector`. A test makes sure that nothing outside `gui/` loads GTK, and CI installs `pardus-connector` alone and checks that no GTK came with it.
- The `pardus-connector` package (#70), as Claude made it: a native package (`3.0 (native)`, version from `pyproject.toml`), Section `net`. It depends on `acl`, because #90 calls `setfacl`; Pardus 25 already has it through `colord` and `libsane1`. The build runs every test and needs `acl`, `dbus-daemon`, `python3-gi` and `python3-impacket` for them. It makes the Turkish `.mo` file and the shell completion for bash, zsh and fish. `pardus-connector.service` and `pardus-connector-renew.timer` are enabled and started, and restarted after an upgrade; `pardus-connector-renew.service` only runs from the timer. Purging finds pardus-connector's connections from the profiles left in `/etc/pardus-connector/profiles`, as `profile_uuid` names them, because pardus-connector's code is gone by then, backs up each connection's file to `/var/backups/pardus-connector` and deletes it with `nmcli`. Without a running NetworkManager they stay, with a message. `pardus-connector` has no manual page yet (a lintian warning).
- **The rename from `pact`, and upgrading (#100)** — Proposed (#100's implementation, Claude's choices, on the issue as drafted, which the user said to start):
  - Names: `tr.org.pardus.connector` on D-Bus and in polkit, `PardusConnectorError`, and `pardus-connector` as the default cable prefix, which was `pact`. The version is 0.2.0, so that an empty package `pact` 0.2.0 counts as an upgrade. There is no command `pact` any more.
  - NetworkManager's connections keep their UUIDs, so the text that `profile_uuid` makes them from still starts with `pact/`. Changing it would lose every connection.
  - Packages: `pardus-connector` has `Breaks` and `Replaces: pact (<< 0.2.0~)`. The transitional `pact` (section `oldlibs`) only depends on it, so `apt upgrade` moves a PC over by itself where both come from a repository.
  - Installed for the first time, `postinst` stops `pact`'s units and runs `pardus_connector.upgrade`: it backs up every file, renames the directories, rewrites the paths in the profiles, and gives the NetworkManager connections their new name and paths without restarting them. Every step can be repeated. If one fails, the installation stops with the reason, and `dpkg --configure -a` goes on from there.
  - `/var/lib/pact` stays as a link to the new directory, until `pardus-connector` is purged. **Measured on Debian 13 (2026-12-24):** wpa_supplicant keeps the paths it got when the connection was activated, and opens the files again after a login that failed. Without the link every later login then failed too, while NetworkManager still showed the connection as active; with it the next one succeeded. Connections that couldn't be changed, because their profile can't be read or NetworkManager wasn't running, also work through it until the next `apply`.
  - Purging `pact` 0.1.0 after installing only the new package's file runs `pact`'s own script, which deletes that link. The README says to reboot or reconnect before that.
  - Not taken over, as the README says: an administrator's own polkit rules for `tr.org.pardus.pact.*`, changes to `pact.service`, and a disabled `pact-renew.timer`.
- CI (GitHub Actions) runs the tests inside a Debian 13 container with those system packages, builds the `.deb` files and attaches them to a GitHub release. Getting them into the Pardus repository is a separate step.
  - Proposed (#71's implementation, Claude's choices): one workflow, `.github/workflows/ci.yml`, on every pull request, on `main` and on `v*` tags. Three jobs: Python 3.13 in a Debian 13 container with the system's packages (`python3-gi`, `python3-impacket`, …) in a venv that sees them, run as an ordinary user, plus `msgfmt --check` on `po/tr.po`; Python 3.12 on GitHub's Ubuntu 24.04, whose own Python is 3.12, in a venv as `CONTRIBUTING.md` describes, with `python3-dev` added for that Python's headers; and the package, built as an ordinary user in a Debian 13 container, checked by `lintian --fail-on error`, installed with `apt` there and run once. `.github/no_skips.py` fails a test job if pytest skipped anything. The GUI's tests (#118) run in both, with a real window on a screen that nobody sees (`Xvfb`, which they start themselves), GTK 4.18 and 4.14, and a stand-in for the daemon. So do the TUI's (#119), with Textual 2.1.2, in Textual's test mode and in pseudo-terminals, and with a stand-in for polkit. The package job also checks that `debian/changelog` has `pyproject.toml`'s version. A `v*` tag runs a fourth job that needs the other three, checks that the tag names the package's version, and attaches the `.deb` to a new GitHub release with `gh`; only that job may write. Actions are GitHub's own, pinned to a commit.
- In a development venv, a constraints file pins Debian 13's versions. PyGObject compiles under pip and needs system development packages (GObject introspection and cairo headers), so the GUI may be easier to develop in a Debian 13 / Pardus 25 VM or container.

### 3.5 Languages
**Decided (Q27):** pardus-connector speaks **English and Turkish**, and the language can be set. It picks the language in this order:
1. **Settings:** the language set in pardus-connector's settings.
2. **Locale:** the system locale, if it is English or Turkish.
3. **English**, otherwise.

**Decided (2026-12-24):** the user confirmed this order. A language set by hand is `tr` or `en`; otherwise pardus-connector uses the locale's language if it is Turkish or English, and English if it is neither. All of it is in the code: the locale part (#24), the CLI's `--language` (#58) and the settings files (#101).

**Decided (Q100):** the connector developer guide (#122) is in English and Turkish.

**Proposed:**
- English source strings with a Turkish translation, through gettext: Python's standard `gettext` module, `.po` files in `po/`, and compiled `.mo` files installed under `/usr/share/locale/`. Pardus apps and GTK use the same mechanism, and it needs no extra dependency (`gettext` is only needed at build time and is in the Pardus repositories).
- The setting is `language = auto | en | tr`, defaulting to `auto`, which means steps 2–3. **Decided (Q73):** it is set with the `--language` option or in a settings file. **Decided (Q76):** both files hold it, the system-wide one and a user's own, and a user's own setting overrides the system-wide one. `--language` overrides both for one command *(Claude's reading: Q73 named it, and it applies to one command)*.
  - As approved in #101, by starting it as drafted *(Claude's reading of "#101")*: the setting is in a section `[general]`. The user's file is `$XDG_CONFIG_HOME/pardus-connector/pardus-connector.ini`, or `~/.config/pardus-connector/pardus-connector.ini` when that isn't set. Only `[general] language` counts there. The file is ignored if someone other than the user or root could change it. `auto` in it falls through to the system-wide file. Something wrong with a file never stops pardus-connector: the CLI prints a warning on stderr, and the next step is used.
  - Proposed (#101's implementation, Claude's choices): a missing file gives no warning, although the issue's text names it among the things that do, because both files are optional. `--language auto` means the locale, whatever the files say. A file is read only if the steps before it gave no language, so nothing is warned about that wasn't needed. The CLI names the settings that don't count in the user's file, while unknown ones in the system-wide file are left to the daemon's log. The user's file may be writable by their own private group (their main group, with their name and nobody else in it), because Debian gives local users umask `002`; access lists aren't looked at. As with profile files, it can't be a symlink. Pressing Tab prints no warnings. With `sudo`, root's own file counts. `settings.choose_language()` gives the language and the problems, for the TUI and the GUI too.
- The locale is read the standard way: the first supported language found in `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` or `LANG`, using only the language part (`tr_TR.UTF-8` → `tr`).
- The daemon runs as root with the system locale, while each user may use another language. So the daemon sends errors to clients as a code plus values, and each client shows them in its own language.
- Proposed (#118's implementation, Claude's choices): why a login failed is translated too, although it is a value in an error. pardus-connector's own translation comes first, then NetworkManager's, which its package `network-manager-l10n` installs, because the reason can be any of NetworkManager's many. Seen on Pardus 25: that one calls a cable's carrier a telephone company ("Operatör"), so this text has a translation of ours. A detail in brackets, such as OpenSSL's, stays in English.
- **Decided (Q29): logs are always in English,** whatever the settings or locale. Admins read, search and share the journal, and one language keeps that simple.
- **Connector texts — Decided (Q41):** field labels, help texts and `validate()` problems are English source texts marked for gettext. Each connector names its gettext domain (`pardus-connector` for pardus-connector's own), so a third-party `.deb` ships its own translations. Each client translates them into its user's language. A `Problem` becomes a template plus values, like `PardusConnectorError`, so values are never part of the text to translate. Decided by approving the drafted issues (2.6) *(Claude's reading of the answer)*. The issue is #24.

---

## 4. Workflow — Decided

### 4.1 Issues first
No code is written directly. Every change starts as a GitHub issue on `mshemuni/pardus-connector` and is solved later. The PR that solves an issue says `Closes #N`.

### 4.2 "Ship it"
When the user says **"ship"** or **"ship it"** (plain words, not the `/ship` command):
1. Test the code locally.
2. Create a new branch.
3. Commit and push to that branch.
4. Open a pull request.
5. Merge the pull request. Merge method: **squash** (Decided, Q8), so each pull request becomes one commit on `main`.
6. Delete the branch.

If the tests fail, stop and report instead of merging.

### 4.3 This file
- `todo.md` is committed to the repo.
- Every decision gets a line in [History](#history), newest first.
- Every choice still to be made goes under [Open questions](#open-questions). Once answered, it moves into the design and gets a History line.

---

## 5. Todo

### Now
- [x] Share the existing working code (in git-ignored `data/`; summary in 1.4)
- [x] Answer the open questions
- [x] Create the first GitHub issues:
  - [x] #6 Ignore `.idea/` in `.gitignore` (the line is commented out at the moment)
  - [x] #7 Project scaffolding: `pyproject.toml`, `src/pardus_connector/`, pytest, a smoke test
  - [x] #8 Document the package and `utils.py` convention in `CONTRIBUTING.md`
  - [x] #9 Root `pardus_connector/utils.py`: base `Fixer` and `Checker`, empty for now (`Fixer.number` dropped: only an example)
- [x] Create the next issues:
  - [x] #15 `PardusConnectorError` exception classes
  - [x] #16 Back up system files before pardus-connector changes them (needs #15)
  - [x] #17 Auth connector base class and `EapSettings`
  - [x] #18 Supplicant backend base class and NetworkManager backend (`nmcli`) (needs #15, #16, #17)
- [x] Create the next issues:
  - [x] #24 Translations: gettext, language choice and translatable connector texts
  - [x] #25 `NoAuth` connector (needs #24)
  - [x] #26 `UserPassword` connector (PEAP and TTLS) (needs #24)
  - [x] #27 `Certificate` connector (EAP-TLS) and certificate checks (needs #24)
  - [x] #28 Profiles: store pardus-connector's profiles and apply them
  - [x] #29 Check the NetworkManager backend on Pardus 25
- [x] Create the next issues:
  - [x] #36 Connection names: the SSID for Wi-Fi, a prefix for cable
  - [x] #37 Daemon: D-Bus service, and what an ordinary user may do
  - [x] #40 Connection names: add the machine name to machine profiles
  - [x] #41 Switch between machine and user authentication at login and logout (needs #37)
  - [x] #48 Go back to the machine's connection as soon as the network refuses the user
  - [x] #50 Let users read the certificate files of their own profile (closed as not planned: the answer to Q59 changed)
  - [x] #51 Limit ordinary users to one cable and one Wi-Fi profile
  - [x] #54 Apply the profile limit to administrators too
- [x] Create the next issue:
  - [x] #58 CLI: the `pardus-connector` command
  - [x] #60 CLI: a clear message when PyGObject is missing, and venv setup docs
  - [x] #65 Development venv: PyGObject 3.50.2 leaks open files
- [x] Solve the next issues:
  - [x] #61 Certificate store: keep enrolled certificates and switch between them safely
  - [x] #62 AD CS client: request a machine certificate over RPC
  - [x] #63 Enrolled certificate connector, with automatic renewal (works with a real AD CS and network; the daily timer renewed by itself in the lab)
- [x] Solve the next issues:
  - [x] #70 Debian package: install pardus-connector on Pardus 25 (installs the timer that the last test of #63 needs)
  - [x] #71 CI: run every test on Debian 13 and build the package (the package part needs #70)
  - [x] #72 `pardus-connector fix dns-hostname`: correct a short `dNSHostName` in Active Directory
  - [x] #80 Only a user can create a profile for themselves (Q69)
  - [x] #81 Tell the user how to give a password profile its new password (Q70)
  - [x] #83 Refuse a named user's certificate profile where NetworkManager checks file access (Q65)
  - [x] #90 Let a named user read the public certificates of their own profile (needed where NetworkManager checks file access)
  - [x] #73 Put the old certificate back when a network refuses the new one later
  - [x] #75 Renew a certificate after a share of its lifetime, 90% by default (lets #63's last test run: with a small share, a day-old certificate is due)
- [x] Build a virtual test lab for what is left of #63, #72 and #73. It is test tooling, kept outside the repo like the earlier test VMs, so it has no issue of its own.
  - **Server VM** (Debian 13): a Samba domain with two domain controllers, a stand-in for AD CS, FreeRADIUS, and `hostapd` as the switch.
  - **Client VM** (Pardus 25.2): the package, joined with `realm join`, with one cable to the switch and one to the server.
  - One script creates, destroys, recreates, resets and checks it, pulls the cables, makes FreeRADIUS or the CA refuse, and starts both VMs at another date.
- [x] Run the checklists of #63 and #73 in the lab, as was done for #72; the results go on the issues
  - [x] #73 (2026-12-24; what it found is fixed, and ran again)
  - [x] #63 (2026-12-24)
- [x] Link the local folder to the GitHub repo
- [x] Solve the next issues:
  - [x] #108 `DirectoryService` connector: log in with a directory account or the computer account (2026-12-24)
  - [x] #109 `pardus-connector fix samba-password`: give Samba a current copy of the machine password (2026-12-24)
  - [x] #113 `DomainLoginSSO` connector: use the password from the domain login (password way) (2026-12-24)
- [x] Check "Later" against the code, and create an issue for everything that is missing (2026-12-25)
- [ ] Solve the next issues, in this order (the user confirmed it on 2026-12-25):
  - [x] #116 `DomainLoginSSO` connector: use a certificate from the domain login (certificate way), and the `auto` choice (2026-12-25)
  - First what the forms need:
  - [x] #117 Front ends: what the GUI and the TUI both need (networks to choose from, a signal for changes, shared parts of the CLI) (2026-12-25)
  - [x] #128 Defaults for the forms, and settings that an administrator locks (2.6) (2026-12-25)
  - [x] #124 Find the CA, the template and the domain controller in Active Directory (the forms of #118 and #119 use it, and #128's defaults come before it) (2026-12-25)
  - [x] #130 Delete users' certificates once they have expired (Q103). Moved before the GUI, as it finishes what is there (2026-12-25)
  - [ ] #125 Read 802.1X and certificate settings from Group Policy. Written and tried in the lab (2026-12-25); waits for a test with real policies made by Windows
  - [ ] #129 Create and update the profiles from Group Policy, as Windows does (needs #125; Q102). Named by the user as next, before the GUI (2026-12-25)
  - Then the front ends:
  - [x] #118 GUI: a window for the profiles (needs #117 and #128). It also leaves room for profiles that can't be changed on the PC, as #129 makes them (2026-12-25)
  - [x] #119 TUI: the profiles in a full-screen terminal (needs #117 and #128) (2026-12-25)
  - [x] #140 The terminal view could crash while the form was open (2026-12-26)
  - Then the rest:
  - [x] #122 Connector developer guide, with an example connector (2026-12-26)
  - [x] #138 Refuse a CA certificate file that is no certificate. The user said to do it before #120 (2026-12-26)
  - [x] #120 EST: request a machine certificate from an EST server (the pilot doesn't need it, as it uses AD CS) (2026-12-26)
  - [x] #121 SCEP: request a machine certificate from a SCEP server (the same; needs a part of #120) (2026-12-26)

### Later (after the open questions are answered)
- [x] Abstract auth connector base class (#17)
- [x] Abstract supplicant backend base class + NetworkManager backend (#18)
- [x] Machine / user profiles and identity switching on login and logout, going back to the machine connection when the network refuses the user (#41)
- [x] Daemon and its D-Bus API: bus name, polkit actions, error names, and what an ordinary (domain) user may do (#37)
- [x] Connection names: the SSID for Wi-Fi, the organization's prefix for cable, with pardus-connector's system-wide settings file to hold the prefix (#36)
- [x] Connectors: `NoAuth` (#25), `UserPassword` (#26), `Certificate` (#27)
- [x] Connector `DirectoryService` (#108)
- [x] Connector `SingleSignOn`: it became two, `enrolled-certificate` (#63) and `domain-login` (#113)
- [x] Certificate enrollment sources: AD CS (#62), renewal (#63), EST (#120) and SCEP (#121)
- [ ] Settings from the domain instead of typing them: from Group Policy (#125). From AD (#124) is done
- [ ] Create and update the profiles from Group Policy, as Windows does (#129, Q102)
- [x] Defaults for the forms, and locked settings (#128, 2.6). Before the GUI and the TUI
- [x] Delete users' expired certificates (#130, Q103)
- [x] Domain-login SSO, password way: the PAM hook and the connector `domain-login` (#113)
- [x] Domain-login SSO: user certificate enrollment (certificate way) and the `auto` choice (#116)
- [x] Choose the final package and import names: `pardus-connector` (Q74), for everything (Q75)
- [x] Rename pact to `pardus-connector`, and upgrade from `pact` 0.1.0 (#100)
- [x] Debian packaging (`debian/`, `dh-python`) of `pardus-connector` (#70); `pardus-connector-gui` came with #118, and `pardus-connector-tui` with #119
- [x] System files in the `.deb`: systemd service, D-Bus policy and activation, polkit policy (all in `system/`) (#70), PAM hook through `pam-auth-update` (#113)
- [x] CI: tests in a Debian 13 container, build the `.deb` files, attach them to GitHub releases (#71)
- [x] Check which runtime dependencies are packaged in Debian 13 (results in 1.8)
- [x] Test user certificate enrollment with the user's Kerberos ticket, with pardus-connector's RPC client (the first step of #116): it works (1.6)
- [x] Certificate store from the existing code: generation directories, atomic `current` switch, `pending` marker, validation before activation (#61)
- [x] Own AD CS RPC enrollment client on `python3-impacket` 0.12 (following certipy's MIT-licensed MS-ICPR code) (#62)
- [x] `pardus-connector fix <problem>` subcommands for known problems: Samba's machine password copy on SSSD joins (Q25) (#109), short `dNSHostName` (Q26) (#72)
- [x] Test `adcli update --login-ccache --host-fqdn` with the machine's own ticket as the `dNSHostName` fix (#72): it doesn't work after a join under the short name (1.4)
- [x] Logging to the journal (#37) and the `PardusConnectorError` exception classes (#15)
- [x] Translations: gettext setup, Turkish `.po` file, language resolution, errors as code + values (#24)
- [x] The language setting in pardus-connector's settings files, system-wide and per user (3.5) (#101)
- [x] CLI, including a `check` that warns when someone who isn't an administrator is in the group `netdev` (Q54) (#58)
- [x] TUI (#119)
- [x] GUI (#118; it shows a refused password profile and asks for the new password, Q70; then the `user-password` connector's `after_refusal` text names the GUI too, Q72)
- [x] Connector developer guide (#122)

---

## Open questions

Numbers are never reused. An answered question leaves this table and gets a History line.

There are none now. The next number is Q108.

---

## History

Newest first. Entries from before the rename (#100) say `pact`, as pardus-connector was called then.

- **2026-12-26**: Wrote #121: the connector `scep-certificate`. certmonger, the plan until then, lost the certificates of Debian's SCEP server, so strongSwan's `pki` took its place (1.8). The choices Claude made are marked Proposed in 1.6 and 1.8. Tried in a copy of the lab on Pardus 25.2, with Debian's `scepserver` and a stand-in with separate certificates for the server, 3DES and approval. A PC got its first certificate, connected, and renewed it through the 802.1X port alone. The daily run fetched the certificates of a first request and of a renewal that had to wait, and the CA issued one certificate for each. After the certificate had expired (the clocks were moved ahead), the daily run got another one with the stored password. The password was only in pardus-connector's own file, and gone with the profile. Not tried: NDES.
- **2026-12-26**: Wrote #120: the connector `est-certificate`, an EST client of its own, and the stored password. The choices Claude made are marked Proposed in 1.6 and 2.6. Tried in a copy of the lab with Debian's `estserver` as the CA, on Pardus 25.2, with and without a domain. A PC got its first certificate, connected, and renewed it through the 802.1X port alone. A request that had to wait was fetched by the daily run, and the CA issued one certificate. After the certificate had expired (the clocks were moved ahead), the network refused the PC, and the daily run got another certificate over a network without 802.1X. An `enrolled-certificate` profile from before still connected and renewed. Found on the way, and corrected: a new certificate was refused if the PC's clock was behind the CA's. Not tried: any EST server other than `estserver`.
- **2026-12-26**: The user said to do #138 now, and then #120. Wrote #138. NetworkManager's own library (1.42 and 1.52) and `load_issuers()` agree on 35 of 36 kinds of file, and on every CA certificate that Debian has, so `load_issuers()` is the check. The one difference is a PEM file with the old label `X509 CERTIFICATE`, which NetworkManager refuses and pardus-connector still takes. The issue said that NetworkManager gets the file even while the server isn't checked. It doesn't, so such a profile works with any file, and the file isn't looked at then.
- **2026-12-26**: CI on #122's pull request found a crash of the TUI that was there since #119. As the user decided, it became an issue of its own (#140) and was fixed before #122 was merged. The TUI ended when somebody gave up on the form before the daemon's answers for it came, or when a part of the form was replaced or closed while it was still being drawn. Late answers are now dropped in `frontends/`, for the GUI too.
- **2026-12-26**: The user said to start #122. Wrote it: the guide in both languages, the example package, and what connectors from other packages were missing: the login to the PC, and a restart of the daemon. The choices Claude made are marked Proposed in 1.3. Followed the guide in a clean Debian 13 container. Tried the example on a copy of the Pardus 25 VM, and in a copy of the lab with a domain user's login. There, the PAM hook was started by hand in place of the login screen. Also as the user asked, created #138: refuse a CA certificate file that is no certificate.
- **2026-12-25**: The user said to start the TUI (#119). Wrote it: the package `pardus-connector-tui`. What the GUI's window decided is now in `frontends/`, and both use it. The choices Claude made are marked Proposed in 1.1 and 2.4. One differs from Q34: the calls to the daemon don't run in Textual's worker threads. Found on the way, and corrected in the GUI too: a network, a name, an owner or a connector stayed marked as wrong after it was corrected, the window could end by itself, rarely, when Python tidied up in the wrong thread (1.1), and after a new profile was refused, the keyboard was in a text instead of the field for the new password. Tried on a copy of the Pardus 25 VM.
- **2026-12-25**: The user said to start the GUI (#118), while #129 waits for real policies. Wrote it: the package `pardus-connector-gui` with the program Pardus Connector. The text after a refused `user-password` login now names it (Q72), and the reasons for a failed login are translated (3.5). The choices Claude made are marked Proposed in 1.1 and 3.5. Tried on a copy of the Pardus 25 VM.
- **2026-12-25**: The user agreed to build #125 now, the part that only reads and shows the policies, and to leave #129 until that was tried with real policies made by Windows. Wrote #125: the method `GetPolicies` and the command `pardus-connector policy`. The choices Claude made are marked Proposed in 1.6 and 2.4. Corrected in 1.6 which of several policies at one OU wins. Tried in a copy of the lab.
- **2026-12-25**: Asked whether to start the GUI, the user answered "129". Claude reads that as #129 before the GUI, and so #125 first, which it needs. Tried in the lab how a PC can read its policies (1.6). `python3-samba` isn't needed for it.
- **2026-12-25**: The user confirmed a changed order that Claude recommended: #130 first, then the GUI (#118). Wrote #130: the daily run deletes users' certificates and keys that have expired. The choices Claude made are marked Proposed in 1.6. Tried in a copy of the lab, with certificates that last a minute or two.
- **2026-12-25**: Wrote #124: the CA, the template, the domain controller and the issuing CA's certificate come from Active Directory when an administrator creates or changes an `enrolled-certificate` profile. New are the method `GetAuthorities` and `pardus-connector certificate authorities`. The choices Claude made are marked Proposed in 1.6 and 2.4. Tried in a copy of the lab, on an SSSD and a winbind join.
- **2026-12-25**: Answered Q107 with option (a): a connector can have its own section of defaults, such as `[defaults domain-login]`, which comes before the others. Built together with #124, as the user asked for both at once.
- **2026-12-25**: Wrote #128: defaults for new profiles and locked settings in the settings file, the method `GetDefaults`, and both in the CLI. The daemon enforces the locks. An IP address for the CA's host or the domain controller is now refused when a profile is saved, after a trial with a Samba domain. The choices Claude made are marked Proposed in 2.4 and 2.6. Tried on a copy of the Pardus 25 VM. Opened Q107.
- **2026-12-25**: Wrote #117: the signal `Changed`, the method `ListNetworks`, and the package `frontends/` with what the CLI, the TUI and the GUI share. The CLI's output stays the same. The choices Claude made are marked Proposed in 2.4. Tried on a copy of the Pardus 25 VM.
- **2026-12-25**: The user confirmed the order of the next issues that Claude recommended: first what the forms need (#117, #128, #124), then the GUI and the TUI (#118, #119), then the rest (#130, #122, #125, #129, #120, #121).
- **2026-12-25**: Created #128 (defaults for the forms, and locked settings), #129 (create and update profiles from Group Policy) and #130 (delete users' expired certificates), and put the answers to Q101 to Q106 into #118, #119, #124 and #125, as the user asked. #125 now only reads the policies and shows them, and #129 changes the profiles. No code is written.
- **2026-12-25**: Answered Q106 with option (a): whether a PC may use 802.1X comes from Group Policy alone, as on Windows, and pardus-connector gets no check of its own. A profile made by hand stays possible. Not chosen: a domain group named in the settings file. Recorded in 1.6. No open questions remain. No code changed.
- **2026-12-25**: Answered Q104 with option (a): profiles with another value than a locked one stay as they are, and `pardus-connector check` names them. Answered Q105 ("As windows"), which is option (b), not the one Claude recommended: following Group Policy is on from the start. The user also pointed out that not every PC is authorized to use 802.1X, and that a domain group, an OU or a GPO could say which ones are. Looked up where a Windows domain says so today: in the policy's scope, in the template's permissions and on the RADIUS server. Found in Samba's source that its list of policies ignores a limit to a group, so pardus-connector has to check that itself. Opened Q106. Recorded in 1.6, 1.8 and 2.6. No code changed.
- **2026-12-25**: Answered Q101 to Q103. Q101 with option (a): the CA, the template and the domain controller are looked up in AD once, when an administrator creates or changes a profile. Q102 ("As windows does"), which is option (b), not the one Claude recommended: pardus-connector creates and updates the profiles from Group Policy by itself. Q103 with option (a): a user's certificate and key are deleted once the certificate has expired and its person isn't logged in. With Q101 the user also decided that default values, such as the CA's address, are kept in a settings file, and that the TUI and the GUI fill them into their forms, or leave them blank without one. They suggested that an administrator could lock a setting to its default, and asked whether that makes sense; Claude thinks so, and 2.6 has the reasons and a proposal. Looked up in Microsoft's documentation what Windows does with these policies (1.6). Found on the way: `ca_host` and `controller` take an IP address, although the login there is with Kerberos, which goes by names. Opened Q104 and Q105. Recorded in 1.6 and 2.6. No code changed.
- **2026-12-25**: Wrote #116: `domain-login` can log users in to the network with a certificate, which a small program in their own session requests with the ticket of their domain login. The choices Claude made are marked Proposed in 1.6, and Q103 is new. 1621 tests pass on Python 3.12 (two skipped there), and all 1637 in the package build on Debian 13 (Python 3.13), whose package passes lintian. Tried first in the lab how a user's ticket behaves (1.6), and then the package on a copy of the lab, at the real login screen. Joined with SSSD: two domain users in turn got a certificate about 2 seconds after their first login and connected with it through one any-user profile, the switch opened the port, and after each logout the machine's connection was back; their next login used the certificate at once; with `auto` and the CA switched off, the password was used, and the certificate at the next login after the CA was back; a certificate that was due was renewed at a login; a new one that the network refused was replaced by the one before; with both refused, each was tried once and the password never; a CA that says no, one that waits for an approval and one that never answers; an account without a UPN, and one whose UPN differs from its name; and a login without the domain. Joined with winbind: `auto`, a second user, and the renewal at a login. Also Xfce with LightDM (SSSD); removing and purging the package while somebody was logged in with a certificate; and NetworkManager 1.58.1 in Debian forky, which checks file access: `certificate` is refused there, and a profile with `auto` can be created (nobody logged in there). Found in the lab and fixed: with a CA that never answers, the person's next login waited 33 seconds for the program of the last one, so its time after a logout is shorter now; and with LightDM the program's first start could be missed, so the second now follows after 3 seconds instead of 10. Not tried: a real AD CS with a template for users, a real machine, and LightDM's unlock.
- **2026-12-25**: Created #124 (find the CA, the template and the domain controller in AD) and #125 (read 802.1X and certificate settings from Group Policy). The user asked whether getting certificates through GPOs was covered, as in the pilot. Checked the pilot again: it asks the CA over RPC, as pardus-connector does, and reads no GPO; an administrator copies the trusted roots out of the policies by hand. Nothing here covered reading either from the domain. The user decided to create both issues; their details are Claude's proposals. Opened Q101 and Q102. Where AD and the policies keep these settings comes from Microsoft's documentation and Samba's source; nothing was tried. Recorded in 1.4, 1.6 and 1.8. No code is written.
- **2026-12-25**: Answered Q98 with option (b): the password for an EST or SCEP server stays on the PC, readable only by root, so that the PC can get a new certificate by itself even after the old one has expired. This is an exception to Q44. Recorded in 1.6, 1.10 and 2.6, and added to #120 and #121 with two limits: the PC must reach the server without the expired certificate, and the server must take the same password again. AD CS's SCEP service doesn't by default (Microsoft's documentation of NDES, not tried). No open questions remain. No code changed.
- **2026-12-25**: Answered Q92 to Q97, Q99 and Q100; Q92, Q93, Q94, Q96, Q97 and Q99 with option (a). Q92: a small program in the user's session asks the CA, so the daemon never gets the user's ticket. Q93: a user's certificate and key stay on the PC after the logout. Q94: in the GUI an administrator can do everything about profiles, while renewing certificates and `fix` stay in the CLI. Q95: neither option, but "Pardus Connector". Q96: pardus-connector gets an EST client of its own. Q97: EST and SCEP are connectors of their own. Q99: nothing is promised to connectors from other packages before version 1.0. Q100: the developer guide is in English and Turkish. Recorded in 1.1, 1.3, 1.6, 1.8 and 3.5, and added to #116 and #118 to #122. Q98 stays open: the user asked what EST is, and took the password for the one that a domain user logs in with. So 1.6 now explains EST and SCEP, and Q98 is in plainer words. Claude now recommends doing both last, because the pilot uses AD CS and needs neither. No code changed.
- **2026-12-25**: Answered Q91 ("No fingerprint support for now"), which is option (a): the hook stays on `pam_exec`, and what that means on a PC with a fingerprint reader is written down in 1.6 as a known limit. Not chosen: a small PAM module of pardus-connector's own, which never asks for a password but makes the package depend on the architecture. No code changed.
- **2026-12-25**: Checked "Later" against the code and created an issue for everything that is missing, as the user asked ("Check it and create all issues first"): #116 (user certificates and `auto`), #117 (what the GUI and the TUI both need), #118 (GUI), #119 (TUI), #120 (EST), #121 (SCEP) and #122 (connector developer guide). Their details are Claude's proposals, and Q92 to Q100 were opened for what the user has to decide. Already done, so ticked: `SingleSignOn`, the package `pardus-connector`, its system files, and CI. Found on the way: `estclient` takes the password only as an argument, `scep-submit` can't be used alone, and `certmonger-session` doesn't fit for AD CS (1.8); the PAM hook gives no login to connectors from other packages (1.6), and the daemon finds a newly installed connector only after a restart (#122). This comes from the code, the manuals and Debian 13's `python3-cryptography`; nothing was tried in the lab. No code is written.
- **2026-12-24**: Wrote #113: the connector `domain-login`, the daemon's part, the PAM hook and its packaging, as version 0.3.0. The choices Claude made are marked Proposed in 1.6, and Q91 is new. 1476 tests pass on Python 3.12 (two skipped there), and all 1492 in the package build on Debian 13 (Python 3.13), whose package passes lintian. Tried on a copy of the virtual lab, at the real login screen. Joined with SSSD: two domain users in turn connected as themselves through one any-user profile, the switch opened the port, and after each logout the machine's connection was back and the password gone; a password the network refused was tried once, not again when unlocking with the same one, and unlocking with the new one connected; an expired password was changed at the login screen, and the new one connected; a login with the daemon stopped, a power cut while somebody was logged in, a local account, `passwd` for a domain user, removing the package while somebody was logged in, logging in without it, and installing it again. Joined with winbind, without `libpam-pwquality`: logins as `LAB\mehmet` and as `mehmet`, and LightDM; a password changed at the login screen was refused at first, as expected there, and the user was logged out before the unlock that should repair it had its turn. No password was found in the journal's messages of pardus-connector, its files or `/var/backups`. Not tried: LightDM's unlock, a fingerprint reader, and a real machine. The switch of the lab keeps a refused port shut for up to a minute, so the machine's connection needed 34 seconds to come back.

- **2026-12-24**: Created #113 (`DomainLoginSSO` connector, the password way of domain-login SSO). The user approved the draft with its proposed defaults, which answers Q86 to Q90; they were asked with the draft, so they were never in the table above. Q86: the password is deleted at logout, and when the daemon starts and that user isn't logged in. Q87: a short name gets the PC's domain, unless the profile names another. Q88: an any-user connection is limited to the person whose password it holds. Q89: only the login screen and its unlock pass on a password. Q90: installing the package turns the PAM hook on. Recorded in 1.6. How PAM, GDM and SSSD behave isn't tried yet; the issue starts with that. No code is written.
- **2026-12-24**: Answered Q85 with option (a): `fix samba-password` may also change `realm`, `security` and `server role` in `smb.conf`, shown before asking. That is how it already works, so no code changed. Recorded in 1.5. The user also decided to publish version 0.2.0 from `main` with the tag `v0.2.0`, with release notes that say what was tested only in the lab.
- **2026-12-24**: Solved #109: `pardus-connector fix samba-password`. Its questions were first tried in a copy of the virtual lab (results in 1.5), then the command itself, with the package built on Debian 13, on a PC joined with `realm join`. Afterwards domain users logged in with their passwords, a computer-account profile connected on the switch, and a second run changed nothing. With the clocks 40 days ahead, SSSD changed the password itself: Samba's copy followed, and the daemon connected with the new password. Faults tried there: a domain controller that is down, adcli failing before the change, a file in `conf.d` that overrides the option, `net` failing after the change, and a keytab that wasn't written. The fourth found a mistake, now fixed: the starter entry counted as a current copy. Tests: 1396 pass on Python 3.13, 1380 on 3.12 (2 skipped). Not tried: Microsoft's Active Directory, a PC with a running Samba server, and a real registration with Ahenk. The choices Claude made are marked Proposed in 1.5; opened Q85 (more settings in `smb.conf` than Q83 names). The Turkish texts need a native speaker's review.
- **2026-12-24**: Solved #108: the `DirectoryService` connector. Tried in a copy of the virtual lab, on an SSSD join and a winbind join: login with the computer account, password changes while connected, a switch that asks again, a restart of the PC, and a domain user with an entered password. The passwords on the SSSD join were changed with `adcli`, not by SSSD's own 30-day change. Tests: 1320 pass on Python 3.13, 1304 on 3.12 (2 skipped). The lab found four things that are now handled: a winbind password that nmcli can't take as text, a refusal that NetworkManager doesn't notice, a password change found at boot before NetworkManager runs, and nmcli's echo cutting a character in two, which made the daemon lose track of about every second winbind change. Details, and what was learned for #109, are in 1.5. The errors name `pardus-connector fix samba-password`, which only comes with #109. The Turkish texts need a native speaker's review.
- **2026-12-24**: Created #108 (`DirectoryService` connector) and #109 (`fix samba-password`), the first issues from "Later". The user approved both drafts with their proposed defaults ("Create both"), which answers Q82, Q83 and Q84 *(Claude's reading of the answer)*. Q82: the daemon watches `secrets.tdb` for a changed computer account password, with the daily run as a fallback. Q83: the fix may correct `workgroup` in `smb.conf`, shown before asking. Q84: a separate one-time service writes the system files, not the daemon. Found while drafting that the `adcli` command planned in 1.5 has to change the machine password to write Samba's copy (from its manual, not tried yet), and that the daily run covers only `enrolled-certificate` profiles today.
- **2026-12-24**: The user decided to close #63 after its last test passed in the lab, as with #72 and #73. A renewal by the timer hasn't been tried with a real AD CS; there, a renewal started by hand worked on 2026-12-21.
- **2026-12-24**: Ran the last test of #63 in a temporary copy of the lab, with the package built from `main`: the daily timer renews without anyone doing anything. Instead of waiting a day, both VMs' clocks were moved, as the user suggested. Before the certificate was due, the timer had nothing to renew. In the first night after it was due, it got a new certificate, and the switch accepted the login with it 3 seconds later. After 11 months off, the timer caught up when the PC started, with a new key, and reached the CA through the 802.1X port only. systemd draws the timer's random delay again each time the clock is set, so the clock was set again until the delay was short; the timer's own settings stayed as they are. Tests: 1212 pass on Python 3.13, 3 skipped. Also found: `tests/test_service.py` fails when it is run alone as root in a container, though not in the whole suite; not looked into.
- **2026-12-24**: Solved #101: the language can be set in the system-wide settings file and in a user's own, as Q73 and Q76 decided. The user picked the issue as drafted. The choices Claude made are marked Proposed in 3.5; the Turkish texts need a native speaker's review. Recorded in 3.5.
- **2026-12-24**: Answered Q81: the lab is enough to close #73, as it was for #72 (Q78). It hasn't been tried with a real switch and RADIUS server.
- **2026-12-24**: Repeated #73's checklist in the lab with the fixes of Q80, and every step passes. The old certificate was back 77 to 79 seconds after the cable was plugged in (steps 3 and 6) or the domain user had logged out (step 8), both when a RADIUS policy refused the new one and when it was revoked (step 6 only with the policy). In step 8 NetworkManager again tried the refused login within milliseconds, and the daemon put the old certificate back all the same. The daily run handles a refusal by a policy like any other (step 4). With no answer, or with the RADIUS server down, the profile stays on the new certificate (step 5). With both certificates refused, the daemon tries each once and stops, while NetworkManager goes on trying the new one every 75 seconds (step 7); once the network accepts it again, only the next daily run notes that. Opened Q81.
- **2026-12-24**: Answered Q80: a missing success after the server's certificate counts as a refusal. Fixed the two cases of #73 that failed in the lab: a refusal by a RADIUS policy, and one after which NetworkManager tries again at once (1.6). The journal is read only until 0.1 seconds after the login ended *(Claude's choice)*, so that NetworkManager's next login doesn't count for the last one. Tests use the messages logged in the lab. Left as it is: a renewal within about 4 seconds of pulling the cable, and a refusal that came while the daemon wasn't running, which it only notices at the next login.
- **2026-12-24**: Ran #73's checklist in the lab, with the package from `main` and two temporary copies of the lab. With a revoked certificate, which FreeRADIUS refuses during the TLS handshake, steps 1 to 6 passed: the old certificate was back about 78 seconds after the cable was plugged in (75 of them are the login's timeout), also after the daemon or the PC had restarted in between; the daily run tried the new one again, and switched to it once it was accepted; with no answer, or with the RADIUS server down, the profile stayed on the new one. Two cases fail, and in both the daily run doesn't help ("nothing to change"), so the machine stays off the network. First, step 3 with a refusal after the handshake (`./lab radius refuse`): the daemon takes it for no answer; opened Q80. Second, step 8: after a domain user's logout NetworkManager tried the refused connection again within milliseconds, and went on every 75 seconds, so the daemon always found it connecting and never put the old certificate back. In step 7 the daemon stopped as it should, but NetworkManager went on trying the new certificate every 75 seconds. Also found: a renewal within about 4 seconds of pulling the cable, before NetworkManager notices, counts as if the new certificate hadn't worked; the next daily run corrects that.
- **2026-12-24**: Answered Q78 and Q79. Q79: `fix dns-hostname` uses `ldapmodify` with the machine's own ticket, instead of adcli (Q30). Q78: the lab is enough to close #72, although its domain is Samba's; it hasn't been tried with Microsoft's Active Directory. Changed #72's code and ran its whole checklist in the lab with the package built on Debian 13. The command corrected the name on both domain controllers in under a second; the password, the key version and the keytab stayed the same; the short service principal names were kept; SSSD was online and a domain user logged in through each controller; the renewed certificate had the full name, and the switch accepted it; a second run changed nothing. AD refusing the name, and refusing one service principal name, were tried there too. Tests: 1145 pass on Python 3.12, one skipped for lack of impacket, and 1160 in the package build on Python 3.13. Also found that logins failed whenever SSSD used the lab's second controller, with either name, because Samba doesn't replicate group policies; the lab's script now copies them. The choices Claude made (adding the names one at a time, the new error) are marked Proposed in 1.4.
- **2026-12-24**: Built the virtual test lab (section 5), as the user asked, with the package of #100. In it, the installed package was refused a certificate because of the short `dNSHostName` that joining with `realm join` had left, got one once the name was right, and logged in to the switch with it. Found that `fix dns-hostname` can't correct the name after such a join, because adcli leaves it alone (1.4); opened Q79. Also found that SSSD 2.10.1 finds no user of a Samba domain in the Turkish locale: it asks for `objectSID`, Samba answers `objectSid`, and the comparison doesn't take `I` and `i` for the same letter there. The lab runs SSSD in the C locale. Measured that the client waits 60 seconds after a refusal before it tries again, and that pulling the cable for a second doesn't shorten this; a new activation of the connection does. The issues' checklists haven't been run yet.
- **2026-12-24**: Decided to note the virtual test lab only here, without an issue *(Claude's reading of the answer)*. First tried whether it can work, in private namespaces on a Pardus 23 PC, with Samba 4.17 as the domain and `python3-impacket`'s version 0.12.0; no VM has been built yet. Samba has no certificate services, so a small stand-in for AD CS was written, with real Kerberos logins and encrypted RPC. pardus-connector's own client, unchanged, got a certificate from it, got a second one as a renewal would, and reported a refusal. `DnsHostName.fix()` corrected a short `dNSHostName`, but only because that trial had joined the machine with its full name (see the entry above). The same `adcli update` call (adcli 0.9.1; Pardus 25 has 0.9.2) changed neither the machine password nor the keytab, and also worked with `/etc` read-only, so nothing there speaks against Q67's answer. Not tried: the systemd service itself, SSSD, and everything that needs the VMs. Opened Q78 (whether Samba is enough to close #72).
- **2026-12-24**: Wrote #100: pact is now `pardus-connector`, version 0.2.0, and takes over what `pact` 0.1.0 left. The choices Claude made are marked Proposed in 3.4. 1138 tests pass on Python 3.12 (one skipped there for lack of impacket), and all 1153 in the package build on Debian 13 (Python 3.13), whose package passes lintian. Upgrading was tried with the released `pact_0.1.0_all.deb` and a local apt repository, on throwaway copies of the VMs with a test 802.1X switch. On Pardus 25.2, a plain `apt upgrade` of 296 packages with a user's profile connected: the connection stayed up as the same active connection, with no event on the interface and no new login at the switch; files and ACLs were the same; the user could use the profile as before, and it connected after a reboot. On Debian 13, also: the machine's profile in use, with an encrypted key; installing only the new file, then purging `pact` with its own script, which changed nothing of the new package; an upgrade that failed halfway, during which the network stayed up and logging in worked, finished by `dpkg --configure -a`; a profile with a mistake in it; NetworkManager stopped during the upgrade; and purging `pardus-connector`, which kept only the backups. The Pardus run found a bug that the runs on Debian hadn't: when another package reloads systemd in the middle of the upgrade, `pact-renew.timer` was left as a failed unit. `postinst` now clears that, tried on both. Recorded in 2.4, 2.5 and 3.4.
- **2026-12-24**: Answered Q76 and Q77. Q76: the language is kept in the system-wide settings file and in a user's own, and the user's overrides it. Q77: the GitHub repository is renamed to `pardus-connector` too; it was renamed the same day, with the user's go-ahead, and the local clone points to it. Created #101 for the language setting; the parts Claude chose are marked Proposed there. Recorded in 3.5.
- **2026-12-24**: Answered Q73, Q74 and Q75. Q73: the language is set by hand with `--language` or in a settings file. Q74: pact is renamed `pardus-connector`. Q75: the rename covers everything: Debian packages, command, Python import name, D-Bus name, polkit actions, systemd units, folders, gettext domain, and the connectors' entry-point group; upgrading from `pact` 0.1.0 moves the old files. Opened Q76 (which settings file holds the language) and Q77 (renaming the GitHub repository). Created #100 for the rename; how upgrading works is proposed there. Recorded in 3.5.
- **2026-12-24**: The user decided to rename pact to a Pardus name (`pardus-*`), and asked for suggestions; opened Q74 (the name) and Q75 (what it changes). The user confirmed the language order of Q27: a language set by hand (`tr` or `en`), else the locale's if Turkish or English, else English. Recorded in 3.5. Opened Q73 (where the language is set by hand). From today, the open issues' tests on real machines (#63, #72, #73) can't be done until further notice.
- **2026-12-24**: Closed #70 and #71, with the user's go-ahead; every item of both is done (on the issues). The first release, `v0.1.0`, is on GitHub.
- **2026-12-24**: Merged #96 (#71's CI) after its run was green, and tagged `v0.1.0` on `main`, as the user decided: the tag's run passed its four jobs and published the first release, "pact 0.1.0", with `pact_0.1.0_all.deb`. That file is byte for byte the package built in the local container (same SHA-256), so the build is reproducible. #71's other item: a throwaway draft pull request (#97) that added one failing test failed in all three jobs on that test (1 failed, 1127 passed), and GitHub showed it as failing; it was closed unmerged and its branch deleted. So every item of #71 has been tried. Then the last item of #70, on a Pardus 25.2 GNOME VM installed from Pardus's own ISO with its debian-installer, unattended, with Pardus's apt sources and a test 802.1X switch as on the Debian VMs (no domain). `apt install` of the release's `.deb` downloaded 63 packages, every one from Pardus's repositories (48 from `pardus`, 15 from `guvenlik`). `pact.service` ran, `pact-renew.timer` was scheduled, and `pact list` answered in English and Turkish. NetworkManager is 1.52.1 there and its helper answers 1. A local user logged in on the desktop created a `user-password` (PEAP-MSCHAPv2) cable profile for themselves, checking the server, and it connected; the profile's directory got their `--x` entry. Upgrading to a test `0.1.1` restarted the daemon, and the connection stayed up as the same active connection, with no event on the interface; the ACL and the profile stayed. Downgrading to `0.1.0` worked too. `apt remove` stopped the daemon and the timer and kept the connection up, the profile and its copies; installing again picked the profile up, still connected. `apt purge` backed up pact's connection file to `/var/backups/pact`, deleted the connection, and removed `/etc/pact`, `/var/lib/pact` and `/run/pact`; the VM's own wired connection was untouched. Found while setting the VM up, not a pact problem: the installer's "Wired connection 1" isn't tied to a device, so NetworkManager may put it on another cable.
- **2026-12-22**: Wrote #71, the CI workflow. Its three jobs were run first in local containers like GitHub's (Debian 13, and Ubuntu 24.04 for Python 3.12): 1127 tests pass in each and none is skipped, and the package passes lintian and installs. That found a test that failed under umask `002`, Debian's default for an ordinary user: `test_settings_of_an_unknown_connector_are_not_shown` made its profile directory group-writable, so pact rightly refused to read it. The package build runs with `022`, which hid it. The test now makes the directory `0700`, as the other tests do. The choices Claude made are marked Proposed in 3.4. A release from a test tag isn't tried yet, as it would publish a release on GitHub.
- **2026-12-22**: Tried the rest of #70 without a domain. Upgrading: on a Debian 13 VM with a test 802.1X switch, with a user's cable profile connected, a test `0.1.1` installed over `0.1.0` restarted the daemon, and the connection stayed up as the same active connection; the profile, its copies and their ACL stayed, and switching users still worked. Dependencies: on a fresh Debian 13 VM whose only apt sources are Pardus 25's (`yirmibes`, `yirmibes-deb`, `guvenlik`), all 87 packages pact needed came from Pardus, and pact ran. A Pardus 25 VM installed from its ISO wasn't tried. Where each item of #70 stands is on the issue.
- **2026-12-22**: Closed #83 and #90, with the user's go-ahead; every item of their checklists is done. The last two: for #90, an `enrolled-certificate` profile for a CA that doesn't exist made pact create `/var/lib/pact/certificates` as `700`, which it stayed after `systemctl restart pact`, with `/var/lib/pact` `711`. For #83, a named user's certificate profile works where NetworkManager has no fix: tried on a Debian 13 VM with Pardus 25's NetworkManager 1.52.1, whose helper exits 1, not on Pardus itself, with the same test network. The user in front created an EAP-TLS profile with their own certificate and key; `pact check` found no problems and it connected. Its key and client certificate copies stay root-only. It disconnected when another user was in front and connected again when they came back.
- **2026-12-22**: Tried #83 and #90 on a Debian testing VM with NetworkManager 1.58.1, which has the fix, and pact's package from main. The VM has no domain: hostapd's own EAP server on a veth pair (PEAP-MSCHAPv2 and EAP-TLS) with a test CA, and local users. Apt brought every dependency of the package there. #83: the helper (`/usr/libexec/nm-daemon-helper`) exits 2. A named user's certificate profile is refused on `client_cert` and `private_key`, in English and Turkish, and a PKCS#12 file on `client_cert`. A profile saved while a stand-in helper answered 1 (pact asks `/usr/lib/NetworkManager/` first) is listed by `pact check` and refused by `pact apply`, and NetworkManager won't activate its connection: "could not read files for private connection … owned by user", on the client certificate, which stays root-only as it may hold the key. Machine and any-user certificate profiles still connect, and a named user's password profile that checks the server connects with #90. #90: that profile's CA copy has the user's `r--` entry and its directory their `--x` entry; the user can read the copy but not change, rename or delete it, or list the directories, and another user can do neither. `/var/lib/pact` stays `711` after a restart. Machine and any-user copies have no ACL. `pact apply` puts a missing ACL back without restarting the connection. Another user can't take the profile unless they also have the administrator right; with it, the ACL moves to them (decided to keep, 2.4). Not seen: `/var/lib/pact/certificates` being `700`, which needs an enrolled certificate. Every other item of both issues is done except #83's certificate profile on Pardus 25, which needs a user certificate from the organization's CA.
- **2026-12-22**: Tried #83 and #90 on the domain-joined Pardus 25 PC (Pardus 25.2, NetworkManager 1.52.1, without the fix), with pact's package. #83: NetworkManager's helper there is `/usr/libexec/nm-daemon-helper` and answers 1 to `read-file-as-user`. #90: the domain user logged in on the desktop created a `user-password` profile (PEAP-MSCHAPv2) for themselves, checking the server with a CA certificate, and it connected. Both `root` and another local user were refused when creating it for them (#80); as that user, from `su`, polkit asked for their own password. The CA copy had `user:<uid>:r--` and the profile's directory `user:<uid>:--x`, both owned by root with nothing for others. The user could read the copy but not list the directory, so a `*` in a path under it never matches for them. Another user could do neither. `/var/lib/pact` and `/var/lib/pact/files` were `711`. Not tried on Pardus 25: a named user's certificate profile (#83), which needs a client certificate for that user. Both issues stay open for the tests on a VM whose NetworkManager has the fix.
- **2026-12-22**: Wrote the Debian package for #70 (`debian/`); #70 stays open until the rest is tried on a Pardus 25 PC. In a clean Debian 13 container: the package builds, all 1016 tests pass during the build, and `lintian --pedantic` reports no errors (warnings: no manual page, and the Python script in `postrm`, which is overridden). Installing it with `apt` brought every dependency, enabled `pact.service` and `pact-renew.timer`, and `pact --help` worked in English and Turkish. A purge with a stand-in `nmcli` deleted exactly pact's three connections, backed up their files and removed `/etc/pact` and `/var/lib/pact`. The choices Claude made are in 3.4. Then installed on a domain-joined Pardus 25 PC that ran the pilot: `apt install ./pact_0.1.0_all.deb` removed `pardus-8021x` (Conflicts), and with it the pilot's renewal timer; its connections stayed up. `pact.service` ran, `pact-renew.timer` was scheduled, and `pact list` answered in English and Turkish. Every dependency was already on that PC, so a fresh Pardus 25 still has to show that `apt` brings them. `apt purge pact` there removed the units, the system files, `/etc/pact`, `/var/lib/pact` (with the certificate from the #63 test) and `/run/pact`, and kept `/var/backups/pact`; pact had no profiles, so no connection was deleted, and the pilot's stayed up. `pardus-8021x` stays removed. After merging #80, #81, #83 and #90, the package depends on `acl` (#90 calls `setfacl`); rebuilt in the container, all 1127 tests pass during the build, the ACL tests included, and lintian's only warning is the missing manual page. That package, on the same PC: NetworkManager's helper is `/usr/libexec/nm-daemon-helper` there and answers 1 to `read-file-as-user` (#83). A machine Wi-Fi profile with the `enrolled-certificate` connector got a new certificate from the CA and connected, with the pilot's settings; the first try logged in but got no DHCP answer in 45 seconds, and `pact connect` a minute later worked, so it was the network. `apt install --reinstall` (the scripts an upgrade runs) restarted the daemon and the Wi-Fi stayed connected. `apt remove` kept the connection up, the profile and the certificate. `apt purge` backed up pact's connection file to `/var/backups/pact`, deleted the connection, and removed `/etc/pact`, `/var/lib/pact` and `/run/pact`; NetworkManager then went back to the pilot's Wi-Fi. Not tried yet: an upgrade to a higher version, and `apt` downloading the dependencies itself on a fresh Pardus 25.
- **2026-12-22**: Wrote #90: a named user can read the public certificates of their own profile's copies, through an ACL entry for their account set with `setfacl`, and pass through the directories above, which nobody else can list. Private keys and every copy of machine and any-user profiles stay root-only. Checked on the test PC (Pardus 25.2): `acl` is installed, pulled in by `colord` and `libsane1`. The test on a VM whose NetworkManager has the fix is still needed, so #90 stays open. Recorded in 2.6.
- **2026-12-22**: Wrote #83, with fakes. NetworkManager's source shows that the fix for CVE-2025-9615 is in 1.52.2, 1.54.3, 1.56 and 1.58, and that it reads the CA certificate as the user too, not only the client certificate and key. So a named user's password profile that checks the server would also stop working. The user decided that a user can read public certificates, such as their profile's CA certificate; created #90 for that. pact tests for the check by asking NetworkManager's helper whether it knows `read-file-as-user`, which reads no file. On this machine (Pardus 23, NetworkManager 1.42.4) the helper doesn't know it. The tests on a VM with the fix and on Pardus 25 are still needed, so #83 stays open. Recorded in 2.6.
- **2026-12-22**: Answered Q71 and Q72 with option (a). Q71: `SERVER_FIELDS` stays in `connectors/server.py` as an exception to 3.1, since moving it would make an import loop. Q72: the text after a refused `user-password` login doesn't mention the GUI until the GUI exists; then it does. Recorded in 2.6, 3.1 and the GUI task.
- **2026-12-22**: Solved #81: when the network refuses a user profile's login, the daemon's log says what to do, and `pact status` and `pact check` show it too. For a `user-password` profile: "If your password changed, enter the new one with `pact change <profile> --ask-password`." A network that doesn't answer gets no such text. The user approved the issue's proposed parts ("Start #81"). Opened Q72 (whether the text names the GUI before it exists). Recorded in 2.6.
- **2026-12-22**: Solved #80: a profile for a named user can be created only by that user (Q69). The user approved the issue's proposed parts ("Start #80"): moving a profile to another user counts as creating, and the error names the user. The daemon refuses before polkit asks for a password, and again when it is the change's turn. Tests that had an administrator or `root` create a user's profile now have the user do it. Recorded in 2.4 and 2.6.
- **2026-12-22**: Solved #86: every constant and enum moved into its package's `utils.py`. The user decided: a lock or a set of listeners stays in its module; a value used twice is defined once (`DBUS_PROPERTIES` in `pact/utils.py`; `IN_USE` and `LOGIN_ERRORS` in `backends/utils.py`, next to `State`, because the root `utils.py` can't import from a subpackage); every module imports the enums from `utils`, and `base.py` no longer re-exports them; tests aren't covered. Recorded in 3.1. Opened Q71 (`SERVER_FIELDS`, which can't move without an import loop).
- **2026-12-22**: Answered Q66 and Q67 with option (a). Q66: the daemon doesn't protect itself against PyGObject versions that leak a client's files until Pardus gets one; `test_no_file_stays_open` would show it. Q67: the daemon may not write `/etc/krb5.keytab` unless adcli fails without it on the pilot machine (#72). Recorded in 1.4 and 2.4.
- **2026-12-22**: Answered Q65: no version limit on NetworkManager in pact's package. Where NetworkManager checks that a user can read their connection's files (the fix for CVE-2025-9615), pact refuses a named user's certificate profile with an error that says why. A certificate held in the connection itself (a blob) is to be checked later. Created #83. Recorded in 2.6.
- **2026-12-22**: Answered Q70 with option (c): for a `user-password` profile, the log and the error say to enter the new password with `pact change --ask-password` or in the GUI, and the GUI asks for it once opened. Created #81 for the message part; the GUI part is noted in the GUI task. Recorded in 2.6.
- **2026-12-22**: Answered Q68 and Q69. Q68: with a tray icon, a window would ask for the new password; pact has none (Q10), so it logs that the user must log in again. Q69: only the logged-in user can create a profile for themselves, not an administrator or `root`. Created #80 for Q69. Opened Q70 (what "log in again" does for a `user-password` profile). Recorded in 2.6.
- **2026-12-22**: Answered Q64: administrators don't set up profiles for users; each user creates their own, with an administrator or the UI guiding them. A user profile stays its user's, as today. Root isn't used on the PCs, which are managed through Active Directory. Opened Q68 (getting a changed password into a password profile; the user suggested asking again, or telling the user to log in again) and Q69 (whether to enforce Q64). Recorded in 2.6.
- **2026-12-22**: Wrote #73: a profile that got the new certificate while it wasn't in use goes back to the certificate it last logged in with if the network refuses the new one later. Tests use fakes: the cable plugged in later, a user's connection in use, a refusal, no answer, an expired old certificate, both refused, and a restart in between. It isn't finished until it has been tried on a VM with a test switch. The choices Claude made are marked Proposed in 1.6.
- **2026-12-22**: Wrote #72, `pact fix dns-hostname`, with tests that use fake tools. It isn't finished until `adcli update` has been tried on a domain-joined test machine with a short `dNSHostName` (Q30). The choices Claude made are marked Proposed in 1.4. Opened Q67 (whether the daemon may write the keytab).
- **2026-12-22**: Solved #75: the `enrolled-certificate` connector's `renew_days` is replaced by `renew_at`, the share of the lifetime in percent after which a certificate is renewed, 90 by default. Recorded in 1.6. Unit tests only; not yet tried on a real PC.
- **2026-12-21**: Solved #62, and tried #63 on a real network: a domain-joined Pardus 25 PC with Debian's `python3-impacket` 0.12.0, a real AD CS and WPA2-Enterprise Wi-Fi. These worked: requesting a machine certificate, which passed the store's checks; connecting with it (EAP-TLS); using the stored certificate again after the profile was deleted and pact reinstalled, without asking the CA; `pact certificate renew`, after which Wi-Fi reconnected; and a domain user's own profile with a username and password (PEAP-MSCHAPv2), while the login screen was in front of their session. #63 stays open: the renewal was started by hand, and the daily timer wasn't installed. Also not tested: cable through pact, returning to the machine's connection when the user logs out, and a refusal by the CA or the network. Seen on the way: deleting a password profile leaves the password in its root-only backup in `/var/backups/pact`, as Q47 and Q60 decided; it was deleted by hand.
- **2026-12-21**: Created the next issues: #70 (Debian package), #71 (CI), #72 (`pact fix dns-hostname`) and #73 (the old certificate back after a later refusal). Claude chose which ones come next. The package's dependencies and what removing it does, and the options of `pact fix`, are proposed.
- **2026-12-21**: Wrote the enrolled certificate connector and its renewal for #63; it isn't finished until a domain-joined Pardus 25 machine has enrolled, connected and renewed with a real AD CS. The choices Claude made are marked Proposed in 1.6. The tests use a fake CA, clock and backend: not due, due, short-lived, expired, refused by the CA, refused by the network, unclear, waiting for approval, PC off for a month, and two profiles sharing a certificate.
- **2026-12-21**: Wrote the AD CS client for #62; it isn't finished until a real AD CS has issued a certificate. The choices Claude made are marked Proposed in 1.6. The tests use a fake CA that speaks RPC, for every answer, a time-out and damaged replies. In a Debian 13 container with Samba as the domain and Debian's `python3-impacket` 0.12.0, these worked: the ticket from the keytab, the check of `dNSHostName` (a short one was refused), finding a port, and the Kerberos login over RPC. Samba has no certificate services and refuses impacket's calls after the login, so an encrypted request was not checked. The code impacket uses for that is the same in 0.12.0 and in the pilot's 0.13.1. Nothing uses the client yet (#63).
- **2026-12-21**: Solved #61: the certificate store and the checks for enrolled certificates (the issuing CA and the machine's full name). The choices Claude made are marked Proposed in 1.6. The tests stop the process before every change to the disk while requesting, switching and rejecting: the old certificate stays in use until the new one has passed every check. Not tested: a real power cut, and a certificate from a real AD CS (#62). Nothing uses the store yet.
- **2026-12-21**: Solved #65: `CONTRIBUTING.md` installs `PyGObject==3.50.0`, the version in Pardus 25. The open files noted under #60 come from a bug in PyGObject 3.50.2, not from pact. With 3.50.0 every test passes on Debian 12, in new venvs with Python 3.12 and 3.13, and a Debian 13 container with Pardus 25's package versions doesn't leak either. Not checked on a Pardus 25 PC. Opened Q66 (whether the daemon should protect itself).
- **2026-12-21**: Solved #60: without PyGObject, `pact` gives a message that names `python3-gi`, in English and Turkish, and exit code 1. `CONTRIBUTING.md` explains the development venv. Compiling PyGObject 3.50.2 with pip was tried on Debian 12 with Python 3.12 and 3.13; the venv with the system's PyGObject was not tried. `test_no_file_stays_open` in `tests/test_bus.py` fails on that machine (GLib 2.74), also without this change: one open file stays behind for every request that carries a file. The cause isn't known yet.
- **2026-12-21**: The user said pact must be able to get and renew certificates. Created the next issues for it: #61 (certificate store), #62 (AD CS client) and #63 (connector and renewal), with the defaults recorded in 1.6.
- **2026-12-21**: Solved #58: the CLI. The choices Claude made are marked Proposed in 1.1. Checked on a throwaway Pardus 25.2 VM (the live image, without a desktop) with `python3-click` 8.1.8 from the repositories, and `hostapd` as the switch. A user outside `sudo` and `netdev`, logged in on a text console, created, checked, changed, connected and deleted their own cable profile without an administrator's password. Creating and changing the machine's profile asked for one in the terminal, and a wrong one was refused. A wrong network password gave a clear message and exit code 1, and the previous settings were back in use. The user's commands worked in Turkish as well. Not checked: Wi-Fi, SSH, a desktop's password window, and certificate profiles. Corrected the "Later" list.
- **2026-12-21**: Created the next issue: #58 (the CLI). Its command names, options and exit codes are proposed. `pact fix` isn't part of it.
- **2026-12-21**: Changed the answer to Q59: no user may read a private key, also not their own profile's; public certificates may be read. Recorded in 2.6. NetworkManager's release notes (1.58) say its fix for CVE-2025-9615 checks access to certificates and keys, so readable public certificates alone aren't expected to satisfy it. The check's source code wasn't read. Closed #50 as not planned, without a code change: every copy stays readable only by root. Opened Q65 (user certificate profiles on those versions).
- **2026-12-21**: Solved #54: the limit of one cable and one Wi-Fi profile goes by who a profile is for, whoever makes the change. Checked on a throwaway Pardus 25.2 VM: `root` was refused a second cable and a second Wi-Fi profile for a user and for itself, and so was an administrator at the screen for their own account. Turning an any-user profile or another user's into a second one was refused too. Machine profiles weren't part of the VM check, only of the tests. A hotspot made with NetworkManager kept running through the login and logout of a user whose Wi-Fi network had been in range just before; without the hotspot, pact did try that network.
- **2026-12-21**: Answered Q63 with none of its options, and changed the answer to Q62: nobody can have a second cable or Wi-Fi profile, also not from an administrator. Other types of connection, such as a hotspot, are left to NetworkManager. Recorded in 2.6. Created #54 to take the exception from #51 out of the code. Opened Q64 (who may change a profile that an administrator made for a user).
- **2026-12-21**: Solved #51: an ordinary user can have one cable and one Wi-Fi profile of their own. Checked on a throwaway Pardus 25.2 VM as a user outside `sudo`, logged in at the screen: creating one of each, being refused a second of each, moving both to other networks, deleting one and creating another, all without a password. Of two requests sent at once, one was refused. `root` could give the user a second cable profile, which the user could then change. Opened Q63 (an administrator's own second profile).
- **2026-12-21**: Solved #48: a user's login ends at the first refusal. Checked with real logins on a throwaway Pardus 25.2 VM. On cable, a refused user is back on the machine's connection after about 5 seconds instead of 49, and correcting the password or logging out right away doesn't wait. 20 switches in a row between two people all worked. On the VM's simulated Wi-Fi, with a small test access point that refuses everyone, the password was sent once; without the change it was sent twice. A login that succeeds on Wi-Fi wasn't checked.
- **2026-12-21**: Answered Q62 with option (a): the limit on profiles applies only to what users create themselves, not to an administrator. Recorded in 2.6 and in #51. No open questions remain.
- **2026-12-21**: Answered Q59 and Q60. Q59, option (a): a user may read the copies of their own profile's certificate and key files. Q60: one cable profile and one Wi-Fi profile per user, and backups are kept indefinitely. Recorded in 1.10 and 2.6, and created #50 and #51 for them. Opened Q62 (whether the limit also binds an administrator).
- **2026-12-21**: Answered Q61 with option (a): pact gives up on a user's login at the first refusal instead of after 45 seconds. Recorded in 2.6, and created #48 for it.
- **2026-12-21**: Solved #41: the daemon switches between the machine's and the user's connection. Checked with real logins on a throwaway Pardus 25.2 VM, with a small test server in place of `hostapd` and `freeradius`: login, logout, two people taking turns, the cable out and in (also during a login), an administrator trying another profile, a changed machine profile, and the daemon stopped and killed. A wrong password was sent once, and the machine's connection came back. Wi-Fi was checked only in the tests with fakes. The choices Claude made are marked Proposed in 2.6. Opened Q61 (how soon to give up on a refused user).
- **2026-12-21**: Solved #37: the daemon, its D-Bus API, polkit rules, client and system files. Checked on a throwaway Pardus 25.2 VM: an account outside `sudo` and `netdev`, logged in at the screen, creates, changes and deletes its own profile without a password, is asked for an administrator's password for the machine's, and can't use another user's connection through `nmcli`; and status says "failed" after logins NetworkManager started by itself were refused or got no answer. The choices Claude made are marked Proposed in 2.4. Opened Q59 (certificate files with newer NetworkManager versions) and Q60 (limits for ordinary users).
- **2026-12-21**: Decided two points that follow from Q58: the daemon starts at boot, and logins NetworkManager starts by itself count too, not only those from `apply`. Recorded in 2.4 and in #37.
- **2026-12-21**: Answered Q58 with option (a), "Use the daemon": the daemon follows NetworkManager's state changes and remembers the last 802.1X result, so status can say "failed". Recorded in 2.4 and added to #37. Proposed with it: the daemon starts at boot. No open questions remain.
- **2026-12-21**: Solved #29: checked the NetworkManager backend on a throwaway Pardus 25.2 VM (NetworkManager 1.52.1, Python 3.13), with ports nobody answers on and a small EAP-TTLS test switch. Wrong there and fixed, with tests:
  - in the plain `C` locale `nmcli` prints `?` for every non-ASCII character, which broke Turkish passwords, SSIDs and the backup of their profiles; pact now uses `C.UTF-8`;
  - secrets with a backslash read back wrong, and one holding the word "Error" was refused;
  - secrets with control characters were stored wrong without an error; they are now refused;
  - a wrong password for the private key gave no error; pact now reads secrets back, and puts the previous settings back if one doesn't match;
  - a failed login raised `CommandFailed`. NetworkManager reports a refusal and no answer the same way, after the full timeout, so pact tells them apart by wpa_supplicant's messages in the journal: `AuthenticationFailed`, which also says when the server's certificate was the problem, or `AuthenticationTimeout` *(Claude's choice of method)*.

  Also confirmed: renaming a connection in use doesn't reconnect it (left open in #36). Opened Q58: `status()` can't tell that a login failed.
- **2026-12-21**: Solved #40: a machine profile's connection carries the short host name, `Corp (pc1)` or `<prefix>-eno1 (pc1)`, and `(machine)` when the system has no usable name. The host name is read at each `apply`, so renaming the machine renames its connections, after a backup and without reconnecting. User profiles are unchanged.
- **2026-12-21**: Created the next issues: #40 (the machine name in connection names) and #41 (switching between machine and user authentication at login and logout).
- **2026-12-21**: Answered Q54 and Q57, both with option (a). Q54: pact accepts that members of `netdev` can read stored passwords through NetworkManager, and `check` warns when someone is in that group without being an administrator. Q57: with two people logged in at once, the connection follows the person at the screen. The drafted switching issue already says so. No open questions remain.
- **2026-12-21**: Drafted the switching issue; not created on GitHub yet. Opened Q57: whose connection is used when two people are logged in at once.
- **2026-12-21**: Raised and answered Q56: on a PC with both machine and user authentication, when the network refuses the user at login, pact goes back to the machine connection. The alternative was to leave the PC without a network. Recorded in 2.6; it belongs to the switching issue.
- **2026-12-21**: Raised and answered Q55, after #36 was merged: a connection's name says who it is for, the machine name for machine authentication and the user name for user authentication. Wi-Fi keeps the SSID and cable keeps the network card, so `Corp (pc1)` and `<prefix>-eno1 (pc1)` *(Claude's reading of "SSID + network card", given in answer to three formats)*. #36 left machine profiles without a name after them, so this needs a small new issue, drafted but not created on GitHub yet.
- **2026-12-21**: Solved #36: connections are named after the SSID, or `<prefix>-<interface>` for cable, plus `(alice)` or `(users)` for user profiles. `pact.settings.load()` reads the prefix from `/etc/pact/pact.ini`; nothing calls it yet, so the daemon (#37) must pass the prefix to the `NetworkManager` backend. A new prefix renames profiles after a backup, without reconnecting; if a change made at the same time fails, the new name stays. Reading files that only root may change moved from `pact.profiles` to `pact.ini`, shared with the settings. `Owner.label` is gone. The names were tried with the real `nmcli` 1.42 in offline mode; renaming a connection in use is still to be checked on Pardus 25 (#29).
- **2026-12-21**: Created the next issues: #36 (connection names and pact's settings file) and #37 (the daemon, its D-Bus API and what an ordinary user may do).
- **2026-12-21**: Answered Q51–Q53 with option (a) for all three, by approving that proposal ("Yes, draft them"). Q51: an ordinary user sees every status and manages their own user profiles; everything else needs an administrator. Q52: the cable prefix names the connection as users see it, `<prefix>-<interface>`. Q53: a profile file others could change is refused, as #28 does. Drafted two issues, connection names and the daemon; not created on GitHub yet. Opened Q54, found while drafting: NetworkManager shows stored secrets to members of `sudo` and `netdev`.
- **2026-12-21**: Answered Q47–Q50. Q47: replaced copies are backed up and kept, readable only by root, as #28 does. Q48: the GUI must work for an ordinary user, most probably a domain user, who is neither a local nor a domain administrator; this drops the proposal that every change needs admin authentication. Q49: left to Claude ("Use common sense"), who chose to refuse a profile file with a secret in it, as #28 does. Q50: Wi-Fi uses the SSID and cable uses the organization's prefix. Opened Q51 (what an ordinary user may do), Q52 (what the cable prefix names) and Q53 (Q48's own question, profile files others could change, which the answer didn't settle). Recorded in 1.1, 1.10, 2.4 and 2.6.
- **2026-12-18**: Solved #28: profiles are stored as root-only INI files in `/etc/pact/profiles/` without secrets, their files copied under `/var/lib/pact/files/`, and applied through the backend. The backend now keeps one NetworkManager profile per target and owner (Q45, Q46) and can read its stored secrets back. Q47–Q50 are implemented with their proposed defaults.
- **2026-12-18**: Opened Q47–Q50 while solving #28, for choices its implementation had to make: backing up replaced copies of certificates and keys (Q47), profile files others could change (Q48), secrets written into profile files (Q49), and how a profile file names its target (Q50). Each is implemented with its proposed default. The other implementation choices are listed as Proposed in 2.6.
- **2026-12-18**: Answered Q45 and Q46, raised while planning #28. Q45: every pact profile gets its own NetworkManager profile (the machine one and each user one), because with one NetworkManager profile per target, switching to a user profile would overwrite the machine's secret, which by Q44 is stored nowhere else. Q46: a user profile is for one named local account or for any user. Recorded in 2.6; #28 needs its text updated, including the backend change.
- **2026-12-18**: Solved #27: `pact.certificates.check_client_certificate()` reads a client certificate and its key (separate PEM or DER files, one PEM file holding both, or a PKCS#12 file) and reports, at most once per part: unreadable files, a missing, unneeded or wrong password, a key that does not match, a certificate outside its validity dates, and one not made for client authentication. The `Certificate` connector reports them on its fields; with one file holding both, that file is the key too. `cryptography>=43` is pact's first runtime dependency (Pardus: `python3-cryptography` 43.0.0). The RADIUS server-check fields moved to `pact.connectors.server`, shared with `UserPassword`. Still to check on Pardus 25 (#29): whether NetworkManager takes a DER key, or a PEM file holding both, as the private key.
- **2026-12-18**: Solved #26: `UserPassword` (`user-password`, "Username and password") for machine and user scope: `method` (`peap-mschapv2` by default, `ttls-pap`, `ttls-mschapv2`), `identity`, `password`, `anonymous_identity`, `ca_cert`, `server_name` and `check_server` (yes by default). While the server is checked, a missing CA certificate or server name is reported on its field. The connector base gained `with_defaults()` and `is_missing()`. Known gaps: choices show as their ids, since `Field` has no per-choice labels; a password with a line break or edge spaces passes `validate()` but the NetworkManager backend refuses it at apply time.
- **2026-12-18**: Solved #25: `NoAuth` (`none`, "No authentication") for machine and user scope, with no settings; `build()` returns `None`, so the backend removes pact's profile. It is the first connector registered in the `pact.connectors` entry-point group in `pyproject.toml`; a development install must be reinstalled (`pip install -e .`) for `discover()` to see it.
- **2026-12-18**: Solved #24: `pact.i18n` with `resolve_language()` (setting, then the locale read as gettext reads it, then English), `translate()` and `N_()`. `PactError.message(language)` and `Problem.message(language)` translate in the client; `str(error)` stays English for logs. `Problem` is now a template plus values and a gettext domain; connectors set `domain` and report their own problems with `self.problem()`. `po/pact.pot` and `po/tr.po` hold the 17 texts so far, including the backend state names; the Turkish needs a native speaker's review. `message()` takes a language rather than a translator, so each text finds its own domain.
- **2026-12-18**: Created the next issues: #24 (translations), #25 (`NoAuth`), #26 (`UserPassword`), #27 (`Certificate` and certificate checks), #28 (profiles) and #29 (the Pardus 25 check of the NetworkManager backend). Ticked the connector and backend base-class items in the Later list, done in #17 and #18.
- **2026-12-18**: Answered Q41–Q44 by approving the drafted issues with their proposed defaults ("Yes, create them") *(Claude's reading of the answer)*. Q41: connector texts are English source texts for gettext, translated by each client, with a gettext domain per connector. Q42: files a profile refers to are copied into a root-only directory under `/var/lib/pact/`. Q43: one root-only INI file per profile in `/etc/pact/profiles/`. Q44: a profile's secrets live only in its NetworkManager profile. Recorded in 2.6 and 3.5. No open questions remain.
- **2026-12-18**: Drafted the next six issues: translations (gettext, language choice, translatable connector texts), the `NoAuth`, `UserPassword` and `Certificate` connectors (the last with certificate checks), profiles (storing and applying them), and the Pardus 25 check of the NetworkManager backend left over from #18. Opened Q41–Q44 for their open choices. Not created on GitHub yet.
- **2026-12-18**: Solved #18: `pact.backends` with `Target` (a wired interface or a Wi-Fi SSID), `State`, `Status` and the abstract `Backend`, plus the NetworkManager backend, which works only through `nmcli`. It adds an extra "disconnected" state (profile exists but is not in use), connects right after `apply` when the cable is in or the network is visible (the pilot relied on autoconnect), and keeps profiles created by the pilot apart from its own. Writing secrets through `nmcli connection edit` is still to be tested on Pardus 25.
- **2026-12-18**: Solved #16: `pact.backup.backup()` copies files to `/var/backups/pact/<date-time>/<original path>` (root-only, keeping content, permissions, owner and timestamps) and raises `BackupFailed` if it cannot. A file that does not exist yet is skipped and logged. `BACKUP_DIR` is in `src/pact/utils.py`.
- **2026-12-18**: Solved #17: `pact.connectors` with `Connector`, `Field`, `Scope`, `EapSettings` and discovery through the `pact.connectors` entry-point group. The root `Checker` gained `is_text`, `is_number`, `is_boolean` and `is_file` for `validate()`. Problem messages are English for now; the Translations issue may give them codes, like `PactError`.
- **2026-12-18**: Solved #15: `src/pact/errors.py` with `PactError` (a code, values and an English message) and `AuthenticationFailed`, `AuthenticationTimeout`, `CommandFailed` and `BackupFailed`.
- **2026-12-18**: Created the next issues: #15 (`PactError`), #16 (backups), #17 (auth connector base and `EapSettings`), #18 (supplicant backend and NetworkManager).
- **2026-12-18**: Answered Q40: backups go to `/var/backups/pact`. No open questions remain; the four drafted issues have no open choices left.
- **2026-12-18**: Answered Q39: when a changed profile fails to connect, pact re-applies the previous settings through `nmcli`, then logs and raises the error. Proposed: read the old settings before the change; on a first `apply` there is nothing to go back to, so pact keeps the new profile and only reports.
- **2026-12-18**: Answered Q38: all secrets, including the domain-login password, are stored in pact's root-only NetworkManager profile, written through `nmcli connection edit` on standard input, never as `nmcli` arguments. Updated 1.5, where the computer-account password's stored copy must be refreshed after it changes, and 1.6, where the login password is no longer memory-only.
- **2026-12-18**: Answered Q37: a connector's `validate()` lists every problem, one per field, instead of stopping at the first.
- **2026-12-18**: Answered Q36: the package layout is flat (`pact/connectors/`, `pact/backends/`, `pact/profiles.py`, …), with no `core/` level.
- **2026-12-18**: Drafted the next four issues: `PactError`, backing up system files, the auth connector base class with `EapSettings`, and the supplicant backend with NetworkManager. Opened Q36–Q40 for their open choices. Found that `nmcli device checkpoint` waits for a confirmation, so the rollback proposal in 1.10 moved to Q39. Fixed a leftover `cepces` reference in 1.5 (dropped in Q23).
- **2026-12-18**: Solved #9: root `src/pact/utils.py` with empty `Fixer` and `Checker`, and a test that they hold only static methods. Tests pass on Python 3.12.1 and 3.13.0.
- **2026-12-18**: Solved #8: `CONTRIBUTING.md` documents the package and `utils.py` convention, both rules from 3.2, and that names in its examples are only illustrations.
- **2026-12-18**: `Fixer.number` was only an example, like `Checker.is_ip` (Q18), and pact may never need it. So #9 gives the root `Fixer` and `Checker` with no methods yet, plus a test that they hold only static methods; Q5's rules stay in 3.3 in case it is ever needed. `CONTRIBUTING.md` (#8) marks its example names as illustrations.
- **2026-12-18**: Solved #7: project scaffolding with `pyproject.toml` (setuptools, version 0.1.0, `AGPL-3.0-or-later`), `src/pact/`, and a pytest smoke test. `pip install -e ".[dev]"` and `pytest` pass on Python 3.12.1 and 3.13.0, including with pytest 8.3.5 (Pardus 25).
- **2026-12-18**: Solved #6: `.gitignore` now ignores `.idea/`.
- **2026-12-18**: Answered Q35: the license is `AGPL-3.0-or-later`. Set it as the SPDX `license` in `pyproject.toml`.
- **2026-12-18**: While solving #7, found that `LICENSE` doesn't say "v3 only" or "v3 or later". Opened Q35; `pyproject.toml` lists only the license file until it is answered.
- **2026-12-18**: Created the first GitHub issues: #6 (ignore `.idea/`), #7 (project scaffolding), #8 (`CONTRIBUTING.md` convention), #9 (root `utils.py`). Each box is ticked when its PR merges.
- **2026-12-18**: Decided: the two rules in 3.2 are part of the convention and go into `CONTRIBUTING.md`. They are that a parent's `utils.py` never imports from its subpackages, and that static methods can't see a subclass's overrides, which is an accepted limitation.
- **2026-12-18**: Answered Q8: "ship it" merges pull requests with squash. No open questions remain.
- **2026-12-18**: Answered Q34: pact uses Gio/GDBus through PyGObject for D-Bus everywhere (daemon, CLI, TUI, GUI); the TUI calls it from Textual worker threads. No separate D-Bus library.
- **2026-12-18**: Decided how pact changes the system: avoid editing system files by hand and use the system's tools; change the network through `nmcli`; back up every system file before it is modified. This replaces the earlier libnm proposal. Added the proposed details (section 1.10): backups under `/var/backups/pact/`, `nmcli` checkpoints, and format-aware edits plus `sssctl config-check` where no tool exists.
- **2026-12-18**: Answered Q7: clients talk to the daemon over D-Bus. Proposed the system bus name `tr.org.pardus.pact` (Pardus naming), a `Type=dbus` systemd service with activation, polkit authorization, and D-Bus error names for `PactError` codes. Checked that polkit, dbus and the Python D-Bus libraries are in the Pardus 25 repositories. Opened Q34 (which D-Bus library).
- **2026-12-18**: Answered Q6: the section 2 architecture is confirmed. pact doesn't reimplement 802.1X; connectors and backends are separate plug-in points; connectors describe their own settings; a root daemon serves thin CLI/TUI/GUI clients. The interface sketches and package layout stay Proposed. Proposed NetworkManager as the only backend for now.
- **2026-12-18**: Answered Q17: pact is not a network manager and handles only 802.1X. Open and WPA-Personal Wi-Fi stay with NetworkManager; "No authentication" means pact removes its own 802.1X settings. Proposed that pact's profiles use automatic IP settings, with anything else left to NetworkManager.
- **2026-12-18**: Answered Q28: fresh installs only; pact doesn't import pilot (`pardus-8021x`) installs. Removed the import todo item. Proposed `Conflicts: pardus-8021x` and a `check` warning about leftover pilot NetworkManager profiles.
- **2026-12-18**: Answered Q31: the short-`dNSHostName` fix never runs automatically; pact asks yes/no first. Proposed: ask only where a person can answer (CLI in a terminal, TUI, GUI), otherwise log and suggest `pact fix dns-hostname`; drop the pilot's `repair_short_dns` setting.
- **2026-12-18**: Answered Q33: no change is proposed to the Ahenk project; pact's adcli fix (Q30) handles short `dNSHostName` values.
- **2026-12-18**: Answered Q32: pact can't prevent a short `dNSHostName`, because it runs after Ahenk, which is what joins the machine to the domain. The adcli fix (Q30) handles it. Opened Q33 (whether to propose the FQDN change to the Ahenk project).
- **2026-12-18**: Answered Q30: a short `dNSHostName` is fixed with `adcli update --login-ccache --host-fqdn` using the machine's own ticket (way 2). It does what the pilot's code does, but with the tools instead of by hand. It must be tested on a pilot machine before it replaces the pilot's code. Opened Q32 (also prevent it at the source).
- **2026-12-18**: Correction, after the user pointed out it was never decided. Q26 only decided to *keep* the `dNSHostName` repair; Claude had closed it without asking how and when. Opened Q30 (how) and Q31 (when). Also relabeled 3.2 as Proposed (the user never decided those rules), marked five decisions that are Claude's reading of an answer (Q5 error rules, Q9 `src/`, Q12 per profile, Q19 `pact`, Q21 no libadwaita), and corrected the note on labels: Proposed items are not decided.
- **2026-12-18**: Answered Q29: journal logs are always in English, whatever the language setting or locale.
- **2026-12-18**: Answered Q27: pact speaks English and Turkish, and the language can be set. It picks one in this order: settings, then the system locale (if English or Turkish), then English. Proposed gettext, a `language = auto | en | tr` setting with a CLI `--language` override, and errors sent from the daemon as code + values so each client translates them. Opened Q29 (log language).
- **2026-12-18**: Answered Q26: keep the short-`dNSHostName` repair, since it works. Without CA access there's no other way: the certificate name comes from AD. Proposed doing it through `adcli update --host-fqdn` with the machine's own ticket (the computer account's "Validated write to DNS host name"), following the Q25 report-and-suggest pattern, and preventing it by setting the FQDN before Ahenk joins.
- **2026-12-18**: Answered Q25: a missing Samba password copy isn't a blocker. Certificate-based machine auth needs only the keytab, and the existing code works that way. The target machines are joined with Ahenk, which uses `realm join` (SSSD) and rewrites `sssd.conf` from a template without the option. pact reports the problem and suggests a fix subcommand every time it finds it. Proposed `pact fix <problem>` as the general pattern.
- **2026-12-18**: Answered Q23: pact writes its own AD CS RPC enrollment client instead of using `certipy-ad`. Dependencies come only from the Pardus repositories; if nothing there does the job, we write our own code; wheels are bundled only when there is no other choice. Checked that everything pact needs, including `python3-impacket` 0.12, is in Pardus 25's `yirmibes-deb`, and that certipy implements MS-ICPR itself on impacket, so no wheels are needed. `cepces` is dropped.
- **2026-12-18**: Read the existing code: `pardus-8021x` 0.3.0, kept in git-ignored `data/`. It does machine EAP-TLS on wired and Wi-Fi, with a certificate from AD CS over RPC (`certipy-ad` in a venv), a validated, generation-based certificate store, `nmcli` profiles and a daily renewal timer. Wrote its summary and what pact takes from it into 1.4. Reframed Q23 as the choice of AD CS client, and opened Q26 (writing to AD), Q27 (message language) and Q28 (migrating pilot machines).
- **2026-12-18**: Added `data/` to `.gitignore` at the user's request. It holds the existing code and one organization's settings and certificates, which must never be committed.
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
