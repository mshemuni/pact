# pardus-connector
Pardus Connectivity

pardus-connector manages 802.1X network authentication on Pardus, on cable and Wi-Fi, for the machine and for its users. It is in development. The design is in [todo.md](todo.md).

## Installing

pardus-connector is installed from its Debian package, for Pardus 25. Build it as [CONTRIBUTING.md](CONTRIBUTING.md#debian-package) says, then install it with its dependencies, which all come from the Pardus repositories:

```bash
sudo apt install ./pardus-connector_0.3.0_all.deb
```

The window is in a package of its own, because it needs GTK 4. A PC without it has the daemon and the command only:

```bash
sudo apt install ./pardus-connector_0.3.0_all.deb ./pardus-connector-gui_0.3.0_all.deb
```

So is the same program for a terminal, without a desktop or over SSH:

```bash
sudo apt install ./pardus-connector_0.3.0_all.deb ./pardus-connector-tui_0.3.0_all.deb
```

The daemon (`pardus-connector.service`) and the daily renewal timer (`pardus-connector-renew.timer`) are enabled and started. Until a profile is created, nothing about the network changes. pardus-connector can't be installed together with `pardus-8021x`.

Upgrading restarts the daemon, and connections stay up. Removing pardus-connector (`apt remove pardus-connector`) leaves its connections, profiles and certificates, so the PC stays on the network. Purging it (`apt purge pardus-connector`) also deletes pardus-connector's own NetworkManager connections, `/etc/pardus-connector` and `/var/lib/pardus-connector`. The backups in `/var/backups/pardus-connector` always stay, also of the connections that purging deleted.

### Upgrading from `pact`

Until version 0.2.0, pardus-connector was called `pact`. Installing `pardus-connector` on a PC with `pact` 0.1.0 replaces it and takes over its profiles, settings, certificates and backups, after backing them up. The connection in use stays up. Where the packages come from a repository, `apt upgrade` does this by itself, through an empty package `pact` that can be removed afterwards.

- The command is `pardus-connector` now; there is no command `pact` any more.
- The settings are in `/etc/pardus-connector/pardus-connector.ini`. Without a `cable_prefix` there, cable connections are now called `pardus-connector-eno1` instead of `pact-eno1`.
- `/var/lib/pact` stays as a link to `/var/lib/pardus-connector`, because a connection in use has the old paths of its files until it is next activated. Purging `pardus-connector` removes it. If you installed the package file by hand, purging `pact` removes it too: reboot or reconnect before that.
- What you set up elsewhere under the old names isn't taken over, such as your own polkit rules for `tr.org.pardus.pact.*` (now `tr.org.pardus.connector.*`), changes to `pact.service` or a disabled `pact-renew.timer`.

## The program Pardus Connector

Pardus Connector is in the menu, also under "network" or "ağ". It shows the PC's 802.1X profiles by network, and how each one does.

- **An ordinary user** creates, changes and deletes their own profile without an administrator's password. *New profile* opens a form with the networks that are there now, and every mistake in it is marked at once.
- **After the password changed**, the network refuses the old one. The program then opens with that profile and asks for the new password.
- **An administrator's password** is asked for by Pardus itself, for profiles of the machine or of any user, and for the settings of other people's profiles. Those are only read after a click on *Show the settings*.
- **Passwords are never shown.** When you change a profile, an empty password field keeps the stored one.
- What an administrator locked (see [below](#defaults-and-locked-settings)) is shown with a lock and can't be changed.

Everything can be done with the keyboard: Ctrl+N starts a new profile, Ctrl+W closes the window. Renewing certificates and `fix` are only in the command.

To start it from a terminal, or to see why it doesn't start:

```bash
pardus-connector-gui
```

### In a terminal

`pardus-connector-tui` does the same in a text console, over SSH or in any terminal of at least 80 × 24 characters:

```bash
pardus-connector-tui
```

- The last line shows the keys that can be used now, such as `n` for a new profile. They can also be clicked. Tab goes from one field to the next, and Enter opens a list or saves. Ctrl+Q quits at any time.
- A file's path is typed, or chosen from the folders.
- Where no desktop can ask for a password, the program asks for it itself. Over SSH that is also your own, when you change your own profiles.

## The command `pardus-connector`

```bash
pardus-connector connectors
```

```bash
pardus-connector create office --wired eno1 --connector user-password --identity alice@example.org --ca-cert ca.pem --server-name radius.example.org
```

```bash
pardus-connector status office
```

On a machine that is joined to an Active Directory domain, pardus-connector can request the machine's certificate itself and renew it in time:

```bash
sudo pardus-connector create office --machine --wired eno1 --connector enrolled-certificate --ca-cert radius-ca.pem --server-name radius.example.org
```

```bash
pardus-connector certificate
```

The PC must reach the domain and the CA when the profile is created. `pardus-connector-renew.timer` checks every day whether the certificate has to be renewed.

pardus-connector finds the CA, the certificate template and the domain controller in Active Directory, shows them, and asks before it stores them. `--yes` takes them without asking. The RADIUS server's name and its CA aren't in Active Directory, so they are always given.

- What you give as an option comes first: `--ca-host`, `--ca-name`, `--template`, `--controller` and `--issuer` (the issuing CA's certificate, as a file). With all five, nothing is looked up.
- If more than one CA or template fits, `create` lists them, and you choose with `--ca-name` or `--template`.
- The profile keeps what was found. If your organization moves its CA, look it up again with `sudo pardus-connector change office --clear ca_host --clear ca_name --clear template --clear controller --clear issuer`.

This lists the CAs and their templates, and with `--all` also the templates that don't fit, with the reason:

```bash
sudo pardus-connector certificate authorities --all
```

pardus-connector can also get the machine's certificate from an EST server. EST (Enrollment over Secure Transport) is a standard way to request certificates, mostly from CAs other than Microsoft's. The PC needs no domain:

```bash
sudo pardus-connector create office --machine --wired eno1 --connector est-certificate --est-server est.example.org --est-ca est-server-ca.pem --est-user pc1 --issuer issuing-ca.pem --ca-cert radius-ca.pem --server-name radius.example.org
```

- `--est-ca` is the CA that signed the EST server's own certificate, `--issuer` the CA that issues the PC's certificate, and `--ca-cert` the CA of the RADIUS server's certificate. They can be the same file.
- The command asks for the password that belongs to `--est-user`. The PC renews its certificate with the certificate itself. The password is only sent for the first certificate, after the last one has expired, and if the server asks for it all the same.
- So the password stays on the PC, in a file that only root can read, until no profile uses it any more. Whoever is root on that PC can request certificates with it. Give each PC a user name and password of its own at the EST server, which are good only for that PC's name.
- A password that the server refused isn't sent again, so that the account isn't locked. Enter the right one with `sudo pardus-connector change office --ask-password`.
- The certificate is for the PC's full host name, or for the name given with `--dns-name`.
- If a person has to approve the request first, pardus-connector asks for the certificate again every day, and so does `sudo pardus-connector certificate renew`.

SCEP (Simple Certificate Enrolment Protocol) does the same job, and is older. Many network devices use it, and Microsoft's CA speaks it with its Network Device Enrollment Service (NDES). For SCEP, pardus-connector uses strongSwan's tool `pki`:

```bash
sudo apt install strongswan-pki libstrongswan-extra-plugins
```

```bash
sudo pardus-connector create office --machine --wired eno1 --connector scep-certificate --scep-url http://ca.example.org/certsrv/mscep/mscep.dll --ask-password --issuer issuing-ca.pem --ca-cert radius-ca.pem --server-name radius.example.org
```

- Most SCEP servers want a password, often called challenge password. Leave out `--ask-password` if yours doesn't.
- The password is kept and used as with EST. NDES by default takes each password only once. Then the PC still renews its certificate by itself, but once it has expired, somebody has to enter a new password with `sudo pardus-connector change office --ask-password`.
- An address with `http` is fine: the request is encrypted for the server's certificate. pardus-connector sends nothing unless that is the issuing CA's own, or one that this CA made for handling requests. If your server's certificate is another one, give it with `--scep-cert`.
- For an address with `https`, the PC itself has to trust the server's certificate, as it does for web pages.

If your organization sets up 802.1X for its Windows PCs with Group Policy, this shows what those policies say for this PC, and which profiles they would give. It changes nothing:

```bash
sudo pardus-connector policy
```

- It shows the login method, the RADIUS server's name, the trusted CAs and the Wi-Fi names, and what pardus-connector can't use, with the reason. `--all` also lists the policies that aren't about cable or Wi-Fi.
- As on Windows, only the strongest policy that is meant for this PC counts, for cable and for Wi-Fi each. A limit to a group counts too. A policy with a WMI filter is marked, because only Windows can check such a condition.
- pardus-connector makes no profiles from the policies yet.

If Active Directory has only the machine's short name, the CA would put that name in the certificate, so pardus-connector requests none. An administrator can correct it, after a yes/no question:

```bash
sudo pardus-connector fix dns-hostname
```

The machine can also log in with the name and password of its computer account, where the RADIUS server checks passwords against Active Directory:

```bash
sudo pardus-connector create office --machine --wired eno1 --connector directory-service --credentials computer-account --ca-cert radius-ca.pem --server-name radius.example.org
```

pardus-connector reads that password from Samba's database (with the package `python3-tdb`), and follows it when it changes, without interrupting the connection. A PC that joined the domain with winbind has it there. A PC that joined with SSSD (`realm join`) normally doesn't, and pardus-connector then says what is missing. An administrator can correct it, after a yes/no question:

```bash
sudo pardus-connector fix samba-password
```

It lists what it will change first: this gives the computer account a new password in Active Directory, makes the PC a member of the domain in `/etc/samba/smb.conf`, and tells SSSD to keep Samba's copy current. It needs the packages `adcli`, `samba-common-bin` and `sssd-tools`. Joining the domain again can undo it; `pardus-connector check` then reports it.

Users of a domain can be logged in to the network with the name and password they give at the login screen. One profile serves everybody who logs in to the PC:

```bash
sudo pardus-connector create users --any-user --wired eno1 --connector domain-login --ca-cert radius-ca.pem --server-name radius.example.org
```

- Before a login and after a logout, the machine's connection is in use. The password is in NetworkManager's connection, which only root can read, until the user logs out. It is never backed up.
- Someone who logs in without a domain in their name, as `alice`, is `alice@<domain>` on the network, with the domain the PC has joined. `--domain` names another.
- The password comes from the login screen and its unlock (GDM or LightDM), through a PAM profile that the package turns on. A fingerprint or an automatic login gives none, and neither does an account of the PC itself; the machine's connection stays in use then.
- If the network refuses a password, the machine's connection is used again. After the password has changed, lock the screen and unlock it with the new one.
- An administrator can turn the PAM profile off with `sudo pam-auth-update`.

They can also log in with a certificate. pardus-connector then requests one for each user from Active Directory Certificate Services, with the Kerberos ticket from their domain login, and renews it in time. The profile has to name the CA for that:

```bash
sudo pardus-connector change users --ca-host ca1.example.org --ca-name "Example CA" --template User8021X --controller dc1.example.org --issuer issuing-ca.pem
```

- `--credentials` says what is used. `auto`, the default, uses the password until the user has a certificate, and the certificate from their next login on. `certificate` never uses the password: the machine's connection stays in use until there is a certificate. `password` never requests one.
- The template must be for client authentication and put the user principal name (UPN) from Active Directory into the certificate. Its users need the right to enroll. The users must be in the domain of the controller that the profile names.
- The certificate is requested in the user's own session, once they are at the screen, over whichever connection is in use. The PC must reach the domain and the CA there. If it can't, pardus-connector tries again after a while, and at the next login or unlock.
- The certificate and its key stay on the PC for the user's next login. Only root can read them, and they are only used while that user is logged in.
- Once a certificate has expired and its user isn't logged in, the daily run deletes it with its key. The user gets a new one at their next login. It stays while somebody has to look at it: a request that waits for approval or got no clear answer, or a certificate that failed a check. Nothing is deleted while the PC's clock isn't set from the network (`timedatectl` shows "System clock synchronized"), because a wrong clock makes valid certificates look expired.
- If the network refuses a new certificate, the one before it is used again. If there is none, the machine's connection is used, and the password isn't tried.
- Some versions of NetworkManager refuse a key that only root can read in a user's connection. There, `auto` uses the password, and `certificate` is an error.

`pardus-connector certificate` shows users their own certificate, and administrators everybody's. When nobody knows whether the CA issued one, such as after the cable was pulled out at the wrong moment, pardus-connector requests no other until an administrator has looked at the CA:

```bash
sudo pardus-connector certificate clear --user alice
```

`pardus-connector create` asks for the password, which is never accepted as an argument. `pardus-connector --help` lists every command.

## Defaults and locked settings

An administrator can give new profiles default values, and lock settings, in `/etc/pardus-connector/pardus-connector.ini`:

```ini
[defaults]
server_name = radius.example.org
ca_cert = /etc/pardus-connector/radius-ca.pem

[defaults wifi]
server_name = wifi-radius.example.org

[locked]
settings = server_name, ca_cert, check_server
```

With this file, users create a profile without knowing the server's name or its CA, and can't turn off the check of the server:

```bash
pardus-connector create office --wired eno1 --connector user-password --identity alice
```

- Every user must be able to read the file and the certificates it names, but only root may be able to change the file. So passwords and private keys can't have a default. pardus-connector logs such a line without its value, and ignores it.
- The names are those of `pardus-connector connectors <connector>`. A default in `[defaults]` counts for every connector that has the setting. `[defaults wired]` and `[defaults wifi]` are for one kind of network and come before it. A section for one connector, such as `[defaults domain-login]`, comes before both. With it, machines and users can have different certificate templates.
- `create` lists the defaults it uses, and an option comes before a default. A profile keeps the values it was saved with, so a new default doesn't change it.
- A locked setting has its default in every profile that is created or changed from then on, also by administrators. Without a default it has the connector's own, such as `yes` for `check_server`. A lock without either is logged and ignored.
- Profiles that already have another value keep working. `pardus-connector check` names them, and they get the locked value the next time they are changed.
- A change of the file counts at once. If the file can't be read, or the default of a locked setting is wrong, stored profiles keep working, but none can be created or changed until the file is corrected.
- What is wrong with the file is in the service's log: `journalctl -u pardus-connector`.
- If the defaults name a CA (`ca_host`, `ca_name`, …), `domain-login` requests certificates, and also needs `issuer`. Where it should only use the password, put the CA into `[defaults enrolled-certificate]`, or add `credentials = password`.
- What the file leaves out about the CA, `enrolled-certificate` looks up in Active Directory.

A lock counts for pardus-connector's profiles. It can't stop a connection that somebody makes in NetworkManager itself.

## Language

pardus-connector speaks English and Turkish. It uses the system's language if that is one of the two, and English otherwise. To choose one, write it into a settings file:

```ini
[general]
language = tr
```

- For everyone on the PC: `/etc/pardus-connector/pardus-connector.ini`. Every user must be able to read the file, but only root may be able to change it.
- For yourself: `~/.config/pardus-connector/pardus-connector.ini` (in `$XDG_CONFIG_HOME` instead of `~/.config`, if that is set). It overrides the system-wide file. Nobody but you and root may be able to change it, it can't be a link, and only the language can be set there. With `sudo`, root's own file counts, not yours.

The language is `en`, `tr` or `auto`, which is the default: your `auto` means the system-wide setting, and `auto` there means the system's language. If something is wrong with a file, pardus-connector prints a warning and goes on without it.

For one command, `--language` overrides both files:

```bash
pardus-connector --language tr list
```

The service's logs are always in English.

## Connectors of your own

Each way to log in is a connector, and a package of your own can bring another one. The guide shows how to write it, with an example: [docs/connectors.md](docs/connectors.md), or [in Turkish](docs/connectors.tr.md).
