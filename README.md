# pact
Pardus Connectivity

pact manages 802.1X network authentication on Pardus, on cable and Wi-Fi, for the machine and for its users. It is in development. The design is in [todo.md](todo.md).

## Installing

pact is installed from its Debian package, for Pardus 25. Build it as [CONTRIBUTING.md](CONTRIBUTING.md#debian-package) says, then install it with its dependencies, which all come from the Pardus repositories:

```bash
sudo apt install ./pact_0.1.0_all.deb
```

The daemon (`pact.service`) and the daily renewal timer (`pact-renew.timer`) are enabled and started. Until a profile is created, nothing about the network changes. pact can't be installed together with `pardus-8021x`.

Upgrading restarts the daemon, and connections stay up. Removing pact (`apt remove pact`) leaves its connections, profiles and certificates, so the PC stays on the network. Purging it (`apt purge pact`) also deletes pact's own NetworkManager connections, `/etc/pact` and `/var/lib/pact`. The backups in `/var/backups/pact` always stay, also of the connections that purging deleted.

## The command `pact`

```bash
pact connectors
```

```bash
pact create office --wired eno1 --connector user-password --identity alice@example.org --ca-cert ca.pem --server-name radius.example.org
```

```bash
pact status office
```

On a machine that is joined to an Active Directory domain, pact can request the machine's certificate itself and renew it in time:

```bash
sudo pact create office --machine --wired eno1 --connector enrolled-certificate --ca-host ca1.example.org --ca-name "Example CA" --template Machine --controller dc1.example.org --issuer issuing-ca.pem --ca-cert radius-ca.pem --server-name radius.example.org
```

```bash
pact certificate
```

The PC must reach the domain and the CA when the profile is created. `pact-renew.timer` checks every day whether the certificate has to be renewed.

If Active Directory has only the machine's short name, the CA would put that name in the certificate, so pact requests none. An administrator can correct it, after a yes/no question:

```bash
sudo pact fix dns-hostname
```

`pact create` asks for the password, which is never accepted as an argument. `pact --help` lists every command, and `pact --language tr` speaks Turkish.
