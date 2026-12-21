# pact
Pardus Connectivity

pact manages 802.1X network authentication on Pardus, on cable and Wi-Fi, for the machine and for its users. It is in development and has no package yet. The design is in [todo.md](todo.md).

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

The PC must reach the domain and the CA when the profile is created. `system/pact-renew.timer` checks every day whether the certificate has to be renewed.

`pact create` asks for the password, which is never accepted as an argument. `pact --help` lists every command, and `pact --language tr` speaks Turkish.
