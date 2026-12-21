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

`pact create` asks for the password, which is never accepted as an argument. `pact --help` lists every command, and `pact --language tr` speaks Turkish.
