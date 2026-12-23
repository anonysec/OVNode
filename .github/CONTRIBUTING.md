# Contributing

Thanks for considering it. This is the node agent a panel manages; it runs as root
and drives OpenVPN, so a change here can take a customer's VPN down. The bar
reflects that.

## Getting set up

You need Go 1.27 (`go.mod` pins the toolchain) and bash. There are no Go
dependencies.

```bash
git clone https://github.com/anonysec/OVNode.git
cd OVNode
go build ./...
```

Some tests drive the real programs instead of stubbing them, and **skip when a
program is missing**. Install them, or a green run tells you little about the PKI
and the generated configuration:

```bash
sudo apt-get install -y openvpn easy-rsa iptables iproute2 logrotate shellcheck
```

## Before you open a pull request

```bash
make lint                                    # bash syntax, gofmt, go vet
make test                                    # go test ./...
go test -race ./...                          # what CI runs
shellcheck -S warning internal/assets/*.sh scripts/*.sh
bash scripts/test-shell.sh                   # shell helpers of the CLI
sudo env "PATH=$PATH" bash scripts/test-installer-go.sh   # fresh and existing boxes
```

All of them must pass; CI runs the same, plus staticcheck, gosec, deadcode and
govulncheck. `scripts/test-installer-go.sh` builds the binary and needs no
network. It fakes systemd and other external commands, but it still writes host
files (`/etc/sysctl.d`, `/etc/logrotate.d`, `/etc/cron.d`), so it needs root: use
a throwaway machine, not one with a node on it.

`scripts/smoke-test.sh` checks a real, freshly installed node. It creates and
deletes a user and blocks its own address for five minutes at the end.

**Tests that need root are gated, not deleted.** CI runs the Go tests unprivileged,
so anything asserting ownership or an unreadable file calls `t.Skip` unless
`os.Getuid()` is 0. Gate new ones the same way — a test that passes as root and
fails in CI is worse than no test. Run them with
`sudo env "PATH=$PATH" go test ./...`.

## House rules

- **Comments must earn their place.** Existing ones explain a non-obvious tradeoff
  or a bug that was actually hit. Match that; do not narrate what the code says.
- **`lib.sh` is the only definition of a shared shell helper.**
  `ovnode.sh` sources it. Do not copy a function out of it.
- **A read-only command that cannot read `.env` must say so.** Never fall back to
  a default that looks like data — plausible values you failed to read are worse
  than an error.
- **Never print a private key or a full config.** Key material stays `0600`.
- Treat every request-supplied path as hostile: resolve it and confirm it stays
  inside the intended root before any read, write, or delete.
- Installer settings are plain variables (`ApiPort`, `Proto`, `Instance`, …; see the
  README). Most of the matching flags still work but warn that they are deprecated.
  Do not add new ones.
- A node is an instance. Every path, unit, firewall tag and backup name carries the
  instance name, because several nodes can share a host.

## Commits

Small, focused commits whose message says *why* — the diff already says what. One
change per commit where you can.

## Security

Do not open a public issue for a vulnerability. See [`SECURITY.md`](../SECURITY.md).

## Conduct

Assume good faith and be straightforward. Technical disagreement is fine and
useful; personal remarks are not, and maintainers may close anything that turns
into the latter.

## License

Contributions are accepted under the project's MIT license.
