# OVNode contract spec (condense baseline)

One-page contract for the node agent. Phase 2 may delete anything not listed
here; nothing listed here may change behavior.

## Features that survive
- `/sync/*` HTTP API: health, status, usage, sessions, events, logs, config,
  restart, renew-cert, update, user create/status/limit/delete/disconnect/
  reset-usage, download/ovpn, backup, users bulk-limits, push creds/pki. Auth:
  `key` header + panel pairing lease (X-Panel-ID), TLS pinned CA; `health` alone
  needs none.
- Config changes: `restart_required` means that `server.conf` changes and every
  client reconnects, `hot_reload` that sessions stay up. A preview applies
  nothing.
- Live session rows carry additive best-effort `platform`/`client` peer-info
  fields; both are empty when the client does not report them.
- `ovnode` CLI: status config info auth edit edit-env update enable disable
  start stop restart (`restart core`) logs backup restore auto-backup tls
  rollback uninstall completion help, and the older names restart-vpn and
  recover-update; `--instance` selects another node; `ovnode rollback` refuses
  on v2 counters.
- Hooks: connect/disconnect via the same binary; generation-safe accounting.
- PKI: CA init, client/server issuance, revocation (CRL), partial-identity
  preservation, exact owned-hook repair.
- NAT: enabled by `VpnNatEnabled` in `/etc/default/<instance>-nat`. `nat apply`
  takes the primary and extra ports from `state/openvpn.json` and touches only
  rules with this instance's comment, `<instance>-nat` or
  `<instance>-redirect`.
- Several nodes per host: `Instance` selects every path, unit, NAT comment and
  backup name. The VPN range is the exception: nodes with default paths share
  `10.66.0.0/23` unless `VpnNetwork` is set in `.env`.
- Installer: install/update/uninstall, pre-update state snapshot + verified
  restore, release binary verified against the release SHA256SUMS before
  install, native systemd units.

## Frozen contracts
- Usage counter v2 JSON (`version, epoch, total, sessions`, filename
  `marker_key`); legacy unsigned digits accepted once as starting total;
  malformed/empty/unknown version = unavailable, never zeroed.
- `totals`/`totals_epochs` same contributor set; epoch format
  `<nanos>-<counter>`.
- Profile/resume/cache file formats; `.env` keys. Only the installer writes
  `.env`, with two exceptions on the operator's command: `ovnode edit-env`, and
  `ovnode tls`, which adds `TlsCertFile`/`TlsKeyFile` if they are empty.
- Exit codes and CLI output shape (fd 2, colour rules).

## Invariants (each has a test)
- Count once: poll/bank/reset/retention keyed by generation identity,
  session→usage lock order, receipts pruned only after marker absence.
- Fail-closed codes: no rollback onto v2 state; no status-only fallback
  identity; malformed v2 never replaced.
- Security: symlink-safe locks, no-follow descriptors, runtime-group perms,
  managed-password access, dropped-UID hook operation.
- Lifecycle: create → policy → download serial; delete → signed CRL before
  cleanup; disabled tombstone retention.

## Explicitly out
- Second NAT script (`ovnode-nat.sh` removed; native binary only).
- Browser/web UI tied to addon features not changing node behavior.
- Deprecated hook names / legacy counter read-limits beyond the v0 entry.
