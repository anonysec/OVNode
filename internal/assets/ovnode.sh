#!/bin/bash
# shellcheck disable=SC2034,SC2043,SC1090,SC2015,SC2016,SC2317
# Copyright (c) 2026 anonysec
# SPDX-License-Identifier: MIT
#
# ovnode — the OVNode operator CLI, installed as /usr/local/bin/ovnode.
# Day-to-day operations for an installed node: status, service control,
# VPN restart, logs, backups, TLS. Install/update/uninstall live in
# install.sh — this script delegates to it. Run `ovnode help` for the list.

set -Eeuo pipefail

# ── Constants ──────────────────────────────────────────────────────────
VERSION="2.0.29"
_INVOKED_NAME="$(basename "${BASH_SOURCE[0]:-$0}")"
_INVOKED_NAME="${_INVOKED_NAME%.sh}"
INSTANCE_NAME="${Instance:-$_INVOKED_NAME}"
: "${INSTANCE_NAME:=ovnode}"
# Paths the caller set explicitly. Kept apart from the defaults below, because
# once AppDir has its default an explicit value and a derived one look the same,
# and --instance may only replace the derived one.
_ENV_APP_DIR="${AppDir:-}"
_ENV_DATA_DIR="${DataDir:-}"
AppDir="${AppDir:-/opt/$INSTANCE_NAME}"
DATA_BASE="${DataDir:-/var/lib/$INSTANCE_NAME}"
INSTANCE="${Instance:-$INSTANCE_NAME}"
# Panel pairing record — one panel owns the node; `ovnode auth disconnect` is
# the release, so the path has to be known to the CLI as well as the agent.
PAIRING_FILE="${DataDir:-/var/lib/$INSTANCE_NAME}/state/pairing.json"
DEFAULT_PORT=2083
SYSTEMD_SERVICE="${INSTANCE_NAME}.service"
# OPENVPN_SERVICE removed — openvpn runs as a child of the agent (SYSTEMD_SERVICE).
INSTALLER="$AppDir/install.sh"
BIN_DIR="${BinDir:-/usr/local/bin}"
CLI_NAME="$INSTANCE_NAME"
# CompletionDir override exists for hermetic tests, like AppDir.
COMPLETION_DIR="${CompletionDir:-/etc/bash_completion.d}"

# Exit codes (documented in --help; stable for automation)
EX_OK=0 EX_ERROR=1 EX_USAGE=2 EX_ALREADY=3 EX_NOTINSTALLED=4

# ── Settings (env defaults OVN_*, overridden by CLI flags) ─────────────
ACTION=""
YES="${Yes:-0}"
PURGE="${Purge:-0}"
QUIET="${Quiet:-0}"
FIX=0
SHOW_ALL=0
PIN=""
LOGS_ARG=""
AUTO_BACKUP_ACTION="" BACKUP_TIME="" BACKUP_KEEP=""
RESTORE_NAME=""
# tls's subcommand. Empty means the bare form: report the certificate, then
# list what can replace it, without asking anything.
TLS_ACTION="" TLS_DOMAIN="" TLS_KEY="" TLS_CERT="" TLS_REGENERATE=0
# auth's action. Empty means the bare form: show the credential, then list what
# can be done about it.
AUTH_ACTION=""
NODE_NAME="${Instance:-}"

# Shared helpers (output, prompts, TLS, menus), all defined in lib.sh and
# never copied here.
##
# The copy BESIDE this script wins: sibling files are by definition the same
# version as each other. The installed copy is the fallback for a script run
# from outside its tree.
#
# Preferring the installed copy fails in the case that actually happens — a
# newer ovnode.sh against an older installed lib calls helpers that lib has
# never heard of and dies with "<name>: command not found".
_SELF_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd)"
for _lib in lib.sh; do
    if [[ -f "$_SELF_DIR/$_lib" ]]; then
        _libdir="$_SELF_DIR"
    elif [[ -f "$AppDir/$_lib" ]]; then
        _libdir="$AppDir"
    else
        printf '\n  Error: %s not found (looked in %s and %s)\n' "$_lib" "$_SELF_DIR" "$AppDir" >&2
        exit 1
    fi
    # shellcheck disable=SC1091
    . "$_libdir/$_lib"
done
unset _lib _libdir

# These read .env, so they wait for lib.sh above to define env_get; calling it
# earlier failed silently (stderr discarded) and ignored declared paths.
load_declared_paths() {
    OPENVPN_ROOT="$(env_get "$AppDir/.env" OpenVpnRoot 2>/dev/null || true)"; : "${OPENVPN_ROOT:=/var/lib/$INSTANCE/openvpn}"
    LOG_DIR="$(env_get "$AppDir/.env" LogDir 2>/dev/null || true)"; : "${LOG_DIR:=/var/log/$INSTANCE}"
}
load_declared_paths

# Point this run at another instance (--instance NAME). Every name and path the
# CLI derives from the instance moves together: moving only some of them is how
# `--instance b uninstall --purge` paired one node's app with another's data.
select_instance() {
    local name="$1"
    # The name becomes a path component under /opt and /var/lib.
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "Invalid instance name: $name" "$EX_USAGE"
    INSTANCE_NAME="$name"
    INSTANCE="$name"
    NODE_NAME="$name"
    CLI_NAME="$name"
    export Instance="$name"
    AppDir="${_ENV_APP_DIR:-/opt/$name}"
    DATA_BASE="${_ENV_DATA_DIR:-/var/lib/$name}"
    PAIRING_FILE="$DATA_BASE/state/pairing.json"
    SYSTEMD_SERVICE="${name}.service"
    INSTALLER="$AppDir/install.sh"
    load_declared_paths
}

trap 'echo -e "\n  ${RD}Interrupted.${NC}" >&2; exit 130' INT TERM
trap 'render_warn "Command failed near line $LINENO (running: ${BASH_COMMAND:0:80})"' ERR

# ── OS / package manager ───────────────────────────────────────────────
OS_ID="" OS_NAME="" PKG_INSTALL="" PKG_UPDATE=""

# ── Toolchain ──────────────────────────────────────────────────────────
UV_BIN=""

# ── Update / uninstall ─────────────────────────────────────────────────
# Both are implemented in install.sh and delegated, so there is one copy.
run_installer() {
    [[ -e "$AppDir" ]] || [[ "$1" == "uninstall" ]] || die "Not installed ($AppDir missing)" "$EX_NOTINSTALLED"
    [[ -x "$INSTALLER" ]] || die "Installer missing ($INSTALLER)" "$EX_ERROR"
    # The bootstrap and the Go installer default to the product's first
    # instance (/opt/ovnode). Carry this CLI's identity so `testnode update`
    # or `testnode uninstall` target /opt/testnode, not the sibling node.
    exec env AppDir="$AppDir" Instance="$INSTANCE" DataDir="$DATA_BASE" \
        OpenVpnRoot="$OPENVPN_ROOT" LogDir="$LOG_DIR" Yes="$YES" Purge="$PURGE" \
        "$INSTALLER" "$@"
}

delegate_update() {
    local args=()
    [[ "$YES" -eq 1 ]] && args+=(-y)
    [[ "$QUIET" -eq 1 ]] && args+=(--quiet)
    [[ -n "$PIN" ]] && args+=(--version "$PIN")

    # A previous update that died mid-flight leaves the install needing recovery
    # and refuses to start. `update` is the command an operator reaches for when
    # something looks wrong, so it is the one that should fix it — which is what
    # lets `recover-update` leave the short help while keeping the same code
    # path underneath.
    if [[ -f "$DATA_BASE/update-state.json" ]] && node_update_needs_recovery; then
        render_note "Finishing an interrupted update first…"
        run_installer recover-update "${args[@]}" || {
            render_fail "update" "the interrupted update could not be recovered — nothing was changed"
            return "$EX_ERROR"
        }
    fi
    run_installer update "${args[@]}"
}

# True when the recorded phase is one that means "an update stopped here".
# Read with grep rather than python3: this runs on the failure path, where the
# least can be assumed about the box, and a missing python3 is exactly the kind
# of state that gets an install stuck.
node_update_needs_recovery() {
    grep -q '"phase": *"recovery_required"\|"phase": *"rollback_failed"\|"phase": *"candidate_failed"' \
        "$DATA_BASE/update-state.json" 2>/dev/null
}

delegate_uninstall() {
    local args=()
    [[ "$YES" -eq 1 ]] && args+=(-y)
    [[ "$QUIET" -eq 1 ]] && args+=(--quiet)
    [[ "$PURGE" -eq 1 ]] && args+=(--purge)
    run_installer uninstall "${args[@]}"
}

# ── Status ─────────────────────────────────────────────────────────────
do_status() {
    local installed=false mode="none" node="" port="" tls="none"
    local agent="unknown" health="unknown" openvpn="unknown" agent_version=""

    if [[ -f "$AppDir/.env" ]]; then
        # Readable, not merely present: swallowing the permission error left a
        # healthy node reporting "Agent inactive / Health unreachable / Version
        # unknown" and exiting 0.
        [[ -r "$AppDir/.env" ]] || die "Cannot read $AppDir/.env — run with sudo." "$EX_ERROR"
        installed=true
        node="$(env_get "$AppDir/.env" Instance)"; : "${node:=ovnode}"
        port="$(env_get "$AppDir/.env" ApiPort)"; : "${port:=$DEFAULT_PORT}"
        tls="$(tls_method_of "$AppDir/.env")"; : "${tls:=selfsigned}"
        mode="native"

        agent_version="$("$AppDir/ovnode-server" version 2>/dev/null || "$AppDir/agent" version 2>/dev/null || true)"
        : "${agent_version:=$VERSION}"

        if has_systemd; then
            agent="$(systemctl is-active "$SYSTEMD_SERVICE" 2>/dev/null || true)"
            openvpn="$(systemctl is-active "$SYSTEMD_SERVICE" 2>/dev/null || true)"
        fi

        local scheme="http"
        [[ "$tls" != "none" ]] && scheme="https"
        if wait_health "${scheme}://127.0.0.1:${port}/sync/health" 2; then
            health="ok"
        else
            health="unreachable"
        fi
    fi

    if [[ "$installed" == "true" ]]; then
        render_kv "Agent"     "$agent"
        render_kv "Health"    "$health"
        render_kv "Version"   "${agent_version:-unknown}"
        render_kv "OpenVPN"   "$openvpn"
        if [[ "$SHOW_ALL" -eq 1 ]]; then
            render_kv "Node"      "$node"
            render_kv "Mode"      "$mode"
            render_kv "API port"  "$port"
            render_kv "TLS"       "$tls"
            # The two rows a task-ordered success card offloads here. Labels copied
            # from install.sh's shared summary card so the card and --all cannot drift.
            render_kv "Data"        "$(node_data_dir)"
            render_kv "OpenVPN cfg" "$OPENVPN_ROOT/server"
        fi
    else
        # A failure line, not a row. "Installed: no" reads as one more fact on a
        # working node, and the exit code is what a script checks anyway — this
        # is for the person, and a person should not have to notice a missing
        # subject in a table of values.
        render_fail "not installed" "$AppDir/.env missing"
    fi

    [[ "$installed" == "true" ]] || exit "$EX_NOTINSTALLED"
}

# systemd waits up to TimeoutStopSec for a stuck unit; bound the wait so an
# uninstall/update never looks frozen, then force the unit.
STOP_TIMEOUT="${StopTimeout:-20}"

node_service_action() {  # start|stop|restart
    systemctl "$1" "$SYSTEMD_SERVICE" || die "systemctl $1 $SYSTEMD_SERVICE failed"
    render_ok "Node agent $1: done"
}

# Autostart is a systemd concept.
node_autostart() {  # enable|disable
    systemctl "$1" "$SYSTEMD_SERVICE" || die "systemctl $1 $SYSTEMD_SERVICE failed"
    case "$1" in
        enable)  render_ok "node agent starts on boot" ;;
        disable) render_ok "node agent will not start on boot" ;;
    esac
}

restart_vpn() {
    if timeout "$STOP_TIMEOUT" systemctl restart "$SYSTEMD_SERVICE" 2>/dev/null; then
        render_ok "OpenVPN restarted (systemd)"
        return 0
    fi
    local pidfile pid found=0
    for pidfile in "$OPENVPN_ROOT"/server/*/ovnode.pid /run/openvpn-server/*.pid; do
        [[ -f "$pidfile" ]] || continue
        pid="$(cat "$pidfile" 2>/dev/null || true)"
        if [[ -n "$pid" ]] && kill -HUP "$pid" 2>/dev/null; then found=1; fi
    done
    if [[ "$found" -eq 1 ]]; then
        render_ok "OpenVPN restarted in place (SIGHUP)"
    else
        render_warn "No running OpenVPN process found — it starts with the agent"
    fi
}

do_node_logs() {
    local arg="${1:-100}" name
    name="$(node_name_from_env)"
    if [[ "$arg" == "-f" ]]; then
        journalctl -u "$SYSTEMD_SERVICE" -n 100 -f || render_warn "Could not read logs"
    else
        journalctl -u "$SYSTEMD_SERVICE" -n "$arg" --no-pager || render_warn "Could not read logs"
    fi
}

do_node_backup() {
    backup_dir "$DATA_BASE" "node" "$INSTANCE"
    backup_dir "$OPENVPN_ROOT/server/pki" "node-pki" "$INSTANCE"
    prune_backups "${BACKUP_KEEP:-14}"
}

# What a tarball is, from its name alone: prints "data own", "pki own", "data
# legacy", "pki legacy", or nothing for a file that is not a backup of this node.
#
# Backups are node-[pki-][pre-restore-]<instance>-<stamp>. Older ones carry the
# name of the archived directory in place of the instance, so every node's PKI
# backup was called node-pki-pki-<stamp>: whose it is cannot be told ("legacy").
backup_kind() {
    local id kind="data"
    [[ "$(basename "$1")" =~ ^node-(.+)-[0-9]{8}-[0-9]{6}\.tar\.gz$ ]] || return 0
    id="${BASH_REMATCH[1]}"
    case "$id" in
        "$INSTANCE"|"pre-restore-$INSTANCE") printf 'data own'; return 0 ;;
        code-*) return 0 ;;  # a code snapshot; `ovnode rollback` owns those
        pki-*)  kind="pki"; id="${id#pki-}" ;;
    esac
    id="${id#pre-restore-}"
    if [[ "$id" == "$INSTANCE" ]]; then
        printf '%s own' "$kind"
    elif [[ "$kind" == "pki" && "$id" == "pki" ]] \
        || [[ "$kind" == "data" && "$id" == "$(basename "$DATA_BASE")" ]]; then
        printf '%s legacy' "$kind"
    fi
}

# Keep the newest N backups of this node: N of its state and N of its PKI. A
# legacy file is left alone unless this is the default instance, the only one
# that is allowed to assume it is alone.
prune_backups() {
    local keep="${1:-14}" f kind n_data=0 n_pki=0
    [[ "$keep" =~ ^[1-9][0-9]*$ ]] || keep=14
    while IFS= read -r f; do
        kind="$(backup_kind "$f")"
        [[ "$kind" == *" own" || "$INSTANCE" == "ovnode" ]] || continue
        case "$kind" in
            data*) n_data=$((n_data + 1)); ((n_data <= keep)) || rm -f -- "$f" ;;
            pki*)  n_pki=$((n_pki + 1)); ((n_pki <= keep)) || rm -f -- "$f" ;;
        esac
    done < <(data_backup_files)
    return 0
}

# ── Restore ────────────────────────────────────────────────────────────
# What `ovnode backup` saves is what `ovnode restore` puts back: $DATA_BASE (node
# state) and the OpenVPN PKI, one tarball each.

data_backup_files() {  # every backup this node can restore, newest first
    local f
    while IFS= read -r f; do
        [[ -n "$(backup_kind "$f")" ]] && printf '%s\n' "$f"
    done < <(ls -1t "$(backup_root)"/node-*.tar.gz 2>/dev/null)
    return 0
}

list_data_backups() {
    local files=() f
    while IFS= read -r f; do
        [[ -n "$f" ]] && files+=("$f")
    done < <(data_backup_files)
    render_line ""
    if (( ${#files[@]} == 0 )); then
        render_line "${B}Data backups${NC} in $(backup_root)"
        render_line "    none — create one with: ${CLI_NAME} backup"
        return 0
    fi
    render_line "${B}Data backups${NC} in $(backup_root)"
    # render_kv_w at a width computed from the filenames. This listing hand-
    # rolled its own 2-space indent and its own 44-wide column, which put it out
    # of line with every render_kv row on every other screen; and at the shared
    # fixed width of 14, a 40-character filename dropped its date a column right
    # of every other row's. The column has to fit the labels actually present.
    local name when size width=$RENDER_LABEL_W
    for f in "${files[@]}"; do
        name="$(basename "$f")"
        (( ${#name} > width )) && width=${#name}
    done
    for f in "${files[@]}"; do
        name="$(basename "$f")"
        when="$(date -r "$f" '+%Y-%m-%d %H:%M')"
        size="$(du -h "$f" 2>/dev/null | cut -f1)"
        render_kv_w "$width" "$name" "$when  $size"
    done
    render_blank
    render_line "    restore one with: ${CLI_NAME} restore <name>"
}

# Where an archive is unpacked. Its name decides, so the PKI backup cannot
# land on the node state by a wrong guess.
restore_target_dir() {
    case "$(backup_kind "$1")" in
        pki*) printf '%s' "$(dirname "$OPENVPN_ROOT/server/pki")" ;;
        *)    printf '%s' "$(dirname "$DATA_BASE")" ;;
    esac
}

# Restore one data backup over the current state. Never automatic: the
# confirmation defaults to NO, and the current state is copied to a fresh
# backup first, so a restore that goes wrong is undone by restoring that copy.
do_restore() {
    local name="$1"
    if [[ -z "$name" ]]; then
        list_data_backups
        return 0
    fi
    check_root
    case "$name" in
        */*|.*) die "Invalid backup name: $name" "$EX_USAGE" ;;
    esac
    local src; src="$(backup_root)/$name"
    [[ -f "$src" ]] || die "No such backup: $name — '${CLI_NAME} restore' lists them" "$EX_USAGE"
    local kind; kind="$(backup_kind "$name")"
    [[ -n "$kind" ]] || die "Not a backup of this node ($INSTANCE): $name — '${CLI_NAME} restore' lists them" "$EX_USAGE"
    tar -tzf "$src" >/dev/null 2>&1 || die "Not a readable backup archive: $src" "$EX_ERROR"
    validate_archive_members "$src" || die "Backup contains unsafe members (path traversal or symlink): $name" "$EX_ERROR"

    local port tls scheme
    port="$(env_get "$AppDir/.env" ApiPort)"; : "${port:=$DEFAULT_PORT}"
    tls="$(tls_method_of "$AppDir/.env")"; : "${tls:=selfsigned}"
    scheme="http"; [[ "$tls" != "none" ]] && scheme="https"

    render_kv "Restoring" "$name"
    [[ "$kind" == *" own" ]] \
        || render_warn "This backup's name does not say which node it is from. On a host with several nodes, make sure it is this one."
    confirm "Replace the current node data with this backup?" n || die "Cancelled."

    # Safety copy first, through the same helper `ovnode backup` uses.
    local before after f safety=()
    before="$(data_backup_files)"
    backup_dir "$DATA_BASE" "node-pre-restore" "$INSTANCE"
    backup_dir "$OPENVPN_ROOT/server/pki" "node-pki-pre-restore" "$INSTANCE"
    after="$(data_backup_files)"
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        if ! grep -qxF "$f" <<< "$before"; then safety+=("$f"); fi
    done <<< "$after"
    (( ${#safety[@]} )) || die "Could not back up the current state — refusing to restore without a safety copy" "$EX_ERROR"
    for f in "${safety[@]}"; do render_kv "Safety copy" "$(basename "$f")"; done

    # Point of no return: nothing may write while the tree is replaced.
    # Record who was running so only those come back; verify inactivity
    # before extracting, or abort without touching the tree.
    local was_agent=0 was_vpn=0
    [[ "$(systemctl is-active "$SYSTEMD_SERVICE" 2>/dev/null)" == "active" ]] && was_agent=1
    [[ "$(systemctl is-active "$SYSTEMD_SERVICE" 2>/dev/null)" == "active" ]] && was_vpn=1
    systemctl_bounded stop "$SYSTEMD_SERVICE" >/dev/null 2>&1 || true
    systemctl_bounded stop "$SYSTEMD_SERVICE" >/dev/null 2>&1 || true
    if [[ "$was_agent" -eq 1 && "$(systemctl is-active "$SYSTEMD_SERVICE" 2>/dev/null)" == "active" ]] \
        || [[ "$was_vpn" -eq 1 && "$(systemctl is-active "$SYSTEMD_SERVICE" 2>/dev/null)" == "active" ]]; then
        die "Restore aborted: service did not stop — the current state is untouched, safety copies hold pre-restore state" "$EX_ERROR"
    fi
    tar -xzf "$src" -C "$(restore_target_dir "$src")" \
        || die "Restore failed — $name was not fully unpacked; the safety copies above hold the previous state" "$EX_ERROR"
    local restart_failed=0
    [[ "$was_agent" -eq 1 ]] && { node_service_action restart || restart_failed=1; }
    [[ "$was_vpn" -eq 1 ]] && { restart_vpn || restart_failed=1; }
    if [[ "$restart_failed" -eq 1 ]]; then
        render_warn "Restore finished but a previously running service did not restart; safety copies above hold the previous state"
    fi

    render_kv "Restored" "$name"
    for f in "${safety[@]}"; do render_kv "Safety copy" "$(basename "$f")"; done
    # Health is only a restore gate when we restarted something: a restore
    # with all services intentionally left stopped is a success, not a die.
    if [[ "$was_agent" -eq 1 || "$restart_failed" -eq 1 ]]; then
        if wait_health "${scheme}://127.0.0.1:${port}/sync/health" 45; then
            render_ok "Restore finished and the node is healthy"
        else
            die "Restore finished but the node is not answering health — check: ${CLI_NAME} logs 50" "$EX_ERROR"
        fi
    else
        render_ok "Restore finished; services left stopped as found"
    fi
}

# Host-level daily backup: a systemd timer running `ovnode backup`.
auto_backup_units_write() {
    local time="$1" keep="$2"
    local service="/etc/systemd/system/ovnode-backup.service"
    local timer="/etc/systemd/system/ovnode-backup.timer"
    cat > "$service" << EOF
[Unit]
Description=OVNode automatic backup

[Service]
Type=oneshot
ExecStart=${BIN_DIR}/${CLI_NAME} backup --keep ${keep}
EOF
    cat > "$timer" << EOF
[Unit]
Description=Daily OVNode backup

[Timer]
OnCalendar=*-*-* ${time}:00
Persistent=true

[Install]
WantedBy=timers.target
EOF
}

auto_backup_cli() {
    local action="${1:-status}" service timer time keep
    service="/etc/systemd/system/ovnode-backup.service"
    timer="/etc/systemd/system/ovnode-backup.timer"
    time="${BACKUP_TIME:-03:30}"
    keep="${BACKUP_KEEP:-14}"
    case "$action" in
        on)
            [[ "$time" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "Invalid time '$time' (use HH:MM)" "$EX_USAGE"
            [[ "$keep" =~ ^[0-9]+$ ]] && ((keep >= 1 && keep <= 500)) || die "Invalid --keep '$keep' (1-500)" "$EX_USAGE"
            command -v systemctl >/dev/null 2>&1 || die "systemd not found — the auto-backup timer needs it"
            auto_backup_units_write "$time" "$keep"
            systemctl daemon-reload
            systemctl enable --now ovnode-backup.timer >/dev/null 2>&1 \
                || die "Could not enable the backup timer (systemd available?)"
            render_ok "Auto backup enabled: daily at ${time}, keeping ${keep} backups"
            ;;
        off)
            systemctl disable --now ovnode-backup.timer >/dev/null 2>&1 || true
            rm -f "$timer" "$service"
            systemctl daemon-reload >/dev/null 2>&1 || true
            render_ok "Auto backup disabled (host timer removed)"
            ;;
        status|"")
            # render_kv, not a "Label: value" line built by hand, and the last
            # row says the command that changes it — using the current spelling.
            # The old text told you to run `auto-backup on`, a name that is
            # retired and no longer in the short help.
            if [[ -f "$timer" ]]; then
                render_kv "Auto backup" "enabled"
                render_kv "Timer" "$(systemctl is-active ovnode-backup.timer 2>/dev/null || echo unknown)"
                render_kv "Next" "$(systemctl list-timers ovnode-backup.timer --no-pager 2>/dev/null | sed -n '2p' | awk '{print $1, $2, $3}')"
            else
                render_kv "Auto backup" "disabled"
                render_kv "Enable" "${CLI_NAME} backup schedule on"
            fi
            ;;
        *)
            die "Usage: $CLI_NAME backup schedule on [--time HH:MM] [--keep N] | off | status" "$EX_USAGE" ;;
    esac
}

node_tls() {
    # `ovnode tls cert` prints the panel-facing certificate the way
    # `ovnode auth key` prints the API key: the whole PEM, bold, ready to copy.
    if [[ "${TLS_ACTION:-}" == "cert" || "${TLS_ACTION:-}" == "certificate" ]]; then
        local envfile="$AppDir/.env"
        [[ -f "$envfile" ]] || die "Not installed ($envfile missing)" "$EX_NOTINSTALLED"
        check_root
        local certfile
        certfile="$(served_cert_file)"
        [[ -f "$certfile" ]] || die "Certificate file not found: $certfile" "$EX_ERROR"
        local node port tls scheme host
        node="$(env_get "$envfile" Instance)"; : "${node:=ovnode}"
        port="$(env_get "$envfile" ApiPort)"; : "${port:=$DEFAULT_PORT}"
        tls="$(tls_method_of "$envfile")"; : "${tls:=selfsigned}"
        scheme="http"; [[ "$tls" != "none" ]] && scheme="https"
        host="$(primary_ip)"
        render_line ""
        render_line "${B}TLS certificate — panel ↔ node API${NC}"
        render_kv "Node"     "$node"
        render_kv "Service"  "${scheme}://${host}:${port}"
        render_key "Certificate" "$(cat "$certfile")"
        render_line "  paste this into the panel: Nodes → Add Node"
        return 0
    fi
    local envfile="$AppDir/.env"
    local method="selfsigned" keyfile="" certfile="" expiry=""
    # Bare, it reports and lists. The numbered menu it used to open is the one
    # thing a script cannot answer, and the two questions it asked — what am I
    # running, how do I change it — are both answered here without a prompt.
    #
    # The option list is the point of this command, so it is printed whatever
    # the read does. An operator who came to find out what `ovnode tls` can do must
    # not be met with an error from the thing it was about to offer.
    if [[ -z "$TLS_ACTION" ]]; then
        if [[ -f "$envfile" ]]; then
            method="$(tls_method_of "$envfile")"; : "${method:=selfsigned}"
            keyfile="$(env_get "$envfile" TlsKeyFile)"
            : "${keyfile:=$OPENVPN_ROOT/server/pki/private/server.key}"
            certfile="$(served_cert_file)"
            expiry="$(openssl x509 -enddate -noout -in "$certfile" 2>/dev/null | cut -d= -f2 || true)"
        else
            render_warn "not installed — the paths below are where the installer would put them"
        fi
        render_line ""
        render_line "${B}TLS certificate — panel ↔ node API${NC}"
        render_kv "Mode"      "$method"
        render_kv "Key file"  "${keyfile:-<none>}"
        render_kv "Cert file" "${certfile:-<none>}"
        [[ -n "$expiry" ]] && render_kv "Expires" "$expiry"
        render_line ""
        render_kv "Selfsigned" "ovnode tls selfsigned"
        render_kv "Encrypt"    "ovnode tls le IP|DOMAIN"
        render_kv "Custom"     "ovnode tls custom CERT KEY"
        render_line "  the paths come from .env; if it names none, they are added there"
        return 0
    fi

    # Past the listing, a missing install is fatal — there is nothing to
    # operate on and quietly returning success would be worse than an error.
    [[ -f "$envfile" ]] || die "Not installed ($envfile missing)" "$EX_NOTINSTALLED"

    case "$TLS_ACTION" in
        selfsigned)
            # Explicit regeneration, always. An intact pair is kept by the
            # generator, and the panel pinned this certificate to the node, so
            # replacing it silently is how a working node stops validating.
            TLS_METHOD="selfsigned"; TLS_REGENERATE=1 ;;
        le)
            [[ -n "$TLS_DOMAIN" ]] || die "ovnode tls le needs an ip or a domain" "$EX_USAGE"
            # One free-text field for both kinds: a bare IP gets the short-lived
            # IP certificate and a name gets the ordinary one, decided here
            # rather than by asking the operator to know which they want.
            if is_ip_literal "$TLS_DOMAIN"; then TLS_METHOD="letsencrypt-ip"
            else TLS_METHOD="letsencrypt"; fi ;;
        custom)
            [[ -n "$TLS_KEY" && -n "$TLS_CERT" ]] || die "ovnode tls custom needs CERT and KEY" "$EX_USAGE"
            [[ -f "$TLS_KEY" && -f "$TLS_CERT" ]] || die "Key or certificate file not found: $TLS_KEY $TLS_CERT" "$EX_ERROR"
            TLS_METHOD="custom" ;;
        *) die "ovnode tls: unknown option '$TLS_ACTION'  (see: ovnode tls)" "$EX_USAGE" ;;
    esac
    setup_tls || return "$EX_ERROR"
    node_tls_install "$TLS_KEY" "$TLS_CERT"
    # The file holds the previous certificate; `ovnode info` prints live values
    # when it is gone.
    rm -f "$(node_data_dir)/setup-info"
    render_ok "Certificate updated — restarting the node agent"
    render_note "A panel that stored the old certificate needs the new one: ${CLI_NAME} tls cert"
    node_service_action restart
}

# Put the new pair where the agent looks for it.
#
# A path that .env declares is used as it is. A fresh install declares none and
# the agent serves its PKI certificate; without a declaration the new pair would
# never be served, so the two missing lines are added.
node_tls_install() {  # node_tls_install KEY CERT
    local key="$1" cert="$2" envfile="$AppDir/.env" dest_key dest_cert
    { read -r dest_key; read -r dest_cert; } < <(node_tls_paths)
    mkdir -p "$(dirname "$dest_key")" "$(dirname "$dest_cert")" \
        || die "Could not create the certificate directory" "$EX_ERROR"
    if [[ ! "$key" -ef "$dest_key" ]]; then
        ( umask 077; cp -f "$key" "$dest_key" ) || die "Could not install the key at $dest_key" "$EX_ERROR"
    fi
    if [[ ! "$cert" -ef "$dest_cert" ]]; then
        cp -f "$cert" "$dest_cert" || die "Could not install the certificate at $dest_cert" "$EX_ERROR"
    fi
    chmod 600 "$dest_key" && chmod 644 "$dest_cert" \
        || die "Could not set the permissions of $dest_key and $dest_cert" "$EX_ERROR"
    env_declare "$envfile" TlsKeyFile "$dest_key" && env_declare "$envfile" TlsCertFile "$dest_cert" \
        || die "Could not add TlsKeyFile and TlsCertFile to $envfile" "$EX_ERROR"
}

# Roll back to the newest pre-update code snapshot (update failover).
do_rollback() {
    [[ -d "$AppDir" ]] || die "Not installed ($AppDir missing)" "$EX_NOTINSTALLED"
    # An interrupted transaction owns recovery: rollback must not fight it.
    if [[ -f "$(node_data_dir)/update-maintenance" ]]; then
        die "An update transaction is interrupted — run: ovnode recover-update" "$EX_ERROR"
    fi
    local snap
    snap="$(latest_snapshot node "$(basename "$AppDir")")"
    [[ -n "$snap" ]] || die "No code snapshot of $AppDir in $(backup_root) — nothing to roll back to" "$EX_ERROR"
    # Two app dirs may share a basename; the .env inside the snapshot settles it.
    local snap_node this_node
    snap_node="$(tar xzf "$snap" -O "$(basename "$AppDir")/.env" 2>/dev/null | sed -n 's/^Instance=//p' | head -1 | tr -d '\r' || true)"
    this_node="$(env_get "$AppDir/.env" Instance)"
    [[ -z "$snap_node" || -z "$this_node" || "$snap_node" == "$this_node" ]] \
        || die "The newest snapshot belongs to node '$snap_node', not '$this_node': $snap" "$EX_ERROR"
    # Code-only rollback keeps live state. The previous binary cannot decode
    # v2 usage counters and would overwrite them, so refuse before touching
    # any service; a verified state restore replaces those files instead.
    if has_incompatible_usage_counters; then
        # A v2 snapshot can read v2 counters; only refuse when the snapshot is
        # older than v2 or carries no version marker.
        local prev_ver
        prev_ver="$(tar xzf "$snap" -O "$(basename "$AppDir")/VERSION" 2>/dev/null | head -1 || true)"
        case "$prev_ver" in
            2.*) : ;;
            *) die "Refusing code-only rollback: v2 usage counters in $(node_data_dir)/usage are not readable by the previous binary. Restore the matching pre-update data backup instead ('ovnode restore' quiesces the services), or keep the current binary." "$EX_ERROR" ;;
        esac
    fi
    check_root
    render_kv "Snapshot" "$snap"
    [[ "$YES" -eq 1 ]] || confirm "Restore the pre-update tree and restart?" || exit "$EX_OK"
    validate_archive_members "$snap" || die "Snapshot contains unsafe members: $snap" "$EX_ERROR"
    local port tls scheme
    port="$(env_get "$AppDir/.env" ApiPort)"; : "${port:=$DEFAULT_PORT}"
    tls="$(tls_method_of "$AppDir/.env")"; : "${tls:=selfsigned}"
    scheme="http"; [[ "$tls" != "none" ]] && scheme="https"
    systemctl_bounded stop "$SYSTEMD_SERVICE" >/dev/null 2>&1 || true
    tar -xzf "$snap" -C "$(dirname "$AppDir")" >/dev/null 2>&1 \
        || die "Rollback extract failed — snapshot kept at $snap" "$EX_ERROR"
    run "Restarting node agent" systemctl_bounded restart "$SYSTEMD_SERVICE"
    if wait_health "${scheme}://127.0.0.1:${port}/sync/health" 45; then
        render_ok "Rolled back and healthy"
    else
        die "Rollback did not restore health — snapshot at $snap, data backups in $(backup_root)." "$EX_ERROR"
    fi
}

# Node registration values, re-readable at any time — the installer shows them
# once on the Ready card, and this is how they come back after --quiet or a
# closed terminal. Read from the same .env the agent loads, so they cannot drift.
# `ovnode auth`. The node has one credential and two states — before the panel
# has it, and after — and the right action differs between them, so the state
# comes first and the action follows from it. Same shape as the panel's
# `ovmanager auth`, so the rule is learned once for both tools.
do_auth() {
    [[ -f "$AppDir/.env" ]] || die "OVNode is not installed." "$EX_NOTINSTALLED"
    check_root

    local node port tls key scheme host
    node="$(env_get "$AppDir/.env" Instance)"
    [[ -n "$node" ]] || node="ovnode"
    port="$(env_get "$AppDir/.env" ApiPort)"
    [[ -n "$port" ]] || port="$DEFAULT_PORT"
    tls="$(tls_method_of "$AppDir/.env")"
    [[ -n "$tls" ]] || tls="selfsigned"
    key="$(env_get "$AppDir/.env" ApiKey)"
    [[ -n "$key" ]] || die "No API key found in $AppDir/.env" "$EX_ERROR"

    scheme="http"
    if [[ "$tls" != "none" ]]; then scheme="https"; fi
    host="$(primary_ip)"

    case "$AUTH_ACTION" in
        key)
            render_kv "Node"     "$node"
            render_kv "Service"  "${scheme}://${host}:${port}"
            # The API key and the certificate are the two values an operator
            # copies into the panel, so both are shown here, bold, like the key
            # always was. The certificate is public; the key is not.
            render_key "API key" "$key"
            certfile="$(served_cert_file)"
            if [[ -f "$certfile" ]]; then
                render_key "Certificate" "$(cat "$certfile")"
            fi
            render_line "  register this node in the panel: Nodes → Add Node"
            return 0 ;;
        rotate) auth_rotate; return $? ;;
        disconnect) auth_disconnect; return $? ;;
    esac

    render_kv "Owner"     "$node"
    render_kv "Service"   "${scheme}://${host}:${port}"
    render_kv "API key"   "set — see: ovnode auth key"
    # State first: is a panel attached to this node at all?
    if [[ -f "$PAIRING_FILE" ]]; then
        render_kv "Panel"     "paired — release with: ovnode auth disconnect"
    else
        render_kv "Panel"     "not paired — the first panel to call with its id pairs"
    fi
    render_blank
    render_kv "Key"    "ovnode auth key — print the node name and API key"
    render_kv "Rotate" "ovnode auth rotate — generate a new key"
    render_kv "Disconnect" "ovnode auth disconnect — release the paired panel now"
}

# Generate a replacement key, print it, and tell the operator the one line to
# change. It does not edit .env.
# .env is written once by the installer and belongs to the operator afterwards —
# the same rule that retired env_set. A command that quietly rewrote the file
# would reopen exactly the split-brain that rule exists to prevent, and the
# operator would have no way to see that the file their backups carry had
# changed under them. So the key is generated, shown, and left for them.
auth_rotate() {
    local envfile="$AppDir/.env" new
    # Same generator and length the installer uses, so a rotated key is
    # indistinguishable from an installed one — anything that validates length
    # or shape keeps working.
    new="$(openssl rand -hex 32)" || die "Could not generate a key" "$EX_ERROR"
    [[ ${#new} -ge 16 ]] || die "Could not generate a key" "$EX_ERROR"

    render_ok "new API key"
    render_key "API key" "$new"
    render_line "  change one line in $envfile:"
    render_line "    ApiKey=$new"
    render_line "  then: ovnode restart, and give the panel the same key"
    render_line "  the old key stops working the moment the agent restarts"
}

# Release the panel pairing now rather than waiting out the node's 30-minute
# lease — the manual handoff after a panel is rebuilt or retired. The record
# is one small file and deleting it is the whole operation: the next panel to
# call with its id pairs fresh.
auth_disconnect() {
    if [[ -f "$PAIRING_FILE" ]] && rm -f "$PAIRING_FILE"; then
        render_ok "pairing released"
        render_line "  the next panel to call this node pairs with it fresh"
    else
        render_ok "this node is not paired"
    fi
}

# `ovnode config` — every effective setting and where it comes from. Read-only.
#
# The question it answers is the one a hand-edited .env raises: is the agent
# using this file, or something else? Everything the agent needs at boot lives
# here and nowhere else, so the honest answer is "all of it, and here is the
# file" — which is worth saying once, in a place an operator can look.
do_info() {
    [[ -f "$AppDir/.env" ]] || die "OVNode is not installed." "$EX_NOTINSTALLED"
    check_root
    local info_file
    info_file="$(node_data_dir)/setup-info"
    if [[ -f "$info_file" ]]; then
        cat "$info_file"
        return 0
    fi
    # Older installs have no setup-info file: print the live values.
    local envfile="$AppDir/.env" certfile node port tls scheme host key
    node="$(env_get "$envfile" Instance)"; : "${node:=ovnode}"
    port="$(env_get "$envfile" ApiPort)"; : "${port:=$DEFAULT_PORT}"
    tls="$(tls_method_of "$envfile")"; : "${tls:=selfsigned}"
    key="$(env_get "$envfile" ApiKey)"
    scheme="http"; [[ "$tls" != "none" ]] && scheme="https"
    host="$(primary_ip)"
    certfile="$(served_cert_file)"
    printf '# OVNode connection details\n'
    printf 'Address: %s\n' "$host"
    printf 'Port: %s\n' "$port"
    printf 'Protocol: %s\n' "$scheme"
    printf 'API Key: %s\n' "$key"
    printf 'Certificate:\n'
    [[ -f "$certfile" ]] && cat "$certfile"
    return 0
}

pick_editor() {
    if [[ -n "${EDITOR:-}" ]]; then printf '%s' "$EDITOR"; return 0; fi
    if [[ -n "${VISUAL:-}" ]]; then printf '%s' "$VISUAL"; return 0; fi
    local e
    for e in nano vi vim; do
        if command -v "$e" >/dev/null 2>&1; then printf '%s' "$e"; return 0; fi
    done
    return 1
}

do_edit() {
    [[ -f "$AppDir/.env" ]] || die "OVNode is not installed." "$EX_NOTINSTALLED"
    check_root
    local file
    for candidate in "$OPENVPN_ROOT"/server/*/server.conf; do
        [[ -f "$candidate" ]] || continue
        file="$candidate"
        break
    done
    [[ -n "${file:-}" ]] || die "OpenVPN server config not found under $OPENVPN_ROOT/server/*" "$EX_ERROR"
    local editor
    editor="$(pick_editor)" || die "No editor found (set EDITOR)" "$EX_ERROR"
    "$editor" "$file"
    render_note "Restart OpenVPN to apply: ovnode restart core"
}

do_edit_env() {
    [[ -f "$AppDir/.env" ]] || die "OVNode is not installed." "$EX_NOTINSTALLED"
    check_root
    local file="$AppDir/.env"
    local editor
    editor="$(pick_editor)" || die "No editor found (set EDITOR)" "$EX_ERROR"
    "$editor" "$file"
    render_note "Restart the node agent to apply: ovnode restart"
}

do_config() {
    local envfile="$AppDir/.env"
    [[ -f "$envfile" ]] || die "OVNode is not installed." "$EX_NOTINSTALLED"
    check_root
    render_line ""
    render_line "${B}settings${NC}"
    render_blank
    local key value
    while IFS='=' read -r key value; do
        [[ -n "$key" && "$key" != \#* ]] || continue
        case "$key" in
            ApiKey)
                # Never printed. `ovnode auth key` is where it is shown, once,
                # on purpose — a value that appears in two places is a value
                # that ends up in a screenshot.
                render_kv "$key" "set — see: ovnode auth key" ;;
            TLS_METHOD|TlsKeyFile|TlsCertFile)
                render_kv "$key" "$value  — read by ovnode tls" ;;
            *)
                render_kv "$key" "$value" ;;
        esac
    done < "$envfile"
    render_blank
    render_line "  .env is written once by the installer and never by this tool"
    render_line "  edit it freely; changes take effect on: ovnode restart"
}

# ── Completion ─────────────────────────────────────────────────────────
# ~20 subcommands is more than anyone remembers, so Tab beats reading --help.
generate_completion() {
    cat <<'EOF'
_ovnode_completions() {
    local cur
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    local cmds="status config info update enable disable restart restart-vpn logs backup restore auto-backup tls rollback recover-update uninstall completion help start stop"
    local flags="--yes -y --help -h --quiet -q --purge --keep -v --version --fix -a --all"
    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "$flags" -- "$cur") )
    else
        COMPREPLY=( $(compgen -W "$cmds" -- "$cur") )
    fi
    return 0
}
EOF
    echo "complete -F _ovnode_completions ${CLI_NAME}"
}

# Not gated on EUID: what matters is whether the file can be written, and saying
# so beats a generic "must run as root" when it is really a permission problem.
do_completion() {
    local file="$COMPLETION_DIR/ovnode"
    mkdir -p "$COMPLETION_DIR" 2>/dev/null \
        || die "Could not create $COMPLETION_DIR — run as root." "$EX_ERROR"
    generate_completion > "$file" 2>/dev/null \
        || die "Could not write $file — run as root." "$EX_ERROR"
    chmod 644 "$file" 2>/dev/null || true
    render_ok "Bash completion installed to $file"
    render_line "Activate it in this session:  source $file"
    render_line "New terminals load it automatically."
}

# ── Help / args ────────────────────────────────────────────────────────
show_help() {
    # Twelve verbs, one screen, and the same shape as the panel's so the two
    # read as one product. Everything else is one flag away.
    cat << 'EOF' >&2
  ovnode — the OVNode operator CLI

  USAGE
    ovnode status              Agent, health, version, service address  (--all for paths)
    ovnode logs [N|-f]         Last N lines, or follow live
    ovnode restart             Restart the node agent
    ovnode restart core        Restart the OpenVPN server
    ovnode enable | disable    Automatic start on or off

    ovnode auth                Owner credential — lists the options
    ovnode info                Connection details (address, port, key, cert)
    ovnode edit                Edit the OpenVPN server config
    ovnode edit-env            Edit the node .env file
    ovnode auth key            Node name and API key
    ovnode certificate         Node certificate (panel Server CA)
    ovnode auth rotate         Generate a new API key
    ovnode auth disconnect     Release the paired panel now
    ovnode tls                 Certificate — lists the options

    ovnode backup [--keep N]   Write a state + PKI backup now
    ovnode backup schedule     on | off | status — the host timer
    ovnode restore [NAME]      List backups, or restore one

    ovnode update              Staged update; recovers an interrupted one first
    ovnode rollback            Restore the pre-update code snapshot
    ovnode uninstall           Remove the node (--purge for data too)

  full reference: ovnode help --all
EOF
    exit "$EX_OK"
}

# The full reference. "One flag away" only works if the flag is there.
show_help_full() {
    cat << 'EOF' >&2
  ovnode — the OVNode operator CLI

  COMMANDS
    ovnode status              Agent, health, version, service address
    ovnode status --all        Adds node name, mode, port and TLS paths
    ovnode logs [N|-f]         Last N lines (default 100), or follow live
    ovnode restart             Restart the node agent
    ovnode restart core        Restart the OpenVPN server process
    ovnode enable | disable    Turn automatic start on or off

    ovnode auth                Credential state, and what to do about it
    ovnode info                Connection details (address, port, key, cert)
    ovnode auth key            Node name and API key
    ovnode auth rotate         Generate a new API key, printed not stored
    ovnode auth disconnect     Release the paired panel (otherwise a 30-min lease)
    ovnode tls                 Certificate: method, key, cert, expiry
    ovnode tls selfsigned      New self-signed certificate
    ovnode tls le IP|DOMAIN    Let's Encrypt — ip or domain, detected
    ovnode tls custom CERT KEY Use your own pair

    ovnode backup [--keep N]   Write a verified state + PKI backup now
    ovnode backup schedule     on | off | status — the host timer
    ovnode restore [NAME]      List data backups, or restore one by name
    ovnode update              Staged update with automatic failover
    ovnode rollback            Restore the newest pre-update code snapshot
    ovnode uninstall [--purge] Remove the node (data kept unless --purge)
    ovnode completion          Install bash completion, print the source line
    ovnode config              Every effective setting and where it comes from

  RETIRED NAMES — still work, no longer in the short help
    ovnode restart-vpn         → ovnode restart core
    ovnode auto-backup         → ovnode backup schedule
    ovnode recover-update      → ovnode update (it recovers first)
    ovnode start | stop        → ovnode restart

  OPTIONS
    --instance NAME     Act on another node on this host (/opt/NAME)
    -y, --yes           Never prompt
    -a, --all           status: include everything
    --keep N            backup: how many backups to keep
    --purge             uninstall: also delete data and PKI
    -v, --version V     update: pin a release, e.g. -v v1.0.15
    -q, --quiet         Suppress progress logs        [Quiet=1]
    -h, --help          This help

  ENVIRONMENT
    Yes=1           same as -y
    Purge=1         same as --purge
    Quiet=1         same as -q
    CI=true             implies -y

  .env
    Written once by the installer. It owns the boot
    settings outright — Instance, DataDir, ApiPort, ApiKey,
    TlsKeyFile, TlsCertFile — because the agent cannot open its
    state without DataDir and cannot bind without the ports. Edit it freely;
    changes take effect on restart.

    `ovnode auth rotate` prints a new key and the line to change rather than
    writing it, for the same reason. The one exception is `ovnode tls`: it adds
    TlsKeyFile and TlsCertFile if they are missing, and never changes them.

    The API key lives here, not in the panel. It is printed by the installer and
    by `ovnode auth key`; neither can be recovered elsewhere, so losing .env means
    re-enrolling the node.

  Update and uninstall are implemented in install.sh — this script delegates to
  $AppDir/install.sh so there is exactly one copy of each.
EOF
    exit "$EX_OK"
}

parse_args() {
    local need2='[[ $# -ge 2 ]] || die "$1 needs a value" "$EX_USAGE"'
    while [[ $# -gt 0 ]]; do
        case "$1" in
            status)       ACTION="status"; shift ;;
            --instance)   eval "$need2"; select_instance "$2"; shift 2 ;;
            update)       ACTION="update"; shift ;;
            uninstall|--uninstall) ACTION="uninstall"; shift ;;
            help|--help|-h)
                          # "One flag away" only works if the flag is there.
                          # The spaces matter: `ovnode help --all` puts --all last,
                          # so a bare suffix match never fires.
                          [[ " $* " == *" --all "* ]] && show_help_full
                          show_help ;;
            start)        ACTION="start"; shift ;;
            stop)         ACTION="stop"; shift ;;
            restart)      ACTION="restart"; shift
                          # `restart core` is the OpenVPN server process, named
                          # here rather than as a second verb so the two restarts
                          # sit next to each other and cannot drift apart.
                          if [[ "${1:-}" == "core" ]]; then ACTION="restart-core"; shift; fi ;;
            enable|disable) ACTION="$1"; shift ;;
            auto-backup)  ACTION="auto-backup"; shift
                          if [[ $# -ge 1 && "$1" != -* ]]; then AUTO_BACKUP_ACTION="$1"; shift; fi ;;
            --keep)       eval "$need2"; BACKUP_KEEP="$2"; shift 2 ;;
            --time)       eval "$need2"; BACKUP_TIME="$2"; shift 2 ;;
            restore)      ACTION="restore"; shift
                          if [[ $# -ge 1 && "$1" != -* ]]; then RESTORE_NAME="$1"; shift; fi ;;
            rollback)     ACTION="rollback"; shift ;;
            completion)   ACTION="completion"; shift ;;
            logs)         ACTION="logs"
                          if [[ $# -ge 2 && ( "$2" == "-f" || "$2" =~ ^[0-9]+$ ) ]]; then
                              LOGS_ARG="$2"; shift 2
                          else
                              shift
                          fi ;;
            backup)       ACTION="backup"; shift
                          if [[ "${1:-}" == "schedule" ]]; then
                              # One shift, not `shift 2`: the arm already consumed
                              # "backup", so only "schedule" is left. `shift 2` on
                              # one argument is an error under the ERR trap, which
                              # is what made this print a trap warning and nothing
                              # else.
                              ACTION="auto-backup"; AUTO_BACKUP_ACTION="status"
                              shift
                              # Then the action, if there is one. Without this the
                              # word after "schedule" fell through to the next
                              # arm: `backup schedule on` said "Unknown option:
                              # on", and `backup schedule status` ran the full
                              # status screen instead.
                              if [[ $# -ge 1 && "$1" != -* ]]; then
                                  AUTO_BACKUP_ACTION="$1"; shift
                              fi
                          fi ;;
            auth)         ACTION="auth"; shift
                          AUTH_ACTION=""
                          if [[ $# -ge 1 && "$1" != -* ]]; then
                              case "$1" in
                                  key)    AUTH_ACTION="key"; shift ;;
                                  rotate) AUTH_ACTION="rotate"; shift ;;
                                  disconnect) AUTH_ACTION="disconnect"; shift ;;
                                  *) die "ovnode auth: unknown option '$1'  (see: ovnode auth)" "$EX_USAGE" ;;
                              esac
                          fi ;;
            # ── the two grouped commands ──
            # Bare, each prints what it can do; a subcommand acts. Same rule as
            # the panel's tls/auth/url, so the shape is learned once for both.
            tls)          ACTION="tls"; shift
                          TLS_ACTION=""
                          if [[ $# -ge 1 && "$1" != -* ]]; then
                              case "$1" in
                                  selfsigned) TLS_ACTION="selfsigned"; shift ;;
                                  le)         eval "$need2"; TLS_ACTION="le"; TLS_DOMAIN="$2"; shift 2 ;;
                                  custom)     eval "$need2"; eval "$need2"
                                              TLS_ACTION="custom"; TLS_CERT="$2"; TLS_KEY="$3"; shift 3 ;;
                                   cert|certificate) TLS_ACTION="cert"; shift ;;
                                  *) die "ovnode tls: unknown option '$1'  (see: ovnode tls)" "$EX_USAGE" ;;
                              esac
                          fi ;;
            config)       ACTION="config"; shift ;;
            info|setup-info) ACTION="info"; shift ;;
            edit)         ACTION="edit"; shift ;;
            edit-env)     ACTION="edit-env"; shift ;;

            # ── retired names ──
            # Still dispatched, out of the short help, and mapped in
            # `ovnode help --all`. Nothing warns, because a deprecation line on
            # every nightly backup job is noise rather than notice.
            #
            # One block, one arm per old name. They used to be scattered through
            # the case, which is how `credentials` ended up defined twice with
            # the first one winning and `ovnode backup schedule` becoming dead
            # code — both shipped, both invisible to the tests.
            restart-vpn)  ACTION="restart-core"; shift ;;
            recover-update) ACTION="recover-update"; shift ;;

            --yes|-y)     YES=1; shift ;;
            --purge)      PURGE=1; shift ;;
            --fix)        FIX=1; shift ;;
            -q|--quiet)   QUIET=1; shift ;;
            -a|--all)     SHOW_ALL=1; shift ;;
            -v|--version) eval "$need2"; PIN="$2"; shift 2 ;;
            *)            die "Unknown option: $1 (ovnode help for usage)" "$EX_USAGE" ;;
        esac
    done
}

# ── Main ───────────────────────────────────────────────────────────────
main() {
    parse_args "$@"
    # Bare, it lists. There is no menu.
    #
    # The menu was a second hand-maintained list of this tool's own commands,
    # and it drifted twice: it had ten items against thirteen verbs, and one arm
    # still called a function that had been deleted. Every new command had to be
    # wired into it and nothing failed when someone forgot.
    #
    # The list is the same text as `ovnode help`, so there is one place a verb is
    # written down rather than two, and `ovmanager` behaves this way too.
    [[ -z "$ACTION" ]] && { show_help; exit "$EX_OK"; }
    local rc=0
    case "$ACTION" in
        status)    do_status; exit "$EX_OK" ;;
        auth)      do_auth; exit $? ;;
        config)    do_config; exit "$EX_OK" ;;
        info)      do_info; exit "$EX_OK" ;;
        edit)      do_edit; exit "$EX_OK" ;;
        edit-env)  do_edit_env; exit "$EX_OK" ;;
        update|recover-update) delegate_update; exit "$EX_OK" ;;
        start|stop|restart) check_root; node_service_action "$ACTION"; exit "$EX_OK" ;;
        enable|disable) check_root; node_autostart "$ACTION"; exit "$EX_OK" ;;
        restart-core) check_root; restart_vpn; exit "$EX_OK" ;;
        logs) do_node_logs "$LOGS_ARG"; exit "$EX_OK" ;;
        backup) check_root; do_node_backup; exit "$EX_OK" ;;
        restore) do_restore "$RESTORE_NAME"; exit "$EX_OK" ;;
        auto-backup) check_root; auto_backup_cli "$AUTO_BACKUP_ACTION"; exit "$EX_OK" ;;
        tls) check_root; node_tls; exit $? ;;
        rollback) do_rollback; exit "$EX_OK" ;;
        completion) do_completion; exit "$EX_OK" ;;
        uninstall) delegate_uninstall; exit "$EX_OK" ;;
    esac
}

main "$@"
