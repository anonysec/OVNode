#!/usr/bin/env bash
# shellcheck disable=SC2329
# Real-host smoke test for a fresh OVNode install. Run as root, on the node:
#
#   sudo bash scripts/smoke-test.sh                          # the default node
#   sudo AppDir=/opt/node2 bash scripts/smoke-test.sh        # another one
#
# Paths, port, key and service name come from the node's .env. A node that is
# paired with a panel answers only that panel: pass its id as PanelId.
set -uo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "This smoke test must run as root." >&2
    exit 2
fi

AppDir="${AppDir:-/opt/ovnode}"
if [[ ! -r "${AppDir}/.env" ]]; then
    echo "No node at ${AppDir} (.env is missing)." >&2
    exit 2
fi

env_value() {  # KEY DEFAULT
    local value
    value="$(sed -n "s/^$1=//p" "${AppDir}/.env" | head -n 1)"
    printf '%s' "${value:-$2}"
}

INSTANCE="$(env_value Instance ovnode)"
VPN_ROOT="$(env_value OpenVpnRoot "/var/lib/${INSTANCE}/openvpn")"
PKI="${VPN_ROOT}/server/pki"
PORT="${PORT:-$(env_value ApiPort 2083)}"
KEY="$(env_value ApiKey '')"
BASE="https://127.0.0.1:${PORT}"

if [[ -t 1 ]]; then
    GREEN=$'\033[32m'
    RED=$'\033[31m'
    RESET=$'\033[0m'
else
    GREEN=''
    RED=''
    RESET=''
fi

failures=0

check() {
    local name="$1"
    shift
    if "$@"; then
        printf '%sPASS %s%s\n' "${GREEN}" "${name}" "${RESET}"
    else
        printf '%sFAIL %s%s\n' "${RED}" "${name}" "${RESET}"
        failures=$((failures + 1))
    fi
}

for cmd in curl jq openssl iptables; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Missing required command: ${cmd}" >&2
        exit 2
    fi
done

API() {
    curl -sk --max-time 20 -H "key: ${KEY}" -H "X-Panel-ID: ${PanelId:-}" "$@"
}

# `jq -e` ends with 0 when there is no input at all, so a node that did not
# answer would pass. With -s an empty answer is an empty list, and .[0] null.
answer() { jq -es ".[0] | $1" >/dev/null 2>&1; }

check_health() {
    local body
    body="$(curl -sk --max-time 20 "${BASE}/sync/health")"
    answer '.success == true' <<<"${body}"
}

check_status() {
    local body
    body="$(API "${BASE}/sync/status")"
    answer '.success == true and .data.openvpn_running == true and (.data.crl_days_remaining | type == "number")' <<<"${body}"
}

check_wrong_key_401() {
    local code
    code="$(curl -sk --max-time 20 -o /dev/null -w '%{http_code}' -H 'key: definitely-wrong' "${BASE}/sync/status")"
    [[ "${code}" == "401" ]]
}

check_create_user() {
    local body
    body="$(API -X POST -H 'Content-Type: application/json' -d '{"id":"smoke1053","name":"smoke","max_logins":1}' "${BASE}/sync/user")"
    answer '.success == true' <<<"${body}"
}

check_download_ovpn() {
    local body
    body="$(API "${BASE}/sync/download/ovpn/smoke1053")"
    grep -q '<ca>' <<<"${body}" && grep -q '<key>' <<<"${body}"
}

check_revocation() {
    API -X DELETE "${BASE}/sync/user/smoke1053" >/dev/null 2>&1 || true
    API -X POST -H 'Content-Type: application/json' -d '{"id":"smoke1053","name":"smoke","max_logins":1}' "${BASE}/sync/user" >/dev/null 2>&1 || true
    API -X DELETE "${BASE}/sync/user/smoke1053" >/dev/null 2>&1 || true

    if grep -q '^V.*/CN=smoke1053' "${PKI}/index.txt"; then
        return 1
    fi

    local count
    count="$(openssl crl -in "${PKI}/crl.pem" -noout -text 2>/dev/null | grep -c 'Serial Number' || true)"
    [[ "${count}" -ge 2 ]]
}

# Port and protocol have to be sent with every change, so send the current ones.
post_config() {  # [EXTRA_JSON]
    local cfg extra='{}'
    [[ -n "${1:-}" ]] && extra="$1"
    cfg="$(API "${BASE}/sync/config")"
    jq -c --argjson extra "${extra}" \
        '{ovpn_port: .data.port, protocol: .data.proto, set_new_setting: true} + $extra' <<<"${cfg}" |
        API -X POST -H 'Content-Type: application/json' -d @- "${BASE}/sync/config"
}

vpn_pids() { cat "${VPN_ROOT}"/server/*/ovnode.pid 2>/dev/null; }

# Sending the current settings must not restart OpenVPN: that drops all clients.
check_config_noop() {
    local before
    before="$(vpn_pids)"
    [[ -n "${before}" ]] || return 1
    post_config | answer '.success == true and .data.changed == false' || return 1
    sleep 3
    [[ "$(vpn_pids)" == "${before}" ]]
}

check_reserved_port() {
    local body
    body="$(API -X POST -H 'Content-Type: application/json' -d '{"ovpn_port":22,"protocol":"udp","set_new_setting":true}' "${BASE}/sync/config")"
    answer '.success == false' <<<"${body}"
}

# An extra port gets a redirect with this node's tag and loses it again.
check_nat() {
    local old port=8443
    old="$(API "${BASE}/sync/config" | jq -c '{port: .data.port, extra: (.data.extra_ports // [])}')"
    if jq -e --argjson p "${port}" '.port == $p or (.extra | index($p))' <<<"${old}" >/dev/null; then
        port=9443
    fi
    redirected() {
        local rules
        rules="$(iptables -t nat -S PREROUTING 2>/dev/null | grep -F -- "${INSTANCE}-redirect")"
        grep -qw -- "${port}" <<<"${rules}"
    }
    local with without rc=0
    with="$(jq -c --argjson p "${port}" '{extra_ports: (.extra + [$p] | join(","))}' <<<"${old}")"
    without="$(jq -c '{extra_ports: (.extra | join(","))}' <<<"${old}")"
    post_config "${with}" | answer '.success == true' && redirected || rc=1
    post_config "${without}" | answer '.success == true' || rc=1
    redirected && rc=1
    return "${rc}"
}

check_permissions() {
    [[ "$(stat -c '%a' "${VPN_ROOT}/server/tls.key" 2>/dev/null)" == "600" ]] &&
        [[ "$(stat -c '%a' "${PKI}/private" 2>/dev/null)" == "700" ]]
}

check_rate_lock() {
    local code last=''
    for _ in {1..12}; do
        code="$(curl -sk --max-time 20 -o /dev/null -w '%{http_code}' -H 'key: definitely-wrong' "${BASE}/sync/status")"
        last="${code}"
    done
    [[ "${last}" == "429" ]]
}

check "health endpoint" check_health
check "status endpoint" check_status
check "wrong key is 401" check_wrong_key_401
check "create user" check_create_user
check "download ovpn" check_download_ovpn
check "revocation re-issue" check_revocation
check "config no-op" check_config_noop
check "reserved port rejected" check_reserved_port
check "NAT redirect" check_nat
check "secret permissions" check_permissions
check "rate limit lockout" check_rate_lock

echo "Note: the smoke-test IP is now blocked for about 5 minutes; a correct request from this IP will also return 429 until then."

if (( failures > 0 )); then
    echo "${failures} check(s) failed."
    exit 1
fi

echo "All smoke checks passed."
exit 0
