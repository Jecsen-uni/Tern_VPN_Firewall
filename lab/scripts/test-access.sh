#!/usr/bin/env bash
set -euo pipefail

mode=${1:-}
management_port=${2:-22702}
if [[ $# -lt 1 || $# -gt 2 || ! $mode =~ ^(admin|cashier|revoked|disconnected)$ ||
      ! $management_port =~ ^[1-9][0-9]{0,4}$ ]] || (( management_port > 65535 )); then
    echo 'Usage: bash test-access.sh {admin|cashier|revoked|disconnected} [services-management-port]' >&2
    exit 2
fi

case "$mode:$HOSTNAME" in
    admin:vpn-lab-admin|cashier:vpn-lab-cashier|revoked:vpn-lab-cashier|disconnected:vpn-lab-admin|disconnected:vpn-lab-cashier) ;;
    *) echo 'Run this check on the matching lab client VM.' >&2; exit 2 ;;
esac

service_host=10.77.20.10
pos_url="http://$service_host:8080/healthz"
pos_page="http://$service_host:8080/"
monitor_url="http://$service_host:19999/"
failed=0

expect_output() {
    local label=$1 expected=$2 output
    shift 2
    if output=$("$@") && [[ $output == *"$expected"* ]]; then
        printf 'PASS [%s] %s\n' "$mode" "$label"
    else
        printf 'FAIL [%s] %s\n' "$mode" "$label" >&2
        failed=1
    fi
}

expect_denied() {
    local label=$1 port=$2 destination=${3:-$service_host} result=0
    timeout 4 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$destination" "$port" 2>/dev/null || result=$?
    if [[ $result == 1 || $result == 124 ]]; then
        printf 'PASS [%s] %s blocked\n' "$mode" "$label"
    else
        printf 'FAIL [%s] %s must be blocked (probe exit %s)\n' "$mode" "$label" "$result" >&2
        failed=1
    fi
}

if [[ $mode == disconnected ]]; then
    if ip link show dev wg0 >/dev/null 2>&1; then
        echo 'FAIL: stop wg-quick@wg0.service before the disconnected check.' >&2
        exit 1
    fi
    route=$(ip -4 route get "$service_host")
    if [[ $route != *' via 10.77.10.1 dev enp0s8 '* ]]; then
        printf 'FAIL: add the temporary cleartext route through the lab gateway, got %s\n' "$route" >&2
        exit 1
    fi
    printf 'PASS [%s] private service route via the outside gateway\n' "$mode"
else
    route=$(ip -4 route get "$service_host")
    expected_source=10.77.30.30
    if [[ $mode == admin ]]; then
        expected_source=10.77.30.20
    fi
    if [[ $route != *' dev wg0 '* || $route != *" src $expected_source "* ]]; then
        printf 'FAIL: expected wg0 and source %s, got %s\n' "$expected_source" "$route" >&2
        exit 1
    fi
    printf 'PASS [%s] private service route via wg0 (%s)\n' "$mode" "$expected_source"
fi

case "$mode" in
    admin|cashier)
        expect_output 'POS health' 'mock-pos ok' curl --noproxy '*' -fsS --max-time 6 "$pos_url"
        expect_output 'POS demo page' 'Branch Store POS' curl --noproxy '*' -fsS --max-time 6 "$pos_page"
        ;;
    *) expect_denied 'POS' 8080 ;;
esac

if [[ $mode == admin ]]; then
    expect_output 'Monitoring dashboard' 'Available memory' curl --noproxy '*' -fsS --max-time 6 "$monitor_url"
    expect_output 'SSH login to services VM' 'vpn-lab-services' \
        timeout 8 ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes \
        -o "UserKnownHostsFile=$HOME/.ssh/vpn-lab-services-known_hosts" \
        -i "$HOME/.ssh/vpn-lab-services-ed25519" "ubuntu@$service_host" hostname -s
else
    expect_denied 'Monitoring dashboard' 19999
    expect_denied 'SSH' 22
fi

expect_denied 'Windows-only management SSH' "$management_port" 10.0.2.2
exit "$failed"
