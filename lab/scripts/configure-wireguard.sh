#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage on the named lab VM:
  sudo bash configure-wireguard.sh public-key
  sudo bash configure-wireguard.sh gateway ADMIN_PUBLIC_KEY [CASHIER_PUBLIC_KEY]
  sudo bash configure-wireguard.sh admin GATEWAY_PUBLIC_KEY
  sudo bash configure-wireguard.sh cashier GATEWAY_PUBLIC_KEY

The gateway command without a cashier key applies the admin-only policy.
EOF
    exit 2
}

role=${1:-}
local_role=${HOSTNAME#vpn-lab-}
if [[ $EUID != 0 ]]; then
    echo 'Run this script with sudo.' >&2
    exit 2
fi
if [[ $HOSTNAME != "vpn-lab-$local_role" || ! $local_role =~ ^(gateway|admin|cashier)$ ]]; then
    usage
fi

case "$role" in
    public-key) [[ $# == 1 ]] || usage ;;
    gateway) [[ $local_role == gateway && ( $# == 2 || $# == 3 ) ]] || usage ;;
    admin|cashier) [[ $role == "$local_role" && $# == 2 ]] || usage ;;
    *) usage ;;
esac

shift
for peer_key in "$@"; do
    [[ $peer_key =~ ^[A-Za-z0-9+/]{43}=$ ]] || usage
    canonical=$(printf '%s' "$peer_key" | base64 --decode | base64)
    if [[ $canonical != "$peer_key" || $peer_key =~ ^A{43}=$ ]]; then
        echo 'Peer key must be a nonzero, canonical WireGuard public key.' >&2
        exit 2
    fi
done

umask 077
install -d -m 700 /etc/wireguard
exec 9>/run/lock/vpn-lab-wireguard.lock
flock 9
stage=$(mktemp -d /etc/wireguard/.vpn-lab.XXXXXX)
trap 'rm -f -- "$stage/wg0.conf" "$stage/stripped" "$stage/private.key"; rmdir -- "$stage"' EXIT

key_file=/etc/wireguard/vpn-lab.key
if [[ ! -e $key_file ]]; then
    wg genkey > "$stage/private.key"
    mv -- "$stage/private.key" "$key_file"
fi

public_key=$(wg pubkey < "$key_file")
if [[ $role == public-key ]]; then
    printf '%s\n' "$public_key"
    exit
fi

if [[ $1 == "$public_key" || ${2:-} == "$public_key" || $1 == "${2:-}" ]]; then
    echo 'Peer keys must be distinct from one another and from the local key.' >&2
    exit 2
fi

private_key=$(<"$key_file")
config="$stage/wg0.conf"
if [[ $role == gateway ]]; then
    cat > "$config" <<EOF
[Interface]
Address = 10.77.30.1/24
ListenPort = 51820
PrivateKey = $private_key

[Peer]
PublicKey = $1
AllowedIPs = 10.77.30.20/32
EOF
    if [[ $# == 2 ]]; then
        printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.30.30/32\n' "$2" >> "$config"
    fi
else
    if [[ $role == admin ]]; then
        address=10.77.30.20
    else
        address=10.77.30.30
    fi
    cat > "$config" <<EOF
[Interface]
Address = $address/32
PrivateKey = $private_key

[Peer]
PublicKey = $1
Endpoint = 10.77.10.1:51820
AllowedIPs = 10.77.20.0/24
EOF
fi

wg-quick strip "$config" > "$stage/stripped"
if ! cmp -s -- "$config" /etc/wireguard/wg0.conf; then
    mv -- "$config" /etc/wireguard/wg0.conf
fi
if ip link show dev wg0 > /dev/null 2>&1; then
    if ! wg syncconf wg0 "$stage/stripped"; then
        if [[ $role == gateway ]]; then
            # The old running policy may still allow a peer that was just revoked.
            systemctl stop wg-quick@wg0.service || true
            if ip link show dev wg0 > /dev/null 2>&1; then
                ip link delete dev wg0
            fi
            echo 'Live update failed. Gateway tunnel stopped. Start wg-quick@wg0 after diagnosing the error.' >&2
        else
            echo 'Live update failed. The new configuration was saved on disk.' >&2
        fi
        exit 1
    fi
fi
systemctl enable --now wg-quick@wg0.service
