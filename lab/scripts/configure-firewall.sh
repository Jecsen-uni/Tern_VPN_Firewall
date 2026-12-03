#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID != 0 || $HOSTNAME != vpn-lab-gateway || $# != 0 ]]; then
    echo 'Run with sudo on vpn-lab-gateway.' >&2
    exit 2
fi

saved_rules=$(ufw show added)
while IFS= read -r rule; do
    case "$rule" in
        'ufw route allow in on wg0 out on enp0s9 from 10.77.30.20 to 10.77.20.10 port '*)
            permitted_ports='8080|22|19999'
            ;;
        'ufw route allow in on wg0 out on enp0s9 from 10.77.30.30 to 10.77.20.10 port '*)
            permitted_ports='8080'
            ;;
        'ufw route '*) permitted_ports='' ;;
        *) continue ;;
    esac
    if [[ -z $permitted_ports || ! $rule =~ \ port\ ($permitted_ports)\ proto\ tcp($|\ comment\ ) ]]; then
        printf 'Unexpected routed UFW rule: %s\nReview it with ufw show added before applying the lab policy.\n' "$rule" >&2
        exit 1
    fi
done <<< "$saved_rules"

# The VirtualBox loopback SSH forward appears on the NAT NIC from 10.0.2.2.
ufw allow in on enp0s3 proto tcp from 10.0.2.2 to any port 22 comment 'Lab host management'
ufw allow in on enp0s8 proto udp from 10.77.10.0/24 to 10.77.10.1 port 51820 comment 'WireGuard outside'
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed

for port in 8080 22 19999; do
    ufw route allow in on wg0 out on enp0s9 proto tcp from 10.77.30.20 to 10.77.20.10 port "$port" comment 'Admin to services'
done
ufw route allow in on wg0 out on enp0s9 proto tcp from 10.77.30.30 to 10.77.20.10 port 8080 comment 'Cashier to POS'

ufw --force enable
printf '%s\n' 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/90-vpn-lab-forward.conf
sysctl -w net.ipv4.ip_forward=1
ufw status verbose
