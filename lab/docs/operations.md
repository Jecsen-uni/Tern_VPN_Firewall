# VPN lab operations runbook

The [lab README](../README.md) lists VM names, IPs, management ports, and permitted connections. Run all commands in the indicated lab VM unless a block specifies Windows PowerShell. WireGuard keys are generated inside each VM and stored under `/etc/wireguard` with root-only permissions. Exchange the public keys only.

## Deploy or resume the lab

Run `.\scripts\Deploy-Lab.ps1` from Windows PowerShell. The command provisions the guests and performs the setup below automatically. Rerun it with the same VM prefix, data directory, and port range to resume guest configuration. The following sections also support manual setup and maintenance.

If deployment stops while creating a VM, inspect its VirtualBox hardware and console before retrying. The bootstrap refuses to replace an existing VM or disk directory. For a separate clean retry, use a new `-LabName`, `-LabDirectory`, and `-FirstSshPort` as shown in the README. If a cached image or package fails its checksum, use a new `-CacheDirectory` to fetch a fresh copy.

VMs can be shut down from their Windows management SSH sessions with `sudo systemctl poweroff`. A subsequent deployment command starts them and verifies access using the persisted peer policy.

For a custom `-FirstSshPort`, use the chosen port for the gateway, then add one for services, two for admin, and three for cashier. Pass the services management port as the second argument when invoking `test-access.sh` directly.

## Prepare the gateway and clients

On the gateway and both clients, install `wireguard-tools`. The Ubuntu 24.04 lab image already has UFW and the kernel WireGuard module.

```bash
sudo apt-get update
sudo apt-get install --no-install-recommends wireguard-tools
```

If guest package downloads time out, download the Ubuntu Noble amd64 package on Windows. Verify the SHA-256, copy it to the affected VMs with `scp`, and install it with `sudo dpkg -i ./wireguard-tools_1.0.20210914-1ubuntu4_amd64.deb`. Use the filename and checksum listed for the package you download. [Ubuntu Noble package download](https://packages.ubuntu.com/noble/amd64/wireguard-tools/download)

In Windows PowerShell, copy the configuration and test scripts to the appropriate guests. These SSH connections use the VM bootstrap's localhost management ports.

```powershell
$key = Join-Path $env:LOCALAPPDATA 'VpnFirewallLab\lab_ed25519'
scp -i $key -P 22701 scripts/configure-wireguard.sh scripts/configure-firewall.sh ubuntu@127.0.0.1:
foreach ($port in 22703, 22704) {
    scp -i $key -P $port scripts/configure-wireguard.sh scripts/test-access.sh ubuntu@127.0.0.1:
}
```

Accept each VM's verified management host key on first connection. The Windows test runner uses the lab directory's `known_hosts` file if present and otherwise uses your normal OpenSSH file. Pass `-KnownHostsFile` to select a specific trust file.

## Bring up the administrator tunnel

Run `sudo bash configure-wireguard.sh public-key` on the gateway, admin, and cashier VMs. In the commands below, set `gateway_pub`, `admin_pub`, and `cashier_pub` on the VMs that need them using the corresponding public keys. Keep the local gateway console or Windows SSH session available while applying the firewall.

On the gateway, apply UFW before enabling forwarding, then configure the admin peer.

```bash
sudo bash configure-firewall.sh
sudo bash configure-wireguard.sh gateway "$admin_pub"
```

On the admin VM, bring up the split tunnel and prove the first service path.

```bash
sudo bash configure-wireguard.sh admin "$gateway_pub"
ip -4 route get 10.77.20.10
curl --noproxy '*' --fail --max-time 6 http://10.77.20.10:8080/healthz
```

Expect `dev wg0`, `src 10.77.30.20`, and `mock-pos ok`. Inspect `sudo wg show wg0 latest-handshakes` on the gateway after the request. Its timestamp for the admin peer should be nonzero.

## Set up SSH for the admin test

On the admin VM, generate a dedicated key for the services VM. This lab key is used for an unattended test.

```bash
ssh-keygen -t ed25519 -N '' -f ~/.ssh/vpn-lab-services-ed25519
cat ~/.ssh/vpn-lab-services-ed25519.pub
```

On the services VM, set `admin_ssh_pub` to the new public SSH key and add it to the existing `ubuntu` account. Restrict its use to the admin's VPN source address. Get the services VM's host key through the trusted management session.

```bash
entry=$(printf 'from="10.77.30.20",no-agent-forwarding,no-port-forwarding,no-X11-forwarding %s' "$admin_ssh_pub")
grep -qxF -- "$entry" ~/.ssh/authorized_keys || printf '%s\n' "$entry" >> ~/.ssh/authorized_keys
awk '{print "10.77.20.10", $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub
```

On the admin VM, set `service_host_key` to the full line printed by `awk` and pin it for the test.

```bash
printf '%s\n' "$service_host_key" > ~/.ssh/vpn-lab-services-known_hosts
bash test-access.sh admin
```

## Enroll the cashier and verify the policy

On the gateway, apply both public keys.

```bash
sudo bash configure-wireguard.sh gateway "$admin_pub" "$cashier_pub"
```

On the cashier VM, configure the tunnel and test the cashier role.

```bash
sudo bash configure-wireguard.sh cashier "$gateway_pub"
bash test-access.sh cashier
```

Run `bash test-access.sh admin` again on the admin VM. Pair the cashier's blocked ports with the admin's successful SSH login and dashboard response so a service outage cannot explain those results.

The Windows command `.\scripts\Test-LabAccess.ps1` runs both checks in that order and exits with an error if any check fails.

To verify the disconnected policy, use the Windows management session on each client. Stop WireGuard and add a temporary plain IPv4 route through the gateway so the test exercises UFW's routed policy. All three private TCP checks should fail. Remove the temporary route and restart WireGuard even if the test fails.

```bash
sudo systemctl stop wg-quick@wg0.service
sudo ip route add 10.77.20.0/24 via 10.77.10.1 dev enp0s8
bash test-access.sh disconnected
sudo ip route del 10.77.20.0/24 via 10.77.10.1 dev enp0s8
sudo systemctl start wg-quick@wg0.service
```

## Revoke access for a lost cashier device

On the gateway, apply only the current admin key. The command replaces the saved WireGuard configuration atomically and synchronizes the live interface. If the live synchronization fails, the gateway takes the tunnel down to avoid leaving the old policy in effect. Diagnose the failure before starting `wg-quick@wg0` again.

```bash
sudo bash configure-wireguard.sh gateway "$admin_pub"
sudo wg show wg0 peers
sudo awk '$1 == "PublicKey" { print $3 }' /etc/wireguard/wg0.conf
```

Both commands should print just the admin public key. Keep the cashier's local tunnel up and run `.\scripts\Test-LabAccess.ps1 -CashierState Revoked` from Windows. The cashier must still have a route via `wg0` but lose all three services. The admin must retain all three.

Reboot the gateway with `sudo systemctl reboot`. If the VM hangs in VirtualBox firmware, use a full power-off and start from VirtualBox. After reconnecting to its management port, verify `wg-quick@wg0.service` and UFW are active and confirm the cashier key is still absent. Repeat both client tests. To enroll a replacement, generate a new public/private key pair on the replacement device and follow the cashier enrollment procedure with its new public key.

## Troubleshoot

| Symptom | Check |
| --- | --- |
| No WireGuard handshake | Confirm the client can reach `10.77.10.1` on the outside segment. Check the gateway `wg0` service, UFW's UDP `51820` rule, and peer public keys. |
| Handshake works but the POS fails | On the client, check `ip -4 route get 10.77.20.10`. On the gateway, check `sysctl net.ipv4.ip_forward` and `sudo ufw status verbose`. On the services VM, check `ip route get 10.77.30.20`. |
| Firewall setup reports an unexpected routed rule | Run `sudo ufw show added`. Review and reconcile the unexpected rule before rerunning setup. The script leaves the rule in place for review. |
| Admin SSH fails but HTTP works | Check the pinned services host key, the admin's dedicated identity file, and the source-address restriction on the services VM. |
| Client reaches the Windows management forward | Confirm the client's VirtualBox NAT adapter shows `localhostReachable="0"` in `VBoxManage showvminfo <vm> --machinereadable`. |
| Both clients fail against the same service | Check the service VM listener with `ss -ltn` and confirm the gateway can reach the port before diagnosing the access rule. |

For logs, use `sudo journalctl -u wg-quick@wg0 -b` and `sudo journalctl -k -b -g 'UFW BLOCK'`. Check a service's logs with `sudo journalctl -u vpn-lab-web@pos -b` or `sudo journalctl -u vpn-lab-web@monitoring -b` on the services VM.
