# VPN & Firewall Lab

A branch-store network lab built with Ubuntu Server, WireGuard, UFW, and Bash. Four VirtualBox VMs model an administrator device, a cashier device, a VPN gateway, and a private server running a mock point-of-sale (POS) page, SSH, and live host monitoring.

## Network and access plan

| VM | Outside `10.77.10.0/24` | Services `10.77.20.0/24` | WireGuard `10.77.30.0/24` | Windows loopback SSH |
| --- | --- | --- | --- | --- |
| `vpn-lab-gateway` | `10.77.10.1` | `10.77.20.1` | `10.77.30.1` | `22701` |
| `vpn-lab-services` | | `10.77.20.10` | | `22702` |
| `vpn-lab-admin` | `10.77.10.20` | | `10.77.30.20` | `22703` |
| `vpn-lab-cashier` | `10.77.10.30` | | `10.77.30.30` | `22704` |

The outside and services segments are separate VirtualBox internal networks. The services VM returns VPN traffic via `10.77.20.1`. Each guest also has a separate NAT adapter for packages and key-only SSH from the Windows host. The bootstrap disables guest access to Windows loopback so clients cannot use the host's SSH forwards. Run policy tests **inside the client VMs**.

```mermaid
flowchart LR
    Admin[Admin client] -->|WireGuard| Gateway[Ubuntu gateway]
    Cashier[Cashier client] -->|WireGuard| Gateway
    Gateway -->|UFW routed policy| Services[Private services VM]
    Services --- POS[Mock POS · TCP 8080]
    Services --- SSH[SSH · TCP 22]
    Services --- Dashboard[Monitoring · TCP 19999]
```

| Client | Mock POS `8080/tcp` | SSH `22/tcp` | Monitoring `19999/tcp` |
| --- | --- | --- | --- |
| Admin over VPN | Allow | Allow | Allow |
| Cashier over VPN | Allow | Block | Block |
| VPN disconnected | Block | Block | Block |
| Cashier VPN peer revoked | Block | Block | Block |

## Deploy on Windows

Use a 64-bit Windows host with hardware virtualization enabled, VirtualBox 7.2, PowerShell 7.3 or later, and the Windows OpenSSH client. Allow 6 GB of RAM for the four guests and disk space for the Ubuntu image and four VM disks. The default management ports are `22701` through `22704` on Windows loopback.

```powershell
.\scripts\Deploy-Lab.ps1
```

The deployment downloads and verifies the Ubuntu image and WireGuard tools on Windows, boots the guests, applies the VPN and firewall policy, and runs the live admin and cashier tests. The cache and default VM data live under `%LOCALAPPDATA%\VpnFirewallLab`. The script pins management SSH keys on first use through each VM's verified local forward. Subsequent connections require the pinned keys. The POS and monitoring dashboard are served only on the private services subnet.

Rerun the command with the same parameters to resume setup or check an existing deployment. It preserves the saved cashier enrollment state and stops if the saved gateway keys differ from the current guests. Use the runbook to enroll a replacement.

To deploy alongside another lab instance, choose a separate VM prefix, data directory, and four available management ports. The two deployments use separate VirtualBox internal networks and can reuse the same guest IP addresses.

```powershell
$target = Join-Path $env:LOCALAPPDATA 'VpnFirewallLab-Verification'
.\scripts\Deploy-Lab.ps1 -LabDirectory $target -LabName vpn-lab-verify -FirstSshPort 22801
.\scripts\Test-LabAccess.ps1 -LabDirectory $target -FirstSshPort 22801
```

See the [operations runbook](docs/operations.md) for revocation, shutdown, and troubleshooting.

## Open the demo in a browser

Forward the two HTTP ports through the admin VM from PowerShell. For a custom deployment, use its data directory and admin management port (`FirstSshPort + 2`).

```powershell
$lab = Join-Path $env:LOCALAPPDATA 'VpnFirewallLab'
ssh -N -i "$lab\lab_ed25519" -o "UserKnownHostsFile=`"$lab\known_hosts`"" -o ExitOnForwardFailure=yes -p 22703 -L 127.0.0.1:18080:10.77.20.10:8080 -L 127.0.0.1:19998:10.77.20.10:19999 ubuntu@127.0.0.1
```

Open [Mock POS](http://127.0.0.1:18080/) and [Monitoring](http://127.0.0.1:19998/). Keep the SSH command running while using the pages. Press Ctrl+C to close the preview forwards.

## Verify a running lab

Run the access suite from this directory after copying the guest scripts and trusting the management SSH host keys as described in the [operations runbook](docs/operations.md).

```powershell
.\scripts\Test-LabAccess.ps1
```

The command checks that live and saved gateway peers match, runs the admin checks first to establish that the services are healthy, and then verifies the cashier policy. Pass `-CashierState Revoked` after removing the cashier peer. The [Bash suite](scripts/test-access.sh) runs inside the client VMs.

## Build the VM network manually

Use Windows with Oracle VirtualBox, OpenSSH, and PowerShell. Provisioning creates four Ubuntu Server 24.04 VMs with 1.5 GB RAM each. The lab disk images and management SSH key live in `%LOCALAPPDATA%\VpnFirewallLab`.

From this project directory, download the [Ubuntu cloud image and checksum](https://cloud-images.ubuntu.com/releases/noble/release/) and run the bootstrap script. The script checks the image's SHA-256 before importing it.

```powershell
$lab = Join-Path $env:LOCALAPPDATA 'VpnFirewallLab'
New-Item -ItemType Directory -Force -Path $lab | Out-Null
$release = 'https://cloud-images.ubuntu.com/releases/noble/release'
$image = 'ubuntu-24.04-server-cloudimg-amd64.vmdk'
curl.exe --fail --location --output (Join-Path $lab $image) "$release/$image"
curl.exe --fail --location --output (Join-Path $lab 'SHA256SUMS') "$release/SHA256SUMS"
.\scripts\New-LabVms.ps1
```

The bootstrap refuses to replace existing VMs. To create only missing roles, pass them explicitly, for example `-TargetRole admin,cashier`. Netplan templates in [`netplan/`](netplan/) define the static lab-side addresses. Cloud-init adds DHCP on the host-management adapter and installs two systemd-managed demo services using the Python already on the image. The dashboard reads the services VM's load average, memory, and uptime.

### Verify the baseline before configuring WireGuard or UFW

Connect to each VM from PowerShell. Use the port from the network table and accept the host key for your newly created VM.

```powershell
$key = Join-Path $env:LOCALAPPDATA 'VpnFirewallLab\lab_ed25519'
ssh -i $key -p 22702 ubuntu@127.0.0.1 'timeout 120 cloud-init status --wait && systemctl is-active --quiet vpn-lab-web@pos.service && systemctl is-active vpn-lab-web@monitoring.service'
ssh -i $key -p 22701 ubuntu@127.0.0.1
```

On the gateway, check that the POS and dashboard respond, the services VM presents an SSH host key, and forwarding is disabled at this stage.

```bash
curl --fail --max-time 5 http://10.77.20.10:8080/healthz
curl --fail --max-time 5 http://10.77.20.10:19999/ | grep 'Available memory'
ssh-keyscan -T 5 -t ed25519 10.77.20.10
sysctl net.ipv4.ip_forward
```

Expect `mock-pos ok`, a successful dashboard request, an SSH host key, and `net.ipv4.ip_forward = 0`.

On each client, run the following from its own SSH session (ports `22703` and `22704`). The first command should receive a reply from the gateway's outside IP. The private service connections should fail before the VPN is configured.

```bash
ping -c 2 -W 2 10.77.10.1
curl --noproxy '*' --interface enp0s8 --connect-timeout 2 --max-time 4 http://10.77.20.10:8080/healthz
curl --noproxy '*' --interface enp0s8 --connect-timeout 2 --max-time 4 http://10.77.20.10:19999/
ssh-keyscan -T 4 -t ed25519 10.77.20.10
```

If provisioning fails, inspect `cloud-init status --long` and `sudo journalctl -u cloud-final -b` on the affected VM. Use `ip -br address` to check the expected guest interfaces and `ip route` to check the routes. On the services VM, `ip route get 10.77.30.20` should point to `10.77.20.1`.

### Observed baseline

| Check | Result |
| --- | --- |
| Gateway to private services | POS returned `mock-pos ok`, the dashboard displayed live memory, and SSH presented a host key. |
| Admin and cashier to outside gateway address | Both clients received a ping reply. |
| Admin and cashier to private services before VPN | All six TCP connection attempts failed across ports `8080`, `22`, and `19999`. |
| Services VM return route | `10.77.30.20` routed via `10.77.20.1` on `enp0s8`. |

## Configure the VPN and access policy

WireGuard binds each device public key to a single tunnel IP. Both clients route the services subnet into `wg0`. UFW uses a default-deny routed policy with explicit rules for the TCP flows in the policy table. The gateway uses the services VM's static return route, preserving the peer's source IP at the services VM.

Use the [operations runbook](docs/operations.md) to configure WireGuard and UFW, enroll the cashier, run the Bash tests, revoke a peer, and verify the saved policy after reboot.

### Live verification

The deployment script was verified on four fresh Ubuntu VMs in the separate `vpn-lab-verify` instance using cached Ubuntu media and the checksum-verified WireGuard package. Re-running it preserved VPN, firewall, and SSH authorization settings. Re-running it with the cashier revoked kept that peer revoked.

| Scenario | Observed result |
| --- | --- |
| Admin connected | The POS health check, live dashboard, and authenticated SSH login passed. |
| Cashier connected | The POS health check passed. SSH and the dashboard timed out, and the gateway logged the blocked traffic. |
| Both clients disconnected | Neither client reached any private TCP service, even with a temporary route through the gateway. |
| Cashier key removed | All three cashier connections failed while the admin remained connected. The old key was absent from both the saved config and the running interface. |
| Gateway cold start | WireGuard and UFW loaded automatically. The revoked cashier still had no access, and the admin passed all three checks. |
| Gateway warm reboot | A later maintenance check confirmed a new boot with WireGuard and UFW active. |
| Replacement cashier | A new key restored POS access only. The original key remained absent from the gateway. |

The Windows host retained management SSH after VirtualBox loopback isolation was enabled. Both client VMs failed to reach the Windows management forward. A separate test removed the admin dashboard firewall rule and confirmed that the Bash suite failed only the dashboard check. Restoring the rule returned the suite to passing.

## Source checks and DevOps extension

The [GitHub Actions workflow](../.github/workflows/checks.yml) checks Bash, Python, and PowerShell syntax. Live network tests run against the local VMs. Ansible provisioning is an optional next step for reproducing the configuration from clean guests.
