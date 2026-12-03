# Tern VPN & Firewall

Tern is a Windows desktop app for connecting to a WireGuard VPN and managing outbound app blocks in Windows Defender Firewall.

## Run on Windows

1. Extract `Tern-Windows.zip` and open `Start-Tern.cmd`. Tern uses WPF and the Windows PowerShell 5.1 included with Windows 10 and 11. If Windows marks a ZIP you downloaded from a trusted source as blocked, open the ZIP’s **Properties**, select **Unblock**, and extract it again.
2. Choose **Administrator mode** and accept the Windows prompt to make changes. The initial window can show firewall status without elevation.
3. For VPN access, install WireGuard for Windows and get a `.conf` profile from your VPN server or provider. Import the profile, select it, and choose **Connect**. [Official WireGuard installation](https://www.wireguard.com/install/)
4. To restrict a desktop app, choose **Block an app** and select its `.exe`. Select the rule to pause, resume, or remove the block.

## How it works

- Tern runs WireGuard's native Windows tunnel service. The imported profile determines the endpoint, routes, and DNS settings. Select a running profile to see its latest peer handshake and total data received and sent. These are read from WireGuard and update while the profile is selected. [WireGuard Windows tunnel services](https://git.zx2c4.com/wireguard-windows/about/docs/enterprise.md)
- Imported `.conf` files are copied into `%ProgramFiles%\TernVpn` with Windows permissions restricted to Administrators and SYSTEM. Keep the original files secure. Use a standard client profile with an interface key and at least one peer. Script hooks are rejected during import.
- Tern shows the Domain, Private, and Public firewall profile settings. Its outbound block rules apply to the selected executable across all three profiles when the firewall and local policy allow it. Remove a rule from Tern to restore the previous firewall behavior. [Windows Firewall policy API](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nn-netfw-inetfwpolicy2)
- VPN services and firewall rules persist after the window closes. To undo Tern changes, disconnect the tunnel, remove imported profiles, and remove the outbound rules you added before removing the app folder.

## Verify the desktop build

Run the WPF smoke check from a Windows terminal in the project directory.

```powershell
powershell.exe -NoProfile -STA -File .\app\Start-TernVpn.ps1 -SmokeTest
powershell.exe -NoProfile -File .\app\Test-Tern.ps1
```

Run `powershell.exe -NoProfile -File .\app\Test-Tern.ps1 -LiveFirewall` in an elevated terminal to verify that Windows saves, pauses, resumes, and removes a block for a disposable executable copy.

To test the live VPN path, use a disposable split-tunnel profile for a server you control. Choose an address inside that tunnel that responds to ICMP. The test imports and connects the profile, checks the handshake and transfer counters, then disconnects and removes the imported copy.

```powershell
powershell.exe -NoProfile -File .\app\Test-Tern.ps1 -LiveVpnProfile 'C:\path\to\test.conf' -VpnProbeAddress 10.81.136.1
```

The live VPN check passed on Windows against a temporary peer on the local Ubuntu gateway. The test confirmed a handshake, reachability to the tunnel address, traffic in both directions, and removal of the disposable Windows profile. The live firewall check also passed for creating, pausing, resuming, and removing a test rule.

## Test the ZIP on clean Windows

Build the portable ZIP on the development machine. The bundle contains the launcher, desktop app, and README.

```powershell
powershell.exe -NoProfile -File .\tools\New-TernBundle.ps1
```

Copy `dist\Tern-Windows.zip`, `tools\Test-TernCleanMachine.ps1`, and `tools\TernBundleFiles.psd1` into a fresh Windows VM. Put the two `tools` files next to each other. Run this from elevated Windows PowerShell in that folder.

```powershell
powershell.exe -NoProfile -File .\Test-TernCleanMachine.ps1 -PackagePath .\Tern-Windows.zip
```

The check opens the packaged WPF window in smoke-test mode and uses two disposable copies of the Windows HTTP client. The test checks a working connection, a block, a pause, a resumed block, and final recovery after rule removal. The second executable verifies that the destination remains reachable during each blocked attempt. The default probe is `https://example.com/`. Pass `-ProbeUri` for a reachable HTTP or HTTPS endpoint on a separate machine. WireGuard remains a separate dependency for the live VPN test above.

Use `-AllowExistingTern` for a smoke check on a development machine that already has Tern state. The GitHub Actions workflow also runs the ZIP acceptance check on a new Windows runner.

The earlier [VirtualBox lab](lab/README.md) is available as a separate project.
