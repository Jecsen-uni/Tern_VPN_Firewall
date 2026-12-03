#Requires -Version 7.3
[CmdletBinding()]
param(
    [ValidateSet('Enrolled', 'Revoked')]
    [string]$CashierState = 'Enrolled',
    [string]$LabDirectory = (Join-Path $env:LOCALAPPDATA 'VpnFirewallLab'),
    [ValidateRange(1024, 65532)]
    [int]$FirstSshPort = 22701,
    [string]$KnownHostsFile
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$key = Join-Path $LabDirectory 'lab_ed25519'
if (!(Test-Path -LiteralPath $key -PathType Leaf)) {
    throw "Lab management key is missing at $key."
}
if (!$KnownHostsFile) {
    $labKnownHosts = Join-Path $LabDirectory 'known_hosts'
    if (Test-Path -LiteralPath $labKnownHosts -PathType Leaf) { $KnownHostsFile = $labKnownHosts }
}

$sshOptions = @('-i', $key, '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8')
if ($KnownHostsFile) { $sshOptions += @('-o', "UserKnownHostsFile=`"$KnownHostsFile`"") }

function Invoke-LabCheck([int]$Port, [string]$Command) {
    & ssh.exe @sshOptions -p $Port ubuntu@127.0.0.1 $Command
    if ($LASTEXITCODE -ne 0) {
        throw "Lab check on management port $Port failed with exit $LASTEXITCODE."
    }
}

$expectedPeerCount = if ($CashierState -eq 'Revoked') { 1 } else { 2 }
Invoke-LabCheck $FirstSshPort 'systemctl is-active --quiet ufw.service && systemctl is-active --quiet wg-quick@wg0.service'
$livePeers = @(Invoke-LabCheck $FirstSshPort 'sudo wg show wg0 peers' | Sort-Object -CaseSensitive)
$savedPeers = @(Invoke-LabCheck $FirstSshPort "sudo awk -F ' = ' '/^PublicKey = / {print `$2}' /etc/wireguard/wg0.conf" | Sort-Object -CaseSensitive)
if ($livePeers.Count -ne $expectedPeerCount) {
    throw "Expected $expectedPeerCount gateway peers for cashier state $CashierState, found $($livePeers.Count)."
}
if (($livePeers -join "`n") -cne ($savedPeers -join "`n")) {
    throw 'The live gateway peer list differs from the saved configuration.'
}

# Establish service health before accepting any blocked result from the cashier.
$servicesPort = $FirstSshPort + 1
Invoke-LabCheck ($FirstSshPort + 2) "bash ~/test-access.sh admin $servicesPort"
$cashierMode = if ($CashierState -eq 'Revoked') { 'revoked' } else { 'cashier' }
Invoke-LabCheck ($FirstSshPort + 3) "bash ~/test-access.sh $cashierMode $servicesPort"
