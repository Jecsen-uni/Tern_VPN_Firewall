#Requires -Version 7.3
[CmdletBinding()]
param(
    [string]$LabDirectory = (Join-Path $env:LOCALAPPDATA 'VpnFirewallLab'),
    [string]$CacheDirectory = (Join-Path $env:LOCALAPPDATA 'VpnFirewallLab'),
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,31}$')]
    [string]$LabName = 'vpn-lab',
    [ValidateRange(1024, 65532)]
    [int]$FirstSshPort = 22701
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$LabDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LabDirectory)
$CacheDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CacheDirectory)
$vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$ports = [ordered]@{ gateway = $FirstSshPort; services = $FirstSshPort + 1; admin = $FirstSshPort + 2; cashier = $FirstSshPort + 3 }
$key = Join-Path $LabDirectory 'lab_ed25519'
$knownHosts = Join-Path $LabDirectory 'known_hosts'
$imageName = 'ubuntu-24.04-server-cloudimg-amd64.vmdk'
$packageName = 'wireguard-tools_1.0.20210914-1ubuntu4_amd64.deb'
$packageHash = '19790a3203a12791bfaf622ea000780a7558de858766100d52f802079d44c400'

function Invoke-VBox {
    & $vbox @args
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args[0]) failed (exit $LASTEXITCODE)." }
}

function Get-CachedFile([string]$Name, [string]$Url) {
    $path = Join-Path $CacheDirectory $Name
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
        New-Item -ItemType Directory -Force -Path $CacheDirectory | Out-Null
        $partial = "$path.$([guid]::NewGuid()).download"
        try {
            Write-Host "Downloading $Name"
            & curl.exe --fail --location --silent --show-error --retry 2 --connect-timeout 15 --max-time 600 --output $partial $Url
            if ($LASTEXITCODE -ne 0) { throw "Download failed for $Name." }
            Move-Item -LiteralPath $partial -Destination $path
        } finally {
            if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial }
        }
    }
    $path
}

function Invoke-Guest([string]$Role, [string]$Command) {
    & ssh.exe @sshOptions -o StrictHostKeyChecking=yes -p $ports[$Role] ubuntu@127.0.0.1 $Command
    if ($LASTEXITCODE -ne 0) { throw "$Role command failed (exit $LASTEXITCODE)." }
}

function Copy-ToGuest([string]$Role, [string]$Path) {
    & scp.exe -q @sshOptions -o StrictHostKeyChecking=yes -P $ports[$Role] $Path ubuntu@127.0.0.1:
    if ($LASTEXITCODE -ne 0) { throw "Copy to $Role failed (exit $LASTEXITCODE)." }
}

function Get-PeerPublicKey([string]$Role) {
    $publicKey = (Invoke-Guest $Role 'sudo bash ~/configure-wireguard.sh public-key').Trim()
    if ($publicKey -cnotmatch '^[A-Za-z0-9+/]{43}=$') { throw "Invalid public key returned by $Role." }
    $publicKey
}

if (!(Test-Path -LiteralPath $vbox)) { throw 'Install Oracle VirtualBox first.' }
foreach ($command in 'ssh.exe', 'scp.exe', 'ssh-keygen.exe', 'curl.exe') { Get-Command $command | Out-Null }

$registered = @(Invoke-VBox list vms)
$missingRoles = @($ports.Keys | Where-Object { !($registered -match ('^"' + [regex]::Escape("$LabName-$_") + '" ')) })
if ($missingRoles.Count -gt 0) {
    $release = 'https://cloud-images.ubuntu.com/releases/noble/release'
    Get-CachedFile 'SHA256SUMS' "$release/SHA256SUMS" | Out-Null
    Get-CachedFile $imageName "$release/$imageName" | Out-Null
    & "$PSScriptRoot/New-LabVms.ps1" -LabDirectory $LabDirectory -CacheDirectory $CacheDirectory -LabName $LabName -FirstSshPort $FirstSshPort -TargetRole $missingRoles
}

if (!(Test-Path -LiteralPath $key -PathType Leaf)) { throw "Management SSH key not found at $key." }
$sshOptions = @('-i', $key, '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', '-o', "UserKnownHostsFile=`"$knownHosts`"")
foreach ($role in $ports.Keys) {
    $name = "$LabName-$role"
    $info = @(Invoke-VBox showvminfo $name --machinereadable)
    $vmFile = Join-Path $LabDirectory "vms/$name/$name.vbox"
    $registeredFile = (($info | Where-Object { $_ -like 'CfgFile=*' }) -replace '^CfgFile="|"$', '').Replace('\\', '\').Replace('/', '\')
    $forward = "Forwarding(0)=`"lab-ssh,tcp,127.0.0.1,$($ports[$role]),,22`""
    if ($registeredFile -ne $vmFile -or $info -notcontains $forward -or $info -notcontains 'localhostReachable="0"') {
        throw "VirtualBox storage or management networking for $name does not match this deployment."
    }
    if ($info -notcontains 'VMState="running"') { Invoke-VBox startvm $name --type headless }
}

# Trust first use only on the verified local VM forwards. Any changed key is rejected.
foreach ($role in $ports.Keys) {
    Write-Host "Waiting for $role"
    $ready = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    do {
        $name = & ssh.exe @sshOptions -o StrictHostKeyChecking=accept-new -p $ports[$role] ubuntu@127.0.0.1 'hostname -s' 2>$null
        if ($LASTEXITCODE -eq 0) {
            if ($name -cne "vpn-lab-$role") { throw "Unexpected hostname on $role management port: $name." }
            $ready = $true
            break
        }
        Start-Sleep -Seconds 3
    } while ([DateTime]::UtcNow -lt $deadline)
    if (!$ready) { throw "$role did not accept SSH on port $($ports[$role]). Check the VM console and SSH host key." }
    Invoke-Guest $role 'timeout 120 cloud-init status --wait'
}

foreach ($role in 'gateway', 'admin', 'cashier') {
    if ((Invoke-Guest $role 'if command -v wg >/dev/null; then echo installed; fi') -ne 'installed') {
        $package = Get-CachedFile $packageName "https://archive.ubuntu.com/ubuntu/pool/main/w/wireguard/$packageName"
        if ((Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash -ne $packageHash) {
            throw "WireGuard tools checksum mismatch for $package."
        }
        Copy-ToGuest $role $package
        Invoke-Guest $role "set -e; cd ~; echo '$packageHash  $packageName' | sha256sum --check; sudo dpkg -i -- '$packageName'"
    }
    Copy-ToGuest $role (Join-Path $PSScriptRoot 'configure-wireguard.sh')
}

Copy-ToGuest 'gateway' (Join-Path $PSScriptRoot 'configure-firewall.sh')
foreach ($role in 'admin', 'cashier') { Copy-ToGuest $role (Join-Path $PSScriptRoot 'test-access.sh') }

$gatewayPublic = Get-PeerPublicKey 'gateway'
$adminPublic = Get-PeerPublicKey 'admin'
$cashierPublic = Get-PeerPublicKey 'cashier'
$currentPeers = @(Invoke-Guest 'gateway' 'if sudo test -f /etc/wireguard/wg0.conf; then sudo awk -F " = " ''/^PublicKey = / {print $2}'' /etc/wireguard/wg0.conf; else echo new-lab; fi')
$enrollCashier = $currentPeers.Count -eq 1 -and $currentPeers[0] -eq 'new-lab'
if (!$enrollCashier) {
    $unknownPeers = @($currentPeers | Where-Object { $_ -cne $adminPublic -and $_ -cne $cashierPublic })
    if ($currentPeers -cnotcontains $adminPublic -or $unknownPeers.Count -gt 0) {
        throw 'The saved gateway keys differ from the current guests. Follow the operations runbook before reconciling peer changes.'
    }
    $enrollCashier = $currentPeers -ccontains $cashierPublic
}

$adminSsh = Invoke-Guest 'admin' 'set -eu; umask 077; mkdir -p ~/.ssh; if [ ! -f ~/.ssh/vpn-lab-services-ed25519 ]; then ssh-keygen -q -t ed25519 -N '''' -f ~/.ssh/vpn-lab-services-ed25519; fi; ssh-keygen -y -f ~/.ssh/vpn-lab-services-ed25519 | cut -d" " -f1,2'
$serviceSsh = Invoke-Guest 'services' 'cut -d" " -f1,2 /etc/ssh/ssh_host_ed25519_key.pub'
foreach ($public in $adminSsh, $serviceSsh) {
    if ($public -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]{68}$') { throw 'Unexpected SSH public key format.' }
}
$authorize = @'
set -eu; umask 077; entry='from="10.77.30.20",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ADMIN_SSH_KEY vpn-lab-admin'; grep -qxF -- "$entry" ~/.ssh/authorized_keys || printf '%s\n' "$entry" >> ~/.ssh/authorized_keys
'@
Invoke-Guest 'services' ($authorize.Replace('ADMIN_SSH_KEY', $adminSsh))
Invoke-Guest 'admin' "umask 077; printf '%s\n' '10.77.20.10 $serviceSsh' > ~/.ssh/vpn-lab-services-known_hosts"

Invoke-Guest 'gateway' 'sudo bash ~/configure-firewall.sh'
$gatewayConfig = "sudo bash ~/configure-wireguard.sh gateway $adminPublic"
$cashierState = 'Revoked'
if ($enrollCashier) {
    $gatewayConfig += " $cashierPublic"
    $cashierState = 'Enrolled'
}
Invoke-Guest 'gateway' $gatewayConfig
Invoke-Guest 'admin' "sudo bash ~/configure-wireguard.sh admin $gatewayPublic"
Invoke-Guest 'cashier' "sudo bash ~/configure-wireguard.sh cashier $gatewayPublic"

& "$PSScriptRoot/Test-LabAccess.ps1" -CashierState $cashierState -LabDirectory $LabDirectory -FirstSshPort $FirstSshPort -KnownHostsFile $knownHosts
Write-Host "Deployment passed local access checks. Cashier state: $cashierState."
