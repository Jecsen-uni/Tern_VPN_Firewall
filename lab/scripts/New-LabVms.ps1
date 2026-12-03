[CmdletBinding()]
param(
    [string]$LabDirectory = (Join-Path $env:LOCALAPPDATA 'VpnFirewallLab'),
    [string]$CacheDirectory = $LabDirectory,
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,31}$')]
    [string]$LabName = 'vpn-lab',
    [ValidateRange(1024, 65532)]
    [int]$FirstSshPort = 22701,
    [ValidateSet('gateway', 'services', 'admin', 'cashier')]
    [string[]]$TargetRole = @('gateway', 'services', 'admin', 'cashier')
)

$ErrorActionPreference = 'Stop'
$LabDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LabDirectory)
$CacheDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CacheDirectory)
$project = Split-Path -Parent $PSScriptRoot
$vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$imageName = 'ubuntu-24.04-server-cloudimg-amd64.vmdk'
$image = Join-Path $CacheDirectory $imageName
$checksums = Join-Path $CacheDirectory 'SHA256SUMS'
$key = Join-Path $LabDirectory 'lab_ed25519'
$machineDirectory = Join-Path $LabDirectory 'vms'
$machines = @{ gateway = $FirstSshPort; services = $FirstSshPort + 1; admin = $FirstSshPort + 2; cashier = $FirstSshPort + 3 }
$TargetRole = @($TargetRole | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)

function Invoke-VBox {
    & $vbox @args
    if ($LASTEXITCODE -ne 0) {
        throw "VBoxManage $($args[0]) failed (exit $LASTEXITCODE)."
    }
}

if (!(Test-Path -LiteralPath $vbox)) { throw 'Install Oracle VirtualBox first.' }
if (!(Test-Path -LiteralPath $image) -or !(Test-Path -LiteralPath $checksums)) {
    throw "Place $imageName and SHA256SUMS in $CacheDirectory. See README.md."
}
$checksumPattern = '^(?<hash>[a-fA-F0-9]{64}) [ *]' + [regex]::Escape($imageName) + '$'
$checksumEntries = @(Select-String -LiteralPath $checksums -CaseSensitive -Pattern $checksumPattern)
if ($checksumEntries.Count -ne 1) {
    throw "Expected one SHA-256 entry for $imageName in $checksums."
}
$expectedHash = $checksumEntries[0].Matches[0].Groups['hash'].Value
if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ne $expectedHash) {
    throw "Ubuntu image checksum mismatch for $image."
}

$registered = Invoke-VBox list vms
foreach ($role in $TargetRole) {
    $name = "$LabName-$role"
    if ($registered -match ('^"' + $name + '" ') -or (Test-Path -LiteralPath (Join-Path $machineDirectory $name))) {
        throw "Found existing VM or directory for $name. Use a fresh lab or continue with the existing VMs."
    }
    $port = $machines[$role]
    if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) {
        throw "Cannot create $name because local TCP port $port is already in use."
    }
}

if (!(Test-Path -LiteralPath $key)) {
    New-Item -ItemType Directory -Force -Path $LabDirectory | Out-Null
    # PowerShell 5 drops empty native arguments, so preserve the empty passphrase explicitly.
    $emptyPassphrase = if ($PSVersionTable.PSVersion.Major -lt 7) { '""' } else { '' }
    & ssh-keygen.exe -q -t ed25519 -N $emptyPassphrase -f $key
    if ($LASTEXITCODE -ne 0) { throw 'Lab SSH key generation failed.' }
}
$publicKey = (Get-Content -LiteralPath "$key.pub" -Raw).Trim()

$baseDisk = Join-Path $CacheDirectory "noble-$($expectedHash.Substring(0, 12)).vdi"
if (!(Test-Path -LiteralPath $baseDisk)) {
    # Use a native VDI for subsequent clones. The source VMDK cannot persist a VirtualBox UUID.
    Invoke-VBox clonemedium disk $image $baseDisk --format VDI
    Invoke-VBox closemedium disk $image
}

foreach ($role in $TargetRole) {
    $name = "$LabName-$role"
    $vmDirectory = Join-Path $machineDirectory $name
    Write-Host "Creating $name"
    Invoke-VBox createvm --name $name --ostype Ubuntu_64 --basefolder $machineDirectory --register

    $internalNetwork = if ($role -eq 'services') { "$LabName-services" } else { "$LabName-outside" }
    Invoke-VBox modifyvm $name --memory 1536 --cpus 1 --boot1 disk --boot2 none --boot3 none --boot4 none --nic1 nat --nictype1 82540EM --nic2 intnet --nictype2 82540EM --intnet2 $internalNetwork
    if ($role -eq 'gateway') {
        Invoke-VBox modifyvm $name --nic3 intnet --nictype3 82540EM --intnet3 "$LabName-services"
    }
    # Windows can manage each guest over SSH, while guests cannot reach Windows loopback.
    Invoke-VBox modifyvm $name --nat-localhostreachable1 off --natpf1 "lab-ssh,tcp,127.0.0.1,$($machines[$role]),,22"

    $seedDirectory = Join-Path $vmDirectory 'seed'
    New-Item -ItemType Directory -Path $seedDirectory | Out-Null
    $netplan = Get-Content -LiteralPath (Join-Path $project "netplan/$role.yaml")
    # NoCloud accepts Netplan v2 without the outer network key. Adapter 1 is host management.
    $networkConfig = foreach ($line in $netplan | Select-Object -Skip 1) {
        $line.Substring(2)
        if ($line -eq '  ethernets:') {
            '  enp0s3:'
            '    dhcp4: true'
        }
    }
    Set-Content -LiteralPath (Join-Path $seedDirectory 'network-config') -Value $networkConfig -Encoding ascii
    Set-Content -LiteralPath (Join-Path $seedDirectory 'meta-data') -Value @("instance-id: $name", "local-hostname: vpn-lab-$role") -Encoding ascii

    $cloudConfig = @{
        users = @('default')
        ssh_pwauth = $false
        ssh_authorized_keys = @($publicKey)
    }
    if ($role -eq 'services') {
        # The cloud image already includes Python for both lab web services.
        $cloudConfig.write_files = @(
            @{ path = '/opt/vpn-firewall-lab/pos/index.html'; content = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $project 'services/pos/index.html') }
            @{ path = '/opt/vpn-firewall-lab/lab_web.py'; content = Get-Content -Raw -LiteralPath (Join-Path $project 'services/lab_web.py') }
            @{ path = '/etc/systemd/system/vpn-lab-web@.service'; content = Get-Content -Raw -LiteralPath (Join-Path $project 'services/vpn-lab-web@.service') }
        )
        $cloudConfig.runcmd = @('systemctl daemon-reload', 'systemctl enable --now vpn-lab-web@pos.service vpn-lab-web@monitoring.service')
    }
    $userData = "#cloud-config`n" + ($cloudConfig | ConvertTo-Json -Depth 6)
    [IO.File]::WriteAllText((Join-Path $seedDirectory 'user-data'), $userData)

    $descriptor = Join-Path $vmDirectory 'seed.viso'
    $viso = @("--iprt-iso-maker-file-marker-bourne-sh $([guid]::NewGuid())", '--rock-ridge', '--iso-level=3', '--volume-id=cidata')
    foreach ($file in 'user-data', 'meta-data', 'network-config') {
        $sourceFile = (Join-Path $seedDirectory $file).Replace('\', '/')
        $viso += '"/{0}={1}"' -f $file, $sourceFile
    }
    [IO.File]::WriteAllText($descriptor, ($viso -join ' '))

    $disk = Join-Path $vmDirectory 'ubuntu.vdi'
    Invoke-VBox clonemedium disk $baseDisk $disk --format VDI
    Invoke-VBox storagectl $name --name SATA --add sata --controller IntelAhci --portcount 2
    Invoke-VBox storageattach $name --storagectl SATA --port 0 --device 0 --type hdd --medium $disk
    Invoke-VBox storageattach $name --storagectl SATA --port 1 --device 0 --type dvddrive --medium $descriptor
}

foreach ($role in $TargetRole) {
    Invoke-VBox startvm "$LabName-$role" --type headless
}
