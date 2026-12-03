#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackagePath,
    [uri]$ProbeUri = 'https://example.com/',
    [switch]$AllowExistingTern
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Run this check in elevated Windows PowerShell 5.1.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (!(New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this check in elevated Windows PowerShell.'
}
if (!$ProbeUri.IsAbsoluteUri -or $ProbeUri.Scheme -notin 'http','https' -or $ProbeUri.IsLoopback -or $ProbeUri.UserInfo -or $ProbeUri.Fragment) {
    throw 'Choose a non-loopback HTTP or HTTPS probe address without credentials or a fragment.'
}

$package = (Get-Item -LiteralPath $PackagePath).FullName
$manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'TernBundleFiles.psd1')
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($package)
try {
    $names = @($archive.Entries | ForEach-Object FullName)
    if ($names.Count -ne $manifest.Files.Count -or (Compare-Object -ReferenceObject @($manifest.Files) -DifferenceObject $names -CaseSensitive)) {
        throw 'The archive does not contain exactly the expected Tern release files.'
    }
} finally { $archive.Dispose() }

$addresses = @([Net.Dns]::GetHostAddresses($ProbeUri.DnsSafeHost) | Where-Object {
    $_.AddressFamily -eq 'InterNetwork' -and ![Net.IPAddress]::IsLoopback($_)
})
if (!$addresses.Count) { throw 'The acceptance probe needs a reachable, non-loopback IPv4 address.' }
$localAddresses = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object {
    $_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() }
})
$remoteAddress = $addresses | Where-Object { $_.ToString() -notin $localAddresses } | Select-Object -First 1
if (!$remoteAddress) { throw 'Choose a probe outside this Windows machine.' }

$systemCurl = Join-Path $env:SystemRoot 'System32\curl.exe'
if (!(Test-Path -LiteralPath $systemCurl -PathType Leaf)) { throw 'This check needs the Windows curl.exe client.' }

function Test-Probe([string]$Program, [bool]$ShouldConnect, [string]$Stage) {
    # Pin the address and disable proxies so both executables exercise the same outbound path.
    $resolve = '{0}:{1}:{2}' -f $ProbeUri.IdnHost, $ProbeUri.Port, $remoteAddress
    # Windows 11 ships a curl 8.8.0 build that can fail HTTPS requests when --write-out is present.
    $output = @(& $Program --disable --noproxy '*' --ipv4 --http1.1 --connect-timeout 4 --max-time 8 --silent --show-error --stderr - --dump-header - --output NUL --resolve $resolve --url $ProbeUri.AbsoluteUri)
    $code = $LASTEXITCODE
    $status = $output | ForEach-Object {
        if ($_ -match '^HTTP/1\.[01] ([0-9]{3})(?:\s|$)') { $Matches[1] }
    } | Select-Object -Last 1
    if (!$status) { $status = '000' }
    $pass = if ($ShouldConnect) { $code -eq 0 -and $status -match '^[23][0-9]{2}$' } else { $code -in 7,28 -and $status -eq '000' }
    if (!$pass) {
        $detail = $output | Where-Object { $_ -match '^curl: \(' } | Select-Object -Last 1
        throw "$Stage failed (curl exit $code, HTTP $status). $detail"
    }
    Write-Host "PASS $Stage"
}

$tempRoot = (Resolve-Path -LiteralPath $env:TEMP).Path
$testDirectory = Join-Path $tempRoot ('Tern clean test ' + [guid]::NewGuid().ToString('N'))
$extracted = Join-Path $testDirectory 'Extracted Windows app'
$client = Join-Path $testDirectory 'blocked-client.exe'
$control = Join-Path $testDirectory 'control-client.exe'
$ruleId = $null
[void][IO.Directory]::CreateDirectory($testDirectory)
try {
    [IO.Compression.ZipFile]::ExtractToDirectory($package, $extracted)
    . (Join-Path $extracted 'app/TernBackend.ps1')

    if (!$AllowExistingTern -and ((Test-Path -LiteralPath $script:TernRoot) -or (Get-TernFirewallRules (Get-TernFirewall)) -or
        (Get-Service -Name 'WireGuardTunnel$tern-*' -ErrorAction SilentlyContinue))) {
        throw 'This Windows instance already contains Tern state. Use a fresh guest or explicitly run a local smoke check with -AllowExistingTern.'
    }
    $policy = Get-TernFirewall
    $active = @(Get-TernFirewallProfiles $policy | Where-Object Active)
    if (!$active.Count -or @($active | Where-Object { !$_.Enabled }).Count -or $policy.LocalPolicyModifyState -ne 0) {
        throw 'This check requires Windows Firewall enabled on active profiles and local firewall changes permitted.'
    }

    $os = Get-CimInstance Win32_OperatingSystem
    Write-Host "Windows $($os.Caption), build $($os.BuildNumber)"
    Write-Host "Bundle SHA-256 $((Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash)"
    if ($AllowExistingTern) { Write-Host 'Mode: existing-machine smoke check' }
    else { Write-Host 'Mode: clean Tern state required' }

    & (Join-Path $extracted 'Start-Tern.cmd') --smoke-test
    if ($LASTEXITCODE -ne 0) { throw 'The packaged launcher smoke test failed.' }
    & (Join-Path $extracted 'app/Test-Tern.ps1')

    Copy-Item -LiteralPath $systemCurl -Destination $client
    Copy-Item -LiteralPath $systemCurl -Destination $control

    Test-Probe $client $true 'Target connects before adding a block'
    Test-Probe $control $true 'Control connects before adding a block'
    $ruleId = Add-TernFirewallBlock $client
    $rule = Get-TernFirewallRules (Get-TernFirewall) | Where-Object Id -ceq $ruleId
    if (!$rule -or !$rule.Enabled) { throw 'Windows did not return the enabled test rule.' }

    Test-Probe $client $false 'Windows blocks the target executable'
    Test-Probe $control $true 'Control remains reachable during the block'

    Set-TernFirewallBlockEnabled $rule.Id $false
    Test-Probe $client $true 'Pausing the rule restores the connection'

    Set-TernFirewallBlockEnabled $rule.Id $true
    Test-Probe $client $false 'Resuming the rule blocks the connection again'
    Test-Probe $control $true 'Control remains reachable after resuming the block'

    Remove-TernFirewallBlock $rule.Id
    if (Get-TernFirewallRules (Get-TernFirewall) | Where-Object Id -ceq $ruleId) { throw 'The test rule remained after removal.' }
    $ruleId = $null
    Test-Probe $client $true 'Removing the rule restores the connection'
} finally {
    try {
        if ($ruleId) {
            foreach ($remaining in (Get-TernFirewallRules (Get-TernFirewall) | Where-Object Id -ceq $ruleId)) {
                Remove-TernFirewallBlock $remaining.Id
            }
        }
    } finally {
        $resolved = (Resolve-Path -LiteralPath $testDirectory).Path
        if ([IO.Path]::GetDirectoryName($resolved) -ine $tempRoot -or $resolved -ine $testDirectory -or
            ((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected test directory path.'
        }
        foreach ($file in $client, $control) { [IO.File]::Delete($file) }
        if ([IO.Directory]::Exists($extracted)) {
            foreach ($file in $manifest.Files) {
                $copiedFile = Join-Path $extracted $file
                if ([IO.File]::Exists($copiedFile)) { [IO.File]::Delete($copiedFile) }
            }
            $appDirectory = Join-Path $extracted 'app'
            if ([IO.Directory]::Exists($appDirectory)) { [IO.Directory]::Delete($appDirectory) }
            [IO.Directory]::Delete($extracted)
        }
        [IO.Directory]::Delete($resolved)
    }
}

Write-Host 'PASS Windows package and outbound firewall acceptance check'
