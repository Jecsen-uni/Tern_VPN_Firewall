#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$LiveFirewall,
    [string]$LiveVpnProfile,
    [Net.IPAddress]$VpnProbeAddress
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. "$PSScriptRoot\TernBackend.ps1"

function Assert-TernTest([bool]$Pass, [string]$Message) {
    if (!$Pass) { throw $Message }
}

if ([bool]$LiveVpnProfile -ne [bool]$VpnProbeAddress) {
    throw 'Supply -LiveVpnProfile and -VpnProbeAddress together.'
}

$keyA = [Convert]::ToBase64String([byte[]](1..32))
$keyB = [Convert]::ToBase64String([byte[]](2..33))
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$stats = ConvertTo-TernTunnelStats "$keyA`t0`r`n$keyB`t$now`r`n" "$keyB`t1024`t2048`r`n$keyA`t512`t256`r`n"
Assert-TernTest ($stats.PeerCount -eq 2 -and $stats.LastHandshake.ToUnixTimeSeconds() -eq $now) 'The latest handshake was not retained.'
Assert-TernTest ($stats.Received -eq 1536 -and $stats.Sent -eq 2304) 'Peer transfer totals were incorrect.'
$idle = ConvertTo-TernTunnelStats "$keyA`t0" "$keyA`t0`t0"
Assert-TernTest ($null -eq $idle.LastHandshake -and $idle.Received -eq 0) 'An idle peer incorrectly showed a handshake.'
$caseVariant = $keyA.Substring(0,1).ToLowerInvariant() + $keyA.Substring(1)
$caseStats = ConvertTo-TernTunnelStats "$keyA`t0`n$caseVariant`t$now" "$keyA`t1`t2`n$caseVariant`t3`t4"
Assert-TernTest ($caseStats.PeerCount -eq 2 -and $caseStats.Sent -eq 6) 'Peer public keys were not matched case-sensitively.'

try {
    $null = ConvertTo-TernTunnelStats "$keyA`t$now" "$keyB`t1024`t2048"
    throw 'Mismatched peer output was accepted.'
} catch {
    if ($_.Exception.Message -ne 'Unexpected WireGuard transfer data.') { throw }
}

$ruleName = $script:RulePrefix + ('b' * 32)
$fixture = [pscustomobject]@{ Name = $ruleName; Grouping = $script:RuleGroup; Direction = 2; Action = 0; ApplicationName = 'C:\test.exe'; Profiles = 7; Enabled = $true }
$foreign = [pscustomobject]@{ Name = $ruleName; Grouping = 'Other app'; Direction = 2; Action = 0; ApplicationName = 'C:\test.exe'; Profiles = 7; Enabled = $true }
$rows = @(Get-TernFirewallRules ([pscustomobject]@{ Rules = @($fixture, $foreign) }))
Assert-TernTest ($rows.Count -eq 1 -and $rows[0].Enabled -and $rows[0].Status -eq 'Block enabled') 'The managed rule view was incorrect.'
$fixture.Enabled = $false
$fixture.Profiles = [int]::MaxValue
$rows = @(Get-TernFirewallRules ([pscustomobject]@{ Rules = @($fixture, $foreign) }))
Assert-TernTest (!$rows[0].Enabled -and $rows[0].Status -eq 'Paused') 'The paused rule state was not reflected.'
'WireGuard diagnostics and firewall rule state checks passed.'

if ($LiveVpnProfile) {
    Assert-TernAdministrator

    function Set-TernTestTunnel([string]$Id, [bool]$Connect) {
        $process = Start-TernTunnelChange $Id $Connect
        try {
            if (!$process.WaitForExit(25000) -or $process.ExitCode -ne 0) {
                throw 'The WireGuard tunnel command failed or timed out.'
            }
        } finally { $process.Dispose() }

        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        do {
            $service = Get-TernTunnelService $Id
            if (($Connect -and $service.Status -eq 'Running') -or (!$Connect -and !$service)) { return }
            Start-Sleep -Milliseconds 400
        } while ([DateTime]::UtcNow -lt $deadline)
        throw 'WireGuard did not reach the expected service state.'
    }

    $id = Import-TernProfile $LiveVpnProfile
    try {
        'Imported the disposable test profile with protected Windows permissions.'
        Set-TernTestTunnel $id $true
        $ping = New-Object Net.NetworkInformation.Ping
        $reachable = $false
        try {
            foreach ($attempt in 1..8) {
                $reply = $null
                try { $reply = $ping.Send($VpnProbeAddress, 1500) }
                catch [Net.NetworkInformation.PingException] { }
                if ($reply -and $reply.Status -eq 'Success') {
                    $reachable = $true
                    break
                }
                Start-Sleep -Milliseconds 350
            }
        } finally { $ping.Dispose() }
        Assert-TernTest $reachable 'The VPN probe address did not respond.'

        $stats = Get-TernTunnelStats $id
        Assert-TernTest ($stats.LastHandshake -and $stats.Received -gt 0 -and $stats.Sent -gt 0) 'WireGuard did not report a handshake and nonzero transfer.'
        'Reached the VPN probe and verified a WireGuard handshake and traffic in both directions.'
    } finally {
        if (Get-TernTunnelService $id) { Set-TernTestTunnel $id $false }
        Remove-TernProfile $id
        'Disconnected and removed the disposable Windows profile.'
    }
}

if ($LiveFirewall) {
    Assert-TernAdministrator
    $directory = [IO.Directory]::CreateDirectory((Join-Path $env:TEMP ('tern-firewall-test-' + [guid]::NewGuid().ToString('N'))))
    $program = Join-Path $directory.FullName 'test-only.exe'
    $ruleId = $null
    try {
        Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\whoami.exe') -Destination $program
        $ruleId = Add-TernFirewallBlock $program
        $rule = Get-TernFirewallRules (Get-TernFirewall) | Where-Object Id -ceq $ruleId
        Assert-TernTest ($rule -and $rule.Enabled) 'Windows did not return the enabled test rule.'

        Set-TernFirewallBlockEnabled $rule.Id $false
        $paused = Get-TernFirewallRules (Get-TernFirewall) | Where-Object Id -ceq $rule.Id
        Assert-TernTest ($paused -and !$paused.Enabled) 'Windows did not pause the test rule.'

        Set-TernFirewallBlockEnabled $rule.Id $true
        $resumed = Get-TernFirewallRules (Get-TernFirewall) | Where-Object Id -ceq $rule.Id
        Assert-TernTest ($resumed -and $resumed.Enabled) 'Windows did not resume the test rule.'
        Remove-TernFirewallBlock $rule.Id
        Assert-TernTest (!(Get-TernFirewallRules (Get-TernFirewall) | Where-Object Id -ceq $rule.Id)) 'Windows still reports the removed test rule.'
        'Live Windows Firewall create, pause, resume, and remove checks passed.'
    } finally {
        try {
            foreach ($remaining in (Get-TernFirewallRules (Get-TernFirewall) | Where-Object Id -ceq $ruleId)) {
                Remove-TernFirewallBlock $remaining.Id
            }
        } finally {
            if ([IO.File]::Exists($program)) { [IO.File]::Delete($program) }
            $directory.Delete()
        }
    }
}
