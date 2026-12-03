# Windows PowerShell 5.1 is used for WPF, firewall COM, and the native Windows ACL APIs.
$script:TernRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TernVpn'
$script:RuleGroup = 'Tern VPN and Firewall'
$script:RulePrefix = 'Tern outbound block '
$script:Utf8 = New-Object System.Text.UTF8Encoding($false, $true)

function Test-TernAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-TernAdministrator {
    if (!(Test-TernAdministrator)) { throw 'Open Administrator mode to make this change.' }
}

function Get-TernWireGuard {
    $binary = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WireGuard\wireguard.exe'
    if (Test-Path -LiteralPath $binary -PathType Leaf) { $binary }
}

function Get-TernId([string]$Text, [int]$Length) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $hash.ComputeHash($script:Utf8.GetBytes($Text.ToUpperInvariant()))
        ([BitConverter]::ToString($bytes) -replace '-', '').Substring(0, $Length).ToLowerInvariant()
    } finally { $hash.Dispose() }
}

function New-TernSecurity([switch]$Directory) {
    $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
    if ($Directory) {
        $security = New-Object Security.AccessControl.DirectorySecurity
        $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    } else {
        $security = New-Object Security.AccessControl.FileSecurity
        $inheritance = [Security.AccessControl.InheritanceFlags]::None
    }
    $security.SetOwner($admins)
    $security.SetAccessRuleProtection($true, $false)
    foreach ($identity in $admins, $system) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', $inheritance, 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    $security
}

function Assert-TernProtectedPath([IO.FileSystemInfo]$Item) {
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Tern cannot use linked profile storage.' }
    $identityType = [Security.Principal.SecurityIdentifier]
    $security = $Item.GetAccessControl()
    if (!$security.AreAccessRulesProtected -or $security.GetOwner($identityType).Value -ne 'S-1-5-32-544') {
        throw 'Tern profile storage has unexpected Windows permissions.'
    }
    $rules = @($security.GetAccessRules($true, $true, $identityType))
    if ($rules.Count -ne 2) { throw 'Tern profile storage has unexpected Windows permissions.' }
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
        $rule = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid })
        if ($rule.Count -ne 1 -or $rule[0].AccessControlType -ne 'Allow' -or $rule[0].FileSystemRights -ne 'FullControl') {
            throw 'Tern profile storage has unexpected Windows permissions.'
        }
    }
}

function Get-TernStore([switch]$Create) {
    Assert-TernAdministrator
    $directory = Get-Item -LiteralPath $script:TernRoot -ErrorAction SilentlyContinue
    if ($null -eq $directory -and $Create) {
        $directory = [IO.Directory]::CreateDirectory($script:TernRoot, (New-TernSecurity -Directory))
    }
    if ($null -eq $directory) { return }
    if ($directory -isnot [IO.DirectoryInfo]) { throw 'Tern profile storage must be a directory.' }
    Assert-TernProtectedPath $directory
    $directory
}

function ConvertTo-TernConfig([string]$Config) {
    if ($Config -match '[\x00-\x08\x0B-\x0C\x0E-\x1F\x7F]|\r(?!\n)') { throw 'The profile contains an unsupported control character.' }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $section = $null
    $fields = @{}
    $peers = 0
    foreach ($raw in ($Config -split '\r?\n')) {
        $line = ($raw.Split('#', 2)[0]).Trim()
        if (!$line) { continue }
        if ($line -match '^\[(Interface|Peer)\]$') {
            $next = $Matches[1]
            if (($next -eq 'Interface') -ne ($null -eq $section)) { throw 'Use one [Interface] followed by one or more [Peer] sections.' }
            if ($section -eq 'Interface' -and !$fields.ContainsKey('PrivateKey')) { throw 'The interface needs a private key.' }
            if ($section -eq 'Peer' -and (!$fields.ContainsKey('PublicKey') -or !$fields.ContainsKey('AllowedIPs'))) { throw 'Each peer needs a public key and allowed IPs.' }
            $section = $next
            $fields = @{}
            if ($section -eq 'Peer') { $peers++ }
            $lines.Add("[$section]")
            continue
        }
        if (!$section -or $line -notmatch '^([a-zA-Z]+)\s*=\s*(\S.*)$') { throw 'The file contains an invalid WireGuard setting.' }
        $field = $Matches[1]
        $value = $Matches[2]
        $allowed = if ($section -eq 'Interface') { @('PrivateKey','ListenPort','MTU','Address','DNS') } else { @('PublicKey','PresharedKey','Endpoint','AllowedIPs','PersistentKeepalive') }
        if ($field -notin $allowed) { throw 'This profile contains a setting Tern does not support. Export a standard Windows WireGuard profile without script hooks.' }
        if ($fields.ContainsKey($field)) { throw "The profile has more than one $field setting in a section." }
        if ($field -in 'PrivateKey','PublicKey','PresharedKey') {
            if ($value -cnotmatch '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$' -or $value -cmatch '^A{43}=$') { throw 'The profile contains an invalid WireGuard key.' }
        }
        $fields[$field] = $true
        $lines.Add("$field = $value")
    }
    if (!$peers -or !$fields.ContainsKey('PublicKey') -or !$fields.ContainsKey('AllowedIPs')) { throw 'The profile needs at least one peer with a public key and allowed IPs.' }
    ($lines -join "`n") + "`n"
}

function Get-TernTunnelService([string]$Id) {
    if ($Id -cnotmatch '^tern-[a-f0-9]{10}$') { throw 'Unknown Tern profile identifier.' }
    $service = Get-Service -Name ('WireGuardTunnel$' + $Id) -ErrorAction SilentlyContinue
    if ($service) {
        try { [pscustomobject]@{ Name = $service.Name; Status = [string]$service.Status } }
        finally { $service.Dispose() }
    }
}

function Invoke-TernWireGuardQuery([string]$Id, [ValidateSet('latest-handshakes','transfer')][string]$Field) {
    if ($Id -cnotmatch '^tern-[a-f0-9]{10}$') { throw 'Unknown Tern profile identifier.' }
    $binary = Get-TernWireGuard
    if (!$binary) { throw 'WireGuard diagnostics are unavailable.' }
    $tool = Join-Path ([IO.Path]::GetDirectoryName($binary)) 'wg.exe'
    if (!(Test-Path -LiteralPath $tool -PathType Leaf)) { throw 'WireGuard diagnostics are unavailable.' }

    $start = New-Object Diagnostics.ProcessStartInfo($tool, "show $Id $Field")
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $process.BeginErrorReadLine()
        if (!$process.WaitForExit(1200)) {
            try { $process.Kill() } catch [InvalidOperationException] { }
            throw 'The WireGuard diagnostics query timed out.'
        }
        if ($process.ExitCode -ne 0) { throw 'The WireGuard tunnel did not return diagnostics.' }
        $output.GetAwaiter().GetResult()
    } finally { $process.Dispose() }
}

function ConvertTo-TernTunnelStats([string]$Handshakes, [string]$Transfer) {
    $report = [Collections.Hashtable]::new([StringComparer]::Ordinal)
    $lastHandshake = [long]0
    foreach ($line in ($Handshakes -split '\r?\n')) {
        if (!$line.Trim()) { continue }
        $fields = $line.Split("`t")
        $timestamp = [long]0
        if ($fields.Count -ne 2 -or $fields[0] -cnotmatch '^[A-Za-z0-9+/]{43}=$' -or $report.ContainsKey($fields[0]) -or
            ![long]::TryParse($fields[1], [ref]$timestamp) -or $timestamp -lt 0 -or $timestamp -gt 253402300799) {
            throw 'Unexpected WireGuard handshake data.'
        }
        $report[$fields[0]] = $timestamp
        if ($timestamp -gt $lastHandshake) { $lastHandshake = $timestamp }
    }

    $received = [decimal]0
    $sent = [decimal]0
    $seen = [Collections.Hashtable]::new([StringComparer]::Ordinal)
    foreach ($line in ($Transfer -split '\r?\n')) {
        if (!$line.Trim()) { continue }
        $fields = $line.Split("`t")
        $rx = [uint64]0
        $tx = [uint64]0
        if ($fields.Count -ne 3 -or !$report.ContainsKey($fields[0]) -or $seen.ContainsKey($fields[0]) -or
            ![uint64]::TryParse($fields[1], [ref]$rx) -or ![uint64]::TryParse($fields[2], [ref]$tx)) {
            throw 'Unexpected WireGuard transfer data.'
        }
        $seen[$fields[0]] = $true
        $received += $rx
        $sent += $tx
    }
    if ($seen.Count -ne $report.Count) { throw 'The WireGuard peer list changed during the query.' }

    [pscustomobject]@{
        PeerCount = $report.Count
        LastHandshake = if ($lastHandshake) { [DateTimeOffset]::FromUnixTimeSeconds($lastHandshake) } else { $null }
        Received = $received
        Sent = $sent
    }
}

function Get-TernTunnelStats([string]$Id) {
    $handshakes = Invoke-TernWireGuardQuery $Id 'latest-handshakes'
    $transfer = Invoke-TernWireGuardQuery $Id 'transfer'
    ConvertTo-TernTunnelStats $handshakes $transfer
}

function Get-TernProfiles {
    $store = Get-TernStore
    if (!$store) { return }
    foreach ($file in ($store.EnumerateFiles('tern-*.conf') | Sort-Object Name)) {
        if ($file.BaseName -cnotmatch '^tern-[a-f0-9]{10}$') { continue }
        Assert-TernProtectedPath $file
        $reader = New-Object IO.StreamReader($file.FullName, $script:Utf8)
        try { $header = $reader.ReadLine() } finally { $reader.Dispose() }
        if ($header -notmatch '^# Tern profile: (.{1,64})$') { throw 'A Tern profile has an invalid label.' }
        $label = $Matches[1]
        $service = Get-TernTunnelService $file.BaseName
        [pscustomobject]@{ Id = $file.BaseName; Name = $label; Path = $file.FullName; Service = $service; State = if ($service) { [string]$service.Status } else { 'Disconnected' } }
    }
}

function Import-TernProfile([string]$Path) {
    Assert-TernAdministrator
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.Extension -ne '.conf' -or $file.Length -gt 262144) { throw 'Choose a WireGuard .conf file under 256 KB.' }
    $label = $file.BaseName.Trim()
    if (!$label -or $label.Length -gt 64 -or $label -match '[\x00-\x1f]') { throw 'Use a profile filename with 1 to 64 characters.' }
    $config = ConvertTo-TernConfig ([IO.File]::ReadAllText($file.FullName, $script:Utf8))
    $store = Get-TernStore -Create
    if (@(Get-TernProfiles | Where-Object Name -eq $label).Count) { throw 'A profile with that name is already imported.' }
    $id = 'tern-' + (Get-TernId $label 10)
    if (Get-TernTunnelService $id) { throw 'A Windows tunnel with this identifier already exists.' }
    $destination = Join-Path $store.FullName "$id.conf"
    # Specify owner and ACL on creation so a private key is never written to an unprotected file.
    $staged = Join-Path $store.FullName ([guid]::NewGuid().ToString('N') + '.pending')
    try {
        $stream = New-Object IO.FileStream($staged, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, (New-TernSecurity))
        try {
            $bytes = $script:Utf8.GetBytes("# Tern profile: $label`n$config")
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        [IO.File]::Move($staged, $destination)
    } finally {
        if ([IO.File]::Exists($staged)) { [IO.File]::Delete($staged) }
    }
    $id
}

function Remove-TernProfile([string]$Id) {
    Assert-TernAdministrator
    $profile = Get-TernProfiles | Where-Object Id -ceq $Id
    if (!$profile) { throw 'That Tern profile no longer exists.' }
    if ($profile.Service) { throw 'Disconnect this profile before removing it.' }
    Remove-Item -LiteralPath $profile.Path -ErrorAction Stop
}

function Start-TernTunnelChange([string]$Id, [bool]$Connect) {
    Assert-TernAdministrator
    $binary = Get-TernWireGuard
    if (!$binary) { throw 'Install WireGuard for Windows to manage tunnels.' }
    $profiles = @(Get-TernProfiles)
    $profile = $profiles | Where-Object Id -ceq $Id
    if (!$profile) { throw 'That Tern profile no longer exists.' }
    if ($Connect) {
        if (@($profiles | Where-Object Service).Count) { throw 'Disconnect the installed Tern tunnel before connecting another profile.' }
        $arguments = '/installtunnelservice "' + $profile.Path + '"'
    } else {
        if (!$profile.Service) { throw 'That tunnel is already disconnected.' }
        $serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $profile.Service.Name
        $imagePath = (Get-ItemProperty -LiteralPath $serviceKey -Name ImagePath -ErrorAction Stop).ImagePath
        $executable = [regex]::Escape($binary)
        $configFile = [regex]::Escape($profile.Path)
        if ($imagePath -notmatch ('^(?:"{0}"|{0})\s+/tunnelservice\s+(?:"{1}"|{1})$' -f $executable, $configFile)) {
            throw 'That Windows service does not belong to this Tern profile.'
        }
        $arguments = '/uninstalltunnelservice ' + $profile.Id
    }
    $start = New-Object Diagnostics.ProcessStartInfo($binary, $arguments)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    $process.BeginOutputReadLine()
    $process.BeginErrorReadLine()
    $process
}

function Get-TernFirewall {
    New-Object -ComObject HNetCfg.FwPolicy2 -ErrorAction Stop
}

function Get-TernFirewallProfiles($Policy) {
    $active = $Policy.CurrentProfileTypes
    foreach ($profile in @(@{ Name = 'Domain'; Flag = 1 }, @{ Name = 'Private'; Flag = 2 }, @{ Name = 'Public'; Flag = 4 })) {
        [pscustomobject]@{ Name = $profile.Name; Enabled = [bool]$Policy.FirewallEnabled($profile.Flag); Active = [bool]($active -band $profile.Flag) }
    }
}

function Get-TernOwnedFirewallRules($Policy) {
    foreach ($rule in $Policy.Rules) {
        if ($rule.Grouping -ceq $script:RuleGroup -and $rule.Name -cmatch ('^' + [regex]::Escape($script:RulePrefix) + '[0-9a-f]{32}$') -and
            $rule.Direction -eq 2 -and $rule.Action -eq 0 -and $rule.ApplicationName -and ($rule.Profiles -band 7) -eq 7) {
            $rule
        }
    }
}

function Get-TernFirewallRules($Policy) {
    foreach ($rule in (Get-TernOwnedFirewallRules $Policy)) {
        [pscustomobject]@{
            Id = [string]$rule.Name
            App = [IO.Path]::GetFileName($rule.ApplicationName)
            Path = [string]$rule.ApplicationName
            Enabled = [bool]$rule.Enabled
            Status = if ($rule.Enabled) { 'Block enabled' } else { 'Paused' }
        }
    }
}

function Get-TernFirewallRuleForChange($Policy, [string]$Id) {
    $rules = @(Get-TernOwnedFirewallRules $Policy | Where-Object Name -ceq $Id)
    if ($rules.Count -ne 1) { throw 'That rule is not uniquely managed by Tern.' }
    $rules[0]
}

function Set-TernFirewallBlockEnabled([string]$Id, [bool]$Enabled) {
    Assert-TernAdministrator
    $rule = Get-TernFirewallRuleForChange (Get-TernFirewall) $Id
    if ($rule.Enabled -ne $Enabled) { $rule.Enabled = $Enabled }
}

function Add-TernFirewallBlock([string]$Path) {
    Assert-TernAdministrator
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.Extension -ne '.exe' -or $file.FullName.StartsWith('\\')) { throw 'Choose a local desktop application executable.' }
    $policy = Get-TernFirewall
    $name = $script:RulePrefix + (Get-TernId $file.FullName 32)
    foreach ($existing in $policy.Rules) {
        if ($existing.Name -ieq $name -or ($existing.Grouping -ceq $script:RuleGroup -and $existing.ApplicationName -ieq $file.FullName)) {
            throw 'A block rule already uses this program or rule name.'
        }
    }
    $rule = New-Object -ComObject HNetCfg.FWRule -ErrorAction Stop
    $rule.Name = $name
    $rule.Description = 'Outbound block created by Tern for ' + $file.Name
    $rule.Grouping = $script:RuleGroup
    $rule.ApplicationName = $file.FullName
    $rule.Protocol = 256 # Any protocol
    $rule.Profiles = 7 # Domain, Private, Public
    $rule.Direction = 2 # Outbound
    $rule.Action = 0 # Block
    $rule.Enabled = $true
    $policy.Rules.Add($rule)
    $name
}

function Remove-TernFirewallBlock([string]$Id) {
    Assert-TernAdministrator
    $policy = Get-TernFirewall
    $rule = Get-TernFirewallRuleForChange $policy $Id
    $policy.Rules.Remove($rule.Name)
}
