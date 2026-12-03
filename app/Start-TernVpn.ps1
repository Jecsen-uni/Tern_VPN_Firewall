#Requires -Version 5.1
param([switch]$SmokeTest)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Start-Tern.cmd or Windows PowerShell 5.1 to open Tern.' }
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
. "$PSScriptRoot\TernBackend.ps1"

try {
    $xamlPath = Join-Path $PSScriptRoot 'TernWindow.xaml'
    $stream = [IO.File]::OpenRead($xamlPath)
    try { $window = [Windows.Markup.XamlReader]::Load($stream) } finally { $stream.Dispose() }
} catch {
    [void][Windows.MessageBox]::Show($_.Exception.Message, 'Tern startup')
    throw
}

foreach ($name in 'ElevateButton','RefreshButton','VpnState','VpnHint','InstallButton','Profiles','ProfilesEmpty','ImportButton','ConnectButton','RemoveProfileButton','Diagnostics','Handshake','Transfer','FirewallState','FirewallHint','Rules','RulesEmpty','BlockButton','ToggleRuleButton','RemoveRuleButton','Message') {
    Set-Variable -Scope Script -Name $name -Value $window.FindName($name)
}

$script:adminMode = Test-TernAdministrator
$script:launcherPath = $PSCommandPath
$script:profilesAvailable = $false
$script:firewallAvailable = $false
$script:tunnelProcess = $null
$script:timeoutReported = $false
$script:nextDiagnostics = [DateTime]::MinValue

function Show-TernMessage([string]$Text, [switch]$Problem) {
    $Message.Text = $Text
    $Message.Foreground = if ($Problem) { '#A23D31' } else { '#425F61' }
}

function Update-TernButtons {
    $selected = $Profiles.SelectedItem
    $installed = @($Profiles.Items | Where-Object Service).Count -gt 0
    $idle = $null -eq $script:tunnelProcess
    $ImportButton.IsEnabled = $script:adminMode -and $script:profilesAvailable -and $idle
    $buttonText = if ($selected -and $selected.Service) { '_Disconnect' } else { '_Connect' }
    $ConnectButton.Content = $buttonText
    $ConnectButton.IsEnabled = $ImportButton.IsEnabled -and [bool](Get-TernWireGuard) -and $null -ne $selected -and ($selected.Service -or !$installed)
    $RemoveProfileButton.IsEnabled = $ImportButton.IsEnabled -and $null -ne $selected -and !$selected.Service
    $BlockButton.IsEnabled = $script:adminMode -and $script:firewallAvailable
    $RemoveRuleButton.IsEnabled = $BlockButton.IsEnabled -and $null -ne $Rules.SelectedItem
    $ToggleRuleButton.IsEnabled = $RemoveRuleButton.IsEnabled
    $ToggleRuleButton.Content = if ($Rules.SelectedItem -and !$Rules.SelectedItem.Enabled) { 'Res_ume block' } else { '_Pause block' }
}

function Format-TernBytes([decimal]$Bytes) {
    foreach ($unit in @(@{ Name = 'TiB'; Size = 1TB }, @{ Name = 'GiB'; Size = 1GB }, @{ Name = 'MiB'; Size = 1MB }, @{ Name = 'KiB'; Size = 1KB })) {
        if ($Bytes -ge $unit.Size) { return ('{0:N1} {1}' -f ($Bytes / $unit.Size), $unit.Name) }
    }
    "$Bytes B"
}

function Update-TernDiagnostics([switch]$Force) {
    $profile = $Profiles.SelectedItem
    if (!$script:profilesAvailable -or !$profile -or $profile.State -ne 'Running' -or $script:tunnelProcess) {
        $Diagnostics.Visibility = 'Collapsed'
        $script:diagnosticProfile = $null
        return
    }
    if (!$Force -and $script:diagnosticProfile -ceq $profile.Id -and [DateTime]::UtcNow -lt $script:nextDiagnostics) { return }
    $Diagnostics.Visibility = 'Visible'
    try {
        $stats = Get-TernTunnelStats $profile.Id
        $Handshake.Text = if ($stats.LastHandshake) { 'Latest handshake ' + $stats.LastHandshake.ToLocalTime().ToString('g') } else { 'Waiting for a peer handshake' }
        $Transfer.Text = 'Received {0}  |  Sent {1}' -f (Format-TernBytes $stats.Received), (Format-TernBytes $stats.Sent)
    } catch {
        $Handshake.Text = 'Tunnel diagnostics unavailable'
        $Transfer.Text = 'Refresh to retry the WireGuard status query.'
    } finally {
        $script:diagnosticProfile = $profile.Id
        $script:nextDiagnostics = [DateTime]::UtcNow.AddSeconds(6)
    }
}

function Update-TernProfiles([string]$Selection = $Profiles.SelectedValue) {
    $wireGuard = Get-TernWireGuard
    $InstallButton.Visibility = if ($wireGuard) { 'Collapsed' } else { 'Visible' }
    $VpnHint.Text = if (!$wireGuard) {
        'Install WireGuard for Windows, then import a .conf from your VPN provider or server.'
    } else {
        'Import a .conf from your VPN provider or server.'
    }
    $ProfilesEmpty.Text = if ($script:adminMode) { 'No VPN profiles imported' } else { 'Open Administrator mode to manage VPN profiles' }
    $VpnState.Text = 'Disconnected'
    if ($script:adminMode) {
        try {
            $entries = @(Get-TernProfiles)
            $script:profilesAvailable = $true
            $fingerprint = ($entries | ForEach-Object { $_.Id + ':' + $_.State }) -join ','
            if ($fingerprint -cne $script:profileFingerprint -or $null -eq $Profiles.ItemsSource) {
                $Profiles.SelectedValuePath = 'Id'
                $Profiles.ItemsSource = $entries
                if ($Selection) { $Profiles.SelectedValue = $Selection }
                if ($Profiles.SelectedIndex -lt 0 -and $entries.Count) {
                    $running = $entries | Where-Object State -eq 'Running' | Select-Object -First 1
                    if ($running) { $Profiles.SelectedValue = $running.Id } else { $Profiles.SelectedIndex = 0 }
                }
                $script:profileFingerprint = $fingerprint
            }
            if (@($entries | Where-Object State -eq 'Running').Count) { $VpnState.Text = 'Tunnel active' }
        } catch {
            $script:profilesAvailable = $false
            $VpnState.Text = 'Unavailable'
            Show-TernMessage $_.Exception.Message -Problem
        }
    } else {
        $VpnState.Text = 'View only'
    }
    if ($script:tunnelProcess) { $VpnState.Text = 'Working' }
    $ProfilesEmpty.Visibility = if ($Profiles.Items.Count) { 'Collapsed' } else { 'Visible' }
    Update-TernButtons
    Update-TernDiagnostics
}

function Update-TernFirewall {
    try {
        $policy = Get-TernFirewall
        $profiles = @(Get-TernFirewallProfiles $policy)
        $states = foreach ($entry in $profiles) {
            $enabled = if ($entry.Enabled) { 'on' } else { 'off' }
            $active = if ($entry.Active) { ' (active)' } else { '' }
            "$($entry.Name) $enabled$active"
        }
        $FirewallState.Text = $states -join '  |  '
        $FirewallHint.Text = if ($policy.LocalPolicyModifyState -ne 0) {
            'Windows policy may prevent local rules from taking effect.'
        } elseif (@($profiles | Where-Object { $_.Active -and !$_.Enabled }).Count) {
            'Windows Firewall is off on an active network profile.'
        } else {
            'Block outbound traffic for selected desktop apps on all network profiles.'
        }
        $selection = $Rules.SelectedValue
        $Rules.SelectedValuePath = 'Id'
        $Rules.ItemsSource = @(Get-TernFirewallRules $policy | Sort-Object App, Path)
        if ($selection) { $Rules.SelectedValue = $selection }
        $script:firewallAvailable = $true
    } catch {
        $script:firewallAvailable = $false
        $FirewallState.Text = 'Windows Firewall unavailable'
        $FirewallHint.Text = 'Check the Windows Defender Firewall service, then refresh.'
        Show-TernMessage $_.Exception.Message -Problem
    }
    $RulesEmpty.Visibility = if ($Rules.Items.Count) { 'Collapsed' } else { 'Visible' }
    Update-TernButtons
}

function Select-TernFile([string]$Title, [string]$Filter) {
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Title = $Title
    $dialog.Filter = $Filter
    $dialog.CheckFileExists = $true
    if ($dialog.ShowDialog($window) -eq $true) { $dialog.FileName }
}

$Profiles.Add_SelectionChanged({ Update-TernButtons; Update-TernDiagnostics })
$Rules.Add_SelectionChanged({ Update-TernButtons })
$RefreshButton.Add_Click({ $script:nextDiagnostics = [DateTime]::MinValue; Update-TernProfiles; Update-TernFirewall })
$ElevateButton.Add_Click({
    try {
        $arguments = '-NoProfile -STA -ExecutionPolicy RemoteSigned -File "' + $script:launcherPath + '"'
        Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -ErrorAction Stop
        $window.Close()
    } catch { Show-TernMessage 'Administrator mode did not start.' -Problem }
})
$InstallButton.Add_Click({
    try { Start-Process 'https://www.wireguard.com/install/' }
    catch { Show-TernMessage 'Open wireguard.com/install in your browser.' -Problem }
})
$ImportButton.Add_Click({
    try {
        $path = Select-TernFile 'Import a WireGuard profile' 'WireGuard configuration (*.conf)|*.conf'
        if ($path) {
            $selected = Import-TernProfile $path
            Update-TernProfiles $selected
            Show-TernMessage 'VPN profile imported.'
        }
    } catch { Show-TernMessage $_.Exception.Message -Problem }
})
$ConnectButton.Add_Click({
    try {
        $profile = $Profiles.SelectedItem
        if ($profile) {
            $script:connecting = !$profile.Service
            $script:tunnelChanged = $profile.Id
            $script:tunnelProcess = Start-TernTunnelChange $profile.Id $script:connecting
            $script:timeoutReported = $false
            $script:changeStarted = [DateTime]::UtcNow
            $script:processFinished = $null
            Update-TernProfiles
            Show-TernMessage 'Updating the WireGuard tunnel service...'
        }
    } catch { Show-TernMessage $_.Exception.Message -Problem }
})
$RemoveProfileButton.Add_Click({
    try {
        $profile = $Profiles.SelectedItem
        if ($profile -and [Windows.MessageBox]::Show($window, "Remove the saved copy of $($profile.Name)?", 'Remove VPN profile', 'YesNo', 'Question') -eq 'Yes') {
            Remove-TernProfile $profile.Id
            Update-TernProfiles
            Show-TernMessage 'VPN profile removed.'
        }
    } catch { Show-TernMessage $_.Exception.Message -Problem }
})
$BlockButton.Add_Click({
    try {
        $path = Select-TernFile 'Choose a desktop application to block' 'Desktop applications (*.exe)|*.exe'
        if ($path -and [Windows.MessageBox]::Show($window, "Block outbound traffic for this application?`n`n$path", 'Add firewall block', 'YesNo', 'Question') -eq 'Yes') {
            $null = Add-TernFirewallBlock $path
            Update-TernFirewall
            Show-TernMessage 'Outbound block added to Windows Firewall.'
        }
    } catch { Show-TernMessage $_.Exception.Message -Problem }
})
$RemoveRuleButton.Add_Click({
    try {
        $rule = $Rules.SelectedItem
        if ($rule) {
            Remove-TernFirewallBlock $rule.Id
            Update-TernFirewall
            Show-TernMessage 'Tern firewall rule removed.'
        }
    } catch { Show-TernMessage $_.Exception.Message -Problem }
})
$ToggleRuleButton.Add_Click({
    try {
        $rule = $Rules.SelectedItem
        if ($rule) {
            $enabled = !$rule.Enabled
            Set-TernFirewallBlockEnabled $rule.Id $enabled
            Update-TernFirewall
            Show-TernMessage $(if ($enabled) { 'Outbound block resumed.' } else { 'Outbound block paused.' })
        }
    } catch { Show-TernMessage $_.Exception.Message -Problem }
})

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(2)
$timer.Add_Tick({
    try {
        if ($script:tunnelProcess -and $script:tunnelProcess.HasExited) {
            $exitCode = $script:tunnelProcess.ExitCode
            $service = Get-TernTunnelService $script:tunnelChanged
            $complete = if ($script:connecting) { $service -and $service.Status -eq 'Running' } else { !$service }
            if (!$script:processFinished) { $script:processFinished = [DateTime]::UtcNow }
            if ($exitCode -eq 0 -and !$complete -and ([DateTime]::UtcNow - $script:processFinished).TotalSeconds -lt 8) {
                Update-TernProfiles
                return
            }
            $script:tunnelProcess.Dispose()
            $script:tunnelProcess = $null
            if ($exitCode -ne 0 -or !$complete) {
                Show-TernMessage "WireGuard could not complete the change (exit $exitCode). Check the profile and WireGuard log." -Problem
            } elseif ($script:connecting) {
                Show-TernMessage 'WireGuard tunnel started.'
            } else {
                Show-TernMessage 'WireGuard tunnel disconnected.'
            }
        } elseif ($script:tunnelProcess -and !$script:timeoutReported -and ([DateTime]::UtcNow - $script:changeStarted).TotalSeconds -gt 25) {
            $script:timeoutReported = $true
            Show-TernMessage 'WireGuard is taking longer than expected. Check for a WireGuard dialog.' -Problem
        }
        if ($script:adminMode) { Update-TernProfiles }
    } catch { Show-TernMessage $_.Exception.Message -Problem }
})
$window.Add_Closed({ $timer.Stop(); if ($script:tunnelProcess) { $script:tunnelProcess.Dispose() } })

if ($script:adminMode) {
    $ElevateButton.Visibility = 'Collapsed'
    Show-TernMessage 'Changes apply immediately and persist after closing Tern.'
} else {
    Show-TernMessage 'Administrator mode is required to change VPN profiles or firewall rules.'
}
Update-TernProfiles
Update-TernFirewall

if ($SmokeTest) {
    if (!$script:firewallAvailable) { throw $Message.Text }
    $window.Measure([Windows.Size]::new(1000,640))
    $window.Arrange([Windows.Rect]::new(0,0,1000,640))
    "Window loaded. $($FirewallState.Text)"
    return
}

$timer.Start()
[void]$window.ShowDialog()
