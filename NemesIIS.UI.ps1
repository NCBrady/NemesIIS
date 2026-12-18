<#
.SYNOPSIS
Read-only NemesIIS evidence collection for SCCM servers hosting IIS.
.NOTES
Author: Niall Brady
Version: 1.7
Released: 2026-12-18
Version history (record every future version change here):
1.7 - 2026/12/18 - Identify selected evidence servers and show attack log paths in the alert.
1.6 - 2026/12/18 - Show elapsed scan time and the server currently being scanned.
1.5 - 2026/12/18 - Flag likely NemesIIS attack requests with prominent alerts and evidence.
1.4 - 2026/12/17 - Add NemesIIS filename-breakout request leads, with coverage warnings and regression tests.
Run in elevated Windows PowerShell 5.1 with -STA.
#>
#Requires -Version 5.1

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Launch this application using Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.'
}
if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    throw 'An STA thread is required. Launch: powershell.exe -NoProfile -STA -File .\NemesIIS.UI.ps1'
}

$corePath = Join-Path $PSScriptRoot 'NemesIIS.Checks.ps1'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
if (-not (Test-Path -LiteralPath $corePath -PathType Leaf)) {
    throw 'NemesIIS.Checks.ps1 is missing. Extract the complete ZIP and keep both scripts beside Start-NemesIIS.cmd.'
}
$coreStreams = @(Get-Item -LiteralPath $corePath -Stream * -ErrorAction Stop)
if (@($coreStreams | Where-Object Stream -eq 'Zone.Identifier').Count -gt 0) {
    $coreZone = Get-Content -LiteralPath $corePath -Stream Zone.Identifier -Raw -ErrorAction Stop
    if ($coreZone -match '(?m)^ZoneId=(3|4)\s*$') {
        $launcherPath = Join-Path $PSScriptRoot 'Start-NemesIIS.cmd'
        if (-not (Test-Path -LiteralPath $launcherPath -PathType Leaf)) {
            throw 'Downloaded files need approval. Extract the complete ZIP and use Start-NemesIIS.cmd to review and approve the required files.'
        }
        Start-Process -FilePath $launcherPath -WorkingDirectory $PSScriptRoot -ErrorAction Stop
        return
    }
}
. $corePath
$microsoftUrl = 'https://support.microsoft.com/en-us/servicing/dotnetframework/microsoft-server/2022/2026/12/december-8-2026-5139776'
$blogUrl = 'https://www.windows-noob.com/forums/topic/23996-verifying-your-sccm-servers-protection-against-nemesiis-cve-2026-142748/'
$securityBlogUrl = 'https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/'

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="NemesIIS - SCCM / IIS verification"
        Width="1180" Height="850" MinWidth="950" MinHeight="600" WindowStartupLocation="CenterScreen"
        WindowState="Maximized"
        Background="#F3F5F8">
  <Grid Margin="16">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/><RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>
    <StackPanel Grid.Row="0" Margin="0,0,0,12">
      <TextBlock Text="NemesIIS verification for SCCM / IIS" FontSize="25" FontWeight="SemiBold"/>
      <TextBlock Text="Findings are evidence - not proof of protection or compromise." Foreground="#873900"
                 FontSize="15" FontWeight="SemiBold" TextWrapping="Wrap" Margin="0,4,0,0"/>
    </StackPanel>
    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions><ColumnDefinition Width="2*"/><ColumnDefinition Width="3*"/></Grid.ColumnDefinitions>
      <StackPanel Grid.Column="0" Margin="0,0,14,0">
        <TextBlock Text="Servers (one hostname/FQDN per line; localhost runs locally)"/>
        <TextBox x:Name="Servers" Text="localhost" Height="68" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" Margin="0,4,0,6"/>
        <TextBlock Text="Server role label (same checks for all roles)"/>
        <ComboBox x:Name="Role" SelectedIndex="0" Margin="0,4,0,6">
          <ComboBoxItem Content="Primary server"/><ComboBoxItem Content="Distribution point"/>
          <ComboBoxItem Content="Primary server + distribution point"/><ComboBoxItem Content="IIS server"/>
        </ComboBox>
        <TextBlock Text="IIS log root (on each target server)"/>
        <TextBox x:Name="LogPath" Text="C:\inetpub\logs\LogFiles" Margin="0,4,0,6"/>
        <TextBlock Text="Additional web roots (one target-server path per line)"/>
        <TextBox x:Name="AdditionalPaths" Height="45" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" Margin="0,4,0,6"/>
        <TextBlock Text="Additional ASP.NET temporary roots (optional, one path per line)"/>
        <TextBox x:Name="AspNetTempPaths" Height="45" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" Margin="0,4,0,6"/>
      </StackPanel>
      <Grid Grid.Column="1">
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
        <UniformGrid Grid.Row="0" Columns="2">
          <StackPanel Margin="0,0,8,6"><TextBlock Text="Updates installed since"/><DatePicker x:Name="PatchSince" Margin="0,4,0,0"/></StackPanel>
          <StackPanel Margin="0,0,0,6"><TextBlock Text="Modified web files since"/><DatePicker x:Name="FileSince" Margin="0,4,0,0"/></StackPanel>
          <StackPanel Margin="0,0,8,6"><TextBlock Text="Security / operational events since"/><DatePicker x:Name="EventSince" Margin="0,4,0,0"/></StackPanel>
          <StackPanel Margin="0,0,0,6"><TextBlock Text="IIS follow-up processes since"/><DatePicker x:Name="FollowUpSince" Margin="0,4,0,0"/></StackPanel>
        </UniformGrid>
        <StackPanel Grid.Row="1" Orientation="Horizontal" Margin="0,0,0,6">
          <TextBlock Text="Evidence rows per check:" VerticalAlignment="Center"/>
          <TextBox x:Name="DetailLimit" Text="500" Width="70" Margin="8,0,0,0"/>
        </StackPanel>
        <GroupBox Grid.Row="2" Header="Checks (all selected by default)">
          <ScrollViewer Height="112" VerticalScrollBarVisibility="Auto">
            <WrapPanel x:Name="Checks"/>
          </ScrollViewer>
        </GroupBox>
      </Grid>
    </Grid>
    <StackPanel Grid.Row="2" Margin="0,10,0,10">
      <WrapPanel>
        <Button x:Name="Run" Content="Run selected tests" Padding="16,7" Margin="0,0,8,0"/>
        <Button x:Name="Cancel" Content="Cancel" Padding="16,7" Margin="0,0,8,0" IsEnabled="False"/>
        <Button x:Name="Export" Content="Export JSON report" Padding="16,7" Margin="0,0,8,0" IsEnabled="False"/>
        <Button x:Name="Incident" Content="Incident guidance" Padding="16,7" Margin="0,0,8,0"/>
        <Button x:Name="About" Content="About" Padding="16,7"/>
      </WrapPanel>
      <TextBlock x:Name="IncidentNotice" Visibility="Collapsed" Margin="0,4,0,0"
                 Text="Investigation lead detected - not proof of compromise. See Incident guidance."
                 Foreground="#873900" FontWeight="SemiBold" TextWrapping="Wrap"/>
      <TextBlock x:Name="AttackNotice" Visibility="Collapsed" Margin="0,4,0,0"
                 Text="Likely NemesIIS attack requests detected - investigate the red results. This does not prove execution or compromise."
                 Foreground="#A00000" FontWeight="Bold" TextWrapping="Wrap"/>
      <WrapPanel Margin="0,8,0,0">
        <TextBlock Text="Result colours: " FontWeight="SemiBold" VerticalAlignment="Center"/>
        <Border Background="#DDF4DF" BorderBrush="#36823B" BorderThickness="1" Padding="5,2" Margin="0,0,8,3">
          <TextBlock Text="Green: Completed (not a security pass)" Foreground="#173D1A"/>
        </Border>
        <Border Background="#FFF1BC" BorderBrush="#9B7000" BorderThickness="1" Padding="5,2" Margin="0,0,8,3">
          <TextBlock Text="Yellow: Review / Warning" Foreground="#523B00"/>
        </Border>
        <Border Background="#FBDDDD" BorderBrush="#A32F2F" BorderThickness="1" Padding="5,2" Margin="0,0,8,3">
          <TextBlock Text="Red: Action required / Error" Foreground="#641515"/>
        </Border>
      </WrapPanel>
    </StackPanel>
    <Grid Grid.Row="3">
      <Grid.RowDefinitions><RowDefinition Height="3*"/><RowDefinition Height="8"/><RowDefinition Height="Auto"/><RowDefinition Height="2*"/></Grid.RowDefinitions>
      <DataGrid x:Name="Results" Grid.Row="0" AutoGenerateColumns="False" IsReadOnly="True"
                CanUserAddRows="False" SelectionMode="Single" HeadersVisibility="Column">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Server" Binding="{Binding Target}" Width="150"/>
          <DataGridTextColumn Header="Check" Binding="{Binding Check}" Width="250"/>
          <DataGridTemplateColumn Header="Status" Width="130" SortMemberPath="Status">
            <DataGridTemplateColumn.CellTemplate>
              <DataTemplate>
                <Border Padding="5,2" BorderThickness="1">
                  <Border.Style>
                    <Style TargetType="Border">
                      <Setter Property="Background" Value="#EEEEEE"/>
                      <Setter Property="BorderBrush" Value="#777777"/>
                      <Style.Triggers>
                        <DataTrigger Binding="{Binding Status}" Value="Completed">
                          <Setter Property="Background" Value="#DDF4DF"/>
                          <Setter Property="BorderBrush" Value="#36823B"/>
                        </DataTrigger>
                        <DataTrigger Binding="{Binding Status}" Value="Review">
                          <Setter Property="Background" Value="#FFF1BC"/>
                          <Setter Property="BorderBrush" Value="#9B7000"/>
                        </DataTrigger>
                        <DataTrigger Binding="{Binding Status}" Value="Warning">
                          <Setter Property="Background" Value="#FFF1BC"/>
                          <Setter Property="BorderBrush" Value="#9B7000"/>
                        </DataTrigger>
                        <DataTrigger Binding="{Binding Status}" Value="Error">
                          <Setter Property="Background" Value="#FBDDDD"/>
                          <Setter Property="BorderBrush" Value="#A32F2F"/>
                        </DataTrigger>
                        <DataTrigger Binding="{Binding Status}" Value="Action required">
                          <Setter Property="Background" Value="#FBDDDD"/>
                          <Setter Property="BorderBrush" Value="#A32F2F"/>
                        </DataTrigger>
                      </Style.Triggers>
                    </Style>
                  </Border.Style>
                  <TextBlock Text="{Binding Status}" Foreground="#202020" FontWeight="SemiBold"/>
                </Border>
              </DataTemplate>
            </DataGridTemplateColumn.CellTemplate>
          </DataGridTemplateColumn>
          <DataGridTextColumn Header="Total" Binding="{Binding Total}" Width="65"/>
          <DataGridTextColumn Header="Summary" Binding="{Binding Summary}" Width="*"/>
        </DataGrid.Columns>
      </DataGrid>
      <GridSplitter Grid.Row="1" Height="5" HorizontalAlignment="Stretch"/>
      <TextBlock x:Name="SelectedResultTarget" Grid.Row="2" Text="Selected result target: none"
                 FontWeight="SemiBold" TextWrapping="Wrap" Margin="0,0,0,4"/>
      <TextBox x:Name="Details" Grid.Row="3" IsReadOnly="True" AcceptsReturn="True"
               FontFamily="Consolas" HorizontalScrollBarVisibility="Auto" VerticalScrollBarVisibility="Auto"
               Text="Select a result to see its evidence and collection notes."/>
    </Grid>
    <Grid Grid.Row="4" Margin="0,10,0,0">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <StackPanel Grid.Column="0">
        <TextBlock x:Name="Status" Text="Ready. Use an elevated account authorized to read the target servers."
                   TextWrapping="Wrap"/>
        <TextBlock x:Name="ScanProgress" Text="Elapsed: 00:00:00 | Current server: Not started"
                   FontWeight="SemiBold" TextWrapping="Wrap"/>
      </StackPanel>
      <TextBlock x:Name="VersionLabel" Grid.Column="1" FontWeight="SemiBold" Margin="16,0,0,0"
                 HorizontalAlignment="Right" VerticalAlignment="Bottom"/>
    </Grid>
  </Grid>
</Window>
'@
$window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$controls = @{}
foreach ($name in @('Servers', 'Role', 'LogPath', 'AdditionalPaths', 'AspNetTempPaths', 'PatchSince', 'FileSince',
        'EventSince', 'FollowUpSince', 'DetailLimit', 'Checks', 'Run', 'Cancel', 'Export', 'Incident', 'About',
        'Results', 'Details', 'SelectedResultTarget', 'Status', 'ScanProgress', 'IncidentNotice', 'AttackNotice', 'VersionLabel')) {
    $controls[$name] = $window.FindName($name)
}
$controls.PatchSince.SelectedDate = [datetime]'2026-12-08'
$controls.FileSince.SelectedDate = [datetime]'2026-11-01'
$controls.EventSince.SelectedDate = [datetime]'2026-11-01'
$controls.FollowUpSince.SelectedDate = [datetime]'2026-12-09'
$controls.VersionLabel.Text = "Version $script:NemesIISVersion"
foreach ($entry in $script:NemesIISCheckNames.GetEnumerator()) {
    $box = New-Object Windows.Controls.CheckBox
    $box.Content = $entry.Value; $box.Tag = $entry.Key; $box.IsChecked = $true
    $box.Width = 265; $box.Margin = [Windows.Thickness]::new(4)
    [void]$controls.Checks.Children.Add($box)
}

$state = @{
    Worker = $null; Handle = $null; StopHandle = $null; CancelRequested = $false
    Output = $null; Seen = 0; ErrorsSeen = 0; ProgressSeen = 0
    Stopwatch = $null; CurrentTarget = 'Not started'
    Results = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
    Options = $null; Targets = @(); Started = $null; Finished = $null; RunStatus = 'Not started'
}
$controls.Results.ItemsSource = $state.Results
$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [timespan]::FromMilliseconds(300)

function Show-AppError {
    param([string]$Message)
    [void][Windows.MessageBox]::Show($window, $Message, 'NemesIIS', 'OK', 'Error')
}
function Set-Running {
    param([bool]$Running)
    foreach ($name in @('Run', 'Servers', 'Role', 'LogPath', 'AdditionalPaths', 'AspNetTempPaths', 'PatchSince',
            'FileSince', 'EventSince', 'FollowUpSince', 'DetailLimit', 'Checks')) {
        $controls[$name].IsEnabled = -not $Running
    }
    $controls.Cancel.IsEnabled = $Running
    $controls.Export.IsEnabled = -not $Running -and $state.Results.Count -gt 0
}
function Update-ScanProgress {
    $elapsed = [timespan]::Zero
    if ($null -ne $state.Stopwatch) { $elapsed = $state.Stopwatch.Elapsed }
    $duration = '{0:00}:{1:00}:{2:00}' -f [math]::Floor($elapsed.TotalHours), $elapsed.Minutes, $elapsed.Seconds
    $controls.ScanProgress.Text = "Elapsed: $duration | Current server: $($state.CurrentTarget)"
}
function Receive-Results {
    while ($state.ProgressSeen -lt $state.Worker.Streams.Progress.Count) {
        $progress = $state.Worker.Streams.Progress[$state.ProgressSeen]
        if ($progress.ActivityId -eq 917 -and $progress.Activity -eq 'NemesIIS server scan') {
            $state.CurrentTarget = "$($progress.CurrentOperation) ($($progress.StatusDescription))"
        }
        $state.ProgressSeen++
    }
    while ($state.Seen -lt $state.Output.Count) {
        $result = $state.Output[$state.Seen]
        $state.Results.Add($result)
        if ($result.PSObject.Properties['InvestigationLead'] -and $result.InvestigationLead) {
            $controls.IncidentNotice.Visibility = 'Visible'
        }
        if ($result.PSObject.Properties['CheckId'] -and $result.CheckId -eq 'NemesIISAttackRequests' -and
                $result.Status -eq 'Action required' -and $result.Total -gt 0) {
            $controls.AttackNotice.Visibility = 'Visible'
        }
        $state.Seen++
    }
    while ($state.ErrorsSeen -lt $state.Worker.Streams.Error.Count) {
        $errorRecord = $state.Worker.Streams.Error[$state.ErrorsSeen]
        $state.Results.Add([pscustomobject]@{
            Target = '(worker)'; Server = ''; Role = ''; Check = 'Collection error'; CheckId = 'Worker'
            Status = 'Error'; Summary = $errorRecord.ToString(); Total = 0; Details = @(); Truncated = $false
            CheckedAt = (Get-Date).ToString('o'); Seconds = 0
            EvidenceText = $errorRecord.ToString(); PreviewTruncated = $false
        })
        $state.ErrorsSeen++
    }
}
function Select-FirstAttackResult {
    $result = @($state.Results | Where-Object {
        $_.CheckId -eq 'NemesIISAttackRequests' -and $_.Status -eq 'Action required' -and $_.Total -gt 0
    } | Select-Object -First 1)
    if ($result.Count -gt 0) {
        $controls.Results.SelectedItem = $result[0]
        $controls.Results.ScrollIntoView($result[0])
    }
}
function Complete-Run {
    param([string]$RunStatus)
    $timer.Stop()
    try {
        try { [void]$state.Worker.EndInvoke($state.Handle) }
        catch {
            if ($RunStatus -ne 'Cancelled' -or $_.Exception.InnerException -isnot [Management.Automation.PipelineStoppedException]) {
                $RunStatus = 'Failed'
                Show-AppError $_.Exception.Message
            }
        }
        Receive-Results
        if ($RunStatus -eq 'Completed' -and @($state.Results | Where-Object Status -eq 'Error').Count -gt 0) {
            $RunStatus = 'Completed with errors'
        }
        $state.RunStatus = $RunStatus; $state.Finished = (Get-Date).ToString('o')
        $controls.Status.Text = "$RunStatus. $($state.Results.Count) results. Review warnings, findings and evidence gaps before drawing conclusions."
    }
    finally {
        $state.Stopwatch.Stop()
        $state.CurrentTarget = "None ($RunStatus)"
        Update-ScanProgress
        $state.Worker.Dispose(); $state.Worker = $null; $state.Handle = $null; $state.StopHandle = $null
        Set-Running $false
    }
    $attackAlert = Get-NemesIISAttackAlert -Results @($state.Results)
    if ($attackAlert) {
        [void][Windows.MessageBox]::Show($window, $attackAlert, 'Likely NemesIIS attack requests', 'OK', 'Warning')
        Select-FirstAttackResult
    }
}

$workerScript = {
    param($CorePath, $Targets, $Options)
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'Continue'
    try {
        . $CorePath
        $coreText = Get-Content -LiteralPath $CorePath -Raw
        $remote = [scriptblock]::Create("param([hashtable]`$Options)`n" + $coreText + "`nInvoke-NemesIISChecks -Options `$Options")
    }
    catch {
        $summary = "Unable to initialize checks from '$CorePath': $($_.Exception.Message)"
        if ($_.CategoryInfo.Category -eq 'SecurityError' -or
                $_.Exception -is [System.Management.Automation.PSSecurityException]) {
            $summary += ' The background worker cannot answer downloaded-file trust prompts. Close the app and use Start-NemesIIS.cmd to review and approve this download. Advanced users can use Unblock-File after reviewing both scripts. Follow organizational signing/execution policy; do not bypass it.'
        }
        [pscustomobject]@{
            Target = '(worker)'; Server = ''; Role = $Options.Role; CheckId = 'WorkerInitialization'
            Check = 'Load verification checks'; Status = 'Error'; Summary = $summary
            Total = 0; Details = @(); Truncated = $false; CheckedAt = (Get-Date).ToString('o'); Seconds = 0
            EvidenceText = $summary; PreviewTruncated = $false
        }
        return
    }
    $targetIndex = 0
    foreach ($target in $Targets) {
        $targetIndex++
        Write-Progress -Id 917 -Activity 'NemesIIS server scan' -Status "$targetIndex of $($Targets.Count)" -CurrentOperation $target
        try {
            if ($target -in @('localhost', '.', $env:COMPUTERNAME)) {
                Invoke-NemesIISChecks -Options $Options | ConvertTo-NemesIISViewResult -Target $target
            }
            else {
                # Default domain authentication; no TrustedHosts or server configuration changes.
                $sessionOptions = New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 180000
                Invoke-Command -ComputerName $target -Authentication Kerberos -SessionOption $sessionOptions `
                    -ScriptBlock $remote -ArgumentList $Options -ErrorAction Stop |
                    ConvertTo-NemesIISViewResult -Target $target
            }
        }
        catch {
            [pscustomobject]@{
                Target = $target; Server = $target; Role = $Options.Role; CheckId = 'Connection'
                Check = 'Server collection / connection'; Status = 'Error'; Summary = $_.Exception.Message
                Total = 0; Details = @(); Truncated = $false; CheckedAt = (Get-Date).ToString('o'); Seconds = 0
                EvidenceText = $_.Exception.Message; PreviewTruncated = $false
            }
        }
    }
}
$controls.Run.Add_Click({
    try {
        $targets = @($controls.Servers.Text -split '\r?\n' | ForEach-Object { $_.Trim() } |
            Where-Object { $_ } | Select-Object -Unique)
        if ($targets.Count -eq 0) { throw 'Enter at least one server.' }
        foreach ($target in $targets) {
            if ($target -ne '.' -and $target -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]*$') {
                throw "Use hostnames or FQDNs, not URLs: $target"
            }
        }
        $ids = @($controls.Checks.Children | Where-Object IsChecked | ForEach-Object { [string]$_.Tag })
        if ($ids.Count -eq 0) { throw 'Select at least one check.' }
        $limit = 0
        if (-not [int]::TryParse($controls.DetailLimit.Text, [ref]$limit) -or $limit -lt 1 -or $limit -gt 100000) {
            throw 'Evidence rows per check must be between 1 and 100000. Counts always cover the full scan.'
        }
        foreach ($name in @('PatchSince', 'FileSince', 'EventSince', 'FollowUpSince')) {
            if ($null -eq $controls[$name].SelectedDate) { throw "Select a valid date for $name." }
        }
        if ($controls.FollowUpSince.SelectedDate -lt $controls.EventSince.SelectedDate) {
            throw 'The IIS follow-up date must be on or after the process event start date.'
        }
        if ([string]::IsNullOrWhiteSpace($controls.LogPath.Text)) { throw 'Enter an IIS log root on the target servers.' }
        $options = @{
            Role = [string]$controls.Role.SelectedItem.Content
            CheckIds = $ids; DetailLimit = $limit; LogPath = $controls.LogPath.Text.Trim()
            PatchSince = [datetime]$controls.PatchSince.SelectedDate
            FileSince = [datetime]$controls.FileSince.SelectedDate
            EventSince = [datetime]$controls.EventSince.SelectedDate
            FollowUpSince = [datetime]$controls.FollowUpSince.SelectedDate
            AdditionalPaths = @($controls.AdditionalPaths.Text -split '\r?\n' |
                ForEach-Object { $_.Trim() } | Where-Object { $_ })
            AspNetTempPaths = @($controls.AspNetTempPaths.Text -split '\r?\n' |
                ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        $state.Results.Clear(); $state.Seen = 0; $state.ErrorsSeen = 0; $state.ProgressSeen = 0
        $controls.IncidentNotice.Visibility = 'Collapsed'
        $controls.AttackNotice.Visibility = 'Collapsed'
        $state.CancelRequested = $false; $state.StopHandle = $null
        $state.Options = $options; $state.Targets = $targets
        $state.Started = (Get-Date).ToString('o'); $state.Finished = $null; $state.RunStatus = 'Running'
        $state.Stopwatch = [Diagnostics.Stopwatch]::StartNew(); $state.CurrentTarget = 'Starting...'
        Update-ScanProgress
        $controls.SelectedResultTarget.Text = 'Selected result target: none'
        $controls.Details.Text = 'Select a result to see evidence.'
        $state.Worker = [powershell]::Create()
        [void]$state.Worker.AddScript($workerScript.ToString()).AddArgument($corePath).AddArgument($targets).AddArgument($options)
        $state.Output = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
        $inputCollection = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
        $inputCollection.Complete()
        $state.Handle = $state.Worker.BeginInvoke($inputCollection, $state.Output)
        Set-Running $true
        $controls.Status.Text = "Running $($ids.Count) checks on $($targets.Count) server(s). Large logs/security event histories can take time."
        $timer.Start()
    }
    catch {
        if ($state.RunStatus -eq 'Running' -and $null -eq $state.Handle) {
            if ($null -ne $state.Worker) { $state.Worker.Dispose(); $state.Worker = $null }
            $state.Stopwatch.Stop(); $state.CurrentTarget = 'None (failed to start)'
            $state.RunStatus = 'Failed'; $state.Finished = (Get-Date).ToString('o')
            Update-ScanProgress
        }
        Show-AppError $_.Exception.Message
    }
})
$timer.Add_Tick({
    try {
        Receive-Results
        Update-ScanProgress
        if ($state.CancelRequested) {
            $controls.Status.Text = "Cancelling: $($state.Results.Count) partial results retained."
            if ($state.StopHandle.IsCompleted) {
                $state.Worker.EndStop($state.StopHandle)
                Complete-Run 'Cancelled'
            }
        }
        else {
            $controls.Status.Text = "Running: $($state.Results.Count) results collected. Select a row for details."
            if ($state.Handle.IsCompleted) { Complete-Run 'Completed' }
        }
    }
    catch {
        $timer.Stop()
        Show-AppError $_.Exception.Message
        if ($null -ne $state.Worker) { $state.Worker.Stop(); Complete-Run 'Failed' }
    }
})
$controls.Cancel.Add_Click({
    try {
        $controls.Status.Text = 'Cancelling; partial results will be retained.'
        $state.StopHandle = $state.Worker.BeginStop($null, $null)
        $state.CancelRequested = $true
        $controls.Cancel.IsEnabled = $false
    }
    catch { Show-AppError $_.Exception.Message }
})
$controls.Results.Add_SelectionChanged({
    try {
        $row = $controls.Results.SelectedItem
        if ($null -ne $row) {
            $controls.SelectedResultTarget.Text = "Selected result target: $($row.Target)"
            if ($row.Server -and $row.CheckId -notin @('Connection', 'Worker', 'WorkerInitialization')) {
                $controls.SelectedResultTarget.Text += " | Reported computer: $($row.Server)"
            }
            $controls.Details.Text = [string]$row.EvidenceText
        }
    }
    catch { Show-AppError $_.Exception.Message }
})
$controls.Incident.Add_Click({
    $incident = New-Object Windows.Window
    $incident.Title = 'Incident guidance'; $incident.Owner = $window
    $incident.Width = 700; $incident.Height = 430; $incident.WindowStartupLocation = 'CenterOwner'
    $panel = New-Object Windows.Controls.StackPanel
    $panel.Margin = [Windows.Thickness]::new(20)
    $text = New-Object Windows.Controls.TextBlock
    $text.TextWrapping = 'Wrap'
    $text.Text = "Investigation leads are not proof of compromise. No matches do not rule it out.`r`n`r`n$script:NemesIISIncidentGuidance`r`n`r`nThis tool does not inspect machine-key configuration or rotate secrets; collected logs and command lines may contain sensitive data."
    [void]$panel.Children.Add($text)
    $button = New-Object Windows.Controls.Button
    $button.Content = 'Open Microsoft machine-key recovery guidance'
    $button.Tag = $script:NemesIISMachineKeyUrl
    $button.Margin = [Windows.Thickness]::new(0, 15, 0, 0); $button.Padding = [Windows.Thickness]::new(6)
    $button.Add_Click({
        param($sender, $eventArgs)
        try { Start-Process -FilePath ([string]$sender.Tag) -ErrorAction Stop }
        catch { Show-AppError $_.Exception.Message }
    })
    [void]$panel.Children.Add($button)
    $scroll = New-Object Windows.Controls.ScrollViewer
    $scroll.VerticalScrollBarVisibility = 'Auto'; $scroll.Content = $panel
    $incident.Content = $scroll
    [void]$incident.ShowDialog()
})
$controls.Export.Add_Click({
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.Filter = 'JSON report (*.json)|*.json'
    $dialog.FileName = 'NemesIIS-report-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json'
    if ($dialog.ShowDialog($window)) {
        try {
            $report = [ordered]@{
                Application = 'NemesIIS SCCM / IIS verification'; Author = 'Niall Brady'
                Version = $script:NemesIISVersion; ReleaseDate = '2026-12-18'; CVE = 'CVE-2026-142748'
                RelatedCVE = 'CVE-2026-105519'; MicrosoftArticle = $microsoftUrl; Blog = $blogUrl
                MicrosoftSecurityBlog = $securityBlogUrl
                RunStatus = $state.RunStatus; Started = $state.Started; Finished = $state.Finished
                Targets = $state.Targets; Options = $state.Options
                Disclaimer = 'Read-only heuristic evidence, not a protection verdict. Missing evidence and no matches do not rule out compromise.'
                IncidentGuidance = $script:NemesIISIncidentGuidance
                MachineKeyGuidanceUrl = $script:NemesIISMachineKeyUrl
                CMGGuidanceUrl = $script:NemesIISCMGGuidanceUrl
                AspNetArtifactResearchUrl = $script:NemesIISWizUrl
                Results = @($state.Results | Select-Object * -ExcludeProperty EvidenceText)
            }
            ConvertTo-Json -InputObject $report -Depth 12 |
                Set-Content -LiteralPath $dialog.FileName -Encoding UTF8 -ErrorAction Stop
            $controls.Status.Text = "Report saved: $($dialog.FileName). Treat logs and command lines as sensitive."
        }
        catch { Show-AppError $_.Exception.Message }
    }
})
$controls.About.Add_Click({
    $about = New-Object Windows.Window
    $about.Title = 'About NemesIIS verification'; $about.Owner = $window
    $about.Width = 650; $about.Height = 480; $about.WindowStartupLocation = 'CenterOwner'
    $panel = New-Object Windows.Controls.StackPanel
    $panel.Margin = [Windows.Thickness]::new(20)
    $text = New-Object Windows.Controls.TextBlock
    $text.TextWrapping = 'Wrap'
    $text.Text = @"
NemesIIS SCCM / IIS verification
Author: Niall Brady
Version: $script:NemesIISVersion | Released: 18 December 2026

Help: Extract the complete ZIP and double-click Start-NemesIIS.cmd. Approve the Windows administrator request, then review the download-trust prompt and choose Yes only if you trust the files. Enter localhost or domain server names, choose a role label, confirm paths/dates, and run the selected checks. Select a result to see its evidence; export JSON for all retained rows. Evidence previews are capped at 64000 characters for responsiveness.

Read-only evidence collection. Findings are not a protection verdict or proof of compromise.

Result colours apply to each returned check: green means collection completed, not a security pass; yellow means review or a warning about evidence; red means action is required or collection failed, not confirmed compromise. Checks not selected, cancelled, or not returned have no result or colour.

The CVE security update assessment searches the target's configured Windows Update source for known December 2026 .NET CVE update offers and checks whether any hotfix records are dated since December 8, 2026. For an identified installed CVE fix, it compares the last boot with the installation date. Same-day installation and restart are inconclusive because the installation time is unavailable. Verify applicable updates, supersedence and pending restarts with your administrator.

CVE-2026-142748 is a .NET Framework remote code execution vulnerability, referred to as NemesIIS in the accompanying blog.

Microsoft also describes a self-propagating worm and a separate IIS vulnerability, CVE-2026-105519. Its IIS update and the .NET update are separate; verify both and the required full server restart. Known worm task names and Defender exclusions are investigation leads or inventory, not proof of compromise.

The CMG inventory uses Configuration Manager access on a site server. It does not check Azure instance builds, enhanced security or CMG health. If a CMG is present, follow Microsoft's CMG guidance before considering an OS upgrade.

The ASP.NET artifact check looks for suspicious compiled build records and assemblies. It does not export their contents. Cache cleanup, custom locations and other variants can prevent detection.

Likely NemesIIS attack requests are marked Action required, shown in a red notice and summarized once when the run finishes. Authorized tests can match; a request does not prove execution or compromise.

The NemesIIS filename-breakout check searches retained W3C URI fields for a quote and Unicode line separator, including encoded forms. Matches require investigation and do not establish execution; missing logs, fields or other variants limit coverage.

Niall's article describes unauthenticated exploitation of IIS / ASP.NET on .NET Framework through crafted HTTP request paths and reports active attacks. SCCM primary servers and distribution points hosting IIS should be assessed.

Microsoft's December 8, 2026 article KB5139776 covers .NET Framework 3.5, 4.8 and 4.8.1 on Windows Server 2022. It links to KB5137287 (3.5/4.8) and KB5137284 (3.5/4.8.1). Other Windows Server versions require their applicable updates; this app does not infer protection from a date or a single KB.

Based on Niall's SCCM verification snippets and windows-noob article. Collects update/package inventory, IIS logs and paths, modified web files, and Security event 4688 evidence for primary servers, distribution points and standalone IIS servers.

No exploits, patch installation or server configuration changes are performed. Review findings, patch applicability/supersedence, restart requirements and audit/log coverage. No matches do not prove the server is uncompromised.
"@
    [void]$panel.Children.Add($text)
    foreach ($link in @(@{ Label = 'Open Microsoft update article'; Url = $microsoftUrl },
            @{ Label = 'Open Microsoft security and worm guidance'; Url = $securityBlogUrl },
            @{ Label = 'Open Microsoft CMG remediation guidance'; Url = $script:NemesIISCMGGuidanceUrl },
            @{ Label = 'Open Wiz ASP.NET artifact research'; Url = $script:NemesIISWizUrl },
            @{ Label = "Open Niall's windows-noob article"; Url = $blogUrl })) {
        $button = New-Object Windows.Controls.Button
        $button.Content = $link.Label; $button.Tag = $link.Url
        $button.Margin = [Windows.Thickness]::new(0, 10, 0, 0); $button.Padding = [Windows.Thickness]::new(6)
        $button.Add_Click({
            param($sender, $eventArgs)
            try { Start-Process -FilePath ([string]$sender.Tag) -ErrorAction Stop }
            catch { Show-AppError $_.Exception.Message }
        })
        [void]$panel.Children.Add($button)
    }
    $scroll = New-Object Windows.Controls.ScrollViewer
    $scroll.VerticalScrollBarVisibility = 'Auto'; $scroll.Content = $panel
    $about.Content = $scroll
    [void]$about.ShowDialog()
})
$window.Add_Closing({
    param($sender, $eventArgs)
    if ($null -ne $state.Worker) {
        $choice = [Windows.MessageBox]::Show($window, 'Cancel the running collection and close? Unsaved results will be lost.',
            'NemesIIS', 'YesNo', 'Warning')
        if ($choice -ne 'Yes') { $eventArgs.Cancel = $true; return }
        $timer.Stop(); $state.Worker.Stop(); $state.Worker.Dispose(); $state.Worker = $null
    }
})
try { [void]$window.ShowDialog() }
finally {
    $timer.Stop()
    if ($null -ne $state.Worker) { $state.Worker.Stop(); $state.Worker.Dispose() }
}
