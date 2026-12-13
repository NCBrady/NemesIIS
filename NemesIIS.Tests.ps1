# Portable regression checks; no live IIS, DISM, Security log or remoting access.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'NemesIIS.Checks.ps1')

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "FAILED: $Message" }
}
function Assert-Equal {
    param($Actual, $Expected, [string]$Message)
    if ($Actual -ne $Expected) { throw "FAILED: $Message (expected=$Expected, actual=$Actual)" }
}
function New-TestEvent {
    param([datetime]$Time, [string]$Data)
    $event = [pscustomobject]@{ TimeCreated = $Time; Id = 4688; Message = 'Mock process creation'; Xml = "<Event><EventData>$Data</EventData></Event>" }
    $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    $event
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('NemesIIS-tests-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $temp)
try {
    $log = Join-Path $temp 'fixture.log'
    @'
#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status sc-substatus sc-win32-status
2026-12-10 10:00:00 127.0.0.1 GET /ExternalSource - 500 0 5
2026-12-10 10:01:00 127.0.0.1 GET /ExternalSource - 500 0 5
2026-12-10 10:02:00 127.0.0.1 GET /ok - 200 0 0
#Fields: sc-status cs-uri-stem cs-method sc-win32-status
403 /denied POST 0
500 /other POST 2
bad row
#Fields: date cs-method cs-uri-stem
2026-12-10 GET /no-status
'@ | Set-Content -LiteralPath $log
    $a = Read-NemesIISLogs -Files @(Get-Item -LiteralPath $log) -Limit 1
    Assert-Equal $a.IndicatorCount 2 'All indicator hits counted despite evidence limit'
    Assert-Equal $a.Indicators.Count 1 'Indicator evidence capped'
    Assert-Equal $a.Error500Count 3 'Changed W3C field order honored'
    Assert-Equal ($a.StatusSummary | Where-Object Status -eq '500').Count 3 'Status summary counts actual sc-status'
    Assert-Equal $a.Groups500.Count 2 '500 groups include all rows'
    Assert-Equal ($a.Groups500 | Where-Object Method -eq 'GET').Count 2 'Repeated 500 requests grouped'
    Assert-Equal $a.ParseIssues 2 'Malformed and missing-status rows reported'
    Assert-Equal $a.Errors500[0].LineNumber 2 'Evidence preserves source line'
    Write-Output 'PASS: W3C parsing, complete counts, grouping and truncation'

    $noHeader = Join-Path $temp 'no-header.log'
    '2026-12-10 GET /ok 200' | Set-Content -LiteralPath $noHeader
    $b = Read-NemesIISLogs -Files @(Get-Item -LiteralPath $noHeader)
    Assert-Equal $b.ParseIssues 1 'Missing W3C header reported'
    Assert-Equal $b.StatusSummary.Count 0 'Missing header not treated as parsed success'

    $script:events = @(
        (New-TestEvent ([datetime]'2026-12-10') '<Data Name="CommandLine">cmd /c whoami</Data><Data Name="NewProcessName">C:\Windows\cmd.exe</Data><Data Name="ParentProcessName">C:\Windows\System32\inetsrv\w3wp.exe</Data>'),
        (New-TestEvent ([datetime]'2026-11-10') '<Data Name="NewProcessName">C:\Windows\cmd.exe</Data><Data Name="CreatorProcessName">C:\Windows\System32\inetsrv\w3wp.exe</Data>'),
        (New-TestEvent ([datetime]'2026-11-02') '<Data Name="NewProcessName">C:\Windows\notepad.exe</Data>')
    )
    $eventRow = ConvertFrom-NemesIISEvent $script:events[0]
    Assert-Equal $eventRow.CommandLine 'cmd /c whoami' 'XML fields used rather than positional property indexes'
    Assert-True ((ConvertFrom-NemesIISEvent $script:events[1]).ParentProcess -match 'w3wp.exe$') 'CreatorProcessName fallback'
    Assert-True ($null -eq (ConvertFrom-NemesIISEvent $script:events[2]).ParentProcess) 'Missing parent retained as unavailable evidence'
    Write-Output 'PASS: Named XML event fields and missing evidence'

    function Get-HotFix {
        [pscustomobject]@{ HotFixID = 'KB5137287'; Description = 'Security Update'; InstalledOn = [datetime]'2026-12-12' }
        [pscustomobject]@{ HotFixID = 'KB-old'; Description = 'Update'; InstalledOn = [datetime]'2026-11-01' }
    }
    function Get-WindowsPackage {
        param([switch]$Online)
        [pscustomobject]@{ PackageName = 'NetFx-test'; PackageState = 'Installed' }
    }
    function Import-Module { param($Name, $ErrorAction) }
    function Get-Website { [pscustomobject]@{ Name = 'SCCM'; State = 'Started'; PhysicalPath = $temp } }
    function Get-WebVirtualDirectory { [pscustomobject]@{ Site = 'SCCM'; Application = '/'; Path = '/dp'; PhysicalPath = $temp } }
    function Get-WebApplication { [pscustomobject]@{ Path = '/app'; PhysicalPath = $temp } }
    function Get-WinEvent {
        param($FilterHashtable, [switch]$Oldest, [int]$MaxEvents, $ErrorAction)
        if ($script:eventFailure -eq 'Denied') { throw 'Security log access denied (mock)' }
        if ($script:eventFailure -eq 'Empty') {
            $record = New-Object Management.Automation.ErrorRecord (
                (New-Object InvalidOperationException 'No events found'), 'NoMatchingEventsFound',
                [Management.Automation.ErrorCategory]::ObjectNotFound, $null)
            throw $record
        }
        if ($Oldest) { $script:events | Sort-Object TimeCreated | Select-Object -First 1 }
        else { $script:events | Where-Object TimeCreated -ge $FilterHashtable.StartTime }
    }
    $script:eventFailure = ''
    $webFile = Join-Path $temp 'test.aspx'
    'Mock fixture, not a web shell' | Set-Content -LiteralPath $webFile
    (Get-Item -LiteralPath $webFile).LastWriteTime = [datetime]'2026-12-10'
    $options = @{
        CheckIds = @($script:NemesIISCheckNames.Keys); DetailLimit = 1; Role = 'Distribution point'
        LogPath = $temp; AdditionalPaths = @($temp)
        PatchSince = [datetime]'2026-12-08'; FileSince = [datetime]'2026-11-01'
        EventSince = [datetime]'2026-11-01'; FollowUpSince = [datetime]'2026-12-09'
    }
    $results = @(Invoke-NemesIISChecks $options)
    Assert-Equal $results.Count 17 'Every snippet operation represented by selected checks'
    Assert-Equal @($results | Where-Object Status -eq 'Error').Count 0 'All checks execute with mocked server APIs'
    $updates = $results | Where-Object CheckId -eq 'Updates'
    Assert-Equal $updates.Total 1 'Patch date filters inventory'
    Assert-Equal $updates.Status 'Review' 'Hotfix presence is not reported as a security pass'
    Assert-Equal ($results | Where-Object CheckId -eq 'StatusSummary').Status 'Warning' 'Parse gaps affect status analysis'
    $iis = $results | Where-Object CheckId -eq 'IISProcesses'
    Assert-Equal $iis.Total 2 'IIS parents detected across schema variants'
    Assert-Equal $iis.Status 'Warning' 'Missing process evidence exposed'
    Assert-True $iis.Truncated 'Process evidence truncation exposed'
    Assert-Equal ($results | Where-Object CheckId -eq 'PostPatchProcesses').Total 1 'Follow-up event date applied'
    Assert-Equal ($results | Where-Object CheckId -eq 'Retention').Status 'Warning' 'Retention gap exposed'
    Assert-Equal ($results | Where-Object CheckId -eq 'WebFiles').Total 1 'Overlapping IIS roots do not duplicate file evidence'
    Write-Output 'PASS: All 17 checks, date windows, incomplete evidence and no false protection verdict'

    $options.CheckIds = @('IISProcesses', 'Retention')
    $script:eventFailure = 'Empty'
    $empty = @(Invoke-NemesIISChecks $options)
    Assert-Equal @($empty | Where-Object Status -eq 'Warning').Count 2 'No events yields explicit warnings'
    $script:eventFailure = 'Denied'
    $denied = @(Invoke-NemesIISChecks $options)
    Assert-Equal @($denied | Where-Object Status -eq 'Error').Count 2 'Access errors not swallowed'
    Assert-True ($denied[0].Summary -match 'access denied') 'Access error message preserved'
    $options.CheckIds = @('LogInventory', 'Indicators', 'RecentUpdates')
    $options.LogPath = Join-Path $temp 'missing'
    $missing = @(Invoke-NemesIISChecks $options)
    Assert-Equal @($missing | Where-Object Status -eq 'Error').Count 2 'Missing log root does not look clean'
    Assert-Equal ($missing | Where-Object CheckId -eq 'RecentUpdates').Status 'Review' 'Independent checks continue after failures'
    Write-Output 'PASS: No events, access denial, unavailable logs and independent failure isolation'

    $uiPath = Join-Path $PSScriptRoot 'NemesIIS.UI.ps1'
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($uiPath, [ref]$tokens, [ref]$parseErrors)
    Assert-Equal $parseErrors.Count 0 'UI syntax parses'
    $xamlAssignment = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '[xml]$xaml'
    }, $true)
    [xml]$markup = $xamlAssignment.Right.Expression.Value
    Assert-Equal $markup.DocumentElement.LocalName 'Window' 'UI XAML is well-formed XML'
    $workerAssignment = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$workerScript'
    }, $true)
    $worker = $workerAssignment.Right.Expression.ScriptBlock.GetScriptBlock()
    $options.LogPath = $temp; $options.CheckIds = @('Indicators', 'StatusSummary')
    $pipeline = [powershell]::Create()
    try {
        [void]$pipeline.AddScript($worker.ToString()).AddArgument((Join-Path $PSScriptRoot 'NemesIIS.Checks.ps1')).
            AddArgument(@('localhost')).AddArgument($options)
        $inputData = New-Object 'Management.Automation.PSDataCollection[psobject]'
        $inputData.Complete()
        $outputData = New-Object 'Management.Automation.PSDataCollection[psobject]'
        $handle = $pipeline.BeginInvoke($inputData, $outputData)
        [void]$pipeline.EndInvoke($handle)
        Assert-Equal $pipeline.Streams.Error.Count 0 'Actual background worker completes without errors'
        Assert-Equal $outputData.Count 2 'Background output includes selected checks'
        Assert-Equal $outputData[0].Target 'localhost' 'Worker associates results with requested server'
        Assert-True $outputData[0].Truncated 'Worker preserves evidence limit'
        $report = @{ Version = '0.1'; RunStatus = 'Completed'; Options = $options; Results = @($outputData) }
        $roundTrip = ConvertTo-Json -InputObject $report -Depth 12 | ConvertFrom-Json
        Assert-Equal $roundTrip.Results.Count 2 'JSON report preserves result array'
        Assert-Equal $roundTrip.Results[0].Details.Count 1 'JSON report preserves evidence'
    }
    finally { $pipeline.Dispose() }

    $remoteMocks = @'
function New-PSSessionOption {
    param($OpenTimeout, $OperationTimeout)
    @{ OpenTimeout = $OpenTimeout; OperationTimeout = $OperationTimeout }
}
function Invoke-Command {
    param($ComputerName, $Authentication, $SessionOption, $ScriptBlock, $ArgumentList, $ErrorAction)
    if ($Authentication -ne 'Kerberos') { throw 'Unexpected authentication' }
    if ($ComputerName -eq 'bad.example.test') { throw 'Mock connection failed' }
    & $ScriptBlock $ArgumentList
}
'@
    $remotePipeline = [powershell]::Create()
    try {
        [void]$remotePipeline.AddScript($remoteMocks + "`n" + '$worker = {' + $worker.ToString() + '}; & $worker @args').
            AddArgument((Join-Path $PSScriptRoot 'NemesIIS.Checks.ps1')).
            AddArgument(@('bad.example.test', 'dp.example.test')).AddArgument($options)
        $remoteResults = @($remotePipeline.Invoke())
        Assert-Equal $remotePipeline.Streams.Error.Count 0 'Remote dispatch handles connection failures explicitly'
        Assert-Equal $remoteResults.Count 3 'Other servers continue after connection failure'
        Assert-Equal $remoteResults[0].Status 'Error' 'Connection failure not presented as success'
        Assert-Equal $remoteResults[1].Target 'dp.example.test' 'Remote results retain requested target'
        Assert-Equal $remoteResults[1].CheckId 'Indicators' 'Remote script receives selected check options'
    }
    finally { $remotePipeline.Dispose() }
    Write-Output 'PASS: UI XML, real background runspace, mocked remote dispatch and JSON evidence export'

    $blockedFixture = Join-Path $temp 'blocked-checks.ps1'
    "throw (New-Object System.Management.Automation.PSSecurityException 'AuthorizationManager check failed.')" |
        Set-Content -LiteralPath $blockedFixture
    foreach ($path in @((Join-Path $temp 'missing-checks.ps1'), $blockedFixture)) {
        $initialization = [powershell]::Create()
        try {
            [void]$initialization.AddScript($worker.ToString()).AddArgument($path).
                AddArgument(@('localhost')).AddArgument($options)
            $rows = @($initialization.Invoke())
            Assert-Equal $initialization.Streams.Error.Count 0 'Initialization failure reported as explicit result'
            Assert-Equal $rows.Count 1 'Initialization failure emits one result and stops checks'
            Assert-Equal $rows[0].Status 'Error' 'Initialization failure is not success-shaped'
            Assert-Equal $rows[0].CheckId 'WorkerInitialization' 'Initialization failure distinguished from server connection'
            if ($path -eq $blockedFixture) {
                Assert-True ($rows[0].Summary -match 'Unblock-File') 'Authorization error includes downloaded-file remediation'
                Assert-True ($rows[0].Summary -match 'do not bypass') 'Authorization remediation preserves security policy'
            }
            else {
                Assert-True ($rows[0].Summary.Contains($path)) 'Missing companion error identifies the exact path'
            }
        }
        finally { $initialization.Dispose() }
    }
    Write-Output 'PASS: Missing/unauthorized companion script errors are actionable and retained'

    $cancellation = [powershell]::Create()
    try {
        [void]$cancellation.AddScript("'partial'; Start-Sleep -Seconds 30")
        $inputData = New-Object 'Management.Automation.PSDataCollection[psobject]'
        $inputData.Complete()
        $outputData = New-Object 'Management.Automation.PSDataCollection[psobject]'
        $handle = $cancellation.BeginInvoke($inputData, $outputData)
        $deadline = (Get-Date).AddSeconds(5)
        while ($outputData.Count -eq 0 -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 10 }
        Assert-Equal $outputData.Count 1 'Partial evidence emitted before cancellation'
        $stopHandle = $cancellation.BeginStop($null, $null)
        $cancellation.EndStop($stopHandle)
        try { [void]$cancellation.EndInvoke($handle) }
        catch {
            Assert-True ($_.Exception.InnerException -is [Management.Automation.PipelineStoppedException]) 'Expected stop exception recognized'
        }
        Assert-Equal $outputData[0] 'partial' 'Asynchronous cancellation preserves partial output'
    }
    finally { $cancellation.Dispose() }
    Write-Output 'PASS: Nonblocking cancellation and retained partial results'
    Write-Output 'All regression checks passed. Live WPF/IIS/DISM/Kerberos validation requires Windows.'
}
finally {
    # Delete only this test's uniquely created fixture directory.
    Remove-Item -LiteralPath $temp -Recurse -Force
}
