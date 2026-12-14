# NemesIIS verification checks
# Author: Niall Brady
# Version: 0.9
# Released: 2026-12-14

Set-StrictMode -Version 2.0

$script:NemesIISVersion = '0.9'
$script:NemesIISIncidentGuidance = 'If you suspect a breach, check whether ASP.NET machine keys or other secrets may have been exposed. Installing updates does not make previously stolen keys safe. Work with your incident response team and application owners to replace affected keys and secrets, considering application dependencies. Key changes can invalidate authentication cookies or disrupt applications; web-farm nodes may need coordinated keys. Microsoft IIS instructions are general guidance, not Configuration Manager-specific recovery steps; confirm the supported approach before making changes.'
$script:NemesIISMachineKeyUrl = 'https://learn.microsoft.com/en-us/iis/application-frameworks/scenario-build-an-aspnet-website-on-iis/configuring-step-4-configure-application-security#44-machine-key-settings'

$script:NemesIISCheckNames = [ordered]@{
    PatchAssessment = 'CVE security update assessment'
    Updates = 'Updates installed since patch release'
    Packages = '.NET and rollup package inventory'
    RecentUpdates = 'Last 15 installed updates'
    LogInventory = 'IIS log inventory'
    Indicators = 'Suspicious strings in IIS logs'
    ResponseLines = 'HTTP 500 / 401 / 403 log lines'
    StatusSummary = 'W3C HTTP status summary'
    Status500 = 'HTTP 500 request details'
    Status500Groups = 'HTTP 500 grouped requests'
    WebFiles = 'Recently modified IIS web files'
    Websites = 'IIS websites'
    VirtualDirectories = 'IIS virtual directories'
    AdditionalFiles = 'Recently modified WSUS / additional web files'
    RecentProcesses = 'Last 10 process creation events'
    IISProcesses = 'Processes spawned by IIS'
    Retention = 'Oldest retained process creation event'
    PostPatchProcesses = 'Processes spawned by IIS since follow-up date'
}

function Get-NemesIISWindowsUpdateScan {
    $session = New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop
    $searcher = $session.CreateUpdateSearcher()
    $searcher.IncludePotentiallySupersededUpdates = $false
    $result = $searcher.Search("(IsInstalled=0 and Type='Software' and IsHidden=0) or (IsInstalled=0 and Type='Software' and IsHidden=1)")
    if ([int]$result.ResultCode -ne 2) {
        throw "Windows Update search did not complete successfully (result code $($result.ResultCode))."
    }
    $updates = @(foreach ($update in $result.Updates) {
        [pscustomobject]@{
            KbIds = @($update.KBArticleIDs | ForEach-Object { [string]$_ })
            Title = [string]$update.Title
            Hidden = [bool]$update.IsHidden
            UpdateId = [string]$update.Identity.UpdateID
        }
    })
    [pscustomobject]@{
        Source = "Windows Update Agent configured service (ServerSelection=$([int]$searcher.ServerSelection))"
        Updates = $updates
    }
}

function Get-NemesIISRestartAssessment {
    param([object[]]$Hotfixes)

    $knownFixes = @{
        '14393' = @('KB5134786', 'KB5137295')
        '17763' = @('KB5137290', 'KB5137289')
        '20348' = @('KB5137287', 'KB5137284')
        '26100' = @('KB5137282')
    }
    $candidateIds = @($knownFixes.Values | ForEach-Object { $_ })
    $candidates = @($Hotfixes | Where-Object { $candidateIds -contains $_.HotFixID })
    if ($candidates.Count -eq 0) {
        return [pscustomobject]@{
            ActionRequired = $false; Message = 'Restart UNKNOWN: Get-HotFix did not identify an installed known CVE fix; an installed superseding update may not be listed.'
            Identifier = ''; Value = ''; Notes = 'Verify the applicable update and restart history independently.'
        }
    }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $build = [string]$os.BuildNumber
        if ([int]$os.ProductType -notin @(2, 3) -or -not $knownFixes.ContainsKey($build)) {
            return [pscustomobject]@{
                ActionRequired = $false; Message = "Restart UNKNOWN: Windows product/build $($os.ProductType)/$build is not covered by the known server update mapping."
                Identifier = ''; Value = ''; Notes = 'Verify applicable CVE fixes and restart history independently.'
            }
        }
        $installed = @($candidates | Where-Object { $knownFixes[$build] -contains $_.HotFixID })
        if ($installed.Count -eq 0) {
            return [pscustomobject]@{
                ActionRequired = $false; Message = "Restart UNKNOWN: no known CVE fix for server build $build was identified in Get-HotFix."
                Identifier = ''; Value = ''; Notes = 'Other releases and superseding updates require independent verification.'
            }
        }
        $dated = @($installed | Where-Object { $null -ne $_.InstalledOn } | Sort-Object InstalledOn -Descending)
        if ($dated.Count -eq 0) {
            return [pscustomobject]@{
                ActionRequired = $false; Message = 'Restart UNKNOWN: the identified CVE update has no installation date.'
                Identifier = (($installed | ForEach-Object { $_.HotFixID }) -join ', '); Value = ''
                Notes = 'Get-HotFix did not supply a usable installation date.'
            }
        }
        $latest = $dated[0]
        $installDate = ([datetime]$latest.InstalledOn).Date
        if ($null -eq $os.LastBootUpTime) { throw 'LastBootUpTime is unavailable.' }
        $boot = [datetime]$os.LastBootUpTime
        $today = (Get-Date).Date
        if ($boot -gt (Get-Date) -or $installDate -gt $today -or $installDate -lt [datetime]'2026-12-08') {
            throw 'The boot or installation date is outside the expected range; check the server clock and update record.'
        }
        $stamp = $boot.ToString('yyyy-MM-dd HH:mm:ss')
        $date = $installDate.ToString('yyyy-MM-dd')
        $notes = "Get-HotFix installation date=$date (date only); last boot=$stamp (target local time). Check other applicable updates and pending restarts."
        if ($boot.Date -lt $installDate) {
            return [pscustomobject]@{
                ActionRequired = $true
                Message = "NOT RESTARTED since $($latest.HotFixID): last boot $stamp was before installation date $date. Verify the restart requirement and follow your maintenance process."
                Identifier = $latest.HotFixID; Value = $stamp; Notes = $notes
            }
        }
        if ($boot.Date -eq $installDate -or $dated.Count -ne $installed.Count) {
            $reason = 'A boot and installation on the same day cannot be ordered because Get-HotFix supplies a date only.'
            if ($dated.Count -ne $installed.Count) { $reason = 'At least one identified CVE fix has no usable installation date.' }
            return [pscustomobject]@{
                ActionRequired = $false
                Message = "Restart UNKNOWN: $($latest.HotFixID) installation date $date; last boot $stamp. $reason"
                Identifier = $latest.HotFixID; Value = $stamp; Notes = "$notes $reason"
            }
        }
        [pscustomobject]@{
            ActionRequired = $false
            Message = "Restart observed after $($latest.HotFixID) installation date $date; last boot $stamp. This does not confirm protection or rule out other pending restarts."
            Identifier = $latest.HotFixID; Value = $stamp; Notes = $notes
        }
    }
    catch {
        [pscustomobject]@{
            ActionRequired = $false; Message = "Restart UNKNOWN: $($_.Exception.Message)"
            Identifier = ''; Value = ''; Notes = 'Verify boot time, patch installation and pending restarts independently.'
        }
    }
}

function Get-NemesIISPatchAssessment {
    $patchSince = [datetime]'2026-12-08'
    # Microsoft December 2026 .NET CVE fixes and their server offering KBs.
    $cveKbs = @('5134786', '5137295', '5137290', '5137289', '5139772',
        '5137287', '5137284', '5139776', '5137282')
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $hotfixError = $null
    $scanError = $null
    $hotfixes = @()
    $allHotfixes = @()
    $matches = @()
    try {
        $allHotfixes = @(Get-HotFix -ErrorAction Stop)
        $hotfixes = @($allHotfixes | Where-Object { $null -ne $_.InstalledOn -and $_.InstalledOn -ge $PatchSince })
        $evidence.Add([pscustomobject]@{
            Source = 'Get-HotFix'; Finding = 'Recent hotfix records'; Identifier = ''
            Value = [string]$hotfixes.Count; Notes = "Installed on or after $($PatchSince.ToString('yyyy-MM-dd')); not exhaustive for .NET updates."
        })
    }
    catch {
        $hotfixError = $_.Exception.Message
        $evidence.Add([pscustomobject]@{
            Source = 'Get-HotFix'; Finding = 'Inventory error'; Identifier = ''; Value = ''; Notes = $hotfixError
        })
    }
    try {
        $scan = Get-NemesIISWindowsUpdateScan
        $matches = @(foreach ($update in $scan.Updates) {
            $matchedKbs = @($update.KbIds | Where-Object { $cveKbs -contains ($_ -replace '^KB', '') })
            if ($matchedKbs.Count -gt 0) {
                [pscustomobject]@{
                    Source = $scan.Source; Finding = 'Applicable update offer reported not installed'
                    Identifier = (($matchedKbs | ForEach-Object { 'KB' + ($_ -replace '^KB', '') }) -join ', ')
                    Value = $update.Title
                    Notes = "Hidden=$($update.Hidden); Update ID=$($update.UpdateId). Confirm applicability and supersedence with your update administrator."
                }
            }
        })
        foreach ($match in $matches) { $evidence.Add($match) }
        $evidence.Add([pscustomobject]@{
            Source = $scan.Source; Finding = 'Search completed'; Identifier = ''
            Value = [string]$matches.Count
            Notes = 'Matches only known December 2026 server .NET CVE update KBs and offering KBs; absence does not prove protection.'
        })
    }
    catch {
        $scanError = $_.Exception.Message
        $evidence.Add([pscustomobject]@{
            Source = 'Windows Update Agent'; Finding = 'Search error'; Identifier = ''; Value = ''; Notes = $scanError
        })
    }

    $status = 'Warning'
    if ($matches.Count -gt 0) {
        $status = 'Action required'
        $identifiers = (@($matches | ForEach-Object { $_.Identifier } | Select-Object -Unique) -join '; ')
        $summary = "ACTION REQUIRED: Windows Update reports $($matches.Count) applicable CVE-related update offer(s) not installed: $identifiers. Verify the applicable .NET fix immediately; offering KBs are not necessarily installed themselves. Confirm supersedence and restart state."
    }
    elseif ($null -eq $hotfixError -and $hotfixes.Count -eq 0) {
        $status = 'Action required'
        $summary = "ACTION REQUIRED: No hotfix records installed since $($PatchSince.ToString('yyyy-MM-dd')). Patch status is UNKNOWN, not confirmed unpatched. Verify the applicable .NET security update immediately."
    }
    elseif ($scanError -or $hotfixError) {
        $status = 'Action required'
        $summary = 'ACTION REQUIRED: Patch status UNKNOWN because the assessment could not collect all evidence. Verify the applicable .NET security update and restart state immediately.'
    }
    else {
        $summary = 'Patch status UNKNOWN: this check cannot confirm protection or supersedence. Verify the applicable .NET security update and restart state immediately.'
    }
    if ($scanError) { $summary += " Windows Update search failed: $scanError." }
    else {
        $summary += ' A configured WSUS/update source may omit updates; no match does not establish protection.'
    }
    if ($hotfixError) { $summary += " Hotfix inventory failed: $hotfixError." }
    if ($hotfixError) {
        $restart = [pscustomobject]@{
            ActionRequired = $false; Message = 'Restart UNKNOWN: installed CVE update inventory failed.'
            Identifier = ''; Value = ''; Notes = $hotfixError
        }
    }
    else { $restart = Get-NemesIISRestartAssessment -Hotfixes $allHotfixes }
    if ($restart.ActionRequired) { $status = 'Action required' }
    $summary = "$($restart.Message) $summary"
    $evidence.Add([pscustomobject]@{
        Source = 'Get-HotFix / Win32_OperatingSystem'; Finding = 'Restart assessment'
        Identifier = $restart.Identifier; Value = $restart.Value; Notes = $restart.Notes
    })
    [pscustomobject]@{ Status = $status; Summary = $summary; Details = $evidence.ToArray() }
}

function ConvertTo-NemesIISViewResult {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline = $true, Mandatory = $true)]
        [psobject]$Result,
        [string]$Target
    )
    process {
        # Snapshot scalar evidence in its originating runspace, before WPF sees it.
        $details = @(foreach ($item in @($Result.Details)) {
            $record = [ordered]@{}
            foreach ($property in $item.PSObject.Properties) {
                $value = $property.Value
                if ($null -eq $value) { $record[$property.Name] = $null }
                elseif ($value -is [datetime] -or $value -is [datetimeoffset]) {
                    $record[$property.Name] = $value.ToString('o')
                }
                elseif ($value -is [string] -or $value -is [System.Enum] -or
                        $value.PSObject.TypeNames -contains 'Deserialized.System.Enum') {
                    $record[$property.Name] = [string]$value
                }
                elseif ($value.GetType().IsPrimitive -or $value -is [decimal]) {
                    $record[$property.Name] = $value.PSObject.BaseObject
                }
                else {
                    throw "Unsupported evidence value type '$($value.GetType().FullName)' in '$($property.Name)'."
                }
            }
            [pscustomobject]$record
        })
        $investigationLead = $Result.CheckId -in @('Indicators', 'WebFiles', 'AdditionalFiles',
            'IISProcesses', 'PostPatchProcesses') -and $Result.Total -gt 0 -and $Result.Status -ne 'Error'
        $preview = "$Target | $($Result.Check) | $($Result.Status)`r`n$($Result.Summary)`r`n" +
            "Total: $($Result.Total) | Evidence truncated: $($Result.Truncated)`r`n`r`n"
        if ($investigationLead) {
            $preview += "Investigation lead, not proof of compromise.`r`n$script:NemesIISIncidentGuidance`r`n" +
                "Microsoft IIS machine-key guidance: $script:NemesIISMachineKeyUrl`r`n`r`n"
        }
        if ($details.Count -eq 0) {
            $preview += 'No evidence rows returned. Consult the status and summary; this is not a security pass.'
        }
        else {
            $preview += ConvertTo-Json -InputObject $details -Depth 4
        }
        $previewTruncated = $preview.Length -gt 64000
        if ($previewTruncated) {
            $notice = "`r`n`r`n[Evidence preview shortened to 64000 characters. Export the JSON report to read all retained evidence.]"
            $preview = $preview.Substring(0, 64000 - $notice.Length) + $notice
        }
        [pscustomobject]@{
            Target = $Target; Server = [string]$Result.Server; Role = [string]$Result.Role
            CheckId = [string]$Result.CheckId; Check = [string]$Result.Check; Status = [string]$Result.Status
            Summary = [string]$Result.Summary; Total = [long]$Result.Total
            Details = $details; Truncated = [bool]$Result.Truncated
            CheckedAt = [string]$Result.CheckedAt; Seconds = [double]$Result.Seconds
            EvidenceText = $preview; PreviewTruncated = $previewTruncated; InvestigationLead = $investigationLead
        }
    }
}

function Add-NemesIISEvidence {
    param(
        [System.Collections.Generic.List[object]]$List,
        [object]$Item,
        [int]$Limit
    )
    if ($List.Count -lt $Limit) { $List.Add($Item) }
}

function Read-NemesIISLogs {
    param([object[]]$Files, [int]$Limit = 500)

    $indicators = New-Object 'System.Collections.Generic.List[object]'
    $responses = New-Object 'System.Collections.Generic.List[object]'
    $errors500 = New-Object 'System.Collections.Generic.List[object]'
    $statusCounts = @{}
    $groups500 = @{}
    $indicatorCount = 0
    $responseCount = 0
    $error500Count = 0
    $malformed = 0
    $missingStatus = 0
    $unparsed = 0
    foreach ($file in $Files) {
        $fields = $null
        $lineNumber = 0
        Get-Content -LiteralPath $file.FullName -ErrorAction Stop | ForEach-Object {
            $lineNumber++
            $line = $_
            $evidence = [pscustomobject]@{ Path = $file.FullName; LineNumber = $lineNumber; Line = $line }
            if ($line -match '%E2%80|ExternalSource|%23If|WinSxS') {
                $indicatorCount++
                Add-NemesIISEvidence $indicators $evidence $Limit
            }
            if ($line -match '\s500\s|\s401\s|\s403\s') {
                $responseCount++
                Add-NemesIISEvidence $responses $evidence $Limit
            }
            if ($line -match '^#Fields:\s+(.+)$') {
                $fields = $Matches[1].Trim() -split '\s+'
            }
            elseif ($line -and $line -notmatch '^#') {
                if (-not $fields) {
                    $unparsed++
                }
                else {
                    $values = $line.Trim() -split '\s+'
                    if ($values.Count -ne $fields.Count) {
                        $malformed++
                    }
                    else {
                        $record = [ordered]@{}
                        for ($i = 0; $i -lt $fields.Count; $i++) { $record[$fields[$i]] = $values[$i] }
                        if (-not $record.Contains('sc-status')) {
                            $missingStatus++
                        }
                        else {
                            $status = $record['sc-status']
                            if (-not $statusCounts.ContainsKey($status)) { $statusCounts[$status] = 0 }
                            $statusCounts[$status]++
                            if ($status -eq '500') {
                                $error500Count++
                                $detail = [ordered]@{ Path = $file.FullName; LineNumber = $lineNumber }
                                foreach ($name in @('date', 'time', 'c-ip', 'cs-method', 'cs-uri-stem', 'cs-uri-query',
                                        'sc-status', 'sc-substatus', 'sc-win32-status')) {
                                    $detail[$name] = $record[$name]
                                }
                                Add-NemesIISEvidence $errors500 ([pscustomobject]$detail) $Limit
                                # A structured key avoids collisions when optional W3C fields are absent.
                                $key = ConvertTo-Json -InputObject @($record['cs-method'], $record['cs-uri-stem'],
                                    $record['sc-win32-status']) -Compress
                                if (-not $groups500.ContainsKey($key)) {
                                    $groups500[$key] = [pscustomobject]@{
                                        Count = 0
                                        Method = $record['cs-method']
                                        UriStem = $record['cs-uri-stem']
                                        Win32Status = $record['sc-win32-status']
                                    }
                                }
                                $groups500[$key].Count++
                            }
                        }
                    }
                }
            }
        }
    }
    [pscustomobject]@{
        Indicators = $indicators.ToArray(); IndicatorCount = $indicatorCount
        Responses = $responses.ToArray(); ResponseCount = $responseCount
        Errors500 = $errors500.ToArray(); Error500Count = $error500Count
        StatusSummary = @($statusCounts.GetEnumerator() | Sort-Object Value -Descending |
            ForEach-Object { [pscustomobject]@{ Count = $_.Value; Status = $_.Key } })
        Groups500 = @($groups500.Values | Sort-Object Count -Descending)
        ParseIssues = $malformed + $missingStatus + $unparsed
        ParseNote = "Rows omitted from status analysis: malformed=$malformed; missing sc-status=$missingStatus; no #Fields header=$unparsed."
    }
}

function ConvertFrom-NemesIISEvent {
    param([object]$Event)
    [xml]$xml = $Event.ToXml()
    $data = @{}
    $nodes = $xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")
    if ($nodes.Count -eq 0) { throw 'A process event contains no EventData Data fields.' }
    foreach ($item in $nodes) {
        $name = $item.GetAttribute('Name')
        if (-not $name) { throw 'A process event contains a Data element without a Name attribute.' }
        $data[$name] = $item.InnerText
    }
    $parent = $data['ParentProcessName']
    if (-not $parent) { $parent = $data['CreatorProcessName'] }
    [pscustomobject]@{
        TimeCreated = $Event.TimeCreated
        Id = $Event.Id
        ParentProcess = $parent
        NewProcess = $data['NewProcessName']
        CommandLine = $data['CommandLine']
    }
}

function Get-NemesIISProcessEvents {
    param([datetime]$StartTime, [switch]$Oldest, [int]$MaxEvents = 0)
    $filter = @{ LogName = 'Security'; Id = 4688 }
    if (-not $Oldest) { $filter.StartTime = $StartTime }
    $parameters = @{ FilterHashtable = $filter; ErrorAction = 'Stop' }
    if ($Oldest) { $parameters.Oldest = $true }
    if ($MaxEvents -gt 0) { $parameters.MaxEvents = $MaxEvents }
    try { Get-WinEvent @parameters }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
}

function Invoke-NemesIISChecks {
    param([hashtable]$Options)

    $ErrorActionPreference = 'Stop'
    $cache = @{}
    $limit = [int]$Options.DetailLimit
    if ($limit -lt 1) { throw 'DetailLimit must be at least 1.' }

    function Invoke-Check {
        param([string]$Id, [scriptblock]$Action)
        if ($Options.CheckIds -notcontains $Id) { return }
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $outcome = & $Action
            [pscustomobject]@{
                Server = $env:COMPUTERNAME; Role = $Options.Role; CheckId = $Id
                Check = $script:NemesIISCheckNames[$Id]; Status = $outcome.Status
                Summary = $outcome.Summary; Total = $outcome.Total
                Details = @($outcome.Details); Truncated = ($outcome.Total -gt @($outcome.Details).Count)
                CheckedAt = (Get-Date).ToString('o'); Seconds = [math]::Round($watch.Elapsed.TotalSeconds, 2)
            }
        }
        catch {
            [pscustomobject]@{
                Server = $env:COMPUTERNAME; Role = $Options.Role; CheckId = $Id
                Check = $script:NemesIISCheckNames[$Id]; Status = 'Error'
                Summary = $_.Exception.Message; Total = 0; Details = @(); Truncated = $false
                CheckedAt = (Get-Date).ToString('o'); Seconds = [math]::Round($watch.Elapsed.TotalSeconds, 2)
            }
        }
    }
    function New-Outcome {
        param([object[]]$Rows, [string]$Summary, [string]$Status = 'Completed', [int]$Total = -1)
        if ($Total -lt 0) { $Total = @($Rows).Count }
        if ($Total -gt $limit) { $Summary += " Showing the first $limit evidence rows; total=$Total." }
        @{ Status = $Status; Summary = $Summary; Total = $Total; Details = @($Rows | Select-Object -First $limit) }
    }
    function Get-Logs {
        if (-not $cache.ContainsKey('LogFiles')) {
            if (-not (Test-Path -LiteralPath $Options.LogPath -PathType Container)) {
                throw "IIS log directory is unavailable: $($Options.LogPath)"
            }
            $cache.LogFiles = @(Get-ChildItem -LiteralPath $Options.LogPath -Recurse -File -Filter '*.log')
        }
        if ($cache.LogFiles.Count -eq 0) { throw "No .log files found in $($Options.LogPath). Evidence is unavailable." }
        $cache.LogFiles
    }
    function Get-Analysis {
        if (-not $cache.ContainsKey('Analysis')) {
            $cache.Analysis = Read-NemesIISLogs -Files @(Get-Logs) -Limit $limit
        }
        $cache.Analysis
    }
    function Get-IISInventory {
        param([string]$Kind)
        if (-not $cache.ContainsKey($Kind)) {
            Import-Module WebAdministration -ErrorAction Stop
            switch ($Kind) {
                'Sites' { $cache.Sites = @(Get-Website | Select-Object Name, State, PhysicalPath) }
                'VirtualDirectories' {
                    $cache.VirtualDirectories = @(Get-WebVirtualDirectory | Select-Object Site, Application, Path, PhysicalPath)
                }
                'Applications' { $cache.Applications = @(Get-WebApplication | Select-Object Path, PhysicalPath) }
            }
        }
    }
    function Get-WebFiles {
        param([string[]]$Paths)
        $rows = New-Object 'System.Collections.Generic.List[object]'
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $count = 0
        foreach ($path in @($Paths | Where-Object { $_ } | Sort-Object -Unique)) {
            $expanded = [Environment]::ExpandEnvironmentVariables($path)
            if (-not (Test-Path -LiteralPath $expanded -PathType Container)) {
                throw "Web directory is unavailable: $expanded"
            }
            Get-ChildItem -LiteralPath $expanded -Recurse -File |
                Where-Object { $_.Extension -in '.aspx', '.ashx', '.asmx' -and $_.LastWriteTime -ge $Options.FileSince } |
                ForEach-Object {
                    if ($seen.Add($_.FullName)) {
                        $count++
                        Add-NemesIISEvidence $rows ($_ | Select-Object FullName, CreationTime, LastWriteTime, Length) $limit
                    }
                }
        }
        $state = 'Completed'
        if ($count -gt 0) { $state = 'Review' }
        New-Outcome -Rows @($rows.ToArray() | Sort-Object LastWriteTime -Descending) -Total $count -Status $state `
            -Summary 'Modified web files are investigation leads, not confirmed web shells. Scan includes discovered IIS roots.'
    }
    function Get-ProcessAnalysis {
        if (-not $cache.ContainsKey('Processes')) {
            $iis = New-Object 'System.Collections.Generic.List[object]'
            $post = New-Object 'System.Collections.Generic.List[object]'
            $recent = New-Object 'System.Collections.Generic.List[object]'
            $count = 0; $iisCount = 0; $postCount = 0; $missingParent = 0; $missingCommand = 0
            Get-NemesIISProcessEvents -StartTime $Options.EventSince | ForEach-Object {
                $count++
                Add-NemesIISEvidence $recent ($_ | Select-Object TimeCreated, Id, Message) 10
                $row = ConvertFrom-NemesIISEvent $_
                if (-not $row.ParentProcess) { $missingParent++ }
                if ($row.ParentProcess -match '(?i)(^|[\\/])w3wp\.exe$') {
                    $iisCount++
                    if (-not $row.CommandLine) { $missingCommand++ }
                    Add-NemesIISEvidence $iis $row $limit
                    if ($row.TimeCreated -ge $Options.FollowUpSince) {
                        $postCount++
                        Add-NemesIISEvidence $post $row $limit
                    }
                }
            }
            $cache.Processes = @{
                Recent = $recent.ToArray(); Count = $count
                IIS = $iis.ToArray(); IISCount = $iisCount
                Post = $post.ToArray(); PostCount = $postCount
                MissingParent = $missingParent; MissingCommand = $missingCommand
            }
        }
        $cache.Processes
    }

    Invoke-Check PatchAssessment {
        $assessment = Get-NemesIISPatchAssessment
        New-Outcome $assessment.Details $assessment.Summary $assessment.Status
    }
    Invoke-Check Updates {
        $rows = @(Get-HotFix | Where-Object { $_.InstalledOn -ge $Options.PatchSince } |
            Sort-Object InstalledOn -Descending | Select-Object HotFixID, Description, InstalledOn)
        New-Outcome $rows 'Installation dates alone do not prove CVE protection. Verify the applicable .NET update, supersedence and restart state.' 'Review'
    }
    Invoke-Check Packages {
        $rows = @(Get-WindowsPackage -Online | Where-Object { $_.PackageName -match 'NetFx|RollupFix' } |
            Select-Object PackageName, PackageState)
        New-Outcome $rows 'Compare installed package identities/states against updates applicable to this OS and .NET version.' 'Review'
    }
    Invoke-Check RecentUpdates {
        New-Outcome @(Get-HotFix | Sort-Object InstalledOn -Descending |
            Select-Object -First 15 HotFixID, InstalledOn) 'Latest 15 hotfix records; Get-HotFix may not list every .NET update.' 'Review'
    }
    Invoke-Check LogInventory {
        $files = @(Get-Logs)
        New-Outcome @($files | Select-Object FullName, Length, LastWriteTime) `
            'Verify retention and each site log location. Empty files and gaps do not establish absence of compromise.' 'Review'
    }
    Invoke-Check Indicators {
        $a = Get-Analysis
        $state = 'Completed'; if ($a.IndicatorCount -gt 0) { $state = 'Review' }
        New-Outcome $a.Indicators 'String matches are heuristic leads; no matches do not rule out compromise.' $state $a.IndicatorCount
    }
    Invoke-Check ResponseLines {
        $a = Get-Analysis
        $state = 'Completed'; if ($a.ResponseCount -gt 0) { $state = 'Review' }
        New-Outcome $a.Responses 'Raw 500/401/403 matches can occur in non-status fields. Correlate with W3C status analysis.' $state $a.ResponseCount
    }
    Invoke-Check StatusSummary {
        $a = Get-Analysis
        $state = 'Completed'
        if ($a.ParseIssues -gt 0 -or $a.StatusSummary.Count -eq 0) { $state = 'Warning' }
        New-Outcome $a.StatusSummary "Status counts across all selected log files. $($a.ParseNote)" $state
    }
    Invoke-Check Status500 {
        $a = Get-Analysis
        $state = 'Completed'
        if ($a.Error500Count -gt 0) { $state = 'Review' }
        if ($a.ParseIssues -gt 0 -or $a.StatusSummary.Count -eq 0) { $state = 'Warning' }
        New-Outcome $a.Errors500 "HTTP 500 requests are not by themselves proof of exploitation. $($a.ParseNote)" $state $a.Error500Count
    }
    Invoke-Check Status500Groups {
        $a = Get-Analysis
        $state = 'Completed'
        if ($a.Error500Count -gt 0) { $state = 'Review' }
        if ($a.ParseIssues -gt 0 -or $a.StatusSummary.Count -eq 0) { $state = 'Warning' }
        New-Outcome $a.Groups500 "Grouped by method, URI stem and Win32 status. $($a.ParseNote)" $state
    }
    Invoke-Check WebFiles {
        Get-IISInventory 'Sites'
        Get-IISInventory 'VirtualDirectories'
        Get-IISInventory 'Applications'
        $roots = @($cache.Sites | ForEach-Object { $_.PhysicalPath }) +
            @($cache.VirtualDirectories | ForEach-Object { $_.PhysicalPath }) +
            @($cache.Applications | ForEach-Object { $_.PhysicalPath })
        if (Test-Path -LiteralPath 'C:\inetpub' -PathType Container) { $roots += 'C:\inetpub' }
        if ($roots.Count -eq 0) { throw 'No IIS physical roots found.' }
        Get-WebFiles $roots
    }
    Invoke-Check Websites {
        Get-IISInventory 'Sites'
        $state = 'Completed'; if ($cache.Sites.Count -eq 0) { $state = 'Warning' }
        New-Outcome $cache.Sites 'Review site paths; custom IIS log locations must be entered in the log path field.' $state
    }
    Invoke-Check VirtualDirectories {
        Get-IISInventory 'VirtualDirectories'
        New-Outcome $cache.VirtualDirectories 'Virtual directory inventory; associated application roots are also scanned for modified web files.'
    }
    Invoke-Check AdditionalFiles {
        $defaults = @('C:\Program Files\Update Services\WebServices',
            'C:\Program Files\Update Services\SelfUpdate', 'E:\WSUS\WsusContent')
        $available = @($defaults | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
        $missing = @($defaults | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Container) })
        $paths = $available + @($Options.AdditionalPaths)
        if ($paths.Count -eq 0) {
            New-Outcome @() 'No default WSUS directories present and no additional paths supplied. Check custom SCCM/WSUS content locations.' 'Warning'
        }
        else {
            $outcome = Get-WebFiles $paths
            if ($missing.Count -gt 0) {
                $outcome.Summary += " Default paths not present (often normal on DPs): $($missing -join '; ')."
                if ($outcome.Status -eq 'Completed') { $outcome.Status = 'Warning' }
            }
            $outcome
        }
    }
    Invoke-Check RecentProcesses {
        $p = Get-ProcessAnalysis
        $state = 'Completed'; if ($p.Count -eq 0) { $state = 'Warning' }
        New-Outcome $p.Recent 'Latest 10 event 4688 records in the selected window. No records may mean auditing is disabled or evidence has expired.' $state
    }
    Invoke-Check IISProcesses {
        $p = Get-ProcessAnalysis
        $state = 'Completed'; if ($p.IISCount -gt 0) { $state = 'Review' }
        if ($p.Count -eq 0 -or $p.MissingParent -gt 0 -or $p.MissingCommand -gt 0) { $state = 'Warning' }
        New-Outcome $p.IIS "IIS child processes require investigation. Missing parent fields=$($p.MissingParent); missing IIS command lines=$($p.MissingCommand). No matches do not rule out compromise." $state $p.IISCount
    }
    Invoke-Check Retention {
        $rows = @(Get-NemesIISProcessEvents -Oldest -MaxEvents 1 | Select-Object TimeCreated, Id)
        $state = 'Completed'
        if ($rows.Count -eq 0 -or $rows[0].TimeCreated -gt $Options.EventSince) { $state = 'Warning' }
        New-Outcome $rows 'Oldest retained 4688 event; a later date indicates incomplete evidence for the requested window, not necessarily continuous auditing.' $state
    }
    Invoke-Check PostPatchProcesses {
        $p = Get-ProcessAnalysis
        $state = 'Completed'; if ($p.PostCount -gt 0) { $state = 'Review' }
        if ($p.Count -eq 0 -or $p.MissingParent -gt 0 -or $p.MissingCommand -gt 0) { $state = 'Warning' }
        New-Outcome $p.Post "IIS child processes since $($Options.FollowUpSince.ToString('yyyy-MM-dd')); this date does not confirm when patching completed. Missing parent fields=$($p.MissingParent); missing IIS command lines=$($p.MissingCommand)." $state $p.PostCount
    }
}
