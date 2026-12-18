# NemesIIS verification checks
# Author: Niall Brady
# Version: 1.7
# Released: 2026-12-18

Set-StrictMode -Version 2.0

$script:NemesIISVersion = '1.7'
$script:NemesIISIncidentGuidance = 'If you suspect a breach, coordinate containment with your incident response team and check whether ASP.NET machine keys or other secrets may have been exposed. Patching does not remove existing malware or persistence, or make previously stolen keys safe. Work with application owners to replace affected keys and secrets, considering application dependencies. Key changes can invalidate authentication cookies or disrupt applications; web-farm nodes may need coordinated keys. Microsoft instructions are general guidance, not Configuration Manager-specific recovery steps; confirm the supported approach before making changes.'
$script:NemesIISMachineKeyUrl = 'https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/#step-3-if-compromised-replace-exposed-machine-keys'
$script:NemesIISCMGGuidanceUrl = 'https://learn.microsoft.com/en-us/troubleshoot/mem/configmgr/cloud-services/cve-remediation-site-systems-cmg'
$script:NemesIISWizUrl = 'https://www.wiz.io/blog/nemesiis-aftermath-agentless-post-exploitation'

$script:NemesIISCheckNames = [ordered]@{
    PatchAssessment = 'CVE security update assessment'
    IISPatchAssessment = 'Separate IIS CVE update assessment'
    CMGInventory = 'Cloud management gateway inventory'
    Updates = 'Updates installed since patch release'
    Packages = '.NET and rollup package inventory'
    RecentUpdates = 'Last 15 installed updates'
    LogInventory = 'IIS log inventory'
    Indicators = 'Suspicious strings in IIS logs'
    NemesIISAttackRequests = 'Likely NemesIIS attack requests'
    NemesIISRequestShapes = 'NemesIIS quote / separator leads'
    IISRequestShapes = 'IIS CVE request-shape leads'
    ResponseLines = 'HTTP 500 / 401 / 403 log lines'
    StatusSummary = 'W3C HTTP status summary'
    Status500 = 'HTTP 500 request details'
    Status500Groups = 'HTTP 500 grouped requests'
    WebFiles = 'Recently modified IIS web files'
    AspNetArtifacts = 'ASP.NET compilation artifact leads'
    Websites = 'IIS websites'
    VirtualDirectories = 'IIS virtual directories'
    AdditionalFiles = 'Recently modified WSUS / additional web files'
    RecentProcesses = 'Last 10 process creation events'
    IISProcesses = 'Processes spawned by IIS'
    LoaderProcesses = 'IIS downloader and loader process leads'
    Retention = 'Oldest retained process creation event'
    PostPatchProcesses = 'Processes spawned by IIS since follow-up date'
    WormTasks = 'Known worm scheduled task names'
    TaskCreationEvents = 'Scheduled task creation events (4698 / 106)'
    DefenderExclusions = 'Microsoft Defender exclusions inventory'
    DefenderExclusionEvents = 'Defender exclusion change events (5007)'
}

function Get-NemesIISCMGInventory {
    $locations = @(Get-CimInstance -Namespace 'root\sms' -ClassName SMS_ProviderLocation -ErrorAction Stop |
        Where-Object { $_.ProviderForLocalSite })
    if ($locations.Count -ne 1) {
        throw "Expected one local site provider location; found $($locations.Count). Run this check on a Configuration Manager site server."
    }
    $siteCode = [string]$locations[0].SiteCode
    $provider = [string]$locations[0].Machine
    if ($siteCode -notmatch '^[A-Za-z0-9]{3}$' -or [string]::IsNullOrWhiteSpace($provider)) {
        throw 'The local SMS provider location has an invalid site code or missing provider server.'
    }
    if (-not (Get-Module -Name ConfigurationManager)) {
        $modulePath = ''
        if ($env:SMS_ADMIN_UI_PATH) {
            $candidate = Join-Path $env:SMS_ADMIN_UI_PATH '..\ConfigurationManager.psd1'
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $modulePath = $candidate }
        }
        if (-not $modulePath) { $modulePath = 'ConfigurationManager' }
        Import-Module $modulePath -ErrorAction Stop
    }
    $originalLocation = Get-Location
    $created = $false
    try {
        $drive = Get-PSDrive -Name $siteCode -ErrorAction SilentlyContinue
        if ($null -eq $drive) {
            $drive = New-PSDrive -Name $siteCode -PSProvider CMSite -Root $provider -Scope Local -ErrorAction Stop
            $created = $true
        }
        if ($drive.Provider.Name -ne 'CMSite') { throw "The $siteCode drive exists but is not a Configuration Manager site drive." }
        Set-Location -LiteralPath ($siteCode + ':') -ErrorAction Stop
        $items = @(Get-CMCloudManagementGateway -ErrorAction Stop)
        $rows = @(foreach ($item in $items) {
            $values = @{}
            foreach ($name in @('Name', 'Fqdn', 'ServiceCName', 'AzureServiceID')) {
                $property = $item.PSObject.Properties[$name]
                $values[$name] = if ($null -ne $property) { [string]$property.Value } else { '' }
            }
            [pscustomobject]@{
                SiteCode = $siteCode; Provider = [string]$drive.Root; Name = $values.Name
                Fqdn = $values.Fqdn; ServiceCName = $values.ServiceCName; AzureServiceID = $values.AzureServiceID
            }
        })
        [pscustomobject]@{ SiteCode = $siteCode; Provider = [string]$drive.Root; Gateways = $rows }
    }
    finally {
        Set-Location -LiteralPath $originalLocation.Path -ErrorAction Stop
        if ($created) { Remove-PSDrive -Name $siteCode -Scope Local -ErrorAction Stop }
    }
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
    param([scriptblock]$UpdateScan = { Get-NemesIISWindowsUpdateScan })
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
        $scan = & $UpdateScan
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

function Get-NemesIISIISPatchAssessment {
    param([scriptblock]$UpdateScan = { Get-NemesIISWindowsUpdateScan })
    $knownKbs = @('5143581', '5143582', '5143584', '5143580', '5143588')
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $installed = @(); $offers = @(); $errors = New-Object 'System.Collections.Generic.List[string]'
    try {
        $installed = @(Get-HotFix -ErrorAction Stop | Where-Object {
            $knownKbs -contains ([string]$_.HotFixID -replace '^KB', '')
        })
        foreach ($fix in $installed) {
            $date = ''
            if ($null -ne $fix.InstalledOn) { $date = ([datetime]$fix.InstalledOn).ToString('yyyy-MM-dd') }
            $rows.Add([pscustomobject]@{ Source = 'Get-HotFix'; Finding = 'Known IIS update record'
                Identifier = [string]$fix.HotFixID; Value = $date; Notes = 'Installation record alone does not establish protection or restart completion.' })
        }
    }
    catch { $errors.Add("Hotfix inventory failed: $($_.Exception.Message)") }
    try {
        $scan = & $UpdateScan
        $offers = @(foreach ($update in $scan.Updates) {
            $ids = @($update.KbIds | Where-Object { $knownKbs -contains ([string]$_ -replace '^KB', '') })
            if ($ids.Count -gt 0) {
                [pscustomobject]@{ Source = $scan.Source; Finding = 'Applicable IIS update offered as not installed'
                    Identifier = (($ids | ForEach-Object { 'KB' + ($_ -replace '^KB', '') }) -join ', ')
                    Value = [string]$update.Title; Notes = "Hidden=$($update.Hidden); Update ID=$($update.UpdateId)." }
            }
        })
        foreach ($offer in $offers) { $rows.Add($offer) }
        $rows.Add([pscustomobject]@{ Source = $scan.Source; Finding = 'Search completed'; Identifier = ''
            Value = [string]$offers.Count; Notes = 'Only listed December 10 IIS update KBs are matched; no match does not establish protection.' })
    }
    catch { $errors.Add("Windows Update search failed: $($_.Exception.Message)") }
    $summary = 'CVE-2026-105519 is separate from the .NET CVE and requires its own applicable IIS update. '
    $status = 'Warning'
    if ($offers.Count -gt 0) {
        $status = 'Action required'
        $summary += "ACTION REQUIRED: Applicable IIS update offered as not installed: $((@($offers | ForEach-Object Identifier) | Select-Object -Unique) -join '; '). "
    }
    elseif ($errors.Count -gt 0 -or $installed.Count -eq 0) {
        $status = 'Action required'
        $summary += 'ACTION REQUIRED: IIS update status UNKNOWN; verify deployment immediately. No known hotfix record is not proof of an unpatched server; superseding updates may not be listed. '
    }
    else { $summary += 'A known IIS update record was found; applicability, supersedence and protection remain UNKNOWN. ' }
    if ($errors.Count -gt 0) { $summary += ($errors -join ' ') + ' ' }
    $summary += 'IIS update restart status is UNKNOWN; verify it separately. Microsoft normally requires a full server restart, with package-specific guidance for hotpatch.'
    [pscustomobject]@{ Status = $status; Summary = $summary; Details = $rows.ToArray() }
}

function Get-NemesIISSccmWebCandidates {
    param([string]$Path, [string[]]$IISRoots, [string[]]$DriveRoots)
    $pattern = '^(?<root>[a-zA-Z]:\\(?:[^\\]+\\)*SMS_CCM)(?<tail>\\.*)?$'
    $match = [regex]::Match($Path, $pattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (-not $match.Success -or $match.Groups['tail'].Value -match '(^|\\)\.\.(\\|$)') { return }
    $tail = $match.Groups['tail'].Value
    $roots = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($iisRoot in $IISRoots) {
        $other = [regex]::Match([string]$iisRoot, $pattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($other.Success) { [void]$roots.Add($other.Groups['root'].Value) }
    }
    foreach ($drive in $DriveRoots) {
        if ($drive -match '^[a-zA-Z]:\\$') {
            [void]$roots.Add("${drive}SMS_CCM")
            [void]$roots.Add("${drive}Program Files\SMS_CCM")
        }
    }
    foreach ($root in $roots) {
        $candidate = $root + $tail
        if ($candidate -ine $Path) { $candidate }
    }
}

function Get-NemesIISFixedDriveRoots {
    [IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [IO.DriveType]::Fixed } |
        ForEach-Object { $_.RootDirectory.FullName }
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
        $investigationLead = $Result.CheckId -in @('Indicators', 'NemesIISAttackRequests', 'NemesIISRequestShapes', 'WebFiles', 'AspNetArtifacts', 'AdditionalFiles',
            'IISProcesses', 'LoaderProcesses', 'PostPatchProcesses', 'WormTasks') -and $Result.Total -gt 0 -and $Result.Status -ne 'Error'
        $preview = "Selected target: $Target`r`n"
        if ($Result.Server) { $preview += "Reported computer: $($Result.Server)`r`n" }
        $preview += "$($Result.Check) | $($Result.Status)`r`n$($Result.Summary)`r`n" +
            "Total: $($Result.Total) | Evidence truncated: $($Result.Truncated)`r`n`r`n"
        if ($investigationLead) {
            $preview += "Investigation lead, not proof of compromise.`r`n$script:NemesIISIncidentGuidance`r`n" +
                "Microsoft machine-key recovery guidance: $script:NemesIISMachineKeyUrl`r`n`r`n"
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

function Get-NemesIISAttackAlert {
    param([object[]]$Results)

    $attacks = @($Results | Where-Object {
        $_.PSObject.Properties['CheckId'] -and $_.CheckId -eq 'NemesIISAttackRequests' -and
            $_.Status -eq 'Action required' -and $_.Total -gt 0
    })
    if ($attacks.Count -eq 0) { return }
    $targets = @($attacks | ForEach-Object { [string]$_.Target } | Select-Object -Unique)
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($target in @($targets | Select-Object -First 5)) {
        $lines.Add("Target: $target")
        $paths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($attack in @($attacks | Where-Object { $_.Target -eq $target })) {
            if ($null -eq $attack.PSObject.Properties['Details']) { continue }
            foreach ($detail in @($attack.Details | Select-Object -First 50)) {
                if ($null -ne $detail.PSObject.Properties['Path'] -and
                        -not [string]::IsNullOrWhiteSpace([string]$detail.Path) -and $paths.Add([string]$detail.Path)) {
                    $lines.Add("  Log: $($detail.Path)")
                    if ($paths.Count -ge 2) { break }
                }
            }
            if ($paths.Count -ge 2) { break }
        }
        if ($paths.Count -eq 0) { $lines.Add('  Log path unavailable in retained evidence.') }
    }
    if ($targets.Count -gt 5) { $lines.Add('Additional targets are listed in the results.') }
    "Likely NemesIIS exploitation attempts found on $($targets.Count) target(s).`r`n`r`n" +
        (($lines.ToArray()) -join "`r`n") + "`r`n`r`n" +
        "Showing up to two log paths from the first 50 retained evidence rows per target; other logs may be omitted. " +
        "Select the attack result or export JSON for retained paths and line numbers.`r`n`r`n" +
        "Investigate the red 'Likely NemesIIS attack requests' results and preserve the original logs. " +
        "Coordinate with your incident response team, verify patch and restart status, and correlate with host activity.`r`n`r`n" +
        'These requests may include authorized testing and do not prove code execution or compromise. No matches do not rule out compromise.'
}

function Add-NemesIISEvidence {
    param(
        [System.Collections.Generic.List[object]]$List,
        [object]$Item,
        [int]$Limit
    )
    if ($List.Count -lt $Limit) { $List.Add($Item) }
}

function Get-NemesIISDefaultAspNetRoots {
    if ([string]::IsNullOrWhiteSpace($env:SystemRoot)) { throw 'SystemRoot is unavailable on the target.' }
    foreach ($framework in @('Framework', 'Framework64')) {
        foreach ($version in @('v2.0.50727', 'v4.0.30319')) {
            Join-Path (Join-Path (Join-Path (Join-Path $env:SystemRoot 'Microsoft.NET') $framework) $version) 'Temporary ASP.NET Files'
        }
    }
}

function Read-NemesIISAspNetArtifacts {
    param([string[]]$DefaultRoots, [string[]]$AdditionalRoots, [int]$Limit)
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $issues = New-Object 'System.Collections.Generic.List[string]'
    $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $scanned = 0; $missingDefaults = 0; $files = 0; $skipped = 0; $total = 0
    foreach ($root in @($DefaultRoots) + @($AdditionalRoots)) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        try {
            $path = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($root))
            if (-not (Test-Path -LiteralPath $path -PathType Container -ErrorAction Stop)) {
                if ($AdditionalRoots -contains $root) { $issues.Add("Additional ASP.NET root unavailable: $path") }
                else { $missingDefaults++ }
                continue
            }
            $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $issues.Add("ASP.NET root is a reparse point and was not followed: $path")
                continue
            }
            $pending.Push($item.FullName)
            $scanned++
        }
        catch { $issues.Add("Cannot inspect ASP.NET root $root : $($_.Exception.Message)") }
    }
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        if (-not $visited.Add($directory)) { continue }
        try {
            $entries = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)
        }
        catch { $issues.Add("Cannot enumerate ASP.NET directory $directory : $($_.Exception.Message)"); continue }
        foreach ($entry in $entries) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $issues.Add("Reparse point not followed: $($entry.FullName)")
                continue
            }
            if ($entry.PSIsContainer) { $pending.Push($entry.FullName); continue }
            $isRecord = $entry.Name -like '*.compiled'
            $isAssembly = $entry.Name -like 'App_Web_*.dll'
            if (-not $isRecord -and -not $isAssembly) { continue }
            $maxBytes = if ($isRecord) { 64KB } else { 20MB }
            try {
                $stream = [IO.File]::Open($entry.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read,
                    ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                try {
                    $length = $stream.Length
                    if ($length -ge $maxBytes) {
                        $skipped++; $issues.Add("Artifact exceeds size limit ($maxBytes bytes): $($entry.FullName)")
                        continue
                    }
                    $reader = New-Object IO.BinaryReader($stream)
                    $bytes = $reader.ReadBytes([int]$length + 1)
                    if ($bytes.Length -ne $length -or $stream.Length -ne $length) {
                        $skipped++; $issues.Add("Artifact changed while being read: $($entry.FullName)")
                        continue
                    }
                }
                finally { $stream.Dispose() }
                $files++
                $signature = ''
                if ($isRecord) {
                    $memory = New-Object IO.MemoryStream(,$bytes)
                    $utf8 = New-Object Text.UTF8Encoding($false, $true)
                    $textReader = New-Object IO.StreamReader($memory, $utf8, $true)
                    try { $text = $textReader.ReadToEnd() }
                    finally { $textReader.Dispose() }
                    if ($text.Contains('<preserve resultType=') -and $text.Contains(' virtualPath="')) {
                        if ($text -cmatch '(?:[\u201c\u201d\uff02]|&quot;),[0-9]{1,4}\)[\u2028\u2029]') {
                            $signature = 'Suspicious compiler-directive breakout in build record'
                        }
                        elseif ($text -cmatch '[\u2028\u2029]Shared Sub New' -and $text -cmatch '[\u2028\u2029]End Sub') {
                            $signature = 'Suspicious constructor markers in build record'
                        }
                    }
                }
                elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0x4d -and $bytes[1] -eq 0x5a) {
                    foreach ($offset in @(0, 1)) {
                        if ($bytes.Length -le $offset) { continue }
                        $text = [Text.Encoding]::Unicode.GetString($bytes, $offset, $bytes.Length - $offset)
                        if ($text -cmatch '(?s)[\u0022\u201c\u201d\uff02],.{1,4}\)[\u2028\u2029]') {
                            $signature = 'Suspicious compiler-directive breakout in assembly'; break
                        }
                        if ($text -cmatch '[\u2028\u2029]Shared Sub New' -and $text -cmatch '[\u2028\u2029]End Sub') {
                            $signature = 'Suspicious constructor markers in assembly'; break
                        }
                    }
                }
                if ($signature) {
                    $total++
                    Add-NemesIISEvidence $rows ([pscustomobject]@{
                        Path = $entry.FullName; Artifact = if ($isRecord) { 'Build record' } else { 'Compiled assembly' }
                        Signature = $signature; SizeBytes = [long]$length; LastWriteTimeUtc = $entry.LastWriteTimeUtc
                    }) $Limit
                }
            }
            catch { $skipped++; $issues.Add("Cannot inspect ASP.NET artifact $($entry.FullName) : $($_.Exception.Message)") }
        }
    }
    [pscustomobject]@{
        Details = $rows.ToArray(); Total = $total; Roots = $scanned; MissingDefaults = $missingDefaults
        Files = $files; Skipped = $skipped; Issues = $issues.ToArray()
    }
}

function Read-NemesIISLogs {
    param([object[]]$Files, [int]$Limit = 500)

    $indicators = New-Object 'System.Collections.Generic.List[object]'
    $attackRequests = New-Object 'System.Collections.Generic.List[object]'
    $nemesIISRequests = New-Object 'System.Collections.Generic.List[object]'
    $requestShapes = New-Object 'System.Collections.Generic.List[object]'
    $responses = New-Object 'System.Collections.Generic.List[object]'
    $errors500 = New-Object 'System.Collections.Generic.List[object]'
    $statusCounts = @{}
    $groups500 = @{}
    $indicatorCount = 0
    $attackRequestCount = 0
    $nemesIISRequestCount = 0
    $nemesIISRequestSkipped = 0
    $requestShapeCount = 0
    $requestShapeMissingFields = 0
    $requestShapeRows = 0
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
                    $values = $line.Trim() -split '[ \t]+'
                    if ($values.Count -ne $fields.Count) {
                        $malformed++
                    }
                    else {
                        $record = [ordered]@{}
                        for ($i = 0; $i -lt $fields.Count; $i++) { $record[$fields[$i]] = $values[$i] }
                        $requestShapeRows++
                        if (-not $record.Contains('cs-uri-stem') -or -not $record.Contains('cs-uri-query')) {
                            $requestShapeMissingFields++
                        }
                        $uri = [string]$record['cs-uri-stem'] + '?' + [string]$record['cs-uri-query']
                        if ($uri.Length -gt 32768) {
                            $nemesIISRequestSkipped++
                        }
                        else {
                            $decodedUri = [uri]::UnescapeDataString($uri)
                            $decodedUri = [uri]::UnescapeDataString($decodedUri)
                            $constructor = $decodedUri -match '(?<![a-z0-9_])shared[+\s]+sub[+\s]+new(?![a-z0-9_])' -and
                                $decodedUri -match '(?<![a-z0-9_])end[+\s]+sub(?![a-z0-9_])'
                            $directive = $decodedUri -match '#[+\s]*(if|const|externalsource)\b'
                            $stockPath = $decodedUri -match 'winsxs' -and $decodedUri -match 'aspnet_webadmin'
                            if ($constructor -and ($directive -or $stockPath)) {
                                $attackRequestCount++
                                $reason = if ($directive) { 'VB constructor and compiler directive in URI' } else { 'VB constructor and ASP.NET stock-page path in URI' }
                                Add-NemesIISEvidence $attackRequests ([pscustomobject]@{
                                    Path = $file.FullName; LineNumber = $lineNumber; Indicator = $reason; Line = $line
                                }) $Limit
                            }
                            if ($decodedUri -match '["\u201c\u201d\uff02]' -and $decodedUri -match '[\u2028\u2029]') {
                                $nemesIISRequestCount++
                                Add-NemesIISEvidence $nemesIISRequests $evidence $Limit
                            }
                        }
                        if ($uri -match '\(x\(|/\.\.\?|\\\.\.\\\.\.|%2e%2e|webresource\.axd') {
                            $requestShapeCount++
                            Add-NemesIISEvidence $requestShapes $evidence $Limit
                        }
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
        AttackRequests = $attackRequests.ToArray(); AttackRequestCount = $attackRequestCount
        NemesIISRequests = $nemesIISRequests.ToArray(); NemesIISRequestCount = $nemesIISRequestCount
        NemesIISRequestSkipped = $nemesIISRequestSkipped
        RequestShapes = $requestShapes.ToArray(); RequestShapeCount = $requestShapeCount
        RequestShapeMissingFields = $requestShapeMissingFields; RequestShapeRows = $requestShapeRows
        Responses = $responses.ToArray(); ResponseCount = $responseCount
        Errors500 = $errors500.ToArray(); Error500Count = $error500Count
        StatusSummary = @($statusCounts.GetEnumerator() | Sort-Object Value -Descending |
            ForEach-Object { [pscustomobject]@{ Count = $_.Value; Status = $_.Key } })
        Groups500 = @($groups500.Values | Sort-Object Count -Descending)
        ParseIssues = $malformed + $missingStatus + $unparsed
        ParseNote = "Rows omitted from status analysis: malformed=$malformed; missing sc-status=$missingStatus; no #Fields header=$unparsed."
    }
}

function Get-NemesIISEventFields {
    param([object]$Event, [string]$Kind)
    [xml]$xml = $Event.ToXml()
    $data = @{}
    $nodes = $xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")
    if ($nodes.Count -eq 0) {
        $nodes = $xml.SelectNodes("/*[local-name()='Event']/*[local-name()='UserData']/*/*")
        foreach ($item in $nodes) { $data[$item.LocalName] = $item.InnerText }
        if ($nodes.Count -eq 0) { throw "A $Kind event contains no named data fields." }
        return $data
    }
    foreach ($item in $nodes) {
        $name = $item.GetAttribute('Name')
        if (-not $name) { throw "A $Kind event contains a Data element without a Name attribute." }
        $data[$name] = $item.InnerText
    }
    $data
}

function ConvertFrom-NemesIISEvent {
    param([object]$Event)
    $data = Get-NemesIISEventFields -Event $Event -Kind 'process'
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

function Get-NemesIISWindowsEvents {
    param([string]$LogName, [int]$Id, [datetime]$StartTime)
    try { Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Id; StartTime = $StartTime } -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
}

function Get-NemesIISTaskDefinition {
    param([string]$Content)
    if ([string]::IsNullOrWhiteSpace($Content)) { throw 'Task definition is missing.' }
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $reader = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($Content)), $settings)
    try {
        $task = New-Object System.Xml.XmlDocument
        $task.XmlResolver = $null
        $task.Load($reader)
        if ($task.DocumentElement.LocalName -ne 'Task') { throw 'Task definition has no Task root.' }
        $principals = @($task.SelectNodes("/*[local-name()='Task']/*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='UserId' or local-name()='GroupId']") |
            ForEach-Object { $_.InnerText.Trim() } | Where-Object { $_ })
        $actions = @($task.SelectNodes("/*[local-name()='Task']/*[local-name()='Actions']/*[local-name()='Exec']") | ForEach-Object {
            $command = $_.SelectSingleNode("*[local-name()='Command']")
            $arguments = $_.SelectSingleNode("*[local-name()='Arguments']")
            $text = ''
            if ($null -ne $command) { $text = $command.InnerText }
            if ($null -ne $arguments) { $text += ' ' + $arguments.InnerText }
            $text.Trim()
        })
        [pscustomobject]@{ Principals = $principals; Actions = ($actions -join ' | ') }
    }
    finally { $reader.Dispose() }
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
    function Get-SharedUpdateScan {
        if (-not $cache.ContainsKey('UpdateScan')) {
            try { $cache.UpdateScan = @{ Result = (Get-NemesIISWindowsUpdateScan); Error = $null } }
            catch { $cache.UpdateScan = @{ Result = $null; Error = $_.Exception.Message } }
        }
        if ($cache.UpdateScan.Error) { throw $cache.UpdateScan.Error }
        $cache.UpdateScan.Result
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
        $issues = New-Object 'System.Collections.Generic.List[string]'
        $scanPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $count = 0; $scanned = 0
        $expandedPaths = @($Paths | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Sort-Object -Unique)
        foreach ($expanded in $expandedPaths) {
            $available = $false
            try {
                $available = Test-Path -LiteralPath $expanded -PathType Container -ErrorAction Stop
            }
            catch { $issues.Add("Could not inspect web directory $expanded : $($_.Exception.Message)") }
            if ($available) {
                [void]$scanPaths.Add($expanded)
                continue
            }
            $issues.Add("Configured web directory unavailable: $expanded")
            if ($expanded -match '(?i)^[a-z]:\\(?:[^\\]+\\)*SMS_CCM(?:\\|$)') {
                try {
                    $driveRoots = @(Get-NemesIISFixedDriveRoots)
                    foreach ($candidate in @(Get-NemesIISSccmWebCandidates -Path $expanded -IISRoots $expandedPaths -DriveRoots $driveRoots)) {
                        try {
                            if (Test-Path -LiteralPath $candidate -PathType Container -ErrorAction Stop) {
                                [void]$scanPaths.Add($candidate)
                                $issues.Add("Alternative candidate selected, not verified as the IIS mapping: $candidate")
                            }
                        }
                        catch { $issues.Add("Could not inspect alternative $candidate : $($_.Exception.Message)") }
                    }
                }
                catch { $issues.Add("Could not discover alternatives for $expanded : $($_.Exception.Message)") }
            }
        }
        foreach ($path in @($scanPaths | Sort-Object)) {
            try {
                Get-ChildItem -LiteralPath $path -Recurse -File -ErrorAction Stop |
                    Where-Object { $_.Extension -in '.aspx', '.ashx', '.asmx' -and $_.LastWriteTime -ge $Options.FileSince } |
                    ForEach-Object {
                        if ($seen.Add($_.FullName)) {
                            $count++
                            Add-NemesIISEvidence $rows ($_ | Select-Object FullName, CreationTime, LastWriteTime, Length) $limit
                        }
                    }
                $scanned++
            }
            catch { $issues.Add("Web directory scan incomplete for $path : $($_.Exception.Message)") }
        }
        $state = 'Completed'
        if ($count -gt 0) { $state = 'Review' }
        if ($issues.Count -gt 0 -or $scanned -eq 0) { $state = 'Warning' }
        $summary = "Modified web files are investigation leads, not confirmed web shells. Complete roots scanned=$scanned."
        if ($issues.Count -gt 0) { $summary += ' Coverage incomplete: ' + ($issues -join ' | ') }
        if ($scanned -eq 0) { $summary += ' No web root was completely scanned.' }
        New-Outcome -Rows @($rows.ToArray() | Sort-Object LastWriteTime -Descending) -Total $count -Status $state `
            -Summary $summary
    }
    function Get-ProcessAnalysis {
        if (-not $cache.ContainsKey('Processes')) {
            $iis = New-Object 'System.Collections.Generic.List[object]'
            $post = New-Object 'System.Collections.Generic.List[object]'
            $recent = New-Object 'System.Collections.Generic.List[object]'
            $loaders = New-Object 'System.Collections.Generic.List[object]'
            $count = 0; $iisCount = 0; $postCount = 0; $loaderCount = 0; $missingParent = 0; $missingCommand = 0
            Get-NemesIISProcessEvents -StartTime $Options.EventSince | ForEach-Object {
                $count++
                Add-NemesIISEvidence $recent ($_ | Select-Object TimeCreated, Id, Message) 10
                $row = ConvertFrom-NemesIISEvent $_
                if (-not $row.ParentProcess) { $missingParent++ }
                if ($row.ParentProcess -match '(?i)(^|[\\/])w3wp\.exe$') {
                    $iisCount++
                    if (-not $row.CommandLine) { $missingCommand++ }
                    Add-NemesIISEvidence $iis $row $limit
                    $directDownloader = $row.NewProcess -match '(?i)(^|[\\/])(powershell|pwsh|certutil)\.exe$'
                    $shellDownloader = $row.NewProcess -match '(?i)(^|[\\/])cmd\.exe$' -and
                        $row.CommandLine -match '(?i)\b(powershell|pwsh|certutil)(\.exe)?\b'
                    if ($directDownloader -or $shellDownloader) {
                        $loaderCount++
                        Add-NemesIISEvidence $loaders ([pscustomobject]@{
                            TimeCreated = $row.TimeCreated; Id = $row.Id; ParentProcess = $row.ParentProcess
                            NewProcess = $row.NewProcess; CommandLine = $row.CommandLine
                            DownloadHint = [bool]($row.CommandLine -match '(?i)https?://|downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|\b(iwr|irm|curl|wget)\b|webclient|start-bitstransfer|-urlcache')
                            LoaderNameHint = [bool]($row.CommandLine -match '(?i)\b(iis|iisadmin|dll|dllhost)\.exe\b')
                        }) $limit
                    }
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
                Loaders = $loaders.ToArray(); LoaderCount = $loaderCount
                MissingParent = $missingParent; MissingCommand = $missingCommand
            }
        }
        $cache.Processes
    }

    Invoke-Check PatchAssessment {
        $assessment = Get-NemesIISPatchAssessment -UpdateScan { Get-SharedUpdateScan }
        New-Outcome $assessment.Details $assessment.Summary $assessment.Status
    }
    Invoke-Check IISPatchAssessment {
        $assessment = Get-NemesIISIISPatchAssessment -UpdateScan { Get-SharedUpdateScan }
        New-Outcome $assessment.Details $assessment.Summary $assessment.Status
    }
    Invoke-Check CMGInventory {
        try {
            $inventory = Get-NemesIISCMGInventory
            $rows = @($inventory.Gateways)
            $summary = "Site $($inventory.SiteCode), provider $($inventory.Provider): $($rows.Count) CMG record(s) visible to this account. "
            if ($rows.Count -gt 0) {
                $summary += 'CMG instance patch, image, enhanced security and health status are UNKNOWN. Verify every VMSS instance in CloudMgr.log or Azure. Microsoft warns to enable CMG enhanced security before Start OS Upgrade; the upgrade restarts instances and has no automatic rollback. Check prerequisites and plan a maintenance window: ' + $script:NemesIISCMGGuidanceUrl
                $state = 'Review'
                if (@($rows | Where-Object { -not $_.Name -and -not $_.Fqdn -and -not $_.ServiceCName -and -not $_.AzureServiceID }).Count -gt 0) {
                    $state = 'Warning'
                    $summary += ' One or more CMG records have no readable identity.'
                }
            }
            else {
                $summary += 'No CMG was returned for this site and account; RBAC and site scope may limit visibility. Confirm in the Configuration Manager console and check other sites.'
                $state = 'Warning'
            }
            New-Outcome $rows $summary $state
        }
        catch {
            New-Outcome @() ("CMG presence UNKNOWN: $($_.Exception.Message) Run locally on a site server with the Configuration Manager console/module, SMS Provider access and appropriate Configuration Manager permissions. Remote collection may require provider access beyond the first hop. Guidance: " + $script:NemesIISCMGGuidanceUrl) 'Warning'
        }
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
    Invoke-Check NemesIISAttackRequests {
        $a = Get-Analysis
        $state = 'Completed'
        if ($a.ParseIssues -gt 0 -or $a.RequestShapeMissingFields -gt 0 -or $a.RequestShapeRows -eq 0 -or $a.NemesIISRequestSkipped -gt 0) { $state = 'Warning' }
        if ($a.AttackRequestCount -gt 0) { $state = 'Action required' }
        $summary = if ($a.AttackRequestCount -gt 0) { 'Likely NemesIIS exploitation attempts found. Investigate promptly and preserve logs; authorized tests can match. ' } else { 'No matching likely NemesIIS attack requests found in analyzed rows. ' }
        $summary += "This check looks for VB constructor syntax plus compiler directives or the ASP.NET stock-page path in request URI fields. Requests alone do not prove execution or compromise. No matches do not rule out compromise. Parsed rows=$($a.RequestShapeRows); missing URI fields=$($a.RequestShapeMissingFields); URI rows skipped over 32768 characters=$($a.NemesIISRequestSkipped). $($a.ParseNote)"
        New-Outcome $a.AttackRequests $summary $state $a.AttackRequestCount
    }
    Invoke-Check NemesIISRequestShapes {
        $a = Get-Analysis
        $state = 'Completed'; if ($a.NemesIISRequestCount -gt 0) { $state = 'Review' }
        if ($a.ParseIssues -gt 0 -or $a.RequestShapeMissingFields -gt 0 -or $a.RequestShapeRows -eq 0 -or $a.NemesIISRequestSkipped -gt 0) { $state = 'Warning' }
        New-Outcome $a.NemesIISRequests "CVE-2026-142748 filename-breakout characters are investigation leads, not proof of execution. Correlate with compiler and worker activity; no match does not rule out compromise. Parsed rows=$($a.RequestShapeRows); missing URI fields=$($a.RequestShapeMissingFields); URI rows skipped over 32768 characters=$($a.NemesIISRequestSkipped). $($a.ParseNote)" $state $a.NemesIISRequestCount
    }
    Invoke-Check IISRequestShapes {
        $a = Get-Analysis
        $state = 'Completed'; if ($a.RequestShapeCount -gt 0) { $state = 'Review' }
        if ($a.ParseIssues -gt 0 -or $a.RequestShapeMissingFields -gt 0 -or $a.RequestShapeRows -eq 0) { $state = 'Warning' }
        New-Outcome $a.RequestShapes "CVE-2026-105519 request shapes are heuristics, not proof; WebResource.axd is often legitimate. Parsed rows=$($a.RequestShapeRows); missing URI fields=$($a.RequestShapeMissingFields). $($a.ParseNote)" $state $a.RequestShapeCount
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
    Invoke-Check AspNetArtifacts {
        $extraRoots = @()
        if ($Options.ContainsKey('AspNetTempPaths')) { $extraRoots = @($Options.AspNetTempPaths) }
        $defaultRoots = @(); $defaultError = ''
        try { $defaultRoots = @(Get-NemesIISDefaultAspNetRoots) }
        catch { $defaultError = $_.Exception.Message }
        $scan = Read-NemesIISAspNetArtifacts -DefaultRoots $defaultRoots `
            -AdditionalRoots $extraRoots -Limit $limit
        $state = 'Completed'
        if ($scan.Total -gt 0) { $state = 'Review' }
        if ($scan.Roots -eq 0 -or $scan.Issues.Count -gt 0 -or $defaultError) { $state = 'Warning' }
        $summary = "ASP.NET roots available=$($scan.Roots); absent default roots=$($scan.MissingDefaults) (some may be normal); artifacts read=$($scan.Files); skipped=$($scan.Skipped). Matches are investigation leads, not proof of compromise. Evidence contains paths and indicators, not payload text. Cached files can be removed or relocated; custom compilation roots and other indicators may be missed. No match does not rule out compromise."
        if ($defaultError) { $summary += " Default roots unavailable: $defaultError." }
        if ($scan.Issues.Count -gt 0) {
            $summary += " Coverage issues=$($scan.Issues.Count); first 20: " + (@($scan.Issues | Select-Object -First 20) -join ' | ')
        }
        New-Outcome $scan.Details $summary $state $scan.Total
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
    Invoke-Check LoaderProcesses {
        $p = Get-ProcessAnalysis
        $state = 'Completed'; if ($p.LoaderCount -gt 0) { $state = 'Review' }
        if ($p.Count -eq 0 -or $p.MissingParent -gt 0 -or $p.MissingCommand -gt 0) { $state = 'Warning' }
        New-Outcome $p.Loaders "Direct w3wp.exe children using PowerShell/certutil, including visible cmd.exe wrappers. DownloadHint and LoaderNameHint are text matches, not proof of download or execution. Missing parent fields=$($p.MissingParent); missing IIS command lines=$($p.MissingCommand). Multi-hop and encoded commands may be missed; no matches do not rule out compromise." $state $p.LoaderCount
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
    Invoke-Check WormTasks {
        $tasks = @(Get-ScheduledTask -TaskPath '\*' -ErrorAction Stop | Where-Object {
            $_.TaskName -in @('WinDefUpd', 'WinDefUpdBoot')
        })
        $rows = @(foreach ($task in $tasks) {
            $actions = @($task.Actions | ForEach-Object {
                if ($_.PSObject.Properties['Execute']) {
                    $arguments = ''
                    if ($_.PSObject.Properties['Arguments']) { $arguments = [string]$_.Arguments }
                    "$($_.Execute) $arguments".Trim()
                }
                else { '[Non-executable task action; inspect its definition]' }
            })
            $userId = ''
            if ($null -ne $task.Principal -and $task.Principal.PSObject.Properties['UserId']) {
                $userId = [string]$task.Principal.UserId
            }
            [pscustomobject]@{
                TaskPath = [string]$task.TaskPath; TaskName = [string]$task.TaskName
                State = [string]$task.State; UserId = $userId; Actions = ($actions -join ' | ')
            }
        })
        $state = 'Completed'; if ($rows.Count -gt 0) { $state = 'Review' }
        New-Outcome $rows 'Microsoft observed these task names in worm activity. Names alone do not prove compromise; no match does not rule it out.' $state
    }
    Invoke-Check TaskCreationEvents {
        $rows = New-Object 'System.Collections.Generic.List[object]'
        $issues = New-Object 'System.Collections.Generic.List[string]'
        $total = 0; $securityCount = 0; $operationalCount = 0; $unknown = 0
        foreach ($source in @(
            @{ Log = 'Security'; Id = 4698 },
            @{ Log = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106 }
        )) {
            try {
                Get-NemesIISWindowsEvents -LogName $source.Log -Id $source.Id -StartTime $Options.EventSince | ForEach-Object {
                    if ($source.Id -eq 4698) { $securityCount++ } else { $operationalCount++ }
                    $taskName = ''; $runAs = ''; $actor = ''; $actions = ''; $note = ''
                    $include = $true
                    try {
                        $fields = Get-NemesIISEventFields -Event $_ -Kind 'scheduled task'
                        $taskName = [string]$fields['TaskName']
                        if (-not $taskName) { throw 'TaskName is missing.' }
                        if ($source.Id -eq 4698) {
                            $actor = ([string]$fields['SubjectDomainName'] + '\' + [string]$fields['SubjectUserName']).Trim('\')
                            $definition = Get-NemesIISTaskDefinition -Content ([string]$fields['TaskContent'])
                            $principals = @($definition.Principals)
                            $actions = $definition.Actions
                            if ($principals.Count -eq 0) { throw 'Task run-as principal is missing.' }
                            $runAs = $principals -join '; '
                            $include = @($principals | Where-Object { $_ -match '^(?i:S-1-5-18|SYSTEM|LocalSystem|NT AUTHORITY\\SYSTEM)$' }).Count -gt 0
                            if ($include) {
                                $note = 'Task definition names SYSTEM; review the action and context.'
                                if (-not $fields['SubjectUserName']) { $unknown++; $note += ' Creator account is missing.' }
                            }
                        }
                        else {
                            $actor = [string]$fields['UserContext']
                            $runAs = 'UNKNOWN'
                            $note = 'Event 106 records the registering account, not the task run-as account.'
                            if (-not $actor) { $unknown++; $note += ' Registering account is missing.' }
                        }
                    }
                    catch {
                        $unknown++
                        $runAs = 'UNKNOWN'
                        $note = "Incomplete event evidence: $($_.Exception.Message)"
                    }
                    if ($include) {
                        $total++
                        Add-NemesIISEvidence $rows ([pscustomobject]@{
                            TimeCreated = $_.TimeCreated; EventId = [int]$source.Id; TaskName = $taskName
                            RunAs = $runAs; RegisteredBy = $actor; Actions = $actions; Note = $note
                        }) $limit
                    }
                }
            }
            catch { $issues.Add("$($source.Log) event $($source.Id): $($_.Exception.Message)") }
        }
        $state = 'Completed'; if ($total -gt 0) { $state = 'Review' }
        if ($issues.Count -gt 0 -or $unknown -gt 0 -or $securityCount -eq 0 -or $operationalCount -eq 0) { $state = 'Warning' }
        $summary = "Security 4698 events read=$securityCount; TaskScheduler 106 events read=$operationalCount; incomplete records=$unknown. 4698 reports SYSTEM task definitions; all 106 registrations are shown because 106 does not identify the run-as account. Counts are events, not unique tasks. Legitimate tasks are common. Auditing, enabled logs and retention limit coverage; no matches do not rule out compromise."
        if ($issues.Count -gt 0) { $summary += ' Collection errors: ' + ($issues -join ' | ') }
        New-Outcome $rows.ToArray() $summary $state $total
    }
    Invoke-Check DefenderExclusions {
        $preference = Get-MpPreference -ErrorAction Stop
        if ($null -eq $preference) { throw 'Microsoft Defender preferences are unavailable.' }
        $rows = @(foreach ($name in @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension')) {
            if (-not $preference.PSObject.Properties[$name]) { throw "Microsoft Defender preference $name is unavailable." }
            foreach ($value in @($preference.$name | Where-Object { $_ })) {
                [pscustomobject]@{ Type = $name; Value = [string]$value }
            }
        })
        $state = 'Completed'; if ($rows.Count -gt 0) { $state = 'Review' }
        New-Outcome $rows 'Review exclusions with your security team, including ASP.NET temporary compilation paths. Many exclusions are legitimate; this does not determine approval, Defender active mode or compromise.' $state
    }
    Invoke-Check DefenderExclusionEvents {
        $rows = New-Object 'System.Collections.Generic.List[object]'
        $issues = New-Object 'System.Collections.Generic.List[string]'
        $total = 0; $seen = 0; $incomplete = 0
        try {
            Get-NemesIISWindowsEvents -LogName 'Microsoft-Windows-Windows Defender/Operational' -Id 5007 `
                -StartTime $Options.EventSince | ForEach-Object {
                $seen++
                $old = ''; $new = ''; $note = ''
                $include = $false
                try {
                    $fields = Get-NemesIISEventFields -Event $_ -Kind 'Defender configuration'
                    if (-not $fields.ContainsKey('Old Value') -or -not $fields.ContainsKey('New Value')) {
                        $incomplete++
                        $note = 'Old or new value field is missing; inspect the original event.'
                        $include = $true
                    }
                    $old = [string]$fields['Old Value']; $new = [string]$fields['New Value']
                    $newExclusion = $new -match '(?i)(^|\\)exclusions(\\|$)'
                    $oldExclusion = $old -match '(?i)(^|\\)exclusions(\\|$)'
                    if ($newExclusion -and $oldExclusion -and $new -match '(?i)^Default\\' -and $old -match '(?i)^HKLM\\') {
                        $include = $true
                        if (-not $note) { $note = 'Default new value after HKLM old value: possible removal or change, not confirmed addition.' }
                    }
                    elseif ($newExclusion -and $oldExclusion -and -not ($new -match '(?i)^HKLM\\' -and $old -match '(?i)^Default\\')) {
                        $include = $true
                        if (-not $note) { $note = 'Exclusion in both values: possible change; addition or removal is uncertain.' }
                    }
                    elseif ($newExclusion) {
                        $include = $true
                        if (-not $note) { $note = 'Exclusion in new value: possible addition or change; verify against the old value and policy.' }
                    }
                    elseif ($oldExclusion) {
                        $include = $true
                        if (-not $note) { $note = 'Exclusion in old value: possible removal or change, not confirmed addition.' }
                    }
                }
                catch {
                    $incomplete++
                    $include = $true
                    $note = "Incomplete event evidence: $($_.Exception.Message)"
                }
                if ($include) {
                    $total++
                    Add-NemesIISEvidence $rows ([pscustomobject]@{
                        TimeCreated = $_.TimeCreated; EventId = 5007; OldValue = $old; NewValue = $new; Note = $note
                    }) $limit
                }
            }
        }
        catch { $issues.Add("Defender Operational event 5007: $($_.Exception.Message)") }
        $state = 'Completed'; if ($total -gt 0) { $state = 'Review' }
        if ($issues.Count -gt 0 -or $incomplete -gt 0 -or $seen -eq 0) { $state = 'Warning' }
        $summary = "Defender 5007 events read=$seen; incomplete records=$incomplete. Exclusion changes can be legitimate; old/new values must be reviewed to determine whether an exclusion was added. Disabled logs, retention and other security products limit coverage; no matches do not rule out compromise."
        if ($issues.Count -gt 0) { $summary += ' Collection errors: ' + ($issues -join ' | ') }
        New-Outcome $rows.ToArray() $summary $state $total
    }
}
