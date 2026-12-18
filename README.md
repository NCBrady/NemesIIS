# NemesIIS SCCM / IIS verification

- **Author:** Niall Brady
- **Version:** 1.8
- **Release date:** 18 December 2026

A read-only Windows PowerShell UI based on
[the original snippets](./snippets%20for%20testing%20and%20verifying%20against%20nemesiss%20CVE.ps1).
The original script is unchanged. The update assessment performs a Windows
Update scan, which can contact the configured service and refresh its cache;
the application does not install updates or change update configuration.

## Download

In this repository, select **Code > Download ZIP**, then extract the archive
on your Windows administration workstation or SCCM server. Alternatively,
clone it:

```powershell
git clone https://github.com/NCBrady/NemesIIS.git
cd NemesIIS
```

This repository is public; anyone can download or clone it without a GitHub
account. No installer or SCCM console extension is required.

### Repository files

| File | Purpose |
| --- | --- |
| [Start-NemesIIS.cmd](./Start-NemesIIS.cmd) | Recommended double-click launcher with administrator and download-trust prompts |
| [NemesIIS.UI.ps1](./NemesIIS.UI.ps1) | Windows desktop application and report export |
| [NemesIIS.Checks.ps1](./NemesIIS.Checks.ps1) | Shared read-only collection checks; keep beside the UI |
| [NemesIIS.Tests.ps1](./NemesIIS.Tests.ps1) | Portable regression tests using mock server data |
| [Original snippets](./snippets%20for%20testing%20and%20verifying%20against%20nemesiss%20CVE.ps1) | Niall Brady's original reference script |

## Start

### Recommended: double-click launcher

1. Download and **extract the complete ZIP**. Do not run it inside the ZIP.
2. Open the extracted folder and double-click
   **[Start-NemesIIS.cmd](./Start-NemesIIS.cmd)**.
3. Approve the Windows administrator/UAC request using an authorized account.
4. If prompted, review the listed downloaded files. Choose **Yes only if you
   trust this copy**. Choose **No** to cancel without changing any file flags.
5. The maximized checker opens. Leave the server as `localhost` for the current
   machine, choose its role (including **IIS server** for standalone IIS), and
   click **Run selected tests**.

The launcher removes internet-origin flags only from its own downloaded
launcher/UI/checks files, and only after approval. It does not unblock unrelated
files, install certificates, or change execution policy, WinRM or IIS.
Subsequent launches of the same approved copy do not need another download-trust
prompt. A fresh downloaded ZIP may need approval again.

If version 1.1 reports "The system cannot find the path specified," download
and extract version 1.2 or newer: version 1.1 referenced the wrong PowerShell folder.

Windows can still display its own download/SmartScreen warning before the
launcher starts; follow your organization's approval process. If policy blocks
the launcher or requires signed scripts, ask your administrator for an approved
distribution. This project is unsigned: truly trusted-by-default distribution
requires a code-signing certificate already trusted by Windows and your
organization, not automatic self-trust.

### Advanced: PowerShell console

Keep [NemesIIS.UI.ps1](./NemesIIS.UI.ps1) and
[NemesIIS.Checks.ps1](./NemesIIS.Checks.ps1) together. On Windows, open
**Windows PowerShell 5.1 as administrator**, change to this directory and run:

If Windows marked the downloaded scripts as originating from the internet,
**review both scripts first**. Only if you trust them and organizational policy
permits, remove their downloaded-file flags:

```powershell
Unblock-File -LiteralPath .\NemesIIS.UI.ps1
Unblock-File -LiteralPath .\NemesIIS.Checks.ps1
```

Then launch:

```powershell
powershell.exe -NoProfile -STA -File .\NemesIIS.UI.ps1
```

Selecting **Run once** at a security prompt is not sufficient: the app loads
the checks again in a background worker, which cannot answer trust prompts.
This can produce `AuthorizationManager check failed` even when the UI opens.
`Unblock-File` removes the files' internet-origin flag; it does not change
execution policy or satisfy a policy requiring signed scripts.

Follow your organization's script signing/execution policy; the application
does not bypass it. PowerShell 7 and non-Windows GUI hosts are not supported.
Targets need IIS administration tools (`WebAdministration`), DISM PowerShell
(`Get-WindowsPackage`), ScheduledTasks and Defender cmdlets, and permissions to
read IIS files, scheduled tasks, Defender settings, the Security log, the
Task Scheduler Operational log and the Windows Defender Operational log.
Unavailable modules, access failures and unavailable paths are reported; a
server using a different antivirus may not provide Defender preferences.

## Use

1. Enter `localhost` for the machine running the app, or one domain server
   hostname/FQDN per line. Remote collection uses existing WinRM/PowerShell
   remoting with Kerberos and the signed-in user's credentials. Domain DNS,
   firewall access and an authorized remote account are required. The app
   does not enable WinRM, alter TrustedHosts, or support workgroup/IP targets.
2. Choose a primary-server, distribution-point, combined, or IIS-server
   **label**. All roles run the same selected checks; this is not automatic
   SCCM/IIS role detection. Different labels/configurations can be collected
   in separate runs. Standalone IIS servers can ignore the SCCM/WSUS-specific
   paths when they do not apply.
3. Confirm the target-server IIS log root and dates. Defaults match the snippets:
   updates since 8 December 2026, modified web files and Security/operational events since
   1 November 2026, and IIS follow-up process events since 9 December 2026.
   Log checks scan **all** `.log` files under the chosen root, without a date
   filter. If sites log elsewhere, run again with each custom log root.
4. Add any custom SCCM/WSUS web roots, one path per line. Modified `.aspx`,
   `.ashx` and `.asmx` files are scanned in discovered IIS site, application
   and virtual-directory roots, `C:\inetpub` when present, the original WSUS
   defaults when present, and your additional roots. Absent default WSUS paths
   are reported and are often normal on distribution points.
5. Optionally add custom ASP.NET compilation cache directories under
   **Additional ASP.NET temporary roots**. The four standard Framework and
   Framework64 .NET 2.0 and 4.0 temporary roots are checked automatically.
6. Run all 29 checks (selected initially), or a subset. Collection runs in a
   background PowerShell runspace; the status area shows elapsed time and the
   server currently being scanned. Select rows to inspect prepared evidence;
   the label above it identifies the selected target and reported computer.
   Cancel retains completed results and labels the report as partial. Elapsed
   time remains visible when the run finishes; a new run resets it and replaces
   the previous results.
7. Export a JSON report containing metadata, targets, options, run status,
   check summaries, counts and evidence. Reports may contain sensitive paths,
   client IPs, log content and process command lines; protect them appropriately.

The app starts maximized. Its version appears in the lower-right corner.
**About** contains the author, version, date, usage help, CVE information and
article links. **Incident guidance** is available even when suspicion comes
from sources outside the app. Likely attack-request findings display a red
notice and one warning dialog at the end of the run, including a cancelled
run if the finding was already collected. The dialog shows up to two log
paths sampled from the first 50 retained evidence rows per target, for up to
five targets; other paths can be omitted. Dismiss it to select and scroll to
the first attack result. Consult the result or JSON for retained paths and
line numbers; evidence limits may omit additional matches.

Evidence is converted to plain scalar records and formatted in the collection
worker, not when you click a result. Dates in exported evidence use ISO 8601
strings. To keep row selection responsive, the on-screen evidence preview is
limited to 64,000 characters and explicitly marked when shortened. The JSON
report still includes every retained evidence row up to your evidence-row
limit; full matching counts are unchanged.

## Checks and interpretation

All snippet operations are represented, plus separate .NET and IIS CVE update
assessments, CMG inventory, ASP.NET compilation artifact leads, NemesIIS and IIS
request-shape leads, known worm-task names, a Defender exclusions inventory
and historical process, task-creation and Defender-change hunts:
three update/package inventories;
log inventory and suspicious strings; raw 500/401/403 matches; W3C status
counts, 500 details and grouped requests; modified web files; websites and
virtual directories; additional WSUS roots; latest ten 4688 events; IIS child
processes; oldest retained 4688 event; and follow-up IIS child processes.
The two overlapping positional/XML IIS-parent snippets are consolidated into
one named-XML-field check, avoiding event-version-dependent property indexes.

### ASP.NET compilation artifact leads

Inspired by [Wiz's post-exploitation research](https://www.wiz.io/blog/nemesiis-aftermath-agentless-post-exploitation),
this read-only check searches retained `.compiled` build records and
`App_Web_*.dll` assemblies for compiler-directive breakout or constructor
markers. These can provide leads even when no child process was created.
Results include the path, indicator and file metadata, **not the original
payload or secrets**. Work with incident responders to preserve and examine
the original artifacts; a match is not by itself a compromise verdict.

The check searches the standard `%SystemRoot%\Microsoft.NET\Framework` and
`Framework64` temporary ASP.NET directories for .NET 2.0 and 4.0, plus any
additional roots entered in the UI. Absent standard directories can be normal;
missing custom roots, unreadable files, reparse points, files whose size changes
while being read, and oversized artifacts are reported as coverage gaps.
Records must be smaller
than 64 KB and assemblies smaller than 20 MB; assemblies must begin with an
`MZ` header. The summary shows at most the first 20 coverage issues. The scan
can take time on large caches, and its files may change while IIS is running.

Compiled caches can be cleaned, relocated or use other encodings or payload
variants. No matches do **not** exclude exploitation, stolen machine keys or
compromise. This check does not read key configuration, rotate keys, remove
files or establish whether a payload ran. If compromise is suspected, use the
incident guidance and coordinate preservation and remediation.

### Cloud management gateway (CMG)

The **Cloud management gateway inventory** check uses the local site server's
`SMS_ProviderLocation`, the Configuration Manager PowerShell module and
Microsoft's `Get-CMCloudManagementGateway` cmdlet to list CMGs visible to the
account at that site. It shows available names and IDs, not CMG patch status.
Run it on a primary site server or CAS with the Configuration Manager console
installed and sufficient Configuration Manager role-based permissions.
If the SMS Provider is on another server, access to that provider is also
required; remote PowerShell can encounter a second-hop authentication failure.
Running the app locally on the site server can avoid that remoting limitation.
The check creates a temporary PowerShell site drive when necessary and removes
it afterward; it does not change Configuration Manager configuration.

A distribution point or standalone IIS server may not have a site provider
or console. If discovery, module loading or access fails, the result says
**CMG presence UNKNOWN**; it does not assert there is no CMG. An empty result
only means none were returned for that site and account, which may have limited
RBAC visibility. Check other sites and confirm in the Configuration Manager
console.

If a CMG is present, follow [Microsoft's CMG CVE remediation guidance](https://learn.microsoft.com/en-us/troubleshoot/mem/configmgr/cloud-services/cve-remediation-site-systems-cmg):

1. Verify the applicable .NET and separate IIS updates for site systems and
   the Configuration Manager version-specific CMG image-servicing prerequisites.
2. Before starting an Azure VMSS OS upgrade, **enable CMG enhanced security**.
   Microsoft warns the CMG fails if it is disabled. Plan a maintenance window:
   the upgrade restarts instances, can interrupt service, and a manually
   triggered upgrade has no automatic rollback.
3. After the upgrade and restarts, verify **every** instance using current
   `CloudMgr.log` `instanceView` records or the Azure CLI command in Microsoft's
   article. For that documented serviced Windows Server 2022 image, Microsoft
   identifies build `10.0.20348.6019`; verify later images against current
   Microsoft guidance. Check CMG status, Connection analyzer and client access.

The checker does **not** connect to Azure or inspect CMG instance builds,
enhanced security, image-servicing prerequisites or CMG health. These remain
unknown even if it finds a CMG; it never starts an upgrade. Site-server patch
results are not CMG instance results.

### IIS paths and partial scans

The checker starts with the physical roots configured in IIS, not a fixed
ConfigMgr installation path. If an IIS root under `SMS_CCM` is unavailable,
it also looks for the same relative folder under other IIS-discovered
`SMS_CCM` roots and under `SMS_CCM` and `Program Files\SMS_CCM` on local fixed
drives. Each existing alternative is scanned as a **candidate**, not assumed
to be the active IIS mapping. The missing configured path and candidates are
shown in the result summary. The registry is not used to guess an IIS mapping.

An unavailable or unreadable root no longer discards other web-file evidence:
the scan continues, retaining matches and reporting **Warning** with the
affected paths. This is partial coverage, not a clean result. The bounded
search cannot find every custom installation; add additional roots manually
and investigate the actual IIS mapping with your administrator. The tool does
not modify IIS or move folders.

- **Green - Completed:** collection completed; not a security pass.
- **Yellow - Review:** evidence or inventory needs human assessment; not confirmed compromise.
- **Yellow - Warning:** incomplete/missing evidence or a coverage caveat.
- **Red - Action required:** an applicable known CVE-related update offer is not installed,
  no post-release hotfix records exist, assessment evidence could not be collected,
  or the last boot was before an identified CVE fix's installation date.
  Follow the result summary immediately; absent hotfix records alone do **not**
  prove the server is unpatched.
- **Red - Error:** a check or connection failed; the message is preserved. It does not mean compromise.

The colour appears alongside the status text for each returned result, with a
legend above the table. It reflects collection and review status, not whether
the server is protected or compromised. Unselected checks and checks that
did not return a result (for example after cancellation) have no colour;
no overall protection verdict is calculated. Multiple servers produce
separate results for each selected check.

### NemesIIS request leads

The **Likely NemesIIS attack requests** check looks for VB `Shared Sub New`
and `End Sub` in the same W3C URI as a compiler directive (`#If`, `#Const`,
or `#ExternalSource`) or both `WinSxS` and `aspnet_webadmin`. It detects
plus-separated and up to twice-percent-decoded forms, including requests that
do not match the quote/separator heuristic below. Matching rows are marked
**Action required**, retained with a reason and the original log line, and
summarized in the warning dialog. A response such as 404 does not by itself
prove failure or success. Authorized scanning or testing can match; these
requests suggest an attempt, not confirmed code execution or compromise.
Preserve the original logs and correlate the timestamps with compiler and
worker activity, deployments, endpoint telemetry and incident-response
findings.

The filename-breakout check examines W3C `cs-uri-stem` and `cs-uri-query`
together for a quote and a Unicode line or paragraph separator. It considers
literal characters and up to two layers of percent-encoding, without requiring
WinSxS, a cookieless token, a long URI, or a particular payload string.
Evidence includes the original log line; protect exported reports as sensitive.
Matches indicate requests to investigate, not successful compilation or
execution. Correlate them with compiler events, application deployments and
other endpoint evidence. Missing URI fields, malformed or empty logs produce
coverage warnings, as do URI rows over 32,768 characters, which are skipped by
this check. Normalization, missing logs, deeper encodings and different
exploit variants can still conceal activity; no matches do not rule it out.
Also inspect HTTPERR, proxy and WAF logs using your security tools: this check
reads only the configured IIS log root.

This heuristic is based on [TrustedSec's NemesIIS detection research](https://trustedsec.com/blog/nemesiis-detection-and-response)
and complements [Microsoft's guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/).
The alert separates investigation priority from confirmation of compromise,
inspired by [Microsoft Defender for Cloud's alert guidance](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-overview).

### Separate IIS vulnerability and worm leads

Microsoft's [December 15 security-blog update](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
describes a self-propagating worm and a separate IIS vulnerability,
CVE-2026-105519. Its December 10 Windows IIS update is **separate from** the
December 8 .NET update for CVE-2026-142748; one does not replace the other.
Microsoft generally calls for a full server restart, with package-specific
instructions for hotpatch.

The IIS update check looks for known December 10 IIS update offers and hotfix
records (KB5143581, KB5143582, KB5143584, KB5143580 and hotpatch KB5143588).
Both update checks reuse a single configured Windows Update Agent scan. An
offered fix or missing/incomplete evidence prompts action; a missing record
is **not proof** of an unpatched server, and an installed record or empty
scan does not establish protection or supersedence. IIS-update restart status
is independently **unknown**; the .NET restart assessment does not verify it.
Confirm both applicable updates and restart requirements with your update
administrator and the [IIS security update guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519).

The request-shape check looks at W3C URI stem and query fields for Microsoft's
listed cookieless, traversal and `WebResource.axd` patterns. These are broad
leads: normal `WebResource.axd` traffic can match. Missing URI fields and
malformed rows produce a coverage warning; encoded variants, unavailable
logs and other exploit shapes may be missed.

The worm-task check looks across task paths for the exact names `WinDefUpd`
and `WinDefUpdBoot`, retaining task identity and actions for review. A match
is an investigation lead, not proof; a missing match does not rule out the
worm or other persistence. The Defender check inventories configured path,
process and extension exclusions; many are legitimate and the tool cannot
determine approval or active antivirus mode. Review exclusions with security
staff, including ASP.NET temporary compilation paths. Neither check removes
or changes anything. The tool does not perform Microsoft's complete EDR,
network, payload-hash or other comprehensive persistence hunts; use the linked
Microsoft guidance and your security tooling for those.

### Historical event hunts

The **Security / operational events since** date applies to all of these
checks. They search retained records, not necessarily every event that occurred:

- Security **4688**: direct `w3wp.exe` children running PowerShell, `pwsh` or
  `certutil`, and direct `cmd.exe` children whose visible command mentions
  those tools. Download-related text and the loader names `iis.exe`,
  `iisadmin.exe`, `dll.exe` and `dllhost.exe` are separate text indicators.
  Their presence does not establish a download or execution. Multi-hop
  process chains, encoded commands and missing parent or command-line fields
  can conceal activity.
- Security **4698**: task-creation events whose task-definition XML names
  SYSTEM as the run-as account, plus incomplete records for review. The event
  subject is the creator, not the run-as account. TaskScheduler Operational
  **106** registrations are also shown as context, but their `UserContext` is
  the registering account; their run-as account is **unknown**. A 4698 and a
  106 may describe the same task, so totals count event records, not distinct
  tasks. Routine registrations are common.
- Windows Defender Operational **5007**: configuration changes with
  exclusion-related old or new values, and incomplete records for review.
  Both values are retained; an entry may reflect an addition, a removal or
  another change. Exclusions and configuration changes can be legitimate.

Security 4688 and 4698 require the corresponding audit policies; 4688 command
lines require their additional policy. Operational channels must be enabled
and readable. Events may have expired, been cleared or never been recorded,
and third-party security products may not create Defender events. Empty or
unavailable sources and malformed records are reported as coverage warnings.
No matching events are **not proof** of protection or absence of compromise.
These checks do not change audit policy or enable logs.

### CVE security update assessment

The assessment requests an applicable-update scan from the target's configured
Windows Update Agent service (which may be WSUS). The scan may contact that
service and update Windows Update metadata/cache; it does not install updates
or change the configured service. This can take time and may fail if the
service is unavailable, inaccessible, or restricted. Failures are reported as
**Action required**, with the underlying error; they are not treated as a
successful scan.

The scan flags applicable uninstalled updates whose KBs match Microsoft's
December 2026 .NET CVE fixes for Windows Server 2016, 2019, 2022 and 2025
(KB5134786, KB5137295, KB5137290, KB5137289, KB5137287, KB5137284 and
KB5137282), as well as offering KBs KB5139772 and KB5139776. It includes
hidden updates and uses the configured service's supersedence decisions.
Offering KBs select version-specific .NET fixes and are not themselves expected
to appear as installed updates; confirm the actual applicable .NET update.
This list is not a comprehensive or automatically updated supersedence catalog.
Other Windows releases, later replacement updates and missing/unsynchronized
WSUS approvals may not be represented. **No match is always UNKNOWN, never a
patched verdict.** Check the target against the
[Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748).

Independently, if `Get-HotFix` returns no records since 8 December 2026, the
assessment displays **Action required** to prompt immediate verification.
This date is fixed to the CVE update release; the UI's configurable date only
changes the separate recent-hotfix inventory. Zero hotfixes is not proof of
an unpatched server, as some .NET updates or images are not reflected there.
Verify applicable .NET updates, supersedence and pending restarts before
drawing a conclusion.

When `Get-HotFix` identifies one of the known **individual .NET fix KBs** for
the target's Windows Server 2016, 2019, 2022 or 2025 build, the assessment
compares its latest recorded installation date with `LastBootUpTime` from
`Win32_OperatingSystem` on that target. Offering KBs are not treated as
installed fixes. The summary and evidence show the KB, installation date and
last boot time:

- A last boot on a **prior day** is flagged **Action required**. Follow your
  maintenance process and check pending restart requirements.
- A boot on a **later day** was observed after that known installation date,
  but does not prove protection or exclude other pending restarts.
- A boot on the **same day** is **UNKNOWN**: `Get-HotFix` supplies a date,
  not a reliable installation time. Check deployment and restart history.
- Missing dates, an unreadable boot time, unsupported builds, or no identified
  known fix are **UNKNOWN**. Later superseding updates or .NET updates absent
  from `Get-HotFix` cannot be dated by this check.

The evidence limit defaults to 500 rows per check. Matching counts, status
counts and grouped totals cover the full scan; exported/displayed evidence is
explicitly marked when truncated. Web-file evidence is sorted after retaining
the first matching files in traversal order, not guaranteed to be the newest
files when truncated. Overlapping web roots are deduplicated within each
web-file check. Log analysis streams file content but retains status/group keys; very
large collections can still take substantial time and memory.

W3C status parsing follows each file's `#Fields` headers, including header
changes within a file. Malformed rows, missing headers and absent `sc-status`
are reported rather than interpreted as zero errors. Raw HTTP response matches
can also match non-status fields. Process analysis uses named XML fields and
reports missing parent/command-line evidence. Event 4688 collection depends on
process creation auditing; command lines require the corresponding audit
policy. Empty event fields are preserved as missing evidence, not treated as
parser errors. The oldest retained event cannot establish continuous audit coverage.

**This app neither exploits the CVE nor installs patches.** Update dates,
HTTP errors, recently modified web files and IIS child processes are evidence,
not a protection verdict. `Get-HotFix` is not an exhaustive .NET update list.
Verify applicable OS/.NET updates, installed package states, supersedence and
required restarts. No findings do not rule out past or present compromise.

### If compromise is suspected

If you suspect a breach, check whether ASP.NET machine keys or other secrets
may have been exposed. Installing updates does not make previously stolen keys
safe. Work with your incident response team and application owners to replace
affected keys and secrets, considering application dependencies. Coordinate
containment with your incident response team; patching does not remove existing
malware or persistence.

[Microsoft's updated machine-key recovery guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/#step-3-if-compromised-replace-exposed-machine-keys)
describes replacement for general ASP.NET applications. Its instructions are
**not Configuration Manager-specific recovery instructions**: confirm the
supported approach with Microsoft or the application vendor before changing
ConfigMgr-managed services. Key changes can invalidate authentication cookies
or disrupt applications; web-farm nodes may need coordinated keys. See also
[Microsoft's web-farm machine-key guidance](https://learn.microsoft.com/en-us/iis/wmi-provider/machinekeysection-class).

When suspicious-string matches, recently modified web files, ASP.NET artifact leads, IIS child
processes, or known worm-task names are returned, the app displays an investigation-lead notice and
shows this guidance with the corresponding evidence. These are heuristics,
**not proof of compromise**, and missing or unselected checks do not rule it
out. HTTP errors, patch warnings and collection errors alone do not trigger
the notice. The guidance and Microsoft link are available via **Incident
guidance**, in lead previews and in JSON reports. The app does not inspect
machine-key configuration or deliberately collect or rotate keys; collected
logs and command lines may contain sensitive data and must be protected.

## About / sources

The About dialog includes the author, version, release date, a CVE summary,
limitations and buttons opening:

- [Microsoft KB5139776](https://support.microsoft.com/en-us/servicing/dotnetframework/microsoft-server/2022/2026/12/december-8-2026-5139776):
  December 8, 2026 cumulative security update for .NET Framework 3.5, 4.8 and
  4.8.1 on Windows Server 2022, addressing CVE-2026-142748 remote code execution.
  The article links to KB5137287 and KB5137284 for individual .NET versions;
  other OS versions require their applicable updates.
- [Niall Brady's windows-noob article](https://www.windows-noob.com/forums/topic/23996-verifying-your-sccm-servers-protection-against-nemesiis-cve-2026-142748/).

## Validation

Run the portable, mocked regression checks with:

```powershell
pwsh -NoProfile -File .\NemesIIS.Tests.ps1
```

These validate artifact scanning with synthetic files and collection logic using mocked CMG inventory, update results and event records, without contacting
or modifying servers. Real Configuration Manager provider/module access, WPF rendering,
Windows Update Agent scans, IIS/DISM access and domain remoting require Windows validation; they cannot be verified
on a Linux workstation.

## Version history

Each published code update increments the application version: 1.0 through
1.9, then 2.0 through 2.9, and so on. Record each future version change and
its date in the version history in the main UI script as well.

- **1.8 - 18 December 2026:** fix the current-server display during
  multi-server scans.
- **1.7 - 18 December 2026:** identify selected evidence targets and show
  attack log paths in the alert.
- **1.6 - 18 December 2026:** show elapsed scan time and current server.
- **1.5 - 18 December 2026:** flag likely NemesIIS attack requests with
  prominent alerts, evidence and coverage warnings.
- **1.4 - 17 December 2026:** add NemesIIS filename-breakout request leads
  with coverage warnings and regression tests.
- **1.3 - 16 December 2026:** add ASP.NET compilation artifact indicators
  and custom cache roots, without exporting payload contents.
- **1.2 - 16 December 2026:** fix the launcher path to Windows PowerShell;
  report a clear error if that executable is unavailable.
- **1.1 - 16 December 2026:** add site-scoped CMG inventory and Microsoft's
  CMG remediation guidance; leave Azure instance protection status unknown.
- **1.0 - 16 December 2026:** add IIS downloader/loader process leads,
  historical SYSTEM task-creation and registration events, and Defender
  exclusion-change events, with coverage and interpretation warnings.
- **0.10 - 16 December 2026:** preserve partial web scans and find bounded
  alternate SCCM roots; add separate IIS update, request-shape, known worm-task
  and Defender exclusion checks.
- **0.9 - 14 December 2026:** reword incident advice and link to Microsoft's
  IIS machine-key instructions with application and web-farm cautions.
- **0.8 - 14 December 2026:** display the version in the main window and add
  incident guidance for investigation leads and externally suspected compromise.
- **0.7 - 14 December 2026:** add a standalone IIS-server role label and compare
  last boot against identified CVE fix installation dates, preserving unknown
  results when evidence is insufficient.
- **0.6 - 14 December 2026:** add a red actionable CVE update assessment for
  missing applicable updates, absent post-release hotfix records and scan
  errors. A negative scan remains unknown, not a protection verdict.
- **0.5 - 14 December 2026:** fix process event parsing when named XML data
  fields are empty; continue reporting missing process evidence as a warning.
- **0.4 - 14 December 2026:** restore the prominent evidence disclaimer and
  add labelled per-result green/yellow/red collection status indicators.
- **0.3 - 13 December 2026:** guided double-click launcher with explicit
  download-trust consent and administrator approval; route direct UI launches
  with blocked checks to the launcher; use "Niall" throughout About except
  the Author line.
- **0.2 - 13 December 2026:** start maximized; move author/version/help into
  About; snapshot and preformat evidence in the worker, removing serialization
  from the result-click handler; bound previews without discarding exported
  evidence.
- **0.1 - 13 December 2026:** initial application and follow-up clarification
  of downloaded-file authorization errors.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| PowerShell 7 / STA error | Use `powershell.exe -NoProfile -STA`, not `pwsh`, for the UI. |
| Script blocked by execution policy | Follow your organization's approval/signing policy; do not bypass security controls. |
| `AuthorizationManager check failed` after the UI opens | Close the app and run `Start-NemesIIS.cmd` to review/approve the downloaded files. If it persists, inspect `Get-ExecutionPolicy -List` and your signing requirements. |
| `WebAdministration` or `Get-WindowsPackage` unavailable | Confirm IIS management scripting tools and DISM PowerShell are installed on the target. |
| Remote connection / Kerberos failure | Verify the hostname/FQDN, domain connectivity, existing WinRM configuration, firewall rules and account authorization. |
| Security log access denied | Run with an account authorized to read that server's Security log. |
| CVE assessment says scan failed or status unknown | Verify Windows Update service/connectivity and the configured WSUS approvals on the target. Independently check the Security Update Guide and restart state; never treat an empty scan as proof of protection. |
| No process creation events or command lines | Check event 4688 auditing, command-line audit policy, requested dates and retention; no records do not mean no compromise. |
| Web directory is unavailable | The web-file scan could not access an IIS physical root shown in the error. Check whether that site, application or virtual-directory path exists and is accessible on the target; the scan is incomplete until resolved. |
| No IIS logs found | Verify each site's logging configuration and target-server log location. |
| Evidence truncated | Increase the evidence limit or rerun a narrower collection; full matching counts are still shown. |

Exported reports are intentionally excluded from Git by the supplied
`.gitignore`. Do not upload real server logs or reports without reviewing and
sanitizing sensitive information.
