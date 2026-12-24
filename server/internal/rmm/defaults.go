package rmm

import (
	"context"
)

const workstationPolicy = `{
  "agent": {"heartbeat_seconds": 60, "inventory_minutes": 60, "threat_poll_seconds": 60, "escrow_recovery_keys": true,
            "trust_signing_certificate": true},
  "tray": {"enabled": true, "help_request": true},
  "conditions": [
    {"id": "cpu-high", "name": "High CPU usage", "type": "cpu", "params": {"threshold": 90, "duration_minutes": 15}, "severity": "moderate"},
    {"id": "mem-high", "name": "High memory usage", "type": "memory", "params": {"threshold": 92, "duration_minutes": 15}, "severity": "moderate"},
    {"id": "disk-low", "name": "Low disk space", "type": "disk_free", "params": {"threshold_percent": 10}, "severity": "major"},
    {"id": "av-health", "name": "Antivirus needs attention", "type": "av_health", "params": {"max_signature_age_days": 7}, "severity": "major"},
    {"id": "reboot-pending", "name": "Restart pending for 3 days", "type": "reboot_pending", "params": {"duration_hours": 72}, "severity": "minor"},
    {"id": "patch-failed", "name": "Update failed to install", "type": "patch_failed", "params": {"min_severity": "important"}, "severity": "moderate"}
  ],
  "scripts": [],
  "software": {"packages": []},
  "third_party": {"enabled": false, "mode": "managed", "schedule": {"type": "weekly", "days": [3], "time": "12:00"}, "exclude": []},
  "patching": {
    "enabled": true,
    "scan_schedule": {"type": "daily", "time": "08:00"},
    "install_schedule": {"type": "weekly", "days": [2], "time": "18:00"},
    "approvals": {"security_critical": "approve", "security_important": "approve", "security_moderate": "approve", "security_low": "manual",
                  "security_unspecified": "approve", "critical_updates": "approve", "rollups": "manual", "updates": "manual",
                  "service_packs": "manual", "feature_packs": "manual", "upgrades": "manual", "drivers": "reject", "definitions": "approve",
                  "tools": "manual", "optional": "manual",
                  "critical": "approve", "important": "approve", "moderate": "approve", "low": "manual", "unspecified": "manual"},
    "defer_days": 3,
    "reboot": {"mode": "if_required", "delay_minutes": 30, "message": "Your computer will restart to finish installing updates. Please save your work."}
  },
  "antivirus": {
    "manage": true, "realtime_protection": true, "behavior_monitoring": true, "cloud_protection": "advanced",
    "sample_submission": "safe", "pua_protection": "enabled", "network_protection": "enabled", "controlled_folder_access": "disabled",
    "scan_archives": true, "scan_removable_drives": true, "scan_network_files": false, "scan_email": true,
    "quick_scan": {"enabled": true, "time": "12:00"}, "full_scan": {"enabled": true, "day": "sunday", "time": "02:00"},
    "signature_update_hours": 4, "cpu_load_percent": 50,
    "exclusions": {"paths": [], "extensions": [], "processes": []},
    "threat_actions": {"low": "quarantine", "moderate": "quarantine", "high": "quarantine", "severe": "remove"},
    "asr_rules": {"56a863a9-875e-4185-98a7-b882c64b5ce5": "block", "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "block",
                  "e6db77e5-3df2-4cf1-b95a-636979351e5b": "block"},
    "asr_allow_own_programs": true,
    "on_threat": {"lockdown": "never", "create_ticket": true, "alert_severity": "critical"}
  },
  "lockdown": {
    "allow": [], "allow_dns": true, "allow_dhcp": true,
    "message": "This computer has been isolated from the network by your IT provider because of a security issue. Please contact support."
  },
  "remote": {"enabled": true, "access": "prompt_if_signed_in", "clipboard": true, "file_transfer": true, "audio": true},
  "ghost": {"enabled": true, "read": ["events", "services", "printers", "processes", "registry", "files"], "write": ["services", "printers", "processes", "registry", "files"],
            "terminal": "system", "require_code": false, "notice": "none", "hours": 4}
}`

// Servers inherit nothing from the workstation policy (different device class), so this is a full config.
const serverPolicy = `{
  "agent": {"heartbeat_seconds": 60, "inventory_minutes": 60, "threat_poll_seconds": 60, "escrow_recovery_keys": true,
            "trust_signing_certificate": true},
  "tray": {"enabled": false, "help_request": false},
  "conditions": [
    {"id": "offline", "name": "Server is offline", "type": "offline", "params": {"duration_minutes": 10}, "severity": "critical", "create_ticket": true},
    {"id": "cpu-high", "name": "High CPU usage", "type": "cpu", "params": {"threshold": 90, "duration_minutes": 30}, "severity": "moderate"},
    {"id": "mem-high", "name": "High memory usage", "type": "memory", "params": {"threshold": 95, "duration_minutes": 30}, "severity": "moderate"},
    {"id": "disk-low", "name": "Low disk space", "type": "disk_free", "params": {"threshold_percent": 10}, "severity": "major", "create_ticket": true},
    {"id": "av-health", "name": "Antivirus needs attention", "type": "av_health", "params": {"max_signature_age_days": 7}, "severity": "major"},
    {"id": "reboot-pending", "name": "Restart pending for 7 days", "type": "reboot_pending", "params": {"duration_hours": 168}, "severity": "minor"},
    {"id": "patch-failed", "name": "Update failed to install", "type": "patch_failed", "params": {"min_severity": "important"}, "severity": "moderate"}
  ],
  "scripts": [],
  "software": {"packages": []},
  "third_party": {"enabled": false, "mode": "manual", "schedule": {"type": "weekly", "days": [0], "time": "03:00"}, "exclude": []},
  "patching": {
    "enabled": true,
    "scan_schedule": {"type": "daily", "time": "06:00"},
    "install_schedule": {"type": "weekly", "days": [0], "time": "02:00"},
    "approvals": {"security_critical": "approve", "security_important": "approve", "security_moderate": "manual", "security_low": "manual",
                  "security_unspecified": "approve", "critical_updates": "approve", "rollups": "manual", "updates": "manual",
                  "service_packs": "manual", "feature_packs": "reject", "upgrades": "reject", "drivers": "reject", "definitions": "approve",
                  "tools": "manual", "optional": "manual",
                  "critical": "approve", "important": "approve", "moderate": "manual", "low": "manual", "unspecified": "manual"},
    "defer_days": 7,
    "reboot": {"mode": "if_required", "delay_minutes": 5, "message": "This server will restart to finish installing updates."}
  },
  "antivirus": {
    "manage": true, "realtime_protection": true, "behavior_monitoring": true, "cloud_protection": "advanced",
    "sample_submission": "safe", "pua_protection": "enabled", "network_protection": "audit", "controlled_folder_access": "disabled",
    "scan_archives": true, "scan_removable_drives": false, "scan_network_files": false, "scan_email": false,
    "quick_scan": {"enabled": true, "time": "01:00"}, "full_scan": {"enabled": true, "day": "saturday", "time": "23:00"},
    "signature_update_hours": 4, "cpu_load_percent": 30,
    "exclusions": {"paths": [], "extensions": [], "processes": []},
    "threat_actions": {"low": "quarantine", "moderate": "quarantine", "high": "quarantine", "severe": "quarantine"},
    "asr_rules": {"56a863a9-875e-4185-98a7-b882c64b5ce5": "block", "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "block",
                  "e6db77e5-3df2-4cf1-b95a-636979351e5b": "block"},
    "asr_allow_own_programs": true,
    "on_threat": {"lockdown": "never", "create_ticket": true, "alert_severity": "critical"}
  },
  "lockdown": {
    "allow": [], "allow_dns": true, "allow_dhcp": true,
    "message": "This server has been isolated from the network by your IT provider because of a security issue."
  },
  "remote": {"enabled": true, "access": "unattended", "clipboard": true, "file_transfer": true, "audio": true},
  "ghost": {"enabled": true, "read": ["events", "services", "printers", "processes", "registry", "files"], "write": ["services", "printers", "processes", "registry", "files"],
            "terminal": "system", "require_code": false, "notice": "none", "hours": 4}
}`

type builtinScript struct {
	name, description, category, runAs, variables, content string
}

// builtinScriptsBefore lists, by script name, the SHA-256 (hex, of the UTF-8 text) of contents that earlier releases
// shipped. An install whose copy is still exactly one of them gets the current content when the server starts, and the
// old one stays in the script's history; a copy someone edited is left as it is.
var builtinScriptsBefore = map[string][]string{
	// Until 0.1.12 it read job history with msdb.dbo.agent_datetime, which SQLAgentReaderRole may not run ("The EXECUTE
	// permission was denied on the object 'agent_datetime'"), so it reported nothing.
	"Report backup status: SQL Server": {"ad2e32455e439bbc965da6a96029ef406dc7a081d6900f70300ff110c88cdfd0"},
	// Until 0.1.12 it sent no job list, no reasons for warnings and failures, and a status the server refuses
	// ("unknown") for a scheduled job without a run in 30 days.
	// Until 0.1.25 it found no runs for backup copy jobs, whose sessions Veeam files under hidden jobs.
	"Report backup status: Veeam Backup & Replication": {"d60a4ad9f2fbeb5c4b340a1b314c6a7cd1c96676889b7a37bdefc1b22ab3b2c6",
		"9fc47dd6fb5e68a3ac91998806aafcc5c46899ab22597c3f8775028ab13bc3eb"},
	// Until 0.1.12 it sent the status "unknown", which the server refuses, for a job whose last event has no result.
	"Report backup status: Veeam Agent": {"841e57e8fb25c57ad1c936c6e6ceaced590aba65de3768da840146c5643b456c"},
}

var builtinScripts = []builtinScript{
	{"Clear temporary files", "Deletes files older than a number of days from the Windows and user temp folders and reports the space recovered.",
		"Maintenance", "system", `[{"name":"DAYS","label":"Older than (days)","type":"integer","default":"7","required":true}]`,
		`$days = [int]$env:DAYS
$cutoff = (Get-Date).AddDays(-$days)
$paths = @("$env:WINDIR\Temp") + (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })
$freed = 0
foreach ($p in $paths) {
    if (-not (Test-Path $p)) { continue }
    Get-ChildItem $p -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cutoff } | ForEach-Object {
        $size = $_.Length
        try { Remove-Item $_.FullName -Force -ErrorAction Stop; $freed += $size } catch { }
    }
}
Write-Output ("Recovered {0:N1} MB from {1} temp folders." -f ($freed / 1MB), $paths.Count)`},
	{"Flush DNS cache", "Clears the DNS resolver cache.", "Network", "system", `[]`,
		`Clear-DnsClientCache
Write-Output 'DNS resolver cache cleared.'`},
	{"Restart print spooler", "Stops the spooler, clears stuck print jobs, and starts it again.", "Printing", "system", `[]`,
		`Stop-Service Spooler -Force
Remove-Item "$env:WINDIR\System32\spool\PRINTERS\*" -Force -ErrorAction SilentlyContinue
Start-Service Spooler
Get-Service Spooler | Format-Table Name, Status -AutoSize`},
	{"System summary", "Prints OS, uptime, CPU, memory, and disk details.", "Reporting", "system", `[]`,
		`$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
[pscustomobject]@{
    Computer     = $env:COMPUTERNAME
    OS           = "$($os.Caption) $($os.Version)"
    LastBoot     = $os.LastBootUpTime
    Manufacturer = $cs.Manufacturer
    Model        = $cs.Model
    MemoryGB     = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
} | Format-List
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}}, @{n='FreeGB';e={[math]::Round($_.FreeSpace/1GB,1)}} | Format-Table -AutoSize`},
	{"List local administrators", "Shows the members of the local Administrators group.", "Security", "system", `[]`,
		`Get-LocalGroupMember -Group 'Administrators' | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize`},
	{"Check BitLocker status", "Reports BitLocker protection for every volume.", "Security", "system", `[]`,
		`Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionPercentage, EncryptionMethod | Format-Table -AutoSize`},
	{"Run System File Checker", "Runs sfc /scannow and returns its summary. Can take 10 to 20 minutes.", "Maintenance", "system", `[]`,
		`sfc.exe /scannow
exit $LASTEXITCODE`},
	{"Show a message to the signed-in user", "Displays a message box in the user's session.", "User", "user",
		`[{"name":"MESSAGE","label":"Message","type":"string","default":"Please save your work. IT will restart this computer shortly.","required":true}]`,
		`Add-Type -AssemblyName PresentationFramework
[System.Windows.MessageBox]::Show($env:MESSAGE, 'Message from IT', 'OK', 'Information') | Out-Null`},
	{"Report backup status: Windows Server Backup", "Reports the last Windows Server Backup run for backup monitoring. Backup monitors that collect with the agent run it.",
		"Backup", "system", `[]`,
		`# Reports the last Windows Server Backup run to IT-Kajigger with a KJ-BACKUP line.
function Get-Iso($d) { if ($d -and $d -gt [datetime]'2000-01-02') { $d.ToUniversalTime().ToString('o') } else { $null } }
try { Import-Module WindowsServerBackup -ErrorAction Stop } catch {
    Write-Output 'Windows Server Backup is not installed on this device.'
    exit 0
}
$summary = Get-WBSummary
if (-not $summary.LastBackupTime -or $summary.LastBackupTime -lt [datetime]'2000-01-02') {
    if (-not (Get-WBPolicy -ErrorAction SilentlyContinue)) { Write-Output 'No Windows Server Backup schedule is set up.'; exit 0 }
}
$status = if ($summary.LastBackupResultHR -eq 0) { 'success' } else { 'failed' }
$message = if ($status -eq 'failed') {
    if ($summary.DetailedMessage) { $summary.DetailedMessage } else { 'The last backup failed with error 0x{0:X8}.' -f $summary.LastBackupResultHR }
} else { '{0} backup versions are available.' -f $summary.NumberOfVersions }
$report = [ordered]@{
    product = 'Windows Server Backup'; job = 'Scheduled backup'; status = $status
    finished_at = Get-Iso $summary.LastBackupTime; last_success_at = Get-Iso $summary.LastSuccessfulBackupTime
    message = "$message".Trim()
}
Write-Output ('KJ-BACKUP ' + ($report | ConvertTo-Json -Compress))
Write-Output ('Last backup: {0} ({1}). Last successful backup: {2}.' -f $summary.LastBackupTime, $status, $summary.LastSuccessfulBackupTime)`},
	{"Report backup status: Veeam Agent", "Reports Veeam Agent for Windows jobs for backup monitoring, from the Veeam Agent event log. Backup monitors that collect with the agent run it.",
		"Backup", "system", `[]`,
		`# Reports Veeam Agent for Windows backup jobs to IT-Kajigger with KJ-BACKUP lines, from the "Veeam Agent" event
# log (event 190 is written when a job finishes; its level is the result).
function Get-Iso($d) { if ($d) { $d.ToUniversalTime().ToString('o') } else { $null } }
try {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Veeam Agent'; Id = 190 } -MaxEvents 500 -ErrorAction Stop
} catch {
    Write-Output 'No finished Veeam Agent backup jobs were found (Veeam Agent for Windows is not installed, or has not run yet).'
    exit 0
}
$groups = $events | Group-Object { if ($_.Message -match "'([^']+)'") { $Matches[1] } else { 'Backup job' } }
foreach ($g in $groups) {
    $runs = @($g.Group | Sort-Object TimeCreated -Descending)
    $last = $runs[0]
    $status = switch ($last.Level) { 4 { 'success' } 3 { 'warning' } 2 { 'failed' } 1 { 'failed' } default { '' } }
    if (-not $status) { Write-Output ('{0}: the event log gives no result for the last run (level {1})' -f $g.Name, $last.Level); continue }
    $ok = $runs | Where-Object { $_.Level -eq 4 -or $_.Level -eq 3 } | Select-Object -First 1
    $text = ("$($last.Message)" -split "[\r\n]+")[0]
    $report = [ordered]@{
        product = 'Veeam Agent'; job = $g.Name; status = $status
        finished_at = Get-Iso $last.TimeCreated; last_success_at = if ($ok) { Get-Iso $ok.TimeCreated } else { $null }
        message = $text.Trim()
    }
    Write-Output ('KJ-BACKUP ' + ($report | ConvertTo-Json -Compress))
    Write-Output ('{0}: {1} at {2}' -f $g.Name, $status, $last.TimeCreated)
}`},
	{"Report backup status: Veeam Backup & Replication", "Reports the jobs of a Veeam Backup & Replication server for backup monitoring, with the reasons Veeam gives for warnings and failures. Backup monitors that collect with the agent run it on the backup server.",
		"Backup", "system", `[]`,
		`# Reports a Veeam Backup & Replication server's jobs to IT-Kajigger: the list of jobs (a KJ-BACKUP-JOBS line, which
# the backup monitor form offers as the job to watch) and each job's last run in the last 30 days (KJ-BACKUP lines),
# with the reasons Veeam gives for warnings and failures. Run it on the backup server.
function Get-Iso($d) { if ($d -and $d -gt [datetime]'2000-01-02') { $d.ToUniversalTime().ToString('o') } else { $null } }
function Get-Clean($text) { (("$text" -replace '<[^>]+>', ' ') -replace '\s+', ' ').Trim() }
function Get-JobType($job) {
    $type = ''
    try { $type = "$($job.TypeToString)" } catch { }
    if (-not $type) { try { $type = "$($job.JobType)" } catch { } }
    $type
}
# The sessions that are a job's runs, in groups: one group for most jobs. Veeam runs a backup copy job through hidden
# jobs, one for each backup it copies, and files the sessions under those (named "<copy job>\<source job>"), so a
# copy job gets a group for each. Its own sessions count only when there are none of these.
function Get-RunGroups($job, $sessions) {
    if ((Get-JobType $job) -match 'Copy' -or "$($job.JobType)" -match 'Copy') {
        $childIds = @()
        try { $childIds = @($job.FindChildJobs() | ForEach-Object { "$($_.Id)" } | Where-Object { $_ }) } catch { }
        $prefix = "$($job.Name)\"
        $children = @($sessions | Where-Object { $childIds -contains "$($_.JobId)" })
        if ($children.Count -eq 0) {
            $children = @($sessions | Where-Object { "$($_.JobName)".StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
        }
        if ($children.Count -eq 0) {
            $children = @(foreach ($id in $childIds) {
                try { [Veeam.Backup.Core.CBackupSession]::GetByJob([guid]$id) | Where-Object { $_.CreationTime -gt $since } } catch { }
            })
        }
        if ($children.Count -gt 0) { return @($children | Group-Object { "$($_.JobId)" }) }
    }
    @($sessions | Where-Object { "$($_.JobId)" -eq "$($job.Id)" } | Group-Object { "$($_.JobId)" })
}
# Why a run warned or failed: the session's details and each VM or computer that warned or failed with its reason;
# else the warnings and errors in the session's log; else its description.
function Get-Reasons($session) {
    $parts = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($task in @(Get-VBRTaskSession -Session $session -ErrorAction Stop -WarningAction SilentlyContinue)) {
            $taskStatus = "$($task.Status)"
            if ($taskStatus -ne 'Warning' -and $taskStatus -ne 'Failed') { continue }
            $why = ''
            try { $why = Get-Clean $task.Info.Reason } catch { }
            $parts.Add(('{0}: {1}{2}' -f $task.Name, $taskStatus.ToLower(), $(if ($why) { ', ' + $why } else { '' })))
        }
    } catch { }
    try {
        $details = Get-Clean $session.GetDetails()
        if ($details -and @($parts | Where-Object { $_.Contains($details) }).Count -eq 0) { $parts.Insert(0, $details) }
    } catch { }
    if ($parts.Count -eq 0) {
        try {
            foreach ($record in @($session.Logger.GetLog().UpdatedRecords)) {
                if ("$($record.Status)" -match 'Warning|Failed') { $title = Get-Clean $record.Title; if ($title) { $parts.Add($title) } }
            }
        } catch { }
    }
    if ($parts.Count -eq 0) { $description = Get-Clean $session.Description; if ($description) { $parts.Add($description) } }
    $text = @($parts | Select-Object -Unique) -join '; '
    if ($text.Length -gt 900) { $text = $text.Substring(0, 897) + '...' }
    $text
}
try {
    Import-Module Veeam.Backup.PowerShell -ErrorAction Stop -WarningAction SilentlyContinue
} catch {
    try { Add-PSSnapin VeeamPSSnapin -ErrorAction Stop } catch {
        Write-Output 'The Veeam Backup & Replication PowerShell module is not installed on this device.'
        exit 0
    }
}
$jobs = @(Get-VBRJob -WarningAction SilentlyContinue | Sort-Object Name)
$list = @(foreach ($job in $jobs) { [pscustomobject]@{ name = "$($job.Name)"; type = (Get-JobType $job); scheduled = [bool]$job.IsScheduleEnabled } })
Write-Output ('KJ-BACKUP-JOBS ' + (@{ product = 'Veeam Backup & Replication'; jobs = $list } | ConvertTo-Json -Compress -Depth 4))
if ($jobs.Count -eq 0) { Write-Output 'No Veeam jobs were found.'; exit 0 }
$since = (Get-Date).AddDays(-30)
$sessions = @(Get-VBRBackupSession | Where-Object { $_.CreationTime -gt $since })
foreach ($job in $jobs) {
    # Each group's latest run and latest good run.
    $runs = @(foreach ($group in @(Get-RunGroups $job $sessions)) {
        $mine = @($group.Group | Sort-Object CreationTime -Descending)
        $last = $mine[0]
        $state = "$($last.State)"
        [pscustomobject]@{
            session = $last; state = $state
            name = "$($last.JobName)".Split('\')[-1]
            ok = $mine | Where-Object { "$($_.Result)" -eq 'Success' -or "$($_.Result)" -eq 'Warning' } | Select-Object -First 1
            status = switch ("$($last.Result)") { 'Success' { 'success' } 'Warning' { 'warning' } 'Failed' { 'failed' } default { if ($state -eq 'Working') { 'running' } else { '' } } }
        }
    })
    if ($runs.Count -eq 0) {
        if ($job.IsScheduleEnabled) { Write-Output ('{0}: no run in the last 30 days' -f $job.Name) }
        continue
    }
    # The job is as bad as its worst group; a group still running leaves the job running unless another one failed.
    $status = ''
    foreach ($s in 'failed', 'running', 'warning', 'success') { if (@($runs | Where-Object { $_.status -eq $s }).Count -gt 0) { $status = $s; break } }
    if (-not $status) { Write-Output ('{0}: the last run ended without a result ({1})' -f $job.Name, $runs[0].state); continue }
    $finished = @($runs | Where-Object { $_.status -and $_.status -ne 'running' })
    $timed = if ($status -eq 'running') { @($runs | Where-Object { $_.status -eq 'running' }) } else { $finished }
    $start = ($timed | ForEach-Object { $_.session.CreationTime } | Sort-Object | Select-Object -First 1)
    $end = if ($status -ne 'running') { $timed | ForEach-Object { $_.session.EndTime } | Sort-Object -Descending | Select-Object -First 1 } else { $null }
    # The last success of the whole job is that of the group whose last success is oldest.
    $ok = if (@($runs | Where-Object { -not $_.ok }).Count -eq 0) { $runs | ForEach-Object { $_.ok.EndTime } | Sort-Object | Select-Object -First 1 } else { $null }
    $message = if ($status -eq 'warning' -or $status -eq 'failed') {
        @($runs | Where-Object { $_.status -eq 'warning' -or $_.status -eq 'failed' } | Sort-Object status | ForEach-Object {
            $why = Get-Reasons $_.session
            if ($runs.Count -gt 1) { '{0}: {1}' -f $_.name, $(if ($why) { $why } else { $_.status }) } else { $why }
        }) -join '; '
    } else { Get-Clean $timed[0].session.Description }
    if ($message.Length -gt 900) { $message = $message.Substring(0, 897) + '...' }
    $report = [ordered]@{
        product = 'Veeam Backup & Replication'; job = "$($job.Name)"; status = $status
        started_at = Get-Iso $start
        finished_at = Get-Iso $end
        last_success_at = Get-Iso $ok
        duration_seconds = if ($end -and $end -gt $start) { [int]($end - $start).TotalSeconds } else { $null }
        message = $message
    }
    Write-Output ('KJ-BACKUP ' + ($report | ConvertTo-Json -Compress))
    Write-Output ('{0}: {1}' -f $job.Name, $status)
}`},
	{"Report backup status: SQL Server", "Reports SQL Server Agent jobs and each database's last full or differential backup for backup monitoring. Run it on the SQL Server.",
		"Backup", "system", `[]`,
		`# Reports SQL Server backups to IT-Kajigger with KJ-BACKUP lines: the last run of each enabled SQL Server Agent job,
# and each database's last full or differential backup (job "Database <name>"), then lists them on a KJ-BACKUP-JOBS
# line, which the backup monitor form offers as the job to watch. The agent runs as SYSTEM, which
# needs read access to msdb: membership in SQLAgentReaderRole, which may run sp_help_job and sp_help_jobhistory for
# every job, and SELECT on msdb.dbo.backupset (the backup monitor's setup has the script that grants both).
function Get-Iso($d) { if ($d -is [datetime] -and $d -gt [datetime]'2000-01-02') { $d.ToUniversalTime().ToString('o') } }
function Send-Line($report) { Write-Output ('KJ-BACKUP ' + ($report | ConvertTo-Json -Compress)) }
# SQL Server Agent keeps times of day and durations as HHmmss numbers and dates as yyyyMMdd, in the server's time zone.
function Get-Seconds($hms) { $n = [int]$hms; [int][math]::Floor($n / 10000) * 3600 + ([int][math]::Floor($n / 100) % 100) * 60 + ($n % 100) }
function Get-AgentTime($date, $time) {
    $d = [int]$date
    if ($d -lt 19000101) { return $null }
    try {
        $day = New-Object DateTime -ArgumentList ([int][math]::Floor($d / 10000)), ([int][math]::Floor($d / 100) % 100), ($d % 100), 0, 0, 0, ([DateTimeKind]::Local)
        return $day.AddSeconds((Get-Seconds $time))
    } catch { return $null }
}
$services = @(Get-Service -Name 'MSSQLSERVER', 'MSSQL$*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' })
if ($services.Count -eq 0) { Write-Output 'No running SQL Server instance was found on this device.'; exit 0 }
# The jobs and databases, for the KJ-BACKUP-JOBS line (sent when at least one instance could be read).
$list = New-Object System.Collections.Generic.List[object]
$readAny = $false
foreach ($svc in $services) {
    $instance = if ($svc.Name -eq 'MSSQLSERVER') { '' } else { $svc.Name.Substring(6) }
    $server = if ($instance) { '.\' + $instance } else { '.' }
    $suffix = if ($instance) { ' (' + $instance + ')' } else { '' }
    $conn = New-Object System.Data.SqlClient.SqlConnection ('Server={0};Database=msdb;Integrated Security=True;Connect Timeout=15;Application Name=IT-Kajigger' -f $server)
    try { $conn.Open(); $readAny = $true } catch { Write-Output ('{0}: cannot connect: {1}' -f $server, $_.Exception.Message); continue }
    function Get-Rows([string]$sql, [hashtable]$params = @{}) {
        $cmd = $conn.CreateCommand(); $cmd.CommandText = $sql; $cmd.CommandTimeout = 120
        foreach ($k in $params.Keys) { [void]$cmd.Parameters.AddWithValue($k, $params[$k]) }
        $table = New-Object System.Data.DataTable
        $table.Load($cmd.ExecuteReader())
        return ,$table
    }
    try {
        # Each job's outcome rows (step 0), newest first: the last run, and the last one that succeeded.
        foreach ($job in (Get-Rows 'exec msdb.dbo.sp_help_job @enabled = 1').Rows) {
            $list.Add([pscustomobject]@{ name = "$($job.name)$suffix"; type = 'SQL Server Agent job'; scheduled = ([int]$job.has_schedule -gt 0) })
            $runs = @((Get-Rows "exec msdb.dbo.sp_help_jobhistory @job_id = @id, @mode = N'FULL'" @{ '@id' = $job.job_id }).Rows |
                Where-Object { [int]$_.step_id -eq 0 } | Sort-Object { [int]$_.instance_id } -Descending)
            if ($runs.Count -eq 0) { continue }
            $last = $runs[0]
            $ok = @($runs | Where-Object { [int]$_.run_status -eq 1 }) | Select-Object -First 1
            $seconds = Get-Seconds $last.run_duration
            $status = switch ([int]$last.run_status) { 1 { 'success' } 0 { 'failed' } 3 { 'warning' } default { 'running' } }
            $started = Get-AgentTime $last.run_date $last.run_time
            $okAt = if ($ok) { Get-AgentTime $ok.run_date $ok.run_time } else { $null }
            $msg = ("$($last.message)" -replace '\s+', ' ').Trim()
            if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
            $report = [ordered]@{ product = 'SQL Server'; job = "$($job.name)$suffix"; status = $status; started_at = Get-Iso $started
                finished_at = if ($status -ne 'running' -and $started) { Get-Iso $started.AddSeconds($seconds) } else { $null }
                last_success_at = if ($okAt) { Get-Iso $okAt.AddSeconds((Get-Seconds $ok.run_duration)) } else { $null }
                duration_seconds = $seconds; message = $msg }
            Send-Line $report
            Write-Output ('{0}: {1}' -f $report.job, $status)
        }
    } catch {
        Write-Output ('{0}: cannot read SQL Server Agent jobs ({1}). The agent needs SQLAgentReaderRole in msdb; see the backup monitor setup.' -f $server, $_.Exception.Message)
    }
    try {
        $dbs = Get-Rows @'
select d.name, max(case when b.type in ('D', 'I') then b.backup_finish_date end) as last_backup,
    max(case when b.type = 'D' then b.backup_finish_date end) as last_full
from sys.databases d left join msdb.dbo.backupset b on b.database_name = d.name and b.is_copy_only = 0
where d.name <> 'tempdb' and d.state = 0 and d.source_database_id is null
group by d.name
'@
        foreach ($row in $dbs.Rows) {
            $job = "Database $($row.name)$suffix"
            $list.Add([pscustomobject]@{ name = $job; type = 'Database' })
            if ($row.last_backup -is [datetime]) {
                $full = if ($row.last_full -is [datetime]) { 'last full backup {0:yyyy-MM-dd HH:mm}' -f $row.last_full } else { 'no full backup on record' }
                Send-Line ([ordered]@{ product = 'SQL Server'; job = $job; status = 'success'; finished_at = Get-Iso $row.last_backup; message = "Backed up; $full" })
            } else {
                Send-Line ([ordered]@{ product = 'SQL Server'; job = $job; status = 'failed'; message = 'No full or differential backup is on record.' })
            }
            Write-Output ('{0}: last backup {1}' -f $job, $row.last_backup)
        }
    } catch {
        Write-Output ('{0}: cannot read backup history ({1}). The agent needs SELECT on msdb.dbo.backupset; see the backup monitor setup.' -f $server, $_.Exception.Message)
    } finally { $conn.Close() }
}
if ($readAny) { Write-Output ('KJ-BACKUP-JOBS ' + (@{ product = 'SQL Server'; jobs = $list.ToArray() } | ConvertTo-Json -Compress -Depth 4)) }`},
}

// seedDefaults creates the default policies and built-in scripts on a fresh install.
func (m *module) seedDefaults(ctx context.Context) error {
	// Two servers starting together on a new database take turns, so neither adds the defaults twice.
	conn, err := m.a.DB.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `select pg_advisory_lock(hashtext('kajigger:seed-rmm'))`); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `select pg_advisory_unlock(hashtext('kajigger:seed-rmm'))`)
	}()
	var policies int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from policies`).Scan(&policies); err != nil {
		return err
	}
	if policies == 0 {
		for _, p := range []struct{ name, desc, class, cfg string }{
			{"Windows Workstations", "Default policy for Windows desktops and laptops.", "windows_workstation", workstationPolicy},
			{"Windows Servers", "Default policy for Windows servers.", "windows_server", serverPolicy},
		} {
			// A fresh install's defaults apply to every client: they go on the global level.
			if _, err := m.a.DB.Exec(ctx, `with p as (insert into policies(name, description, device_class, config) values($1,$2,$3,$4::text::jsonb) returning id)
				insert into folder_policies(folder_id, policy_id, position)
				select g.id, p.id, (select count(*) from folder_policies o where o.folder_id = g.id) from p, device_folders g where g.kind = 'global'`,
				p.name, p.desc, p.class, p.cfg); err != nil {
				return err
			}
		}
	}
	m.resolveOldSoftwareAlerts(ctx)
	if err := m.addNewGhostPanels(ctx, policies == 0); err != nil {
		return err
	}
	if err := m.seedChocoCatalog(ctx); err != nil {
		return err
	}
	// Built-in scripts are added once each, by name: a release that adds one adds it to existing installs too, and
	// one that was archived or edited is left alone. A release that fixes one updates the copies nobody changed
	// (builtinScriptsBefore).
	for _, s := range builtinScripts {
		if _, err := m.a.DB.Exec(ctx, `insert into scripts(name, description, category, language, os, content, default_run_as, variables, builtin)
			select $1,$2,$3,'powershell','windows',$4,$5,$6::text::jsonb,true where not exists (select 1 from scripts where name = $1)`,
			s.name, s.description, s.category, s.content, s.runAs, s.variables); err != nil {
			return err
		}
		if err := m.updateBuiltinScript(ctx, s.name, s.content, builtinScriptsBefore[s.name]); err != nil {
			return err
		}
	}
	return nil
}

// updateBuiltinScript gives the built-in script name the current content when its copy is still one that an earlier
// release shipped (before: SHA-256 of those contents), keeping the old content in its history.
func (m *module) updateBuiltinScript(ctx context.Context, name, content string, before []string) error {
	if len(before) == 0 {
		return nil
	}
	_, err := m.a.DB.Exec(ctx, `with old as (select id, content from scripts
			where lower(name) = lower($1) and builtin and archived_at is null
				and encode(sha256(convert_to(content, 'UTF8')), 'hex') = any($3::text[])),
		kept as (insert into script_versions(script_id, content) select id, content from old)
		update scripts s set content = $2, updated_at = now() from old where s.id = old.id`, name, content, before)
	return err
}
