package rmm

import "strings"

// Backup source presets: what produces the backup, how its results can arrive, the rules that read them, and the
// setup steps (with sample scripts) shown for a monitor. The formats come from vendor documentation where it states
// them; where a vendor does not document its email wording the rules look for the usual words, and the monitor's
// rule tester shows what a real message turns into.

type backupStep struct {
	Title string `json:"title,omitempty"`
	Text  string `json:"text"`
	Code  string `json:"code,omitempty"`
	Lang  string `json:"lang,omitempty"` // powershell | bash | sql | json | text
	File  string `json:"file,omitempty"` // suggested file name for the code
}

type backupSource struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Platform string `json:"platform"` // Windows | Linux | Appliance | Cloud | Any
	Summary  string `json:"summary"`
	// Channels the source can use, the recommended one first.
	Channels []string `json:"channels"`
	// JobLabel and JobHint explain what the monitor's job match is for this product.
	JobLabel string `json:"job_label"`
	JobHint  string `json:"job_hint"`
	// Schedule is the default for new monitors.
	Schedule backupSchedule `json:"schedule"`

	Email   *backupRuleSet `json:"email,omitempty"`
	Webhook *backupRuleSet `json:"webhook,omitempty"`
	SNMP    *backupRuleSet `json:"snmp,omitempty"`
	// Detect rules recognize this product's messages that no monitor claimed (any one matching), so the unmatched
	// list can say what they are.
	EmailDetect []backupRule `json:"-"`
	SNMPDetect  []backupRule `json:"-"`
	// AgentScript is the built-in report script the agent runs; AgentProduct is the product its KJ-BACKUP lines name.
	AgentScript  string `json:"agent_script,omitempty"`
	AgentProduct string `json:"agent_product,omitempty"`
	// ListsJobs: the report script also lists the product's jobs (a KJ-BACKUP-JOBS line), so the monitor form can
	// offer them. See backup_jobs.go.
	ListsJobs bool `json:"lists_jobs,omitempty"`
	// OnePer says, by channel, what needs a monitor of its own because the messages do not tell it apart. The form and
	// the Setup tab show it.
	OnePer map[string]string `json:"one_per,omitempty"`

	Setup map[string][]backupStep `json:"-"`
}

func (s *backupSource) rules(channel string) *backupRuleSet {
	switch channel {
	case "email":
		return s.Email
	case "webhook":
		return s.Webhook
	case "snmp":
		return s.SNMP
	}
	return nil
}

func (s *backupSource) supports(channel string) bool {
	for _, c := range s.Channels {
		if c == channel {
			return true
		}
	}
	return false
}

// partOf is a rule set's PartField.
func partOf(fields string) *string { return &fields }

func bkRule(field, op, value string) backupRule {
	return backupRule{Field: field, Op: op, Value: value}
}

var (
	daily       = backupSchedule{Type: "interval", Hours: 26}
	problemOnly = backupSchedule{Type: "failures", Hours: 24}
)

// webhookStandard reads the payload the sample scripts send: status, job, message, host, and times.
func webhookStandard() *backupRuleSet {
	return &backupRuleSet{
		Failure:      []backupRule{bkRule("status", "matches", `^\s*(fail|failed|failure|error|errored|critical)\s*$`)},
		Warning:      []backupRule{bkRule("status", "matches", `^\s*(warn|warning|partial|partially completed)\s*$`)},
		Running:      []backupRule{bkRule("status", "matches", `^\s*(running|started|start|in progress|working)\s*$`)},
		Success:      []backupRule{bkRule("status", "matches", `^\s*(success|succeeded|successful|ok|completed|complete|done)\s*$`)},
		Otherwise:    "warning",
		JobField:     "job",
		PartField:    partOf("host"),
		MessageField: "message",
	}
}

const (
	failureWords = `fail(?:ed|ure|s)?|error(?:s|ed)?|unsuccessful|did not (?:start|complete)|could not|unable to|aborted|critical`
	warningWords = `warnings?|partial(?:ly)?|completed with errors|skipped`
)

// keywords is a rule set for messages with no fixed format: failure, warning, and success words anywhere.
func keywords(field string) *backupRuleSet {
	return &backupRuleSet{
		Failure:      []backupRule{bkRule(field, "matches", `\b(`+failureWords+`)\b`)},
		Warning:      []backupRule{bkRule(field, "matches", `\b(`+warningWords+`)\b`)},
		Success:      []backupRule{bkRule(field, "matches", `\b(success(ful(ly)?)?|succeeded|completed|complete|finished|ok)\b`)},
		Otherwise:    "warning",
		MessageField: "subject|message|body",
	}
}

// proxmoxWebhook reads a Proxmox notification target's JSON body (see the setup steps): severity is error for a
// failure and info otherwise.
func proxmoxWebhook(types, jobField, partFields string) *backupRuleSet {
	return &backupRuleSet{
		Only:         []backupRule{bkRule("fields.type", "matches", types)},
		Failure:      []backupRule{bkRule("severity", "equals", "error")},
		Warning:      []backupRule{bkRule("severity", "equals", "warning")},
		Success:      []backupRule{bkRule("severity", "matches", `^(info|notice)$`)},
		Otherwise:    "warning",
		JobField:     jobField,
		PartField:    partOf(partFields),
		MessageField: "title|message",
	}
}

const proxmoxBody = `{
  "title": {{ json title }},
  "message": {{ json message }},
  "severity": {{ json severity }},
  "timestamp": {{ timestamp }},
  "fields": {{ json fields }}
}`

const (
	// "Verify Datastore 'store1' successful": the kind of job (a sync with its remote), and the job's ID when the body
	// has it.
	proxmoxTask = `\A(.+?)(?:\s+datastore)?\s+'[^']+'\s+(?:successful|failed)\b(?:[\s\S]*?^\s*Job ID:\s*(\S+))?`
	// Synology does not document its wording, so nothing but the task's name is read from it, and the name ends before the
	// words that say how the task went: a success has to find the task that failed.
	synologyTask = `(?:backup task|task)\s+\[?([^\]\n]+?)\]?\s+(?:on\s|has\s|was\s|is\s|could not\s|cannot\s|did not\s|(?:\w+ly\s+)?(?:failed|completed))`
	// A finished check, rotation, or restore is no backup, so it counts apart. A message with a problem never does: the
	// next good backup ends it.
	synologyOther  = `(?s)\A(?:.*\b(?:` + failureWords + `|` + warningWords + `)\b|.*?\b(integrity check|version rotation|restore task)\b)`
	synologyOnePer = "Synology does not document its messages, so a task's name may not be read and several tasks can count as one. Use one monitor per task on each NAS, and test its rules with a real message."

	// Datto does not document its wording either. A message that names a backup that failed counts for the machine's
	// backup, whatever it says about a screenshot; every word here is also in the failure rule. A warning and a
	// screenshot count apart, so neither ends the alert of a failed backup.
	dattoFailed = `unable to back ?up|backup failed|backup of (?:[^.\n]|\.\S){1,200}? failed|critical error|has not been taken`
	dattoOther  = `(?s)\A(?:.*\b(?:` + dattoFailed + `)\b|.*?\b(warning|missed)\b|.*?\b(verification)\s+(?:failed|succeeded)\b)`

	// Acronis sends alerts about malware, patches, and validation to the same address, for the same device and plan. Its
	// subject is the alert's name, "Device: ", and "Plan: ", where the names can contain "backup" too. So a message counts
	// only when the alert's name, or a line of the text, begins with the backup and says how it went.
	acronisName  = `\A\s*(?:(?:fwd?|re):\s*)*(?:[^\n:]*(?:[\])|,;-][ \t]+|[\[(]))?(?:the[ \t]+)?`
	acronisLine  = `^\W*(?:(?:the|your)[ \t]+)?`
	acronisJob   = `back ?ups?(?:[ \t:=-]+(?:plan|task|job|activity|status|result|is|was|has|been|(?:of|on|for)[ \t]+\S+|'[^'\n]*'|"[^"\n]*"))*`
	acronisGood  = acronisJob + `[ \t:=-]+(?:succeeded\b|successfully[ \t]+(?:completed|finished|created)\b|(?:completed|finished|ended)[ \t]+successfully\b|success(?:ful)?` + acronisEnd + `)`
	acronisEnd   = `[ \t]*(?:device:|[^\pL \t]|$)`
	acronisState = acronisJob + `[ \t]+(?:is|was|has|did|status|succeeded|completed|finished|ended|cancell?ed)\b`
)

var backupSources = []*backupSource{
	{
		Key: "veeam_br", Name: "Veeam Backup & Replication", Platform: "Windows",
		Summary:  "Backup jobs on a Veeam backup server: by email, SNMP trap, a post-job PowerShell script, or the agent on the backup server.",
		Channels: []string{"email", "webhook", "snmp", "agent"},
		JobLabel: "Job name", JobHint: "The job name exactly as the Veeam console shows it. Leave it empty to take every job on the server: one monitor for all of them, as healthy as its worst job.",
		OnePer:   map[string]string{"email": "Veeam's email does not name the backup server. If two servers have jobs with the same name, use one monitor per server."},
		Schedule: daily,
		Email: &backupRuleSet{
			Failure:    []backupRule{bkRule("subject", "matches", `^\s*\[failed\]`)},
			Warning:    []backupRule{bkRule("subject", "matches", `^\s*\[warning\]`)},
			Success:    []backupRule{bkRule("subject", "matches", `^\s*\[success\]`)},
			Otherwise:  "warning",
			JobField:   "subject",
			JobPattern: `^\s*\[[a-z]+\]\s+(.+?)(?:\s+\(\d+[^)]*\).*)?\s*$`,
			// The name ends before the count in "(3 objects)", and so before the year in "SQL (2019) (3 objects)".
			PartField:    partOf("subject"),
			PartPattern:  `^\s*\[[a-z]+\]\s+.+?\s+\((\d+[^)\s]*)\)\s*(.*?)\s*\(\d+\s+\pL[^)]*\)`,
			MessageField: "subject",
		},
		EmailDetect: []backupRule{bkRule("subject", "matches", `^\s*\[(success|warning|failed)\]\s`)},
		Webhook:     webhookStandard(),
		SNMP: &backupRuleSet{
			// Job traps carry the job name (.102) and result (.103); per-machine traps also carry .107 and are skipped.
			Only:         []backupRule{bkRule("1.3.6.1.4.1.31023.1.1.103", "present", ""), bkRule("1.3.6.1.4.1.31023.1.1.107", "absent", "")},
			Failure:      []backupRule{bkRule("1.3.6.1.4.1.31023.1.1.103", "matches", `^fail`)},
			Warning:      []backupRule{bkRule("1.3.6.1.4.1.31023.1.1.103", "matches", `^warn`)},
			Success:      []backupRule{bkRule("1.3.6.1.4.1.31023.1.1.103", "matches", `^succe`)},
			Otherwise:    "warning",
			JobField:     "1.3.6.1.4.1.31023.1.1.102",
			PartField:    partOf("source"),
			MessageField: "1.3.6.1.4.1.31023.1.1.104|1.3.6.1.4.1.31023.1.1.103",
		},
		SNMPDetect:  []backupRule{bkRule("1.3.6.1.4.1.31023.1.1.102", "present", "")},
		AgentScript: "Report backup status: Veeam Backup & Replication", AgentProduct: "Veeam Backup & Replication", ListsJobs: true,
		Setup: map[string][]backupStep{
			"email": {
				{Text: `In the Veeam console, edit the job "{{JOB}}" > Storage > Advanced > Notifications. Turn on "Send email notifications to the following recipients" and enter {{EMAIL}}. Keep the default subject ([%JobResult%] %JobName% ...): these rules read the result and job name from it.`},
				{Text: `To send every job's email to one address instead (Options > E-mail Settings), use the shared backup address {{SHARED}} and set this monitor's sender to the backup server's From address; the job name in the subject picks the monitor.`},
			},
			"webhook": {
				{Title: "Save the report script on the backup server", Text: `Save this as C:\ProgramData\IT-Kajigger\{{FILE}}.ps1 on the Veeam backup server.`, Lang: "powershell", File: "{{FILE}}.ps1", Code: veeamBRScript},
				{Title: "Run it after the job", Text: `Edit the job "{{JOB}}" > Storage > Advanced > Scripts. Turn on "Run the following script after the job" and choose C:\ProgramData\IT-Kajigger\{{FILE}}.ps1. Veeam sets the job's result only after its post-job scripts finish, so the script returns at once and reports from the background when the session ends.`},
				{Title: "Or report on a schedule", Text: "Task Scheduler can run the same script every hour instead (or as well): each session is recorded once. Run this in an elevated PowerShell on the backup server.", Lang: "powershell",
					Code: `$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\IT-Kajigger\{{FILE}}.ps1 -Now'
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName 'IT-Kajigger backup report {{CODE}}' -Action $action -Trigger $trigger -User 'SYSTEM' -RunLevel Highest -Force`},
				{Title: "Test it", Text: "Run the script with -Now to report the job's last session right away; it shows on this monitor's history.", Lang: "powershell",
					Code: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\IT-Kajigger\{{FILE}}.ps1 -Now`},
			},
			"snmp": {
				{Text: "In the Veeam console, open the main menu > Options > SNMP Settings and add a receiver: {{HOST}}, port {{PORT}}, community string {{COMMUNITY}}."},
				{Text: `Edit the job "{{JOB}}" > Storage > Advanced > Notifications and turn on "Send SNMP notifications for this job".`},
				{Text: "IT-Kajigger reads the job trap (job name 1.3.6.1.4.1.31023.1.1.102, result .103) and skips the per-machine traps. Veeam sends SNMP v1 and v2c traps."},
			},
			"agent": {
				{Text: `Choose the Veeam backup server as the device that collects. Every few hours the agent runs "Report backup status: Veeam Backup & Replication", which reports every scheduled job; this monitor takes the job named "{{JOB}}" (or every job when the job match is empty).`},
			},
		},
	},
	{
		Key: "veeam_agent_windows", Name: "Veeam Agent for Windows", Platform: "Windows",
		Summary:  "A standalone Veeam Agent on a workstation or server: from its event log (agent or a scheduled task) or its email report.",
		Channels: []string{"agent", "webhook", "email"},
		JobLabel: "Job name", JobHint: "The backup job's name in Veeam Agent. Leave it empty for every job on the computer.",
		OnePer:   map[string]string{"email": "Only the subject from the Setup tab names the computer. With any other subject, use one monitor per computer."},
		Schedule: daily,
		Email: &backupRuleSet{
			Failure:      []backupRule{bkRule("subject", "matches", `^\s*\[failed\]`), bkRule("any", "matches", `finished with (failed|error)`)},
			Warning:      []backupRule{bkRule("subject", "matches", `^\s*\[warning\]`), bkRule("any", "matches", `finished with warning`)},
			Success:      []backupRule{bkRule("subject", "matches", `^\s*\[success\]`), bkRule("any", "matches", `finished with success`)},
			Otherwise:    "warning",
			JobField:     "subject",
			JobPattern:   `^\s*\[[a-z]+\]\s+(?:[^:]+:\s+)?(.+?)\s*$`,
			PartField:    partOf("subject"),
			PartPattern:  `^\s*\[[a-z]+\]\s+([^:]+):\s+\S`,
			MessageField: "subject",
		},
		Webhook:     webhookStandard(),
		AgentScript: "Report backup status: Veeam Agent", AgentProduct: "Veeam Agent",
		Setup: map[string][]backupStep{
			"agent": {
				{Text: `Choose the computer Veeam Agent runs on as the device that collects. The agent runs "Report backup status: Veeam Agent", which reads the Veeam Agent event log (event 190: job finished).`},
			},
			"webhook": {
				{Title: "Save the report script", Text: `Save this as C:\ProgramData\IT-Kajigger\{{FILE}}.ps1 on the computer.`, Lang: "powershell", File: "{{FILE}}.ps1", Code: veeamAgentScript},
				{Title: "Run it when a backup finishes", Text: "In an elevated PowerShell, add a scheduled task that runs the script whenever Veeam Agent logs event 190 (backup job finished).", Lang: "powershell",
					Code: `schtasks.exe /Create /F /RU SYSTEM /RL HIGHEST /TN "IT-Kajigger\Backup report {{CODE}}" /SC ONEVENT /EC "Veeam Agent" /MO "*[System[(EventID=190)]]" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\IT-Kajigger\{{FILE}}.ps1"`},
				{Title: "Test it", Text: "Run the script by hand to report the last finished backup.", Lang: "powershell",
					Code: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\IT-Kajigger\{{FILE}}.ps1`},
			},
			"email": {
				{Text: "In Veeam Agent, open Settings > E-mail notifications, turn them on, and send to {{EMAIL}}. Set the subject to [%JobResult%] %ComputerName%: %JobName% so these rules can read it, and notify on success too, so a missing success shows as missed. Leave dates and times out of the subject: they would make every email a job of its own."},
			},
		},
	},
	{
		Key: "veeam_agent_linux", Name: "Veeam Agent for Linux", Platform: "Linux",
		Summary:  "A standalone Veeam Agent for Linux job, reported by a post-job script. (Agents managed by a backup server report through Veeam Backup & Replication.)",
		Channels: []string{"webhook"},
		JobLabel: "Job name", JobHint: "The job name as veeamconfig job list shows it.",
		Schedule: daily,
		Webhook:  webhookStandard(),
		Setup: map[string][]backupStep{
			"webhook": {
				{Title: "Save the report script", Text: "Save this as /usr/local/bin/{{FILE}}.sh on the Linux computer and make it executable (chmod 755). It needs curl.", Lang: "bash", File: "{{FILE}}.sh", Code: veeamLinuxScript},
				{Title: "Run it after the job", Text: `Set it as the job's post-job script (veeamconfig ui > the job > Advanced > Scripts, or veeamconfig job edit). Veeam has not finished the session while the script runs, so it waits in the background for the session to end. Check that veeamconfig session list on your version shows the job name and result on one line. The script finds the job by its name, so no other job's name may contain it as a word ("Daily" and "Daily full").`},
				{Title: "Test it", Text: "Run it with --now to report the last session right away.", Lang: "bash", Code: `/usr/local/bin/{{FILE}}.sh --now`},
			},
		},
	},
	{
		Key: "windows_server_backup", Name: "Windows Server Backup", Platform: "Windows",
		Summary:  "The built-in Windows Server Backup: read by the agent, or reported by a scheduled task when a backup finishes.",
		Channels: []string{"agent", "webhook"},
		JobLabel: "Job name", JobHint: `Windows Server Backup has one scheduled backup; leave this empty. A backup started by hand counts as well, because Windows tells only how the last one went.`,
		Schedule:    daily,
		Webhook:     webhookStandard(),
		AgentScript: "Report backup status: Windows Server Backup", AgentProduct: "Windows Server Backup",
		Setup: map[string][]backupStep{
			"agent": {
				{Text: `Choose the server as the device that collects. The agent runs "Report backup status: Windows Server Backup", which reads the last backup's result (Get-WBSummary).`},
			},
			"webhook": {
				{Title: "Save the report script", Text: `Save this as C:\ProgramData\IT-Kajigger\{{FILE}}.ps1 on the server.`, Lang: "powershell", File: "{{FILE}}.ps1", Code: wsbScript},
				{Title: "Run it when a backup finishes", Text: "In an elevated PowerShell, add a scheduled task that runs the script when Windows Server Backup logs that a backup finished, failed, or was canceled.", Lang: "powershell",
					Code: `schtasks.exe /Create /F /RU SYSTEM /RL HIGHEST /TN "IT-Kajigger\Backup report {{CODE}}" /SC ONEVENT /EC Microsoft-Windows-Backup /MO "*[System[(EventID=4 or EventID=5 or EventID=8 or EventID=9 or EventID=14 or EventID=19 or EventID=20 or EventID=49 or EventID=50 or EventID=517 or EventID=521 or EventID=561)]]" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\IT-Kajigger\{{FILE}}.ps1"`},
				{Title: "Test it", Text: "Run the script by hand to report the last backup.", Lang: "powershell", Code: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\IT-Kajigger\{{FILE}}.ps1`},
			},
		},
	},
	{
		Key: "sql_server", Name: "Microsoft SQL Server", Platform: "Windows",
		Summary:  "SQL Server Agent backup jobs and database backups: by job steps that call a webhook, the job's notification email, or the agent reading msdb.",
		Channels: []string{"webhook", "agent", "email"},
		JobLabel: "Job or database", JobHint: `The SQL Server Agent job name (for example "DatabaseBackup - USER_DATABASES - FULL"). With the agent you can also watch one database's backups: "Database Sales".`,
		Schedule: daily,
		Email: &backupRuleSet{
			Only:         []backupRule{bkRule("subject", "matches", `SQL Server Job System`)},
			Failure:      []backupRule{bkRule("body", "matches", `^\s*STATUS:\s*failed`)},
			Warning:      []backupRule{bkRule("body", "matches", `^\s*STATUS:\s*cancell?ed`)},
			Success:      []backupRule{bkRule("body", "matches", `^\s*STATUS:\s*succeeded`)},
			Otherwise:    "warning",
			JobField:     "subject",
			JobPattern:   `SQL Server Job System:\s*'(.+?)'\s+completed`,
			PartField:    partOf("subject"),
			PartPattern:  `'\s+completed on\s+\\*(.+?)\s*$`,
			MessageField: "subject",
		},
		EmailDetect: []backupRule{bkRule("subject", "matches", `^SQL Server Job System:`)},
		Webhook:     webhookStandard(),
		AgentScript: "Report backup status: SQL Server", AgentProduct: "SQL Server", ListsJobs: true,
		Setup: map[string][]backupStep{
			"webhook": {
				{Title: "Add report steps to the job", Text: `Run this once in SQL Server Management Studio on the server that runs the job "{{JOB}}". It adds two steps: one reports success after the last step, the other reports a failure when a step fails. Both run powershell.exe as CmdExec steps; if the job's owner is not a sysadmin, give the steps a proxy that may run CmdExec.`, Lang: "sql", File: "{{FILE}}.sql", Code: sqlStepsScript},
				{Title: "Test it", Text: `Start the job (or run this in PowerShell on the server to send a test success; for a named instance, put $env:COMPUTERNAME + '\INSTANCE' as the host, as the steps do).`, Lang: "powershell",
					Code: `Invoke-RestMethod -Method Post -Uri '{{URL}}' -Body @{ status = 'success'; job = '{{JOB}}'; host = $env:COMPUTERNAME; message = 'Test from ' + $env:COMPUTERNAME }`},
			},
			"agent": {
				{Text: `Choose the SQL Server as the device that collects. The agent runs "Report backup status: SQL Server", which reports each SQL Server Agent job's last run and each database's last full or differential backup ("Database <name>").`},
				{Title: "Let the agent read msdb", Text: "The agent runs as SYSTEM, which cannot read job history by default. Run this once on each SQL Server instance.", Lang: "sql", Code: sqlGrantScript},
			},
			"email": {
				{Text: "Set up Database Mail on the server, then run this to add an operator with this monitor's address and have the job email it every time it completes (successes too, so a missing success shows as missed).", Lang: "sql",
					Code: `EXEC msdb.dbo.sp_add_operator @name = N'IT-Kajigger {{CODE}}', @email_address = N'{{EMAIL}}';
EXEC msdb.dbo.sp_update_job @job_name = N'{{JOB}}', @notify_level_email = 3, @notify_email_operator_name = N'IT-Kajigger {{CODE}}';`},
				{Text: `The job email says only "completed" in the subject; these rules read STATUS: Succeeded, Failed, or Canceled from the body.`},
			},
		},
	},
	{
		Key: "proxmox_ve", Name: "Proxmox VE backups (vzdump)", Platform: "Linux",
		Summary:  "Scheduled backup jobs on a Proxmox VE cluster: by its webhook notification target (8.3 and later) or its email.",
		Channels: []string{"webhook", "email"},
		JobLabel: "Job ID", JobHint: "The backup job's ID (Datacenter > Backup > the job > Job Detail), for example backup-5b8f1a2c-91d3. Leave it empty to take every backup job on the cluster. With email, it is the node's full name. Backups started by hand have no ID: those of a node count as one.",
		OnePer:   map[string]string{"email": "Proxmox's email names the node but not the backup job, so all jobs of a node count as one. If a node has several backup jobs, use one monitor per job, each with its own address, or the webhook, which names the job."},
		Schedule: daily,
		Webhook:  proxmoxWebhook(`^vzdump$`, "fields.job-id|fields.hostname", "fields.hostname"),
		Email: &backupRuleSet{
			Only:         []backupRule{bkRule("subject", "matches", `vzdump backup status`)},
			Failure:      []backupRule{bkRule("subject", "matches", `backup failed`)},
			Success:      []backupRule{bkRule("subject", "matches", `backup successful`)},
			Otherwise:    "warning",
			JobField:     "subject",
			JobPattern:   `vzdump backup status \(([^)]+)\)`,
			MessageField: "subject",
		},
		EmailDetect: []backupRule{bkRule("subject", "matches", `^vzdump backup status`)},
		Setup: map[string][]backupStep{
			"webhook": {
				{Title: "Add a webhook target", Text: "In the Proxmox VE web interface: Datacenter > Notifications > Notification Targets > Add > Webhook. Name: kajigger-{{CODE}}. Method: POST. URL: {{URL}}. Add the header Content-Type: application/json, and paste this as the body."},
				{Lang: "json", Code: proxmoxBody, Text: "Body:"},
				{Title: "Send backup notifications to it", Text: `Under Notification Matchers, add a matcher that sends to kajigger-{{CODE}} when the field "type" is vzdump{{JOB_CLAUSE}}.`},
				{Title: "Notify on success too", Text: "Edit the backup job (Datacenter > Backup) and set its notifications to the notification system, sent always rather than only on failure, so successful backups are reported and a missing one shows as missed."},
			},
			"email": {
				{Text: `Send the backup job's notifications to {{EMAIL}} (a sendmail or SMTP notification target with that address, matched to type vzdump), set to notify always. The email names only the node, so with email each monitor follows one node: enter its full name in the job match, or leave it empty. A node with several backup jobs needs one monitor per job, each with its own address.`},
			},
		},
	},
	{
		Key: "proxmox_bs", Name: "Proxmox Backup Server", Platform: "Linux",
		Summary:  "Verify, sync, prune, garbage collection, and tape jobs on a Proxmox Backup Server: by webhook (3.3 and later) or email.",
		Channels: []string{"webhook", "email"},
		JobLabel: "Job ID or datastore", JobHint: "The job's ID (for example v-3fb63f4a-1c12 for a verify job) or, for garbage collection, the datastore name. With email, it is the datastore name for every kind of job. Leave it empty to take every job. Verify, sync, prune, and garbage collection each keep their own state.",
		OnePer:   map[string]string{"email": "Proxmox's email does not name the backup server. If two servers have datastores with the same name, use one monitor per server."},
		Schedule: daily,
		Webhook:  proxmoxWebhook(`^(gc|prune|sync|verify|verification|tape-backup)$`, "fields.job-id|fields.datastore", "fields.type, fields.hostname"),
		Email: &backupRuleSet{
			Failure:      []backupRule{bkRule("subject", "matches", `\bfailed\b`)},
			Success:      []backupRule{bkRule("subject", "matches", `\bsuccessful\s*$`)},
			Otherwise:    "warning",
			JobField:     "subject",
			JobPattern:   `'([^']+)'\s+(?:successful|failed)`,
			PartField:    partOf("any"),
			PartPattern:  proxmoxTask,
			MessageField: "subject",
		},
		EmailDetect: []backupRule{bkRule("subject", "matches", `^(Garbage Collect Datastore|Verify Datastore|Pruning datastore|Sync (remote|local))`)},
		Setup: map[string][]backupStep{
			"webhook": {
				{Title: "Add a webhook target", Text: "In the Proxmox Backup Server web interface: Configuration > Notifications > Targets > Add > Webhook. Name: kajigger-{{CODE}}. Method: POST. URL: {{URL}}. Add the header Content-Type: application/json, and paste this as the body."},
				{Lang: "json", Code: proxmoxBody, Text: "Body:"},
				{Title: "Send job notifications to it", Text: `Add a notification matcher that sends to kajigger-{{CODE}} for the job types to watch (field "type": verify, sync, prune, gc){{JOB_CLAUSE}}. In each datastore's options, set the notification mode to the notification system.`},
			},
			"email": {
				{Text: `Add {{EMAIL}} as an email notification target and match it to the datastore jobs. These rules read "... '<datastore>' successful" or "failed" from the subject; the job match is the datastore name.`},
			},
		},
	},
	{
		Key: "synology", Name: "Synology Active Backup / Hyper Backup", Platform: "Appliance",
		Summary:  "Backup tasks on a Synology NAS: from its email notifications or a custom webhook. Synology does not document the message wording, so test with a real message.",
		Channels: []string{"email", "webhook"},
		JobLabel: "Task name", JobHint: "The backup task's name, as the message has it. Use one monitor per task.",
		OnePer:   map[string]string{"email": synologyOnePer, "webhook": synologyOnePer},
		Schedule: daily,
		Email: func() *backupRuleSet {
			k := keywords("any")
			k.JobField, k.JobPattern = "any", synologyTask
			k.PartField, k.PartPattern = partOf("any"), synologyOther
			return k
		}(),
		Webhook: func() *backupRuleSet {
			k := keywords("any")
			k.JobField, k.JobPattern = "any", synologyTask
			k.PartField, k.PartPattern = partOf("any"), synologyOther
			k.MessageField = "text|any"
			return k
		}(),
		EmailDetect: []backupRule{bkRule("any", "matches", `Active Backup for Business|Hyper Backup`)},
		Setup: map[string][]backupStep{
			"email": {
				{Text: "In DSM: Control Panel > Notification > Email. Add {{EMAIL}} as a recipient, then under Rules (Advanced settings) send the Active Backup for Business and Hyper Backup events: completed, partially completed, and failed."},
			},
			"webhook": {
				{Text: "In DSM: Control Panel > Notification > Push Service > Manage webhooks > Add. Provider: Custom. URL: {{URL}}, method POST. Add a body parameter named text with the value @@FULLTEXT@@ (and the header Content-Type: application/json). Then choose the Active Backup and Hyper Backup events for this webhook."},
				{Text: "DSM sends the notification text as is (sometimes not valid JSON); IT-Kajigger reads it either way. Test the rules with a real message on the Rules tab."},
			},
		},
	},
	{
		Key: "acronis", Name: "Acronis Cyber Protect", Platform: "Cloud",
		Summary:  "Acronis Cyber Protect or Cyber Protect Cloud protection plans, from alert email.",
		Channels: []string{"email"},
		JobLabel: "Device or plan", JobHint: `The device name from the subject ("Device: <name>"). Leave it empty for every device. Each plan of a device keeps its own state.`,
		OnePer:   map[string]string{"email": "Device and plan are read from the default subject. With any other subject, use one monitor per device and plan. Only a message that says how the backup went ends a failure, so an alert can stay open too long: test the rules with a real success message."},
		Schedule: daily,
		Email: &backupRuleSet{
			Failure: []backupRule{bkRule("any", "matches", `\b(backup failed|failed|did not start|is corrupted|corrupt|quota exceeded|error)\b`)},
			Warning: []backupRule{
				bkRule("subject", "matches", acronisName+acronisJob+`(?:[ \t]+(?:succeeded|completed|finished|ended|with))*[ \t]+(?:waiting|interaction required|warnings?)\b`),
				bkRule("any", "matches", acronisName+acronisState+`[^\n]*\n(?s:.*)\bwarnings?\b`),
				bkRule("body", "matches", acronisLine+acronisState+`(?s:.*)\bwarnings?\b|\bwarnings?\b(?s:.*)`+acronisLine+acronisState),
			},
			Success: []backupRule{
				bkRule("subject", "matches", acronisName+`(?:`+acronisGood+`|successful[ \t]+back ?ups?`+acronisEnd+`)`),
				bkRule("subject", "matches", `\A\W*(?:succeeded|successful|success)\W*device:`),
				bkRule("body", "matches", acronisLine+acronisGood),
			},
			Otherwise:    "warning",
			JobField:     "subject",
			JobPattern:   `Device:\s*(.+?)\s+Plan:`,
			PartField:    partOf("subject"),
			PartPattern:  `Plan:\s*(.+?)\s*$`,
			MessageField: "subject",
		},
		EmailDetect: []backupRule{bkRule("subject", "matches", `Device:.+Plan:`)},
		Setup: map[string][]backupStep{
			"email": {
				{Text: "In the protection plan's notification settings (or the user's notification settings in the management portal), send alerts to {{EMAIL}} and turn on notifications for successful backups too, so a missing success shows as missed. Keep the default subject, [Alert] Device: [Device] Plan: [Plan]: the job match reads the device name from it."},
			},
		},
	},
	{
		Key: "datto", Name: "Datto BCDR / Endpoint Backup", Platform: "Appliance",
		Summary:  "Datto SIRIS, ALTO, and Endpoint Backup alert email. Datto sends problems (and screenshot results), not every successful backup, so a problem clears itself after a quiet period.",
		Channels: []string{"email"},
		JobLabel: "Protected machine", JobHint: "The protected machine (agent) name as Datto shows it. Leave it empty for every machine on the appliance.",
		OnePer:   map[string]string{"email": "One monitor can take all of Datto's alerts: a good screenshot does not end the alert of a backup that failed. Datto does not document its messages, so an alert can stay open longer than the problem: until the quiet period ends or, with another schedule, until a message says only that the backup succeeded. Two monitors, one for backup alerts and one for screenshot alerts, are clearer."},
		Schedule: problemOnly,
		Email: &backupRuleSet{
			Only:         []backupRule{bkRule("subject", "not_contains", "weekly backup report"), bkRule("subject", "not_contains", "log digest")},
			Failure:      []backupRule{bkRule("any", "matches", `\b(`+dattoFailed+`|screenshot verification failed|verification failed)\b`)},
			Warning:      []backupRule{bkRule("any", "matches", `\b(backup warning|warning|missed)\b`)},
			Success:      []backupRule{bkRule("any", "matches", `\b(screenshot verification succeeded|verification succeeded|backup (completed|succeeded))\b`)},
			Otherwise:    "ignore",
			JobField:     "any",
			JobPattern:   `(?:unable to back ?up|verification (?:failed|succeeded) for|backup of|Host:)\s*\[?([^\s\].,]+)`,
			PartField:    partOf("any"),
			PartPattern:  dattoOther,
			MessageField: "subject",
		},
		EmailDetect: []backupRule{bkRule("from", "matches", `datto\.com$`)},
		Setup: map[string][]backupStep{
			"email": {
				{Text: "On the appliance (Reporting & Alerting) or in the Partner Portal, add {{EMAIL}} to Backup Warnings, Critical Errors, and Screenshot alerts. To keep screenshots apart, send Screenshot alerts to a second monitor's address instead. Weekly reports and log digests are skipped. Datto emails Endpoint Backup alerts from noreply@datto.com."},
			},
		},
	},
	{
		Key: "cove", Name: "N-able Cove Data Protection", Platform: "Cloud",
		Summary:  "Cove backup status notifications. Cove emails failures and completed-with-errors only, so a problem clears itself after a quiet period.",
		Channels: []string{"email"},
		JobLabel: "Device", JobHint: "The device name, once a job pattern on the Rules tab reads it from the notification. Without one, leave this empty and use one monitor per device.",
		OnePer:   map[string]string{"email": "These rules read no device name from Cove's email, so all devices count as one and one device's result can hide another's failure. Use one monitor per device and send each device's notifications to its own, or set a job pattern on the Rules tab."},
		Schedule: problemOnly,
		Email: &backupRuleSet{
			Failure:      []backupRule{bkRule("any", "matches", `\b(failed|aborted|interrupted|over quota|not started)\b`)},
			Warning:      []backupRule{bkRule("any", "matches", `completed with errors`)},
			Success:      []backupRule{bkRule("any", "matches", `\bcompleted\b`)},
			Otherwise:    "warning",
			MessageField: "subject",
		},
		EmailDetect: []backupRule{bkRule("from", "matches", `backup\.management$`)},
		Setup: map[string][]backupStep{
			"email": {
				{Text: "In the Cove management console: Management > Notifications > add a notification for Backup Status Failed and Completed with errors, sent to {{EMAIL}} on every occurrence, filtered to this customer (or to one device, when each has a monitor of its own)."},
				{Text: "Cove builds the subject itself. After the first email arrives, open it in this monitor's history. With a job pattern that picks the device name out of the subject, one monitor can take every device of the customer, each with its own state."},
			},
		},
	},
	{
		Key: "macrium", Name: "Macrium Reflect", Platform: "Windows",
		Summary:  "Macrium Reflect backup definitions, from their email.",
		Channels: []string{"email"},
		JobLabel: "Backup definition", JobHint: "The backup definition's name. Leave it empty for every definition. Each computer keeps its own state.",
		OnePer:   map[string]string{"email": "Only the subject from the Setup tab names the computer and the definition. With any other subject, use one monitor per computer and definition."},
		Schedule: daily,
		Email: &backupRuleSet{
			Failure:      []backupRule{bkRule("subject", "matches", `^macrium reflect\s+fail`), bkRule("any", "matches", `\bfail(ed|ure)\b`)},
			Warning:      []backupRule{bkRule("subject", "matches", `^macrium reflect\s+warning`)},
			Success:      []backupRule{bkRule("subject", "matches", `^macrium reflect\s+succe`)},
			Otherwise:    "warning",
			JobField:     "subject",
			JobPattern:   `^macrium reflect\s+\w+\s*-\s*.+?\s*-\s*(.+?)\s*$`,
			PartField:    partOf("subject"),
			PartPattern:  `^macrium reflect\s+\w+\s*-\s*(.+?)\s*-\s*.+?\s*$`,
			MessageField: "subject",
		},
		EmailDetect: []backupRule{bkRule("subject", "matches", `^Macrium Reflect`)},
		Setup: map[string][]backupStep{
			"email": {
				{Text: "In Macrium Reflect, open the backup definition's email settings and send success, warning, and failure emails to {{EMAIL}}. Macrium has no default subject: use this one for all three, which these rules read.", Lang: "text",
					Code: `Macrium Reflect {BACKUPSTATUS} - {PCNAME} - {BACKUPDEFINITIONNAME}`},
			},
		},
	},
	{
		Key: "linux_script", Name: "Linux backup script (restic, Borg, rsync, database dumps)", Platform: "Linux",
		Summary:  "Any backup command on Linux, run through a small wrapper that reports its exit code: restic, BorgBackup, rsync, pg_dump, mysqldump, or your own script.",
		Channels: []string{"webhook"},
		JobLabel: "Job name", JobHint: "A name for the backup; the wrapper sends it as entered here.",
		OnePer:   map[string]string{"webhook": "The wrapper reports every command it runs under one job name, so one command's success hides another's failure. Use one monitor per backup command, each with its own wrapper."},
		Schedule: daily,
		Webhook:  webhookStandard(),
		Setup: map[string][]backupStep{
			"webhook": {
				{Title: "Save the wrapper", Text: "Save this as /usr/local/bin/{{FILE}}.sh and make it executable (chmod 755). It needs curl. It runs the backup command you give it, reports the result, and exits with the command's exit code. Exit 0 is success; Borg's 1, rsync's 24, and restic's 3 are warnings; anything else is a failure.", Lang: "bash", File: "{{FILE}}.sh", Code: linuxWrapperScript},
				{Title: "Run your backup through it", Text: "Put the wrapper in front of the backup command, in cron or a systemd timer. Use it for this one command; another backup needs a monitor and a wrapper of its own. For a pipeline, run it in bash with pipefail so a failed dump is not hidden.", Lang: "bash",
					Code: `# crontab -e
30 1 * * * /usr/local/bin/{{FILE}}.sh restic backup /srv --tag nightly
# or a database dump through a pipe:
# 0 2 * * * /usr/local/bin/{{FILE}}.sh bash -o pipefail -c 'pg_dump -Fc mydb > /backup/mydb.dump'`},
			},
		},
	},
	{
		Key: "generic", Name: "Generic (your own rules)", Platform: "Any",
		Summary:  "Anything else that can send email, call a URL, or send an SNMP trap. You write the success, warning, and failure rules; the Rules tab shows what a real message turns into.",
		Channels: []string{"email", "webhook", "snmp"},
		JobLabel: "Job name", JobHint: "The job name your rules extract. Leave it empty to take every result sent to this monitor. Results without a job name count as one backup, so without a rule for the name use one monitor per job.",
		OnePer: map[string]string{
			"email":   "The starting rules read no job name from an email, so all results count as one backup and one job's success hides another's failure. Use one monitor per job, or say on the Rules tab where the job's name is.",
			"webhook": "Send the job's name as job, and the computer's as host when several use this URL. Results without them count as one backup: use one monitor per job.",
			"snmp":    "The starting rules read no job name from a trap, so all traps from one address count as one backup. Use one monitor per job, or say on the Rules tab which variable names the job.",
		},
		Schedule: daily,
		Email: func() *backupRuleSet {
			k := keywords("any")
			k.MessageField = "subject"
			return k
		}(),
		Webhook: webhookStandard(),
		SNMP: func() *backupRuleSet {
			k := keywords("any")
			k.PartField = partOf("source")
			k.MessageField = "varbinds"
			return k
		}(),
		Setup: map[string][]backupStep{
			"email": {
				{Text: "Send the product's notification email to {{EMAIL}}. The starting rules look for failure, warning, and success words anywhere in the message; adjust them on the Rules tab and test them with a real message."},
			},
			"webhook": {
				{Text: "Send a POST (or GET) to {{URL}}. JSON, form fields, and query string parameters all work. The fields read: status (success, warning, failed, or running), job, host (the computer, when jobs on several have the same name), message, started_at and finished_at (RFC 3339), size_bytes, and duration_seconds. Any other payload works too: write rules on its fields."},
				{Title: "curl", Lang: "bash", Code: `curl -fsS --data-urlencode "status=success" --data-urlencode "job={{JOB}}" --data-urlencode "message=Nightly backup finished" '{{URL}}'`},
				{Title: "PowerShell", Lang: "powershell", Code: `Invoke-RestMethod -Method Post -Uri '{{URL}}' -ContentType 'application/json' -Body (@{ status = 'success'; job = '{{JOB}}'; message = 'Nightly backup finished' } | ConvertTo-Json)`},
			},
			"snmp": {
				{Text: "Send SNMP v1 or v2c traps to {{HOST}}, port {{PORT}}, with the community string {{COMMUNITY}}. Write rules on the trap's variables (by OID). Traps that reach IT-Kajigger but no monitor show under Unmatched, with their variables, so you can see what arrives."},
			},
		},
	},
}

var backupSourceByKey = func() map[string]*backupSource {
	m := map[string]*backupSource{}
	for _, s := range backupSources {
		m[s.Key] = s
	}
	return m
}()

// sourceForProduct finds the source whose agent reports name this product.
func sourceForProduct(product string) *backupSource {
	for _, s := range backupSources {
		if s.AgentProduct != "" && strings.EqualFold(s.AgentProduct, strings.TrimSpace(product)) {
			return s
		}
	}
	return nil
}

// ---------------------------------------------------------------- scripts

const veeamBRScript = `# IT-Kajigger backup monitor "{{MONITOR}}": reports Veeam Backup & Replication job '{{JOB}}'.
#   As a post-job script: Veeam sets the job's result only after its post-job scripts finish, so this starts a copy
#   of itself in the background that waits for the session to end, then reports it.
#   With -Now (by hand, or from Task Scheduler): reports the job's last session right away.
# Reporting the same session twice is harmless.
param([switch]$Now, [switch]$Waiting)
$Url = '{{URL}}'
$JobName = '{{JOB}}'

if (-not $Now -and -not $Waiting) {
    Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-Waiting')
    exit 0
}

function Send-Report([hashtable]$Report) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $Report.host = $env:COMPUTERNAME
    Invoke-RestMethod -Method Post -Uri $Url -ContentType 'application/json' -Body ($Report | ConvertTo-Json -Compress) -TimeoutSec 60 | Out-Null
}
function Get-Iso($d) { if ($d -is [datetime] -and $d -gt [datetime]'2000-01-02') { $d.ToUniversalTime().ToString('o') } }

try {
    Import-Module Veeam.Backup.PowerShell -ErrorAction Stop -WarningAction SilentlyContinue
    $job = Get-VBRJob -Name $JobName -WarningAction SilentlyContinue
    if (-not $job) { throw "Veeam has no job named '$JobName'." }
    $session = $job.FindLastSession()
    if ($Waiting) {
        Start-Sleep -Seconds 15
        $until = (Get-Date).AddHours(6)
        do {
            $session = $job.FindLastSession()
            if ($session -and "$($session.State)" -eq 'Stopped') { break }
            Start-Sleep -Seconds 30
        } while ((Get-Date) -lt $until)
    }
    if (-not $session) { throw "Job '$JobName' has not run yet." }
    $result = "$($session.Result)"
    $status = switch ($result) { 'Success' { 'success' } 'Warning' { 'warning' } 'Failed' { 'failed' } default { 'running' } }
    $problems = @()
    try {
        foreach ($task in $session.GetTaskSessions()) {
            if ("$($task.Status)" -ne 'Success') { $problems += ('{0}: {1} {2}' -f $task.Name, $task.Status, $task.Info.Reason).Trim() }
        }
    } catch { }
    $report = @{ status = $status; job = $JobName; started_at = Get-Iso $session.CreationTime; message = ($problems -join '; ') }
    if ($status -ne 'running') {
        $report.finished_at = Get-Iso $session.EndTime
        $report.duration_seconds = [int]($session.EndTime - $session.CreationTime).TotalSeconds
    }
    try { $size = $session.Progress.TransferedSize; if ($size) { $report.size_bytes = [int64]$size } } catch { }
    if (-not $report.message) { $report.message = "Veeam result: $result" }
    Send-Report $report
} catch {
    Send-Report @{ status = 'unknown'; job = $JobName; message = "The report script could not read the job's result: $($_.Exception.Message)" }
    exit 1
}
`

const veeamAgentScript = `# IT-Kajigger backup monitor "{{MONITOR}}": reports the last finished Veeam Agent for Windows backup, from the
# Veeam Agent event log (event 190: job finished; its level is the result).
$Url = '{{URL}}'
$JobName = '{{JOB}}'
function Get-Iso($d) { if ($d) { $d.ToUniversalTime().ToString('o') } }
$events = Get-WinEvent -FilterHashtable @{ LogName = 'Veeam Agent'; Id = 190 } -MaxEvents 50 -ErrorAction SilentlyContinue
$e = $events | Where-Object { -not $JobName -or $_.Message -like "*$JobName*" } | Select-Object -First 1
if (-not $e) { Write-Output 'No finished Veeam Agent backup was found.'; exit 0 }
$status = switch ($e.Level) { 2 { 'failed' } 1 { 'failed' } 3 { 'warning' } default { 'success' } }
$text = ("$($e.Message)" -split "[\r\n]+")[0].Trim()
$job = if ($text -match "Veeam Agent '?(.+?)'? finished with") { $Matches[1] } elseif ($JobName) { $JobName } else { 'Backup job' }
$report = @{ status = $status; job = $job; finished_at = Get-Iso $e.TimeCreated; message = $text; host = $env:COMPUTERNAME }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Invoke-RestMethod -Method Post -Uri $Url -ContentType 'application/json' -Body ($report | ConvertTo-Json -Compress) -TimeoutSec 60 | Out-Null
Write-Output ('Reported {0}: {1}' -f $job, $status)
`

const wsbScript = `# IT-Kajigger backup monitor "{{MONITOR}}": reports Windows Server Backup's last backup.
$Url = '{{URL}}'
$JobName = '{{JOB}}'
if (-not $JobName) { $JobName = 'Scheduled backup' }
function Get-Iso($d) { if ($d -is [datetime] -and $d -gt [datetime]'2000-01-02') { $d.ToUniversalTime().ToString('o') } }
try {
    Import-Module WindowsServerBackup -ErrorAction Stop
    $s = Get-WBSummary
    $status = if ($s.LastBackupResultHR -eq 0) { 'success' } else { 'failed' }
    $message = if ($status -eq 'failed') {
        if ($s.DetailedMessage) { $s.DetailedMessage } else { 'The last backup failed with error 0x{0:X8}.' -f $s.LastBackupResultHR }
    } else { '{0} backup versions are available.' -f $s.NumberOfVersions }
    $report = @{ status = $status; job = $JobName; finished_at = Get-Iso $s.LastBackupTime; message = "$message".Trim() }
} catch {
    $report = @{ status = 'unknown'; job = $JobName; message = "Could not read Windows Server Backup: $($_.Exception.Message)" }
}
$report.host = $env:COMPUTERNAME
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Invoke-RestMethod -Method Post -Uri $Url -ContentType 'application/json' -Body ($report | ConvertTo-Json -Compress) -TimeoutSec 60 | Out-Null
Write-Output ('Reported: {0}' -f $report.status)
`

const veeamLinuxScript = `#!/bin/bash
# IT-Kajigger backup monitor "{{MONITOR}}": reports Veeam Agent for Linux job '{{JOB}}'.
# As the job's post-job script it waits in the background for the session to end, then reports it.
# With --now it reports the job's last session right away.
URL='{{URL}}'
JOB='{{JOB}}'
if [ "$1" != "--now" ] && [ "$1" != "--waiting" ]; then
  setsid "$0" --waiting >/dev/null 2>&1 < /dev/null &
  exit 0
fi
[ "$1" = "--waiting" ] && sleep 20
line=""
for i in $(seq 1 720); do
  # The job's name has to stand by itself: "Daily" is not "Daily2".
  line=$(veeamconfig session list 2>/dev/null | JOB="$JOB" awk '{ line = $0 " "; gsub(/\t/, " ", line); at = index(line, ENVIRON["JOB"] " ") }
    at == 1 || (at > 1 && substr(line, at - 1, 1) == " ")' | tail -n 1)
  case "$line" in
    *Running*|*Starting*) [ "$1" = "--waiting" ] && { sleep 30; continue; } ;;
  esac
  break
done
case "$line" in
  *Success*) status=success ;;
  *Warning*) status=warning ;;
  *Failed*)  status=failed ;;
  "") status=unknown; line="No session of job $JOB was found by veeamconfig session list." ;;
  *) status=running ;;
esac
curl -fsS -m 60 -o /dev/null --data-urlencode "status=$status" --data-urlencode "job=$JOB" \
  --data-urlencode "message=$line" --data-urlencode "host=$(hostname)" "$URL"
`

const linuxWrapperScript = `#!/bin/bash
# IT-Kajigger backup monitor "{{MONITOR}}": runs a backup command and reports how it went.
#   {{FILE}}.sh restic backup /srv
#   {{FILE}}.sh borg create /mnt/backup::'{now}' /home
# Exit 0 is success; borg 1, rsync 24, and restic 3 are warnings; anything else is a failure.
URL='{{URL}}'
JOB='{{JOB}}'
[ $# -gt 0 ] || { echo "usage: $0 <backup command> [arguments...]" >&2; exit 64; }
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
log=$(mktemp)
trap 'rm -f "$log"' EXIT
"$@" >"$log" 2>&1
code=$?
finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)
tool=$(basename "$1")
status=failed
case "$code" in
  0) status=success ;;
  1) [ "$tool" = borg ] && status=warning ;;
  3) [ "$tool" = restic ] && status=warning ;;
  24) [ "$tool" = rsync ] && status=warning ;;
esac
message="exit code $code: $(tail -c 1500 "$log")"
curl -fsS -m 60 -o /dev/null --data-urlencode "status=$status" --data-urlencode "job=$JOB" \
  --data-urlencode "started_at=$started" --data-urlencode "finished_at=$finished" \
  --data-urlencode "message=$message" --data-urlencode "host=$(hostname)" "$URL" \
  || echo "Could not report the result to IT-Kajigger." >&2
cat "$log"
exit $code
`

// sqlStepsScript adds the report steps. The step commands are CmdExec lines; SQL Server Agent reads $( as the start
// of a token, so they avoid it.
const sqlStepsScript = `-- IT-Kajigger backup monitor "{{MONITOR}}": adds two steps to SQL Server Agent job '{{JOB}}' that report its result.
USE msdb;
SET NOCOUNT ON;
DECLARE @job sysname = N'{{JOB}}';
DECLARE @last int, @step int;
-- The computer, and the instance unless it is the default one: jobs of two instances can have one name.
DECLARE @host nvarchar(300) = N'$env:COMPUTERNAME' + ISNULL(N' + ''\' + CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128)) + N'''', N'');
DECLARE @success nvarchar(max) = N'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = ''Tls12''; Invoke-RestMethod -Method Post -Uri ''{{URL:sqlps}}'' -Body @{ status = ''success''; job = ''{{JOB:sqlps}}''; host = ' + @host + N' } -TimeoutSec 60 | Out-Null"';
DECLARE @failure nvarchar(max) = N'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = ''Tls12''; Invoke-RestMethod -Method Post -Uri ''{{URL:sqlps}}'' -Body @{ status = ''failed''; job = ''{{JOB:sqlps}}''; host = ' + @host + N'; message = ''A step of the job failed; see the job history on the server.'' } -TimeoutSec 60 | Out-Null"';
IF NOT EXISTS (SELECT 1 FROM dbo.sysjobs WHERE name = @job)
    THROW 50000, 'No SQL Server Agent job has that name.', 1;
IF EXISTS (SELECT 1 FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id WHERE j.name = @job AND s.step_name LIKE N'Report % to IT-Kajigger')
    THROW 50000, 'The job already has the IT-Kajigger report steps. Delete both, then run this again.', 1;
SELECT @last = MAX(s.step_id) FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id WHERE j.name = @job;

EXEC dbo.sp_add_jobstep @job_name = @job, @step_name = N'Report success to IT-Kajigger', @subsystem = N'CmdExec',
    @command = @success,
    @on_success_action = 1, @on_fail_action = 1;
EXEC dbo.sp_add_jobstep @job_name = @job, @step_name = N'Report failure to IT-Kajigger', @subsystem = N'CmdExec',
    @command = @failure,
    @on_success_action = 2, @on_fail_action = 2;

-- Steps that stop the job on failure now go to the failure report first; the last step goes on to the success report.
DECLARE steps CURSOR LOCAL FAST_FORWARD FOR
    SELECT s.step_id FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id
    WHERE j.name = @job AND s.step_id <= @last AND s.on_fail_action = 2;
OPEN steps;
FETCH NEXT FROM steps INTO @step;
WHILE @@FETCH_STATUS = 0
BEGIN
    EXEC dbo.sp_update_jobstep @job_name = @job, @step_id = @step, @on_fail_action = 4, @on_fail_step_id = @last + 2;
    FETCH NEXT FROM steps INTO @step;
END;
CLOSE steps;
DEALLOCATE steps;
IF EXISTS (SELECT 1 FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id WHERE j.name = @job AND s.step_id = @last AND s.on_success_action = 1)
    EXEC dbo.sp_update_jobstep @job_name = @job, @step_id = @last, @on_success_action = 3;
PRINT 'Added the IT-Kajigger report steps to ' + @job + '.';
`

const sqlGrantScript = `-- Lets the IT-Kajigger agent (running as SYSTEM) read SQL Server Agent job history and backup history.
USE [master];
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'NT AUTHORITY\SYSTEM')
    CREATE LOGIN [NT AUTHORITY\SYSTEM] FROM WINDOWS;
USE [msdb];
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'NT AUTHORITY\SYSTEM')
    CREATE USER [NT AUTHORITY\SYSTEM] FOR LOGIN [NT AUTHORITY\SYSTEM];
ALTER ROLE SQLAgentReaderRole ADD MEMBER [NT AUTHORITY\SYSTEM];
GRANT SELECT ON dbo.backupset TO [NT AUTHORITY\SYSTEM];
`
