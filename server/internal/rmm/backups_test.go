package rmm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"kajigger/internal/mail"
)

func TestParseBackupLines(t *testing.T) {
	out := "Checking\r\n" +
		`KJ-BACKUP {"product":"Veeam Agent","job":"Daily","status":"Success","finished_at":"2026-12-01T05:38:19.1244189Z","last_success_at":null,"message":"ok"}` + "\r\n" +
		`  KJ-BACKUP {"product":"Windows Server Backup","status":"failed","finished_at":"/Date(1764547200000)/","size_bytes":1024}` + "\n" +
		`KJ-BACKUP {"product":"Broken",` + "\n" +
		`KJ-BACKUP {"product":"X","status":"success","finished_at":"yesterday"}` + "\n" +
		"Done\n"
	reps, problems := parseBackupLines(out)
	if len(reps) != 2 || len(problems) != 1 {
		t.Fatalf("got %d reports, problems %v", len(reps), problems)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	a := reps[0]
	if err := a.clean(now); err != nil {
		t.Fatal(err)
	}
	if a.Status != "success" || a.FinishedAt.t == nil {
		t.Errorf("first report: %+v", a)
	}
	b := reps[1]
	if err := b.clean(now); err != nil {
		t.Fatal(err)
	}
	if b.Status != "failed" || b.FinishedAt.t == nil || !b.FinishedAt.t.Equal(time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)) || b.Job != "" {
		t.Errorf("second report: %+v %v", b, b.FinishedAt.t)
	}
	if !strings.Contains(problems[0], "not valid") {
		t.Errorf("problem: %v", problems)
	}
	bad := backupReport{Product: "X", Status: "great"}
	if err := bad.clean(now); err == nil {
		t.Error("unknown status accepted")
	}
	future := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	f := backupReport{Product: "X", Status: "success", FinishedAt: jsonTime{&future}}
	if err := f.clean(now); err != nil || f.FinishedAt.t != nil {
		t.Errorf("a far-future time was kept: %+v", f)
	}
	// The same run reported twice has the same dedupe key; a later run does not.
	r1, r2 := a.result("agent", 7), a.result("agent", 7)
	if r1.DedupeKey != r2.DedupeKey || r1.DedupeKey == b.result("agent", 7).DedupeKey {
		t.Errorf("dedupe keys: %q %q", r1.DedupeKey, b.result("agent", 7).DedupeKey)
	}
}

// Every preset's rules compile, and every channel it offers has setup steps.
func TestBackupSourcesAreComplete(t *testing.T) {
	builtin := map[string]bool{}
	for _, s := range builtinScripts {
		builtin[s.name] = true
	}
	seen := map[string]bool{}
	for _, s := range backupSources {
		if seen[s.Key] {
			t.Errorf("%s: duplicate key", s.Key)
		}
		seen[s.Key] = true
		if err := s.Schedule.validate(); err != nil {
			t.Errorf("%s: schedule: %v", s.Key, err)
		}
		for _, ch := range s.Channels {
			if len(s.Setup[ch]) == 0 {
				t.Errorf("%s: no setup steps for %s", s.Key, ch)
			}
			switch ch {
			case "email", "webhook", "snmp":
				rs := s.rules(ch)
				if rs == nil {
					t.Errorf("%s: no %s rules", s.Key, ch)
					continue
				}
				if err := rs.validate(); err != nil {
					t.Errorf("%s %s rules: %v", s.Key, ch, err)
				}
			case "agent":
				if !builtin[s.AgentScript] || s.AgentProduct == "" {
					t.Errorf("%s: agent script %q is not built in", s.Key, s.AgentScript)
				}
			default:
				t.Errorf("%s: unknown channel %s", s.Key, ch)
			}
		}
		for _, r := range append(append([]backupRule{}, s.EmailDetect...), s.SNMPDetect...) {
			if r.Op == "matches" {
				if _, err := ruleRegex(r.Value); err != nil {
					t.Errorf("%s detect rule: %v", s.Key, err)
				}
			}
		}
	}
	if !seen["generic"] || len(backupSources) < 11 {
		t.Errorf("sources: %d", len(backupSources))
	}
}

func email(subject, from, body string) *backupInput {
	return emailInput(&mail.Inbound{Subject: subject, From: from, Text: body})
}

func TestBackupPresetEmail(t *testing.T) {
	cases := []struct {
		source, subject, from, body string
		status, job                 string
		ignored                     bool
	}{
		{"veeam_br", "[Success] Daily Backup (3 machines)", "veeam@client.com", "", "success", "Daily Backup", false},
		{"veeam_br", "[Warning] SQL Servers (1 VMs) 1 issue", "veeam@client.com", "", "warning", "SQL Servers", false},
		{"veeam_br", "[Failed] File Server", "veeam@client.com", "", "failed", "File Server", false},
		{"veeam_agent_windows", "[Success] PC-01: Backup Job 1", "", "", "success", "Backup Job 1", false},
		{"sql_server", `SQL Server Job System: 'DatabaseBackup - USER_DATABASES - FULL' completed on \\SQL01`, "sql@client.com",
			"JOB RUN:\t'DatabaseBackup - USER_DATABASES - FULL' was run on 12/1/2026 at 1:00:00 AM\nDURATION:\t0 hours, 3 minutes, 2 seconds\nSTATUS: \tFailed\nMESSAGES:\tThe job failed.",
			"failed", "DatabaseBackup - USER_DATABASES - FULL", false},
		{"sql_server", `SQL Server Job System: 'Logs' completed on \\SQL01`, "", "STATUS:\tSucceeded\nMESSAGES:\tThe job succeeded.", "success", "Logs", false},
		{"sql_server", "Weekly newsletter", "", "STATUS: Succeeded", "", "", true},
		{"proxmox_ve", "vzdump backup status (pve1.example.com): backup failed: job errors", "root@pve1", "", "failed", "pve1.example.com", false},
		{"proxmox_ve", "vzdump backup status (pve1.example.com): backup successful", "root@pve1", "", "success", "pve1.example.com", false},
		{"proxmox_bs", "Verify Datastore 'store1' successful", "", "", "success", "store1", false},
		{"proxmox_bs", "Sync remote 'offsite' datastore 'store2' failed", "", "", "failed", "store2", false},
		{"acronis", "Backup failed Device: PC-07 Plan: Daily workstation", "", "", "failed", "PC-07", false},
		{"datto", "Weekly Backup Report", "noreply@datto.com", "Backup failed for several agents", "", "", true},
		{"datto", "Backup alert", "noreply@datto.com", "We were unable to backup SERVER01 from your Partner Portal account.", "failed", "SERVER01", false},
		{"cove", "Backup status: Completed with errors - Acme - FS01", "donotreply@backup.management", "", "warning", "", false},
		{"cove", "Backup status: Failed - Acme - FS01", "donotreply@backup.management", "", "failed", "", false},
		{"macrium", "Macrium Reflect Warning - PC01 - Daily Image", "", "", "warning", "Daily Image", false},
		{"macrium", "Macrium Reflect Success - PC01 - Daily Image", "", "", "success", "Daily Image", false},
		{"synology", "[NAS01] Backup task Office has been completed", "", "", "success", "Office", false},
		{"generic", "Nightly backup finished with warnings", "", "", "warning", "", false},
	}
	for _, c := range cases {
		rs := backupSourceByKey[c.source].Email
		out := rs.evaluate(email(c.subject, c.from, c.body))
		if out.Ignored != c.ignored || (!c.ignored && (out.Status != c.status || out.Job != c.job)) {
			t.Errorf("%s %q: got status %q job %q ignored %v (%s); want %q %q %v", c.source, c.subject, out.Status, out.Job, out.Ignored, out.Reason, c.status, c.job, c.ignored)
		}
	}
	if s := detectEmailSource(email("[Failed] Nightly (2 machines)", "", "")); s == nil || s.Key != "veeam_br" {
		t.Errorf("detect Veeam: %v", s)
	}
	if s := detectEmailSource(email("Hello", "noreply@datto.com", "")); s == nil || s.Key != "datto" {
		t.Errorf("detect Datto: %v", s)
	}
	if s := detectEmailSource(email("Lunch on Friday?", "bob@client.com", "")); s != nil {
		t.Errorf("detected a backup in %v", s.Key)
	}
}

func TestBackupWebhookInput(t *testing.T) {
	std := backupSourceByKey["generic"].Webhook
	// Form fields, as the sample scripts and curl send them.
	in := webhookInput("application/x-www-form-urlencoded", []byte("status=failed&job=Nightly&message=disk+full&finished_at=2026-12-01T02%3A00%3A00Z"), nil)
	out := std.evaluate(in)
	if out.Status != "failed" || out.Job != "Nightly" || out.Message != "disk full" {
		t.Errorf("form: %+v", out)
	}
	res := webhookResult(in, out, nil, time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	if res.FinishedAt == nil || res.DedupeKey == "" {
		t.Errorf("form result: %+v", res)
	}
	// A body with no content type that looks like a form.
	if out := std.evaluate(webhookInput("", []byte("status=success&job=X"), nil)); out.Status != "success" || out.Job != "X" {
		t.Errorf("guessed form: %+v", out)
	}
	// JSON with other names for status and job; the query string as well.
	in = webhookInput("application/json", []byte(`{"result":"OK","job_name":"Daily","size_bytes":2048,"nested":{"a":[1,2]}}`), url.Values{"host": {"SRV1"}})
	out = std.evaluate(in)
	if out.Status != "success" || out.Job != "Daily" || in.get("host") != "SRV1" || in.get("nested.a") != "1, 2" {
		t.Errorf("json: %+v %v", out, in.fields)
	}
	if res := webhookResult(in, out, nil, time.Now()); res.SizeBytes == nil || *res.SizeBytes != 2048 {
		t.Errorf("size: %+v", res)
	}
	// Proxmox: severity decides; other notification types are skipped.
	pve := backupSourceByKey["proxmox_ve"].Webhook
	body := `{"title":"vzdump backup status (pve1.lan): backup failed: x","message":"...","severity":"error","timestamp":1764554400,"fields":{"type":"vzdump","hostname":"pve1","job-id":"backup-5b8f1a2c"}}`
	in = webhookInput("application/json", []byte(body), nil)
	out = pve.evaluate(in)
	if out.Status != "failed" || out.Job != "backup-5b8f1a2c" || !strings.HasPrefix(out.Message, "vzdump backup status") {
		t.Errorf("proxmox: %+v", out)
	}
	if res := webhookResult(in, out, nil, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); res.FinishedAt == nil || res.FinishedAt.Unix() != 1764554400 {
		t.Errorf("proxmox time: %+v", res.FinishedAt)
	}
	if out := pve.evaluate(webhookInput("application/json", []byte(`{"severity":"info","fields":{"type":"package-updates","hostname":"pve1"}}`), nil)); !out.Ignored {
		t.Errorf("package updates not skipped: %+v", out)
	}
	pbs := backupSourceByKey["proxmox_bs"].Webhook
	if out := pbs.evaluate(webhookInput("application/json", []byte(`{"severity":"info","fields":{"type":"gc","datastore":"store1","hostname":"pbs"}}`), nil)); out.Status != "success" || out.Job != "store1" {
		t.Errorf("pbs gc: %+v", out)
	}
	// Synology sends raw newlines inside JSON strings.
	syn := backupSourceByKey["synology"].Webhook
	out = syn.evaluate(webhookInput("application/json", []byte("{\"text\":\"[NAS01] Backup task Office has been completed.\nDetails\"}"), nil))
	if out.Status != "success" || out.Job != "Office" {
		t.Errorf("synology: %+v", out)
	}
	// Plain text.
	if out := backupSourceByKey["generic"].Email.evaluate(webhookInput("text/plain", []byte("Backup FAILED: tape not found"), nil)); out.Status != "failed" {
		t.Errorf("text: %+v", out)
	}
}

func TestBackupTrapInput(t *testing.T) {
	pkt := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "public", Variables: []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(1234)},
		{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.31023.1.1.1.0.1"},
		{Name: ".1.3.6.1.4.1.31023.1.1.101", Type: gosnmp.OctetString, Value: []byte("2f9c1c7e-3b1a-4a8e-9c1d-1f2e3d4c5b6a")},
		{Name: ".1.3.6.1.4.1.31023.1.1.102", Type: gosnmp.OctetString, Value: []byte("Daily Backup")},
		{Name: ".1.3.6.1.4.1.31023.1.1.103", Type: gosnmp.OctetString, Value: []byte("Warning")},
		{Name: ".1.3.6.1.4.1.31023.1.1.104", Type: gosnmp.OctetString, Value: []byte("1 VM processed with warnings")},
	}}
	in := trapInput(pkt, "10.0.0.5")
	if in.get("trap") != "1.3.6.1.4.1.31023.1.1.1.0.1" || in.get("source") != "10.0.0.5" {
		t.Errorf("trap fields: %v", in.fields)
	}
	rs := backupSourceByKey["veeam_br"].SNMP
	out := rs.evaluate(in)
	if out.Status != "warning" || out.Job != "Daily Backup" || out.Message != "1 VM processed with warnings" {
		t.Errorf("veeam trap: %+v", out)
	}
	// A per-machine trap carries .107 and is skipped.
	pkt.Variables = append(pkt.Variables, gosnmp.SnmpPDU{Name: ".1.3.6.1.4.1.31023.1.1.107", Type: gosnmp.OctetString, Value: []byte("Success")})
	if out := rs.evaluate(trapInput(pkt, "10.0.0.5")); !out.Ignored {
		t.Errorf("per-VM trap not skipped: %+v", out)
	}
	// The tester's text form gives the same fields.
	txt := textTrapInput("trap = 1.3.6.1.4.1.31023.1.1.1.0.1\n1.3.6.1.4.1.31023.1.1.102 = Daily Backup\n.1.3.6.1.4.1.31023.1.1.103 = Failed", "10.0.0.5")
	if out := rs.evaluate(txt); out.Status != "failed" || out.Job != "Daily Backup" {
		t.Errorf("text trap: %+v", out)
	}
	// SNMPv1: the trap OID comes from the enterprise and specific trap.
	v1 := &gosnmp.SnmpPacket{Version: gosnmp.Version1, SnmpTrap: gosnmp.SnmpTrap{Enterprise: ".1.3.6.1.4.1.31023.1.1.1", GenericTrap: 6, SpecificTrap: 1,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.4.1.31023.1.1.102", Type: gosnmp.OctetString, Value: []byte("Nightly")}}}}
	if in := trapInput(v1, "10.0.0.6"); in.get("trap") != "1.3.6.1.4.1.31023.1.1.1.0.1" || in.get("1.3.6.1.4.1.31023.1.1.102") != "Nightly" {
		t.Errorf("v1 trap: %v", in.fields)
	}
}

func TestBackupRuleValidation(t *testing.T) {
	bad := []backupRuleSet{
		{Failure: []backupRule{{Field: "subject", Op: "matches", Value: "("}}},
		{Failure: []backupRule{{Field: "", Op: "contains", Value: "x"}}},
		{Success: []backupRule{{Field: "subject", Op: "resembles", Value: "x"}}},
		{Success: []backupRule{{Field: "subject", Op: "contains", Value: ""}}},
		{Otherwise: "panic"},
		{JobPattern: "[a-"},
	}
	for i, rs := range bad {
		if err := rs.validate(); err == nil {
			t.Errorf("bad rule set %d accepted", i)
		}
	}
	ok := backupRuleSet{Only: []backupRule{{Field: "from", Op: "present"}}, Failure: []backupRule{{Field: "any", Op: "matches", Value: `\bfail`}}, Otherwise: "ignore"}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	if out := ok.evaluate(email("All good", "a@b.com", "")); !out.Ignored {
		t.Errorf("otherwise ignore: %+v", out)
	}
	if out := ok.evaluate(email("Job failed", "", "")); !out.Ignored || !strings.Contains(out.Reason, "from is present") {
		t.Errorf("only: %+v", out)
	}
}

func TestBackupMatching(t *testing.T) {
	for _, c := range []struct {
		pattern, job string
		want         bool
	}{{"", "anything", true}, {"Daily Backup", "daily backup", true}, {"Daily*", "Daily Backup", true}, {"*SQL*", "Nightly SQL full", true},
		{"Daily", "Daily Backup", false}, {"a.b", "aXb", false}, {"Daily*", "Weekly", false}} {
		if got := jobMatches(c.pattern, c.job); got != c.want {
			t.Errorf("jobMatches(%q, %q) = %v", c.pattern, c.job, got)
		}
	}
	for _, c := range []struct {
		pattern, from string
		want          bool
	}{{"veeam@client.com", "Veeam@Client.com", true}, {"@client.com", "x@client.com", true}, {"client.com", "x@mail.client.com", true},
		{"client.com", "x@notclient.com", false}, {"a@x.com, b@y.com", "b@y.com", true}, {"", "a@b.com", false}} {
		if got := senderMatches(c.pattern, c.from); got != c.want {
			t.Errorf("senderMatches(%q, %q) = %v", c.pattern, c.from, got)
		}
	}
	for _, c := range []struct {
		pattern, addr string
		want          bool
	}{{"", "1.2.3.4", true}, {"10.0.0.5", "10.0.0.5", true}, {"10.0.0.0/24", "10.0.0.77", true}, {"10.0.0.0/24, 192.168.1.9", "192.168.1.9", true},
		{"10.0.0.0/24", "10.0.1.1", false}, {"10.0.0.5", "::ffff:10.0.0.5", true}} {
		if got := addressMatches(c.pattern, c.addr); got != c.want {
			t.Errorf("addressMatches(%q, %q) = %v", c.pattern, c.addr, got)
		}
	}
	if validAddressList("10.0.0.0/33") || !validAddressList("10.0.0.0/24, ::1") {
		t.Error("address list validation")
	}
	a, b := &backupMonitor{ID: 1}, &backupMonitor{ID: 2, JobMatch: "Daily*"}
	if bestMonitor([]*backupMonitor{a, b}) != b {
		t.Error("a named job should win over any job")
	}
}

func ts(s string) *time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return &t
}

// heard makes a job's latest state the only one a monitor has.
func heard(mon *backupMonitor, job, status string, at *time.Time, failures int, message string) {
	mon.LastResultAt = at
	mon.Jobs = []backupMonitorJob{{CreatedAt: mon.CreatedAt,
		backupState: backupState{Job: job, Status: status, ResultAt: at, Failures: failures, Message: message}}}
}

func TestBackupHealth(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC) // a Wednesday
	base := func() *backupMonitor {
		return &backupMonitor{Name: "Nightly", Enabled: true, Schedule: backupSchedule{Type: "interval", Hours: 26}, Timezone: "UTC",
			AlertFailure: true, AlertMissed: true, FailuresToAlert: 1, CreatedAt: now.Add(-30 * 24 * time.Hour)}
	}
	mon := base()
	if h, _, alert := mon.evaluate(now); h != "missed" || !alert {
		t.Errorf("never reported: %s", h)
	}
	mon.CreatedAt = now.Add(-time.Hour)
	if h, _, _ := mon.evaluate(now); h != "pending" {
		t.Errorf("new monitor: %s", h)
	}
	mon = base()
	heard(mon, "", "success", ts("2026-12-02T01:00:00Z"), 0, "")
	if h, _, _ := mon.evaluate(now); h != "ok" {
		t.Errorf("recent success: %s", h)
	}
	heard(mon, "", "success", ts("2026-12-01T09:00:00Z"), 0, "") // 27 hours ago
	if h, r, _ := mon.evaluate(now); h != "missed" || !strings.Contains(r, "26 hours") {
		t.Errorf("late: %s %s", h, r)
	}
	heard(mon, "", "failed", ts("2026-12-02T01:00:00Z"), 1, "disk full")
	mon.FailuresToAlert = 2
	if h, r, alert := mon.evaluate(now); h != "failed" || alert || !strings.Contains(r, "disk full") {
		t.Errorf("one failure of two: %s %v %s", h, alert, r)
	}
	mon.Jobs[0].Failures = 2
	if h, r, alert := mon.evaluate(now); h != "failed" || !alert || !strings.Contains(r, "last 2 backups") {
		t.Errorf("two failures: %s %v %s", h, alert, r)
	}
	heard(mon, "", "warning", ts("2026-12-02T01:00:00Z"), 0, "disk full")
	if h, _, alert := mon.evaluate(now); h != "warning" || alert {
		t.Errorf("warning without warning alerts: %s %v", h, alert)
	}
	mon.Enabled = false
	if h, _, alert := mon.evaluate(now); h != "paused" || alert {
		t.Errorf("paused: %s", h)
	}

	// Results due by 08:00 on weekdays.
	mon = base()
	mon.Schedule = backupSchedule{Type: "days", Days: []int{1, 2, 3, 4, 5}, Due: "08:00"}
	heard(mon, "", "success", ts("2026-12-02T01:30:00Z"), 0, "") // today's run, before today's 08:00
	if h, _, _ := mon.evaluate(now); h != "ok" {
		t.Errorf("days, on time: %s", h)
	}
	heard(mon, "", "success", ts("2026-12-01T01:30:00Z"), 0, "") // yesterday's run only
	if h, r, alert := mon.evaluate(now); h != "missed" || !alert || !strings.Contains(r, "Wed Dec 2 08:00") {
		t.Errorf("days, missed: %s %s", h, r)
	}
	// On Monday, Friday's run covers the weekend.
	monday := time.Date(2026, 12, 7, 7, 0, 0, 0, time.UTC)
	heard(mon, "", "success", ts("2026-12-04T01:30:00Z"), 0, "")
	if h, _, _ := mon.evaluate(monday); h != "ok" {
		t.Errorf("weekend: %s", h)
	}
	// In the monitor's time zone: 08:00 in New York is 13:00 UTC.
	mon.Timezone = "America/New_York"
	heard(mon, "", "success", ts("2026-12-01T06:30:00Z"), 0, "")
	if h, _, _ := mon.evaluate(now); h != "ok" {
		t.Errorf("time zone: today's deadline has not passed yet in New York, got %s", h)
	}

	// Products that report only problems: a failure clears after the quiet period.
	mon = base()
	mon.Schedule = backupSchedule{Type: "failures", Hours: 24}
	if h, _, _ := mon.evaluate(now); h != "ok" {
		t.Errorf("failures, nothing reported: %s", h)
	}
	heard(mon, "", "failed", ts("2026-12-02T06:00:00Z"), 1, "")
	if h, _, alert := mon.evaluate(now); h != "failed" || !alert {
		t.Errorf("failures, recent: %s", h)
	}
	heard(mon, "", "failed", ts("2026-12-01T06:00:00Z"), 1, "")
	if h, _, _ := mon.evaluate(now); h != "ok" {
		t.Errorf("failures, cleared: %s", h)
	}
}

func TestBackupScheduleValidation(t *testing.T) {
	for _, s := range []backupSchedule{{Type: "interval", Hours: 0}, {Type: "days"}, {Type: "days", Days: []int{7}, Due: "08:00"},
		{Type: "days", Days: []int{1}, Due: "8am"}, {Type: "days", Days: []int{1, 1}, Due: "08:00"}, {Type: "weekly"}, {Type: "failures", Hours: 1000}} {
		if err := s.validate(); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	s := backupSchedule{Type: "interval", Hours: 26, Days: []int{1}, Due: "08:00"}
	if err := s.validate(); err != nil || s.Days != nil || s.Due != "" {
		t.Errorf("interval keeps day fields: %+v %v", s, err)
	}
}

func TestBackupDays(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC) // Wednesday
	mon := &backupMonitor{Schedule: backupSchedule{Type: "days", Days: []int{1, 2, 3, 4, 5}, Due: "08:00"}, Timezone: "UTC",
		CreatedAt: now.Add(-60 * 24 * time.Hour)}
	runs := []backupRunAt{
		{Status: "success", At: *ts("2026-11-30T01:00:00Z")}, // Monday
		{Status: "failed", At: *ts("2026-12-02T01:00:00Z")},  // Wednesday: failed, then
		{Status: "success", At: *ts("2026-12-02T03:00:00Z")}, // a retry succeeded
	}
	days := backupDays(mon, runs, now, 14)
	if len(days) != 14 || days[13].Date != "2026-12-02" {
		t.Fatalf("days: %+v", days)
	}
	if days[13].Status != "success" || days[13].Count != 2 {
		t.Errorf("Wednesday: %+v", days[13])
	}
	if days[12].Status != "missed" { // Tuesday had no run before its 08:00 deadline
		t.Errorf("Tuesday: %+v", days[12])
	}
	if days[11].Status != "success" {
		t.Errorf("Monday: %+v", days[11])
	}
	if days[10].Status != "none" || days[9].Status != "none" { // the weekend is not due
		t.Errorf("weekend: %+v %+v", days[9], days[10])
	}
	// Each job's latest result of the day counts, and the worst of them shows; a monitor that names one job has only
	// that job's results, whatever they call it.
	several := []backupRunAt{
		{Job: "SQL", Status: "failed", At: *ts("2026-12-02T01:00:00Z")},
		{Job: "Files", Status: "failed", At: *ts("2026-12-02T01:30:00Z")},
		{Job: "files", Status: "warning", At: *ts("2026-12-02T02:00:00Z")},
		{Job: "Mail", Status: "success", At: *ts("2026-12-02T03:00:00Z")},
	}
	if d := backupDays(mon, several, now, 14)[13]; d.Status != "failed" || d.Count != 4 {
		t.Errorf("a day with a failed job: %+v", d)
	}
	if d := backupDays(mon, several[1:], now, 14)[13]; d.Status != "warning" {
		t.Errorf("a day with a job with warnings: %+v", d)
	}
	mon.JobMatch = "SQL"
	if d := backupDays(mon, several, now, 14)[13]; d.Status != "success" {
		t.Errorf("a day of one job: %+v", d)
	}
	mon.JobMatch = ""
	// Interval schedules never show missed days.
	mon.Schedule = backupSchedule{Type: "interval", Hours: 26}
	for _, d := range backupDays(mon, runs, now, 14) {
		if d.Status == "missed" {
			t.Errorf("interval day missed: %+v", d)
		}
	}
}

func TestBackupSetupRendering(t *testing.T) {
	vals := map[string]string{"JOB": "Bob's Job", "URL": "https://kj.example.com/api/v1/public/backup-hooks/kjb_x", "MONITOR": "M"}
	st := renderStep(backupStep{Lang: "powershell", Code: "$JobName = '{{JOB}}'"}, vals)
	if st.Code != "$JobName = 'Bob''s Job'" {
		t.Errorf("powershell: %s", st.Code)
	}
	st = renderStep(backupStep{Lang: "bash", Code: "JOB='{{JOB}}'"}, vals)
	if st.Code != `JOB='Bob'\''s Job'` {
		t.Errorf("bash: %s", st.Code)
	}
	st = renderStep(backupStep{Lang: "sql", Code: "N'{{JOB}}' ... N'... ''{{JOB:sqlps}}'' ...'"}, vals)
	if st.Code != "N'Bob''s Job' ... N'... ''Bob''''s Job'' ...'" {
		t.Errorf("sql: %s", st.Code)
	}
	// Proxmox's own template tags are left alone.
	st = renderStep(backupStep{Lang: "json", Code: proxmoxBody}, vals)
	if st.Code != proxmoxBody {
		t.Errorf("proxmox body changed: %s", st.Code)
	}
	// Every preset step renders without leaving one of our placeholders behind.
	all := map[string]string{"MONITOR": "M", "JOB": "J", "EMAIL": "e@x.com", "SHARED": "s@x.com", "CODE": "abcdefgh", "FILE": "kj-backup-abcdefgh",
		"URL": "https://x/h", "HOST": "x", "PORT": "162", "COMMUNITY": "c", "JOB_CLAUSE": ""}
	for _, s := range backupSources {
		for ch, steps := range s.Setup {
			for _, st := range steps {
				r := renderStep(st, all)
				if placeholder.MatchString(r.Code + r.Text + r.Title + r.File) {
					t.Errorf("%s %s: unfilled placeholder in %q", s.Key, ch, r.Title+r.Text+r.Code)
				}
			}
		}
	}
}

func TestParseEmailText(t *testing.T) {
	in := parseEmailText("From: Veeam <veeam@client.com>\nTo: help+bk-abcdefgh@msp.com\nSubject: [Failed] Daily\n\nBody line 1\nBody line 2")
	if in.From != "veeam@client.com" || in.Subject != "[Failed] Daily" || in.Text != "Body line 1\nBody line 2" || len(in.To) != 1 {
		t.Errorf("parsed: %+v", in)
	}
	in = parseEmailText("Just a body: with a colon\nand more")
	if in.Subject != "" || !strings.HasPrefix(in.Text, "Just a body") {
		t.Errorf("no headers: %+v", in)
	}
	if out := backupSourceByKey["veeam_br"].Email.evaluate(emailInput(parseEmailText("Subject: [Success] Daily (1 machines)\n\nok"))); out.Status != "success" || out.Job != "Daily" {
		t.Errorf("veeam from text: %+v", out)
	}
}

func TestBackupReviewFixes(t *testing.T) {
	// A wildcard job match covers the whole job name, not one line of it.
	if jobMatches("Nightly*", "x\nNightly run") {
		t.Error("a multi-line job matched on its second line")
	}
	if !jobMatches("Nightly*", "Nightly run") {
		t.Error("wildcard job match failed")
	}
	// Patterns have a length limit, in the tester and in saved rules.
	if _, err := ruleRegex(strings.Repeat("a", maxPattern+1)); err == nil {
		t.Error("an over-long pattern compiled")
	}
	rs := &backupRuleSet{Failure: []backupRule{{Field: "subject", Op: "contains", Value: strings.Repeat("x", maxPattern+1)}}}
	if rs.validate() == nil {
		t.Error("an over-long rule value was accepted")
	}
	// An API report without a time is a new result in each minute; the agent's repeated state is one result.
	rep := backupReport{Product: "X", Status: "success"}
	if err := rep.clean(time.Now()); err != nil {
		t.Fatal(err)
	}
	if k := rep.result("api", 0).DedupeKey; !strings.Contains(k, "none:success:") {
		t.Errorf("api dedupe key %q has no time bucket", k)
	}
	if k := rep.result("agent", 7).DedupeKey; !strings.HasSuffix(k, "none:success") {
		t.Errorf("agent dedupe key %q changed", k)
	}
	// A duration that does not fit the column is dropped, not stored.
	big := maxDuration + 1
	rep2 := backupReport{Product: "X", Status: "failed", DurationSeconds: &big}
	if err := rep2.clean(time.Now()); err != nil || rep2.DurationSeconds != nil {
		t.Errorf("an out-of-range duration was kept (err %v)", err)
	}
	in := webhookInput("application/json", []byte(`{"status":"failed","duration_seconds":"99999999999"}`), url.Values{})
	if res := webhookResult(in, backupOutcome{Status: "failed"}, nil, time.Now()); res.DurationSeconds != nil {
		t.Error("a webhook duration that overflows the column was kept")
	}
}

func TestBackupReviewPass2(t *testing.T) {
	// Webhook results without a time are one result per minute, per job and status.
	now := time.Date(2026, 12, 3, 10, 15, 30, 0, time.UTC)
	in := webhookInput("application/json", []byte(`{"status":"success","job":"Daily"}`), url.Values{})
	a := webhookResult(in, backupOutcome{Status: "success", Job: "Daily"}, nil, now)
	b := webhookResult(in, backupOutcome{Status: "success", Job: "Daily"}, nil, now.Add(20*time.Second))
	c := webhookResult(in, backupOutcome{Status: "success", Job: "Daily"}, nil, now.Add(time.Minute))
	if a.DedupeKey == "" || a.DedupeKey != b.DedupeKey || a.DedupeKey == c.DedupeKey {
		t.Errorf("webhook dedupe keys %q %q %q", a.DedupeKey, b.DedupeKey, c.DedupeKey)
	}
	// Deeply nested JSON stops at a fixed depth.
	deep := strings.Repeat(`{"a":`, 200) + `"x"` + strings.Repeat(`}`, 200)
	n := 0
	flattenJSON("", decodeLoose(t, deep), func(k, v string) { n++ })
	if n != 0 {
		t.Errorf("a field 200 levels deep was read (%d fields)", n)
	}
}

func decodeLoose(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A collection that stored no result says why: the lines that could not be stored, the script's own words without its
// report lines, or how the run ended.
func TestCollectionProblem(t *testing.T) {
	denied := `.: cannot read SQL Server Agent jobs (Exception calling "ExecuteReader" with "0" argument(s): "The EXECUTE permission was denied").`
	for _, c := range []struct {
		status, output string
		lines          []string
		want           string
	}{
		{"success", "\r\n" + denied + "\r\n\r\n", nil, denied},
		{"success", "first\n  KJ-BACKUP {\"product\":\"x\"}\nsecond\n", nil, "first second"},
		{"success", "", nil, "The collection found no backups to report."},
		{"timeout", "", nil, "The collection ran longer than its time limit and was stopped."},
		{"canceled", "", nil, "The collection was canceled."},
		{"failed", "  \n", nil, "The collection failed without saying why."},
		{"success", "words", []string{"a KJ-BACKUP line is not valid: x"}, "Its report lines were not stored: a KJ-BACKUP line is not valid: x"},
	} {
		if got := collectionProblem(c.status, c.output, c.lines); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.status, c.output, got, c.want)
		}
	}
	if got := collectionProblem("success", strings.Repeat("é", 400), nil); len(got) > 500 || !utf8.ValidString(got) {
		t.Errorf("long output: %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}

// A built-in script that an earlier release shipped is replaced only when the install's copy is that content, so the
// current content must not be one of its own earlier versions (it would be saved to the history at every start).
func TestBuiltinScriptsBefore(t *testing.T) {
	current := map[string]string{}
	for _, s := range builtinScripts {
		current[s.name] = s.content
	}
	for name, hashes := range builtinScriptsBefore {
		content, ok := current[name]
		if !ok {
			t.Errorf("%s: not a built-in script", name)
			continue
		}
		sum := sha256.Sum256([]byte(content))
		for _, h := range hashes {
			if len(h) != 64 || strings.ToLower(h) != h {
				t.Errorf("%s: %q is not a lowercase SHA-256", name, h)
			}
			if h == hex.EncodeToString(sum[:]) {
				t.Errorf("%s: the current content is listed as an earlier version", name)
			}
		}
	}
	if strings.Contains(current["Report backup status: SQL Server"], "agent_datetime") {
		t.Error("the SQL Server script calls msdb.dbo.agent_datetime, which SQLAgentReaderRole may not run")
	}
	// Every source that lists its jobs has a script that sends the list, and no script sends a status the server
	// refuses.
	for _, src := range backupSources {
		if src.ListsJobs && !strings.Contains(current[src.AgentScript], "KJ-BACKUP-JOBS") {
			t.Errorf("%s: lists its jobs, but %q sends no KJ-BACKUP-JOBS line", src.Key, src.AgentScript)
		}
	}
	for name, content := range current {
		if strings.Contains(content, "'unknown'") {
			t.Errorf("%s: sends the status unknown, which the server refuses", name)
		}
	}
}

// A monitor that watches more than one job names the job of its latest result; one that watches a single job does not
// repeat it.
func TestBackupHealthNamesTheJob(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mon := &backupMonitor{Name: "Veeam", Enabled: true, Schedule: backupSchedule{Type: "interval", Hours: 26}, Timezone: "UTC",
		AlertFailure: true, AlertMissed: true, FailuresToAlert: 1, CreatedAt: now.Add(-30 * 24 * time.Hour)}
	at, message := ts("2026-12-02T04:10:00Z"), "SQL-2012: warning, Changed block tracking is disabled for this VM."
	for _, c := range []struct {
		match, status string
		failures      int
		want          string
	}{
		{"", "warning", 0, "Host-01 Nightly Backup finished with warnings: SQL-2012: warning, Changed block tracking is disabled for this VM."},
		{"Host-01*", "warning", 0, "Host-01 Nightly Backup finished with warnings: SQL-2012"},
		{"host-01 nightly backup", "warning", 0, "The last backup finished with warnings: SQL-2012"},
		{"", "failed", 1, "Host-01 Nightly Backup failed: SQL-2012"},
		{"", "failed", 3, "Host-01 Nightly Backup failed (3 failed results in a row): SQL-2012"},
		{"Host-01 Nightly Backup", "failed", 3, "The last 3 backups failed: SQL-2012"},
		{"", "success", 0, "Host-01 Nightly Backup succeeded"},
		{"", "running", 0, "Host-01 Nightly Backup is running"},
	} {
		mon.JobMatch = c.match
		heard(mon, "Host-01 Nightly Backup", c.status, at, c.failures, message)
		if _, r, _ := mon.evaluate(now); !strings.HasPrefix(r, c.want) {
			t.Errorf("%q %s %d: %q, want %q…", c.match, c.status, c.failures, r, c.want)
		}
	}
	mon.JobMatch = ""
	heard(mon, "", "warning", at, 0, message)
	if _, r, _ := mon.evaluate(now); !strings.HasPrefix(r, "The last backup finished with warnings") {
		t.Errorf("no job: %q", r)
	}
}

// A monitor that hears from several jobs is as healthy as its worst one, and says which jobs have a problem.
func TestBackupHealthOfSeveralJobs(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	job := func(name, status string, hoursAgo, failures int) backupMonitorJob {
		at := now.Add(-time.Duration(hoursAgo) * time.Hour)
		return backupMonitorJob{CreatedAt: now.Add(-60 * 24 * time.Hour), backupState: backupState{Job: name, Status: status, ResultAt: &at, Failures: failures}}
	}
	own := func(j backupMonitorJob, s backupSchedule) backupMonitorJob { j.Schedule = &s; return j }
	many := func(n int) (list []backupMonitorJob) {
		for i := 0; i < n; i++ {
			list = append(list, job(string(rune('A'+i)), "failed", i+1, 1))
		}
		return list
	}
	daily, problems := backupSchedule{Type: "interval", Hours: 26}, backupSchedule{Type: "failures", Hours: 24}
	for _, c := range []struct {
		what         string
		schedule     backupSchedule
		threshold    int
		jobs         []backupMonitorJob
		health, want string
		alert        bool
	}{
		{"a later success of another job", daily, 1, []backupMonitorJob{job("Files", "success", 1, 0), job("SQL", "failed", 5, 1)}, "failed", "SQL failed", true},
		{"all well", daily, 1, []backupMonitorJob{job("Files", "success", 1, 0), job("SQL", "success", 5, 0)}, "ok", "The last backup of each job succeeded (2 jobs)", false},
		{"a weekly job", daily, 1, []backupMonitorJob{job("Files", "success", 1, 0), job("Weekly", "success", 150, 0)}, "ok", "The last backup of each job succeeded (2 jobs)", false},
		{"nothing from any job", daily, 1, []backupMonitorJob{job("Files", "success", 30, 0), job("SQL", "success", 40, 0)}, "missed", "No result in the last 26 hours", true},
		{"an old failure, and nothing from any job", daily, 1, []backupMonitorJob{job("Files", "success", 30, 0), job("SQL", "failed", 40, 1)}, "failed",
			"SQL failed; No result in the last 26 hours", true},
		{"nothing from any job since a failure", daily, 2, []backupMonitorJob{job("Files", "success", 40, 0), job("SQL", "failed", 30, 1)}, "failed",
			"SQL failed; No result in the last 26 hours", true},
		{"failures and warnings", daily, 1, []backupMonitorJob{job("Files", "warning", 1, 0), job("Mail", "failed", 9, 1), job("SQL", "failed", 5, 3)}, "failed",
			"SQL failed (3 failed results in a row); Mail failed; Files finished with warnings", true},
		{"each job counts its own failures", daily, 2, []backupMonitorJob{job("Files", "failed", 1, 1), job("SQL", "failed", 5, 1)}, "failed", "Files failed; SQL failed", false},
		{"one job over the threshold", daily, 2, []backupMonitorJob{job("Files", "failed", 1, 1), job("SQL", "failed", 5, 2)}, "failed",
			"SQL failed (2 failed results in a row); Files failed", true},
		{"no more than five are described", daily, 1, many(7), "failed", "A failed; B failed; C failed; D failed; E failed; and 2 more", true},
		{"results without a job name", daily, 1, []backupMonitorJob{job("", "failed", 5, 1), job("SQL", "success", 1, 0)}, "failed", "A backup without a job name failed", true},
		{"running", daily, 1, []backupMonitorJob{job("Files", "running", 20, 0), job("SQL", "success", 1, 0)}, "running", "Files is running", false},
		{"running, and another failed", daily, 1, []backupMonitorJob{job("Files", "running", 20, 0), job("SQL", "failed", 1, 1)}, "failed", "SQL failed", true},
		{"a job's own schedule", daily, 1, []backupMonitorJob{job("Files", "success", 1, 0), own(job("Weekly", "success", 200, 0), backupSchedule{Type: "interval", Hours: 170})}, "missed",
			"Weekly: no result in the last 170 hours", true},
		{"a late job that failed once of two", daily, 2, []backupMonitorJob{job("Files", "success", 1, 0), own(job("SQL", "failed", 50, 1), daily)}, "missed",
			"SQL: no result in the last 26 hours", true},
		{"due on Sundays", daily, 1, []backupMonitorJob{job("Files", "success", 1, 0),
			own(job("Weekly", "success", 24*11, 0), backupSchedule{Type: "days", Days: []int{0}, Due: "08:00"})}, "missed", "Weekly: no result for the backup due by Sun Nov 29 08:00", true},
		{"only problems are reported", problems, 1, []backupMonitorJob{job("Files", "success", 1, 0), job("SQL", "failed", 5, 1)}, "failed", "SQL failed", true},
		{"a problem that cleared", problems, 1, []backupMonitorJob{job("Files", "failed", 30, 1), job("SQL", "failed", 50, 1)}, "ok", "No problem reported in the last 24 hours", false},
	} {
		mon := &backupMonitor{Name: "Veeam", Enabled: true, Schedule: c.schedule, Timezone: "UTC", AlertFailure: true, AlertMissed: true,
			FailuresToAlert: c.threshold, CreatedAt: now.Add(-60 * 24 * time.Hour), Jobs: c.jobs}
		for i := range c.jobs {
			if at := c.jobs[i].ResultAt; mon.LastResultAt == nil || at.After(*mon.LastResultAt) {
				mon.LastResultAt = at
			}
		}
		if h, r, alert := mon.evaluate(now); h != c.health || r != c.want || alert != c.alert {
			t.Errorf("%s: %s, %q, alert %v; want %s, %q, %v", c.what, h, r, alert, c.health, c.want, c.alert)
		}
	}
	// Every job was removed: the next result starts again.
	mon := &backupMonitor{Enabled: true, Schedule: daily, Timezone: "UTC", CreatedAt: now.Add(-60 * 24 * time.Hour), LastResultAt: ts("2026-12-02T01:00:00Z")}
	if h, r, alert := mon.evaluate(now); h != "pending" || alert || r != "Waiting for the next result" {
		t.Errorf("no jobs: %s %q %v", h, r, alert)
	}
}

// KJ-BACKUP-JOBS lines: one list per product (the last wins), named as the source names it, jobs sorted without
// blanks or repeats; a bad line is reported and skipped.
func TestParseBackupJobLists(t *testing.T) {
	out := "Host-01: warning\r\n" +
		`KJ-BACKUP-JOBS {"product":"veeam backup & replication","jobs":[{"name":"b","type":"Backup Copy","scheduled":false},{"name":" A "},{"name":""},{"name":"a"}]}` + "\r\n" +
		`KJ-BACKUP-JOBS {"product":"SQL Server","jobs":[{"name":"old"}]}` + "\n" +
		`  KJ-BACKUP-JOBS {"product":"SQL Server","jobs":[{"name":"Database PTI","type":"Database"}]}` + "\n" +
		`KJ-BACKUP-JOBS {"product":"","jobs":[]}` + "\n" +
		`KJ-BACKUP-JOBS {not json}` + "\n" +
		`KJ-BACKUP {"product":"SQL Server","job":"x","status":"success"}` + "\n"
	lists, problems := parseBackupJobLists(out)
	if len(problems) != 2 {
		t.Errorf("problems: %v", problems)
	}
	if len(lists) != 2 {
		t.Fatalf("lists: %+v", lists)
	}
	veeam, sql := lists[0], lists[1]
	if veeam.Product != "Veeam Backup & Replication" || len(veeam.Jobs) != 2 || veeam.Jobs[0].Name != "A" || veeam.Jobs[1].Name != "b" ||
		veeam.Jobs[1].Type != "Backup Copy" || veeam.Jobs[1].Scheduled == nil || *veeam.Jobs[1].Scheduled {
		t.Errorf("veeam: %+v", veeam)
	}
	if sql.Product != "SQL Server" || len(sql.Jobs) != 1 || sql.Jobs[0].Name != "Database PTI" {
		t.Errorf("sql: %+v", sql)
	}
	var many strings.Builder
	many.WriteString(`KJ-BACKUP-JOBS {"product":"Other","jobs":[`)
	for i := 0; i < 600; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `{"name":"job %03d"}`, i)
	}
	many.WriteString("]}")
	if lists, _ := parseBackupJobLists(many.String()); len(lists) != 1 || len(lists[0].Jobs) != maxBackupJobs {
		t.Errorf("many jobs: %d lists", len(lists))
	}
	if got := collectionProblem("success", out, nil); strings.Contains(got, "KJ-BACKUP") || !strings.HasPrefix(got, "Host-01: warning") {
		t.Errorf("collection problem keeps report lines: %q", got)
	}
}
