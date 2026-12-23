package rmm

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestBackupPresetParts: what the presets read as the part that tells jobs with one name apart.
func TestBackupPresetParts(t *testing.T) {
	mail := func(subject, body string) *backupInput { return email(subject, "", body) }
	hook := func(json string) *backupInput { return webhookInput("application/json", []byte(json), nil) }
	trap := func(text string) *backupInput { return textTrapInput(text, "10.0.0.5") }
	for _, c := range []struct {
		source, channel string
		in              *backupInput
		job, part       string
	}{
		{"proxmox_bs", "email", mail("Verify Datastore 'store1' failed", ""), "store1", "Verify"},
		{"proxmox_bs", "email", mail("Garbage Collect Datastore 'store1' successful", "Datastore: store1\nTask ID: UPID:pbs"), "store1", "Garbage Collect"},
		{"proxmox_bs", "email", mail("Pruning datastore 'store1' successful", ""), "store1", "Pruning"},
		{"proxmox_bs", "email", mail("Sync remote 'offsite' datastore 'store2' failed", ""), "store2", "Sync remote 'offsite'"},
		{"proxmox_bs", "email", mail("Verify Datastore 'store1' successful", "Job ID:    v-3fb63f4a-1c12\nDatastore: store1"), "store1", "Verify v-3fb63f4a-1c12"},
		{"proxmox_bs", "webhook", hook(`{"severity":"info","fields":{"type":"gc","datastore":"store1","hostname":"pbs"}}`), "store1", "gc, pbs"},
		{"proxmox_ve", "webhook", hook(`{"severity":"info","fields":{"type":"vzdump","hostname":"pve1","job-id":"backup-1"}}`), "backup-1", "pve1"},
		{"proxmox_ve", "webhook", hook(`{"severity":"info","fields":{"type":"vzdump","hostname":"pve1"}}`), "pve1", ""},
		{"macrium", "email", mail("Macrium Reflect Success - PC01 - Daily Image", ""), "Daily Image", "PC01"},
		{"acronis", "email", mail("[Backup failed] Device: PC-07 Plan: Servers to cloud", ""), "PC-07", "Servers to cloud"},
		{"veeam_agent_windows", "email", mail("[Success] PC-01: Backup Job 1", ""), "Backup Job 1", "PC-01"},
		{"veeam_agent_windows", "email", mail("[Success] Backup Job 1", ""), "Backup Job 1", ""},
		{"sql_server", "email", mail(`SQL Server Job System: 'Full' completed on \\SQL01\SALES`, "STATUS: Succeeded"), "Full", `SQL01\SALES`},
		{"synology", "email", mail("Backup task Office on NAS01 has completed", ""), "Office", ""},
		{"synology", "webhook", hook(`{"text":"[NAS01] Backup task Office has been completed."}`), "Office", ""},
		{"datto", "email", mail("Backup alert", "Screenshot verification failed for SERVER01"), "SERVER01", ""},
		{"datto", "email", mail("Backup alert", "We were unable to backup SERVER01 from your account."), "SERVER01", ""},
		{"veeam_br", "email", mail("[Success] Daily Backup (3 machines)", ""), "Daily Backup", ""},
		{"veeam_br", "snmp", trap("1.3.6.1.4.1.31023.1.1.102 = Daily\n1.3.6.1.4.1.31023.1.1.103 = Success"), "Daily", "10.0.0.5"},
		{"windows_server_backup", "webhook", hook(`{"status":"success","job":"Scheduled backup","host":"SRV1"}`), "Scheduled backup", "SRV1"},
		{"generic", "webhook", webhookInput("", nil, url.Values{"status": {"ok"}, "job": {"Nightly"}}), "Nightly", ""},
		{"generic", "snmp", trap("1.2.3 = backup failed"), "", "10.0.0.5"},
	} {
		if out := backupSourceByKey[c.source].rules(c.channel).evaluate(c.in); out.Ignored || out.Job != c.job || out.Part != c.part {
			t.Errorf("%s by %s: job %q part %q (ignored %v), want %q %q", c.source, c.channel, out.Job, out.Part, out.Ignored, c.job, c.part)
		}
	}
}

// backupWordings are a failure and a success of one job, as each source words them in an email.
var backupWordings = []struct{ source, failure, failureBody, success, successBody string }{
	{"veeam_br", "[Failed] Nightly (3 objects) 1 failed", "", "[Success] Nightly (3 objects)", ""},
	{"veeam_agent_windows", "[Failed] PC01: Job 1", "", "[Success] PC01: Job 1", ""},
	{"sql_server", `SQL Server Job System: 'Full' completed on \\SQL01`, "STATUS: \tFailed", `SQL Server Job System: 'Full' completed on \\SQL01`, "STATUS: \tSucceeded"},
	{"proxmox_ve", "vzdump backup status (pve1.example): backup failed", "", "vzdump backup status (pve1.example): backup successful", ""},
	{"proxmox_bs", "Verify Datastore 'store1' failed", "Job ID:    v-1\nDatastore: store1\n\nVerification failed on these snapshots/groups:\n\n\tvm/100",
		"Verify Datastore 'store1' successful", "Job ID:    v-1\nDatastore: store1\n\nVerification successful."},
	{"proxmox_bs", "Garbage Collect Datastore 'store1' failed", "Datastore: store1\n\nGarbage collection failed: no space", "Garbage Collect Datastore 'store1' successful",
		"Datastore: store1\nTask ID:   UPID:pbs"},
	{"acronis", "[Backup did not start] Device: PC-07 Plan: Servers", "", "[Backup succeeded] Device: PC-07 Plan: Servers", ""},
	{"datto", "Backup alert", "We were unable to backup SERVER01 from your account. The last screenshot verification succeeded for SERVER01.", "Backup alert", "Backup succeeded: backup of SERVER01"},
	{"macrium", "Macrium Reflect Failure - PC01 - Daily", "", "Macrium Reflect Success - PC01 - Daily", ""},
	{"synology", "Failed to run backup task Office on NAS01.", "", "Backup task Office on NAS01 has completed", ""},
	{"synology", "Backup task Office on NAS01 partially failed", "", "Backup task Office on NAS01 has completed successfully", ""},
	{"synology", "NAS01: backup task Office failed", "", "Backup task Office on NAS01 completed successfully", ""},
	{"synology", "Backup task Office could not be completed", "", "Backup task Office successfully completed", ""},
	{"synology", "Data backup task on NAS01 failed", "", "Data backup task on NAS01 successfully completed", ""},
}

// TestBackupSuccessFindsTheFailure: what a preset reads as the job does not change with the words for how it went.
func TestBackupSuccessFindsTheFailure(t *testing.T) {
	seen := map[string]bool{}
	for _, w := range backupWordings {
		rs := backupSourceByKey[w.source].Email
		bad, good := rs.evaluate(email(w.failure, "", w.failureBody)), rs.evaluate(email(w.success, "", w.successBody))
		if bad.Status != "failed" || good.Status != "success" || bad.Job == "" || bad.Job != good.Job || bad.Part != good.Part {
			t.Errorf("%s: %q is %s of %q (%q), %q is %s of %q (%q)", w.source, w.failure, bad.Status, bad.Job, bad.Part, w.success, good.Status, good.Job, good.Part)
		}
		seen[w.source] = true
	}
	for _, s := range backupSources {
		if s.Email != nil && s.Email.JobField != "" && !seen[s.Key] {
			t.Errorf("%s reads a job from its emails: add a failure and a success", s.Key)
		}
	}
}

func TestNamesComputer(t *testing.T) {
	for _, c := range []struct {
		part, computer string
		want           bool
	}{
		{"SRV1", "srv1", true},
		{"SRV1", "SRV2", false},
		{"SRV1", "SRV10", false},
		{"ACCOUNTING-SERV", "accounting-server-1", true}, // COMPUTERNAME has 15 characters
		{"accounting-server-1", "ACCOUNTING-SERV", true},
		{"ACCOUNTING-SER", "accounting-server-1", false},
		{"accounting-server-2", "accounting-server-1", false},
		{"srv1.client.test", "SRV1", true},
		{"10.0.0.5", "10", false},
		{`SRV1\SALES`, "SRV1", false},
		{"", "SRV1", false},
		{"SRV1", "", false},
	} {
		if got := namesComputer(c.part, c.computer); got != c.want {
			t.Errorf("%q names %q: %v", c.part, c.computer, got)
		}
	}
}

// TestBackupPresetsSayWhatTheyMix: a preset either reads what tells jobs apart from its messages, or the page says what
// needs a monitor of its own.
func TestBackupPresetsSayWhatTheyMix(t *testing.T) {
	for _, s := range backupSources {
		for _, ch := range []string{"email", "webhook", "snmp"} {
			if rs := s.rules(ch); rs != nil && rs.PartField == nil && s.OnePer[ch] == "" {
				t.Errorf("%s by %s neither tells jobs with one name apart nor says to use one monitor each", s.Key, ch)
			}
		}
		for ch := range s.OnePer {
			if !s.supports(ch) {
				t.Errorf("%s speaks of %s, which it does not have", s.Key, ch)
			}
		}
	}
}

// TestBackupRulesOfTheirOwn: rules saved before they could say what tells jobs apart follow the preset as long as they
// read the job as it does; empty fields say that nothing does.
func TestBackupRulesOfTheirOwn(t *testing.T) {
	preset := backupSourceByKey["macrium"].Email
	in := email("Macrium Reflect Success - PC01 - Daily", "", "")
	own := &backupRuleSet{JobField: preset.JobField, JobPattern: preset.JobPattern}
	if p := own.withPreset(preset).evaluate(in).Part; p != "PC01" {
		t.Errorf("the preset's job: %q", p)
	}
	if own.PartField != nil {
		t.Error("the saved rules were changed")
	}
	if p := (&backupRuleSet{JobField: "subject"}).withPreset(preset).evaluate(in).Part; p != "" {
		t.Errorf("a job of their own: %q", p)
	}
	own.PartField = partOf("")
	if p := own.withPreset(preset).evaluate(in).Part; p != "" {
		t.Errorf("nothing tells them apart: %q", p)
	}
	if err := (&backupRuleSet{PartPattern: "("}).validate(); err == nil {
		t.Error("a pattern that is no regular expression was accepted")
	}
	if err := (&backupRuleSet{PartField: partOf(strings.Repeat("x", 201))}).validate(); err == nil {
		t.Error("too many fields were accepted")
	}
	// Several fields that all count, a field that is not set, and the first of a list.
	for fields, want := range map[string]string{"from, subject": "a@b.test, Macrium Reflect Success - PC01 - Daily", "to, from": "a@b.test", "to|from": "a@b.test"} {
		if p := (&backupRuleSet{PartField: partOf(fields)}).evaluate(email("Macrium Reflect Success - PC01 - Daily", "a@b.test", "")).Part; p != want {
			t.Errorf("fields %s: %q, want %q", fields, p, want)
		}
	}
}

// TestBackupDaysWithParts: two computers with one job name are two jobs in the day's color too, and a system database
// that never had a backup gives a day no color.
func TestBackupDaysWithParts(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mon := &backupMonitor{Source: "sql_server", Schedule: backupSchedule{Type: "interval", Hours: 26}, Timezone: "UTC", CreatedAt: now.Add(-60 * 24 * time.Hour)}
	runs := []backupRunAt{
		{Job: "Full", Part: "SQL01", Status: "failed", At: *ts("2026-12-02T01:00:00Z")},
		{Job: "Full", Part: "sql02", Status: "success", At: *ts("2026-12-02T02:00:00Z")},
	}
	if d := backupDays(mon, runs, now, 14)[13]; d.Status != "failed" || d.Count != 2 {
		t.Errorf("two servers: %+v", d)
	}
	runs = []backupRunAt{
		{Job: "Database Sales", Status: "success", At: *ts("2026-12-02T01:00:00Z")},
		{Job: "Database master", Status: "failed", At: *ts("2026-12-02T02:00:00Z")},
	}
	master := backupMonitorJob{backupState: backupState{Job: "Database master", Status: "failed", ResultAt: ts("2026-12-02T02:00:00Z"), Untimed: true}}
	mon.Jobs = []backupMonitorJob{master}
	if d := backupDays(mon, runs, now, 14)[13]; d.Status != "success" || d.Count != 1 {
		t.Errorf("master never had a backup: %+v", d)
	}
	mon.Jobs[0].SuccessAt = ts("2026-11-02T02:00:00Z")
	if d := backupDays(mon, runs, now, 14)[13]; d.Status != "failed" {
		t.Errorf("master had a backup: %+v", d)
	}
}
