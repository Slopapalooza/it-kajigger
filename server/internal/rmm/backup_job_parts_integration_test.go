//go:build integration

// Jobs of a backup monitor that go by one name, move to a monitor of their own, stop reporting, or are more than a
// monitor keeps, against a real database (backupLab is in backup_monitor_jobs_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'BackupJobs' -v
package rmm

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"kajigger/internal/mail"
)

func (l *backupLab) exec(q string, args ...any) {
	l.t.Helper()
	if _, err := l.m.a.DB.Exec(l.ctx, q, args...); err != nil {
		l.t.Fatalf("%s: %v", q, err)
	}
}

// email sends a notification to the monitor's own address.
func (l *backupLab) email(id int64, subject, body string, ago time.Duration) {
	l.t.Helper()
	mon, err := l.m.backupMonitor(l.ctx, id)
	mustDo(l.t, err)
	in := &mail.Inbound{Subject: subject, From: "backup@client.test", Text: body, Date: time.Now().Add(-ago), MessageID: fmt.Sprintf("%s-%d-%d", l.stamp, id, time.Now().UnixNano())}
	taken, note, err := l.m.emailToMonitor(l.ctx, mon, in, emailInput(in))
	mustDo(l.t, err)
	if !taken || strings.Contains(note, "Unmatched") {
		l.t.Fatalf("email %q: %v %s", subject, taken, note)
	}
}

// hook posts a payload to the monitor's webhook URL.
func (l *backupLab) hook(id int64, payload map[string]any, ago time.Duration) {
	l.t.Helper()
	st, setup := l.call("POST", fmt.Sprintf("/backups/%d/setup/reveal", id), nil)
	if st != 200 {
		l.t.Fatalf("setup: %d %v", st, setup)
	}
	u, err := url.Parse(setup["webhook"].(map[string]any)["url"].(string))
	mustDo(l.t, err)
	payload["timestamp"] = time.Now().Add(-ago).Unix()
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest("POST", strings.TrimPrefix(u.Path, "/api/v1"), strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	l.router.ServeHTTP(rec, req)
	if rec.Code != 202 {
		l.t.Fatalf("webhook %s: %d %s", raw, rec.Code, rec.Body)
	}
}

// parts lists the monitor's jobs as "job/part health".
func (l *backupLab) parts(id int64) string {
	l.t.Helper()
	_, mon := l.call("GET", fmt.Sprintf("/backups/%d", id), nil)
	var out []string
	list, _ := mon["jobs"].([]any)
	for _, j := range list {
		row := j.(map[string]any)
		out = append(out, fmt.Sprintf("%v/%v %v", row["job"], row["part"], row["health"]))
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

func (l *backupLab) told() []string {
	time.Sleep(200 * time.Millisecond) // notifications are sent on their own
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.notified
	l.notified = nil
	return out
}

func (l *backupLab) ticketNotes(id int64, like string) (n int) {
	l.t.Helper()
	mustDo(l.t, l.m.a.DB.QueryRow(l.ctx, `select count(*) from ticket_replies r join alerts a on a.ticket_id = r.ticket_id
		where a.condition_key = $1 and r.kind = 'system' and r.body like '%'||$2||'%'`, fmt.Sprintf("backup:%d", id), like).Scan(&n))
	return n
}

// quiet lets time pass without results.
func (l *backupLab) quiet(id int64, d time.Duration) {
	l.t.Helper()
	l.exec(`update backup_monitors set last_result_at = last_result_at - $2::text::interval, created_at = created_at - interval '30 days' where id = $1`, id, d.String())
	l.exec(`update backup_monitor_jobs set last_result_at = last_result_at - $2::text::interval where monitor_id = $1`, id, d.String())
	l.m.backupTick(l.ctx)
}

func byEmail(source string) map[string]any {
	return map[string]any{"source": source, "agent_enabled": false, "agent_device_id": nil, "email_enabled": true}
}

func byWebhook(source string) map[string]any {
	return map[string]any{"source": source, "agent_enabled": false, "agent_device_id": nil, "webhook_enabled": true}
}

// TestBackupJobsAllSilent: while one job's alert is open, that no job reports any more is told like a job that joins:
// with a notification, an activity, and a note on the ticket.
func TestBackupJobsAllSilent(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Silent", map[string]any{"create_ticket": true})
	l.report(veeam, "SQL", "failed", 3*time.Hour)
	l.report(veeam, "Files", "success", 2*time.Hour)
	if sent := l.told(); len(sent) != 1 {
		t.Fatalf("one failure: %q", sent)
	}
	l.quiet(id, 30*time.Hour)
	l.expect("nothing for 30 hours", id, "failed", true, "SQL failed: SQL says failed; No result in the last 26 hours")
	if sent := l.told(); len(sent) != 1 || !strings.HasPrefix(sent[0], "Backup missed: Silent") || !strings.Contains(sent[0], "No result in the last 26 hours") {
		t.Errorf("notifications of the silence: %q", sent)
	}
	if n := l.ticketNotes(id, "No result in the last 26 hours"); n != 1 {
		t.Errorf("ticket notes about the silence: %d", n)
	}
	var activities int
	mustDo(t, l.m.a.DB.QueryRow(l.ctx, `select count(*) from activities where kind = 'backup.missed' and (data->>'backup_monitor_id')::bigint = $1`, id).Scan(&activities))
	if activities != 1 {
		t.Errorf("activities about the silence: %d", activities)
	}
	// Told once, and again when it happens again.
	l.m.refreshBackupMonitor(l.ctx, id, true)
	if sent := l.told(); len(sent) != 0 {
		t.Errorf("told twice: %q", sent)
	}
	l.report(veeam, "Files", "success", time.Minute)
	l.expect("Files reports again", id, "failed", true, "SQL failed")
	l.quiet(id, 30*time.Hour)
	if sent := l.told(); len(sent) != 1 || !strings.Contains(sent[0], "No result in the last 26 hours") {
		t.Errorf("the second silence: %q", sent)
	}

	// The job that reported last does not decide it, and neither does the number of failures it takes to alert.
	l.exec(`delete from backup_monitors where id = $1`, id) // one device's reports go to one monitor
	id = l.monitor("Silent after a failure", map[string]any{"failures_to_alert": 2})
	l.report(veeam, "Files", "success", 3*time.Hour)
	l.report(veeam, "SQL", "failed", 2*time.Hour)
	l.expect("one failure of two", id, "failed", false, "SQL failed")
	l.quiet(id, 30*time.Hour)
	l.expect("then nothing", id, "failed", true, "No result in the last 26 hours")

	// An alert from an earlier version does not say what it is about: its jobs stay as they are, the silence is told.
	l.exec(`delete from backup_monitors where id = $1`, id)
	id = l.monitor("Silent since before", nil)
	l.report(veeam, "SQL", "failed", 3*time.Hour)
	l.report(veeam, "Files", "failed", 2*time.Hour)
	l.exec(`update alerts set data = data - 'jobs' - 'results' where condition_key = $1`, fmt.Sprintf("backup:%d", id))
	l.told()
	l.quiet(id, 30*time.Hour)
	if sent := l.told(); len(sent) != 1 || !strings.HasPrefix(sent[0], "Backup missed: ") || strings.Contains(sent[0], "SQL") {
		t.Errorf("an alert from before: %q", sent)
	}
}

// TestBackupJobsWithOneName: where the message names the task, the plan, or the computer, a success of one does not
// cover the failure of another that has the same job name, on a monitor for every job and on one for that name.
func TestBackupJobsWithOneName(t *testing.T) {
	l := newBackupLab(t)
	type message struct {
		subject, body string
		payload       map[string]any
	}
	mail := func(subject string) message { return message{subject: subject} }
	hook := func(kv ...string) message {
		p := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			if k, ok := strings.CutPrefix(kv[i], "fields."); ok {
				f, _ := p["fields"].(map[string]any)
				if f == nil {
					f = map[string]any{}
					p["fields"] = f
				}
				f[k] = kv[i+1]
				continue
			}
			p[kv[i]] = kv[i+1]
		}
		return message{payload: p}
	}
	for _, c := range []struct {
		source, job           string
		failed, other, better message
		name                  string // of the failed job
	}{
		{"proxmox_bs", "store1", mail("Verify Datastore 'store1' failed"), mail("Garbage Collect Datastore 'store1' successful"),
			mail("Verify Datastore 'store1' successful"), "store1 (Verify)"},
		{"proxmox_bs", "store1", mail("Sync remote 'a' datastore 'store1' failed"), mail("Sync remote 'b' datastore 'store1' successful"),
			mail("Sync remote 'a' datastore 'store1' successful"), "store1 (Sync remote 'a')"},
		{"proxmox_bs", "store1", message{subject: "Verify Datastore 'store1' failed", body: "Job ID:    v-1\nDatastore: store1\n\nVerification failed."},
			message{subject: "Verify Datastore 'store1' successful", body: "Job ID:    v-2\nDatastore: store1\n\nVerification successful."},
			message{subject: "Verify Datastore 'store1' successful", body: "Job ID:    v-1\nDatastore: store1\n\nVerification successful."}, "store1 (Verify v-1)"},
		{"proxmox_bs", "store1", hook("severity", "error", "fields.type", "gc", "fields.datastore", "store1", "fields.hostname", "pbs1"),
			hook("severity", "info", "fields.type", "gc", "fields.datastore", "store1", "fields.hostname", "pbs2"),
			hook("severity", "info", "fields.type", "gc", "fields.datastore", "store1", "fields.hostname", "pbs1"), "store1 (gc, pbs1)"},
		{"proxmox_ve", "backup-1", hook("severity", "error", "fields.type", "vzdump", "fields.job-id", "backup-1", "fields.hostname", "pve1"),
			hook("severity", "info", "fields.type", "vzdump", "fields.job-id", "backup-1", "fields.hostname", "pve2"),
			hook("severity", "info", "fields.type", "vzdump", "fields.job-id", "backup-1", "fields.hostname", "pve1"), "backup-1 (pve1)"},
		{"macrium", "Daily Image", mail("Macrium Reflect Failure - PC01 - Daily Image"), mail("Macrium Reflect Success - PC02 - Daily Image"),
			mail("Macrium Reflect Success - PC01 - Daily Image"), "Daily Image (PC01)"},
		{"acronis", "PC-07", mail("[Backup failed] Device: PC-07 Plan: Servers to cloud"), mail("[Backup succeeded] Device: PC-07 Plan: Local"),
			mail("[Backup succeeded] Device: PC-07 Plan: Servers to cloud"), "PC-07 (Servers to cloud)"},
		{"veeam_br", "SQL", mail("[Failed] SQL (2019) (3 objects) 1 failed"), mail("[Success] SQL (2022) (3 objects)"), mail("[Success] SQL (2019) (2 objects)"), "SQL (2019)"},
		{"datto", "FS01", mail("Unable to back up FS01"), mail("Screenshot verification succeeded for FS01"), mail("Backup succeeded: backup of FS01"), "FS01"},
		{"datto", "FS01", message{subject: "Screenshot verification succeeded for FS01", body: "Host: FS01\nThe last backup failed."},
			mail("Screenshot verification succeeded for FS01"), mail("Backup completed: backup of FS01"), "FS01"},
		{"synology", "Office", mail("Backup task Office on NAS01 failed"), mail("Integrity check of backup task Office on NAS01 completed"),
			mail("Backup task Office on NAS01 completed"), "Office"},
		{"veeam_agent_windows", "Backup Job 1", mail("[Failed] PC01: Backup Job 1"), mail("[Success] PC02: Backup Job 1"), mail("[Success] PC01: Backup Job 1"), "Backup Job 1 (PC01)"},
		{"sql_server", "Full", message{subject: `SQL Server Job System: 'Full' completed on \\SQL01`, body: "STATUS: \tFailed"},
			message{subject: `SQL Server Job System: 'Full' completed on \\SQL02\SALES`, body: "STATUS: \tSucceeded"},
			message{subject: `SQL Server Job System: 'Full' completed on \\SQL01`, body: "STATUS: \tSucceeded"}, "Full (SQL01)"},
		{"windows_server_backup", "Scheduled backup", hook("status", "failed", "job", "Scheduled backup", "host", "SRV1"),
			hook("status", "success", "job", "Scheduled backup", "host", "SRV2"), hook("status", "success", "job", "Scheduled backup", "host", "SRV1"), "Scheduled backup (SRV1)"},
	} {
		for _, match := range []string{"", c.job} {
			what := fmt.Sprintf("%s, job match %q, %s", c.source, match, c.name)
			settings := byEmail(c.source)
			if c.failed.payload != nil {
				settings = byWebhook(c.source)
			}
			settings["job_match"] = match
			id := l.monitor("One name", settings)
			send := func(m message, ago time.Duration) {
				t.Helper()
				if m.payload != nil {
					l.hook(id, m.payload, ago)
				} else {
					l.email(id, m.subject, m.body, ago)
				}
			}
			send(c.failed, 3*time.Hour)
			send(c.other, 2*time.Hour)
			l.expect(what+": the other one succeeded", id, "failed", true, c.name+" failed")
			send(c.better, time.Hour)
			l.expect(what+": the same one succeeded", id, "ok", false, "")
			if _, mon := l.call("GET", fmt.Sprintf("/backups/%d", id), nil); len(mon["jobs"].([]any)) != 2 {
				t.Errorf("%s: %s", what, l.parts(id))
			}
		}
	}
}

// TestBackupJobsUnrecognized: a message that no rule recognizes counts as a warning, but it does not end a failure, and
// the failures around it are in a row.
func TestBackupJobsUnrecognized(t *testing.T) {
	l := newBackupLab(t)
	var id int64
	for _, alert := range []string{"%s Device: PC-07 Plan: Backup to cloud", "[%s] Device: PC-07 Plan: Backup to cloud"} {
		id = l.monitor("Protection plan", byEmail("acronis"))
		send := func(name, body string, ago time.Duration) { l.email(id, fmt.Sprintf(alert, name), body, ago) }
		send("Backup failed", "", 6*time.Hour)
		send("Malware is detected and blocked", "Severity: Warning\nThe file was successfully quarantined.", 5*time.Hour)
		l.expect(alert+": a message about malware", id, "failed", true, "PC-07 (Backup to cloud) failed")
		send("Patches installed successfully", "", 4*time.Hour)
		send("Backup validation succeeded", "", 4*time.Hour)
		l.expect(alert+": patches and a validation", id, "failed", true, "PC-07 (Backup to cloud) failed")
		send("Backup succeeded", "", 3*time.Hour)
		l.expect(alert+": a good backup", id, "ok", false, "")
		send("Malware is detected and blocked", "", 2*time.Hour)
		l.expect(alert+": without a failure", id, "warning", false, "PC-07 (Backup to cloud) finished with warnings")
	}

	// A monitor for one job counts messages that name no job.
	settings := byEmail("veeam_br")
	settings["job_match"] = "Nightly"
	id = l.monitor("One job", settings)
	l.email(id, "[Failed] Nightly (3 objects) 1 failed", "", 3*time.Hour)
	l.email(id, "Your license expires in 7 days", "", 2*time.Hour)
	l.expect("a message about the license", id, "failed", true, "The last backup failed")
	l.email(id, "[Warning] Nightly (3 objects) 1 issue", "", time.Hour)
	l.expect("a backup that ran with warnings", id, "warning", false, "")

	settings = byWebhook("veeam_br")
	settings["failures_to_alert"] = 2
	id = l.monitor("Script", settings)
	for i, status := range []string{"failed", "unknown", "failed"} {
		l.expect("before "+status, id, []string{"pending", "failed", "failed"}[i], false, "")
		l.hook(id, map[string]any{"status": status, "job": "Nightly", "host": "SRV1"}, time.Duration(5-i)*time.Hour)
	}
	l.expect("two failures", id, "failed", true, "Nightly (SRV1) failed (2 failed results in a row)")
}

// TestBackupJobsProblemsOnly: for a product that reports only problems, a warning and a good screenshot leave the alert
// of a failed backup open; it closes after the quiet period.
func TestBackupJobsProblemsOnly(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Appliance", map[string]any{"source": "datto", "agent_enabled": false, "agent_device_id": nil, "email_enabled": true,
		"schedule": map[string]any{"type": "failures", "hours": 24}})
	l.email(id, "Unable to back up FS01", "", 5*time.Hour)
	l.email(id, "Backup alert", "Host: FS01\nBackup warning: the backup is late", 4*time.Hour)
	l.email(id, "Screenshot verification succeeded for FS01", "", 3*time.Hour)
	l.expect("a warning and a good screenshot", id, "failed", true, "FS01 failed")
	if got := l.parts(id); got != "FS01/ failed; FS01/verification ok; FS01/warning warning" {
		t.Errorf("jobs: %s", got)
	}
	l.quiet(id, 24*time.Hour)
	l.expect("a quiet day", id, "ok", false, "")
}

// TestBackupJobsTwoServersAtOnce: two servers that finish the same job in the same second are two results.
func TestBackupJobsTwoServersAtOnce(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("At once", byWebhook("generic"))
	for _, host := range []string{"SRV1", "SRV2", "SRV1"} {
		l.hook(id, map[string]any{"status": "success", "job": "Nightly", "host": host, "finished_at": "2026-12-01T02:00:00Z"}, time.Hour)
	}
	if got := l.parts(id); !strings.Contains(got, "SRV1") || !strings.Contains(got, "SRV2") {
		t.Errorf("jobs: %s", got)
	}
	_, runs := l.call("GET", fmt.Sprintf("/backups/%d/runs", id), nil)
	if runs["total"] != 2.0 {
		t.Errorf("results: %v", runs)
	}
}

func veeamTrap(job, result string) *gosnmp.SnmpPacket {
	return &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Variables: []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.31023.1.1.1.0.1"},
		{Name: ".1.3.6.1.4.1.31023.1.1.102", Type: gosnmp.OctetString, Value: []byte(job)},
		{Name: ".1.3.6.1.4.1.31023.1.1.103", Type: gosnmp.OctetString, Value: []byte(result)}}}
}

// TestBackupJobsFromTwoSenders: a monitor that takes traps from a range tells the backup servers apart by address; one
// that names a single address does not need to, so its jobs go on when the server moves to another address.
func TestBackupJobsFromTwoSenders(t *testing.T) {
	l := newBackupLab(t)
	settings := func(source string) map[string]any {
		return map[string]any{"agent_enabled": false, "agent_device_id": nil, "snmp_enabled": true, "snmp_relay_device_id": l.deviceID, "snmp_source": source}
	}
	trap := func(ip, result string) {
		t.Helper()
		if !l.m.backupFromTrap(l.ctx, veeamTrap("Nightly", result), ip, trapRelay{DeviceID: l.deviceID, ClientID: l.clientID}) {
			t.Fatalf("no monitor took the trap from %s", ip)
		}
		time.Sleep(5 * time.Millisecond)
	}
	id := l.monitor("Range", settings("10.77.0.0/24"))
	trap("10.77.0.5", "Failed")
	trap("10.77.0.6", "Success")
	if got := l.parts(id); got != "Nightly/10.77.0.5 failed; Nightly/10.77.0.6 ok" {
		t.Errorf("two servers: %s", got)
	}
	l.exec(`delete from backup_monitors where id = $1`, id)

	id = l.monitor("Address", settings("10.77.0.5"))
	trap("10.77.0.5", "Failed")
	if st, res := l.call("PUT", fmt.Sprintf("/backups/%d", id), l.settings("Address", settings("10.77.0.9"))); st != 200 {
		t.Fatalf("change the address: %d %v", st, res)
	}
	trap("10.77.0.9", "Success")
	if got := l.parts(id); got != "Nightly/ ok" {
		t.Errorf("the server's new address: %s", got)
	}
}

// TestBackupJobsAllBlocked: that the results of all jobs cannot arrive is told in the same way while one job's alert is
// open.
func TestBackupJobsAllBlocked(t *testing.T) {
	l := newBackupLab(t)
	var online bool
	mustDo(t, l.m.a.DB.QueryRow(l.ctx, `select online from devices where id = $1`, l.deviceID).Scan(&online))
	l.exec(`update devices set online = true where id = $1`, l.deviceID)
	t.Cleanup(func() {
		l.exec(`delete from snmp_relays where device_id = $1`, l.deviceID)
		l.exec(`update devices set online = $2 where id = $1`, l.deviceID, online)
	})
	id := l.monitor("Relayed", map[string]any{"agent_enabled": false, "agent_device_id": nil, "snmp_enabled": true, "snmp_relay_device_id": l.deviceID,
		"snmp_source": "10.77.0.5", "create_ticket": true})
	for _, r := range [][2]string{{"SQL", "Failed"}, {"Files", "Success"}} {
		if !l.m.backupFromTrap(l.ctx, veeamTrap(r[0], r[1]), "10.77.0.5", trapRelay{DeviceID: l.deviceID, ClientID: l.clientID}) {
			t.Fatalf("no monitor took the trap for %s", r[0])
		}
		time.Sleep(5 * time.Millisecond)
	}
	l.expect("one failure", id, "failed", true, "SQL failed")
	l.told()
	l.exec(`insert into snmp_relays(device_id, state) values($1, '{"ports": [{"port": 162, "listening": false, "error": "the port is in use"}]}')
		on conflict (device_id) do update set state = excluded.state, unsupported_version = null`, l.deviceID)
	l.m.backupTick(l.ctx)
	l.expect("the relay cannot listen", id, "failed", true, "cannot listen on UDP 162: the port is in use")
	if sent := l.told(); len(sent) != 1 || !strings.HasPrefix(sent[0], "Backup results cannot arrive: Relayed") || strings.Contains(sent[0], "SQL") {
		t.Errorf("notifications: %q", sent)
	}
	if n := l.ticketNotes(id, "cannot listen on UDP 162"); n != 1 {
		t.Errorf("ticket notes: %d", n)
	}
	l.m.backupTick(l.ctx)
	if sent := l.told(); len(sent) != 0 {
		t.Errorf("told twice: %q", sent)
	}
}

// TestBackupJobsAfterTheUpdate: a job from before parts were read goes on as one job. Its last result says which one it
// is, so another task of its name neither replaces it nor closes its alert.
func TestBackupJobsAfterTheUpdate(t *testing.T) {
	l := newBackupLab(t)
	before := func(id int64) {
		t.Helper()
		l.exec(`update backup_monitor_jobs set part = null, channel = '' where monitor_id = $1`, id)
		l.exec(`update backup_runs set part = null where monitor_id = $1`, id)
	}
	for _, match := range []string{"", "store1"} {
		settings := byEmail("proxmox_bs")
		settings["job_match"] = match
		id := l.monitor("Before", settings)
		l.email(id, "Verify Datastore 'store1' failed", "", 5*time.Hour)
		before(id)
		l.email(id, "Garbage Collect Datastore 'store1' successful", "", 4*time.Hour)
		l.expect("the other task first", id, "failed", true, "store1 (Verify) failed")
		l.email(id, "Verify Datastore 'store1' successful", "", 3*time.Hour)
		l.expect("the same task", id, "ok", false, "")
		if got := l.parts(id); got != "store1/Garbage Collect ok; store1/Verify ok" {
			t.Errorf("job match %q: %s", match, got)
		}
	}
	// The same server again: still one job, and its failure ends with its success.
	id := l.monitor("Before by webhook", byWebhook("windows_server_backup"))
	run := func(status string, ago time.Duration) {
		l.hook(id, map[string]any{"status": status, "job": "Scheduled backup", "host": "SRV1"}, ago)
	}
	run("failed", 5*time.Hour)
	before(id)
	run("success", 4*time.Hour)
	l.expect("the same server", id, "ok", false, "")
	if got := l.parts(id); got != "Scheduled backup/SRV1 ok" {
		t.Errorf("the same server: %s", got)
	}
	// What arrived is gone: the job goes on as the one that reports.
	run("failed", 3*time.Hour)
	before(id)
	l.exec(`update backup_runs set raw = '' where monitor_id = $1`, id)
	run("success", 2*time.Hour)
	if got := l.parts(id); got != "Scheduled backup/SRV1 ok" {
		t.Errorf("without what arrived: %s", got)
	}

	// Rules of the monitor's own from before: they read the job as the preset does, so they tell jobs apart as it does.
	id = l.monitor("Own rules", byEmail("macrium"))
	l.exec(`update backup_monitors set rules = $2::text::jsonb where id = $1`, id, `{"email":{"failure":[{"field":"subject","op":"contains","value":"Failure"}],"warning":[],
		"success":[{"field":"subject","op":"contains","value":"Success"}],"otherwise":"warning","job_field":"subject",
		"job_pattern":"^macrium reflect\\s+\\w+\\s*-\\s*.+?\\s*-\\s*(.+?)\\s*$","message_field":"subject"}}`)
	l.email(id, "Macrium Reflect Failure - PC01 - Daily", "", 2*time.Hour)
	l.email(id, "Macrium Reflect Success - PC02 - Daily", "", time.Hour)
	l.expect("rules from before", id, "failed", true, "Daily (PC01) failed")
}

// TestBackupJobsRulesChanged: a job goes on when the monitor's rules start to tell it apart.
func TestBackupJobsRulesChanged(t *testing.T) {
	l := newBackupLab(t)
	settings := byEmail("generic")
	rules := map[string]any{"failure": []any{map[string]any{"field": "subject", "op": "contains", "value": "failed"}}, "warning": []any{},
		"success": []any{map[string]any{"field": "subject", "op": "contains", "value": "done"}}, "otherwise": "warning", "job_field": "subject", "job_pattern": `job (\S+)`}
	settings["rules"] = map[string]any{"email": rules}
	id := l.monitor("Rules", settings)
	l.email(id, "job Nightly on NAS1 failed", "", 3*time.Hour)
	rules["part_field"], rules["part_pattern"] = "subject", `on (\S+)`
	if st, res := l.call("PUT", fmt.Sprintf("/backups/%d", id), l.settings("Rules", settings)); st != 200 {
		t.Fatalf("change the rules: %d %v", st, res)
	}
	l.email(id, "job Nightly on NAS2 done", "", 2*time.Hour)
	l.expect("another computer", id, "failed", true, "Nightly (NAS1) failed")
	l.email(id, "job Nightly on NAS1 done", "", time.Hour)
	l.expect("the same computer", id, "ok", false, "")
	if got := l.parts(id); got != "Nightly/NAS1 ok; Nightly/NAS2 ok" {
		t.Errorf("jobs: %s", got)
	}
}

// TestBackupJobsTwoWaysIn: the agent and a script on the collecting device report one job, whichever comes first; only
// the script names the computer, as Windows cuts it or with its domain.
func TestBackupJobsTwoWaysIn(t *testing.T) {
	l := newBackupLab(t)
	l.exec(`update devices set hostname = 'bkj-accounting-server' where id = $1`, l.deviceID)
	for _, host := range []string{"BKJ-ACCOUNTING-", "bkj-accounting-server", "bkj-accounting-server.client.test"} {
		for _, agentFirst := range []bool{true, false} {
			what := fmt.Sprintf("%s, agent first %v", host, agentFirst)
			id := l.monitor("Two ways", map[string]any{"webhook_enabled": true})
			script := func(status string, ago time.Duration) {
				t.Helper()
				l.hook(id, map[string]any{"status": status, "job": "Nightly", "host": host}, ago)
			}
			if !agentFirst {
				script("failed", 7*time.Hour)
			}
			l.report(veeam, "Nightly", "failed", 6*time.Hour)
			script("success", 5*time.Hour)
			l.expect(what+": the script's success", id, "ok", false, "Nightly ("+host+") succeeded")
			script("failed", 4*time.Hour)
			l.report(veeam, "Nightly", "success", 3*time.Hour)
			l.expect(what+": the agent's success", id, "ok", false, "Nightly ("+host+") succeeded")
			if got := l.parts(id); got != "Nightly/"+host+" ok" {
				t.Errorf("%s: %s", what, got)
			}
			l.exec(`delete from backup_monitors where id = $1`, id)
		}
	}
}

// TestBackupJobsAgentAndAnotherServer: a monitor can take the agent's results from one server and a script's from
// another. Neither's success counts for the other, and a failure names the server it is from.
func TestBackupJobsAgentAndAnotherServer(t *testing.T) {
	l := newBackupLab(t)
	const wsb, job = "Windows Server Backup", "Scheduled backup"
	for _, match := range []string{"", job} {
		id := l.monitor("Agent and script", map[string]any{"webhook_enabled": true, "source": "windows_server_backup", "job_match": match})
		script := func(host, status string, ago time.Duration) {
			t.Helper()
			l.hook(id, map[string]any{"status": status, "job": job, "host": host}, ago)
		}
		script("OTHER-SERVER", "failed", 9*time.Hour)
		l.report(wsb, job, "success", 8*time.Hour)
		l.expect("this server succeeded", id, "failed", true, job+" (OTHER-SERVER) failed")
		script("OTHER-SERVER", "success", 7*time.Hour)
		l.expect("both succeeded", id, "ok", false, "")
		l.report(wsb, job, "failed", 6*time.Hour)
		script("OTHER-SERVER", "success", 5*time.Hour)
		l.expect("the other server succeeded", id, "failed", true, job+" failed")
		if _, r := l.state(id); strings.Contains(r, "OTHER") {
			t.Errorf("the reason names the wrong server: %s", r)
		}
		script("THIRD-SERVER", "success", 4*time.Hour)
		l.expect("a third server succeeded", id, "failed", true, job+" failed")
		l.report(wsb, job, "success", 3*time.Hour)
		l.expect("this server succeeded again", id, "ok", false, "")
		if got := l.parts(id); got != job+"/ ok; "+job+"/OTHER-SERVER ok; "+job+"/THIRD-SERVER ok" {
			t.Errorf("job match %q: %s", match, got)
		}
		l.exec(`delete from backup_monitors where id = $1`, id)
	}

	// The agent names a SQL Server instance in the job, so its "Full" is the default instance's.
	l.exec(`update devices set hostname = 'BKJ-SQL01' where id = $1`, l.deviceID)
	id := l.monitor("Instances", map[string]any{"source": "sql_server", "email_enabled": true})
	l.report("SQL Server", "Full", "failed", 5*time.Hour)
	l.email(id, `SQL Server Job System: 'Full' completed on \\BKJ-SQL01\SALES`, "STATUS: \tSucceeded", 4*time.Hour)
	l.expect("another instance succeeded", id, "failed", true, "Full failed")
	l.email(id, `SQL Server Job System: 'Full' completed on \\BKJ-SQL01`, "STATUS: \tSucceeded", 3*time.Hour)
	l.expect("the default instance succeeded", id, "ok", false, "")
}

// TestBackupJobsSuccessEndsTheFailure: a success ends its job's failure however the two are worded, also when the
// failure is from before parts were read.
func TestBackupJobsSuccessEndsTheFailure(t *testing.T) {
	l := newBackupLab(t)
	for _, w := range backupWordings {
		for _, before := range []bool{false, true} {
			id := l.monitor("Wording", byEmail(w.source))
			l.email(id, w.failure, w.failureBody, 5*time.Hour)
			l.expect(w.failure, id, "failed", true, "")
			if before {
				l.exec(`update backup_monitor_jobs set part = null, channel = '' where monitor_id = $1`, id)
				l.exec(`update backup_runs set part = null where monitor_id = $1`, id)
			}
			l.email(id, w.success, w.successBody, 4*time.Hour)
			l.expect(fmt.Sprintf("%s, then %s (from before %v)", w.failure, w.success, before), id, "ok", false, "")
			if n := len(l.jobs(id)); n != 1 {
				t.Errorf("%s: %s", w.source, l.parts(id))
			}
		}
	}
}

// TestBackupJobsOwnMonitor: a job whose results go to a monitor of its own leaves the monitor for every job with the
// first of them, so what that one last knew of it does not count for good.
func TestBackupJobsOwnMonitor(t *testing.T) {
	l := newBackupLab(t)
	all := l.monitor("All", map[string]any{"create_ticket": true})
	l.report(veeam, "SQL", "failed", 5*time.Hour)
	l.report(veeam, "Files", "success", 5*time.Hour)
	own := l.monitor("Own", map[string]any{"job_match": "SQL"})
	l.expect("until its results go to the other", all, "failed", true, "SQL failed")
	l.report(veeam, "SQL", "failed", 4*time.Hour)
	l.expect("its own monitor", own, "failed", true, "The last backup failed")
	l.expect("the monitor for every job", all, "ok", false, "Files succeeded")
	if got := l.parts(all); got != "Files/ ok" {
		t.Errorf("jobs left: %s", got)
	}
	if n := l.ticketNotes(all, "now counts for backup monitor Own"); n != 1 {
		t.Errorf("ticket notes: %d", n)
	}
	l.report(veeam, "SQL", "success", time.Hour)
	l.expect("both", own, "ok", false, "")
	l.expect("both", all, "ok", false, "")
	// Without its own monitor, the job is back with its next result.
	l.exec(`delete from backup_monitors where id = $1`, own)
	l.report(veeam, "SQL", "failed", time.Minute)
	l.expect("its own monitor is gone", all, "failed", true, "SQL failed")
	l.exec(`delete from backup_monitors where id = $1`, all)

	// A monitor that names the job wins over a longer job match with *.
	wild := l.monitor("Wild", map[string]any{"job_match": "Nightly S*"})
	l.report(veeam, "Nightly S", "failed", 3*time.Hour)
	own = l.monitor("Named", map[string]any{"job_match": "Nightly S"})
	l.report(veeam, "Nightly S", "success", time.Hour)
	l.expect("the monitor that names it", own, "ok", false, "succeeded")
	l.expect("the monitor with *", wild, "pending", false, "")

	// Email that monitors take by its sender.
	settings := byEmail("proxmox_bs")
	settings["email_from"] = "pbs-" + l.stamp + "@client.test"
	all = l.monitor("All mail", settings)
	send := func(subject string, ago time.Duration) {
		t.Helper()
		in := &mail.Inbound{Subject: subject, From: "pbs-" + l.stamp + "@client.test", Date: time.Now().Add(-ago), MessageID: fmt.Sprintf("%s-%d", l.stamp, time.Now().UnixNano())}
		if taken, note, err := l.m.backupFromEmail(l.ctx, in); err != nil || !taken {
			t.Fatalf("%s: %v %s %v", subject, taken, note, err)
		}
	}
	send("Verify Datastore 'store1' failed", 5*time.Hour)
	send("Garbage Collect Datastore 'store2' successful", 5*time.Hour)
	settings["job_match"] = "store1"
	own = l.monitor("Own mail", settings)
	send("Verify Datastore 'store1' successful", time.Hour)
	l.expect("its own monitor by email", own, "ok", false, "")
	l.expect("the monitor for every job by email", all, "ok", false, "store2")
}

// TestBackupJobsLimitKeepsProblems: at the limit, neither a job with a problem nor one with a due time of its own makes
// room, so no alert ends that way, and the page says that the limit is reached.
func TestBackupJobsLimitKeepsProblems(t *testing.T) {
	l := newBackupLab(t)
	fill := func(id int64, n int, status string) {
		t.Helper()
		l.exec(`insert into backup_monitor_jobs(monitor_id, job, last_status, last_result_at) select $1, 'Job '||n, $3, now() - interval '1 hour' from generate_series(1, $2::int) n`, id, n, status)
	}
	id := l.monitor("Limit", nil)
	l.report(veeam, "Weekly", "success", 100*time.Hour)
	if st, res := l.call("PUT", l.jobPath(id, "Weekly"), map[string]any{"schedule": map[string]any{"type": "interval", "hours": 48}}); st != 200 {
		t.Fatal(st, res)
	}
	l.expect("late", id, "missed", true, "Weekly: no result in the last 48 hours")
	fill(id, maxMonitorJobs-2, "success")
	limits := func() (n int) {
		mustDo(t, l.m.a.DB.QueryRow(l.ctx, `select count(*) from activities where kind = 'backup.job_limit' and (data->>'backup_monitor_id')::bigint = $1`, id).Scan(&n))
		return n
	}
	l.report(veeam, "The last that fits", "success", 2*time.Minute)
	for i := 0; i < 3; i++ {
		l.report(veeam, fmt.Sprintf("One more %d", i), "success", time.Minute)
	}
	l.expect("more jobs than the limit", id, "missed", true, "Weekly: no result in the last 48 hours")
	jobs := l.jobs(id)
	if len(jobs) != maxMonitorJobs || jobs["Weekly"] == nil || jobs["One more 2"] == nil {
		t.Errorf("%d jobs, Weekly %v, the newest %v", len(jobs), jobs["Weekly"] != nil, jobs["One more 2"] != nil)
	}
	if _, mon := l.call("GET", fmt.Sprintf("/backups/%d", id), nil); mon["jobs_limit"] != float64(maxMonitorJobs) {
		t.Errorf("the limit the page shows: %v", mon["jobs_limit"])
	}
	if n := limits(); n != 1 {
		t.Errorf("activities about the limit: %d", n)
	}
	l.report(veeam, "Weekly", "success", time.Minute)
	l.expect("healthy at the limit", id, "ok", false, fmt.Sprintf("a monitor keeps %d at most", maxMonitorJobs))

	// Every job has a problem: a new one finds no room, and nothing closes.
	id = l.monitor("Full of warnings", map[string]any{"alert_warning": true, "job_match": "Z*"})
	fill(id, maxMonitorJobs, "warning")
	l.m.refreshBackupMonitor(l.ctx, id, true)
	l.report(veeam, "Zeta", "success", time.Minute)
	if jobs := l.jobs(id); len(jobs) != maxMonitorJobs || jobs["Zeta"] != nil {
		t.Errorf("%d jobs, the new one %v", len(jobs), jobs["Zeta"] != nil)
	}
	if _, runs := l.call("GET", fmt.Sprintf("/backups/%d/runs", id), nil); runs["total"] != 1.0 {
		t.Errorf("the result is not in the history: %v", runs["total"])
	}
	l.expect("full of warnings", id, "warning", true, "finished with warnings")

	// A removed job stays removed at the limit too: its old result does not bring it back.
	id = l.monitor("Removed", map[string]any{"job_match": "Y*"})
	l.report(veeam, "Yold", "failed", 10*time.Hour)
	if st, res := l.call("DELETE", l.jobPath(id, "Yold"), nil); st != 204 {
		t.Fatal(st, res)
	}
	fill(id, maxMonitorJobs-1, "success")
	l.report(veeam, "Ynew", "success", time.Minute)
	l.report(veeam, "Ynewer", "success", time.Minute)
	var remembered bool
	mustDo(t, l.m.a.DB.QueryRow(l.ctx, `select exists (select 1 from backup_monitor_jobs where monitor_id = $1 and job = 'Yold' and removed_at is not null)`, id).Scan(&remembered))
	if !remembered || l.jobs(id)["Yold"] != nil {
		t.Errorf("the removed job is remembered: %v; it is back: %v", remembered, l.jobs(id)["Yold"] != nil)
	}
}

// TestBackupJobsOwnHistory: a repeated report gives a job its own state from the history, not that of another job from
// when the monitor took several.
func TestBackupJobsOwnHistory(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("History", nil)
	put := func(match string) {
		t.Helper()
		if st, res := l.call("PUT", fmt.Sprintf("/backups/%d", id), l.settings("History", map[string]any{"job_match": match})); st != 200 {
			t.Fatalf("%d %v", st, res)
		}
	}
	at := time.Now().Add(-100 * time.Hour).UTC().Format(time.RFC3339)
	archive := func() {
		l.m.applyBackupLines(l.ctx, l.deviceID, fmt.Sprintf(`KJ-BACKUP {"product":%q,"job":"Archive","status":"failed","finished_at":%q}`, veeam, at))
	}
	archive()
	l.report(veeam, "Files", "success", time.Hour)
	put("Files*")
	put("Archive")
	archive()
	l.expect("its last run failed", id, "failed", true, "The last backup failed")
}

// TestBackupJobsDatabasesWithoutBackup: a system database that never had a backup is shown and does not alert; one that
// had a backup, and any other database, does.
func TestBackupJobsDatabasesWithoutBackup(t *testing.T) {
	l := newBackupLab(t)
	const sql = "SQL Server"
	id := l.monitor("Databases", map[string]any{"source": "sql_server", "failures_to_alert": 2})
	for _, db := range []string{"master", "model (SQLEXPRESS)", "msdb"} {
		l.report(sql, "Database "+db, "failed", 0)
	}
	l.expect("only system databases", id, "pending", false, "No backup yet: Database master, Database model (SQLEXPRESS), Database msdb")
	l.report(sql, "Database Sales", "success", time.Hour)
	l.expect("Sales has a backup", id, "ok", false, "The last backup of each job succeeded (1 job). No backup yet: Database master")
	if j := l.jobs(id)["Database master"]; j["health"] != "pending" || !strings.HasPrefix(fmt.Sprint(j["health_reason"]), "Database master has no backup yet") {
		t.Errorf("master: %v", j)
	}
	_, mon := l.call("GET", fmt.Sprintf("/backups/%d", id), nil)
	for _, d := range mon["days"].([]any) {
		if d.(map[string]any)["status"] == "failed" {
			t.Errorf("a day shows a failure: %v", d)
		}
	}
	// It is stored once however often it is collected, so it does not wait for a second failure in a row.
	l.report(sql, "Database Stock", "failed", 0)
	l.report(sql, "Database Stock", "failed", 0)
	l.expect("another database without a backup", id, "failed", true, "Database Stock has no backup")
	backedUp := func(db string) {
		time.Sleep(1100 * time.Millisecond) // reported times have whole seconds
		l.report(sql, "Database "+db, "success", time.Millisecond)
	}
	backedUp("Stock")
	l.expect("Stock has a backup", id, "ok", false, "")

	backedUp("msdb")
	l.expect("msdb has a backup", id, "ok", false, "(3 jobs)")
	l.report(sql, "Database msdb", "failed", 0)
	l.expect("msdb had a backup", id, "failed", true, "Database msdb failed")
	// Also when the monitor learns of the database again: the backup is in the history.
	l.exec(`delete from backup_monitor_jobs where monitor_id = $1 and job = 'Database msdb'`, id)
	l.report(sql, "Database msdb", "failed", 0)
	l.expect("msdb had a backup, from the history", id, "failed", true, "Database msdb failed")

	// A run of a job that failed is another matter.
	id = l.monitor("Jobs", map[string]any{"source": "sql_server", "job_match": "*master*"})
	l.report(sql, "Database master", "failed", time.Hour)
	l.expect("a backup of master that failed", id, "failed", true, "Database master failed")
	l.exec(`delete from backup_monitors where id = $1`, id)

	// A monitor for this one database was set up to hear about it.
	id = l.monitor("Master", map[string]any{"source": "sql_server", "job_match": "Database master"})
	l.report(sql, "Database master", "failed", 0)
	l.expect("a monitor for master", id, "failed", true, "Database master has no backup")
}
