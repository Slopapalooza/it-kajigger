//go:build integration

// Backup monitors that hear from several jobs, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'BackupJobs' -v
package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
)

const veeam = "Veeam Backup & Replication"

// backupLab is a client with a collecting device, the backup API, and what notifications were sent.
type backupLab struct {
	t                  *testing.T
	ctx                context.Context
	m                  *module
	stamp              string
	clientID, deviceID int64
	monitors           []int64
	router             http.Handler
	mu                 sync.Mutex
	notified           []string
}

func newBackupLab(t *testing.T) *backupLab {
	ctx, m, stamp := reviewDB(t)
	l := &backupLab{t: t, ctx: ctx, m: m, stamp: stamp}
	var userID int64
	mustDo(t, m.a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&l.clientID))
	mustDo(t, m.a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'bkj-'||$2, 'x', 'BKJ-'||$2, 'approved') returning id`, l.clientID, stamp).Scan(&l.deviceID))
	prev := alertNotify
	alertNotify = func(_ *module, n notification) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.notified = append(l.notified, n.Title+": "+n.Message)
	}
	user := &auth.User{ID: userID, Name: "Backup jobs test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	m.mountBackups(r, r)
	l.router = r
	t.Cleanup(func() {
		alertNotify = prev
		bg := context.Background()
		_, _ = m.a.DB.Exec(bg, `delete from tickets where alert_id in (select id from alerts where condition_key = any($1))`, keys(l.monitors))
		_, _ = m.a.DB.Exec(bg, `delete from alerts where condition_key = any($1)`, keys(l.monitors))
		_, _ = m.a.DB.Exec(bg, `delete from activities where (data->>'backup_monitor_id')::bigint = any($1)`, l.monitors)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where entity_type = 'backup_monitor' and summary like '%'||$1||'%'`, stamp)
		_, _ = m.a.DB.Exec(bg, `delete from backup_monitors where id = any($1)`, l.monitors)
		_, _ = m.a.DB.Exec(bg, `delete from devices where id = $1`, l.deviceID)
	})
	return l
}

func (l *backupLab) call(method, path string, body any) (int, map[string]any) {
	l.t.Helper()
	raw := ""
	if body != nil {
		b, _ := json.Marshal(body)
		raw = string(b)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	l.router.ServeHTTP(rec, req)
	var res map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	return rec.Code, res
}

// monitor creates a monitor that collects Veeam jobs from the lab's device.
func (l *backupLab) monitor(name string, changes map[string]any) int64 {
	l.t.Helper()
	body := l.settings(name, changes)
	st, res := l.call("POST", "/backups", body)
	if st != 201 {
		l.t.Fatalf("create monitor: %d %v", st, res)
	}
	id := int64(res["id"].(float64))
	l.monitors = append(l.monitors, id)
	return id
}

func (l *backupLab) settings(name string, changes map[string]any) map[string]any {
	body := map[string]any{"client_id": l.clientID, "name": name + " " + l.stamp, "source": "veeam_br", "agent_enabled": true, "agent_device_id": l.deviceID}
	for k, v := range changes {
		body[k] = v
	}
	return body
}

// report sends one job's result through the agent's path; a zero age is a result without a time.
func (l *backupLab) report(product, job, status string, ago time.Duration) {
	l.t.Helper()
	line := map[string]any{"product": product, "job": job, "status": status, "message": job + " says " + status}
	if ago != 0 {
		line["finished_at"] = time.Now().Add(-ago).UTC().Format(time.RFC3339)
	}
	raw, _ := json.Marshal(line)
	if stored, problems := l.m.applyBackupLines(l.ctx, l.deviceID, "KJ-BACKUP "+string(raw)+"\n"); stored != 1 || len(problems) > 0 {
		l.t.Fatalf("report %s: %d %v", raw, stored, problems)
	}
}

func (l *backupLab) state(id int64) (health, reason string) {
	l.t.Helper()
	mustDo(l.t, l.m.a.DB.QueryRow(l.ctx, `select health, health_reason from backup_monitors where id = $1`, id).Scan(&health, &reason))
	return health, reason
}

func (l *backupLab) alertOpen(id int64) bool {
	l.t.Helper()
	var open bool
	mustDo(l.t, l.m.a.DB.QueryRow(l.ctx, `select exists (select 1 from alerts where client_id = $1 and condition_key = $2 and status <> 'resolved')`,
		l.clientID, fmt.Sprintf("backup:%d", id)).Scan(&open))
	return open
}

func (l *backupLab) expect(what string, id int64, health string, alert bool, reason string) {
	l.t.Helper()
	h, r := l.state(id)
	if open := l.alertOpen(id); h != health || open != alert || !strings.Contains(r, reason) {
		l.t.Errorf("%s: health %s (%s), alert open %v; want %s, %v, and a reason with %q", what, h, r, open, health, alert, reason)
	}
}

// jobs returns the monitor's jobs by name.
func (l *backupLab) jobs(id int64) map[string]map[string]any {
	l.t.Helper()
	st, mon := l.call("GET", fmt.Sprintf("/backups/%d", id), nil)
	if st != 200 {
		l.t.Fatalf("get monitor: %d %v", st, mon)
	}
	out := map[string]map[string]any{}
	list, _ := mon["jobs"].([]any)
	for _, j := range list {
		row := j.(map[string]any)
		out[row["job"].(string)] = row
	}
	return out
}

func (l *backupLab) jobPath(id int64, job string) string {
	l.t.Helper()
	row := l.jobs(id)[job]
	if row == nil {
		l.t.Fatalf("monitor %d has no job %q", id, job)
	}
	return fmt.Sprintf("/backups/%d/jobs/%.0f", id, row["id"])
}

// TestBackupJobsWorstCounts: in a monitor that takes every job, another job's success neither hides a failure nor
// closes its alert, whichever result is stored first; the failed job's own success does.
func TestBackupJobsWorstCounts(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Every job", nil)
	l.report(veeam, "SQL", "failed", 3*time.Hour)
	l.expect("SQL failed", id, "failed", true, "SQL failed")
	l.report(veeam, "Files", "success", 2*time.Hour)
	l.expect("then Files succeeded", id, "failed", true, "SQL failed")
	l.report(veeam, "SQL", "success", time.Hour)
	l.expect("then SQL succeeded", id, "ok", false, "succeeded")

	// One collection reports its jobs by name, so the newer success is stored before the older failure.
	id = l.monitor("By name", map[string]any{"job_match": "N*"})
	l.report(veeam, "N-Files", "success", 1*time.Hour)
	l.report(veeam, "N-SQL", "failed", 2*time.Hour)
	l.expect("an older failure stored second", id, "failed", true, "N-SQL failed")

	// A day counts as its worst job, not as its last result.
	_, mon := l.call("GET", fmt.Sprintf("/backups/%d", id), nil)
	worst := ""
	for _, d := range mon["days"].([]any) {
		if s := d.(map[string]any)["status"].(string); s == "failed" {
			worst = s
		}
	}
	if worst != "failed" {
		t.Errorf("the day strip hides the failure: %v", mon["days"])
	}
}

// TestBackupJobsCountTheirOwnFailures: "failures in a row" counts each job's own results.
func TestBackupJobsCountTheirOwnFailures(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Two in a row", map[string]any{"failures_to_alert": 2})
	l.report(veeam, "SQL", "failed", 9*time.Hour)
	l.report(veeam, "Files", "failed", 8*time.Hour)
	l.expect("one failure each", id, "failed", false, "SQL failed")
	l.report(veeam, "Files", "success", 7*time.Hour)
	l.report(veeam, "SQL", "failed", 6*time.Hour)
	l.expect("SQL failed twice", id, "failed", true, "SQL failed (2 failed results in a row)")
}

// TestBackupJobsWithoutATime: a database that was never backed up is reported without a time, again and again. The
// other databases' backups do not make up for it.
func TestBackupJobsWithoutATime(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("SQL Server", map[string]any{"source": "sql_server"})
	l.report("SQL Server", "Database Sales", "failed", 0)
	time.Sleep(5 * time.Millisecond)
	l.report("SQL Server", "Database Stock", "success", 0)
	l.report("SQL Server", "Database Sales", "failed", 0)
	l.expect("Sales was never backed up", id, "failed", true, "Database Sales has no backup")
	time.Sleep(5 * time.Millisecond)
	l.report("SQL Server", "Database Sales", "success", 0)
	l.expect("Sales was backed up", id, "ok", false, "")
}

// TestBackupJobsAnotherFailure: a job that fails while the alert is open for another job is told as well: a
// notification, and a note on the ticket.
func TestBackupJobsAnotherFailure(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Told", map[string]any{"create_ticket": true})
	l.report(veeam, "SQL", "failed", 5*time.Hour)
	l.report(veeam, "Files", "failed", 4*time.Hour)
	l.report(veeam, "SQL", "failed", 3*time.Hour) // the same job again is no news
	time.Sleep(200 * time.Millisecond)            // notifications are sent on their own
	l.mu.Lock()
	sent := slices.Clone(l.notified)
	l.mu.Unlock()
	slices.Sort(sent)
	if len(sent) != 2 || !strings.Contains(sent[0], "Files failed") || !strings.Contains(sent[1], "SQL failed") {
		t.Errorf("notifications: %q", sent)
	}
	var notes int
	mustDo(t, l.m.a.DB.QueryRow(l.ctx, `select count(*) from ticket_replies r join alerts a on a.ticket_id = r.ticket_id
		where a.condition_key = $1 and r.kind = 'system' and r.body like '%Files failed%'`, fmt.Sprintf("backup:%d", id)).Scan(&notes))
	if notes != 1 {
		t.Errorf("ticket notes about the second job: %d", notes)
	}
	l.expect("both named", id, "failed", true, "Files failed")
	l.report(veeam, "SQL", "success", 2*time.Hour)
	l.expect("Files is still failing", id, "failed", true, "Files failed")
	if _, r := l.state(id); strings.Contains(r, "SQL") {
		t.Errorf("the reason names a job that succeeded: %s", r)
	}
	l.report(veeam, "Files", "success", time.Hour)
	l.expect("both succeeded", id, "ok", false, "")
}

// TestBackupJobsOneState: results that name no job share one state, and a monitor that names one job has one state
// for all of its results, named or not.
func TestBackupJobsOneState(t *testing.T) {
	l := newBackupLab(t)
	for what, id := range map[string]int64{
		"no names": l.monitor("Nameless", map[string]any{"source": "generic", "agent_enabled": false, "webhook_enabled": true}),
		"one job":  l.monitor("One job", map[string]any{"source": "generic", "agent_enabled": false, "webhook_enabled": true, "job_match": "Nightly"}),
	} {
		name := ""
		if what == "one job" {
			name = "nightly"
		}
		send := func(job, status string, ago time.Duration) {
			t.Helper()
			mon, err := l.m.backupMonitor(l.ctx, id)
			mustDo(t, err)
			at := time.Now().Add(-ago)
			_, err = l.m.recordBackupResult(l.ctx, mon, backupResult{Channel: "webhook", Job: job, Status: status, Message: "disk full", FinishedAt: &at})
			mustDo(t, err)
		}
		send(name, "failed", 4*time.Hour)
		l.expect(what+": failed", id, "failed", true, "The last backup failed: disk full")
		send("", "failed", 3*time.Hour)
		l.expect(what+": failed again", id, "failed", true, "The last 2 backups failed: disk full")
		send("", "success", 2*time.Hour)
		l.expect(what+": succeeded", id, "ok", false, "The last backup succeeded")
		if n := len(l.jobs(id)); n != 1 {
			t.Errorf("%s: %d jobs", what, n)
		}
	}
}

// TestBackupJobsRemove: a renamed or retired job can be removed: it no longer counts, results from before the removal
// do not bring it back, and a new one does.
func TestBackupJobsRemove(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Renamed", map[string]any{"create_ticket": true})
	l.report(veeam, "SQL old", "failed", 5*time.Hour)
	l.report(veeam, "SQL new", "success", 4*time.Hour)
	l.expect("before", id, "failed", true, "SQL old failed")
	if j := l.jobs(id); j["SQL old"]["health"] != "failed" || j["SQL new"]["health"] != "ok" {
		t.Errorf("jobs: %v", j)
	}
	path := l.jobPath(id, "SQL old")
	other := l.monitor("Other", map[string]any{"job_match": "Other*"})
	if st, _ := l.call("DELETE", strings.Replace(path, fmt.Sprintf("/%d/", id), fmt.Sprintf("/%d/", other), 1), nil); st != 404 {
		t.Errorf("removed through another monitor: %d", st)
	}
	if st, res := l.call("DELETE", path, nil); st != 204 {
		t.Fatalf("remove: %d %v", st, res)
	}
	l.expect("removed", id, "ok", false, "succeeded")
	if _, there := l.jobs(id)["SQL old"]; there {
		t.Error("the removed job is still listed")
	}
	var note string
	mustDo(t, l.m.a.DB.QueryRow(l.ctx, `select r.body from ticket_replies r join alerts a on a.ticket_id = r.ticket_id
		where a.condition_key = $1 and r.kind = 'system' order by r.id desc limit 1`, fmt.Sprintf("backup:%d", id)).Scan(&note))
	if !strings.Contains(note, `Job "SQL old" was removed`) || strings.Contains(note, "healthy again") {
		t.Errorf("ticket note: %q", note)
	}
	if st, _ := l.call("DELETE", path, nil); st != 404 {
		t.Errorf("removed twice: %d", st)
	}
	// The next collection reports the job's last run once more: nothing new.
	if _, err := l.m.a.DB.Exec(l.ctx, `update backup_runs set dedupe_key = $2 where monitor_id = $1 and job = 'SQL old'`, id, "again"); err != nil {
		t.Fatal(err)
	}
	mon, err := l.m.backupMonitor(l.ctx, id)
	mustDo(t, err)
	if stored, err := l.m.recordBackupResult(l.ctx, mon, backupResult{Channel: "agent", Job: "SQL old", Status: "failed", DedupeKey: "again"}); stored || err != nil {
		t.Errorf("the same result again: stored %v, %v", stored, err)
	}
	l.expect("the old result again", id, "ok", false, "succeeded")
	l.report(veeam, "SQL old", "failed", time.Hour)
	l.expect("a result from before the removal", id, "ok", false, "succeeded")
	time.Sleep(5 * time.Millisecond)
	l.report(veeam, "SQL old", "failed", 0)
	l.expect("a new result", id, "failed", true, "SQL old failed")
}

// TestBackupJobsSchedule: the monitor's schedule asks for a result of any job; a job with a schedule of its own is
// missed on its own.
func TestBackupJobsSchedule(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Schedules", nil)
	l.report(veeam, "Weekly", "success", 100*time.Hour)
	l.report(veeam, "Daily", "success", time.Hour)
	l.m.backupTick(l.ctx)
	l.expect("a weekly job is not late on the monitor's schedule", id, "ok", false, "succeeded")

	path := func(job string) string { return l.jobPath(id, job) }
	for _, bad := range []map[string]any{{"type": "failures", "hours": 24}, {"type": "interval", "hours": 0}, {"type": "weekly"}} {
		if st, _ := l.call("PUT", path("Weekly"), map[string]any{"schedule": bad}); st != 400 {
			t.Errorf("accepted %v: %d", bad, st)
		}
	}
	if st, res := l.call("PUT", path("Weekly"), map[string]any{"schedule": map[string]any{"type": "interval", "hours": 170}}); st != 200 {
		t.Fatalf("schedule: %d %v", st, res)
	}
	l.expect("within its week", id, "ok", false, "succeeded")
	if st, res := l.call("PUT", path("Weekly"), map[string]any{"schedule": map[string]any{"type": "interval", "hours": 48}}); st != 200 {
		t.Fatalf("schedule: %d %v", st, res)
	}
	l.expect("late", id, "missed", true, "Weekly: no result in the last 48 hours")
	if j := l.jobs(id); j["Weekly"]["health"] != "missed" || j["Daily"]["health"] != "ok" {
		t.Errorf("jobs: %v", j)
	}
	l.report(veeam, "Daily", "success", time.Minute)
	l.expect("another job's result does not make up for it", id, "missed", true, "Weekly: no result")
	l.report(veeam, "Weekly", "success", time.Minute)
	l.expect("its own result does", id, "ok", false, "succeeded")
	if st, res := l.call("PUT", path("Weekly"), map[string]any{"schedule": nil}); st != 200 || l.jobs(id)["Weekly"]["schedule"] != nil {
		t.Errorf("no schedule: %d %v", st, res)
	}

	one := l.monitor("One", map[string]any{"job_match": "Only"})
	l.report(veeam, "Only", "success", time.Hour)
	for _, method := range []string{"PUT", "DELETE"} {
		if st, _ := l.call(method, l.jobPath(one, "Only"), map[string]any{"schedule": nil}); st != 400 {
			t.Errorf("%s on the job of a monitor that names one job: %d", method, st)
		}
	}
}

// TestBackupJobsMatchChanged: jobs a changed job match no longer takes stop counting, and a renamed job keeps its
// state.
func TestBackupJobsMatchChanged(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Match", nil)
	put := func(match string) {
		t.Helper()
		if st, res := l.call("PUT", fmt.Sprintf("/backups/%d", id), l.settings("Match", map[string]any{"job_match": match})); st != 200 {
			t.Fatalf("job match %q: %d %v", match, st, res)
		}
	}
	names := func() string {
		var out []string
		for n := range l.jobs(id) {
			out = append(out, n)
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	l.report(veeam, "Nightly SQL", "failed", 5*time.Hour)
	l.report(veeam, "Nightly Files", "success", 4*time.Hour)
	l.report(veeam, "Archive", "failed", 3*time.Hour)
	l.expect("every job", id, "failed", true, "Archive failed")
	put("Nightly*")
	if names() != "Nightly Files,Nightly SQL" {
		t.Errorf("jobs that match Nightly*: %s", names())
	}
	l.expect("Nightly*", id, "failed", true, "Nightly SQL failed")
	put("nightly files")
	if names() != "nightly files" {
		t.Errorf("jobs that match nightly files: %s", names())
	}
	l.expect("one job", id, "ok", false, "The last backup succeeded")
	// The job was renamed in the product: its state goes on until the first result under the new name.
	put("Office files")
	l.expect("renamed", id, "ok", false, "The last backup succeeded")
	l.report(veeam, "Office files", "failed", time.Hour)
	l.expect("a result under the new name", id, "failed", true, "The last backup failed")
	put("")
	l.report(veeam, "Office files", "success", time.Minute)
	l.expect("every job again", id, "ok", false, "Office files succeeded")
}

// TestBackupJobsRepeatedReport: a collection that repeats a job's last run gives the job its state when the monitor has
// none for it yet: after an upgrade, a database that was never backed up, or a job that runs once a month.
func TestBackupJobsRepeatedReport(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Repeated", map[string]any{"source": "sql_server"})
	l.report("SQL Server", "Database Sales", "failed", 0)
	time.Sleep(5 * time.Millisecond)
	l.report("SQL Server", "Database Stock", "success", 0)
	if _, err := l.m.a.DB.Exec(l.ctx, `delete from backup_monitor_jobs where monitor_id = $1 and job = 'Database Sales'`, id); err != nil {
		t.Fatal(err)
	}
	l.m.refreshBackupMonitor(l.ctx, id, true)
	l.expect("no state for Sales", id, "ok", false, "succeeded")
	l.report("SQL Server", "Database Sales", "failed", 0)
	l.expect("reported again", id, "failed", true, "Database Sales has no backup")
	if n := l.jobs(id)["Database Sales"]["consecutive_failures"]; n != 1.0 {
		t.Errorf("failures in a row: %v", n)
	}
}

// TestBackupJobsLimit: a monitor keeps a limited number of jobs; the ones that fail go last.
func TestBackupJobsLimit(t *testing.T) {
	l := newBackupLab(t)
	id := l.monitor("Many", nil)
	if _, err := l.m.a.DB.Exec(l.ctx, `insert into backup_monitor_jobs(monitor_id, job, last_status, last_result_at, consecutive_failures)
		select $1, 'Job '||n, case when n = 1 then 'failed' else 'success' end, now() - (1000 - n) * interval '1 minute', case when n = 1 then 1 else 0 end
		from generate_series(1, $2::int) n`, id, maxMonitorJobs); err != nil {
		t.Fatal(err)
	}
	l.report(veeam, "One more", "success", time.Second)
	jobs := l.jobs(id)
	if len(jobs) != maxMonitorJobs || jobs["One more"] == nil || jobs["Job 1"] == nil || jobs["Job 2"] != nil {
		t.Errorf("%d jobs; the new one %v, the failed one %v, the oldest that succeeded %v", len(jobs), jobs["One more"] != nil, jobs["Job 1"] != nil, jobs["Job 2"] != nil)
	}
	l.expect("the old failure still counts", id, "failed", true, "Job 1 failed")
}

// TestBackupJobsUpgrade runs the migration over a database as earlier versions left it: every monitor starts from
// its newest results, a failure that another job's success covered shows, and jobs that are long gone do not.
func TestBackupJobsUpgrade(t *testing.T) {
	l := newBackupLab(t)
	sql, err := os.ReadFile("internal/db/migrations/0323_backup_monitor_jobs.sql")
	mustDo(t, err)
	tx, err := l.m.a.DB.Begin(l.ctx)
	mustDo(t, err)
	defer func() { _ = tx.Rollback(l.ctx) }()
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(l.ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	run(`drop table backup_monitor_jobs`)
	run(`alter table backup_monitors drop column jobs_rev`)
	run(`alter table backup_runs drop column part`)
	monitor := func(match, status, job, ago string, failures int, extra string) (id int64) {
		t.Helper()
		mustDo(t, tx.QueryRow(l.ctx, `insert into backup_monitors(client_id, name, source, job_match, email_code, agent_enabled, agent_device_id,
				last_status, last_job, last_result_at, last_success_at, consecutive_failures, last_message)
			values($1, 'Upgrade', 'veeam_br', $2, md5(random()::text), true, $3, nullif($4, ''), $5, now() - $6::text::interval, now() - interval '9 days', $7, $8) returning id`,
			l.clientID, match, l.deviceID, status, job, ago, failures, extra).Scan(&id))
		return id
	}
	result := func(id int64, job, status, ago string) {
		t.Helper()
		run(`insert into backup_runs(monitor_id, status, channel, job, finished_at, received_at, message) values($1, $2, 'agent', $3,
			now() - $4::text::interval, now() - $4::text::interval + interval '1 minute', $3 || ' ' || $2)`, id, status, job, ago)
	}
	// The device's own list of jobs no longer has "Recreated".
	run(`insert into backup_device_jobs(device_id, product, jobs, collected_at) values($1, $2, '[{"name":"SQL"},{"name":"files"},{"name":"Weekly"},{"name":"Quiet"},{"name":"A"},{"name":"B"},{"name":"NightXb"}]', now())`, l.deviceID, veeam)

	every := monitor("", "success", "Files", "2 hours", 0, "Files success")
	result(every, "SQL", "success", "4 days")
	result(every, "SQL", "failed", "3 days")
	result(every, "sql", "failed", "2 days")
	result(every, "SQL", "failed", "3 hours")
	result(every, "Files", "failed", "26 hours")
	result(every, "Files", "success", "2 hours")
	result(every, "Weekly", "success", "6 days")
	result(every, "Recreated", "failed", "2 days")
	result(every, "Quiet", "failed", "200 days")

	one := monitor("Nightly", "failed", "Nightly", "3 hours", 4, "disk full")
	nameless := monitor("", "failed", "", "3 hours", 1, "disk full")
	result(nameless, "", "success", "27 hours")
	result(nameless, "", "failed", "3 hours")
	wild := monitor("Night_*", "success", "Night_a", "3 hours", 0, "")
	result(wild, "Night_a", "success", "3 hours")
	result(wild, "NightXb", "failed", "4 hours")                                  // from before the job match was changed
	other := monitor("Night*", "failed", "Reported by the API", "3 hours", 1, "") // its latest result counts, whatever its job
	result(other, "Reported by the API", "failed", "3 hours")
	mixed := monitor("", "failed", "B", "3 hours", 2, "")
	result(mixed, "A", "failed", "4 hours")
	result(mixed, "B", "failed", "3 hours")
	started := monitor("", "running", "A", "26 hours", 0, "")
	result(started, "A", "success", "26 hours")
	purged := monitor("", "success", "Old", "500 days", 0, "")
	databases := monitor("", "success", "Database Sales", "3 hours", 0, "")
	run(`update backup_monitors set source = 'sql_server' where id = $1`, databases)
	result(databases, "Database Sales", "success", "3 hours")
	result(databases, "Database Stock", "failed", "3 days")
	for _, db := range []string{"master", "msdb"} {
		run(`insert into backup_runs(monitor_id, status, channel, job, received_at) values($1, 'failed', 'agent', $2, now() - interval '2 days')`, databases, "Database "+db)
	}
	fresh := monitor("", "", "", "0", 0, "")
	run(`update backup_monitors set last_result_at = null, last_success_at = null where id = $1`, fresh)

	run(string(sql))

	type state struct {
		Job, Status string
		Failures    int
	}
	jobs := func(id int64) map[string]state {
		t.Helper()
		rows, err := tx.Query(l.ctx, `select job, last_status, consecutive_failures from backup_monitor_jobs where monitor_id = $1`, id)
		mustDo(t, err)
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[state])
		mustDo(t, err)
		out := map[string]state{}
		for _, s := range list {
			out[s.Job] = s
		}
		return out
	}
	for _, c := range []struct {
		what string
		id   int64
		want []state
	}{
		{"every job", every, []state{{"SQL", "failed", 3}, {"Files", "success", 0}, {"Weekly", "success", 0}}},
		{"one job", one, []state{{"Nightly", "failed", 4}}},
		{"no names", nameless, []state{{"", "failed", 1}}},
		{"wildcard", wild, []state{{"Night_a", "success", 0}}},
		{"the latest result of another job", other, []state{{"Reported by the API", "failed", 1}}},
		{"two failing jobs behind one alert", mixed, []state{{"A", "failed", 1}, {"B", "failed", 2}}},
		{"started", started, []state{{"A", "running", 0}}},
		{"results already deleted", purged, []state{{"Old", "success", 0}}},
		{"no result yet", fresh, nil},
		{"databases", databases, []state{{"Database Sales", "success", 0}, {"Database Stock", "failed", 1}, {"Database master", "failed", 1}, {"Database msdb", "failed", 1}}},
	} {
		got := jobs(c.id)
		ok := len(got) == len(c.want)
		for _, w := range c.want {
			ok = ok && got[w.Job] == w
		}
		if !ok {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
	// Failures without a time are what SQL Server has on record; which part a job is, its next result finds out.
	var untimed []string
	var known int
	mustDo(t, tx.QueryRow(l.ctx, `select array_agg(job order by job) filter (where untimed), count(part) from backup_monitor_jobs where monitor_id = $1`, databases).Scan(&untimed, &known))
	if !slices.Equal(untimed, []string{"Database master", "Database msdb"}) || known != 0 {
		t.Errorf("without a time: %q; parts known: %d", untimed, known)
	}
}
