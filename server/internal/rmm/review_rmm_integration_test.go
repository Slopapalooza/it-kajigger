//go:build integration

// Fixes from the 2026-12-18 review in the RMM background work, against a real database (a throwaway copy; TestMain is
// in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'TestRMMReview' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
)

// TestRMMReviewRebootPendingSurvivesRestart: "Restart pending for N hours" counts from when the device first reported
// the pending restart, stored with the device, so a server restart (a new hub) does not start the count over
// (review D1-08); the restart happening ends the count.
func TestRMMReviewRebootPendingSurvivesRestart(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, reboot_pending)
		values($1, 'reboot-'||$2, 'x', 'REBOOT-'||$2, 'approved', true) returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
	})
	off := false
	policy := cachedPolicy{at: time.Now().Add(time.Hour), ep: &effectivePolicy{Cfg: PolicyConfig{Conditions: []Condition{
		{ID: "reboot-pending", Name: "Restart pending for 3 days", Type: "reboot_pending", Params: map[string]any{"duration_hours": float64(72)},
			Severity: "minor", Notify: &off},
	}}}}
	m.policies.m[deviceID] = policy
	open := func() int {
		t.Helper()
		var n int
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and condition_key = 'cond:reboot-pending' and status <> 'resolved'`, deviceID).Scan(&n))
		return n
	}
	since := func() *time.Time {
		t.Helper()
		var s *time.Time
		mustDo(t, a.DB.QueryRow(ctx, `select reboot_pending_since from devices where id = $1`, deviceID).Scan(&s))
		return s
	}

	// The first evaluation starts the count; nothing alerts yet.
	m.evalConditions(ctx, deviceID, nil)
	if s := since(); s == nil || time.Since(*s) > time.Minute {
		t.Fatalf("reboot_pending_since after the first report: %v", s)
	}
	if n := open(); n != 0 {
		t.Fatalf("alert at once: %d", n)
	}
	// Four days later, after a server restart: a fresh hub knows nothing, and the alert still fires.
	mustExec(t, ctx, a.DB, `update devices set reboot_pending_since = now() - interval '4 days' where id = $1`, deviceID)
	m.hub = newHub()
	m.evalConditions(ctx, deviceID, nil)
	if n := open(); n != 1 {
		t.Fatalf("open alerts after 4 days across a restart: %d", n)
	}
	// The device restarted: the count ends and the alert resolves.
	mustExec(t, ctx, a.DB, `update devices set reboot_pending = false where id = $1`, deviceID)
	m.evalConditions(ctx, deviceID, nil)
	if s := since(); s != nil {
		t.Errorf("reboot_pending_since after the restart: %v", s)
	}
	if n := open(); n != 0 {
		t.Errorf("open alerts after the restart: %d", n)
	}
}

// TestRMMReviewLostJobs: a job sent into a connection that was already dead goes back in the queue instead of timing
// out, and a result that arrives after the server timed a job out is still taken (review D1-12).
func TestRMMReviewLostJobs(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID, sentID, runningID, doneID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'lostjob-'||$2, 'x', 'LOSTJOB-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
	})
	mustDo(t, a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, status, sent_at, timeout_seconds, expires_at)
		values($1, 'inventory', 'Sent into a dead connection', 'sent', now() - interval '1 hour', 60, now() + interval '7 days') returning id`, deviceID).Scan(&sentID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, status, sent_at, started_at, timeout_seconds, expires_at)
		values($1, 'inventory', 'Running when the device slept', 'running', now() - interval '2 hours', now() - interval '2 hours', 60, now() + interval '7 days') returning id`,
		deviceID).Scan(&runningID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, status, finished_at, timeout_seconds, error)
		values($1, 'inventory', 'Already failed', 'failed', now(), 60, 'it failed') returning id`, deviceID).Scan(&doneID))
	m.housekeeping(ctx)
	status := func(id int64) string {
		t.Helper()
		var s string
		mustDo(t, a.DB.QueryRow(ctx, `select status from jobs where id = $1`, id).Scan(&s))
		return s
	}
	if s := status(sentID); s != "queued" {
		t.Errorf("a never started job of an offline device: %s, want queued", s)
	}
	if s := status(runningID); s != "timeout" {
		t.Fatalf("a started job past its time: %s, want timeout", s)
	}
	// The device wakes up and sends the result.
	c := &agentConn{deviceID: deviceID, approved: true, send: make(chan []byte, 16), done: make(chan struct{})}
	mustDo(t, m.onJobUpdate(ctx, c, []byte(`{"job_id":`+itoa64(runningID)+`,"status":"success","output":"late","exit_code":0,"final":true}`)))
	if s := status(runningID); s != "success" {
		t.Errorf("a late result for a timed out job: %s, want success", s)
	}
	// A result for a job that finished on its own is still ignored.
	mustDo(t, m.onJobUpdate(ctx, c, []byte(`{"job_id":`+itoa64(doneID)+`,"status":"success","final":true}`)))
	if s := status(doneID); s != "failed" {
		t.Errorf("a finished job took another result: %s", s)
	}
}

// TestRMMReviewTimelessBackupResults: agent results without a time are deduplicated against the latest stored result
// for the device, product, and job only, so a failure after a success is stored (review D1-22).
func TestRMMReviewTimelessBackupResults(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID, monID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'bkdedupe-'||$2, 'x', 'BKDEDUPE-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into backup_monitors(client_id, name, source, email_code, enabled)
		values($1, 'Dedupe '||$2, 'generic', 'dd'||$2, false) returning id`, clientID, stamp).Scan(&monID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from alerts where condition_key = 'backup:'||$1::bigint::text`, monID)
		_, _ = a.DB.Exec(bg, `delete from activities where (data->>'backup_monitor_id')::bigint = $1 or device_id = $2`, monID, deviceID)
		_, _ = a.DB.Exec(bg, `delete from backup_monitors where id = $1`, monID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
	})
	mon, err := m.backupMonitor(ctx, monID)
	mustDo(t, err)
	record := func(status string) bool {
		t.Helper()
		rep := backupReport{Product: "Example Backup", Job: "Nightly", Status: status}
		stored, err := m.recordBackupResult(ctx, mon, rep.result("agent", deviceID))
		mustDo(t, err)
		return stored
	}
	for i, step := range []struct {
		status string
		stored bool
	}{{"failed", true}, {"failed", false}, {"success", true}, {"failed", true}, {"failed", false}, {"success", true}} {
		if got := record(step.status); got != step.stored {
			t.Errorf("step %d (%s): stored %v, want %v", i+1, step.status, got, step.stored)
		}
	}
	var n int
	var last string
	mustDo(t, a.DB.QueryRow(ctx, `select count(*), (array_agg(status order by id desc))[1] from backup_runs where monitor_id = $1`, monID).Scan(&n, &last))
	if n != 4 || last != "success" {
		t.Errorf("stored runs %d, latest %s", n, last)
	}
}

// TestRMMReviewSecretScriptDefaults: a secret variable's default saved before sealing is sealed at startup, a new one
// is sealed when saved, and neither is returned by the scripts API (review A2-08).
func TestRMMReviewSecretScriptDefaults(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var legacyID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into scripts(name, language, os, content, variables)
		values('Legacy secret default '||$1, 'powershell', 'windows', 'x', '[{"name":"PASSWORD","type":"secret","default":"legacy-pass"}]') returning id`,
		stamp).Scan(&legacyID))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `delete from scripts where name like '% secret default '||$1`, stamp)
	})
	m.sealStoredScriptSecrets(ctx)
	stored := func(id int64) string {
		t.Helper()
		var d string
		mustDo(t, a.DB.QueryRow(ctx, `select variables -> 0 ->> 'default' from scripts where id = $1`, id).Scan(&d))
		return d
	}
	if d := stored(legacyID); !isSealed(d) {
		t.Fatalf("legacy default after startup: %q", d)
	} else if plain, _ := m.openValue(d); plain != "legacy-pass" {
		t.Fatalf("legacy default opens to %q", plain)
	}

	w := httptest.NewRecorder()
	mustDo(t, m.saveScript(w, adminRequest("POST", "/", `{"name":"New secret default `+stamp+`","content":"x",
		"variables":[{"name":"PASSWORD","type":"secret","default":"new-pass"},{"name":"DAYS","type":"integer","default":"7"}]}`)))
	if strings.Contains(w.Body.String(), "new-pass") || strings.Contains(w.Body.String(), "kjsealed") {
		t.Errorf("the save's answer shows the default: %s", w.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &created))
	if d := stored(created.ID); !isSealed(d) {
		t.Errorf("new default stored as %q", d)
	}
	w = httptest.NewRecorder()
	mustDo(t, m.listScripts(w, adminRequest("GET", "/?q=secret+default+"+stamp, "")))
	if body := w.Body.String(); strings.Contains(body, "pass") || strings.Contains(body, "kjsealed") || !strings.Contains(body, secretPlaceholder) {
		t.Errorf("the list shows a default: %s", body)
	}
}

// TestRMMReviewLibraryFileNamesInRuns: a run that names a library file of another client answers as if the file did
// not exist for a technician who may not see it, instead of naming it (review A2-24).
func TestRMMReviewLibraryFileNamesInRuns(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientA, clientB, deviceID, fileID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Libscope A '||$1) returning id`, stamp).Scan(&clientA))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Libscope B '||$1) returning id`, stamp).Scan(&clientB))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, agent_version)
		values($1, 'libscope-'||$2, 'x', 'LIBSCOPE-'||$2, 'approved', '0.1.41') returning id`, clientA, stamp).Scan(&deviceID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into library_files(name, file_name) values('Secret installer '||$1, 'setup.exe') returning id`, stamp).Scan(&fileID))
	mustExec(t, ctx, a.DB, `insert into library_file_clients(file_id, client_id) values($1, $2)`, fileID, clientB)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from library_files where id = $1`, fileID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from clients where id = any($1)`, []int64{clientA, clientB})
	})
	in := &runRequest{Language: "powershell", Content: "x", Files: map[string]string{"F": itoa64(fileID)}}
	limited := auth.WithUser(ctx, &auth.User{ID: 1, Name: "Limited", Perms: map[string]bool{"devices.run": true}, ClientIDs: []int64{clientA}})
	_, err := m.buildRun(limited, in, deviceID, 1)
	if err == nil || strings.Contains(err.Error(), "Secret installer") || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("limited technician: %v", err)
	}
	all := auth.WithUser(ctx, &auth.User{ID: 1, Name: "All", Perms: map[string]bool{auth.Admin: true}, AllClients: true})
	if _, err := m.buildRun(all, in, deviceID, 1); err == nil || !strings.Contains(err.Error(), "Secret installer") {
		t.Errorf("technician with every client: %v", err)
	}
}
