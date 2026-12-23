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

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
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

// TestRMMReviewAuditDetail: a bulk run is audited per client with the devices and the script's name; canceling a
// job, revoking an enrollment token, and changing a notification channel say which one and for which client
// (review A2-32).
func TestRMMReviewAuditDetail(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientA, clientB, devA, devB, tokenID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Audit A '||$1) returning id`, stamp).Scan(&clientA))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Audit B '||$1) returning id`, stamp).Scan(&clientB))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'audita-'||$2, 'x', 'AUDIT-A-'||$2, 'approved') returning id`, clientA, stamp).Scan(&devA))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'auditb-'||$2, 'x', 'AUDIT-B-'||$2, 'approved') returning id`, clientB, stamp).Scan(&devB))
	mustDo(t, a.DB.QueryRow(ctx, `insert into enrollment_tokens(name, token_prefix, token_hash, client_id) values('Front desk '||$1, 'kjt_aud', 'audit-'||$1, $2) returning id`,
		stamp, clientA).Scan(&tokenID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from audit_log where client_id = any($1) or summary like '%'||$2||'%'`, []int64{clientA, clientB}, stamp)
		_, _ = a.DB.Exec(bg, `delete from notification_channels where name like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(bg, `delete from enrollment_tokens where id = $1`, tokenID)
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = any($1)`, []int64{devA, devB})
		_, _ = a.DB.Exec(bg, `delete from devices where id = any($1)`, []int64{devA, devB})
		_, _ = a.DB.Exec(bg, `delete from clients where id = any($1)`, []int64{clientA, clientB})
	})
	entries := func(where string, args ...any) []string {
		t.Helper()
		rows, err := a.DB.Query(ctx, `select coalesce(client_id, 0)::text || '|' || summary from audit_log where `+where+` order by id`, args...)
		mustDo(t, err)
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			mustDo(t, rows.Scan(&s))
			out = append(out, s)
		}
		return out
	}

	w := httptest.NewRecorder()
	mustDo(t, m.bulkDevices(w, adminRequest("POST", "/", `{"action":"run","device_ids":[`+itoa64(devA)+`,`+itoa64(devB)+`],
		"run":{"language":"powershell","content":"x","name":"Clear temp `+stamp+`"}}`)))
	got := entries(`action = 'bulk' and summary like 'Ran Clear temp '||$1||'%'`, stamp)
	want := []string{
		itoa64(clientA) + "|Ran Clear temp " + stamp + " on 1 device(s): AUDIT-A-" + stamp,
		itoa64(clientB) + "|Ran Clear temp " + stamp + " on 1 device(s): AUDIT-B-" + stamp,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("bulk audit entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	var jobID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from jobs where device_id = $1`, devA).Scan(&jobID))
	r := chi.NewRouter()
	r.Post("/jobs/{id}/cancel", httpx.H(m.cancelJob))
	r.Delete("/tokens/{id}", httpx.H(m.revokeToken))
	r.Post("/channels", httpx.H(m.saveChannel))
	r.Patch("/channels/{id}", httpx.H(m.saveChannel))
	r.Delete("/channels/{id}", httpx.H(m.deleteChannel))
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, adminRequest(method, path, body))
		if rec.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
		}
		return rec
	}
	call("POST", "/jobs/"+itoa64(jobID)+"/cancel", "")
	if got := entries(`action = 'cancel' and entity_type = 'job' and entity_id = $1::bigint::text`, jobID); len(got) != 1 ||
		got[0] != itoa64(clientA)+"|Canceled Clear temp "+stamp+" on AUDIT-A-"+stamp {
		t.Errorf("cancel entry: %v", got)
	}
	call("DELETE", "/tokens/"+itoa64(tokenID), "")
	if got := entries(`action = 'revoke' and entity_type = 'enrollment_token' and entity_id = $1::bigint::text`, tokenID); len(got) != 1 ||
		got[0] != itoa64(clientA)+"|Revoked enrollment token Front desk "+stamp {
		t.Errorf("revoke entry: %v", got)
	}

	rec := call("POST", "/channels", `{"name":"On call `+stamp+`","type":"webhook","secret":"https://hooks.example.test/a"}`)
	var created struct {
		ID int64 `json:"id"`
	}
	mustDo(t, json.Unmarshal(rec.Body.Bytes(), &created))
	ch := "/channels/" + itoa64(created.ID)
	call("PATCH", ch, `{"name":"On call `+stamp+`","secret":"https://hooks.example.test/a","min_severity":"major"}`)
	call("PATCH", ch, `{"secret":"https://elsewhere.example.test/b"}`)
	call("DELETE", ch, "")
	got = entries(`entity_type = 'notification_channel' and entity_id = $1::bigint::text`, created.ID)
	want = []string{
		"0|Added notification channel On call " + stamp + " (webhook)",
		"0|Updated notification channel On call " + stamp + ": minimum severity major",
		"0|Updated notification channel On call " + stamp + ": new destination",
		"0|Deleted notification channel On call " + stamp,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("channel entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, e := range got {
		if strings.Contains(e, "example.test") {
			t.Errorf("an entry names the URL: %s", e)
		}
	}
}

// TestRMMReviewSecretFieldsInScripts: ad hoc code gets the secret custom field values it names only from a technician who
// may reveal secrets, saved scripts get the ones they name, and a printed secret is masked in the job output (review A2-33).
func TestRMMReviewSecretFieldsInScripts(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID, fieldID, scriptID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Secret fields '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'secf-'||$2, 'x', 'SECF-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	key := "bios_pw_" + stamp
	mustDo(t, a.DB.QueryRow(ctx, `insert into custom_fields(entity, key, label, type, scripts) values('device', $1, 'BIOS password', 'secret', 'read') returning id`,
		key).Scan(&fieldID))
	enc, err := a.Vault.Seal("Tr0ub4dor&3")
	mustDo(t, err)
	mustExec(t, ctx, a.DB, `insert into custom_field_values(field_id, device_id, value_enc) values($1, $2, $3)`, fieldID, deviceID, enc)
	mustDo(t, a.DB.QueryRow(ctx, `insert into scripts(name, language, os, content) values('Secret fields '||$1, 'powershell', 'windows', $2) returning id`,
		stamp, "Set-BiosPassword $env:KJ_FIELD_"+strings.ToUpper(key)).Scan(&scriptID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from custom_fields where id = $1`, fieldID)
		_, _ = a.DB.Exec(bg, `delete from scripts where id = $1`, scriptID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
	})
	envName := "KJ_FIELD_" + strings.ToUpper(key)

	// Jobs are queued (the device is offline) and then sent to a connection, to see what the agent gets.
	runAs := func(u *auth.User, in *runRequest) map[string]string {
		t.Helper()
		spec, err := m.buildRun(auth.WithUser(ctx, u), in, deviceID, u.ID)
		mustDo(t, err)
		_, err = m.createJob(ctx, spec)
		mustDo(t, err)
		c := &agentConn{deviceID: deviceID, approved: true, caps: map[string]bool{scriptFieldsCap: true}, send: make(chan []byte, 8), done: make(chan struct{})}
		m.hub.add(c)
		defer m.hub.remove(c)
		m.dispatch(ctx, deviceID)
		select {
		case b := <-c.send:
			var f struct {
				Payload struct {
					Fields map[string]string `json:"fields"`
				} `json:"payload"`
			}
			mustDo(t, json.Unmarshal(b, &f))
			return f.Payload.Fields
		default:
			t.Fatal("no job was sent")
			return nil
		}
	}
	runner := &auth.User{ID: 1, Name: "Runner", Perms: map[string]bool{"devices.run": true}, AllClients: true}
	revealer := &auth.User{ID: 1, Name: "Revealer", Perms: map[string]bool{"devices.run": true, "credentials.reveal": true}, AllClients: true}
	adhoc := &runRequest{Language: "powershell", Content: "Write-Output $env:" + envName}
	if v := runAs(runner, adhoc); v[envName] != "" {
		t.Errorf("ad hoc code without Reveal secrets got the secret: %v", v)
	}
	if v := runAs(revealer, adhoc); v[envName] != "Tr0ub4dor&3" {
		t.Errorf("ad hoc code with Reveal secrets: %v", v)
	}
	if v := runAs(revealer, &runRequest{Language: "powershell", Content: "Get-ChildItem Env:KJ_FIELD_*"}); v[envName] != "" {
		t.Errorf("ad hoc code that does not name the secret got it: %v", v)
	}
	if v := runAs(runner, &runRequest{ScriptID: scriptID}); v[envName] != "Tr0ub4dor&3" {
		t.Errorf("a saved script: %v", v)
	}

	// A script that prints the secret: masked when the job is read and in the stored output once it finishes.
	var jobID int64
	mustDo(t, a.DB.QueryRow(ctx, `select max(id) from jobs where device_id = $1`, deviceID).Scan(&jobID))
	c := &agentConn{deviceID: deviceID, approved: true, send: make(chan []byte, 8), done: make(chan struct{})}
	mustDo(t, m.onJobUpdate(ctx, c, []byte(`{"job_id":`+itoa64(jobID)+`,"status":"running","output":"pw=Tr0ub4dor&3\n"}`)))
	r := chi.NewRouter()
	r.Get("/jobs/{id}", httpx.H(m.getJob))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, adminRequest("GET", "/jobs/"+itoa64(jobID), ""))
	if body := rec.Body.String(); strings.Contains(body, "Tr0ub4dor") || !strings.Contains(body, "pw=********") {
		t.Errorf("a running job's output: %s", body)
	}
	mustDo(t, m.onJobUpdate(ctx, c, []byte(`{"job_id":`+itoa64(jobID)+`,"status":"success","output":"again Tr0ub4dor&3","exit_code":0,"final":true}`)))
	var stored string
	mustDo(t, a.DB.QueryRow(ctx, `select output from jobs where id = $1`, jobID).Scan(&stored))
	if strings.Contains(stored, "Tr0ub4dor") {
		t.Errorf("stored output: %q", stored)
	}
}
