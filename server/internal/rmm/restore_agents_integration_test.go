//go:build integration

// Agents after a server restore (restore.go): a removal from before the backup lets a device's own re-enrollment in
// for 14 days, a later removal does not, unknown deployment IDs are listed and can be given to a client, and the
// fix-ups move agent-facing state past the backup. Against a throwaway database (TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RestoreAgents' -v
package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

func TestRestoreAgents(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var saved []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = $1`, app.RestoreKey).Scan(&saved)
	var clientID int64
	var rootDeploy string
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Restore agents '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select deploy_id::text from device_folders where client_id = $1 and kind = 'client'`, clientID).Scan(&rootDeploy))
	runID := "restore-test-" + stamp
	lost := "7d0a4b52-3c1e-4f6a-9b8d-" + strings.Repeat("0", 12-len(stamp)) + stamp
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from restore_agents where restore_run = $1`, runID)
		_, _ = a.DB.Exec(ctx, `delete from deploy_id_aliases where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
		if saved != nil {
			_, _ = a.DB.Exec(ctx, `update settings set value = $2 where key = $1`, app.RestoreKey, saved)
		} else {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = $1`, app.RestoreKey)
		}
	})
	restoredAt := func(ago time.Duration) {
		t.Helper()
		mustDo(t, a.SetSetting(ctx, app.RestoreKey, app.Restore{RunID: runID, Backup: "20261201-020000-0.1.19-scheduled",
			BackupTakenAt: time.Now().Add(-ago - 24*time.Hour), RestoredAt: time.Now().Add(-ago)}))
	}
	enroll := func(fields map[string]any) (int64, error) {
		t.Helper()
		body, _ := json.Marshal(fields)
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/agent/v1/enroll", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		if err := m.enroll(w, r); err != nil {
			return 0, err
		}
		var out struct {
			DeviceID int64 `json:"device_id"`
		}
		mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out.DeviceID, nil
	}
	code := func(err error) string {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he.Code
		}
		return ""
	}
	remove := func(id int64) {
		t.Helper()
		mustDo(t, m.deleteDevice(httptest.NewRecorder(), withID(adminRequest("DELETE", "/", ""), strconv.FormatInt(id, 10))))
	}
	rows := func(what string) (n, attempts int) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select count(*), coalesce(sum(attempts), 0) from restore_agents where restore_run = $1 and what = $2`,
			runID, what).Scan(&n, &attempts))
		return
	}

	// A device removed before the backup (and, on the lost database, installed again since) gets back in.
	self := map[string]any{"deploy_id": rootDeploy, "machine_id": "ra-" + stamp, "hostname": "RA-01"}
	id, err := enroll(self)
	mustDo(t, err)
	remove(id)
	mustDo(t, execSQL(ctx, a, `update removed_devices set removed_at = now() - interval '3 days' where client_id = $1`, clientID))
	self["reenroll"] = true
	restoredAt(40 * 24 * time.Hour) // too long ago
	if _, err := enroll(self); code(err) != "device_removed" {
		t.Fatalf("a restore 40 days ago readmitted a removed device: %v", err)
	}
	restoredAt(time.Hour)
	back, err := enroll(self)
	mustDo(t, err)
	if n, _ := rows("readmitted"); n != 1 {
		t.Errorf("readmitted rows = %d", n)
	}
	// A removal made after the backup still holds.
	remove(back)
	if _, err := enroll(self); code(err) != "device_removed" {
		t.Errorf("a removal after the backup was got past: %v", err)
	}

	// An unknown deployment ID: refused, listed (attempts counted), then given to the client.
	unknown := map[string]any{"deploy_id": lost, "machine_id": "ru-" + stamp, "hostname": "RU-01", "reenroll": true}
	for range 2 {
		if _, err := enroll(unknown); code(err) != "invalid_deploy_id" {
			t.Fatalf("unknown deployment ID: %v", err)
		}
	}
	if n, attempts := rows("unknown_deploy_id"); n != 1 || attempts != 2 {
		t.Fatalf("unknown ID rows = %d, attempts = %d", n, attempts)
	}
	var rowID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from restore_agents where restore_run = $1 and what = 'unknown_deploy_id'`, runID).Scan(&rowID))
	r := withID(adminRequest("POST", "/", `{"client_id": `+strconv.FormatInt(clientID, 10)+`}`), strconv.FormatInt(rowID, 10))
	mustDo(t, m.assignLostDeployID(httptest.NewRecorder(), r))
	dev, err := enroll(unknown)
	mustDo(t, err)
	var devClient int64
	mustDo(t, a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, dev).Scan(&devClient))
	if devClient != clientID {
		t.Errorf("the lost ID enrolled into client %d, want %d", devClient, clientID)
	}
	// An installation (not the agent's own re-enrollment) with an unknown ID is not listed.
	delete(unknown, "reenroll")
	unknown["deploy_id"] = "7d0a4b52-3c1e-4f6a-9b8d-ffffffffffff"
	_, _ = enroll(unknown)
	if n, _ := rows("unknown_deploy_id"); n != 1 {
		t.Errorf("an installation's unknown ID was listed (%d rows)", n)
	}

	// The fix-ups run in a transaction that is rolled back, so the shared test database keeps its state. Sequences
	// are not rolled back with it: the numbers the fix-ups move are put back afterwards.
	for _, seq := range []string{"jobs_id_seq", "library_files_id_seq", "library_versions_id_seq", "ghost_workspaces_id_seq"} {
		var last int64
		var called bool
		mustDo(t, a.DB.QueryRow(ctx, `select last_value, is_called from `+seq).Scan(&last, &called))
		t.Cleanup(func() {
			if _, err := a.DB.Exec(context.Background(), `select setval($1::regclass, $2, $3)`, seq, last, called); err != nil {
				t.Errorf("put %s back: %v", seq, err)
			}
		})
	}
	m.installRestoreHooks()
	tx, err := a.DB.Begin(ctx)
	mustDo(t, err)
	defer tx.Rollback(ctx)
	for _, f := range app.RestoreFixupsForTest() {
		if err := f.Fn(ctx, tx, app.Restore{RunID: runID}); err != nil {
			t.Errorf("fix-up %s: %v", f.Name, err)
		}
	}
	var lists, pending, open, jobs int
	var nextJob, maxJob int64
	mustDo(t, tx.QueryRow(ctx, `select (select count(*) from signing_lists), (select count(*) from agent_update_attempts where status in ('offered', 'started')),
		(select count(*) from ghost_workspaces where state in ('requested', 'ready', 'reconnecting')),
		(select count(*) from jobs where status in ('queued', 'sent', 'running')), coalesce((select max(id) from jobs), 0)`).Scan(&lists, &pending, &open, &jobs, &maxJob))
	if lists != 0 || pending != 0 || open != 0 || jobs != 0 {
		t.Errorf("after the fix-ups: %d lists, %d pending agent updates, %d open workspaces, %d open jobs", lists, pending, open, jobs)
	}
	mustDo(t, tx.QueryRow(ctx, `insert into jobs(device_id, kind) values($1, 'script') returning id`, dev).Scan(&nextJob))
	if nextJob < maxJob+1000000 {
		t.Errorf("a new job after the fix-ups got id %d; the highest before was %d", nextJob, maxJob)
	}
	var lastVersion, maxVersion int64
	mustDo(t, tx.QueryRow(ctx, `select (select last_value from library_versions_id_seq), coalesce((select max(id) from library_versions), 0)`).Scan(&lastVersion, &maxVersion))
	if lastVersion < maxVersion+1000000 {
		t.Errorf("the library version numbers after the fix-ups continue from %d; the highest before was %d", lastVersion, maxVersion)
	}
}

func execSQL(ctx context.Context, a *app.App, sql string, args ...any) error {
	_, err := a.DB.Exec(ctx, sql, args...)
	return err
}
