//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/mail"
)

// TestBackupSenderClaimsAndRunning covers three rules: a sender rule that matches monitors of two clients picks
// neither (the mail waits under Unmatched); a "running" report never replaces a failure; and a monitor's email
// address can be replaced.
func TestBackupSenderClaimsAndRunning(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	vendor := "vendor" + stamp + ".test"

	var clientID, otherClientID, userID int64
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null and id <> $1 order by id limit 1`, clientID).Scan(&otherClientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	var monitorIDs []int64
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from tickets where alert_id in (select id from alerts where condition_key = any($1))`, keys(monitorIDs))
		_, _ = a.DB.Exec(ctx, `delete from alerts where condition_key = any($1)`, keys(monitorIDs))
		_, _ = a.DB.Exec(ctx, `delete from activities where (data->>'backup_monitor_id')::bigint = any($1)`, monitorIDs)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'backup_monitor' and summary like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from backup_monitors where id = any($1)`, monitorIDs)
		_, _ = a.DB.Exec(ctx, `delete from backup_unmatched where sender like '%'||$1||'%'`, vendor)
	})

	user := &auth.User{ID: userID, Name: "Backup review test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	m.mountBackups(r, r)
	call := func(method, path string, body any) (int, map[string]any) {
		var s string
		if body != nil {
			raw, _ := json.Marshal(body)
			s = string(raw)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(s))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}
	create := func(body map[string]any) int64 {
		t.Helper()
		st, res := call("POST", "/backups", body)
		if st != 201 {
			t.Fatalf("create monitor: %d %v", st, res)
		}
		id := int64(res["id"].(float64))
		monitorIDs = append(monitorIDs, id)
		return id
	}

	// Two clients watch the same vendor domain with an empty job match.
	a1 := create(map[string]any{"client_id": clientID, "name": "Review test Datto A " + stamp, "source": "datto", "email_enabled": true, "email_from": "@" + vendor})
	a2 := create(map[string]any{"client_id": otherClientID, "name": "Review test Datto B " + stamp, "source": "datto", "email_enabled": true, "email_from": "@" + vendor})
	handled, note, err := m.backupFromEmail(ctx, &mail.Inbound{MessageID: "<dat-" + stamp + "@vendor>", From: "noreply@" + vendor, To: []string{"help@msp.test"},
		Subject: "Backup alert", Text: "We were unable to backup SERVER01 from your Partner Portal account."})
	if err != nil || !handled || !strings.Contains(note, "several clients") {
		t.Errorf("mail matching two clients' monitors: handled %v note %q err %v", handled, note, err)
	}
	var runs int
	_ = a.DB.QueryRow(ctx, `select count(*) from backup_runs where monitor_id = any($1)`, []int64{a1, a2}).Scan(&runs)
	if runs != 0 {
		t.Errorf("a monitor took mail its sender rule shares with another client: %d runs", runs)
	}
	var unmatched int
	_ = a.DB.QueryRow(ctx, `select count(*) from backup_unmatched where sender like '%'||$1||'%'`, vendor).Scan(&unmatched)
	if unmatched != 1 {
		t.Errorf("unmatched entries for the shared sender: %d", unmatched)
	}
	// With one client's monitor paused out of email, the other one takes it.
	if _, err := a.DB.Exec(ctx, `update backup_monitors set email_enabled = false where id = $1`, a2); err != nil {
		t.Fatal(err)
	}
	if handled, note, _ := m.backupFromEmail(ctx, &mail.Inbound{MessageID: "<dat2-" + stamp + "@vendor>", From: "noreply@" + vendor, To: []string{"help@msp.test"},
		Subject: "Backup alert", Text: "We were unable to backup SERVER01 from your Partner Portal account."}); !handled || !strings.Contains(note, "Review test Datto A") {
		t.Errorf("mail matching one client's monitor: handled %v note %q", handled, note)
	}

	// A start report after a failure keeps the failure.
	w := create(map[string]any{"client_id": clientID, "name": "Review test running " + stamp, "source": "generic", "webhook_enabled": true})
	mon, err := m.backupMonitor(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.recordBackupResult(ctx, mon, backupResult{Channel: "webhook", Status: "failed", Message: "disk full"}); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := m.recordBackupResult(ctx, mon, backupResult{Channel: "webhook", Status: "running", StartedAt: &started, DedupeKey: "run-" + stamp}); err != nil {
		t.Fatal(err)
	}
	var last string
	_ = a.DB.QueryRow(ctx, `select last_status from backup_monitors where id = $1`, w).Scan(&last)
	if last != "failed" {
		t.Errorf("after a failure and a start: last status %q, want failed", last)
	}
	if mon, err = m.backupMonitor(ctx, w); err == nil {
		if h, _, _ := mon.evaluate(time.Now()); h != "failed" {
			t.Errorf("health after a failure and a start: %q", h)
		}
	}
	if _, err := m.recordBackupResult(ctx, mon, backupResult{Channel: "webhook", Status: "success", DedupeKey: "ok-" + stamp}); err != nil {
		t.Fatal(err)
	}
	_ = a.DB.QueryRow(ctx, `select last_status from backup_monitors where id = $1`, w).Scan(&last)
	if last != "success" {
		t.Errorf("after the success: last status %q", last)
	}

	// Replacing the email address.
	var before, after string
	_ = a.DB.QueryRow(ctx, `select email_code from backup_monitors where id = $1`, a1).Scan(&before)
	if st, res := call("POST", fmt.Sprintf("/backups/%d/email/rotate", a1), nil); st != 200 {
		t.Fatalf("rotate email: %d %v", st, res)
	}
	_ = a.DB.QueryRow(ctx, `select email_code from backup_monitors where id = $1`, a1).Scan(&after)
	if after == "" || after == before {
		t.Errorf("email code before %q after %q", before, after)
	}
}
