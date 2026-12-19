//go:build integration

// Fixes from the 2026-12-18 review in the RMM background work, against a real database (a throwaway copy; TestMain is
// in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'TestRMMReview' -v
package rmm

import (
	"context"
	"testing"
	"time"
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
