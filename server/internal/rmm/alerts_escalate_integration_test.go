//go:build integration

// An escalating raise (the JIT admin module's alerts) against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'JitAlertEscalation' -v
package rmm

import (
	"context"
	"sync"
	"testing"
	"time"
)

// TestJitAlertEscalation: a more severe raise replaces the open alert for its key in one transaction, carrying its
// ticket over; a less severe one changes nothing; and in maintenance mode, for a device that is not approved, or when
// the insert fails, the open alert stays (review W1T3d2-L2); and of two reports at once the more severe one stays open
// (review W1T3d2-N1).
func TestJitAlertEscalation(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var mu sync.Mutex
	var notified []string
	prev := alertNotify
	alertNotify = func(_ *module, n notification) {
		mu.Lock()
		defer mu.Unlock()
		notified = append(notified, n.Severity)
	}
	var clientID, deviceID int64
	var ticketID *int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'esc-'||$2, 'x', 'ESC-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		alertNotify = prev
		bg := context.Background()
		if ticketID != nil {
			_, _ = a.DB.Exec(bg, `delete from tickets where id = $1`, *ticketID)
		}
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID) // its alerts go with it
	})
	raise := func(key, severity, title string, escalate bool) bool {
		t.Helper()
		return m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: key, Kind: "jit", Severity: severity, Title: title,
			Message: "test", Notify: true, Escalate: escalate})
	}
	// state lists the alerts for a key, oldest first, as severity/status.
	state := func(key string) string {
		t.Helper()
		var s string
		mustDo(t, a.DB.QueryRow(ctx, `select coalesce(string_agg(severity || '/' || status, ' ' order by id), '') from alerts
			where device_id = $1 and condition_key = $2`, deviceID, key).Scan(&s))
		return s
	}
	setDevice := func(sql string) {
		t.Helper()
		_, err := a.DB.Exec(ctx, `update devices set `+sql+` where id = $1`, deviceID)
		mustDo(t, err)
	}

	// 1. Opened, then the same severity again changes nothing.
	const k1 = "jit:lease:esc-1"
	if !raise(k1, "major", "Lease closed unverified", true) || raise(k1, "major", "Lease closed unverified", true) {
		t.Fatal("a major alert was not opened once")
	}
	var alertID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from alerts where device_id = $1 and condition_key = $2 and status <> 'resolved'`, deviceID, k1).Scan(&alertID))
	tid, err := m.ticketForAlert(ctx, alertID, 0)
	mustDo(t, err)
	ticketID = &tid

	// 2. More severe: the open alert is replaced, the new one carries the ticket, and someone is notified.
	if !raise(k1, "critical", "Lease closed unverified, account unknown", true) {
		t.Fatal("the critical alert was not raised")
	}
	if got := state(k1); got != "major/resolved critical/open" {
		t.Fatalf("after a more severe raise: %s", got)
	}
	var carried *int64
	mustDo(t, a.DB.QueryRow(ctx, `select ticket_id from alerts where device_id = $1 and condition_key = $2 and status <> 'resolved'`, deviceID, k1).Scan(&carried))
	if carried == nil || *carried != tid {
		t.Fatalf("the ticket was not carried over: %v, want %d", carried, tid)
	}

	// 3. Less severe: nothing changes.
	if raise(k1, "major", "Lease closed unverified", true) || state(k1) != "major/resolved critical/open" {
		t.Fatalf("after a less severe raise: %s", state(k1))
	}

	// 4. In maintenance mode a more severe raise leaves the open alert as it is.
	const k2 = "jit:lease:esc-2"
	if !raise(k2, "major", "Lease closed unverified", true) {
		t.Fatal("k2 major")
	}
	setDevice(`maintenance_until = now() + interval '1 hour'`)
	if raise(k2, "critical", "Lease closed unverified, account unknown", true) || state(k2) != "major/open" {
		t.Fatalf("in maintenance mode: %s", state(k2))
	}
	setDevice(`maintenance_until = null`)

	// 5. Not approved: the same.
	setDevice(`approval = 'pending'`)
	if raise(k2, "critical", "Lease closed unverified, account unknown", true) || state(k2) != "major/open" {
		t.Fatalf("a device not approved: %s", state(k2))
	}
	setDevice(`approval = 'approved'`)

	// 6. The insert fails after the resolve (a title PostgreSQL cannot store): rolled back, the open alert stays.
	if raise(k2, "critical", "bad\x00title", true) || state(k2) != "major/open" {
		t.Fatalf("a failed insert: %s", state(k2))
	}

	// 7. Without Escalate (the RMM module's own alerts) an open alert is never replaced.
	const k3 = "jit:lease:esc-3"
	if !raise(k3, "major", "Lease closed unverified", false) || raise(k3, "critical", "Lease closed unverified", false) || state(k3) != "major/open" {
		t.Fatalf("without escalate: %s", state(k3))
	}

	// 8. And the more severe raise goes through once the device is back.
	if !raise(k2, "critical", "Lease closed unverified, account unknown", true) || state(k2) != "major/resolved critical/open" {
		t.Fatalf("after maintenance: %s", state(k2))
	}
	// 9. Two reports at once (review W1T3d2-N1): a less severe alert is opened by another transaction while the more
	// severe raise runs. The raise's insert waits on it and then conflicts; it looks again and replaces it.
	const k4 = "jit:lease:esc-4"
	tx, err := a.DB.Begin(ctx)
	mustDo(t, err)
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, err = tx.Exec(ctx, `insert into alerts(device_id, client_id, condition_key, kind, severity, title) values($1, $2, $3, 'jit', 'major', 'Other report')`,
		deviceID, clientID, k4)
	mustDo(t, err)
	done := make(chan bool, 1)
	go func() { done <- raise(k4, "critical", "Lease closed unverified, account unknown", true) }()
	waiting := 0
	for deadline := time.Now().Add(5 * time.Second); waiting == 0 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock'`).Scan(&waiting))
	}
	if waiting == 0 {
		t.Fatal("the raise did not wait on the other report's alert")
	}
	mustDo(t, tx.Commit(ctx))
	if !<-done || state(k4) != "major/resolved critical/open" {
		t.Fatalf("two reports at once: %s", state(k4))
	}

	// Notifications go out on their own goroutines: k1 major and critical, k2 major, k3 major, k2 critical, k4 critical.
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(notified) }
	for deadline := time.Now().Add(3 * time.Second); count() < 6 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // and no more than those
	mu.Lock()
	defer mu.Unlock()
	if len(notified) != 6 {
		t.Fatalf("notifications: %v (want 6: major, critical, major, major, critical, critical)", notified)
	}
}
