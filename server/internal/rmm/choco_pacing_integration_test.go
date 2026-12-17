//go:build integration

// Pacing Chocolatey jobs, against a real database (a throwaway copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'ChocoPacing' -v
package rmm

import (
	"context"
	"testing"
	"time"
)

// TestChocoPacing: Chocolatey jobs of devices behind one public address start 30 seconds apart (plus up to 10 random
// seconds), 2 minutes apart once the repository turned that address away; other jobs start at once. Devices without a
// known address take turns with their client's other such devices.
func TestChocoPacing(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	ip := "203.0.113." + stamp[len(stamp)-2:] + "-" + stamp
	device := func(name string, ip *string) int64 {
		t.Helper()
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, public_ip)
			values($1, 'pace-'||$2||$3, 'x', $3||'-'||$2, 'approved', $4) returning id`, clientID, stamp, name, ip).Scan(&id))
		return id
	}
	da, db := device("A", &ip), device("B", &ip)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = any($1)`, []int64{da, db})
		_, _ = a.DB.Exec(bg, `delete from devices where id = any($1)`, []int64{da, db})
	})
	held := func(device int64, kind string) *time.Time {
		t.Helper()
		id, err := m.createJob(ctx, jobSpec{DeviceID: device, Kind: kind, Name: kind, Source: "policy", Payload: map[string]any{"package": "zoom"}})
		mustDo(t, err)
		var at *time.Time
		mustDo(t, a.DB.QueryRow(ctx, `select not_before from jobs where id = $1`, id).Scan(&at))
		return at
	}
	within := func(at *time.Time, from, to time.Duration) bool {
		if at == nil {
			return false
		}
		d := time.Until(*at)
		return d > from-2*time.Second && d < to+2*time.Second
	}

	if at := held(da, "software_install"); at != nil {
		t.Errorf("the first job waits until %v", at)
	}
	second := held(db, "software_install")
	if !within(second, 30*time.Second, 40*time.Second) {
		t.Errorf("second job: %v", second)
	}
	if third := held(da, "patch_scan"); !within(third, 60*time.Second, 80*time.Second) {
		t.Errorf("third job (a scan): %v", third)
	}
	if at := held(da, "software_uninstall"); at != nil {
		t.Errorf("an uninstall waits until %v", at)
	}
	// Devices without a known public address: one line per client.
	var otherClient, thirdClient int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Pacing '||$1) returning id`, stamp).Scan(&otherClient))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Pacing other '||$1) returning id`, stamp).Scan(&thirdClient))
	lan := func(client int64, name string) int64 {
		t.Helper()
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
			values($1, 'pace-'||$2||$3, 'x', $3||'-'||$2, 'approved') returning id`, client, stamp, name).Scan(&id))
		return id
	}
	l1, l2, l3 := lan(otherClient, "L1"), lan(otherClient, "L2"), lan(thirdClient, "L3")
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = any($1)`, []int64{l1, l2, l3})
		_, _ = a.DB.Exec(bg, `delete from devices where id = any($1)`, []int64{l1, l2, l3})
		_, _ = a.DB.Exec(bg, `delete from clients where id = any($1)`, []int64{otherClient, thirdClient})
	})
	if at := held(l1, "software_upgrade"); at != nil {
		t.Errorf("the client's first job waits until %v", at)
	}
	if at := held(l2, "software_upgrade"); !within(at, 30*time.Second, 40*time.Second) {
		t.Errorf("the client's second device: %v", at)
	}
	if at := held(l3, "software_upgrade"); at != nil {
		t.Errorf("another client's device waits until %v", at)
	}

	// Turned away by the repository: 2 minutes apart.
	mustExec(t, ctx, a.DB, `insert into jobs(device_id, kind, name, payload, source, status, output, finished_at)
		values($1, 'software_install', 'Install Zoom', '{"package":"zoom"}', 'policy', 'failed', '[NuGet] Response status code does not indicate success: 429 (Too Many Requests).', now())`, db)
	// The third job's slot (60 to 80 seconds away), 2 minutes, and this job's own 0 to 10 random seconds.
	if fourth := held(db, "software_upgrade"); !within(fourth, 60*time.Second+2*time.Minute, 90*time.Second+2*time.Minute) {
		t.Errorf("after a 429: %v", fourth)
	}

	// A held job is not sent before its time; dispatchHeld sends only the ones whose time has come.
	var due int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from jobs where device_id = any($1) and status = 'queued' and (not_before is null or not_before <= now())`,
		[]int64{da, db}).Scan(&due))
	if due != 2 {
		t.Errorf("%d jobs due now, want 2 (the first install and the uninstall)", due)
	}
	m.dispatchHeld(ctx)
}
