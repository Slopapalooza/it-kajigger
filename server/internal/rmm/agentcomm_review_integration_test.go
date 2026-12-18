//go:build integration

package rmm

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// reviewDevices makes n approved test devices for the first client and removes them (and what hangs off them)
// when the test ends.
func reviewDevices(t *testing.T, n int) (clientID int64, ids []int64) {
	t.Helper()
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
	for i := 0; i < n; i++ {
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
			values($1, 'rv-'||$2||'-'||$3, 'x', 'RV-'||$2||'-'||$3, 'approved', true, '0.1.41', 'windows') returning id`,
			clientID, stamp, itoa64(int64(i))).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		for _, id := range ids {
			_, _ = a.DB.Exec(ctx, `delete from tickets where device_id = $1`, id)
			_, _ = a.DB.Exec(ctx, `delete from ghost_workspaces where device_id = $1`, id)
			_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, id)
			_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, id)
		}
	})
	return clientID, ids
}

// TestGhostStateBoundToDevice: a ghost_state frame for a workspace of another device changes nothing and does not
// answer the open that waits for that device (B-03).
func TestGhostStateBoundToDevice(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	clientID, ids := reviewDevices(t, 2)
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	var userID, wid int64
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `insert into ghost_workspaces(device_id, client_id, user_id, expires_at)
		values($1, $2, $3, now() + interval '1 hour') returning id`, ids[1], clientID, userID).Scan(&wid); err != nil {
		t.Fatal(err)
	}
	answer := make(chan ghostStateFrame, 1)
	m.ghost.mu.Lock()
	m.ghost.opens[wid] = answer
	m.ghost.mu.Unlock()

	other := &agentConn{deviceID: ids[0], clientID: clientID, approved: true}
	for _, state := range []string{"failed", "ready", "closed"} {
		raw := []byte(`{"workspace_id":` + itoa64(wid) + `,"generation":1,"state":"` + state + `","error":"spoofed"}`)
		if err := m.onGhostState(ctx, other, raw); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case st := <-answer:
		t.Fatalf("another device answered the open: %+v", st)
	default:
	}
	var state string
	if err := a.DB.QueryRow(ctx, `select state from ghost_workspaces where id = $1`, wid).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "requested" {
		t.Fatalf("another device changed the workspace to %q", state)
	}

	owner := &agentConn{deviceID: ids[1], clientID: clientID, approved: true}
	if err := m.onGhostState(ctx, owner, []byte(`{"workspace_id":`+itoa64(wid)+`,"generation":1,"state":"ready"}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case st := <-answer:
		if st.State != "ready" {
			t.Fatalf("owner answer: %+v", st)
		}
	default:
		t.Fatal("the owning device's answer did not reach the open")
	}
}

// TestHelpRequestBudget: the server refuses help requests over the per-device hourly limit with 429 (B-04).
func TestHelpRequestBudget(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	clientID, ids := reviewDevices(t, 1)
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	if err := m.helpRequestBudget(ctx, ids[0], clientID); err != nil {
		t.Fatalf("first request refused: %v", err)
	}
	if _, err := a.DB.Exec(ctx, `insert into tickets(client_id, device_id, subject, status, priority, source)
		select $1, $2, 'flood '||g, 'new', 'medium', 'agent' from generate_series(1, $3::int) g`,
		clientID, ids[0], helpRequestsPerDeviceHour); err != nil {
		t.Fatal(err)
	}
	err := m.helpRequestBudget(ctx, ids[0], clientID)
	he, ok := err.(*httpx.Error)
	if !ok || he.Status != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %v", err)
	}
}

// TestRolloutHaltNeedsTwoClients: failures on one client's devices do not halt an instance-wide rollout offered to
// several clients, and devices enrolled after the rollout started do not count (B-06).
func TestRolloutHaltNeedsTwoClients(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	version := "9.9.8-agentcomm" + stamp
	clientA, devsA := reviewDevices(t, 3)
	var clientB, devB int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Rollout B '||$1) returning id`, stamp).Scan(&clientB))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family, arch)
		values($1, 'ro-b-'||$2, 'x', 'RO-B', 'approved', 'windows', 'x86_64') returning id`, clientB, stamp).Scan(&devB))
	mustDo2(a.DB.Exec(ctx, `update devices set os_family = 'windows', arch = 'x86_64', created_at = now() - interval '1 day' where id = any($1) or id = $2`,
		devsA, devB))
	var rolloutID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into agent_rollouts(version, os, arch, stage, max_failures, state)
		values($1, 'windows', 'x86_64', 'all', 2, 'active') returning id`, version).Scan(&rolloutID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from agent_rollouts where id = $1`, rolloutID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, devB)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientB)
	})
	attempt := func(dev int64, status string) {
		mustDo2(a.DB.Exec(ctx, `insert into agent_update_attempts(device_id, version, source, status, failures, finished_at)
			values($1, $2, 'rollout', $3, 1, now())`, dev, version, status))
	}
	state := func() string {
		var s string
		mustDo(t, a.DB.QueryRow(ctx, `select state from agent_rollouts where id = $1`, rolloutID).Scan(&s))
		return s
	}
	attempt(devB, "offered")
	attempt(devsA[0], "failed")
	attempt(devsA[1], "failed")
	m.checkRolloutHealth(ctx, devsA[1], version)
	if s := state(); s != "active" {
		t.Fatalf("two failures on one client's devices left the rollout %s; want active", s)
	}
	// A device enrolled after the rollout started does not count.
	mustDo2(a.DB.Exec(ctx, `update devices set created_at = now() + interval '1 minute' where id = $1`, devsA[2]))
	attempt(devsA[2], "failed")
	mustDo2(a.DB.Exec(ctx, `update agent_update_attempts set status = 'failed' where device_id = $1 and version = $2`, devB, version))
	m.checkRolloutHealth(ctx, devB, version)
	if s := state(); s != "halted" {
		t.Fatalf("failures on two clients left the rollout %s; want halted", s)
	}
	var reason string
	mustDo(t, a.DB.QueryRow(ctx, `select halted_reason from agent_rollouts where id = $1`, rolloutID).Scan(&reason))
	if !strings.HasPrefix(reason, "3 devices") {
		t.Fatalf("halted reason %q: the device enrolled after the start was counted", reason)
	}
	_ = clientA
}

func mustDo2(_ any, err error) {
	if err != nil {
		panic(err)
	}
}
