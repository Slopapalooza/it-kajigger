//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		mustDo2(a.DB.Exec(ctx, `insert into agent_update_attempts(device_id, version, source, status, failures, finished_at, install_failed_at)
			values($1, $2, 'rollout', $3, 1, now(), case when $3 = 'failed' then now() end)`, dev, version, status))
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
	mustDo2(a.DB.Exec(ctx, `update agent_update_attempts set status = 'failed', install_failed_at = now() where device_id = $1 and version = $2`, devB, version))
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

// TestEnrollConnectedDevice: an enrollment that repeats a known device's machine ID and host name does not take its key
// unless it proves the current key, whether the agent is connected or gone (enroll_claims_integration_test.go has the
// details). New devices count against the enrollment bounds (B-05).
func TestEnrollConnectedDevice(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID int64
	var deploy string
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Enroll guard '||$1) returning id`, stamp).Scan(&clientID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from activities where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	mustDo(t, a.DB.QueryRow(ctx, `select deploy_id::text from device_folders where client_id = $1 and kind = 'client'`, clientID).Scan(&deploy))
	type answer struct {
		DeviceID  int64  `json:"device_id"`
		DeviceKey string `json:"device_key"`
		Claim     bool   `json:"claim"`
	}
	enroll := func(fields map[string]any) (answer, error) {
		t.Helper()
		fields["deploy_id"], fields["machine_id"], fields["hostname"] = deploy, "guard-"+stamp, "GUARD-PC"
		body, _ := json.Marshal(fields)
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/agent/v1/enroll", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		var out answer
		if err := m.enroll(w, r); err != nil {
			return out, err
		}
		mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out, nil
	}
	first, err := enroll(map[string]any{})
	mustDo(t, err)
	conn := &agentConn{deviceID: first.DeviceID, clientID: clientID, approved: true, send: make(chan []byte, 8), done: make(chan struct{})}
	m.hub.add(conn)
	defer m.hub.remove(conn)
	used := func() {
		t.Helper()
		mustExec(t, ctx, a.DB, `update devices set key_used_at = now() where id = $1`, first.DeviceID)
	}
	used()
	other, err := enroll(map[string]any{})
	if err != nil || other.DeviceID != first.DeviceID || !other.Claim || m.hub.get(first.DeviceID) != conn {
		t.Fatalf("an enrollment without proof for a connected device: %v %+v", err, other)
	}
	var n int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'device.claim_waiting'`, first.DeviceID).Scan(&n))
	if n != 1 {
		t.Fatalf("enrollments that wait recorded: %d", n)
	}
	second, err := enroll(map[string]any{"previous_key": first.DeviceKey})
	if err != nil || second.DeviceID != first.DeviceID || second.Claim || m.hub.get(first.DeviceID) != nil {
		t.Fatalf("a reinstall that proves the key: %v %+v", err, second)
	}
	used()
	third, err := enroll(map[string]any{})
	if err != nil || third.DeviceID != first.DeviceID || !third.Claim {
		t.Fatalf("an enrollment without proof once the agent stopped: %v %+v", err, third)
	}

	// The enrollment bounds: the 201st new device from one address within the hour waits.
	now := time.Now()
	for i := 0; i < newDevicesPerAddressHour; i++ {
		if !allowNewDevice("198.51.100.7", "cred-"+stamp, now) {
			t.Fatalf("new device %d refused", i+1)
		}
	}
	if allowNewDevice("198.51.100.7", "cred-"+stamp, now) || !allowNewDevice("198.51.100.8", "cred-"+stamp, now) {
		t.Fatal("the per-address bound")
	}
	if !allowNewDevice("198.51.100.7", "cred-"+stamp, now.Add(time.Hour)) {
		t.Fatal("the bound did not reset after an hour")
	}
}
