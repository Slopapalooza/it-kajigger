//go:build integration

package jit

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"testing"
	"time"
)

// TestOverRateAndClockBehind: an envelope over its rate that a user can drive is acknowledged and dropped (and the
// request answered), so the stream moves on (review B-29); a device clock far behind the server's raises an alert and
// holds back the automatic revision that clears a rollback block, and a corrected clock clears it (review B-32).
func TestOverRateAndClockBehind(t *testing.T) {
	a := reviewApp(t)
	ctx := context.Background()
	get(a)
	sent := &frames{}
	sent.acksPolicies(a)
	var alerts, resolved []string
	SetHooks(Hooks{Send: sent.send, Online: func(int64) bool { return true },
		PolicyJIT:    func(context.Context, int64) (JITPolicy, error) { return JITPolicy{Enabled: true}, nil },
		Notify:       func(Notice) {},
		RaiseAlert:   func(_ context.Context, al Alert) bool { alerts = append(alerts, al.Key); return true },
		ResolveAlert: func(_ context.Context, _ int64, key, _ string) { resolved = append(resolved, key) }})
	stamp := time.Now().Format("150405.000000")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var clientID, deviceID int64
	must(a.DB.QueryRow(ctx, `insert into clients(name) values($1) returning id`, "JIT gateway review "+stamp).Scan(&clientID))
	t.Cleanup(func() {
		ctx := context.Background()
		SetHooks(Hooks{})
		for _, q := range []string{
			`delete from jit_requests where client_id = $1 or device_id in (select id from devices where client_id = $1)`,
			`delete from devices where client_id = $1`,
			`delete from clients where id = $1`,
		} {
			if _, err := a.DB.Exec(ctx, q, clientID); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'GW-A', 'approved') returning id`,
		clientID, "gw-a-"+stamp).Scan(&deviceID))
	sent.device.Store(deviceID)
	br := newBroker()
	HandleUp(ctx, deviceID, clientID, br.register())
	fs := sent.take()
	pins := find(fs, "pins")
	if pins == nil {
		t.Fatalf("after register: %v", kinds(fs))
	}
	policyPub, _ := base64.StdEncoding.DecodeString(pins["policy_key"].(string))
	revision := int64(verifySigned(t, find(fs, "policy"), domainPolicy, policyPub)["revision"].(float64))
	state := func(wall time.Time, online, rollback bool) []map[string]any {
		HandleUp(ctx, deviceID, clientID, br.envelope("state", map[string]any{"policy_revision": revision, "policy_status": "ok", "online": online,
			"halted": false, "supervisor": "running", "clock": map[string]any{"wall": wall.UTC().Format(time.RFC3339), "rollback_detected": rollback}}))
		return sent.take()
	}
	state(time.Now(), true, false)
	highest := func() int64 {
		var n int64
		must(a.DB.QueryRow(ctx, `select highest_seq from jit_brokers where device_id = $1`, deviceID).Scan(&n))
		return n
	}
	acked := func(fs []map[string]any, seq int64) bool {
		for _, f := range fs {
			if f["kind"] == "ack" && int64(f["body"].(map[string]any)["seq"].(float64)) == seq {
				return true
			}
		}
		return false
	}

	// B-29: Technician Mode requests past the rate (6 a minute).
	pat := map[string]any{"sid": "S-1-5-21-1-2-3-1104", "name": "pat", "logon_id": "0x0000000000A1B2C3", "session_id": 2}
	for i := range int(envelopeRates["techmode_request"]) {
		HandleUp(ctx, deviceID, clientID, br.envelope("techmode_request", map[string]any{"local_id": fmt.Sprintf("T%d", i), "requester": pat, "note": "x"}))
	}
	sent.take()
	HandleUp(ctx, deviceID, clientID, br.envelope("techmode_request", map[string]any{"local_id": "T-over", "requester": pat, "note": "x"}))
	fs = sent.take()
	if !acked(fs, br.seq) || highest() != br.seq {
		t.Fatalf("an over-rate Technician Mode request was not acknowledged and passed: highest %d, seq %d, frames %v", highest(), br.seq, kinds(fs))
	}
	if rs := find(fs, "request_state"); rs == nil || rs["local_id"] != "T-over" || rs["state"] != "denied" || rs["reason_code"] != "rate_limited" {
		t.Fatalf("the dropped request was not answered: %v", rs)
	}
	var stored, noted int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_requests where device_id = $1 and local_id = 'T-over'`, deviceID).Scan(&stored))
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = 'broker.rate_dropped'`, deviceID).Scan(&noted))
	if stored != 0 || noted != 1 {
		t.Fatalf("dropped request stored %d, drop events %d", stored, noted)
	}
	// The next envelope is taken at once.
	if fs := state(time.Now(), true, false); !acked(fs, br.seq) || highest() != br.seq {
		t.Fatalf("the stream stalled behind the dropped envelope: highest %d, seq %d", highest(), br.seq)
	}

	// B-32: a rollback reported with a clock two hours behind: an alert, no clearing revision.
	alerts, resolved = nil, nil
	fs = state(time.Now().Add(-2*time.Hour), true, true)
	if find(fs, "policy") != nil {
		t.Fatal("a clearing revision was signed for a clock far behind")
	}
	if !slices.Contains(alerts, clockBehindAlertKey) {
		t.Fatalf("no clock alert: %v", alerts)
	}
	// Queued while offline: not judged, nothing signed.
	if fs := state(time.Now().Add(-time.Hour), false, true); find(fs, "policy") != nil {
		t.Fatal("a clearing revision was signed on a report queued offline")
	}
	// The clock is right again: the alert resolves and the revision clears the block.
	fs = state(time.Now().Add(-30*time.Second), true, true)
	pol := find(fs, "policy")
	if pol == nil || !slices.Contains(resolved, clockBehindAlertKey) {
		t.Fatalf("corrected clock: policy %v, resolved %v", pol != nil, resolved)
	}
	if got := int64(verifySigned(t, pol, domainPolicy, policyPub)["revision"].(float64)); got <= revision {
		t.Fatalf("clearing revision %d not above %d", got, revision)
	}
}
