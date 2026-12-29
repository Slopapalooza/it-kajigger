//go:build integration

package jit

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"testing"
	"time"

	"kajigger/internal/jit/wire"
)

// TestIntegrationIncompleteMessages: a report that leaves out a state it depends on is refused as an unknown state is
// (D31). It is recorded as malformed, acknowledged so the device's later reports are not held up, and changes nothing.
func TestIntegrationIncompleteMessages(t *testing.T) {
	e := newLifeEnv(t, nil)
	now := time.Now().UTC().Format(time.RFC3339)
	// refused sends body without one field and wants an acknowledgment and one more event of kind.
	refused := func(kind string, body map[string]any, drop, event string) {
		t.Helper()
		b := maps.Clone(body)
		delete(b, drop)
		before := e.events(event)
		if fs := e.up(kind, b); find(fs, "ack") == nil {
			t.Fatalf("%s without %s was not acknowledged: %v", kind, drop, fs)
		}
		if n := e.events(event) - before; n != 1 {
			t.Fatalf("%s without %s: %d %s events, want 1", kind, drop, n, event)
		}
	}
	// part is body with one field left out of the object it holds under key.
	part := func(body map[string]any, key, drop string) map[string]any {
		b, inner := maps.Clone(body), maps.Clone(body[key].(map[string]any))
		delete(inner, drop)
		b[key] = inner
		return b
	}

	h := sha256.Sum256([]byte(t.Name()))
	sum := hex.EncodeToString(h[:])
	id := e.waiting("I1", sum)
	e.approve(id)
	att := attemptBody(t, e.a, "I1", id, e.digest(sum), e.pat)
	g := e.grant(e.up("attempt", att))
	if g == nil {
		t.Fatal("no grant")
	}

	// An attempt keeps its state.
	attemptState := func() (s string) {
		e.must(e.a.DB.QueryRow(e.ctx, `select state from jit_attempts where device_id = $1 and attempt_id = $2`, e.deviceID, att["attempt_id"]).Scan(&s))
		return
	}
	was := attemptState()
	refused("attempt_update", map[string]any{"attempt_id": att["attempt_id"], "local_id": "I1", "state": "released", "reason_code": nil,
		"message": nil, "grant_id": nil, "lease_id": nil, "at": now}, "state", "attempt.update_malformed")
	if s := attemptState(); s != was {
		t.Fatalf("attempt state %s, was %s", s, was)
	}

	// Only an explicit void gives a slot back.
	refused("grant_state", grantStateBody(g, "void", ""), "state", "grant.state_malformed")
	if st, _ := e.decisionOf(id); st != "reserved" {
		t.Fatalf("a grant_state without a state left the decision %s", st)
	}
	e.up("grant_state", grantStateBody(g, "void", ""))
	if st, _ := e.decisionOf(id); st != "redeemable" {
		t.Fatalf("an explicit void left the decision %s", st)
	}

	// A prompt is not recorded without its state or without what it asks for.
	promptAtt, promptID := newUUID(), newUUID()
	native := map[string]any{"attempt_id": promptAtt, "prompt_id": promptID, "local_id": nil, "requester": e.pat, "host": e.host(true),
		"state": "verified", "evidence_class": "displayed", "preview": "checking", "reason_code": nil, "at": now,
		"observation": e.nativeRequest("x", promptAtt, promptID, "displayed", "program", true)["native"].(map[string]any)["observation"]}
	refused("native_attempt", native, "state", "native.attempt_malformed")
	refused("native_attempt", part(native, "observation", "kind"), "", "native.attempt_malformed")
	if n := e.count(`select count(*) from jit_attempts where attempt_id = $1`, promptAtt); n != 0 {
		t.Fatalf("%d attempts recorded from incomplete reports", n)
	}
	// The preview is for display only.
	noPreview := maps.Clone(native)
	delete(noPreview, "preview")
	e.up("native_attempt", noPreview)
	if n := e.count(`select count(*) from jit_attempts where attempt_id = $1 and preview = $2`, promptAtt, string(wire.TileUnavailable)); n != 1 {
		t.Fatal("a report without a preview was not recorded as unavailable")
	}

	// A lease keeps what was stored: a sign-in reported once stays reported.
	uid := newUUID()
	lease := leaseBodyV2(map[string]any{"lease_id": uid, "kind": "native", "route": "native_uac",
		"exchange": map[string]any{"state": "started", "prepared_at": now, "released_at": now, "authenticated_at": now, "started_at": now,
			"credential_closed_at": nil, "reason_code": nil},
		"workload": map[string]any{"state": "running", "first_process": nil, "ended_at": nil, "untracked": []any{}}})
	stored := func() (s string) {
		e.must(e.a.DB.QueryRow(e.ctx, `select concat_ws(' ', state, exchange->>'state', workload->>'state', disposal_state) from jit_leases
			where device_id = $1 and lease_uid = $2`, e.deviceID, uid).Scan(&s))
		return
	}
	e.up("lease", lease)
	if s := stored(); s != "active started running not_required" {
		t.Fatalf("lease stored as %q", s)
	}
	closing := maps.Clone(lease)
	closing["state"], closing["access"] = "access_closed", closedAccess()
	refused("lease", part(closing, "exchange", "state"), "", "lease.malformed")
	refused("lease", part(closing, "workload", "state"), "", "lease.malformed")
	refused("lease", part(closing, "disposal", "state"), "", "lease.malformed")
	refused("lease", closing, "state", "lease.malformed")
	if s := stored(); s != "active started running not_required" {
		t.Fatalf("incomplete reports changed the lease to %q", s)
	}
	// The complete report still closes it.
	e.up("lease", closing)
	if s := stored(); s != "access_closed started running not_required" {
		t.Fatalf("the complete report left the lease %q", s)
	}
}

// TestIntegrationExchangeNeverGoesBack: a lease report cannot take back a credential use the device reported before, so
// a void after it does not give the approval's slot back.
func TestIntegrationExchangeNeverGoesBack(t *testing.T) {
	e := newLifeEnv(t, nil)
	now := time.Now().UTC().Format(time.RFC3339)
	attID, promptID := newUUID(), newUUID()
	rs := find(e.up("request", e.nativeRequest("B1", attID, promptID, "displayed", "program", true)), "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" {
		t.Fatalf("native request: %v", rs)
	}
	id := int64(rs["request_id"].(float64))
	e.approve(id)
	g := e.grant(e.up("attempt", e.nativeAttempt("B1", id, attID, promptID, "displayed")))
	if g == nil {
		t.Fatal("no grant")
	}
	uid := newUUID()
	report := func(state string) {
		e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "grant_id": g["grant_id"], "local_id": "B1", "attempt_id": attID,
			"kind": "native", "route": "native_uac", "exchange": map[string]any{"state": state, "prepared_at": now, "released_at": nil,
				"authenticated_at": nil, "started_at": nil, "credential_closed_at": nil, "reason_code": nil}}))
	}
	conflicts := 0
	for _, c := range []struct {
		report, stored string
		conflict       bool
	}{
		{"prepared", "prepared", false}, {"released", "released", false}, {"prepared", "released", true},
		{"failed", "failed", false}, {"authenticated", "authenticated", false}, {"started", "started", false},
		{"prepared", "started", true}, {"dropped", "started", true}, {"started", "started", false},
	} {
		report(c.report)
		var stored string
		e.must(e.a.DB.QueryRow(e.ctx, `select exchange->>'state' from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, uid).Scan(&stored))
		if c.conflict {
			conflicts++
		}
		if stored != c.stored || e.events("native.exchange_conflict") != conflicts {
			t.Fatalf("after a report of %s: stored %s (want %s), %d conflicts (want %d)", c.report, stored, c.stored,
				e.events("native.exchange_conflict"), conflicts)
		}
	}
	report("prepared")
	e.up("grant_state", grantStateBody(g, "void", "credential_dropped"))
	if st, _ := e.decisionOf(id); st != "spent" {
		t.Fatalf("a void after a reported sign-in left the decision %s", st)
	}
}
