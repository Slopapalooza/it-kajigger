//go:build integration

package jit

// Turning admin access off (docs/jit-admin.md D3, sections 4.1 and 4.3) against a real database: retire, the trust
// that follows it, and what the server cancels and refuses while a device's policy turns admin access off. Run it as
// jit_integration_test.go says, against a throwaway copy only.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/auth"
)

func TestIntegrationJITOptOut(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := get(a)
	m.a = a // the module outlives the app of an integration test that ran before this one
	sent := &frames{}
	sent.acksPolicies(a)

	// The device's policy as the RMM bridge reports it; other devices in the database stay on.
	var policyMu sync.Mutex
	policy := map[int64]string{}
	setPolicy := func(id int64, v string) { policyMu.Lock(); policy[id] = v; policyMu.Unlock() }
	var hookMu sync.Mutex
	var raised, resolved []string
	SetHooks(Hooks{Send: sent.send, Online: func(int64) bool { return true },
		PolicyJIT: func(_ context.Context, id int64) (JITPolicy, error) {
			policyMu.Lock()
			defer policyMu.Unlock()
			switch policy[id] {
			case "off":
				return JITPolicy{}, nil
			case "error":
				return JITPolicy{}, errors.New("the policy could not be resolved")
			}
			return JITPolicy{Enabled: true, QRLogin: true}, nil
		},
		RaiseAlert: func(_ context.Context, al Alert) bool {
			hookMu.Lock()
			raised = append(raised, fmt.Sprintf("%d/%s", al.DeviceID, al.Key))
			hookMu.Unlock()
			return true
		},
		ResolveAlert: func(_ context.Context, id int64, key, _ string) {
			hookMu.Lock()
			resolved = append(resolved, fmt.Sprintf("%d/%s", id, key))
			hookMu.Unlock()
		}})
	t.Cleanup(func() { SetHooks(Hooks{}) })
	alertIn := func(list *[]string, id int64, key string) int {
		hookMu.Lock()
		defer hookMu.Unlock()
		n := 0
		for _, k := range *list {
			if k == fmt.Sprintf("%d/%s", id, key) {
				n++
			}
		}
		return n
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	stamp := time.Now().Format("150405.000")
	var clientID, deviceID, adminRole, userID int64
	must(a.DB.QueryRow(ctx, `insert into clients(name) values($1) returning id`, "JIT opt-out test "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'OPTOUT-PC', 'approved') returning id`,
		clientID, "jit-optout-"+stamp).Scan(&deviceID))
	sent.device.Store(deviceID)
	setPolicy(deviceID, "on")
	must(a.DB.QueryRow(ctx, `select id from roles where builtin = 'admin'`).Scan(&adminRole))
	must(a.DB.QueryRow(ctx, `insert into users(email, name, password_hash, role_id) values($1, 'Alice', 'x', $2) returning id`,
		"alice-optout"+stamp+"@jit.test", adminRole).Scan(&userID))
	alice, err := auth.LoadUser(ctx, a.DB, userID)
	must(err)
	alice.SecondFactor = "totp"
	dp := map[string]string{"id": fmt.Sprint(deviceID)}

	countEvents := func(kind string) int {
		var n int
		must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = $2`, deviceID, kind).Scan(&n))
		return n
	}
	type brokerRow struct {
		state, keyID string
		retired      bool
		pending      *string
		highest      int64
	}
	brokerNow := func() brokerRow {
		var r brokerRow
		must(a.DB.QueryRow(ctx, `select state, key_id, retired_at is not null, pending_key_id, highest_seq from jit_brokers where device_id = $1`,
			deviceID).Scan(&r.state, &r.keyID, &r.retired, &r.pending, &r.highest))
		return r
	}
	keyOf := func(b *fakeBroker) string { return KeyID(b.key.Public().(ed25519.PublicKey)) }
	// state reports the policy revision the server sent last, so grants can be issued.
	stateWith := func(b *fakeBroker, supervisor string) {
		var rev int64
		must(a.DB.QueryRow(ctx, `select policy_revision_sent from jit_brokers where device_id = $1`, deviceID).Scan(&rev))
		HandleUp(ctx, deviceID, clientID, b.envelope("state", map[string]any{"policy_revision": rev, "policy_status": "ok", "online": true,
			"halted": false, "supervisor": supervisor, "clock": map[string]any{"rollback_detected": false}}))
		sent.take()
	}
	state := func(b *fakeBroker) { stateWith(b, "running") }
	pat := map[string]any{"sid": "S-1-5-21-1-2-3-1104", "name": "pat", "logon_id": "0x0000000000A1B2C3", "session_id": 2}
	requestBody := func(local, sum string) map[string]any {
		return map[string]any{"local_id": local, "requester": pat, "kind": "app", "route": "managed_launch", "manifest_version": 2,
			"evidence": evidenceFor(sum, "/S"), "manifest_digest": manifest("app", sum, "/S", `C:\Users\pat`), "reason": "install the printer tool",
			"ticket": nil, "item_id": nil, "params": nil, "local_decision": nil, "attempts": 1, "native": nil, "handoff_attempt": nil}
	}
	request := func(b *fakeBroker, local, sum string) map[string]any {
		HandleUp(ctx, deviceID, clientID, b.envelope("request", requestBody(local, sum)))
		return find(sent.take(), "request_state")
	}
	// redeem sends the attempt that redeems a request's approval and returns the grant that answers it.
	redeem := func(b *fakeBroker, local string, id int64, sum string, grantPub []byte) (map[string]any, string) {
		att := attemptBody(t, a, local, id, manifest("app", sum, "/S", `C:\Users\pat`), pat)
		HandleUp(ctx, deviceID, clientID, b.envelope("attempt", att))
		gr := find(sent.take(), "grant")
		if gr == nil {
			t.Fatalf("no grant for the attempt of request %d", id)
		}
		return att, verifySigned(t, gr, domainGrantV2, grantPub)["grant_id"].(string)
	}
	decisionState := func(requestID int64) string {
		var st string
		must(a.DB.QueryRow(ctx, `select coalesce(d.state, '') from jit_requests r join jit_decisions d on d.id = r.decision_id where r.id = $1`,
			requestID).Scan(&st))
		return st
	}
	techmodeRequest := func(b *fakeBroker, local string) int64 {
		HandleUp(ctx, deviceID, clientID, b.envelope("techmode_request", map[string]any{"local_id": local,
			"requester": map[string]any{"sid": "S-1-5-21-1-2-3-1104", "name": "pat", "logon_id": "0x0000000000A1B2C3", "session_id": 2}, "note": "printer"}))
		rs := find(sent.take(), "request_state")
		if rs == nil || rs["state"] != "awaiting_approval" {
			t.Fatalf("techmode request %s: %v", local, rs)
		}
		return int64(rs["request_id"].(float64))
	}
	version := func(id int64) int {
		var v int
		must(a.DB.QueryRow(ctx, `select version from jit_requests where id = $1`, id).Scan(&v))
		return v
	}
	approve := func(id int64) (int, map[string]any) {
		return call(t, m.decideRequest, alice, "POST", map[string]string{"id": fmt.Sprint(id)}, map[string]any{"version": version(id), "action": "approve", "minutes": 15})
	}
	requestRow := func(id int64) (string, string, string) {
		var st, reason, msg string
		must(a.DB.QueryRow(ctx, `select state, coalesce(reason_code, ''), user_message from jit_requests where id = $1`, id).Scan(&st, &reason, &msg))
		return st, reason, msg
	}
	grantState := func(id string) string {
		var st string
		must(a.DB.QueryRow(ctx, `select state from jit_grants where id::text = $1`, id).Scan(&st))
		return st
	}
	retire := func(b *fakeBroker) (seq int64, fs []map[string]any) {
		seq = b.seq + 1
		HandleUp(ctx, deviceID, clientID, b.envelope("retire", map[string]any{"reason": "uninstall"}))
		return seq, sent.take()
	}
	acked := func(fs []map[string]any, seq int64) int {
		for i, f := range fs {
			if f["kind"] == "ack" && int64(f["body"].(map[string]any)["seq"].(float64)) == seq {
				return i
			}
		}
		return -1
	}
	keyStatusAt := func(fs []map[string]any, want string) int {
		for i, f := range fs {
			if f["kind"] == "key_status" && f["body"].(map[string]any)["state"] == want {
				return i
			}
		}
		return -1
	}
	digest := func(c string) string { return strings.Repeat(c, 64) }
	// registerPinned is register from a broker that pins the given server keys.
	registerPinned := func(b *fakeBroker, policyKeyID, grantKeyID string) []byte {
		return b.envelope("register", map[string]any{"public_key": base64.StdEncoding.EncodeToString(b.key.Public().(ed25519.PublicKey)),
			"broker_version": "0.2.0", "os": map[string]any{"build": "26100", "product_type": "workstation", "arch": "x64"},
			"proto": 2, "capabilities": sampleCaps(nil), "pins": map[string]any{"policy_key_id": policyKeyID, "grant_key_id": grantKeyID}})
	}

	// Registration (trust on first use) and a state report acknowledging the policy.
	br := newBroker()
	HandleUp(ctx, deviceID, clientID, br.register())
	fs := sent.take()
	pins := find(fs, "pins")
	if pins == nil || acked(fs, 1) < 0 {
		t.Fatalf("after register: %v", kinds(fs))
	}
	grantPub, _ := base64.StdEncoding.DecodeString(pins["grant_key"].(string))
	state(br)

	// 1. A retire is refused while the policy turns admin access on, and while the policy is unknown: acknowledged,
	// recorded, nothing changes.
	for _, p := range []string{"on", "error"} {
		setPolicy(deviceID, p)
		seq, fs := retire(br)
		if acked(fs, seq) < 0 || keyStatusAt(fs, "retired") >= 0 {
			t.Fatalf("retire with the policy %s: %v", p, kinds(fs))
		}
		if b := brokerNow(); b.state != "approved" || b.retired {
			t.Fatalf("retire with the policy %s changed the record: %+v", p, b)
		}
	}
	if n := countEvents("broker.retire_refused"); n != 2 {
		t.Fatalf("%d broker.retire_refused events, want 2", n)
	}

	// 2. With the policy on: a waiting request, an approval not yet redeemed, one whose attempt holds an unanswered
	// grant, one in use, and a Technician Mode request.
	setPolicy(deviceID, "on")
	// A broker that just started (an install or update) reports the supervisor as starting: no alert. Stopped raises one.
	supervisorRaised := alertIn(&raised, deviceID, "jit:supervisor")
	for i := 0; i < 2; i++ {
		stateWith(br, "starting")
		if n := alertIn(&raised, deviceID, "jit:supervisor"); n != supervisorRaised {
			t.Fatalf("a starting supervisor raised an alert: %v", raised)
		}
	}
	// Reported starting for longer than the server's cap in a row: the worker alerts once for a broker gone quiet, and the
	// next report alerts too (a broker that keeps restarting).
	m.checkSupervisorStarting(ctx)
	if n := alertIn(&raised, deviceID, "jit:supervisor"); n != supervisorRaised {
		t.Fatalf("the worker alerted on a supervisor starting briefly: %v", raised)
	}
	if _, err := a.DB.Exec(ctx, `update jit_brokers set last_state = jsonb_set(last_state, '{starting_since}', to_jsonb($2::text))
		where device_id = $1`, deviceID, time.Now().Add(-supervisorStartingCap-time.Minute).UTC().Format(startingSinceLayout)); err != nil {
		t.Fatal(err)
	}
	m.checkSupervisorStarting(ctx)
	m.checkSupervisorStarting(ctx)
	if n := alertIn(&raised, deviceID, "jit:supervisor"); n != supervisorRaised+1 {
		t.Fatalf("the worker on a supervisor starting too long: %d alerts, want 1: %v", n-supervisorRaised, raised)
	}
	stateWith(br, "starting")
	if n := alertIn(&raised, deviceID, "jit:supervisor"); n != supervisorRaised+2 {
		t.Fatalf("a report of a supervisor starting too long raised no alert: %v", raised)
	}
	stateWith(br, "stopped")
	if n := alertIn(&raised, deviceID, "jit:supervisor"); n != supervisorRaised+3 {
		t.Fatalf("a stopped supervisor raised no alert: %v", raised)
	}
	state(br)
	rs := request(br, "W1", digest("1"))
	if rs == nil || rs["state"] != "awaiting_approval" {
		t.Fatalf("request W1: %v", rs)
	}
	r1 := int64(rs["request_id"].(float64))
	r2 := int64(request(br, "W2", digest("2"))["request_id"].(float64))
	if code, out := approve(r2); code != 200 || out["grant_state"] != "none" {
		t.Fatalf("approve W2: %d %v", code, out)
	}
	sent.take()
	_, g2 := redeem(br, "W2", r2, digest("2"), grantPub)
	r2b := int64(request(br, "W2b", digest("8"))["request_id"].(float64))
	if code, out := approve(r2b); code != 200 || out["grant_state"] != "none" {
		t.Fatalf("approve W2b: %d %v", code, out)
	}
	sent.take()
	r3 := int64(request(br, "W3", digest("3"))["request_id"].(float64))
	if code, out := approve(r3); code != 200 || out["grant_state"] != "none" {
		t.Fatalf("approve W3: %d %v", code, out)
	}
	sent.take()
	att3, g3 := redeem(br, "W3", r3, digest("3"), grantPub)
	lease3 := newUUID()
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(map[string]any{"lease_id": lease3, "grant_id": g3, "local_id": "W3",
		"attempt_id": att3["attempt_id"], "deadline": time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)})))
	sent.take()
	if st2, st2b, st3 := decisionState(r2), decisionState(r2b), decisionState(r3); st2 != "reserved" || st2b != "redeemable" || st3 != "spent" {
		t.Fatalf("decisions before admin access is off: %s %s %s", st2, st2b, st3)
	}
	var lease3Row int64
	must(a.DB.QueryRow(ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, lease3).Scan(&lease3Row))
	// A renewal of the lease in use: an unredeemed grant that belongs to no waiting request.
	if code, out := call(t, m.renewLease, alice, "POST", map[string]string{"id": fmt.Sprint(lease3Row)}, map[string]any{"minutes": 10}); code != 200 {
		t.Fatalf("renew while on: %d %v", code, out)
	}
	gRenew := verifySigned(t, find(sent.take(), "grant"), domainGrantV2, grantPub)["grant_id"].(string)
	t1 := techmodeRequest(br, "T1")

	// 3. The policy turns admin access off. Approving, starting Technician Mode, and renewing are refused; denying and
	// asking for information are not.
	setPolicy(deviceID, "off")
	if code, out := approve(r1); code != 409 || out["code"] != "admin_access_off" || out["error"] != adminAccessOffMessage {
		t.Fatalf("approve while off: %d %v", code, out)
	}
	if code, out := call(t, m.decideRequest, alice, "POST", map[string]string{"id": fmt.Sprint(r1)},
		map[string]any{"version": version(r1), "action": "needs_info", "user_note": "Which printer is it for?"}); code != 200 {
		t.Fatalf("needs_info while off: %d %v", code, out)
	}
	if code, out := call(t, m.startTechmode, alice, "POST", dp, map[string]any{"minutes": 10, "request_id": t1}); code != 409 || out["code"] != "admin_access_off" {
		t.Fatalf("Technician Mode while off: %d %v", code, out)
	}
	if code, out := call(t, m.renewLease, alice, "POST", map[string]string{"id": fmt.Sprint(lease3Row)}, map[string]any{"minutes": 10}); code != 409 || out["code"] != "admin_access_off" {
		t.Fatalf("renew while off: %d %v", code, out)
	}
	// The grant issuer refuses too (a decision committed just before the policy turned off): policy_denied, and the
	// endpoints answer admin_access_off.
	var decOff int64
	must(a.DB.QueryRow(ctx, `insert into jit_decisions(client_id, device_id, kind, request_id, request_version, actor_type, user_id, user_name,
			action, minutes) values($1, $2, 'request', $3, $4, 'technician', $5, 'Alice', 'approve', 15) returning id`,
		clientID, deviceID, r1, version(r1), userID).Scan(&decOff))
	var offRef *refusal
	if err := m.issuer.Precheck(ctx, decOff); !errors.As(err, &offRef) || !offRef.adminOff || offRef.Code != "policy_denied" {
		t.Fatalf("the issuer would sign while admin access is off: %v", err)
	}
	// The bare row was only for the issuer's check: no approval is recorded without its state and slot.
	_, err = a.DB.Exec(ctx, `delete from jit_decisions where id = $1`, decOff)
	must(err)
	sent.take()
	// An attempt for an approval made before the policy turned off gets no grant; the approval is left to the pass.
	attOff := attemptBody(t, a, "W2b", r2b, manifest("app", digest("8"), "/S", `C:\Users\pat`), pat)
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", attOff))
	if fs := sent.take(); find(fs, "grant") != nil || find(fs, "attempt_state") == nil || find(fs, "attempt_state")["reason_code"] != "policy_denied" {
		t.Fatalf("an attempt while off: %v %v", kinds(fs), find(fs, "attempt_state"))
	}
	// A new request ends canceled when it arrives, and is not recorded as a request.
	rs = request(br, "W4", digest("4"))
	if rs == nil || rs["state"] != "canceled" || rs["request_id"] != nil || rs["reason_code"] != "policy_denied" || rs["user_message"] != canceledOffMessage {
		t.Fatalf("a new request while off: %v", rs)
	}
	var w4 int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_requests where device_id = $1 and local_id = 'W4'`, deviceID).Scan(&w4))
	if w4 != 0 {
		t.Fatalf("a request that arrived while off was recorded")
	}
	// The worker pass cancels what was waiting and revokes the unredeemed grant; the lease in use is left to the broker.
	for i := 0; i < 20; i++ {
		m.cancelWhereOff(ctx)
		if st, _, _ := requestRow(r1); st == "canceled" {
			break
		}
	}
	fs = sent.take()
	for _, id := range []int64{r1, r2, r2b, t1} {
		if st, reason, msg := requestRow(id); st != "canceled" || reason != "policy_denied" || msg != canceledOffMessage {
			t.Fatalf("request %d after the pass: %s %s %q", id, st, reason, msg)
		}
		found := false
		for _, f := range fs {
			if b := f["body"].(map[string]any); f["kind"] == "request_state" && b["request_id"] == float64(id) && b["state"] == "canceled" {
				found = true
			}
		}
		if !found {
			t.Fatalf("no request_state canceled for request %d: %v", id, kinds(fs))
		}
	}
	// The open approvals are revoked, and both unanswered grants taken back: the attempt's, and the renewal that belongs
	// to no waiting request.
	if st2, st2b, st3 := decisionState(r2), decisionState(r2b), decisionState(r3); st2 != "revoked" || st2b != "revoked" || st3 != "spent" {
		t.Fatalf("decisions after the pass: %s %s %s", st2, st2b, st3)
	}
	for _, g := range []string{g2, gRenew} {
		if st := grantState(g); st != "invalidated" {
			t.Fatalf("unredeemed grant %s after the pass: %s", g, st)
		}
		if !slices.ContainsFunc(fs, func(f map[string]any) bool {
			b := f["body"].(map[string]any)
			return f["kind"] == "revoke" && b["scope"] == "grant" && b["id"] == g
		}) {
			t.Fatalf("no revocation sent for grant %s: %v", g, kinds(fs))
		}
	}
	if st, _, _ := requestRow(r3); st != "approved" {
		t.Fatalf("the request in use was changed by the pass: %s", st)
	}
	if n := countEvents("request.canceled"); n < 3 { // W1, T1, and the refused W4 (W2 and W2b end with their decisions)
		t.Fatalf("%d request.canceled events", n)
	}

	// 4. A retire is accepted while the policy turns admin access off. Set up a waiting request and a started Technician
	// Mode lease first (policy on), then turn the policy off.
	setPolicy(deviceID, "on")
	state(br)
	r5 := int64(request(br, "W5", digest("5"))["request_id"].(float64))
	t2 := techmodeRequest(br, "T2")
	code, tm := call(t, m.startTechmode, alice, "POST", dp, map[string]any{"minutes": 10, "request_id": t2})
	if code != 200 || tm["grant_state"] != "issued" {
		t.Fatalf("start Technician Mode: %d %v", code, tm)
	}
	tmGrant := verifySigned(t, find(sent.take(), "grant"), domainGrantV2, grantPub)["grant_id"].(string)
	tmLease := int64(tm["lease"].(map[string]any)["id"].(float64))
	setPolicy(deviceID, "off")
	// Launching from the Technician Mode lease is refused like starting it.
	if code, out := call(t, m.techmodeLaunch, alice, "POST", map[string]string{"lease_id": fmt.Sprint(tmLease)}, map[string]any{"item_id": "c-1"}); code != 409 || out["code"] != "admin_access_off" {
		t.Fatalf("Technician Mode launch while off: %d %v", code, out)
	}
	// While the module is removed the broker ends what it holds, and its cancel can arrive before the server's pass:
	// the request still says why, as the server's cancel would have.
	HandleUp(ctx, deviceID, clientID, br.envelope("request_update", map[string]any{"local_id": "W5", "state": "canceled",
		"reason_code": "policy_denied", "message": "the module is being removed"}))
	sent.take()
	if st, reason, msg := requestRow(r5); st != "canceled" || reason != "policy_denied" || msg != canceledOffMessage {
		t.Fatalf("the broker's own cancel while off: %s %s %q", st, reason, msg)
	}
	oldKey := keyOf(br)
	// State reports resolve these alerts too: count what the retire itself resolves.
	supervisorBefore, presenceBefore := alertIn(&resolved, deviceID, "jit:supervisor"), alertIn(&resolved, deviceID, "jit:presence")
	policyBefore := alertIn(&resolved, deviceID, policyAlertKey)
	seq, fs := retire(br)
	ks, ack := keyStatusAt(fs, "retired"), acked(fs, seq)
	if ks < 0 || ack < 0 || ks > ack {
		t.Fatalf("retire: key_status retired at %d, ack at %d: %v", ks, ack, kinds(fs))
	}
	if b := brokerNow(); b.state != "retired" || !b.retired || b.keyID != oldKey {
		t.Fatalf("broker after retire: %+v", b)
	}
	for _, id := range []int64{r5, t2} {
		if st, reason, _ := requestRow(id); st != "canceled" || reason != "policy_denied" {
			t.Fatalf("request %d after retire: %s %s", id, st, reason)
		}
	}
	if st := grantState(tmGrant); st != "invalidated" {
		t.Fatalf("Technician Mode grant after retire: %s", st)
	}
	var tmState string
	must(a.DB.QueryRow(ctx, `select state from jit_techmode_leases where id = $1`, tmLease).Scan(&tmState))
	if tmState != "ended" {
		t.Fatalf("Technician Mode lease after retire: %s", tmState)
	}
	var l3State, l3Details string
	var l3Verified *bool
	must(a.DB.QueryRow(ctx, `select state, verified, coalesce(outcome->>'details', '') from jit_leases where id = $1`, lease3Row).Scan(&l3State, &l3Verified, &l3Details))
	if l3State != "closure_unverified" || l3Verified == nil || *l3Verified || l3Details != retiredLeaseDetails {
		t.Fatalf("open lease after retire: %s verified %v details %q", l3State, l3Verified, l3Details)
	}
	if st, _, _ := requestRow(r3); st != "approved" {
		t.Fatalf("the lease's request after retire: %s", st)
	}
	var closedEvents int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = 'lease.closure_unverified' and lease_uid = $2
		and body::jsonb->'data'->>'retired' = 'true'`, deviceID, lease3).Scan(&closedEvents))
	if closedEvents != 1 || countEvents("broker.retired") != 1 {
		t.Fatalf("retire events: %d lease.closure_unverified, %d broker.retired", closedEvents, countEvents("broker.retired"))
	}
	if alertIn(&resolved, deviceID, "jit:supervisor") != supervisorBefore+1 || alertIn(&resolved, deviceID, "jit:presence") != presenceBefore+1 ||
		alertIn(&resolved, deviceID, policyAlertKey) != policyBefore+1 {
		t.Fatalf("retire did not resolve the supervisor, presence, and policy alerts (review W1T2-N1): %v", resolved)
	}
	if _, dev := call(t, m.getDevice, alice, "GET", dp, nil); dev["key_state"] != "retired" || dev["retired_at"] == nil {
		t.Fatalf("device after retire: key_state %v retired_at %v", dev["key_state"], dev["retired_at"])
	}
	// A repeated retire is acknowledged and changes nothing.
	seq, fs = retire(br)
	if k := kinds(fs); len(k) != 1 || acked(fs, seq) != 0 {
		t.Fatalf("repeated retire: %v", k)
	}
	if countEvents("broker.retired") != 1 {
		t.Fatalf("a repeated retire was processed again")
	}

	// 5. Reports from the retired key are still processed, but the device gets nothing: evaluation denies at identity.
	setPolicy(deviceID, "on")
	rs = request(br, "W6", digest("6"))
	if rs == nil || rs["state"] != "denied" || rs["reason_code"] != "authentication_required" || rs["user_message"] != retiredDenyMessage {
		t.Fatalf("request from a retired broker: %v", rs)
	}

	// 6. The retired key registering again (the data folder was kept), pinning the server's current keys, returns the
	// record to approved.
	activePolicyKey, activeGrantKey := pins["policy_key_id"].(string), pins["grant_key_id"].(string)
	HandleUp(ctx, deviceID, clientID, registerPinned(br, activePolicyKey, activeGrantKey))
	fs = sent.take()
	if keyStatusAt(fs, "approved") < 0 {
		t.Fatalf("register from the retired key: %v", kinds(fs))
	}
	if b := brokerNow(); b.state != "approved" || b.retired || b.keyID != oldKey || countEvents("broker.unretired") != 1 {
		t.Fatalf("broker after the retired key registered: %+v (%d unretired events)", b, countEvents("broker.unretired"))
	}

	// 7. Retired again; a new key while the policy is off is held as a key change.
	setPolicy(deviceID, "off")
	state(br)
	if seq, fs := retire(br); keyStatusAt(fs, "retired") < 0 || acked(fs, seq) < 0 {
		t.Fatalf("second retire: %v", kinds(fs))
	}
	br2 := newBroker()
	HandleUp(ctx, deviceID, clientID, br2.register())
	if fs := sent.take(); keyStatusAt(fs, "changed_pending") < 0 || acked(fs, br2.seq) < 0 {
		t.Fatalf("new key while off: %v", kinds(fs))
	}
	if b := brokerNow(); b.state != "changed_pending" || b.pending == nil || *b.pending != keyOf(br2) || b.keyID != oldKey {
		t.Fatalf("broker after a new key while off: %+v", b)
	}
	if alertIn(&raised, deviceID, "jit:key_changed") != 1 {
		t.Fatalf("key change alert: %v", raised)
	}
	// Rejecting that key returns the record to retired, and the record no longer trusts a new key on first use: a
	// rejected suspected clone does not re-arm that trust. The rejected key itself is never trusted.
	if code, out := call(t, m.rejectKey, alice, "POST", dp, map[string]any{"key_id": keyOf(br2)}); code != 200 || out["key_state"] != "retired" ||
		out["first_use_after_retire"] != false {
		t.Fatalf("reject the new key: %d %v %v", code, out["key_state"], out["first_use_after_retire"])
	}
	setPolicy(deviceID, "on")
	HandleUp(ctx, deviceID, clientID, br2.register())
	sent.take()
	if b := brokerNow(); b.state != "retired" || b.keyID != oldKey {
		t.Fatalf("a rejected key was trusted after retire: %+v", b)
	}
	br3 := newBroker()
	HandleUp(ctx, deviceID, clientID, br3.register())
	if fs := sent.take(); keyStatusAt(fs, "changed_pending") < 0 || keyStatusAt(fs, "approved") >= 0 {
		t.Fatalf("a new key after a rejection on a retired record: %v", kinds(fs))
	}
	if b := brokerNow(); b.state != "changed_pending" || b.pending == nil || *b.pending != keyOf(br3) || b.keyID != oldKey {
		t.Fatalf("a new key after a rejection was not held: %+v", b)
	}
	// A technician accepts it; retiring it again (with the policy off) re-arms trust on first use.
	if code, out := call(t, m.approveKey, alice, "POST", dp, map[string]any{"key_id": keyOf(br3)}); code != 200 || out["key_state"] != "approved" ||
		out["retired_at"] != nil {
		t.Fatalf("approve the held key: %d %v %v", code, out["key_state"], out["retired_at"])
	}
	sent.take()
	setPolicy(deviceID, "off")
	state(br3)
	if seq, fs := retire(br3); keyStatusAt(fs, "retired") < 0 || acked(fs, seq) < 0 {
		t.Fatalf("third retire: %v", kinds(fs))
	}
	snapshot, err := m.loadBroker(ctx, deviceID) // the record as a register racing the next key would have loaded it
	must(err)
	if !snapshot.FirstUseAfterRetire {
		t.Fatalf("an accepted retire did not re-arm trust on first use")
	}
	// A new key while the policy is on is trusted on first use and acknowledged.
	setPolicy(deviceID, "on")
	br4 := newBroker()
	HandleUp(ctx, deviceID, clientID, br4.register())
	fs = sent.take()
	if keyStatusAt(fs, "approved") < 0 || acked(fs, br4.seq) < 0 {
		t.Fatalf("new key after retire while on: %v", kinds(fs))
	}
	if p := find(fs, "policy"); p == nil {
		t.Fatalf("no policy for the new key")
	}
	if b := brokerNow(); b.state != "approved" || b.retired || b.keyID != keyOf(br4) || b.pending != nil || b.highest != br4.seq {
		t.Fatalf("broker after a new key while on: %+v", b)
	}
	var afterRetire int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = 'broker.registered'
		and body::jsonb->'data'->>'after_retire' = 'true'`, deviceID).Scan(&afterRetire))
	if afterRetire != 1 || alertIn(&raised, deviceID, "jit:key_changed") != 2 {
		t.Fatalf("trusted after retire: %d events, %d key change alerts", afterRetire, alertIn(&raised, deviceID, "jit:key_changed"))
	}
	// A register from the retired key that loaded the record before the new key was trusted changes nothing: the
	// update is bound to the key it loaded.
	lateBody, _ := json.Marshal(map[string]any{"public_key": base64.StdEncoding.EncodeToString(br3.key.Public().(ed25519.PublicKey)),
		"broker_version": "9.9.9", "os": map[string]any{"product_type": "workstation"}, "capabilities": map[string]any{}, "pins": nil})
	late := &upCtx{DeviceID: deviceID, ClientID: clientID, Broker: snapshot,
		Env: envelope{V: 1, Seq: snapshot.HighestSeq + 1, Kind: "register", At: time.Now().UTC().Format(time.RFC3339), Body: lateBody}}
	if err := m.onRegister(ctx, late, ""); err == nil {
		t.Fatalf("a register from the replaced retired key was taken")
	}
	sent.take()
	var brokerVersion string
	must(a.DB.QueryRow(ctx, `select coalesce(broker_version, '') from jit_brokers where device_id = $1`, deviceID).Scan(&brokerVersion))
	if b := brokerNow(); b.keyID != keyOf(br4) || b.state != "approved" || brokerVersion == "9.9.9" {
		t.Fatalf("a late register overwrote the new key's record: %+v version %s", b, brokerVersion)
	}
	// The new key works: its next envelope is taken in order.
	state(br4)
	var lastState *time.Time
	must(a.DB.QueryRow(ctx, `select last_state_at from jit_brokers where device_id = $1`, deviceID).Scan(&lastState))
	if lastState == nil {
		t.Fatalf("a state report from the trusted key was not stored")
	}
	if !m.chainOK(ctx, deviceID, true) {
		t.Fatalf("event chain broken")
	}

	// A second device, so its retires have their own rate bucket (6 a minute): a local approval that arrives while the
	// policy is off, a retire that is not recent, and a retired key that pins a server key that is gone.
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'OPTOUT-PC2', 'approved') returning id`,
		clientID, "jit-optout2-"+stamp).Scan(&deviceID))
	sent.device.Store(deviceID)
	setPolicy(deviceID, "on")
	brB := newBroker()
	HandleUp(ctx, deviceID, clientID, brB.register())
	if fs := sent.take(); acked(fs, 1) < 0 {
		t.Fatalf("register on the second device: %v", kinds(fs))
	}
	state(brB)

	// A request the broker approved locally from its signed policy (it may be running) arrives while the policy is off:
	// recorded, taken back (an urgent revoke of the request), and its lease is linked to it.
	setPolicy(deviceID, "off")
	sumL := digest("7")
	la1Body := requestBody("LA1", sumL)
	la1Body["reason"], la1Body["local_decision"] = "offline install", map[string]any{"action": "auto_approve", "rule_id": "r-1", "rule_revision": 1}
	HandleUp(ctx, deviceID, clientID, brB.envelope("request", la1Body))
	fs = sent.take()
	if rs := find(fs, "request_state"); rs == nil || rs["request_id"] == nil || rs["reason_code"] != "policy_denied" || rs["user_message"] != canceledOffMessage {
		t.Fatalf("local approval while off: %v", rs)
	}
	if !slices.ContainsFunc(fs, func(f map[string]any) bool {
		b := f["body"].(map[string]any)
		return f["kind"] == "revoke" && b["scope"] == "request" && b["id"] == "LA1" && b["urgent"] == true
	}) {
		t.Fatalf("no revoke of the local approval: %v", kinds(fs))
	}
	var la1 int64
	var la1State, la1Reason, la1Msg string
	var la1Flags []string
	must(a.DB.QueryRow(ctx, `select id, state, coalesce(reason_code, ''), user_message, flags from jit_requests where device_id = $1 and local_id = 'LA1'`,
		deviceID).Scan(&la1, &la1State, &la1Reason, &la1Msg, &la1Flags))
	if la1State != "canceled" || la1Reason != "policy_denied" || la1Msg != canceledOffMessage || !slices.Contains(la1Flags, "local_decision_revoked") ||
		decisionState(la1) != "revoked" {
		t.Fatalf("local approval while off recorded as %s %s %q %v", la1State, la1Reason, la1Msg, la1Flags)
	}
	leaseLA := newUUID()
	HandleUp(ctx, deviceID, clientID, brB.envelope("lease", leaseBodyV2(map[string]any{"lease_id": leaseLA, "local_id": "LA1"})))
	sent.take()
	var leaseRequest *int64
	must(a.DB.QueryRow(ctx, `select request_id from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, leaseLA).Scan(&leaseRequest))
	if leaseRequest == nil || *leaseRequest != la1 {
		t.Fatalf("the local approval's lease is not linked to its request: %v", leaseRequest)
	}

	// A retire that is not recent is refused: acknowledged, recorded, nothing changes.
	brB.seq++
	HandleUp(ctx, deviceID, clientID, brB.envelopeAt(brB.seq, time.Now().Add(-20*time.Minute), "retire", map[string]any{"reason": "uninstall"}))
	fs = sent.take()
	if acked(fs, brB.seq) < 0 || keyStatusAt(fs, "retired") >= 0 {
		t.Fatalf("an old retire: %v", kinds(fs))
	}
	var notRecent int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = 'broker.retire_refused'
		and body::jsonb->'data'->>'reason' = 'the retire is not recent'`, deviceID).Scan(&notRecent))
	if b := brokerNow(); b.state != "approved" || b.retired || notRecent != 1 {
		t.Fatalf("an old retire changed the record: %+v (%d refusals)", b, notRecent)
	}
	// A recent one is accepted, and closes the lease the server still shows open.
	if seq, fs := retire(brB); keyStatusAt(fs, "retired") < 0 || acked(fs, seq) < 0 {
		t.Fatalf("retire on the second device: %v", kinds(fs))
	}
	var laState string
	must(a.DB.QueryRow(ctx, `select state from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, leaseLA).Scan(&laState))
	if laState != "closure_unverified" {
		t.Fatalf("the local approval's lease after retire: %s", laState)
	}

	// The retired key registering while it pins a server key that is no longer active or retiring (here one the server
	// never had) cannot verify anything the server signs: its key is revoked, not un-retired.
	setPolicy(deviceID, "on")
	unknownKey := "ffffffffffffffff"
	seq = brB.seq + 1
	HandleUp(ctx, deviceID, clientID, registerPinned(brB, activePolicyKey, unknownKey))
	fs = sent.take()
	if keyStatusAt(fs, "revoked") < 0 || keyStatusAt(fs, "approved") >= 0 || acked(fs, seq) < 0 || find(fs, "policy") != nil {
		t.Fatalf("register pinning a gone server key: %v", kinds(fs))
	}
	if b := brokerNow(); b.state != "revoked" || !b.retired || b.keyID != keyOf(brB) {
		t.Fatalf("broker after registering with a gone server key: %+v", b)
	}
	var revokedKeys string
	must(a.DB.QueryRow(ctx, `select coalesce(string_agg(body::jsonb->'data'->>'key_ids', ','), '') from jit_events where device_id = $1
		and kind = 'broker.key_revoked' and body::jsonb->'data'->>'reason' = 'still pinned a server key retired while the module was removed'`,
		deviceID).Scan(&revokedKeys))
	if !strings.Contains(revokedKeys, unknownKey) || strings.Contains(revokedKeys, activePolicyKey) || countEvents("broker.unretired") != 0 {
		t.Fatalf("revocation event names %q (%d unretired events)", revokedKeys, countEvents("broker.unretired"))
	}

	if !m.chainOK(ctx, deviceID, true) {
		t.Fatalf("event chain of the second device broken")
	}
}
