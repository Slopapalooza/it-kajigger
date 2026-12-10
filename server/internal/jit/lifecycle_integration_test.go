//go:build integration

package jit

// Contract 2's lifecycle against a real database (docs/plans/jit-design-v2.md, WS1 tests): one approval never runs
// twice (v2 22.5 item 43 and the H1 cases), a grant for one route is never redeemed on another (item 44), a closed
// native prompt leaves a case and no credential (item 42), closure and disposal are reported apart (item 53), and a
// broker that does not register with proto 2 gets nothing (D31). Run as jit_integration_test.go says, against a throwaway copy only.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/jit/wire"
)

// lifeNativeOff turns the native route off in the RMM policy the lifecycle tests' hook reports (jit.native_uac).
var lifeNativeOff atomic.Bool

// lifeAccessOff turns admin access off in that policy (jit.enabled), so a broker may retire its key.
var lifeAccessOff atomic.Bool

// lifeEnv is one client and device with a contract 2 broker, and two technicians.
type lifeEnv struct {
	t                  *testing.T
	ctx                context.Context
	a                  *app.App
	m                  *module
	sent               *frames
	br                 *fakeBroker
	clientID, deviceID int64
	alice, bob         *auth.User
	grantPub           []byte
	pat                map[string]any

	mu          sync.Mutex
	raised      []Alert
	resolved    []string
	firstDevice atomic.Int64 // the first device the test made; MaxInt64 until then
}

func newLifeEnv(t *testing.T, caps map[string]any) *lifeEnv {
	t.Helper()
	a := testApp(t)
	e := &lifeEnv{t: t, ctx: context.Background(), a: a, m: get(a), sent: &frames{}, br: newBroker(),
		pat: map[string]any{"sid": "S-1-5-21-1-2-3-1104", "name": "pat", "logon_id": "0x0000000000A1B2C3", "session_id": 2}}
	e.m.a = a // the module outlives the app of an integration test that ran before this one
	e.sent.acksPolicies(a)
	e.firstDevice.Store(math.MaxInt64)
	// Online: only the devices this test made (their IDs are at least its first device's). The background bundle
	// passes rebuild every dirty bundle of a device online, so counting the devices earlier runs left in the database
	// would make each pass slower with every run, and steps that wait for a pass would time out.
	SetHooks(Hooks{Send: e.sent.send, Online: func(id int64) bool { return id >= e.firstDevice.Load() },
		PolicyJIT: func(context.Context, int64) (JITPolicy, error) {
			return JITPolicy{Enabled: !lifeAccessOff.Load(), QRLogin: true, NativeUAC: !lifeNativeOff.Load()}, nil
		},
		RaiseAlert: func(_ context.Context, al Alert) bool {
			e.mu.Lock()
			e.raised = append(e.raised, al)
			e.mu.Unlock()
			return true
		},
		ResolveAlert: func(_ context.Context, _ int64, key, _ string) {
			e.mu.Lock()
			e.resolved = append(e.resolved, key)
			e.mu.Unlock()
		}})
	t.Cleanup(func() { SetHooks(Hooks{}) })
	stamp := time.Now().Format("150405.000000")
	e.must(a.DB.QueryRow(e.ctx, `insert into clients(name) values($1) returning id`, "JIT lifecycle "+t.Name()+" "+stamp).Scan(&e.clientID))
	e.must(a.DB.QueryRow(e.ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'LIFE-PC', 'approved')
		returning id`, e.clientID, "jit-life-"+t.Name()+"-"+stamp).Scan(&e.deviceID))
	e.firstDevice.Store(e.deviceID)
	e.sent.device.Store(e.deviceID)
	var adminRole int64
	e.must(a.DB.QueryRow(e.ctx, `select id from roles where builtin = 'admin'`).Scan(&adminRole))
	mk := func(name string) *auth.User {
		var id int64
		e.must(a.DB.QueryRow(e.ctx, `insert into users(email, name, password_hash, role_id) values($1, $2, 'x', $3) returning id`,
			strings.ToLower(name)+"-life-"+stamp+"@jit.test", name, adminRole).Scan(&id))
		u, err := auth.LoadUser(e.ctx, a.DB, id)
		e.must(err)
		u.SecondFactor = "totp"
		return u
	}
	e.alice, e.bob = mk("Alice"), mk("Bob")
	if caps == nil {
		caps = sampleCaps(nil)
	}
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(caps))
	pins := find(e.sent.take(), "pins")
	if pins == nil {
		t.Fatalf("no pins after register")
	}
	e.grantPub, _ = base64.StdEncoding.DecodeString(pins["grant_key"].(string))
	e.state()
	return e
}

func (e *lifeEnv) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// up sends one envelope from the broker and returns what the server sent back.
func (e *lifeEnv) up(kind string, body any) []map[string]any {
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.envelope(kind, body))
	return e.sent.take()
}

// connected records the agent's connection to this server at at, and the broker's state on it: the broker has sent
// what it queued (review W1T3d4c3-N1), and the state's frame, read now, shows the connection there until now.
func (e *lifeEnv) connected(at time.Time) {
	e.m.noteConnected(e.deviceID, at)
	e.state()
}

func (e *lifeEnv) state() {
	var rev int64
	e.must(e.a.DB.QueryRow(e.ctx, `select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID).Scan(&rev))
	e.up("state", map[string]any{"policy_revision": rev, "policy_status": "ok", "online": true, "halted": false, "supervisor": "running",
		"clock": map[string]any{"rollback_detected": false}})
}

func (e *lifeEnv) digest(sum string) string { return manifest("app", sum, "/S", `C:\Users\pat`) }

func (e *lifeEnv) appRequest(local, sum string) map[string]any {
	return map[string]any{"local_id": local, "requester": e.pat, "kind": "app", "route": "managed_launch", "manifest_version": 2,
		"evidence": evidenceFor(sum, "/S"), "manifest_digest": e.digest(sum), "reason": "install the printer tool", "ticket": nil, "item_id": nil,
		"params": nil, "local_decision": nil, "attempts": 1, "native": nil, "handoff_attempt": nil}
}

// waiting sends a request a technician has to decide and returns its id.
func (e *lifeEnv) waiting(local, sum string) int64 {
	e.t.Helper()
	rs := find(e.up("request", e.appRequest(local, sum)), "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" {
		e.t.Fatalf("request %s: %v", local, rs)
	}
	return int64(rs["request_id"].(float64))
}

func (e *lifeEnv) version(id int64) int {
	var v int
	e.must(e.a.DB.QueryRow(e.ctx, `select version from jit_requests where id = $1`, id).Scan(&v))
	return v
}

func (e *lifeEnv) decide(u *auth.User, id int64, body map[string]any) (int, map[string]any) {
	if _, ok := body["version"]; !ok {
		body["version"] = e.version(id)
	}
	return call(e.t, e.m.decideRequest, u, "POST", map[string]string{"id": fmt.Sprint(id)}, body)
}

func (e *lifeEnv) approve(id int64) map[string]any {
	e.t.Helper()
	code, out := e.decide(e.alice, id, map[string]any{"action": "approve"})
	if code != 200 || out["grant_state"] != "none" {
		e.t.Fatalf("approve %d: %d %v", id, code, out)
	}
	e.sent.take()
	return out
}

// decisionOf is the state and reason of the decision a request's approval recorded.
func (e *lifeEnv) decisionOf(id int64) (string, string) {
	var st, reason string
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(d.state, ''), coalesce(d.reason_code, '') from jit_requests r
		join jit_decisions d on d.id = r.decision_id where r.id = $1`, id).Scan(&st, &reason))
	return st, reason
}

func (e *lifeEnv) requestState(id int64) (string, string) {
	var st, reason string
	e.must(e.a.DB.QueryRow(e.ctx, `select state, coalesce(reason_code, '') from jit_requests where id = $1`, id).Scan(&st, &reason))
	return st, reason
}

func (e *lifeEnv) grant(fs []map[string]any) map[string]any {
	if gr := find(fs, "grant"); gr != nil {
		return verifySigned(e.t, gr, domainGrantV2, e.grantPub)
	}
	return nil
}

func (e *lifeEnv) count(sql string, args ...any) int {
	var n int
	e.must(e.a.DB.QueryRow(e.ctx, sql, args...).Scan(&n))
	return n
}

func (e *lifeEnv) events(kind string) int {
	return e.count(`select count(*) from jit_events where device_id = $1 and kind = $2`, e.deviceID, kind)
}

func (e *lifeEnv) alert(key string) *Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := len(e.raised) - 1; i >= 0; i-- {
		if e.raised[i].Key == key {
			al := e.raised[i]
			return &al
		}
	}
	return nil
}

func (e *lifeEnv) wasResolved(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, k := range e.resolved {
		if k == key {
			return true
		}
	}
	return false
}

func attemptStateOf(fs []map[string]any, attemptID any) map[string]any {
	for _, f := range fs {
		if b, _ := f["body"].(map[string]any); f["kind"] == "attempt_state" && b["attempt_id"] == attemptID {
			return b
		}
	}
	return nil
}

func framesFor(fs []map[string]any, kind string) []map[string]any {
	var out []map[string]any
	for _, f := range fs {
		if f["kind"] == kind {
			out = append(out, f["body"].(map[string]any))
		}
	}
	return out
}

// TestIntegrationLifecycleSlots: one approval, one slot, and it is spent once whatever arrives twice, late, or out of
// order (item 43, H1).
func TestIntegrationLifecycleSlots(t *testing.T) {
	e := newLifeEnv(t, nil)
	sum := strings.Repeat("a", 64)
	id := e.waiting("S1", sum)
	e.approve(id)
	if st, _ := e.decisionOf(id); st != "redeemable" {
		t.Fatalf("decision after approval: %s", st)
	}

	// Two attempts at the same moment for one slot: one grant; the other attempt is stale.
	atts := []map[string]any{attemptBody(t, e.a, "S1", id, e.digest(sum), e.pat), attemptBody(t, e.a, "S1", id, e.digest(sum), e.pat)}
	var wg sync.WaitGroup
	errs := make([]error, len(atts))
	for i, b := range atts {
		wg.Add(1)
		go func(i int, b map[string]any) {
			defer wg.Done()
			raw, _ := json.Marshal(b)
			errs[i] = e.m.onAttempt(e.ctx, &upCtx{DeviceID: e.deviceID, ClientID: e.clientID,
				Env: envelope{V: 1, Kind: "attempt", At: time.Now().UTC().Format(time.RFC3339), Body: raw}})
		}(i, b)
	}
	wg.Wait()
	for _, err := range errs {
		e.must(err)
	}
	fs := e.sent.take()
	grants := framesFor(fs, "grant")
	if len(grants) != 1 || e.count(`select count(*) from jit_grants where request_id = $1`, id) != 1 {
		t.Fatalf("two attempts at once: %d grants sent, %d recorded", len(grants), e.count(`select count(*) from jit_grants where request_id = $1`, id))
	}
	first := verifySigned(t, grants[0], domainGrantV2, e.grantPub)
	winner, loser := atts[0], atts[1]
	if first["attempt_id"] != winner["attempt_id"] {
		winner, loser = loser, winner
	}
	if st := attemptStateOf(fs, loser["attempt_id"]); st == nil || st["state"] != "stale" {
		t.Fatalf("the losing attempt: %v", st)
	}
	if st, _ := e.decisionOf(id); st != "reserved" {
		t.Fatalf("decision with a grant out: %s", st)
	}

	// H1: void frees the slot (the decision is redeemable again and the broker is told); the same attempt may then get
	// a second grant, only after the first was recorded void.
	fs = e.up("grant_state", grantStateBody(first, "void", "credential_dropped"))
	if d := find(fs, "decision"); d == nil || d["state"] != "redeemable" {
		t.Fatalf("decision frame after void: %v", d)
	}
	second := e.grant(e.up("attempt", winner))
	if second == nil || second["grant_id"] == first["grant_id"] || second["slot_id"] != first["slot_id"] {
		t.Fatalf("second grant after void: %v", second)
	}
	if n := e.count(`select count(*) from jit_grants where slot_id = $1::text::uuid and state = 'issued'`, first["slot_id"]); n != 1 {
		t.Fatalf("%d issued grants hold the slot", n)
	}
	// H1: a replayed void for the first grant after the slot was reserved again changes nothing: the first grant_state
	// is final, and only the grant holding the reservation frees the slot. (A late consumed is review L5, below.)
	e.up("grant_state", grantStateBody(first, "void", "credential_dropped"))
	var firstFate string
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(fate, '') from jit_grants where id = $1::text::uuid`, first["grant_id"]).Scan(&firstFate))
	if st, _ := e.decisionOf(id); st != "reserved" || firstFate != "void" || e.events("grant.state_repeat") != 1 {
		t.Fatalf("replayed answers for the first grant: decision %s, fate %s, %d repeats", st, firstFate, e.events("grant.state_repeat"))
	}
	// H1: consumed twice (a double release) spends the decision once; a void after it frees nothing.
	e.up("grant_state", grantStateBody(second, "consumed", ""))
	e.up("grant_state", grantStateBody(second, "consumed", ""))
	e.up("grant_state", grantStateBody(second, "void", "credential_dropped"))
	if st, _ := e.decisionOf(id); st != "spent" || e.events("grant.consumed") != 1 || e.events("decision.spent") != 1 {
		t.Fatalf("double release: decision %s, %d consumed, %d spent", st, e.events("grant.consumed"), e.events("decision.spent"))
	}
	// A spent approval answers any further attempt as used.
	more := attemptBody(t, e.a, "S1", id, e.digest(sum), e.pat)
	if st := attemptStateOf(e.up("attempt", more), more["attempt_id"]); st == nil || st["state"] != "stale" || st["reason_code"] != "already_consumed" {
		t.Fatalf("an attempt after the decision was spent: %v", st)
	}
	if n := e.count(`select count(*) from jit_grants where request_id = $1`, id); n != 2 {
		t.Fatalf("%d grants for one slot (want the voided one and its replacement)", n)
	}

	// Review L5: a consumed after a recorded void means the device used a grant it had given up. The void freed the slot
	// and a second grant holds it now; the late consumed spends the approval, takes the second grant back, and raises
	// a major alert. The first grant's recorded fate stays void.
	sumR := strings.Repeat("d", 64)
	idR := e.waiting("S1r", sumR)
	e.approve(idR)
	attR := attemptBody(t, e.a, "S1r", idR, e.digest(sumR), e.pat)
	gA := e.grant(e.up("attempt", attR))
	e.up("grant_state", grantStateBody(gA, "void", ""))
	gB := e.grant(e.up("attempt", attR))
	if gA == nil || gB == nil {
		t.Fatalf("grants before the late consumed: %v %v", gA, gB)
	}
	fs = e.up("grant_state", grantStateBody(gA, "consumed", ""))
	revoked := false
	for _, f := range framesFor(fs, "revoke") {
		revoked = revoked || f["id"] == gB["grant_id"]
	}
	var fateA, stateB string
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce((select fate from jit_grants where id = $1::text::uuid), ''),
		(select state from jit_grants where id = $2::text::uuid)`, gA["grant_id"], gB["grant_id"]).Scan(&fateA, &stateB))
	if st, reason := e.decisionOf(idR); st != "spent" || reason != "grant_reused" || fateA != "void" || stateB != "invalidated" || !revoked {
		t.Fatalf("a consumed after a void: decision %s %s, first fate %s, second grant %s, revoke sent %v", st, reason, fateA, stateB, revoked)
	}
	if al := e.alert("jit:grant-reuse:" + fmt.Sprint(gA["grant_id"])); al == nil || al.Severity != "major" || e.events("grant.used_out_of_turn") != 1 {
		t.Fatalf("a consumed after a void: alert %v, %d events", al, e.events("grant.used_out_of_turn"))
	}

	// A late attempt: the approval's window passed. The attempt and the decision end expired, and the request too.
	// Windows here end a minute ago, not a second: the database's clock, which sets them, and this process's, which
	// reads them, can be more than a second apart.
	sum2 := strings.Repeat("b", 64)
	id2 := e.waiting("S2", sum2)
	e.approve(id2)
	late := attemptBody(t, e.a, "S2", id2, e.digest(sum2), e.pat)
	_, err := e.a.DB.Exec(e.ctx, `update jit_decisions set redeem_until = now() - interval '1 minute' where id = (select decision_id from jit_requests where id = $1)`, id2)
	e.must(err)
	fs = e.up("attempt", late)
	if e.grant(fs) != nil || attemptStateOf(fs, late["attempt_id"]) == nil || attemptStateOf(fs, late["attempt_id"])["state"] != "expired" {
		t.Fatalf("an attempt after the window: %v", kinds(fs))
	}
	if st, reason := e.decisionOf(id2); st != "expired" || reason != "approval_expired" {
		t.Fatalf("decision after a late attempt: %s %s", st, reason)
	}
	if st, _ := e.requestState(id2); st != "expired" {
		t.Fatalf("request after a late attempt: %s", st)
	}

	// An unanswered grant past redeem_by is asked about (grant_query): once a minute at most, and again on reconnect.
	sum3 := strings.Repeat("c", 64)
	id3 := e.waiting("S3", sum3)
	e.approve(id3)
	att3 := attemptBody(t, e.a, "S3", id3, e.digest(sum3), e.pat)
	g3 := e.grant(e.up("attempt", att3))
	_, err = e.a.DB.Exec(e.ctx, `update jit_grants set redeem_by = now() - interval '1 minute' where id = $1::text::uuid`, g3["grant_id"])
	e.must(err)
	e.m.queryGrants(e.ctx, 0)
	q := find(e.sent.take(), "grant_query")
	if q == nil || q["grant_id"] != g3["grant_id"] || q["attempt_id"] != att3["attempt_id"] || q["slot_id"] != g3["slot_id"] {
		t.Fatalf("grant_query: %v", q)
	}
	e.m.queryGrants(e.ctx, 0)
	if q := find(e.sent.take(), "grant_query"); q != nil {
		t.Fatalf("asked again within a minute: %v", q)
	}
	e.m.queryGrants(e.ctx, e.deviceID)
	if q := find(e.sent.take(), "grant_query"); q == nil {
		t.Fatalf("not asked again on reconnect")
	}
	if st, _ := e.decisionOf(id3); st != "reserved" {
		t.Fatalf("a query freed the slot: %s", st)
	}
	// The window passes with no answer: the decision is spent as unconfirmed (it may have run), never freed.
	_, err = e.a.DB.Exec(e.ctx, `update jit_decisions set redeem_until = now() - interval '1 minute' where id = (select decision_id from jit_requests where id = $1)`, id3)
	e.must(err)
	e.m.expireDecisions(e.ctx)
	if st, reason := e.decisionOf(id3); st != "spent" || reason != "execution_unconfirmed" || e.events("decision.unconfirmed") != 1 {
		t.Fatalf("unanswered grant at the end of the window: %s %s, %d events", st, reason, e.events("decision.unconfirmed"))
	}
	// A late answer is still recorded on the grant.
	e.up("grant_state", grantStateBody(g3, "consumed", ""))
	var g3Fate string
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(fate, '') from jit_grants where id = $1::text::uuid`, g3["grant_id"]).Scan(&g3Fate))
	if g3Fate != "consumed" {
		t.Fatalf("late answer not recorded: %q", g3Fate)
	}

	// Approve and deny at the same moment: one wins, the other gets 409, and only one decision exists.
	id4 := e.waiting("S4", strings.Repeat("d", 64))
	v := e.version(id4)
	codes := make([]int, 2)
	wg = sync.WaitGroup{}
	for i, body := range []map[string]any{{"version": v, "action": "approve"}, {"version": v, "action": "deny", "user_note": "Not this one."}} {
		wg.Add(1)
		go func(i int, body map[string]any) {
			defer wg.Done()
			u := e.alice
			if i == 1 {
				u = e.bob
			}
			codes[i], _ = call(t, e.m.decideRequest, u, "POST", map[string]string{"id": fmt.Sprint(id4)}, body)
		}(i, body)
	}
	wg.Wait()
	e.sent.take()
	st4, _ := e.requestState(id4)
	decisions := e.count(`select count(*) from jit_decisions where request_id = $1`, id4)
	switch {
	case codes[0] == 200 && codes[1] == 409 && st4 == "approved" && decisions == 1:
	case codes[0] == 409 && codes[1] == 200 && st4 == "denied" && decisions == 1:
	default:
		t.Fatalf("approve and deny at once: codes %v, request %s, %d decisions", codes, st4, decisions)
	}

	// The same request again while the approval is redeemable attaches to it: no new row, the same decision.
	sum5 := strings.Repeat("e", 64)
	id5 := e.waiting("S5", sum5)
	e.approve(id5)
	fs = e.up("request", e.appRequest("S5b", sum5))
	rs := find(fs, "request_state")
	if rs == nil || int64(rs["request_id"].(float64)) != id5 || rs["state"] != "approved" {
		t.Fatalf("attach: %v", rs)
	}
	attached := false
	for _, d := range framesFor(fs, "decision") {
		attached = attached || (d["local_id"] == "S5b" && d["state"] == "redeemable")
	}
	if !attached || e.events("request.attached") != 1 || e.count(`select count(*) from jit_requests where device_id = $1 and manifest_digest = $2`,
		e.deviceID, e.digest(sum5)) != 1 {
		t.Fatalf("attach: decision for S5b %v, %d events", attached, e.events("request.attached"))
	}
	// The attempt may come from the attached local id; once the approval is spent, the same thing again is a new request.
	g5 := e.grant(e.up("attempt", attemptBody(t, e.a, "S5b", id5, e.digest(sum5), e.pat)))
	if g5 == nil || g5["local_id"] != "S5b" {
		t.Fatalf("grant for the attached local id: %v", g5)
	}
	e.up("grant_state", grantStateBody(g5, "consumed", ""))
	if id := e.waiting("S5c", sum5); id == id5 {
		t.Fatalf("a request after the approval was spent attached to it")
	}
}

// TestIntegrationLifecycleRoutes: a grant for one route, identity, or enforcement cannot be redeemed for another
// (item 44).
func TestIntegrationLifecycleRoutes(t *testing.T) {
	e := newLifeEnv(t, nil)
	sum := strings.Repeat("f", 64)
	id := e.waiting("R1", sum)
	e.approve(id)
	// An attempt that names another route gets nothing.
	other := attemptBody(t, e.a, "R1", id, e.digest(sum), e.pat)
	other["route"] = "fixed_task"
	fs := e.up("attempt", other)
	if st := attemptStateOf(fs, other["attempt_id"]); e.grant(fs) != nil || st == nil || st["state"] != "stale" {
		t.Fatalf("attempt on another route: %v", st)
	}
	// A managed launch grant never accounts for a lease on another route: the lease stays unlinked and the grant open.
	att := attemptBody(t, e.a, "R1", id, e.digest(sum), e.pat)
	g := e.grant(e.up("attempt", att))
	if g == nil {
		t.Fatalf("no grant")
	}
	lid := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g["grant_id"], "local_id": "R1", "attempt_id": att["attempt_id"],
		"kind": "task", "route": "fixed_task"}))
	var linkedGrant, linkedRequest *string
	e.must(e.a.DB.QueryRow(e.ctx, `select grant_id::text, request_id::text from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid).
		Scan(&linkedGrant, &linkedRequest))
	var gstate string
	e.must(e.a.DB.QueryRow(e.ctx, `select state from jit_grants where id = $1::text::uuid`, g["grant_id"]).Scan(&gstate))
	if st, _ := e.decisionOf(id); linkedGrant != nil || linkedRequest != nil || gstate != "issued" || st != "reserved" || e.events("lease.grant_mismatch") != 1 {
		t.Fatalf("lease on another route: grant %v request %v, grant %s, decision %s, %d events", linkedGrant, linkedRequest, gstate, st,
			e.events("lease.grant_mismatch"))
	}
	// The broker's own lease for the right route consumes the grant.
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": newUUID(), "grant_id": g["grant_id"], "local_id": "R1", "attempt_id": att["attempt_id"]}))
	if st, _ := e.decisionOf(id); st != "spent" {
		t.Fatalf("decision after the right lease: %s", st)
	}

	// Enforcement: a guardrail requires strict enforcement, which this device does not report.
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_guardrails(scope_type, scope_id, client_id, body) values('device', $1, $2,
		'{"require_strict_descendants": true}')`, e.deviceID, e.clientID)
	e.must(err)
	sumE := strings.Repeat("0", 63) + "1"
	rs := find(e.up("request", e.appRequest("R2", sumE)), "request_state")
	switch {
	case rs != nil && rs["state"] == "denied":
		if rs["reason_code"] != "enforcement_unavailable" {
			t.Fatalf("request without strict enforcement denied as %v", rs["reason_code"])
		}
	case rs != nil && rs["state"] == "awaiting_approval":
		code, out := e.decide(e.alice, int64(rs["request_id"].(float64)), map[string]any{"action": "approve"})
		if code != 200 || out["grant_state"] != "refused" {
			t.Fatalf("approval without strict enforcement: %d %v", code, out)
		}
	default:
		t.Fatalf("request without strict enforcement: %v", rs)
	}

	// Identity: a device that reports the managed launch route with another identity is not certified for it.
	e2 := newLifeEnv(t, sampleCaps(func(c map[string]any) {
		c["routes"].(map[string]any)["managed_launch"].(map[string]any)["identity"] = "broker_task"
	}))
	rs = find(e2.up("request", e2.appRequest("R3", sum)), "request_state")
	if rs == nil || rs["state"] != "denied" || rs["reason_code"] != "unsupported_route" {
		t.Fatalf("request on a route reported with another identity: %v", rs)
	}
}

// nativeRequest is a native_uac request for one prompt. Its class_reason is file_unreadable for a displayed prompt,
// layout_unknown for an unidentified one, and null otherwise.
func (e *lifeEnv) nativeRequest(local, attemptID, promptID, class, kind string, verified bool) map[string]any {
	now := time.Now().UTC().Format(time.RFC3339)
	var reason any
	switch class {
	case "displayed":
		reason = "file_unreadable"
	case "unidentified":
		reason = "layout_unknown"
	}
	return map[string]any{"local_id": local, "requester": e.pat, "kind": "app", "route": "native_uac", "manifest_version": 2, "evidence": nil,
		"manifest_digest": strings.Repeat("9", 64), "reason": "", "ticket": nil, "item_id": nil, "params": nil, "local_decision": nil,
		"attempts": 1, "handoff_attempt": nil,
		"native": map[string]any{"attempt_id": attemptID, "prompt_id": promptID, "evidence_class": class, "class_reason": reason,
			"observation": map[string]any{"read_at": now, "reader": "uia", "kind": kind, "program_name": "Contoso Setup", "publisher": "Contoso Ltd",
				"publisher_verified": true, "origin": "Hard drive on this computer", "path": `C:\Users\pat\Downloads\setup.exe`, "arguments": nil,
				"clsid": nil, "details_opened": true},
			"host": e.host(verified), "requester_basis": "session_user", "initiator": "unknown", "sent_by_user": true}}
}

func (e *lifeEnv) host(verified bool) map[string]any {
	return map[string]any{"image": `C:\Windows\System32\consent.exe`, "pid": 4100, "created_at": time.Now().UTC().Format(time.RFC3339),
		"session_id": 2, "user_sid": "S-1-5-18", "integrity": "system", "signer": "Microsoft Windows", "parent_image": nil,
		"parent_service": "Appinfo", "verified": verified}
}

// nativeAttempt is the broker's attempt for an open prompt.
func (e *lifeEnv) nativeAttempt(local string, requestID int64, attemptID, promptID, class string) map[string]any {
	b := attemptBody(e.t, e.a, local, requestID, strings.Repeat("9", 64), e.pat)
	b["attempt_id"], b["native"] = attemptID, map[string]any{"prompt_id": promptID, "evidence_class": class, "host": e.host(true)}
	return b
}

// TestIntegrationLifecycleNative: the native route from the prompt to the lease, and what a closed prompt leaves
// (item 42).
func TestIntegrationLifecycleNative(t *testing.T) {
	e := newLifeEnv(t, nil)
	attID, promptID := newUUID(), newUUID()
	now := time.Now().UTC().Format(time.RFC3339)
	// The broker reports the prompt it verified before the request.
	e.up("native_attempt", map[string]any{"attempt_id": attID, "prompt_id": promptID, "local_id": nil, "requester": e.pat, "host": e.host(true),
		"state": "verified", "evidence_class": "displayed", "observation": e.nativeRequest("x", attID, promptID, "displayed", "program", true)["native"].(map[string]any)["observation"],
		"preview": "checking", "reason_code": nil, "at": now})
	if e.events("native.attempt") != 1 {
		t.Fatalf("native_attempt not recorded")
	}
	rs := find(e.up("request", e.nativeRequest("N1", attID, promptID, "displayed", "program", true)), "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" {
		t.Fatalf("native request: %v", rs)
	}
	id := int64(rs["request_id"].(float64))
	var source string
	var linked int64
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(source, ''), (select count(*) from jit_attempts where request_id = $1 and attempt_id = $2)
		from jit_requests where id = $1`, id, attID).Scan(&source, &linked))
	if source != "elevation_provider" || linked != 1 {
		t.Fatalf("native request source %q, attempt linked %d", source, linked)
	}
	_, detail := call(t, e.m.getRequest, e.alice, "GET", map[string]string{"id": fmt.Sprint(id)}, nil)
	if n, _ := detail["native"].(map[string]any); n == nil || n["continuation_if_approved"] != "user_yes" || n["prompt_id"] != promptID {
		t.Fatalf("native record: %v", detail["native"])
	}
	// The approver is told the user's own Yes continues it; an "auto" sent back does not make it auto.
	code, out := e.decide(e.alice, id, map[string]any{"action": "approve", "continuation": "auto"})
	if code != 200 || out["grant_state"] != "none" || out["continuation"] != "user_yes" {
		t.Fatalf("approve native: %d %v", code, out)
	}
	// Its prompt is open, so the user does nothing: the prompt takes the approval (never Run now on this route).
	if na := out["request"].(map[string]any)["next_action"]; na != "wait" {
		t.Fatalf("a native approval with its prompt open: next_action %v", na)
	}
	e.sent.take()
	g := e.grant(e.up("attempt", e.nativeAttempt("N1", id, attID, promptID, "displayed")))
	if g == nil || g["type"] != "native_release" || g["route"] != "native_uac" {
		t.Fatalf("native grant: %v", g)
	}
	gn := g["native"].(map[string]any)
	if gn["prompt_id"] != promptID || gn["continuation"] != "user_yes" || gn["evidence_class"] != "displayed" ||
		gn["consumer"].(map[string]any)["image"] != `C:\Windows\System32\consent.exe` {
		t.Fatalf("native grant body: %v", gn)
	}
	e.up("grant_state", grantStateBody(g, "consumed", ""))
	if st, _ := e.decisionOf(id); st != "spent" || e.events("native.released") != 1 {
		t.Fatalf("after release: decision %s, %d released events", st, e.events("native.released"))
	}
	// The first process is the file the prompt named: no alert (a mismatch is TestIntegrationLifecycleNativeRuling's).
	lid := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g["grant_id"], "local_id": "N1", "attempt_id": attID, "kind": "native",
		"route": "native_uac", "exchange": map[string]any{"state": "started", "prepared_at": now, "released_at": now, "authenticated_at": now,
			"started_at": now, "credential_closed_at": now, "reason_code": nil},
		"workload": map[string]any{"state": "running", "first_process": map[string]any{"pid": 5200, "image": `C:\Users\pat\Downloads\setup.exe`,
			"created_at": now, "matches": true}, "ended_at": nil, "untracked": []any{}}}))
	if al := e.alert("jit:native-mismatch:" + lid); al != nil || e.events("native.mismatch") != 0 {
		t.Fatalf("a matching first process: alert %v, %d events", al, e.events("native.mismatch"))
	}

	// A prompt closed before anyone decided: the case stays for IT, and nothing can release a credential to it.
	closedAtt, closedPrompt := newUUID(), newUUID()
	rs = find(e.up("request", e.nativeRequest("N2", closedAtt, closedPrompt, "displayed", "program", true)), "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" {
		t.Fatalf("second native request: %v", rs)
	}
	id2 := int64(rs["request_id"].(float64))
	e.up("attempt_update", map[string]any{"attempt_id": closedAtt, "local_id": "N2", "state": "canceled", "reason_code": "prompt_closed",
		"message": nil, "grant_id": nil, "lease_id": nil, "at": now})
	if st, _ := e.requestState(id2); st != "awaiting_approval" {
		t.Fatalf("a closed prompt ended the case: %s", st)
	}
	// Approved after its prompt closed: the user starts the program again (section 11.6; a lab finding, it read run_now).
	if na := e.approve(id2)["request"].(map[string]any)["next_action"]; na != "restart_program" {
		t.Fatalf("a native approval that outlived its prompt: next_action %v", na)
	}
	nextAction := func(id int64) any {
		t.Helper()
		row, err := e.a.QueryMap(e.ctx, `select `+requestRow+` from `+requestFrom+` where r.id = $1`, id)
		e.must(err)
		return row["next_action"]
	}
	// Each open attempt state means a prompt holds the approval (wait); every other one leaves it to a fresh prompt.
	for state, want := range map[string]string{"observed": "wait", "verified": "wait", "waiting": "wait", "ready": "wait",
		"released": "restart_program", "canceled": "restart_program", "stale": "restart_program", "expired": "restart_program"} {
		var row int64
		e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_attempts(attempt_id, device_id, client_id, request_id, route, state)
			values($1, $2, $3, $4, 'native_uac', $5) returning id`, newUUID(), e.deviceID, e.clientID, id2, state).Scan(&row))
		got := nextAction(id2)
		_, err := e.a.DB.Exec(e.ctx, `delete from jit_attempts where id = $1`, row)
		e.must(err)
		if got != want {
			t.Fatalf("a native approval whose attempt is %s: next_action %v, want %s", state, got, want)
		}
	}
	fs := e.up("attempt", e.nativeAttempt("N2", id2, closedAtt, closedPrompt, "displayed"))
	if st := attemptStateOf(fs, closedAtt); e.grant(fs) != nil || st == nil || st["state"] != "canceled" {
		t.Fatalf("an attempt for the closed prompt: %v %v", kinds(fs), st)
	}
	if n := e.count(`select count(*) from jit_grants where request_id = $1`, id2); n != 0 {
		t.Fatalf("%d grants for a closed prompt", n)
	}
	// The same user's fresh prompt for it redeems the approval; only the prompt the request named could continue on
	// its own, so the grant waits for the user's Yes.
	fresh, freshPrompt := newUUID(), newUUID()
	g2 := e.grant(e.up("attempt", e.nativeAttempt("N2", id2, fresh, freshPrompt, "displayed")))
	if g2 == nil || g2["native"].(map[string]any)["prompt_id"] != freshPrompt || g2["native"].(map[string]any)["continuation"] != "user_yes" {
		t.Fatalf("grant for a fresh prompt: %v", g2)
	}
	if na := nextAction(id2); na != "wait" {
		t.Fatalf("a native approval its fresh prompt holds: next_action %v", na)
	}
	// A managed approval is still used by Run now.
	sumM := strings.Repeat("7", 63) + "a"
	if na := e.approve(e.waiting("NM", sumM))["request"].(map[string]any)["next_action"]; na != "run_now" {
		t.Fatalf("a managed approval: next_action %v", na)
	}

	// Refused at arrival: an unidentified prompt (the default setting), a COM prompt, and a prompt whose host was not
	// verified (no record at all).
	for _, c := range []struct{ local, class, kind, code string }{
		{"N3", "unidentified", "unknown", "program_unidentified"},
		{"N4", "displayed", "com_class", "unsupported_route"},
	} {
		rs = find(e.up("request", e.nativeRequest(c.local, newUUID(), newUUID(), c.class, c.kind, true)), "request_state")
		if rs == nil || rs["state"] != "denied" || rs["reason_code"] != c.code {
			t.Fatalf("native request %s: %v", c.local, rs)
		}
	}
	rs = find(e.up("request", e.nativeRequest("N5", newUUID(), newUUID(), "displayed", "program", false)), "request_state")
	if rs == nil || rs["state"] != "denied" || rs["reason_code"] != "consumer_unverified" || rs["request_id"] != nil ||
		e.count(`select count(*) from jit_requests where device_id = $1 and local_id = 'N5'`, e.deviceID) != 0 {
		t.Fatalf("native request from an unverified host: %v", rs)
	}
	// A NUL in the exact command line is refused, not cut or stored (review L1); the envelope is acknowledged, so the
	// device's next envelope (N6 below) is still taken.
	nul := e.nativeRequest("N5n", newUUID(), newUUID(), "displayed", "program", true)
	nul["native"].(map[string]any)["observation"].(map[string]any)["arguments"] = map[string]any{"exact": "/S\x00/Q", "display": "/S /Q",
		"redacted": 0, "truncated": false, "exact_length": 6}
	rs = find(e.up("request", nul), "request_state")
	if rs == nil || rs["state"] != "canceled" || rs["reason_code"] != "bad_request" ||
		e.count(`select count(*) from jit_requests where device_id = $1 and local_id = 'N5n'`, e.deviceID) != 0 {
		t.Fatalf("native request with a NUL in its exact arguments: %v", rs)
	}
	// Review C15: a native request with a file and a command line over 8 KiB (here 30,000 bytes, 10,000 units), within
	// Windows' limit that the broker takes, is taken whole after its native_attempt was: the observation and the file
	// evidence carry the same line and have one limit. One unit over that limit is refused in both.
	longArgs := strings.Repeat("中", 10000)
	longAtt, longPrompt := newUUID(), newUUID()
	long := e.nativeRequest("N5L", longAtt, longPrompt, "displayed", "program", true)
	longObs := long["native"].(map[string]any)["observation"].(map[string]any)
	longObs["arguments"] = map[string]any{"exact": longArgs, "display": longArgs, "redacted": 0, "truncated": false, "exact_length": 10000}
	long["evidence"] = evidenceFor(strings.Repeat("d", 64), longArgs)
	long["manifest_digest"] = strings.Repeat("8", 64)
	e.up("native_attempt", map[string]any{"attempt_id": longAtt, "prompt_id": longPrompt, "local_id": nil, "requester": e.pat,
		"host": e.host(true), "state": "verified", "evidence_class": "displayed", "observation": longObs, "preview": "checking",
		"reason_code": nil, "at": now})
	rs = find(e.up("request", long), "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" || e.count(`select count(*) from jit_attempts where attempt_id = $1 and request_id is not null`, longAtt) != 1 {
		t.Fatalf("native request with a long command line: %v", rs)
	}
	var storedArgs string
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(evidence->'arguments'->>'exact', '') from jit_requests where id = $1`,
		int64(rs["request_id"].(float64))).Scan(&storedArgs))
	if storedArgs != longArgs {
		t.Fatalf("the long command line was stored changed: %d bytes", len(storedArgs))
	}
	over := strings.Repeat("x", nativeCommandLineMax+1)
	tooLong := e.nativeRequest("N5M", newUUID(), newUUID(), "displayed", "program", true)
	tooLong["evidence"] = evidenceFor(strings.Repeat("d", 64), over)
	rs = find(e.up("request", tooLong), "request_state")
	if rs == nil || rs["state"] != "canceled" || rs["reason_code"] != "bad_request" {
		t.Fatalf("native request over Windows' command line limit: %v", rs)
	}
	// A displayed prompt waits for a technician; an unidentified one may be approved only with the acknowledgment, and
	// only while the setting lets technicians.
	n6, _ := e.nativeOwn("N6", "displayed") // a digest of its own: N2's approval is for the same kind of prompt
	rs = find(e.up("request", n6), "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" {
		t.Fatalf("displayed native request: %v", rs)
	}
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_settings(client_id, body) values($1, '{"native_unidentified": "technician"}')
		on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, e.clientID)
	e.must(err)
	rs = find(e.up("request", e.nativeRequest("N7", newUUID(), newUUID(), "unidentified", "unknown", true)), "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" {
		t.Fatalf("unidentified native request with the setting on: %v", rs)
	}
	id7 := int64(rs["request_id"].(float64))
	if code, _ := e.decide(e.alice, id7, map[string]any{"action": "approve"}); code != 400 {
		t.Fatalf("approving an unidentified prompt without the acknowledgment: %d", code)
	}
	var notices string
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(eval_result->'notices', '[]')::text from jit_requests where id = $1`, id7).Scan(&notices))
	if !strings.Contains(notices, "Any other Windows prompt on this device that Admin Access cannot read either") {
		t.Fatalf("an unidentified prompt's notices do not say how far the approval reaches: %s", notices)
	}
	// Every unidentified prompt names what is unknown, in the one acknowledgment (delegation item 107).
	if !strings.Contains(notices, nativeUnknowns) {
		t.Fatalf("an unidentified prompt's notices do not say what is unknown: %s", notices)
	}
	if code, out := e.decide(e.alice, id7, map[string]any{"action": "approve", "acknowledge_unidentified": true}); code != 200 ||
		out["grant_state"] != "none" {
		t.Fatalf("approving an unidentified prompt with the acknowledgment: %d %v", code, out)
	}
	var note string
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(d.internal_note, '') from jit_decisions d join jit_requests r on r.decision_id = d.id where r.id = $1`,
		id7).Scan(&note))
	if !strings.Contains(note, unidentifiedReuse) || !strings.Contains(note, nativeUnknowns) {
		t.Fatalf("the approval does not record that the approver acknowledged its reach and what is unknown: %q", note)
	}
	n8, _ := e.nativeOwn("N8", "displayed")
	if code, _ := e.decide(e.alice, int64(find(e.up("request", n8), "request_state")["request_id"].(float64)),
		map[string]any{"action": "approve", "continuation": "sometimes"}); code != 400 {
		t.Fatalf("an unknown continuation: %d", code)
	}
}

// TestIntegrationLifecycleNativeRuling: the gate review's rerun ruling on the server (docs/jit-admin.md delegation
// items 65 to 68 and 75): identified and a missing class_reason are invalid on the native route, native_displayed:
// deny lets only location_from_requester through, the two new acknowledgments, and a native_mismatch spending the
// decision, raising the alert with what ran, and holding the device's native route until a technician with
// jit.security clears it.
func TestIntegrationLifecycleNativeRuling(t *testing.T) {
	e := newLifeEnv(t, nil)
	now := func() string { return time.Now().UTC().Format(time.RFC3339) }
	settings := func(body string) {
		t.Helper()
		_, err := e.a.DB.Exec(e.ctx, `insert into jit_settings(client_id, body) values($1, $2::text::jsonb)
			on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, e.clientID, body)
		e.must(err)
	}
	open := func(local string, req map[string]any) int64 {
		t.Helper()
		rs := find(e.up("request", req), "request_state")
		if rs == nil || rs["state"] != "awaiting_approval" {
			t.Fatalf("native request %s: %v", local, rs)
		}
		return int64(rs["request_id"].(float64))
	}
	refused := func(local string, req map[string]any) {
		t.Helper()
		rs := find(e.up("request", req), "request_state")
		if rs == nil || rs["state"] != "canceled" || rs["reason_code"] != "bad_request" ||
			e.count(`select count(*) from jit_requests where device_id = $1 and local_id = $2`, e.deviceID, local) != 0 {
			t.Fatalf("native request %s: %v", local, rs)
		}
	}
	// checked is a prompt whose file the broker opened and found passing every check (location_from_requester).
	checked := func(local string, edit func(ev map[string]any)) (map[string]any, func(int64) map[string]any) {
		req, att := e.nativeOwn(local, "displayed")
		h := sha256.Sum256([]byte(t.Name() + "/file/" + local))
		ev := evidenceFor(hex.EncodeToString(h[:]), "")
		ev["path_final"] = `C:\Program Files\Contoso\setup.exe`
		ev["location"] = map[string]any{"protected": true, "staged": false, "reasons": []string{}, "owner_allowance": false}
		if edit != nil {
			edit(ev)
		}
		req["evidence"] = ev
		req["native"].(map[string]any)["class_reason"] = "location_from_requester"
		return req, att
	}

	// 1. identified and a missing class_reason are invalid: refused at arrival, nothing recorded.
	req, _ := e.nativeOwn("V1", "identified")
	refused("V1", req)
	req, _ = e.nativeOwn("V2", "displayed")
	req["native"].(map[string]any)["class_reason"] = nil
	refused("V2", req)
	attID := newUUID()
	e.up("native_attempt", map[string]any{"attempt_id": attID, "prompt_id": newUUID(), "local_id": nil, "requester": e.pat, "host": e.host(true),
		"state": "verified", "evidence_class": "identified", "observation": req["native"].(map[string]any)["observation"], "preview": "checking",
		"reason_code": nil, "at": now()})
	if e.count(`select count(*) from jit_attempts where attempt_id = $1`, attID) != 0 || e.events("native.attempt_malformed") != 1 {
		t.Fatalf("a native_attempt that says identified was recorded")
	}

	// 2. native_displayed: deny refuses a displayed prompt unless the file its location line names passed every check.
	settings(`{"native_displayed": "deny", "request_rate_per_hour": 50}`)
	req, _ = e.nativeOwn("V3", "displayed")
	if rs := find(e.up("request", req), "request_state"); rs == nil || rs["state"] != "denied" || rs["reason_code"] != "program_unexamined" {
		t.Fatalf("a displayed prompt under native_displayed deny: %v", rs)
	}
	req, _ = checked("V4", nil)
	id4 := open("V4", req)
	if code, out := e.decide(e.alice, id4, map[string]any{"action": "approve"}); code != 200 {
		t.Fatalf("approving location_from_requester under native_displayed deny: %d %v", code, out)
	}
	// A publisher marker that was not read never gives publisher_inconsistent on its own (C2, delegation item 88): a
	// signed program keeps location_from_requester, so deny still lets it through. Its approval needs the
	// no-verified-publisher acknowledgment, with the not-read sentence.
	req, _ = checked("V4n", nil)
	req["native"].(map[string]any)["observation"].(map[string]any)["publisher_verified"] = nil
	id4n := open("V4n", req)
	if n := e.count(`select count(*) from jit_requests where id = $1 and native->>'class_reason' = 'location_from_requester'`, id4n); n != 1 {
		t.Fatalf("a signed program whose publisher marker was not read lost location_from_requester")
	}
	if code, out := e.decide(e.alice, id4n, map[string]any{"action": "approve"}); code != 400 ||
		!strings.Contains(fmt.Sprint(out["error"]), "Admin Access could not read whether Windows showed a verified publisher") {
		t.Fatalf("approving a prompt whose publisher marker was not read without its acknowledgment: %d %v", code, out)
	}
	if code, out := e.decide(e.alice, id4n, map[string]any{"action": "approve", "acknowledge_no_verified_publisher": true}); code != 200 {
		t.Fatalf("approving a prompt whose publisher marker was not read: %d %v", code, out)
	}
	if n := e.count(`select count(*) from jit_decisions d join jit_requests r on r.decision_id = d.id where r.id = $1
		and d.internal_note like '%Admin Access could not read whether Windows showed a verified publisher%'`, id4n); n != 1 {
		t.Fatalf("the not-read acknowledgment is not in the decision's internal note")
	}
	// The same claim when the broker could not judge the signature is publisher_inconsistent, so deny refuses it.
	req, _ = checked("V4e", func(ev map[string]any) { ev["signature"].(map[string]any)["state"] = "error" })
	req["native"].(map[string]any)["observation"].(map[string]any)["publisher_verified"] = nil
	if rs := find(e.up("request", req), "request_state"); rs == nil || rs["state"] != "denied" || rs["reason_code"] != "program_unexamined" {
		t.Fatalf("location_from_requester with an unread marker and a signature in error under native_displayed deny: %v", rs)
	}
	// The same claim for a file the user can write keeps the failing step's reason, so deny refuses it.
	req, _ = checked("V5", func(ev map[string]any) { ev["location"].(map[string]any)["owner_allowance"] = true })
	if rs := find(e.up("request", req), "request_state"); rs == nil || rs["state"] != "denied" || rs["reason_code"] != "program_unexamined" {
		t.Fatalf("location_from_requester with the owner allowance under native_displayed deny: %v", rs)
	}
	if n := e.count(`select count(*) from jit_requests where device_id = $1 and local_id = 'V5' and native->>'class_reason' = 'location_user_writable'
		and trace::text like '%evaluated as location_user_writable%'`, e.deviceID); n != 1 {
		t.Fatalf("the corrected class reason was not stored with its trace step")
	}
	settings(`{"request_rate_per_hour": 50}`)

	// 3. The acknowledgments: no verified publisher, and publisher_inconsistent. Each is refused with 400 when missing,
	// and kept in the decision's internal note and the audit line.
	req, _ = e.nativeOwn("V6", "displayed")
	req["native"].(map[string]any)["observation"].(map[string]any)["publisher_verified"] = false
	id6 := open("V6", req)
	for _, body := range []map[string]any{{"action": "approve"}, {"action": "approve", "acknowledge_unidentified": true},
		{"action": "approve", "acknowledge_publisher_inconsistent": true}} {
		if code, out := e.decide(e.alice, id6, body); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "acknowledge_no_verified_publisher") {
			t.Fatalf("approving without acknowledge_no_verified_publisher (%v): %d %v", body, code, out)
		}
	}
	if code, out := e.decide(e.alice, id6, map[string]any{"action": "approve", "acknowledge_no_verified_publisher": true}); code != 200 {
		t.Fatalf("approving with acknowledge_no_verified_publisher: %d %v", code, out)
	}
	if n := e.count(`select count(*) from jit_decisions d join jit_requests r on r.decision_id = d.id where r.id = $1
		and d.internal_note like '%Windows shows no verified publisher, so the name is only a file name.%'`, id6); n != 1 {
		t.Fatalf("the acknowledgment is not in the decision's internal note")
	}
	if n := e.count(`select count(*) from audit_log where action = 'jit.decide.approve' and entity_type = 'jit_request' and entity_id = $1
		and summary like '%Nothing on this prompt proves which file Windows will start.%'`, fmt.Sprint(id6)); n != 1 {
		t.Fatalf("the acknowledgment is not in the audit line")
	}
	if n := e.count(`select count(*) from jit_events where request_id = $1 and kind = 'decision.recorded'
		and body::jsonb->'data'->'acknowledgments' ? 'acknowledge_no_verified_publisher'`, id6); n != 1 {
		t.Fatalf("the acknowledgment is not in the decision event")
	}
	req, _ = e.nativeOwn("V7", "displayed")
	req["native"].(map[string]any)["class_reason"] = "publisher_inconsistent"
	id7 := open("V7", req)
	if code, out := e.decide(e.alice, id7, map[string]any{"action": "approve"}); code != 400 ||
		!strings.Contains(fmt.Sprint(out["error"]), "acknowledge_publisher_inconsistent") {
		t.Fatalf("approving publisher_inconsistent without its acknowledgment: %d %v", code, out)
	}
	if code, out := e.decide(e.alice, id7, map[string]any{"action": "approve", "acknowledge_publisher_inconsistent": true}); code != 200 {
		t.Fatalf("approving publisher_inconsistent with its acknowledgment: %d %v", code, out)
	}
	// A prompt that does not need V6's acknowledgment does not attach to its approval, and one that does attaches.
	req, _ = e.nativeOwn("V6", "displayed")
	req["local_id"] = "V6b"
	if rs := find(e.up("request", req), "request_state"); rs == nil || rs["request_id"] == float64(id6) || rs["state"] != "awaiting_approval" {
		t.Fatalf("a prompt with a verified publisher attached to an approval given for one without: %v", rs)
	}
	req, _ = e.nativeOwn("V6", "displayed")
	req["local_id"] = "V6c"
	req["native"].(map[string]any)["observation"].(map[string]any)["publisher_verified"] = false
	if rs := find(e.up("request", req), "request_state"); rs == nil || rs["request_id"] != float64(id6) {
		t.Fatalf("the same prompt again did not attach to its approval: %v", rs)
	}
	// A prompt whose marker was not read was acknowledged with another sentence: it never rides on V6's approval (the
	// join key, computed in Go and in SQL, keeps null apart from false), and the next one like it rides on its own.
	req, _ = e.nativeOwn("V6", "displayed")
	req["local_id"] = "V6d"
	req["native"].(map[string]any)["observation"].(map[string]any)["publisher_verified"] = nil
	rsd := find(e.up("request", req), "request_state")
	if rsd == nil || rsd["request_id"] == float64(id6) || rsd["state"] != "awaiting_approval" {
		t.Fatalf("a prompt whose publisher marker was not read attached to an approval given for no verified publisher: %v", rsd)
	}
	req, _ = e.nativeOwn("V6", "displayed")
	req["local_id"] = "V6e"
	req["native"].(map[string]any)["observation"].(map[string]any)["publisher_verified"] = nil
	if rs := find(e.up("request", req), "request_state"); rs == nil || rs["request_id"] != rsd["request_id"] {
		t.Fatalf("the same unread-marker prompt again did not join its request: %v (want %v)", rs, rsd["request_id"])
	}

	// 4. A mismatch. Before it: M1 approved with a grant issued (its decision reserved), M2 approved with a grant
	// issued and unused, M3 waiting, M4 approved without an attempt yet.
	req, att1 := checked("M1", nil)
	id1 := open("M1", req)
	e.approve(id1)
	g1 := e.grant(e.up("attempt", att1(id1)))
	req, att2 := e.nativeOwn("M2", "displayed")
	id2 := open("M2", req)
	e.approve(id2)
	g2 := e.grant(e.up("attempt", att2(id2)))
	req, _ = e.nativeOwn("M3", "displayed")
	id3 := open("M3", req)
	req, att4 := e.nativeOwn("M4", "displayed")
	id4m := open("M4", req)
	e.approve(id4m)
	// M0: a native lease already running on the device (approved, released, its work running), for the renewal hold.
	req, att0 := e.nativeOwn("M0", "displayed")
	id0 := open("M0", req)
	e.approve(id0)
	a0 := att0(id0)
	g0 := e.grant(e.up("attempt", a0))
	if g0 == nil {
		t.Fatal("no grant for M0")
	}
	e.up("grant_state", grantStateBody(g0, "consumed", ""))
	started := map[string]any{"state": "started", "prepared_at": now(), "released_at": now(), "authenticated_at": now(), "started_at": now(),
		"credential_closed_at": now(), "reason_code": nil}
	lid0 := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid0, "grant_id": g0["grant_id"], "local_id": "M0", "attempt_id": a0["attempt_id"],
		"kind": "native", "route": "native_uac", "exchange": started,
		"workload": map[string]any{"state": "running", "first_process": map[string]any{"pid": 5100, "image": `C:\Program Files\Contoso\tool.exe`,
			"created_at": now(), "matches": true}, "ended_at": nil, "untracked": []any{}}}))
	var lease0 int64
	e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid0).Scan(&lease0))
	renew0 := func() (int, map[string]any) {
		return call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(lease0)}, map[string]any{"minutes": 20})
	}
	if g1 == nil || g2 == nil {
		t.Fatalf("grants before the mismatch: %v %v", g1, g2)
	}
	if st, _ := e.decisionOf(id1); st != "reserved" {
		t.Fatalf("M1's decision before the mismatch: %s", st)
	}
	lid := newUUID()
	ran := `C:\Users\pat\AppData\Local\Temp\payload.exe`
	ranSum := strings.Repeat("AB", 32)
	mismatch := leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g1["grant_id"], "local_id": "M1", "attempt_id": att1(id1)["attempt_id"],
		"kind": "native", "route": "native_uac", "exchange": map[string]any{"state": "started", "prepared_at": now(), "released_at": now(),
			"authenticated_at": now(), "started_at": now(), "credential_closed_at": now(), "reason_code": nil},
		"workload": map[string]any{"state": "terminated", "reason_code": "native_mismatch", "first_process": map[string]any{"pid": 5200,
			"image": ran, "created_at": now(), "matches": false, "sha256": ranSum}, "ended_at": now(), "untracked": []any{}}})
	fs := e.up("lease", mismatch)
	// The decision is spent, so no later prompt can use that approval.
	if st, reason := e.decisionOf(id1); st != "spent" || reason != "native_mismatch" {
		t.Fatalf("M1's decision after the mismatch: %s %s", st, reason)
	}
	// A program ran from M1's grant: it is consumed, not left issued under a spent approval.
	if e.count(`select count(*) from jit_grants where id = $1::uuid and state = 'consumed'`, g1["grant_id"]) != 1 {
		t.Fatal("M1's grant is not consumed after the mismatch")
	}
	// The critical alert says what the design says and carries the path and SHA-256 of what ran.
	al := e.alert("jit:native-mismatch:" + lid)
	if al == nil || al.Severity != "critical" || al.Message != nativeMismatchMessage || e.events("native.mismatch") != 1 {
		t.Fatalf("native mismatch alert: %+v, %d events", al, e.events("native.mismatch"))
	}
	if d, _ := al.Data.(map[string]any); d == nil || d["path"] != ran || d["sha256"] != strings.ToLower(ranSum) || d["lease_id"] != lid {
		t.Fatalf("native mismatch alert data: %v", al.Data)
	}
	var stored string
	e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(workload->>'reason_code', '') || ' ' || coalesce(workload->'first_process'->>'sha256', '')
		from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid).Scan(&stored))
	if stored != "native_mismatch "+strings.ToLower(ranSum) {
		t.Fatalf("the lease's workload: %q", stored)
	}
	// The hold: M2's unused grant is taken back, and the device's native route is held.
	revoked := false
	for _, f := range framesFor(fs, "revoke") {
		revoked = revoked || f["id"] == g2["grant_id"]
	}
	if !revoked || e.count(`select count(*) from jit_grants where id = $1::uuid and state = 'invalidated'`, g2["grant_id"]) != 1 {
		t.Fatalf("M2's unused grant was not taken back: %v", kinds(fs))
	}
	if e.events("native.hold_set") != 1 {
		t.Fatalf("no native.hold_set event")
	}
	// Review V1: the approvals given before the mismatch (M2 with its grant, M4 without an attempt) are revoked with
	// the hold, so they cannot be redeemed after a clear either; the waiting request M3 stays waiting.
	for _, id := range []int64{id2, id4m} {
		if st, reason := e.decisionOf(id); st != "revoked" || reason != "native_route_held" {
			t.Fatalf("request %d's approval after the hold: %s %s", id, st, reason)
		}
		if st, reason := e.requestState(id); st != "canceled" || reason != "native_route_held" {
			t.Fatalf("request %d after the hold: %s %s", id, st, reason)
		}
	}
	if st, _ := e.requestState(id3); st != "awaiting_approval" {
		t.Fatalf("the waiting request after the hold: %s", st)
	}
	// Review VN1: a running native lease is not renewed while the route is held.
	if code, out := renew0(); code != 409 || out["code"] != "native_route_held" {
		t.Fatalf("renewing a native lease while held: %d %v", code, out)
	}
	_, dev := call(t, e.m.getDevice, e.alice, "GET", map[string]string{"id": fmt.Sprint(e.deviceID)}, nil)
	hold, _ := dev["native_hold"].(map[string]any)
	if hold == nil || hold["reason"] != "native_mismatch" || hold["lease_id"] != lid || hold["image"] != ran || hold["sha256"] != strings.ToLower(ranSum) ||
		hold["request_id"] != float64(id1) || hold["since"] == nil {
		t.Fatalf("native_hold: %v", dev["native_hold"])
	}
	// While held: a waiting request cannot be approved, an approval given before cannot be redeemed, and a new prompt
	// is denied (and recorded).
	if code, out := e.decide(e.alice, id3, map[string]any{"action": "approve"}); code != 409 || out["code"] != "native_route_held" {
		t.Fatalf("approving while held: %d %v", code, out)
	}
	a4 := att4(id4m)
	fs = e.up("attempt", a4)
	if st := attemptStateOf(fs, a4["attempt_id"]); e.grant(fs) != nil || st == nil || st["reason_code"] != "native_route_held" {
		t.Fatalf("an attempt for an approval given before the hold: %v %v", kinds(fs), st)
	}
	req, _ = e.nativeOwn("M5", "displayed")
	if rs := find(e.up("request", req), "request_state"); rs == nil || rs["state"] != "denied" || rs["reason_code"] != "native_route_held" ||
		rs["request_id"] == nil {
		t.Fatalf("a native request while held: %v", rs)
	}
	// Other routes are not held.
	h := sha256.Sum256([]byte(t.Name() + "/managed"))
	if rs := find(e.up("request", e.appRequest("M6", hex.EncodeToString(h[:]))), "request_state"); rs == nil || rs["reason_code"] == "native_route_held" {
		t.Fatalf("a managed launch while the native route is held: %v", rs)
	}

	// 5. Clearing: jit.security only, a note required, audited, recorded, and 409 when no hold is set.
	clear := func(u *auth.User, body map[string]any) (int, map[string]any) {
		return call(t, e.m.clearNativeHold, u, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)}, body)
	}
	carol := *e.alice
	carol.Perms = map[string]bool{"jit.view": true, "jit.approve": true}
	carol.Role = "technician"
	if code, _ := clear(&carol, map[string]any{"note": "checked"}); code != 403 {
		t.Fatalf("clearing without admin access security: %d", code)
	}
	if code, _ := clear(e.alice, map[string]any{"note": "   "}); code != 400 {
		t.Fatalf("clearing without a note: %d", code)
	}
	code, out := clear(e.alice, map[string]any{"note": "Reimaged the device; payload.exe removed."})
	if code != 200 || out["native_hold"] != nil {
		t.Fatalf("clearing the hold: %d %v", code, out)
	}
	if n := e.count(`select count(*) from audit_log where action = 'jit.native_hold_clear' and entity_id = $1 and summary like '%payload.exe removed%'`,
		fmt.Sprint(e.deviceID)); n != 1 || e.events("native.hold_cleared") != 1 {
		t.Fatalf("clearing: %d audit lines, %d events", n, e.events("native.hold_cleared"))
	}
	if code, out := clear(e.alice, map[string]any{"note": "again"}); code != 409 {
		t.Fatalf("clearing with no hold set: %d %v", code, out)
	}
	// After the clear (review V1, VN1): M4's approval, given before the mismatch, gets no grant for a fresh attempt; the
	// waiting request M3 can be approved; the running native lease can be renewed again.
	a4b := maps.Clone(a4)
	a4b["attempt_id"] = newUUID()
	if fs := e.up("attempt", a4b); e.grant(fs) != nil {
		t.Fatalf("an approval given before the mismatch was redeemed after the clear: %v %v", kinds(fs), attemptStateOf(fs, a4b["attempt_id"]))
	}
	if code, out := e.decide(e.alice, id3, map[string]any{"action": "approve"}); code != 200 {
		t.Fatalf("approving the waiting request after the clear: %d %v", code, out)
	}
	if code, out := renew0(); code != 200 || out["grant_state"] != "issued" {
		t.Fatalf("renewing the native lease after the clear: %d %v", code, out)
	}
	// The same lease reported again does not hold the route again, and native requests are taken again.
	e.up("lease", mismatch)
	if n := e.count(`select count(*) from jit_native_holds where device_id = $1`, e.deviceID); n != 1 || e.events("native.mismatch") != 1 {
		t.Fatalf("the mismatch reported again: %d holds, %d events", n, e.events("native.mismatch"))
	}
	req, _ = e.nativeOwn("M7", "displayed")
	open("M7", req)

	// 6. Review V3 and V2, in the usual order: the broker's grant_state consumed spent M8's approval at release, with no
	// reason, before the first process ran. The server then stored the mismatch report but did not act on it (an
	// interrupted pass). Sent again, the report records native_mismatch on the spent decision, raises the alert,
	// records the event, and holds the route again (a new lease); a third copy, with the alert on record, raises nothing.
	req, att8 := e.nativeOwn("M8", "displayed")
	id8 := open("M8", req)
	e.approve(id8)
	a8 := att8(id8)
	g8 := e.grant(e.up("attempt", a8))
	if g8 == nil {
		t.Fatal("no grant for M8")
	}
	e.up("grant_state", grantStateBody(g8, "consumed", ""))
	if st, reason := e.decisionOf(id8); st != "spent" || reason != "" {
		t.Fatalf("M8's decision after consumed: %s %s", st, reason)
	}
	lid8 := newUUID()
	key8 := "jit:native-mismatch:" + lid8
	body8 := func(matches bool) map[string]any {
		w := map[string]any{"state": "running", "first_process": map[string]any{"pid": 5300, "image": ran, "created_at": now(), "matches": matches,
			"sha256": ranSum}, "ended_at": nil, "untracked": []any{}}
		if !matches {
			w["state"], w["reason_code"], w["ended_at"] = "terminated", "native_mismatch", now()
		}
		return leaseBodyV2(map[string]any{"lease_id": lid8, "grant_id": g8["grant_id"], "local_id": "M8", "attempt_id": a8["attempt_id"],
			"kind": "native", "route": "native_uac", "exchange": started, "workload": w})
	}
	e.up("lease", body8(true))
	_, err := e.a.DB.Exec(e.ctx, `update jit_leases set workload = jsonb_set(jsonb_set(workload, '{first_process,matches}', 'false'), '{reason_code}',
		'"native_mismatch"') where device_id = $1 and lease_uid = $2`, e.deviceID, lid8)
	e.must(err)
	e.up("lease", body8(false))
	if st, reason := e.decisionOf(id8); st != "spent" || reason != "native_mismatch" {
		t.Fatalf("M8's decision after the mismatch: %s %s", st, reason)
	}
	if n := e.count(`select count(*) from jit_events where device_id = $1 and kind = 'decision.spent' and request_id = $2
		and body::jsonb->'data'->>'reason_code' = 'native_mismatch' and body::jsonb->'data'->>'reason_recorded_after_spend' = 'true'`, e.deviceID, id8); n != 1 {
		t.Fatalf("decision.spent events recording native_mismatch after the spend: %d", n)
	}
	mismatches8 := func() int {
		return e.count(`select count(*) from jit_events where device_id = $1 and lease_uid = $2 and kind = 'native.mismatch'`, e.deviceID, lid8)
	}
	if e.alert(key8) == nil || mismatches8() != 1 || e.events("native.hold_set") != 2 {
		t.Fatalf("an interrupted first pass: alert %v, %d events, %d holds set", e.alert(key8), mismatches8(), e.events("native.hold_set"))
	}
	// M3, approved after the first clear, is revoked by the second hold (V1).
	if st, reason := e.decisionOf(id3); st != "revoked" || reason != "native_route_held" {
		t.Fatalf("M3's approval after the second hold: %s %s", st, reason)
	}
	// Once per lease: the alert on record (here resolved, as the alert store keeps it) is not raised again.
	_, err = e.a.DB.Exec(e.ctx, `insert into alerts(device_id, client_id, condition_key, kind, severity, title, status, resolved_at)
		values($1, $2, $3, 'jit', 'critical', 'Admin access ran a different program', 'resolved', now())`, e.deviceID, e.clientID, key8)
	e.must(err)
	before := e.raisedCount(key8)
	e.up("lease", body8(false))
	if e.raisedCount(key8) != before || mismatches8() != 1 {
		t.Fatalf("the mismatch reported again with the alert on record: %d raised (was %d), %d events", e.raisedCount(key8), before, mismatches8())
	}
}

// TestIntegrationLifecycleAlertPools: review V2. The minor alerts a device causes cannot crowd out its security
// alerts: the security prefixes and every critical endpoint alert count only against their own bound.
func TestIntegrationLifecycleAlertPools(t *testing.T) {
	e := newLifeEnv(t, nil)
	seed := func(prefix, severity string, n int) {
		for i := range n {
			_, err := e.a.DB.Exec(e.ctx, `insert into alerts(device_id, client_id, condition_key, kind, severity, title) values($1, $2, $3, 'jit', $4, 'seeded')`,
				e.deviceID, e.clientID, fmt.Sprintf("%s%d", prefix, i), severity)
			e.must(err)
		}
	}
	raise := func(key, severity string) {
		e.m.raiseAlert(e.ctx, Alert{DeviceID: e.deviceID, Key: key, Kind: "jit", Severity: severity, Title: "test"})
	}
	// The general pool is full of minor disposal alerts.
	seed("jit:disposal:seed-", "minor", maxOpenAlerts)
	raise("jit:disposal:new", "minor")
	raise("jit:lease:major", "major")
	if e.raisedCount("jit:disposal:new") != 0 || e.raisedCount("jit:lease:major") != 0 || e.raisedCount("jit:too_many_alerts") == 0 {
		t.Fatalf("the general pool over its cap: %d, %d, %d", e.raisedCount("jit:disposal:new"), e.raisedCount("jit:lease:major"),
			e.raisedCount("jit:too_many_alerts"))
	}
	// Security alerts, and critical ones, still open.
	for key, sev := range map[string]string{"jit:native-mismatch:a": "critical", "jit:native-ungranted:a": "critical",
		"jit:lease-unaccounted:a": "major", "jit:lease:critical": "critical"} {
		raise(key, sev)
		if e.raisedCount(key) != 1 {
			t.Errorf("%s (%s) was not raised over a full general pool", key, sev)
		}
	}
	// The security pool has its own bound.
	seed("jit:native-ungranted:seed-", "critical", maxOpenSecurityAlerts)
	raise("jit:native-mismatch:b", "critical")
	if e.raisedCount("jit:native-mismatch:b") != 0 || e.raisedCount("jit:too_many_security_alerts") != 1 {
		t.Fatalf("the security pool over its bound: %d, %d", e.raisedCount("jit:native-mismatch:b"), e.raisedCount("jit:too_many_security_alerts"))
	}
	if al := e.alert("jit:too_many_security_alerts"); al == nil || al.Severity != "critical" || !al.Notify {
		t.Fatalf("too many security alerts: %+v", al)
	}
}

// TestIntegrationLifecycleNativeUnseen: the floor for native_first_process_unseen (the coordinator's decision on the
// Fable verification of WS3). Each warning on a program prompt raises the major alert jit:native-unseen:<device>; a
// second within 7 days holds the device's native route (first_process_unseen_repeated) with a critical alert, and one
// older than 7 days does not count. A warning on another kind of prompt stays an event, and a resent warning is not
// counted twice. The hold is cleared as a mismatch hold is.
func TestIntegrationLifecycleNativeUnseen(t *testing.T) {
	e := newLifeEnv(t, nil)
	now := func() string { return time.Now().UTC().Format(time.RFC3339) }
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_settings(client_id, body) values($1, '{"request_rate_per_hour": 50}'::jsonb)
		on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, e.clientID)
	e.must(err)
	open := func(local string) (int64, func() map[string]any) {
		t.Helper()
		req, att := e.nativeOwn(local, "displayed")
		rs := find(e.up("request", req), "request_state")
		if rs == nil || rs["state"] != "awaiting_approval" {
			t.Fatalf("native request %s: %v", local, rs)
		}
		id := int64(rs["request_id"].(float64))
		return id, func() map[string]any { return att(id) }
	}
	// lease runs a native program prompt to a running lease whose first process the broker did not see.
	lease := func(local string) (string, string) {
		t.Helper()
		id, att := open(local)
		e.approve(id)
		a := att()
		g := e.grant(e.up("attempt", a))
		if g == nil {
			t.Fatalf("no grant for %s", local)
		}
		e.up("grant_state", grantStateBody(g, "consumed", ""))
		lid := newUUID()
		e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g["grant_id"], "local_id": local, "attempt_id": a["attempt_id"],
			"kind": "native", "route": "native_uac", "exchange": map[string]any{"state": "started", "prepared_at": now(), "released_at": now(),
				"authenticated_at": now(), "started_at": now(), "credential_closed_at": now(), "reason_code": nil},
			"workload": map[string]any{"state": "running", "first_process": nil, "ended_at": nil, "untracked": []any{}}}))
		return lid, a["attempt_id"].(string)
	}
	unseen := func(lid string) []map[string]any {
		return e.up("event", map[string]any{"category": "native_first_process_unseen", "severity": "warning",
			"message": "The account signed in, but its first process was not seen.", "data": map[string]any{"lease_id": lid}})
	}
	held := func() string {
		var reason string
		e.must(e.a.DB.QueryRow(e.ctx, `select coalesce((select reason from jit_native_holds where device_id = $1 and cleared_at is null), '')`,
			e.deviceID).Scan(&reason))
		return reason
	}
	counted := func() int { return e.count(`select count(*) from jit_native_unseen where device_id = $1`, e.deviceID) }
	data := func(al *Alert, k string) any {
		d, _ := al.Data.(map[string]any)
		return d[k]
	}
	key, holdKey := nativeUnseenAlert(e.deviceID), nativeUnseenHoldAlert(e.deviceID)

	// 1. Another kind of prompt (an installer package): the warning stays an event.
	lid0, att0 := lease("U0")
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set native = jsonb_set(native, '{observation,kind}', '"installer_package"')
		where device_id = $1 and local_id = 'U0'`, e.deviceID)
	e.must(err)
	_, err = e.a.DB.Exec(e.ctx, `update jit_attempts set observation = jsonb_set(observation, '{kind}', '"installer_package"')
		where device_id = $1 and attempt_id = $2 and observation is not null`, e.deviceID, att0)
	e.must(err)
	unseen(lid0)
	if e.events("native.first_process_unseen") != 1 || e.raisedCount(key) != 0 || counted() != 0 {
		t.Fatalf("a warning on an installer package: events %d, alerts %d, counted %d", e.events("native.first_process_unseen"),
			e.raisedCount(key), counted())
	}

	// 2. One warning on a program prompt: the major alert and no hold. Sent again, it is not counted twice.
	lid1, _ := lease("U1")
	unseen(lid1)
	if al := e.alert(key); al == nil || al.Severity != "major" || !al.Notify || data(al, "lease_id") != lid1 || al.Message != nativeUnseenMessage {
		t.Fatalf("the unseen alert: %+v", al)
	}
	unseen(lid1)
	if held() != "" || counted() != 1 || e.raisedCount(holdKey) != 0 {
		t.Fatalf("one warning, sent twice: held %q, counted %d, hold alerts %d", held(), counted(), e.raisedCount(holdKey))
	}

	// 3. One older than 7 days does not count: the next warning raises the alert and holds nothing.
	_, err = e.a.DB.Exec(e.ctx, `update jit_native_unseen set seen_at = now() - interval '8 days' where device_id = $1 and lease_uid = $2`,
		e.deviceID, lid1)
	e.must(err)
	lid2, _ := lease("U2")
	unseen(lid2)
	if al := e.alert(key); al == nil || data(al, "lease_id") != lid2 || held() != "" || e.raisedCount(holdKey) != 0 {
		t.Fatalf("a warning 8 days after the last: alert %+v, held %q", al, held())
	}

	// 4. A second within 7 days holds the native route, with a critical alert. An approval given before it is revoked,
	// a waiting request stays, and a new prompt is refused.
	w1, att1 := open("W1")
	e.approve(w1)
	w2, _ := open("W2")
	// W4: approved, and its attempt answered with a grant the broker has not used yet.
	w4, att4 := open("W4")
	e.approve(w4)
	a4 := att4()
	g4 := e.grant(e.up("attempt", a4))
	if g4 == nil {
		t.Fatalf("no grant for W4")
	}
	lid3, _ := lease("U3")
	before := e.events("native.hold_set")
	fs := unseen(lid3)
	if held() != holdReasonUnseen {
		t.Fatalf("a second warning within 7 days: held %q", held())
	}
	// The device is told (WS5b, after C17): W4's unused grant is revoked; each approval given before the hold is sent
	// as a decision revoked with native_route_held, and W4's open attempt ends canceled with that reason, which the
	// broker passes through to the user.
	revoked := false
	for _, f := range framesFor(fs, "revoke") {
		revoked = revoked || (f["scope"] == "grant" && f["id"] == g4["grant_id"])
	}
	decisionSent := func(requestID int64) bool {
		var decisionID int64
		e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_decisions where request_id = $1 order by id desc limit 1`, requestID).Scan(&decisionID))
		for _, f := range framesFor(fs, "decision") {
			if f["decision_id"] == float64(decisionID) && f["state"] == "revoked" && f["reason_code"] == "native_route_held" {
				return true
			}
		}
		return false
	}
	st4 := attemptStateOf(fs, a4["attempt_id"])
	if !revoked || !decisionSent(w1) || !decisionSent(w4) || st4 == nil || st4["state"] != "canceled" || st4["reason_code"] != "native_route_held" {
		t.Fatalf("what the device was told of the hold: revoke %v, W1 %v, W4 %v, W4's attempt %v (%v)", revoked, decisionSent(w1),
			decisionSent(w4), st4, kinds(fs))
	}
	if st, reason := e.requestState(w4); st != "canceled" || reason != "native_route_held" ||
		e.count(`select count(*) from jit_grants where id = $1::uuid and state = 'invalidated'`, g4["grant_id"]) != 1 {
		t.Fatalf("W4 after the hold: %s %s", st, reason)
	}
	if al := e.alert(holdKey); al == nil || al.Severity != "critical" || !al.Notify || data(al, "unseen_within_7_days") != 2 ||
		al.Message != nativeUnseenHoldMessage {
		t.Fatalf("the hold alert: %+v", al)
	}
	if al := e.alert(key); al == nil || data(al, "lease_id") != lid3 || data(al, "unseen_within_7_days") != nil {
		t.Fatalf("the unseen alert of the second warning: %+v", al)
	}
	if e.events("native.hold_set") != before+1 || e.count(`select count(*) from jit_events where device_id = $1 and kind = 'native.hold_set'
		and body::jsonb->'data'->>'reason_code' = 'first_process_unseen_repeated' and body::jsonb->'data'->>'lease_id' = $2`, e.deviceID, lid3) != 1 {
		t.Fatalf("native.hold_set for the unseen hold not recorded")
	}
	if st, reason := e.decisionOf(w1); st != "revoked" || reason != "native_route_held" {
		t.Fatalf("an approval given before the hold: %s %s", st, reason)
	}
	if st, _ := e.requestState(w2); st != "awaiting_approval" {
		t.Fatalf("a waiting request during the hold: %s", st)
	}
	if fs := e.up("attempt", att1()); e.grant(fs) != nil {
		t.Fatalf("an approval given before the hold was redeemed")
	}
	if code, out := e.decide(e.alice, w2, map[string]any{"action": "approve"}); code != 409 || out["code"] != "native_route_held" ||
		!strings.Contains(fmt.Sprint(out["error"]), "did not see which program ran as administrator") {
		t.Fatalf("approving during the unseen hold: %d %v", code, out)
	}
	req, _ := e.nativeOwn("W3", "displayed")
	if rs := find(e.up("request", req), "request_state"); rs == nil || rs["state"] != "denied" || rs["reason_code"] != "native_route_held" {
		t.Fatalf("a new prompt during the unseen hold: %v", rs)
	}
	_, dev := call(t, e.m.getDevice, e.alice, "GET", map[string]string{"id": fmt.Sprint(e.deviceID)}, nil)
	nh, _ := dev["native_hold"].(map[string]any)
	if nh == nil || nh["reason"] != holdReasonUnseen || nh["lease_id"] != lid3 || nh["image"] != nil {
		t.Fatalf("native_hold on the device: %v", dev["native_hold"])
	}

	// 5. Cleared with the same endpoint as a mismatch hold; the waiting request can then be approved.
	if code, out := call(t, e.m.clearNativeHold, e.alice, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
		map[string]any{"note": "Checked the device: no new accounts, services or tasks."}); code != 200 || out["native_hold"] != nil {
		t.Fatalf("clearing the unseen hold: %d %v", code, out)
	}
	if code, out := e.decide(e.alice, w2, map[string]any{"action": "approve"}); code != 200 {
		t.Fatalf("approving after the clear: %d %v", code, out)
	}
}

// TestIntegrationLifecycleRegisterRevokes: after every register the server sends again the revoke of each grant it
// took back that is still within its validity, so a broker that restarted before it journaled a revoke gets it back.
// A grant past its validity, and one still issued, get none.
func TestIntegrationLifecycleRegisterRevokes(t *testing.T) {
	e := newLifeEnv(t, nil)
	issue := func(local string) (int64, string) {
		t.Helper()
		h := sha256.Sum256([]byte(t.Name() + "/" + local))
		sum := hex.EncodeToString(h[:])
		id := e.waiting(local, sum)
		e.approve(id)
		g := e.grant(e.up("attempt", attemptBody(t, e.a, local, id, e.digest(sum), e.pat)))
		if g == nil {
			t.Fatalf("no grant for %s", local)
		}
		return id, g["grant_id"].(string)
	}
	idA, gA := issue("R1") // taken back, still valid: sent again
	idB, gB := issue("R2") // taken back, past its validity: not sent
	_, gC := issue("R3")   // still issued: not revoked
	e.m.revokeGrants(e.ctx, e.deviceID, idA, 0, "test")
	e.m.revokeGrants(e.ctx, e.deviceID, idB, 0, "test")
	_, err := e.a.DB.Exec(e.ctx, `update jit_grants set redeem_by = now() - interval '1 minute' where id = $1::uuid`, gB)
	e.must(err)
	if n := e.count(`select count(*) from jit_grants where device_id = $1 and state = 'invalidated'`, e.deviceID); n != 2 {
		t.Fatalf("grants taken back: %d", n)
	}
	e.sent.take()
	for i := 0; i < 2; i++ { // every register, not only the first after the revoke
		HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(sampleCaps(nil)))
		got := map[string]int{}
		for _, f := range e.sent.take() {
			if b, _ := f["body"].(map[string]any); f["kind"] == "revoke" && b["scope"] == "grant" {
				got[fmt.Sprint(b["id"])]++
			}
		}
		if got[gA] != 1 || got[gB] != 0 || got[gC] != 0 {
			t.Fatalf("register %d: revokes %v (want only %s)", i+1, got, gA)
		}
	}
}

// TestIntegrationLifecycleRegisterResends (C4): a broker registers at every start, and an approved one then gets
// what it may have missed while it was not linked, as on a reconnect: the revoke of a lease a technician ended
// meanwhile and of a grant taken back, a grant still waiting to be redeemed, and where its open approvals stand. Every
// register, not only the first after the change. What takes access away goes first, and the approvals last (review
// W1T3-N5): when the agent's queue overflows, what it drops grants.
func TestIntegrationLifecycleRegisterResends(t *testing.T) {
	e := newLifeEnv(t, nil)
	sumOf := func(local string) string {
		h := sha256.Sum256([]byte(t.Name() + "/" + local))
		return hex.EncodeToString(h[:])
	}
	// L1: approved, released, its lease running.
	id1 := e.waiting("L1", sumOf("L1"))
	e.approve(id1)
	att1 := attemptBody(t, e.a, "L1", id1, e.digest(sumOf("L1")), e.pat)
	g1 := e.grant(e.up("attempt", att1))
	if g1 == nil {
		t.Fatal("no grant for L1")
	}
	lid := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g1["grant_id"], "local_id": "L1", "attempt_id": att1["attempt_id"]}))
	// L2: approved, its grant issued and not yet redeemed. L3: approved, no attempt yet.
	id2 := e.waiting("L2", sumOf("L2"))
	e.approve(id2)
	g2 := e.grant(e.up("attempt", attemptBody(t, e.a, "L2", id2, e.digest(sumOf("L2")), e.pat)))
	if g2 == nil {
		t.Fatal("no grant for L2")
	}
	id3 := e.waiting("L3", sumOf("L3"))
	e.approve(id3)
	// L4: approved, its grant issued and then taken back while the broker is not linked.
	id4 := e.waiting("L4", sumOf("L4"))
	e.approve(id4)
	g4 := e.grant(e.up("attempt", attemptBody(t, e.a, "L4", id4, e.digest(sumOf("L4")), e.pat)))
	if g4 == nil {
		t.Fatal("no grant for L4")
	}
	e.m.revokeGrants(e.ctx, e.deviceID, id4, 0, "test")
	// The broker restarts and is not linked while a technician ends L1: the revoke reaches nobody.
	var leaseRow int64
	e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid).Scan(&leaseRow))
	if code, out := call(t, e.m.revokeLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(leaseRow)},
		map[string]any{"reason": "Done here.", "urgent": true}); code != 200 {
		t.Fatalf("revoke L1: %d %v", code, out)
	}
	e.sent.take()
	for i := 1; i <= 2; i++ {
		HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(sampleCaps(nil)))
		fs := e.sent.take()
		leaseRevokes := 0
		for _, r := range framesFor(fs, "revoke") {
			if r["scope"] == "lease" && r["id"] == lid && r["reason"] == "Done here." && r["urgent"] == true {
				leaseRevokes++
			}
		}
		grants := map[string]int{}
		for _, g := range framesFor(fs, "grant") {
			grants[fmt.Sprint(verifySigned(t, g, domainGrantV2, e.grantPub)["grant_id"])]++
		}
		decisions := map[float64]string{}
		for _, d := range framesFor(fs, "decision") {
			decisions[d["request_id"].(float64)] = fmt.Sprint(d["state"])
		}
		if leaseRevokes != 1 {
			t.Fatalf("register %d: the revoke made while the broker was not linked did not arrive: %v", i, framesFor(fs, "revoke"))
		}
		if grants[fmt.Sprint(g2["grant_id"])] != 1 || grants[fmt.Sprint(g1["grant_id"])] != 0 {
			t.Fatalf("register %d: grants sent %v (want only L2's %v)", i, grants, g2["grant_id"])
		}
		if decisions[float64(id2)] != "reserved" || decisions[float64(id3)] != "redeemable" || decisions[float64(id1)] != "" {
			t.Fatalf("register %d: decisions sent %v", i, decisions)
		}
		grantRevokes := 0
		for _, r := range framesFor(fs, "revoke") {
			if r["scope"] == "grant" && r["id"] == g4["grant_id"] {
				grantRevokes++
			}
		}
		if grantRevokes != 1 {
			t.Fatalf("register %d: the grant taken back was revoked %d times", i, grantRevokes)
		}
		lastTakeback, firstGiving, lastGrant, firstDecision := -1, len(fs), -1, len(fs)
		for j, f := range fs {
			switch f["kind"] {
			case "revoke":
				lastTakeback = j
			case "grant":
				lastGrant = j
			case "decision", "launch_intent":
				firstDecision = min(firstDecision, j)
			}
			switch f["kind"] {
			case "rotate", "policy", "grant", "grant_query", "decision", "launch_intent":
				firstGiving = min(firstGiving, j)
			}
		}
		if lastTakeback > firstGiving || lastGrant > firstDecision {
			t.Fatalf("register %d: order %v (want the revokes first and the approvals last)", i, kinds(fs))
		}
	}
	// A key waiting for a technician's acceptance is sent what takes access away (review W1T3d-N4: the broker keeps the
	// leases it holds while its key is held), and nothing that grants (the old key's grants are taken back instead).
	other := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, other.registerCaps(sampleCaps(nil)))
	fs := e.sent.take()
	leaseRevoked := false
	for _, r := range framesFor(fs, "revoke") {
		leaseRevoked = leaseRevoked || r["scope"] == "lease"
	}
	if !leaseRevoked {
		t.Fatalf("a changed key got no lease revoke: %v", kinds(fs))
	}
	if len(framesFor(fs, "grant")) != 0 {
		t.Fatalf("a changed key got grants: %v", kinds(fs))
	}
	for _, d := range framesFor(fs, "decision") { // only the old key's approvals ending
		if d["state"] == "redeemable" || d["state"] == "reserved" {
			t.Fatalf("a changed key was told an approval is open: %v", d)
		}
	}
}

// TestIntegrationLifecycleConnectResends (review W4T3-L1): an agent connect with no register sends again everything
// that takes access away, before the policy and what grants: the revokes of grants the server took back (not of those
// the broker itself reported void), and of local approvals the server took back in the last day. The agent empties its
// queue for the broker when it overflows and reconnects, relying on the connect for this.
func TestIntegrationLifecycleConnectResends(t *testing.T) {
	e := newLifeEnv(t, nil)
	sumOf := func(local string) string {
		h := sha256.Sum256([]byte(t.Name() + "/" + local))
		return hex.EncodeToString(h[:])
	}
	issue := func(local string) (int64, string) {
		t.Helper()
		id := e.waiting(local, sumOf(local))
		e.approve(id)
		g := e.grant(e.up("attempt", attemptBody(t, e.a, local, id, e.digest(sumOf(local)), e.pat)))
		if g == nil {
			t.Fatalf("no grant for %s", local)
		}
		return id, fmt.Sprint(g["grant_id"])
	}
	// K1: a grant the server took back. K2: a grant the broker reported void. K3: an open approval.
	id1, taken := issue("K1")
	e.m.revokeGrants(e.ctx, e.deviceID, id1, 0, "test")
	_, void := issue("K2")
	_, err := e.a.DB.Exec(e.ctx, `update jit_grants set state = 'invalidated', fate = 'void' where id = $1::uuid`, void)
	e.must(err)
	id3 := e.waiting("K3", sumOf("K3"))
	e.approve(id3)
	// K4 and K5: approved on the device by a rule the server does not have, so the server takes them back. K5 was
	// recorded two days ago.
	localApproval := func(local string) {
		t.Helper()
		req := e.appRequest(local, sumOf(local))
		req["local_decision"] = map[string]any{"action": "approve", "rule_id": "r-999999", "rule_revision": 1}
		requestRevoked := false
		for _, r := range framesFor(e.up("request", req), "revoke") {
			requestRevoked = requestRevoked || (r["scope"] == "request" && r["id"] == local)
		}
		if !requestRevoked {
			t.Fatalf("the local approval %s was not taken back", local)
		}
	}
	localApproval("K4")
	localApproval("K5")
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set created_at = now() - interval '2 days' where device_id = $1 and local_id = 'K5'`, e.deviceID)
	e.must(err)
	e.sent.take()
	for i := 1; i <= 2; i++ { // every connect, and no register in between
		e.m.onConnect(e.ctx, e.deviceID)
		fs := e.sent.take()
		got := map[string]int{}
		requestRevokes := 0
		for _, r := range framesFor(fs, "revoke") {
			got[fmt.Sprint(r["scope"], ":", r["id"])]++
			if r["scope"] == "request" {
				requestRevokes++
			}
		}
		if got["grant:"+taken] != 1 || got["grant:"+void] != 0 || got["request:K4"] != 1 || requestRevokes != 1 {
			t.Fatalf("connect %d: revokes %v (want grant %s and request K4 once each)", i, got, taken)
		}
		opened := false
		for _, d := range framesFor(fs, "decision") {
			opened = opened || (d["request_id"] == float64(id3) && d["state"] == "redeemable")
		}
		lastTakeback, firstGiving := -1, len(fs)
		for j, f := range fs {
			switch f["kind"] {
			case "revoke":
				lastTakeback = j
			case "rotate", "policy", "grant", "grant_query", "decision", "launch_intent":
				firstGiving = min(firstGiving, j)
			}
		}
		if !opened || lastTakeback > firstGiving {
			t.Fatalf("connect %d: order %v (want the revokes first, then what grants, the open approval among it)", i, kinds(fs))
		}
	}
}

// TestIntegrationLifecycleLocalRevokedLease (review W1T3d-L1): a lease the device reports under a local approval the
// server took back is answered with a lease revoke, as a revoked grant's lease is, raises the alert for access in use
// after it was revoked, and its revoke is repeated at every connect with no cap until the lease closes. The request
// revoke reaches only the newest resendRequestRevokesMax requests of the last day, so for the one past them, or one
// older than a day, the lease revoke is what ends the lease. A lease under a request the server did not take back gets
// none.
func TestIntegrationLifecycleLocalRevokedLease(t *testing.T) {
	e := newLifeEnv(t, nil)
	sumOf := func(local string) string {
		h := sha256.Sum256([]byte(t.Name() + "/" + local))
		return hex.EncodeToString(h[:])
	}
	localApproval := func(local string) {
		t.Helper()
		req := e.appRequest(local, sumOf(local))
		req["local_decision"] = map[string]any{"action": "approve", "rule_id": "r-999999", "rule_revision": 1}
		requestRevoked := false
		for _, r := range framesFor(e.up("request", req), "revoke") {
			requestRevoked = requestRevoked || (r["scope"] == "request" && r["id"] == local)
		}
		if !requestRevoked {
			t.Fatalf("the local approval %s was not taken back", local)
		}
	}
	// Q0 is recorded first, so with the ones after it, it is past the cap. QW was recorded two days ago. QN waits for a
	// technician: the server did not take it back.
	for i := 0; i <= resendRequestRevokesMax; i++ {
		localApproval(fmt.Sprintf("Q%d", i))
	}
	localApproval("QW")
	_, err := e.a.DB.Exec(e.ctx, `update jit_requests set created_at = now() - interval '2 days' where device_id = $1 and local_id = 'QW'`, e.deviceID)
	e.must(err)
	e.waiting("QN", sumOf("QN"))
	e.sent.take()
	revokes := func(fs []map[string]any) (map[string]int, int) {
		got, requests := map[string]int{}, 0
		for _, r := range framesFor(fs, "revoke") {
			if r["urgent"] == true {
				got[fmt.Sprint(r["scope"], ":", r["id"])]++
			}
			if r["scope"] == "request" {
				requests++
			}
		}
		return got, requests
	}
	e.m.onConnect(e.ctx, e.deviceID)
	if got, n := revokes(e.sent.take()); n != resendRequestRevokesMax || got["request:Q0"] != 0 || got["request:QW"] != 0 ||
		got["request:Q1"] != 1 || got[fmt.Sprintf("request:Q%d", resendRequestRevokesMax)] != 1 {
		t.Fatalf("request revokes at connect: %v (want Q1 to Q%d, not Q0 or QW)", got, resendRequestRevokesMax)
	}
	// The first report of each lease.
	lease := map[string]string{"Q0": newUUID(), "QW": newUUID(), "QN": newUUID()}
	const reason = "the server took back the local approval it started from"
	for _, local := range []string{"Q0", "QW", "QN"} {
		lid := lease[local]
		got, _ := revokes(e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "local_id": local})))
		marked := e.count(`select count(*) from jit_leases l join jit_requests q on q.id = l.request_id
			where l.lease_uid = $1 and q.local_id = $2 and l.revoke_requested_at is not null and l.revoke_reason = $3 and l.revoke_urgent`,
			lid, local, reason)
		al := e.alert(staleAlertKey(lid))
		if local == "QN" {
			if got["lease:"+lid] != 0 || marked != 0 || al != nil {
				t.Fatalf("a lease under a request not taken back: revokes %v, marked %d, alert %v", got, marked, al)
			}
			continue
		}
		// An ordinary take-back: the revoke, without the alert (review W1T3d3-N1).
		if got["lease:"+lid] != 1 || marked != 1 || al != nil {
			t.Fatalf("%s's lease: revokes %v, marked %d, alert %v", local, got, marked, al)
		}
	}
	if n := e.events("lease.revoke_requested"); n != 2 {
		t.Fatalf("%d lease.revoke_requested events (want one for each lease taken back)", n)
	}
	// Reported again, each gets the revoke again, with no second event.
	if got, _ := revokes(e.up("lease", leaseBodyV2(map[string]any{"lease_id": lease["Q0"], "local_id": "Q0"}))); got["lease:"+lease["Q0"]] != 1 ||
		e.events("lease.revoke_requested") != 2 {
		t.Fatalf("Q0's lease reported again: revokes %v, %d events", got, e.events("lease.revoke_requested"))
	}
	// Review W1T3d4c-L1 and N1: the alert once the broker has held the revoke for revokeHeldFor, by the server's clock
	// only. The revokes were asked 10 minutes ago, but the agent connected to this server a minute ago, so the broker
	// may only now have them: a report of the lease in use raises nothing, whatever times the device put in it.
	_, err = e.a.DB.Exec(e.ctx, `update jit_leases set revoke_requested_at = now() - interval '10 minutes' where device_id = $1 and lease_uid in ($2, $3)`,
		e.deviceID, lease["Q0"], lease["QW"])
	e.must(err)
	ago := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }
	q0Body := leaseBodyV2(map[string]any{"lease_id": lease["Q0"], "local_id": "Q0", "started_at": ago(time.Minute)})
	e.connected(time.Now().Add(-time.Minute))
	if got, _ := revokes(e.up("lease", q0Body)); got["lease:"+lease["Q0"]] != 1 || e.alert(staleAlertKey(lease["Q0"])) != nil {
		t.Fatalf("Q0's lease in use a minute after the agent connected: revokes %v, alert %v", got, e.alert(staleAlertKey(lease["Q0"])))
	}
	// Connected for 10 minutes: the same report raises the alert, even one the device dated long before the revoke.
	e.connected(time.Now().Add(-10 * time.Minute))
	e.br.seq++
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.envelopeAt(e.br.seq, time.Now().Add(-20*time.Minute), "lease", q0Body))
	if al := e.alert(staleAlertKey(lease["Q0"])); al == nil || al.Severity != "major" {
		t.Fatalf("Q0's lease in use 10 minutes after the broker had the revoke: alert %v", al)
	}
	e.sent.take()
	// A report of a lease no longer in use (closing) raises nothing, whenever it started.
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lease["QW"], "local_id": "QW", "state": "closing", "started_at": ago(time.Minute)}))
	if e.alert(staleAlertKey(lease["QW"])) != nil {
		t.Fatal("QW's lease reported closing raised the alert")
	}
	// Every connect repeats both lease revokes, and still not the request revokes past the cap or the day.
	for i := 1; i <= 2; i++ {
		e.m.onConnect(e.ctx, e.deviceID)
		got, n := revokes(e.sent.take())
		if got["lease:"+lease["Q0"]] != 1 || got["lease:"+lease["QW"]] != 1 || got["lease:"+lease["QN"]] != 0 ||
			n != resendRequestRevokesMax || got["request:Q0"] != 0 || got["request:QW"] != 0 {
			t.Fatalf("connect %d: revokes %v", i, got)
		}
	}
	// Once the lease closes, its alert is resolved and connects stop asking.
	closedQ0 := leaseBodyV2(map[string]any{"lease_id": lease["Q0"], "local_id": "Q0", "state": "access_closed", "access": closedAccess()})
	e.up("lease", closedQ0)
	if !e.wasResolved(staleAlertKey(lease["Q0"])) {
		t.Fatal("the alert of Q0's lease was not resolved when it closed")
	}
	e.m.onConnect(e.ctx, e.deviceID)
	if got, _ := revokes(e.sent.take()); got["lease:"+lease["Q0"]] != 0 || got["lease:"+lease["QW"]] != 1 {
		t.Fatalf("connect after Q0's lease closed: revokes %v", got)
	}
}

// TestIntegrationLifecycleHeldKeyTakebacks (review W1T3d-N4): while a broker's changed key is held, what takes access
// away still reaches it, at the register that presents the key, at the held key's registers after it, and at every
// connect: the broker applies a revoke whatever its key status, and keeps running the leases it holds. Nothing that
// grants reaches it.
func TestIntegrationLifecycleHeldKeyTakebacks(t *testing.T) {
	e := newLifeEnv(t, nil)
	// A lease a technician asked to end, whose revoke the device has not answered, and a local approval the server
	// took back.
	lid := newUUID()
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline,
			revoke_requested_at, revoke_reason, revoke_urgent, updated_at)
		values($1, $2, $3, 'app', 'managed_launch', 'active', now() + interval '10 minutes', now(), 'Ended by a technician.', true, now())`,
		lid, e.clientID, e.deviceID)
	e.must(err)
	h := sha256.Sum256([]byte(t.Name()))
	req := e.appRequest("H1", hex.EncodeToString(h[:]))
	req["local_decision"] = map[string]any{"action": "approve", "rule_id": "r-999999", "rule_revision": 1}
	e.up("request", req)
	takebacks := func(when string, fs []map[string]any) {
		t.Helper()
		lease, request := false, false
		for _, r := range framesFor(fs, "revoke") {
			lease = lease || (r["scope"] == "lease" && r["id"] == lid && r["urgent"] == true)
			request = request || (r["scope"] == "request" && r["id"] == "H1")
		}
		if !lease || !request {
			t.Fatalf("%s: lease revoke %v, request revoke %v: %v", when, lease, request, kinds(fs))
		}
		for _, k := range []string{"policy", "grant", "decision", "launch_intent", "rotate"} {
			if find(fs, k) != nil {
				t.Fatalf("%s: %s sent while the key is held: %v", when, k, kinds(fs))
			}
		}
	}
	br2 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.registerCaps(sampleCaps(nil)))
	fs := e.sent.take()
	if ks := find(fs, "key_status"); ks == nil || ks["state"] != "changed_pending" {
		t.Fatalf("the new key was not held: %v", kinds(fs))
	}
	takebacks("the register that presents the key", fs)
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.registerCaps(sampleCaps(nil)))
	takebacks("the held key's next register", e.sent.take())
	for i := 1; i <= 2; i++ {
		e.m.onConnect(e.ctx, e.deviceID)
		fs := e.sent.take()
		if ks := find(fs, "key_status"); ks == nil || ks["state"] != "changed_pending" {
			t.Fatalf("connect %d: key status %v", i, ks)
		}
		takebacks(fmt.Sprintf("connect %d", i), fs)
	}
	// Review test gap: a lease report the held key signs changes nothing, for a lease the server knows or a new one.
	leaseRow := func(uid string) string {
		t.Helper()
		var s string
		e.must(e.a.DB.QueryRow(e.ctx, `select coalesce((select row_to_json(l)::text from jit_leases l where device_id = $1 and lease_uid = $2), '')`,
			e.deviceID, uid).Scan(&s))
		return s
	}
	before := leaseRow(lid)
	newLid := newUUID()
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.envelope("lease", leaseBodyV2(map[string]any{"lease_id": lid, "state": "access_closed",
		"access": closedAccess()})))
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.envelope("lease", leaseBodyV2(map[string]any{"lease_id": newLid, "local_id": "H1"})))
	e.sent.take()
	if after := leaseRow(lid); before == "" || after != before || leaseRow(newLid) != "" {
		t.Fatalf("a lease report from the held key changed the lease rows:\n%s\n%s\nnew %q", before, after, leaseRow(newLid))
	}
}

// TestIntegrationLifecycleStaleLocalLeaseCap (review W1T3d3-L2): a broker that keeps opening leases under a local
// approval the server took back gets a revoke for each, but past maxStaleLocalLeases open at once nothing more is
// recorded and connects repeat no more lease revokes; one alert says so. A lease already recorded is still handled,
// and once one closes another can be recorded.
func TestIntegrationLifecycleStaleLocalLeaseCap(t *testing.T) {
	e := newLifeEnv(t, nil)
	h := sha256.Sum256([]byte(t.Name()))
	req := e.appRequest("C1", hex.EncodeToString(h[:]))
	req["local_decision"] = map[string]any{"action": "approve", "rule_id": "r-999999", "rule_revision": 1}
	e.up("request", req)
	e.sent.take()
	if e.count(`select count(*) from jit_requests where device_id = $1 and local_id = 'C1' and 'local_decision_revoked' = any(flags)`, e.deviceID) != 1 {
		t.Fatal("the local approval was not taken back: the test proves nothing")
	}
	leaseRevoked := func(fs []map[string]any, uid string) bool {
		for _, r := range framesFor(fs, "revoke") {
			if r["scope"] == "lease" && r["id"] == uid && r["urgent"] == true {
				return true
			}
		}
		return false
	}
	recorded := func() int {
		return e.count(`select count(*) from jit_leases where device_id = $1 and revoke_requested_at is not null`, e.deviceID)
	}
	var uids []string
	for i := 0; i < maxStaleLocalLeases+3; i++ {
		uid := newUUID()
		uids = append(uids, uid)
		if fs := e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "local_id": "C1"})); !leaseRevoked(fs, uid) {
			t.Fatalf("lease %d under the taken-back approval: no revoke: %v", i, kinds(fs))
		}
	}
	if n := recorded(); n != maxStaleLocalLeases {
		t.Fatalf("%d leases recorded, want %d", n, maxStaleLocalLeases)
	}
	if al := e.alert(staleLocalCapAlertKey); al == nil || al.Severity != "major" {
		t.Fatalf("no alert at the cap: %v", al)
	}
	// The cap alert has a fixed key, so the device has at most one open. Past the cap a lease leaves no event either.
	if n := e.events("lease.revoke_requested"); n != maxStaleLocalLeases {
		t.Fatalf("%d lease.revoke_requested events, want %d", n, maxStaleLocalLeases)
	}
	e.m.onConnect(e.ctx, e.deviceID)
	n := 0
	for _, r := range framesFor(e.sent.take(), "revoke") {
		if r["scope"] == "lease" {
			n++
		}
	}
	if n != maxStaleLocalLeases {
		t.Fatalf("connect repeated %d lease revokes, want %d", n, maxStaleLocalLeases)
	}
	// At the cap, a recorded lease reported again is still revoked and stored; one recorded closes; then one more can
	// be recorded.
	if fs := e.up("lease", leaseBodyV2(map[string]any{"lease_id": uids[1], "local_id": "C1", "state": "closing"})); !leaseRevoked(fs, uids[1]) ||
		e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and state = 'closing'`, e.deviceID, uids[1]) != 1 {
		t.Fatal("a recorded lease reported again at the cap: not revoked, or its report not stored")
	}
	if e.wasResolved(staleLocalCapAlertKey) {
		t.Fatal("the cap's alert was resolved while the device was at the cap")
	}
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uids[0], "local_id": "C1", "state": "access_closed", "access": closedAccess()}))
	if e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and state = 'access_closed'`, e.deviceID, uids[0]) != 1 {
		t.Fatal("a recorded lease past the cap was not closed")
	}
	// Back under the cap: its alert is resolved (review W1T3d4c-N2).
	if !e.wasResolved(staleLocalCapAlertKey) {
		t.Fatal("the cap's alert was not resolved once the device was back under the cap")
	}
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uids[len(uids)-1], "local_id": "C1"}))
	if e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, uids[len(uids)-1]) != 1 {
		t.Fatal("a lease was not recorded after one under the cap closed")
	}
	// At the cap again, then a recorded lease ends by no_record: back under the cap, its alert is resolved (review
	// W1T3d4c3-N2).
	tally := func(list *[]string) int {
		e.mu.Lock()
		defer e.mu.Unlock()
		n := 0
		for _, k := range *list {
			if k == staleLocalCapAlertKey {
				n++
			}
		}
		return n
	}
	e.mu.Lock()
	raisedBefore := 0
	for _, al := range e.raised {
		if al.Key == staleLocalCapAlertKey {
			raisedBefore++
		}
	}
	e.mu.Unlock()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": newUUID(), "local_id": "C1"}))
	e.mu.Lock()
	raisedAfter := 0
	for _, al := range e.raised {
		if al.Key == staleLocalCapAlertKey {
			raisedAfter++
		}
	}
	e.mu.Unlock()
	if raisedAfter <= raisedBefore {
		t.Fatal("no alert at the cap again")
	}
	resolvedBefore := tally(&e.resolved)
	e.up("lease", noRecordBody(uids[1]))
	if e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and state = 'closure_unverified'`, e.deviceID, uids[1]) != 1 {
		t.Fatal("the no_record report did not settle the lease")
	}
	if tally(&e.resolved) <= resolvedBefore {
		t.Fatal("the cap's alert was not resolved when a counted lease ended by no_record")
	}
}

// TestIntegrationLifecycleLeaseCloseTime (review W1T3d3-N4): a lease's closed_at is the close its report gives, never
// later than now; without one, when the server stores the closure.
func TestIntegrationLifecycleLeaseCloseTime(t *testing.T) {
	e := newLifeEnv(t, nil)
	closedAt := func(uid string) time.Time {
		t.Helper()
		var c time.Time
		e.must(e.a.DB.QueryRow(e.ctx, `select closed_at from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, uid).Scan(&c))
		return c
	}
	started := time.Now().Add(-4 * 24 * time.Hour).UTC().Format(time.RFC3339)
	report := func(at *string) string {
		uid := newUUID()
		access := closedAccess()
		access["closed_at"] = at
		e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "state": "access_closed", "access": access, "started_at": started}))
		return uid
	}
	past := time.Now().Add(-3 * 24 * time.Hour).UTC().Truncate(time.Second)
	ps := past.Format(time.RFC3339)
	// A close before the lease started is the start (review W1T3d4c-N4).
	early := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if got, want := closedAt(report(&early)), parseTime(&started); want == nil || !got.Equal(*want) {
		t.Fatalf("closed before it started: stored %v, want %v", got, want)
	}
	if got := closedAt(report(&ps)); !got.Equal(past) {
		t.Fatalf("closed three days ago: stored %v, want %v", got, past)
	}
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	if got := closedAt(report(&future)); time.Since(got) < 0 || time.Since(got) > time.Minute {
		t.Fatalf("a close in the future: stored %v, want about now", got)
	}
	if got := closedAt(report(nil)); time.Since(got) < 0 || time.Since(got) > time.Minute {
		t.Fatalf("no close time: stored %v, want about now", got)
	}
	// Opened earlier, closed later: the reported close.
	uid := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "started_at": started}))
	access := closedAccess()
	access["closed_at"] = ps
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "state": "access_closed", "access": access, "started_at": started}))
	if got := closedAt(uid); !got.Equal(past) {
		t.Fatalf("a lease closed after it was stored open: %v, want %v", got, past)
	}
	// A start the device puts in the future never makes the close later than now, whether the first report is the
	// close or the lease was stored open first.
	uid = newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "state": "access_closed", "access": access, "started_at": future}))
	if got := closedAt(uid); got.After(time.Now().Add(time.Minute)) { // the database's clock, not this one
		t.Fatalf("a close after a start in the future: %v", got)
	}
	uid = newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid}))
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "state": "access_closed", "access": access, "started_at": future}))
	if got := closedAt(uid); got.After(time.Now().Add(time.Minute)) {
		t.Fatalf("a close stored open first, after a start in the future: %v", got)
	}
	// Stored open with a start, then a close report that gives none: the device's close is kept, and one before the
	// stored start is the start.
	uid = newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "started_at": started}))
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "state": "access_closed", "access": access, "started_at": nil}))
	if got := closedAt(uid); !got.Equal(past) {
		t.Fatalf("a close report with no start: %v, want %v", got, past)
	}
	uid = newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "started_at": started}))
	earlyAccess := closedAccess()
	earlyAccess["closed_at"] = early
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "state": "access_closed", "access": earlyAccess, "started_at": nil}))
	if got, want := closedAt(uid), parseTime(&started); !got.Equal(*want) {
		t.Fatalf("a close before the stored start, in a report with no start: %v, want %v", got, *want)
	}
	// No start known at all: a close long ago is when the server first stored the lease.
	uid = newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "started_at": nil}))
	var created time.Time
	e.must(e.a.DB.QueryRow(e.ctx, `select created_at from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, uid).Scan(&created))
	access = closedAccess()
	access["closed_at"] = early
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "state": "access_closed", "access": access, "started_at": nil}))
	if got := closedAt(uid); !got.Equal(created) {
		t.Fatalf("a close before the lease was stored, no start known: %v, stored at %v", got, created)
	}
}

// TestIntegrationLifecycleTechmodeGrace (review W5GR2-L1): a non-urgent revoke of a Technician Mode lease ends its
// Technician Mode row at once, and the device keeps its closure grace. Reports of the lease, and of a lease started
// under it, inside closureGraceHold are not use after the revocation: no urgent revoke, no revoke_urgent overwrite, no
// alert. Past the grace and the 3-minute rule they are, as before. An urgent revoke is unchanged, and a Technician Mode
// lease that reached its deadline keeps the same grace.
func TestIntegrationLifecycleTechmodeGrace(t *testing.T) {
	e := newLifeEnv(t, nil)
	e.connected(time.Now().Add(-time.Hour))
	sum := strings.Repeat("c", 63) + "7"
	code, item := call(t, e.m.saveCatalog, e.alice, "POST", nil, map[string]any{"client_id": e.clientID, "kind": "app", "title": "Contoso tool",
		"allowed": map[string]any{"path": `C:\Program Files\Contoso\tool.exe`, "sha256": sum, "arguments": ""}, "techmode_only": true})
	if code != 200 {
		t.Fatalf("catalog item: %d %v", code, item)
	}
	itemID := item["item_id"].(string)
	// start opens a Technician Mode lease, which the device reports in use, and returns its lease row and uid.
	start := func(local string) (int64, string, map[string]string) {
		t.Helper()
		e.sent.take()
		trs := find(e.up("techmode_request", map[string]any{"local_id": local, "requester": e.pat, "note": "tools"}), "request_state")
		if trs == nil {
			t.Fatal("no Technician Mode request")
		}
		code, tm := call(t, e.m.startTechmode, e.bob, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
			map[string]any{"minutes": 10, "request_id": trs["request_id"], "items": []string{itemID}})
		if code != 200 || tm["grant_state"] != "issued" {
			t.Fatalf("start Technician Mode: %d %v", code, tm)
		}
		e.sent.take()
		lease := tm["lease"].(map[string]any)
		uid := lease["lease_uid"].(string)
		e.up("lease", leaseBodyV2(map[string]any{"lease_id": uid, "kind": "techmode"}))
		var row int64
		e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, uid).Scan(&row))
		return row, uid, map[string]string{"lease_id": fmt.Sprint(int64(lease["id"].(float64)))}
	}
	revokeOf := func(fs []map[string]any, uid string) map[string]any {
		for _, r := range framesFor(fs, "revoke") {
			if r["scope"] == "lease" && r["id"] == uid {
				return r
			}
		}
		return nil
	}
	urgentOf := func(uid string) bool {
		t.Helper()
		var urgent bool
		e.must(e.a.DB.QueryRow(e.ctx, `select revoke_urgent from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, uid).Scan(&urgent))
		return urgent
	}
	// launch starts a program under a Technician Mode lease: its own lease, from a grant issued under it, which the device
	// reports in use. It returns the lease's row and uid, and its report with extra fields.
	launch := func(tmPath map[string]string) (int64, string, func(extra map[string]any) map[string]any) {
		t.Helper()
		code, out := call(t, e.m.techmodeLaunch, e.bob, "POST", tmPath, map[string]any{"item_id": itemID})
		li := find(e.sent.take(), "launch_intent")
		if code != 200 || li == nil {
			t.Fatalf("launch: %d %v", code, out)
		}
		now := time.Now().UTC()
		att := map[string]any{"attempt_id": newUUID(), "local_id": li["local_id"], "request_id": li["request_id"], "decision_id": li["decision_id"],
			"slot_id": li["slot_id"], "route": "managed_launch", "manifest_version": 2, "manifest_digest": manifest("techmode_launch", sum, "", ""),
			"requester": e.pat, "state": "waiting", "created_at": now.Format(time.RFC3339), "expires_at": now.Add(time.Minute).Format(time.RFC3339),
			"intent_id": li["intent_id"], "native": nil}
		g := e.grant(e.up("attempt", att))
		if g == nil {
			t.Fatal("no grant for the launch")
		}
		uid := newUUID()
		body := func(extra map[string]any) map[string]any {
			b := map[string]any{"lease_id": uid, "grant_id": g["grant_id"], "local_id": li["local_id"], "attempt_id": att["attempt_id"]}
			for k, v := range extra {
				b[k] = v
			}
			return leaseBodyV2(b)
		}
		e.up("lease", body(nil))
		var row int64
		e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, uid).Scan(&row))
		e.sent.take()
		return row, uid, body
	}
	revokeRow := func(row int64, urgent bool) {
		t.Helper()
		if code, out := call(t, e.m.revokeLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(row)},
			map[string]any{"reason": "Done for today.", "urgent": urgent}); code != 200 {
			t.Fatalf("revoke: %d %v", code, out)
		}
	}
	// escalatedOnce: the step to urgent is on the timeline once (review W1GR-N2).
	escalatedOnce := func(uid string) bool {
		t.Helper()
		return e.count(`select count(*) from jit_events where device_id = $1 and kind = 'lease.revoke_requested'
			and body::jsonb->'data'->>'lease_id' = $2 and body::jsonb->'data'->>'escalated' = 'true' and body::jsonb->'data'->>'urgent' = 'true'`,
			e.deviceID, uid) == 1
	}
	closeLease := func(uid string, body map[string]any) {
		t.Helper()
		b := map[string]any{"lease_id": uid, "state": "access_closed", "access": closedAccess()}
		for k, v := range body {
			b[k] = v
		}
		e.up("lease", leaseBodyV2(b))
		e.sent.take()
	}
	tmRow, tmUID, tmPath := start("TG1")
	_, child, childOf := launch(tmPath)
	childBody := childOf(nil)

	// 1. A non-urgent revoke: the Technician Mode row ends at once, and the device keeps its grace.
	if code, out := call(t, e.m.revokeLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(tmRow)},
		map[string]any{"reason": "Done for today.", "urgent": false}); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if r := revokeOf(e.sent.take(), tmUID); r == nil || r["urgent"] != false {
		t.Fatalf("the non-urgent revoke: %v", r)
	}
	if st := e.count(`select count(*) from jit_techmode_leases where lease_uid = $1 and state = 'ended'`, tmUID); st != 1 {
		t.Fatal("the Technician Mode row did not end at the revoke")
	}
	// The device reports both leases at once, still in use, inside their grace.
	tmBody := leaseBodyV2(map[string]any{"lease_id": tmUID, "kind": "techmode"})
	if fs := e.up("lease", tmBody); revokeOf(fs, tmUID) != nil || urgentOf(tmUID) || e.alert(staleAlertKey(tmUID)) != nil {
		t.Fatalf("the Technician Mode lease inside its grace: revoke %v, urgent %v, alert %v", revokeOf(fs, tmUID), urgentOf(tmUID),
			e.alert(staleAlertKey(tmUID)))
	}
	if fs := e.up("lease", childBody); revokeOf(fs, child) != nil || urgentOf(child) || e.alert(staleAlertKey(child)) != nil {
		t.Fatalf("a lease under it inside the grace: revoke %v, urgent %v, alert %v", revokeOf(fs, child), urgentOf(child), e.alert(staleAlertKey(child)))
	}
	// The take-back of the lease under it is recorded, not urgent and dated at the Technician Mode lease's revoke, so the
	// pass and the connect resends cover it and the grace does not restart from it.
	if e.count(`select count(*) from jit_leases c join jit_leases p on p.device_id = c.device_id and p.lease_uid = $3
		where c.device_id = $1 and c.lease_uid = $2 and c.revoke_requested_at = p.revoke_requested_at`, e.deviceID, child, tmUID) != 1 {
		t.Fatal("the take-back of the lease under the Technician Mode lease was not recorded at the revoke")
	}
	if e.count(`select count(*) from jit_events where device_id = $1 and kind = 'lease.revoke_requested'
		and body::jsonb->'data'->>'lease_id' = $2 and body::jsonb->'data'->>'closure_grace' = 'true' and body::jsonb->'data'->>'urgent' = 'false'`,
		e.deviceID, child) != 1 {
		t.Fatal("the take-back inside the grace recorded no event")
	}
	if e.m.revokedInUse(e.ctx, time.Now()); urgentOf(child) || urgentOf(tmUID) || e.alert(staleAlertKey(child)) != nil {
		t.Fatal("the pass escalated a lease inside its grace")
	}
	// The Technician Mode lease closes normally.
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": tmUID, "kind": "techmode", "state": "access_closed", "access": closedAccess()}))
	if e.count(`select count(*) from jit_leases where id = $1 and state = 'access_closed'`, tmRow) != 1 {
		t.Fatal("the Technician Mode lease did not close")
	}
	// 2. Past the grace and the 3-minute rule: the lease under it still in use is escalated and alerted.
	_, err := e.a.DB.Exec(e.ctx, `update jit_leases set revoke_requested_at = now() - interval '5 minutes' where device_id = $1 and lease_uid in ($2, $3)`,
		e.deviceID, tmUID, child)
	e.must(err)
	if fs := e.up("lease", childBody); revokeOf(fs, child) == nil || revokeOf(fs, child)["urgent"] != true || !urgentOf(child) ||
		e.alert(staleAlertKey(child)) == nil {
		t.Fatalf("a lease still in use past the grace: revoke %v, urgent %v, alert %v", revokeOf(fs, child), urgentOf(child), e.alert(staleAlertKey(child)))
	}
	if e.up("lease", childBody); !escalatedOnce(child) {
		t.Fatal("the step to urgent after the grace is not on the timeline once")
	}
	e.up("lease", childOf(map[string]any{"state": "access_closed", "access": closedAccess()}))
	e.sent.take()

	// 3. An urgent revoke is unchanged: the report draws the urgent revoke again at once. So does a lease under it that
	// was asked to end without urgent first: the urgent end of its Technician Mode lease wins.
	tmRow2, tmUID2, tmPath2 := start("TG2")
	child2Row, child2, child2Of := launch(tmPath2)
	revokeRow(child2Row, false)
	revokeRow(tmRow2, true)
	e.sent.take()
	if fs := e.up("lease", leaseBodyV2(map[string]any{"lease_id": tmUID2, "kind": "techmode"})); revokeOf(fs, tmUID2) == nil ||
		revokeOf(fs, tmUID2)["urgent"] != true || !urgentOf(tmUID2) {
		t.Fatalf("after an urgent revoke: %v", revokeOf(fs, tmUID2))
	}
	if fs := e.up("lease", child2Of(nil)); revokeOf(fs, child2) == nil || revokeOf(fs, child2)["urgent"] != true || !urgentOf(child2) {
		t.Fatalf("a lease under an urgently revoked Technician Mode lease: %v", revokeOf(fs, child2))
	}
	e.up("lease", child2Of(map[string]any{"state": "access_closed", "access": closedAccess()}))
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": tmUID2, "kind": "techmode", "state": "access_closed", "access": closedAccess()}))
	e.sent.take()

	// 4. The device closes a Technician Mode lease for lost presence: it reports the earlier deadline, the server copies it,
	// and the worker ends the row at it. The lease keeps its grace from that deadline and loses it after closureGraceHold.
	_, tmUID3, tmPath3 := start("TG3")
	// A lease under it that was revoked urgently on its own gets no grace from the Technician Mode lease's deadline.
	child3Row, child3, child3Of := launch(tmPath3)
	revokeRow(child3Row, true)
	e.sent.take()
	lost := time.Now().UTC().Add(-2 * time.Second).Truncate(time.Second)
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": tmUID3, "kind": "techmode", "deadline": lost.Format(time.RFC3339)}))
	e.m.expire(e.ctx)
	if e.count(`select count(*) from jit_techmode_leases where lease_uid = $1 and state = 'ended' and end_reason = 'expired'`, tmUID3) != 1 {
		t.Fatal("the worker did not end the Technician Mode row at its reported deadline")
	}
	tm3Body := leaseBodyV2(map[string]any{"lease_id": tmUID3, "kind": "techmode", "deadline": lost.Format(time.RFC3339)})
	if fs := e.up("lease", tm3Body); revokeOf(fs, tmUID3) != nil || urgentOf(tmUID3) || e.alert(staleAlertKey(tmUID3)) != nil {
		t.Fatalf("an expired Technician Mode lease inside its grace: %v", revokeOf(fs, tmUID3))
	}
	if fs := e.up("lease", child3Of(nil)); revokeOf(fs, child3) == nil || revokeOf(fs, child3)["urgent"] != true || !urgentOf(child3) {
		t.Fatalf("a lease revoked urgently under an expired Technician Mode lease: %v", revokeOf(fs, child3))
	}
	// Its take-back is dated at the deadline, the start of its grace.
	if e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and revoke_requested_at = $3::text::timestamptz and not revoke_urgent`,
		e.deviceID, tmUID3, lost.Format(time.RFC3339)) != 1 {
		t.Fatal("the take-back of the expired Technician Mode lease is not dated at its deadline")
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_techmode_leases set deadline = deadline - interval '2 minutes', ended_at = ended_at - interval '2 minutes'
		where lease_uid = $1`, tmUID3)
	e.must(err)
	if fs := e.up("lease", tm3Body); revokeOf(fs, tmUID3) == nil || revokeOf(fs, tmUID3)["urgent"] != true || !urgentOf(tmUID3) {
		t.Fatalf("an expired Technician Mode lease past its grace: %v", revokeOf(fs, tmUID3))
	}
	if !escalatedOnce(tmUID3) {
		t.Fatal("the expired Technician Mode lease's step to urgent is not on the timeline once")
	}
	closeLease(child3, nil)
	closeLease(tmUID3, map[string]any{"kind": "techmode"})

	// 5. A Technician Mode lease revoked urgently after its deadline: a lease under it loses the grace its deadline gave
	// it (review W1GR-N1).
	tmRow4, tmUID4, tmPath4 := start("TG4")
	_, child4, child4Of := launch(tmPath4)
	lost4 := time.Now().UTC().Add(-2 * time.Second).Truncate(time.Second)
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": tmUID4, "kind": "techmode", "deadline": lost4.Format(time.RFC3339)}))
	e.m.expire(e.ctx)
	if fs := e.up("lease", child4Of(nil)); revokeOf(fs, child4) != nil || urgentOf(child4) {
		t.Fatalf("a lease under an expired Technician Mode lease, inside its grace: %v", revokeOf(fs, child4))
	}
	revokeRow(tmRow4, true)
	e.sent.take()
	if fs := e.up("lease", child4Of(nil)); revokeOf(fs, child4) == nil || revokeOf(fs, child4)["urgent"] != true || !urgentOf(child4) {
		t.Fatalf("a lease under a Technician Mode lease revoked urgently after its deadline: %v", revokeOf(fs, child4))
	}
	closeLease(child4, nil)
	closeLease(tmUID4, map[string]any{"kind": "techmode"})

	// 6. A technician's revoke never softens or restarts one already asked (review W1GR-L1).
	_, _, tmPath5 := start("TG5")
	l5Row, l5, _ := launch(tmPath5)
	l6Row, l6, _ := launch(tmPath5)
	askedAt := func(row int64) (at time.Time) {
		t.Helper()
		e.must(e.a.DB.QueryRow(e.ctx, `select revoke_requested_at from jit_leases where id = $1`, row).Scan(&at))
		return at
	}
	back := func(row int64, by string) {
		t.Helper()
		_, err := e.a.DB.Exec(e.ctx, `update jit_leases set revoke_requested_at = now() - $2::text::interval where id = $1`, row, by)
		e.must(err)
	}
	// Urgent, then not urgent: still urgent, from the first ask, and the device is told urgent again.
	revokeRow(l5Row, true)
	back(l5Row, "1 minute")
	first5 := askedAt(l5Row)
	e.sent.take()
	revokeRow(l5Row, false)
	if r := revokeOf(e.sent.take(), l5); r == nil || r["urgent"] != true || !urgentOf(l5) || !askedAt(l5Row).Equal(first5) {
		t.Fatalf("an urgent revoke, then a non-urgent one: sent %v, urgent %v, asked %v (first %v)", r, urgentOf(l5), askedAt(l5Row), first5)
	}
	// Not urgent twice: the second keeps the first's time, so neither the grace nor the in-use count starts again.
	revokeRow(l6Row, false)
	back(l6Row, "1 minute")
	first6 := askedAt(l6Row)
	revokeRow(l6Row, false)
	if !askedAt(l6Row).Equal(first6) || urgentOf(l6) {
		t.Fatalf("a non-urgent revoke repeated: asked %v (first %v), urgent %v", askedAt(l6Row), first6, urgentOf(l6))
	}
	// The pass makes it urgent once it is held for 3 minutes, once on the timeline (review W1GR-N2).
	back(l6Row, "5 minutes")
	e.m.noteFrame(e.deviceID, time.Now())
	e.sent.take()
	if e.m.revokedInUse(e.ctx, time.Now()); !urgentOf(l6) || !escalatedOnce(l6) {
		t.Fatalf("the pass on a lease held past 3 minutes: urgent %v, escalated once %v", urgentOf(l6), escalatedOnce(l6))
	}
	if r := revokeOf(e.sent.take(), l6); r == nil || r["urgent"] != true {
		t.Fatalf("the pass's revoke: %v", r)
	}
	if e.m.revokedInUse(e.ctx, time.Now().Add(inUseRepeat+time.Minute)); !escalatedOnce(l6) {
		t.Fatal("a later pass recorded the step to urgent again")
	}
	// A lease whose closure is unverified is asked from now: the device is asked again until it answers.
	_, err = e.a.DB.Exec(e.ctx, `update jit_leases set state = 'closure_unverified', closed_at = now(), revoke_requested_at = now() - interval '10 minutes'
		where id = $1`, l6Row)
	e.must(err)
	revokeRow(l6Row, false)
	if askedAt(l6Row).Before(time.Now().Add(-time.Minute)) {
		t.Fatalf("a lease whose closure is unverified, asked again: asked %v", askedAt(l6Row))
	}
}

// TestIntegrationLifecycleInUseCatchUp (review W1T3d4c3-N1, W1AT-L1, N2): after a reconnect a broker sends what it
// queued while its agent was away, then its state. Until that state a lease shown in use may have its close further back
// in the queue, so neither a report of it nor the pass raises the in-use alert; the revoke is still sent again. That
// lasts at most catchUpLimit after the connect, however much the broker sends, and holds one lease's alert for
// catchUpMaxDelay at most in all, however often it reconnects. A state that says offline after one that says online
// reopens the catch-up. A broker that sends nothing on the connection is not catching up.
func TestIntegrationLifecycleInUseCatchUp(t *testing.T) {
	e := newLifeEnv(t, nil)
	h := sha256.Sum256([]byte(t.Name()))
	req := e.appRequest("K1", hex.EncodeToString(h[:]))
	req["local_decision"] = map[string]any{"action": "approve", "rule_id": "r-999999", "rule_revision": 1}
	e.up("request", req)
	e.sent.take()
	// Leases under the local approval the server took back, revoked 10 minutes ago.
	lease := func() (string, map[string]any) {
		t.Helper()
		uid := newUUID()
		body := leaseBodyV2(map[string]any{"lease_id": uid, "local_id": "K1"})
		e.up("lease", body)
		_, err := e.a.DB.Exec(e.ctx, `update jit_leases set revoke_requested_at = now() - interval '10 minutes' where device_id = $1 and lease_uid = $2`,
			e.deviceID, uid)
		e.must(err)
		return uid, body
	}
	revoked := func(fs []map[string]any, uid string) bool {
		for _, r := range framesFor(fs, "revoke") {
			if r["scope"] == "lease" && r["id"] == uid && r["urgent"] == true {
				return true
			}
		}
		return false
	}
	// reconnect: the agent was there for 5 minutes since the revokes, went away, and connected again at at.
	reconnect := func(at time.Time) {
		e.m.noteConnected(e.deviceID, at.Add(-6*time.Minute))
		e.m.noteFrame(e.deviceID, at.Add(-time.Minute))
		e.m.noteConnected(e.deviceID, at)
	}
	var rev int64
	e.must(e.a.DB.QueryRow(e.ctx, `select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID).Scan(&rev))
	state := func(online bool) {
		e.up("state", map[string]any{"policy_revision": rev, "policy_status": "ok", "online": online, "halted": false, "supervisor": "running",
			"clock": map[string]any{"rollback_detected": false}})
	}
	a, aBody := lease()
	b, _ := lease()
	e.sent.take()

	// The agent reconnected 10 seconds ago and the broker is still replaying: no state yet.
	reconnect(time.Now().Add(-10 * time.Second))
	if fs := e.up("lease", aBody); !revoked(fs, a) || e.alert(staleAlertKey(a)) != nil {
		t.Fatalf("a replayed report: revoke %v, alert %v", revoked(fs, a), e.alert(staleAlertKey(a)))
	}
	if e.m.revokedInUse(e.ctx, time.Now()); e.alert(staleAlertKey(b)) != nil {
		t.Fatal("the pass raised the alert while the broker was catching up")
	}
	// The broker's state: it has caught up. The next report and the pass raise the alert.
	state(true)
	if fs := e.up("lease", aBody); !revoked(fs, a) || e.alert(staleAlertKey(a)) == nil {
		t.Fatalf("a report after the broker caught up: revoke %v, alert %v", revoked(fs, a), e.alert(staleAlertKey(a)))
	}
	if e.m.revokedInUse(e.ctx, time.Now()); e.alert(staleAlertKey(b)) == nil {
		t.Fatal("the pass raised no alert after the broker caught up")
	}

	// An online state replayed from before the drop, then one queued while away (offline): the replay goes on (review
	// W1AT-N2).
	c, cBody := lease()
	connect := time.Now().Add(-10 * time.Second)
	reconnect(connect)
	state(true)
	state(false)
	if e.up("lease", cBody); e.alert(staleAlertKey(c)) != nil {
		t.Fatal("a report after a state queued offline raised the alert")
	}
	if e.m.revokedInUse(e.ctx, time.Now()); e.alert(staleAlertKey(c)) != nil {
		t.Fatal("the pass raised the alert while the broker was catching up")
	}
	// Past catchUpLimit after the connect the pass raises it, though the broker is still sending (review W1AT-L1).
	later := connect.Add(catchUpLimit + time.Second)
	e.m.noteFrame(e.deviceID, later)
	e.m.noteEnvelope(e.deviceID, later)
	if e.m.revokedInUse(e.ctx, later); e.alert(staleAlertKey(c)) == nil {
		t.Fatal("no alert past catchUpLimit after the connect, for a broker still sending")
	}

	// A report whose alert has waited catchUpMaxDelay raises it, still catching up (review W1AT-L1).
	d, dBody := lease()
	reconnect(time.Now().Add(-10 * time.Second))
	if e.up("lease", dBody); e.alert(staleAlertKey(d)) != nil {
		t.Fatal("a replayed report raised the alert")
	}
	e.m.mu.Lock()
	e.m.inUseHeld[fmt.Sprintf("%d/%s", e.deviceID, d)] = time.Now().Add(-catchUpMaxDelay - time.Second)
	e.m.mu.Unlock()
	if fs := e.up("lease", dBody); !revoked(fs, d) || e.alert(staleAlertKey(d)) == nil {
		t.Fatalf("a report whose alert waited catchUpMaxDelay: revoke %v, alert %v", revoked(fs, d), e.alert(staleAlertKey(d)))
	}

	// A broker that reconnects every 80 seconds and never sends its state: the pass raises the alert catchUpMaxDelay
	// after the first time it waited (review W1AT-L1).
	f, _ := lease()
	base := time.Now()
	reconnect(base)
	var firstPass, raised time.Time
	for k := 0; k < 30 && raised.IsZero(); k++ {
		now := base.Add(time.Duration(k) * 20 * time.Second)
		if k > 0 && k%4 == 0 {
			e.m.noteConnected(e.deviceID, now)
		}
		e.m.noteFrame(e.deviceID, now)
		e.m.noteEnvelope(e.deviceID, now)
		e.m.revokedInUse(e.ctx, now)
		if firstPass.IsZero() {
			firstPass = now
		}
		if e.alert(staleAlertKey(f)) != nil {
			raised = now
		}
	}
	if w := raised.Sub(firstPass); raised.IsZero() || w < catchUpMaxDelay || w > catchUpMaxDelay+20*time.Second {
		t.Fatalf("a broker reconnecting every 80 seconds: the alert after %v (raised %v), want catchUpMaxDelay", w, !raised.IsZero())
	}

	// A broker that sends nothing at all on its connection is not catching up.
	g, _ := lease()
	reconnect(time.Now().Add(-10 * time.Second))
	e.m.noteFrame(e.deviceID, time.Now())
	if e.m.revokedInUse(e.ctx, time.Now()); e.alert(staleAlertKey(g)) == nil {
		t.Fatal("no alert for a broker that sent nothing on its connection")
	}
}

// TestIntegrationLifecycleRevokedInUse (review W1T3d4c-L1, W1T3d4c3-L1, L2): a broker reports a lease only when its
// state changes, so the worker pass raises the in-use alert for a lease the broker keeps after its revoke without
// reporting it again. By the server's clock only: once the device's agent has been demonstrably connected for
// revokeHeldFor since the revoke, over all its connections, each from the later of its connect and the revoke to the
// last frame read on it. A reconnect resets nothing; a silent connection stops counting at its last frame. A lease
// that shows only starting counts as in use; the pass resends the revoke, at most every inUseRepeat.
func TestIntegrationLifecycleRevokedInUse(t *testing.T) {
	e := newLifeEnv(t, nil)
	e.connected(time.Now().Add(-time.Hour))
	// A lease reported active once, then nothing, that a technician revokes.
	sum := strings.Repeat("3", 63) + "a"
	id := e.waiting("U1", sum)
	e.approve(id)
	att := attemptBody(t, e.a, "U1", id, e.digest(sum), e.pat)
	g := e.grant(e.up("attempt", att))
	if g == nil {
		t.Fatal("no grant")
	}
	lid := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g["grant_id"], "local_id": "U1", "attempt_id": att["attempt_id"]}))
	var row int64
	var base time.Time
	e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid).Scan(&row))
	if code, out := call(t, e.m.revokeLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(row)},
		map[string]any{"reason": "Ended by a technician.", "urgent": true}); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	e.sent.take()
	e.must(e.a.DB.QueryRow(e.ctx, `select revoke_requested_at from jit_leases where id = $1`, row).Scan(&base))
	// Leases asked to end at the same moment: one that showed only starting (a native lease before the broker reports
	// its start) and one closing.
	// add stores a lease asked to end at base+at.
	add := func(state string, urgent bool, at time.Duration) string {
		t.Helper()
		uid := newUUID()
		_, err := e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline, revoke_requested_at,
				revoke_reason, revoke_urgent) values($1, $2, $3, 'app', 'managed_launch', $4, $5::timestamptz + interval '1 hour', $5, 'Ended by a technician.', $6)`,
			uid, e.clientID, e.deviceID, state, base.Add(at), urgent)
		e.must(err)
		return uid
	}
	starting, closing := add("starting", false, 0), add("closing", false, 0)
	// More leases than one page of the pass, revoked earlier, on another device whose agent connected (so they are
	// read) but has not held them long enough: the pass still reaches this device's leases on a later page.
	var dev2 int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'LIFE-PC2', 'approved')
		returning id`, e.clientID, "jit-life-inuse-"+newUUID()).Scan(&dev2))
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline, revoke_requested_at,
			revoke_reason, revoke_urgent)
		select gen_random_uuid()::text, $1, $2, 'app', 'managed_launch', 'active', now() + interval '1 hour', $3::timestamptz - interval '1 hour',
			'Ended by a technician.', true from generate_series(1, $4::int)`, e.clientID, dev2, base, inUsePage+100)
	e.must(err)
	t.Cleanup(func() {
		_, _ = e.a.DB.Exec(context.Background(), `delete from jit_leases where device_id = $1`, dev2)
	})
	e.m.noteConnected(dev2, base.Add(24*time.Hour))
	pass := func(after time.Duration) []map[string]any {
		t.Helper()
		e.m.revokedInUse(e.ctx, base.Add(after))
		return e.sent.take()
	}
	revoke := func(fs []map[string]any, uid string) map[string]any {
		for _, r := range framesFor(fs, "revoke") {
			if r["scope"] == "lease" && r["id"] == uid {
				return r
			}
		}
		return nil
	}
	// heard records a frame from the agent at base+d: its connection was there until then.
	heard := func(d time.Duration) {
		t.Helper()
		e.m.noteFrame(e.deviceID, base.Add(d))
	}
	heard(119 * time.Second)
	if fs := pass(119 * time.Second); len(framesFor(fs, "revoke")) != 0 || e.alert(staleAlertKey(lid)) != nil || e.alert(staleAlertKey(starting)) != nil {
		t.Fatalf("119 seconds after the revoke: %v, alerts %v %v", kinds(fs), e.alert(staleAlertKey(lid)), e.alert(staleAlertKey(starting)))
	}
	heard(181 * time.Second)
	fs := pass(181 * time.Second)
	if r := revoke(fs, lid); r == nil || r["urgent"] != true || e.alert(staleAlertKey(lid)) == nil {
		t.Fatalf("the active lease 181 seconds after the revoke: revoke %v, alert %v", r, e.alert(staleAlertKey(lid)))
	}
	// The starting lease's revoke was not urgent: past its closure grace, it is now, and stays so for the connect resends.
	if r := revoke(fs, starting); r == nil || r["urgent"] != true || e.alert(staleAlertKey(starting)) == nil ||
		e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and revoke_urgent`, e.deviceID, starting) != 1 {
		t.Fatalf("the starting lease 181 seconds after the revoke: revoke %v, alert %v", r, e.alert(staleAlertKey(starting)))
	}
	if revoke(fs, closing) != nil || e.alert(staleAlertKey(closing)) != nil {
		t.Fatal("a closing lease counted as in use")
	}
	if fs := pass(190 * time.Second); revoke(fs, lid) != nil {
		t.Fatal("the pass acted again on a lease within inUseRepeat")
	}
	heard(181*time.Second + inUseRepeat)
	if fs := pass(181*time.Second + inUseRepeat); revoke(fs, lid) == nil {
		t.Fatal("the pass did not act again after inUseRepeat")
	}
	// Review W1T3d4c3-L2: a connection that went silent stops counting at its last frame, while the device still shows
	// online (the gateway notices a silent agent only after 210 seconds) and the pass's clock runs on.
	silent := add("active", false, 20*time.Minute)
	heard(20*time.Minute + 30*time.Second)
	if fs := pass(30 * time.Minute); revoke(fs, silent) != nil || e.alert(staleAlertKey(silent)) != nil {
		t.Fatalf("a lease revoked 30 seconds before its connection went silent: revoke %v, alert %v", revoke(fs, silent), e.alert(staleAlertKey(silent)))
	}
	// Review W1T3d4c3-L1: reconnecting resets nothing. Three connections of 70 seconds after the revoke, with the 30
	// seconds before them, add up past revokeHeldFor; no one of them reaches it.
	for i, want := range []bool{false, false, true} {
		at := 21*time.Minute + time.Duration(i)*2*time.Minute
		e.m.noteConnected(e.deviceID, base.Add(at))
		heard(at + 70*time.Second)
		fs := pass(at + 70*time.Second)
		if got := revoke(fs, silent) != nil; got != want || (e.alert(staleAlertKey(silent)) != nil) != want {
			t.Fatalf("connection %d after the revoke: revoke %v, alert %v, want %v", i+1, got, e.alert(staleAlertKey(silent)), want)
		}
	}
	// A revoke asked while the device was away counts from its next connect: nothing until the agent has been there for
	// revokeHeldFor since.
	fresh := add("active", true, 30*time.Minute)
	e.m.noteConnected(e.deviceID, base.Add(59*time.Minute))
	heard(time.Hour)
	if fs := pass(time.Hour); revoke(fs, fresh) != nil || e.alert(staleAlertKey(fresh)) != nil {
		t.Fatal("a lease revoked while the device was away raised the alert a minute after it connected")
	}
	heard(time.Hour + 2*time.Minute + time.Second)
	if fs := pass(time.Hour + 2*time.Minute + time.Second); revoke(fs, fresh) == nil || e.alert(staleAlertKey(fresh)) == nil {
		t.Fatal("no alert once the agent had been there for revokeHeldFor after its connect")
	}
	// Offline: the time counts until the last frame read, and nothing is sent.
	away := add("active", true, 70*time.Minute)
	e.firstDevice.Store(math.MaxInt64)
	heard(72 * time.Minute)
	if fs := pass(2 * time.Hour); e.alert(staleAlertKey(away)) != nil || len(fs) != 0 {
		t.Fatalf("offline, last frame 2 minutes after the revoke: alert %v, sent %v", e.alert(staleAlertKey(away)), kinds(fs))
	}
	heard(74 * time.Minute)
	if fs := pass(2 * time.Hour); e.alert(staleAlertKey(away)) == nil || len(fs) != 0 {
		t.Fatalf("offline, last frame 4 minutes after the revoke: alert %v, sent %v", e.alert(staleAlertKey(away)), kinds(fs))
	}
	e.firstDevice.Store(e.deviceID)
	// A server that restarted knows no connection: nothing until the agent connects again, and the connect hook records
	// it; every frame the gateway reads extends it.
	e.m.presMu.Lock()
	delete(e.m.presence, e.deviceID)
	e.m.presMu.Unlock()
	unknown := add("active", true, 0)
	if pass(3 * time.Hour); e.alert(staleAlertKey(unknown)) != nil {
		t.Fatal("a device with no connection known raised the alert")
	}
	AgentConnected(e.deviceID)
	time.Sleep(10 * time.Millisecond)
	AgentFrame(e.deviceID)
	e.m.presMu.Lock()
	var spans []presenceSpan
	if p := e.m.presence[e.deviceID]; p != nil {
		spans = append(spans, p.spans...)
	}
	e.m.presMu.Unlock()
	if len(spans) != 1 || time.Since(spans[0].from) > time.Minute || !spans[0].to.After(spans[0].from) {
		t.Fatalf("AgentConnected and AgentFrame recorded no connection: %v", spans)
	}
	for i := 0; i < 50 && find(e.sent.take(), "key_status") == nil; i++ {
		time.Sleep(100 * time.Millisecond) // the connect's own frames, sent from its goroutine
	}
}

// TestIntegrationLifecycleClientChange: a device moved to another client keeps nothing of the admin access it held
// under the old one (contract section 6, "Device moves"). Its waiting request is canceled, its approvals not used and
// not yet redeemed are revoked with their grants (reason code device_client_changed on both), its open lease and
// Technician Mode lease are asked to end (not urgent), every revoke frame carries a phrase the device can show, never
// the code (review W1P3-N3), the requests it ended carry the flag device_client_changed, and the device is marked.
// What the device reports on the connection it opened before the move is recorded under its new client.
func TestIntegrationLifecycleClientChange(t *testing.T) {
	e := newLifeEnv(t, nil)
	sum := func(c string) string { return strings.Repeat(c, 63) + "a" }
	waiting := e.waiting("M1", sum("1"))
	redeemable := e.waiting("M2", sum("2"))
	e.approve(redeemable)
	reserved := e.waiting("M3", sum("3"))
	e.approve(reserved)
	g := e.grant(e.up("attempt", attemptBody(t, e.a, "M3", reserved, e.digest(sum("3")), e.pat)))
	used := e.waiting("M4", sum("4"))
	e.approve(used)
	att := attemptBody(t, e.a, "M4", used, e.digest(sum("4")), e.pat)
	g4 := e.grant(e.up("attempt", att))
	if g == nil || g4 == nil {
		t.Fatal("no grants")
	}
	lid := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g4["grant_id"], "local_id": "M4", "attempt_id": att["attempt_id"]}))
	if n := e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and state = 'active' and revoke_requested_at is null`,
		e.deviceID, lid); n != 1 {
		t.Fatal("the lease is not active")
	}
	// A renewal of the running lease: a grant out with no open approval behind it.
	var leaseRow int64
	e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid).Scan(&leaseRow))
	if code, out := call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(leaseRow)}, map[string]any{"minutes": 20}); code != 200 ||
		out["grant_state"] != "issued" {
		t.Fatalf("renew the lease: %d %v", code, out)
	}
	rg := e.grant(e.sent.take())
	if rg == nil || rg["type"] != "renewal" {
		t.Fatalf("no renewal grant: %v", rg)
	}
	// A local approval of the old client, made by the broker's own rules (simulated: a taken-back one with its flag
	// removed), whose lease the server has not seen yet (review W1P3-N1).
	lh := sha256.Sum256([]byte(t.Name() + "local"))
	lreq := e.appRequest("MA", hex.EncodeToString(lh[:]))
	lreq["local_decision"] = map[string]any{"action": "approve", "rule_id": "r-999999", "rule_revision": 1}
	e.up("request", lreq)
	_, err0 := e.a.DB.Exec(e.ctx, `update jit_requests set flags = array_remove(flags, 'local_decision_revoked') where device_id = $1 and local_id = 'MA'`,
		e.deviceID)
	e.must(err0)
	// An approval used before the move (its grant consumed) whose lease the server has not seen yet (review W1P3-N1).
	spentID := e.waiting("M5", sum("5"))
	e.approve(spentID)
	att5 := attemptBody(t, e.a, "M5", spentID, e.digest(sum("5")), e.pat)
	g5 := e.grant(e.up("attempt", att5))
	if g5 == nil {
		t.Fatal("no grant for M5")
	}
	e.up("grant_state", grantStateBody(g5, "consumed", ""))
	tmUID := newUUID()
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_techmode_leases(lease_uid, client_id, device_id, state, deadline, max_deadline)
		values($1, $2, $3, 'active', now() + interval '15 minutes', now() + interval '1 hour')`, tmUID, e.clientID, e.deviceID)
	e.must(err)
	var other int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into clients(name) values($1) returning id`, "JIT moved to "+newUUID()[:8]).Scan(&other))
	gen := e.count(`select policy_gen from jit_brokers where device_id = $1`, e.deviceID)
	e.sent.take()

	// A move within the client is not a client change: refused, and nothing ends.
	err = pgx.BeginFunc(e.ctx, e.a.DB, func(tx pgx.Tx) error {
		_, err := DeviceClientChanged(e.ctx, tx, e.deviceID, e.clientID, e.clientID)
		return err
	})
	if err == nil {
		t.Fatal("a move within the client was taken as a client change")
	}
	if st, _ := e.requestState(waiting); st != "awaiting_approval" {
		t.Fatalf("the waiting request after a move within the client: %s", st)
	}

	// The move.
	var cc *ClientChange
	e.must(pgx.BeginFunc(e.ctx, e.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(e.ctx, `update devices set client_id = $2 where id = $1`, e.deviceID, other); err != nil {
			return err
		}
		var err error
		cc, err = DeviceClientChanged(e.ctx, tx, e.deviceID, e.clientID, other)
		return err
	}))
	AfterClientChange(e.ctx, cc)
	fs := e.sent.take()
	flagged := func(id int64) bool {
		return e.count(`select count(*) from jit_requests where id = $1 and 'device_client_changed' = any(flags)`, id) == 1
	}
	if st, reason := e.requestState(waiting); st != "canceled" || reason != "device_client_changed" || !flagged(waiting) {
		t.Fatalf("the waiting request: %s %s, flagged %v", st, reason, flagged(waiting))
	}
	for _, id := range []int64{redeemable, reserved} {
		st, reason := e.decisionOf(id)
		rst, _ := e.requestState(id)
		if st != "revoked" || reason != "device_client_changed" || rst != "canceled" || !flagged(id) {
			t.Fatalf("approval %d: %s %s, request %s, flagged %v", id, st, reason, rst, flagged(id))
		}
	}
	if n := e.count(`select count(*) from jit_grants where id = any($1::text[]::uuid[]) and state = 'invalidated'`,
		[]string{g["grant_id"].(string), rg["grant_id"].(string)}); n != 2 {
		t.Fatalf("%d of the 2 grants out were invalidated", n)
	}
	grantRevoked, renewalRevoked, leaseRevoked, tmRevoked := false, false, false, false
	for _, r := range framesFor(fs, "revoke") {
		if r["reason"] != clientChangedNotice {
			t.Fatalf("a revoke frame carries %q, want the phrase %q: %v", r["reason"], clientChangedNotice, r)
		}
		switch {
		case r["scope"] == "grant" && r["id"] == g["grant_id"]:
			grantRevoked = true
		case r["scope"] == "grant" && r["id"] == rg["grant_id"]:
			renewalRevoked = true
		case r["scope"] == "lease" && r["id"] == lid:
			leaseRevoked = r["urgent"] == false
		case r["scope"] == "lease" && r["id"] == tmUID:
			tmRevoked = r["urgent"] == false
		}
	}
	if !grantRevoked || !renewalRevoked || !leaseRevoked || !tmRevoked {
		t.Fatalf("revocations: grant %v, renewal %v, lease %v, Technician Mode %v: %v", grantRevoked, renewalRevoked, leaseRevoked, tmRevoked, kinds(fs))
	}
	states := 0
	for _, rs := range framesFor(fs, "request_state") {
		if rs["state"] == "canceled" && rs["reason_code"] == "device_client_changed" {
			states++
		}
	}
	if states < 3 {
		t.Fatalf("%d canceled request states sent, want 3: %v", states, kinds(fs))
	}
	// The lease stores the phrase: resendRevocations sends the stored reason again when the agent reconnects.
	if n := e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and revoke_requested_at is not null
		and revoke_reason = $3 and not revoke_urgent`, e.deviceID, lid, clientChangedNotice); n != 1 {
		t.Fatal("the lease was not asked to end")
	}
	if n := e.count(`select count(*) from jit_techmode_leases where lease_uid = $1 and state = 'ended' and end_reason = 'device_client_changed'`,
		tmUID); n != 1 {
		t.Fatal("the Technician Mode lease did not end")
	}
	if after := e.count(`select policy_gen from jit_brokers where device_id = $1`, e.deviceID); after <= gen {
		t.Fatalf("the device was not marked: generation %d -> %d", gen, after)
	}
	if n := e.events("device.client_changed"); n != 1 {
		t.Fatalf("%d device.client_changed events", n)
	}
	// The agent's connection still names the old client: the lease's report that it is closing is recorded under the
	// new one.
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g4["grant_id"], "local_id": "M4", "attempt_id": att["attempt_id"],
		"state": "closing"}))
	var last int64
	e.must(e.a.DB.QueryRow(e.ctx, `select client_id from jit_events where device_id = $1 and lease_uid = $2 and kind = 'lease.closing'`,
		e.deviceID, lid).Scan(&last))
	if last != other {
		t.Fatalf("a report after the move was recorded under client %d, want %d", last, other)
	}
	e.sent.take()

	// Review W1P3-N1: a lease first reported after the move, from an approval of the old client already used, is asked
	// to end as the move would have: not urgent, with the phrase on the wire and stored, and the code in the event, under
	// the new client. A second report inside its grace draws nothing more.
	l5 := newUUID()
	l5Body := leaseBodyV2(map[string]any{"lease_id": l5, "grant_id": g5["grant_id"], "local_id": "M5", "attempt_id": att5["attempt_id"]})
	revokeOf := func(fs []map[string]any, uid string) map[string]any {
		for _, r := range framesFor(fs, "revoke") {
			if r["scope"] == "lease" && r["id"] == uid {
				return r
			}
		}
		return nil
	}
	if r := revokeOf(e.up("lease", l5Body), l5); r == nil || r["urgent"] != false || r["reason"] != clientChangedNotice {
		t.Fatalf("a lease of the old client first reported after the move: %v", r)
	}
	if n := e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and revoke_requested_at is not null
		and revoke_reason = $3 and not revoke_urgent`, e.deviceID, l5, clientChangedNotice); n != 1 {
		t.Fatal("the lease first reported after the move was not asked to end")
	}
	if n := e.count(`select count(*) from jit_events where device_id = $1 and lease_uid = $2 and kind = 'lease.revoke_requested'
		and client_id = $3 and body::jsonb->'data'->>'reason' = $4 and body::jsonb->'data'->>'urgent' = 'false'`,
		e.deviceID, l5, other, clientChangedReason); n != 1 {
		t.Fatalf("%d lease.revoke_requested events with the code for the lease first reported after the move", n)
	}
	if r := revokeOf(e.up("lease", l5Body), l5); r != nil || e.alert(staleAlertKey(l5)) != nil {
		t.Fatalf("the lease reported again inside its grace: %v", r)
	}
	la := newUUID()
	if r := revokeOf(e.up("lease", leaseBodyV2(map[string]any{"lease_id": la, "local_id": "MA"})), la); r == nil || r["urgent"] != false ||
		r["reason"] != clientChangedNotice {
		t.Fatalf("a lease of the old client's local approval first reported after the move: %v", r)
	}
	// A Technician Mode lease of the old client the move did not end (made as it committed), first reported after it.
	tmLate := newUUID()
	_, err = e.a.DB.Exec(e.ctx, `insert into jit_techmode_leases(lease_uid, client_id, device_id, state, deadline, max_deadline)
		values($1, $2, $3, 'active', now() + interval '15 minutes', now() + interval '1 hour')`, tmLate, e.clientID, e.deviceID)
	e.must(err)
	if r := revokeOf(e.up("lease", leaseBodyV2(map[string]any{"lease_id": tmLate, "kind": "techmode"})), tmLate); r == nil ||
		r["urgent"] != false || r["reason"] != clientChangedNotice {
		t.Fatalf("a Technician Mode lease of the old client first reported after the move: %v", r)
	}
	// The Technician Mode lease the move ended, reported for the first time: inside the move's grace, nothing more.
	if r := revokeOf(e.up("lease", leaseBodyV2(map[string]any{"lease_id": tmUID, "kind": "techmode"})), tmUID); r != nil ||
		e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and revoke_urgent`, e.deviceID, tmUID) != 0 {
		t.Fatalf("the Technician Mode lease the move ended, first reported after it: %v", r)
	}

	// Review W1P3-N2: a request stored under the old client as the move committed (made here by moving a request of
	// the new client back), and an approval of one, are closed by the worker pass, flagged; the new client's are not.
	keep := e.waiting("M6", sum("6"))
	stale := e.waiting("M7", sum("7"))
	staleApproved := e.waiting("M8", sum("8"))
	e.approve(staleApproved)
	keepApproved := e.waiting("M9", sum("9"))
	e.approve(keepApproved)
	if st, _ := e.decisionOf(staleApproved); st != "redeemable" {
		t.Fatalf("M8's approval under the new client: %s", st)
	}
	canceledSent := func(fs []map[string]any) (n int) {
		for _, rs := range framesFor(fs, "request_state") {
			if rs["state"] == "canceled" {
				n++
			}
		}
		return n
	}
	// First a waiting request alone, then an approval alone: the pass finds each kind by itself.
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set client_id = $2 where id = $1`, stale, e.clientID)
	e.must(err)
	e.sent.take()
	e.m.movedLeftovers(e.ctx)
	fs = e.sent.take()
	if st, reason := e.requestState(stale); st != "canceled" || reason != "device_client_changed" || !flagged(stale) || canceledSent(fs) != 1 {
		t.Fatalf("the request left under the old client: %s %s, flagged %v, %d canceled sent", st, reason, flagged(stale), canceledSent(fs))
	}
	if st, _ := e.decisionOf(staleApproved); st != "redeemable" {
		t.Fatalf("the new client's approval of M8, before it is moved back: %s", st)
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set client_id = $2 where id = $1`, staleApproved, e.clientID)
	e.must(err)
	_, err = e.a.DB.Exec(e.ctx, `update jit_decisions set client_id = $2 where request_id = $1`, staleApproved, e.clientID)
	e.must(err)
	e.m.movedLeftovers(e.ctx)
	fs = e.sent.take()
	if st, _ := e.decisionOf(staleApproved); st != "revoked" || !flagged(staleApproved) || canceledSent(fs) != 1 {
		t.Fatalf("the approval left under the old client: %s, flagged %v, %d canceled sent", st, flagged(staleApproved), canceledSent(fs))
	}
	if st, _ := e.requestState(keep); st != "awaiting_approval" || flagged(keep) {
		t.Fatalf("the new client's waiting request: %s", st)
	}
	if st, _ := e.decisionOf(keepApproved); st != "redeemable" {
		t.Fatalf("the new client's approval: %s", st)
	}
	e.m.movedLeftovers(e.ctx)
	if fs := e.sent.take(); canceledSent(fs) != 0 {
		t.Fatalf("a pass with nothing left of the old client sent: %v", kinds(fs))
	}

	// Review W1M-N1: a lease stored under the old client at the instant of the move (its report read just before), never
	// asked to end and silent since, is asked by the pass as the move asks: not urgent, the phrase on the wire and
	// stored, the code in the event under the lease's own client. The lease the move asked keeps its first ask, and an
	// open lease of the new client is left alone; a second pass sends nothing.
	addLease := func(client int64) string {
		uid := newUUID()
		_, err := e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state)
			values($1, $2, $3, 'app', 'managed_launch', 'active')`, uid, client, e.deviceID)
		e.must(err)
		return uid
	}
	askedAt := func(uid string) (at time.Time) {
		e.must(e.a.DB.QueryRow(e.ctx, `select revoke_requested_at from jit_leases where device_id = $1 and lease_uid = $2`,
			e.deviceID, uid).Scan(&at))
		return at
	}
	silent, fresh := addLease(e.clientID), addLease(other)
	movedAsked := askedAt(lid)
	e.sent.take()
	e.m.movedLeftovers(e.ctx)
	fs = e.sent.take()
	if r := revokeOf(fs, silent); r == nil || r["urgent"] != false || r["reason"] != clientChangedNotice {
		t.Fatalf("a silent lease of the old client, at the pass: %v", r)
	}
	if n := e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2 and revoke_requested_at is not null
		and revoke_reason = $3 and not revoke_urgent`, e.deviceID, silent, clientChangedNotice); n != 1 {
		t.Fatal("the silent lease of the old client was not asked to end")
	}
	if n := e.count(`select count(*) from jit_events where device_id = $1 and lease_uid = $2 and kind = 'lease.revoke_requested'
		and client_id = $3 and body::jsonb->'data'->>'reason' = $4 and body::jsonb->'data'->>'urgent' = 'false'`,
		e.deviceID, silent, e.clientID, clientChangedReason); n != 1 {
		t.Fatalf("%d lease.revoke_requested events with the code under the old client for the silent lease", n)
	}
	if r := revokeOf(fs, lid); r != nil || !askedAt(lid).Equal(movedAsked) {
		t.Fatalf("the lease the move asked, at the pass: %v, asked %v then %v", r, movedAsked, askedAt(lid))
	}
	if r := revokeOf(fs, fresh); r != nil || e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2
		and revoke_requested_at is null`, e.deviceID, fresh) != 1 {
		t.Fatalf("an open lease of the new client, at the pass: %v", r)
	}
	e.m.movedLeftovers(e.ctx)
	if r := revokeOf(e.sent.take(), silent); r != nil {
		t.Fatalf("a second pass asked the silent lease again: %v", r)
	}

	// Review W1M-N2: the pass goes in device order and, when it reaches its cap, the next one continues after the last
	// device it reached, so a device whose transaction keeps failing has one turn a round. From this device's id, a
	// pass does not reach it and starts over; from just before, a pass of one device reaches it and continues after it.
	cursor := func(set *int64) int64 {
		e.m.mu.Lock()
		defer e.m.mu.Unlock()
		if set != nil {
			e.m.movedCursor = *set
		}
		return e.m.movedCursor
	}
	late := addLease(e.clientID)
	from := e.deviceID
	cursor(&from)
	e.m.movedLeftovers(e.ctx)
	if r := revokeOf(e.sent.take(), late); r != nil || cursor(nil) != 0 {
		t.Fatalf("a pass after this device: revoke %v, cursor %d (want 0, start over)", r, cursor(nil))
	}
	from = e.deviceID - 1
	cursor(&from)
	e.m.movedLeftoversUpTo(e.ctx, 1)
	if r := revokeOf(e.sent.take(), late); r == nil || cursor(nil) != e.deviceID {
		t.Fatalf("a pass of one device from just before this one: revoke %v, cursor %d (want %d)", r, cursor(nil), e.deviceID)
	}
	zero := int64(0)
	cursor(&zero)
}

// TestIntegrationLifecycleHoldBesideMove (review W1M2-N1): counting a prompt whose program was not seen, and putting
// the native route on hold, hold the device's broker row and then store a row for the device, which waits for the
// device's row while a client change holds it strongly and then waits for the broker row. The JIT side waited first,
// so PostgreSQL fails it; its transaction is retried once, after the change commits, so the warning is counted and the
// hold stored, and the alert "could not hold Windows prompts" is not raised.
func TestIntegrationLifecycleHoldBesideMove(t *testing.T) {
	e := newLifeEnv(t, nil)
	var other int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into clients(name) values($1) returning id`, "JIT hold beside "+newUUID()[:8]).Scan(&other))
	t.Cleanup(func() { _, _ = e.a.DB.Exec(context.Background(), `delete from clients where id = $1`, other) })
	u := &upCtx{DeviceID: e.deviceID, ClientID: e.clientID}
	// beside runs store (the JIT side) while a transaction moves the device to client to: the move holds the device's
	// row until store waits on it, then waits for the broker row store holds, then commits.
	beside := func(to int64, store func()) {
		t.Helper()
		tx, err := e.a.DB.Begin(e.ctx)
		e.must(err)
		defer func() { _ = tx.Rollback(e.ctx) }()
		var pid int32
		e.must(tx.QueryRow(e.ctx, `select pg_backend_pid()`).Scan(&pid))
		_, err = tx.Exec(e.ctx, `update devices set client_id = $2 where id = $1`, e.deviceID, to)
		e.must(err)
		done := make(chan struct{})
		go func() { store(); close(done) }()
		deadline := time.Now().Add(10 * time.Second)
		for e.count(`select count(*) from pg_stat_activity s where $1 = any(pg_blocking_pids(s.pid))`, pid) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the JIT side never waited on the device's row")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if _, err := tx.Exec(e.ctx, `select 1 from jit_brokers where device_id = $1 for update`, e.deviceID); err != nil {
			t.Fatalf("the move lost the deadlock (the test did not force the order it needs): %v", err)
		}
		e.must(tx.Commit(e.ctx))
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the JIT side did not finish after the move committed")
		}
	}

	beside(other, func() { e.m.nativeFirstProcessUnseen(e.ctx, u, 0, "") })
	if n := e.count(`select count(*) from jit_native_unseen where device_id = $1`, e.deviceID); n != 1 || e.alert("jit:native-hold-failed") != nil {
		t.Fatalf("a warning counted beside a move: %d stored, hold-failed alert %v", n, e.alert("jit:native-hold-failed"))
	}

	var set bool
	beside(e.clientID, func() { set = e.m.holdNativeRoute(e.ctx, u, 0, "", "", "other.exe", "", "jit:hold-beside") })
	h, err := nativeHoldOf(e.ctx, e.a.DB, e.deviceID)
	e.must(err)
	if !set || h == nil || e.alert("jit:native-hold-failed") != nil {
		t.Fatalf("a hold beside a move: set %v, hold %v, hold-failed alert %v", set, h, e.alert("jit:native-hold-failed"))
	}
}

// TestIntegrationLifecycleLabAlertAndReport covers the B1 review's register items. The lab build alert is resolved
// when a release build arrives with a new key and is accepted, and when the module is removed; accepting a lab
// build's key resolves nothing (W1B1-L1). A register by the approved key records its changed report at once, and a
// key trusted on first use after a retire never speaks with the retired installation's report (W1B1-N1).
func TestIntegrationLifecycleLabAlertAndReport(t *testing.T) {
	labBuildsAllowed.Store(false)
	t.Cleanup(func() { labBuildsAllowed.Store(false); lifeAccessOff.Store(false) })
	e := newLifeEnv(t, nil)
	labCaps := sampleCaps(func(c map[string]any) { c["matrix_rev"] = "2026.12.1-lab" })
	resolves := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		n := 0
		for _, k := range e.resolved {
			if k == labAlertKey {
				n++
			}
		}
		return n
	}
	accept := func(br *fakeBroker, refusal any) {
		t.Helper()
		if code, out := call(t, e.m.approveKey, e.alice, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
			map[string]any{"key_id": KeyID(br.key.Public().(ed25519.PublicKey))}); code != 200 || out["module_refusal"] != refusal {
			t.Fatalf("accept a key: %d refusal %v", code, out["module_refusal"])
		}
		e.sent.take()
	}
	// The approved key registers with the native route no longer certified: the change is recorded with the register.
	changedBefore := e.events("capabilities.changed")
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(sampleCaps(func(c map[string]any) {
		c["routes"].(map[string]any)["native_uac"].(map[string]any)["state"] = "unsupported"
		c["routes"].(map[string]any)["native_uac"].(map[string]any)["reason"] = "uac_setting"
	})))
	e.sent.take()
	if n := e.events("capabilities.changed"); n != changedBefore+1 || e.count(`select count(*) from jit_brokers where device_id = $1
		and capabilities->'routes'->'native_uac'->>'state' = 'unsupported'`, e.deviceID) != 1 {
		t.Fatalf("a register with a changed report: %d capabilities.changed events", n-changedBefore)
	}

	// A lab build installed with a new key and accepted: refused, the alert raised, nothing resolved.
	br2 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.registerCaps(labCaps))
	e.sent.take()
	before := resolves()
	accept(br2, "lab_build")
	if e.alert(labAlertKey) == nil || resolves() != before {
		t.Fatalf("an accepted lab key: alert %v, %d resolves", e.alert(labAlertKey), resolves()-before)
	}
	// A key held with no report (held before the server kept reports): its build is unknown, so accepting it resolves
	// nothing (review W1T3d4c2-N2).
	brU := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, brU.registerCaps(sampleCaps(nil)))
	e.sent.take()
	_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set pending_capabilities = null where device_id = $1`, e.deviceID)
	e.must(err)
	before = resolves()
	if code, out := call(t, e.m.approveKey, e.alice, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
		map[string]any{"key_id": KeyID(brU.key.Public().(ed25519.PublicKey))}); code != 200 {
		t.Fatalf("accept a key held with no report: %d %v", code, out)
	}
	e.sent.take()
	if resolves() != before {
		t.Fatal("accepting a key whose build is unknown resolved the lab alert")
	}
	// A release build with a new key: no register by the lab key follows, so the acceptance resolves the alert.
	br3 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br3.registerCaps(sampleCaps(nil)))
	e.sent.take()
	before = resolves()
	accept(br3, nil)
	if resolves() != before+1 {
		t.Fatal("accepting a release build's key did not resolve the lab alert")
	}
	// The release key turns into a lab build, then the module is removed: the retire resolves the alert.
	HandleUp(e.ctx, e.deviceID, e.clientID, br3.registerCaps(labCaps))
	e.sent.take()
	lifeAccessOff.Store(true)
	before = resolves()
	HandleUp(e.ctx, e.deviceID, e.clientID, br3.envelope("retire", map[string]any{"reason": "uninstall"}))
	e.sent.take()
	if n := e.count(`select count(*) from jit_brokers where device_id = $1 and state = 'retired'`, e.deviceID); n != 1 || resolves() != before+1 {
		t.Fatalf("the module removed: retired %d, %d lab alert resolves", n, resolves()-before)
	}
	// The retire also resolves the alert for too many leases under taken-back local approvals (review W1T3d4c-N2).
	if !e.wasResolved(staleLocalCapAlertKey) {
		t.Fatal("the module removed: the stale local lease alert was not resolved")
	}
	// Admin access on again, a new installation is trusted on first use. One that needs an update stores no report of
	// its own, so the record must not keep the retired installation's.
	lifeAccessOff.Store(false)
	br4 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br4.registerOld())
	e.sent.take()
	if n := e.count(`select count(*) from jit_brokers where device_id = $1 and state = 'approved' and key_id = $2
		and coalesce(capabilities->>'matrix_rev', '') = ''`, e.deviceID, KeyID(br4.key.Public().(ed25519.PublicKey))); n != 1 {
		t.Fatal("a key trusted on first use after a retire kept the retired installation's report")
	}
}

// TestIntegrationLifecyclePolicyGeneration (Tier 3d-4): a change that lands while a bundle pass is building is never
// lost, and never signed as the newest revision. The pass that read the generation before the change signs, stores,
// and sends nothing, and builds again; a device is never counted as holding a current policy while a change is not
// in its bundle. Every writer of the flag bumps the generation, a bundle built from an older generation is stale
// whatever its flag says, and a device that reports a newer revision than the server sent is not current
// (W1T3d3-N6).
func TestIntegrationLifecyclePolicyGeneration(t *testing.T) {
	e := newLifeEnv(t, nil)
	// No background pass: this test drives each pass itself (syncDirty rebuilds only devices that are online).
	e.firstDevice.Store(math.MaxInt64)
	t.Cleanup(func() { policyLoadedHook.Store(nil) })
	e.state()
	row := func() (gen, built int64, dirty bool) {
		t.Helper()
		e.must(e.a.DB.QueryRow(e.ctx, `select policy_gen, policy_gen_built, policy_dirty from jit_brokers where device_id = $1`,
			e.deviceID).Scan(&gen, &built, &dirty))
		return
	}
	appMax := func() int {
		t.Helper()
		b, err := e.m.loadBroker(e.ctx, e.deviceID)
		e.must(err)
		var p wire.Policy
		e.must(json.Unmarshal(b.PolicyStatement, &p))
		return p.Settings.AppMaxS
	}
	ack := func() { // the device acknowledges the newest revision it was sent
		t.Helper()
		_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set policy_revision_acked = policy_revision_sent where device_id = $1`, e.deviceID)
		e.must(err)
	}
	current := func() bool { return e.m.policyCurrent(e.ctx, e.deviceID) }
	setAppMax := func(s int) { // a settings change, then its mark
		t.Helper()
		_, err := e.a.DB.Exec(e.ctx, `insert into jit_settings(client_id, body) values($1, jsonb_build_object('app_max_s', $2::int))
			on conflict ((coalesce(client_id, 0))) do update set body = jit_settings.body || excluded.body`, e.clientID, s)
		e.must(err)
		e.must(e.m.markDirtyDevice(e.ctx, e.deviceID))
	}
	pass := func() {
		t.Helper()
		e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, false))
	}
	policies := func() int { return len(framesFor(e.sent.take(), "policy")) }
	issued := func() int {
		return e.count(`select count(*) from jit_events where device_id = $1 and kind = 'policy.issued'`, e.deviceID)
	}
	// duringPass runs a pass whose first build (or every build, when every is set) loads the configuration and then
	// sees change land before it signs.
	duringPass := func(every bool, change func()) (builds int) {
		t.Helper()
		var n atomic.Int32
		h := func(id int64) {
			if id == e.deviceID && (n.Add(1) == 1 || every) {
				change()
			}
		}
		policyLoadedHook.Store(&h)
		defer policyLoadedHook.Store(nil)
		pass()
		return int(n.Load())
	}
	if !current() {
		t.Fatal("the device's policy is not current at the start")
	}

	// 1. A pass builds 900 s, and 600 s lands while it builds: the 900 s bundle is never signed, stored, or sent, and
	// while the change is not in a bundle the device is not current. The pass builds again and sends 600 s.
	setAppMax(900)
	pass()
	ack()
	e.sent.take()
	issuedBefore := issued()
	var currentMidPass bool
	builds := duringPass(false, func() {
		setAppMax(600)
		currentMidPass = current()
	})
	gen, built, dirty := row()
	if builds != 2 || currentMidPass || appMax() != 600 || dirty || built != gen || policies() != 1 || issued() != issuedBefore+1 {
		t.Fatalf("a change during a pass: %d builds, current mid-pass %v, app_max_s %d, dirty %v, built %d of %d, issued %d",
			builds, currentMidPass, appMax(), dirty, built, gen, issued()-issuedBefore)
	}
	ack()
	if !current() {
		t.Fatal("not current once the rebuilt bundle is acknowledged")
	}

	// 2. A change on every build: after maxPolicyBuilds builds the pass gives up without signing anything. The bundle
	// stays marked and the device is not current, even though it acknowledged every revision it was sent; the next
	// pass builds the last change.
	issuedBefore = issued()
	value := 700
	builds = duringPass(true, func() {
		value += 10
		setAppMax(value)
	})
	gen, built, dirty = row()
	if builds != maxPolicyBuilds || appMax() != 600 || !dirty || built == gen || policies() != 0 || issued() != issuedBefore || current() {
		t.Fatalf("a change on every build: %d builds, app_max_s %d, dirty %v, built %d of %d, %d issued, current %v", builds, appMax(),
			dirty, built, gen, issued()-issuedBefore, current())
	}
	if n := e.events("policy.build_deferred"); n != 1 { // review W1T3d4-N3
		t.Fatalf("giving up recorded %d policy.build_deferred events, want 1", n)
	}
	pass()
	ack()
	if gen, built, dirty = row(); appMax() != value || dirty || built != gen || !current() {
		t.Fatalf("the next pass: app_max_s %d (want %d), dirty %v, built %d of %d, current %v", appMax(), value, dirty, built, gen, current())
	}

	// 3. The same for a pass that finds the bundle unchanged: the first build stores nothing, the second clears the
	// flag, and nothing is sent.
	e.sent.take()
	builds = duringPass(false, func() { e.must(e.m.markDirtyDevice(e.ctx, e.deviceID)) })
	if gen, built, dirty = row(); builds != 2 || dirty || built != gen || policies() != 0 || !current() {
		t.Fatalf("a change during an unchanged pass: %d builds, dirty %v, built %d of %d, current %v", builds, dirty, built, gen, current())
	}

	// 4. An older pass never signs after a newer one: while a pass builds 300 s, 450 s lands and a second pass builds
	// and sends it. The first pass then builds again, finds the bundle unchanged, and sends nothing.
	setAppMax(300)
	e.sent.take()
	issuedBefore = issued()
	duringPass(false, func() {
		setAppMax(450)
		pass()
	})
	gen, built, dirty = row()
	if appMax() != 450 || dirty || built != gen || policies() != 1 || issued() != issuedBefore+1 {
		t.Fatalf("an older pass after a newer one: app_max_s %d, dirty %v, built %d of %d, %d issued", appMax(), dirty, built, gen,
			issued()-issuedBefore)
	}
	ack()

	// 5. Every writer of the flag bumps the generation. The bundle is then marked, or already rebuilt from the new
	// generation by the change itself (accepting a key builds a bundle for it).
	bumps := func(what string, change func()) {
		t.Helper()
		before, _, _ := row()
		change()
		if after, built, dirty := row(); after <= before || (!dirty && built != after) {
			t.Fatalf("%s: generation %d -> %d, built %d, dirty %v", what, before, after, built, dirty)
		}
	}
	bumps("a client's change", func() { e.must(e.m.markDirty(e.clientID)) })
	bumps("a capability change", func() { e.must(e.m.markDirtyDevice(e.ctx, e.deviceID)) })
	bumps("a changed capability report", func() {
		raw, err := json.Marshal(sampleCaps(func(c map[string]any) { c["matrix_rev"] = "2026.12.9-generation" }))
		e.must(err)
		changed, err := e.m.storeCapabilities(e.ctx, e.deviceID, raw)
		e.must(err)
		if !changed {
			t.Fatal("the capability report did not change")
		}
	})
	emergency := func(action string) {
		t.Helper()
		if code, out := call(t, e.m.emergency, e.alice, "POST", nil, map[string]any{"action": action, "device_id": e.deviceID,
			"reason": "generation test"}); code != 200 {
			t.Fatalf("%s: %d %v", action, code, out)
		}
	}
	bumps("a halt", func() { emergency("halt") })
	bumps("a resume", func() { emergency("resume") })
	bumps("keepDirty", func() { e.must(e.m.keepDirty(e.ctx, e.deviceID)) })
	bumps("a background mark", func() { e.m.markBackground(e.clientID) })
	bumps("an exported device mark", func() { e.must(MarkDevices(e.ctx, e.a.DB, []int64{e.deviceID})) })

	// 6. A bundle built from an older generation is stale whatever its flag says: not current, and rebuilt by the wait
	// for an acknowledgment, by the background pass, and by a state report.
	pass()
	ack()
	stale := func() {
		t.Helper()
		_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set policy_dirty = false, policy_gen = policy_gen + 1 where device_id = $1`, e.deviceID)
		e.must(err)
	}
	rebuilt := func(by string) {
		t.Helper()
		if gen, built, dirty := row(); dirty || built != gen {
			t.Fatalf("%s did not rebuild a stale bundle: dirty %v, built %d of %d", by, dirty, built, gen)
		}
	}
	stale()
	if current() {
		t.Fatal("a bundle built from an older generation counts as current")
	}
	if _, err := e.m.awaitPolicyAck(e.ctx, e.deviceID, 0); err != nil {
		t.Fatalf("the wait for an acknowledgment of a stale bundle: %v", err)
	}
	rebuilt("the wait for an acknowledgment")
	ack()
	stale()
	e.firstDevice.Store(e.deviceID)
	e.m.syncDirty()
	e.firstDevice.Store(math.MaxInt64)
	rebuilt("the background pass")
	ack()
	stale()
	e.state()
	rebuilt("a state report")
	ack()

	// 7. A device that holds a newer revision than the server sent (a restored database) is not current, and a pass
	// signs it a new revision rather than resending the stored one (review W1T3d3-N6).
	_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set policy_revision_acked = policy_revision_sent + 1 where device_id = $1`, e.deviceID)
	e.must(err)
	sentBefore := e.count(`select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID)
	if why, err := e.m.awaitPolicyAck(e.ctx, e.deviceID, 0); err != nil || !strings.Contains(why, "newer than") || current() {
		t.Fatalf("a device ahead of the server: %q %v, current %v", why, err, current())
	}
	e.sent.take()
	pass()
	if sent := e.count(`select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID); sent <= sentBefore || policies() != 1 {
		t.Fatalf("a device ahead of the server: revision %d after %d", sent, sentBefore)
	}
	ack()
	if !current() {
		t.Fatal("not current once the new revision is acknowledged")
	}
	// The same from a state report (review W1T3d4-N1): raising the revision sent to the device's marks in the same
	// update, so a pass that then failed would leave the device not current.
	genBefore, _, _ := row()
	sentBefore = e.count(`select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID)
	e.up("state", map[string]any{"policy_revision": sentBefore + 5, "policy_status": "ok", "online": true, "halted": false,
		"supervisor": "running", "clock": map[string]any{"rollback_detected": false}})
	if gen, _, _ := row(); gen <= genBefore {
		t.Fatalf("a state report ahead of the server: generation %d -> %d", genBefore, gen)
	}
	if sent := e.count(`select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID); sent <= sentBefore+5 {
		t.Fatalf("a state report ahead of the server: revision %d, device %d", sent, sentBefore+5)
	}
	ack()
	// A bundle signed bundleMaxAge ago less 30 seconds is signed again when marked (review W1T3d4-N5): the worker marks
	// at bundleMaxAge by the database's clock, and every such mark signs.
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set policy_issued_at = now() - interval '7 hours 59 minutes 30 seconds' where device_id = $1`,
		e.deviceID)
	e.must(err)
	sentBefore = e.count(`select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID)
	e.sent.take()
	e.must(MarkDevices(e.ctx, e.a.DB, []int64{e.deviceID}))
	pass()
	if sent := e.count(`select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID); sent != sentBefore+1 || policies() != 1 {
		t.Fatalf("an old bundle marked: revision %d after %d", sent, sentBefore)
	}
	ack()

	// 8. Accepting a changed key bumps the generation: the bundle is addressed to the key. The key is held with no
	// capability report (held before migration 0168), so storing the report, which marks too, does not run.
	br2 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.registerCaps(sampleCaps(nil)))
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set pending_capabilities = null where device_id = $1`, e.deviceID)
	e.must(err)
	bumps("accepting a changed key", func() {
		if code, out := call(t, e.m.approveKey, e.alice, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
			map[string]any{"key_id": KeyID(br2.key.Public().(ed25519.PublicKey))}); code != 200 {
			t.Fatalf("accept the key: %d %v", code, out)
		}
	})
}

// raisedCount is how many times an alert with the key was raised in this test.
func (e *lifeEnv) raisedCount(key string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, al := range e.raised {
		if al.Key == key {
			n++
		}
	}
	return n
}

// nativeOwn is a native request for a prompt and, given the request's id, the broker's attempt for it, with a manifest
// digest of their own so that two open prompts never join one case.
func (e *lifeEnv) nativeOwn(local, class string) (map[string]any, func(requestID int64) map[string]any) {
	attID, promptID := newUUID(), newUUID()
	h := sha256.Sum256([]byte(e.t.Name() + "/" + local))
	digest := hex.EncodeToString(h[:])
	req := e.nativeRequest(local, attID, promptID, class, "program", true)
	req["manifest_digest"] = digest
	return req, func(requestID int64) map[string]any {
		b := e.nativeAttempt(local, requestID, attID, promptID, class)
		b["manifest_digest"] = digest
		return b
	}
}

// TestIntegrationLifecycleNativeNoExchange (C6): a native lease that ended before its exchange was prepared is reported
// with exchange null (making the account failed, or a close, revoke, halt, or route-off came first). The server records
// the lease, its account, and its closure, an unverified one included, and spends nothing: no credential left the
// broker. Only a native lease may carry an exchange.
func TestIntegrationLifecycleNativeNoExchange(t *testing.T) {
	e := newLifeEnv(t, nil)
	now := time.Now().UTC().Format(time.RFC3339)
	release := func(local string) (int64, map[string]any, map[string]any) {
		t.Helper()
		req, att := e.nativeOwn(local, "displayed")
		rs := find(e.up("request", req), "request_state")
		if rs == nil || rs["state"] != "awaiting_approval" {
			t.Fatalf("native request %s: %v", local, rs)
		}
		id := int64(rs["request_id"].(float64))
		if code, out := e.decide(e.alice, id, map[string]any{"action": "approve", "acknowledge_no_verified_publisher": true}); code != 200 {
			t.Fatalf("approve %s: %d %v", local, code, out)
		}
		a := att(id)
		g := e.grant(e.up("attempt", a))
		if g == nil {
			t.Fatalf("no grant for %s", local)
		}
		return id, g, a
	}
	leaseRow := func(lid string) (state, route string, exchange *string, verified *bool) {
		t.Helper()
		e.must(e.a.DB.QueryRow(e.ctx, `select state, coalesce(route, ''), exchange::text, verified from jit_leases where device_id = $1 and lease_uid = $2`,
			e.deviceID, lid).Scan(&state, &route, &exchange, &verified))
		return
	}

	// 1. Making the account went wrong and its removal failed: an unverified closure with the account.
	id1, g1, a1 := release("X1")
	lid1 := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid1, "grant_id": g1["grant_id"], "local_id": "X1", "attempt_id": a1["attempt_id"],
		"kind": "native", "route": "native_uac", "state": "closure_unverified", "exchange": nil, "workload": nil,
		"account": map[string]any{"sid": "S-1-5-21-1-2-3-2001", "name": "itkj-tmp-x1", "state": "delete_failed"},
		"access": map[string]any{"checks": []any{map[string]any{"check": "account_disabled", "result": "fail", "detail": "the account could not be disabled"}},
			"closed_at": now},
		"disposal": map[string]any{"state": "pending", "steps": []any{}, "updated_at": now}}))
	if st, route, ex, verified := leaseRow(lid1); st != "closure_unverified" || route != "native_uac" || ex != nil || verified == nil || *verified {
		t.Fatalf("native lease without an exchange: state %s, route %s, exchange %v, verified %v", st, route, ex, verified)
	}
	if n := e.count(`select count(*) from jit_temp_accounts where device_id = $1 and lease_uid = $2 and sid = 'S-1-5-21-1-2-3-2001'
		and state = 'delete_failed'`, e.deviceID, lid1); n != 1 {
		t.Fatalf("the lease's account was not recorded")
	}
	if al := e.alert("jit:lease:" + lid1); al == nil {
		t.Fatalf("an unverified closure without an exchange raised no alert")
	}
	if e.alert("jit:native-ungranted:"+lid1) != nil || e.events("lease.closure_unverified") != 1 || e.events("lease.malformed") != 0 {
		t.Fatalf("native lease without an exchange: ungranted %v, %d closure events, %d malformed", e.alert("jit:native-ungranted:"+lid1),
			e.events("lease.closure_unverified"), e.events("lease.malformed"))
	}
	if st, _ := e.decisionOf(id1); st == "spent" {
		t.Fatalf("a lease that never released a credential spent the approval")
	}

	// 2. Closed before the account was made, every check passing: a verified closure, no alert.
	_, g2, a2 := release("X2")
	lid2 := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid2, "grant_id": g2["grant_id"], "local_id": "X2", "attempt_id": a2["attempt_id"],
		"kind": "native", "route": "native_uac", "state": "access_closed", "exchange": nil, "workload": nil, "access": closedAccess()}))
	if st, _, ex, verified := leaseRow(lid2); st != "access_closed" || ex != nil || verified == nil || !*verified {
		t.Fatalf("closed native lease without an exchange: state %s, exchange %v, verified %v", st, ex, verified)
	}
	if e.alert("jit:lease:"+lid2) != nil {
		t.Fatalf("a verified closure raised an alert")
	}

	// 3. An exchange on another route is still malformed: nothing recorded.
	lid3 := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid3, "kind": "app", "route": "managed_launch",
		"exchange": map[string]any{"state": "prepared", "prepared_at": now, "released_at": nil, "authenticated_at": nil, "started_at": nil,
			"credential_closed_at": nil, "reason_code": nil}}))
	if n := e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid3); n != 0 || e.events("lease.malformed") != 1 {
		t.Fatalf("a managed lease with an exchange: %d rows, %d malformed", n, e.events("lease.malformed"))
	}

	// 4. A native lease reported active, or with a workload, while it has no exchange (review T2N1): an honest broker
	// sends neither, so it is malformed and nothing is recorded.
	workload := map[string]any{"state": "running", "first_process": map[string]any{"pid": 5300, "image": `C:\Users\pat\Downloads\setup.exe`,
		"created_at": now, "matches": true}, "ended_at": nil, "untracked": []any{}}
	for i, body := range []map[string]any{
		{"state": "active", "exchange": nil, "workload": nil},
		{"state": "closing", "exchange": nil, "workload": workload},
	} {
		lid := newUUID()
		body["lease_id"], body["kind"], body["route"] = lid, "native", "native_uac"
		e.up("lease", leaseBodyV2(body))
		if n := e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid); n != 0 || e.events("lease.malformed") != 2+i {
			t.Fatalf("native lease %d without an exchange (%v): %d rows, %d malformed", i+1, body["state"], n, e.events("lease.malformed"))
		}
	}

	// 5. A closure reported unverified with the account disabled (major), then with the account unknown (critical).
	// The account list keeps unknown (review W1T3a-L1), and every report raises the alert at its own severity, so the
	// alert hook replaces the open major alert with a critical one (review W1T3a-L2). The replacement is the RMM
	// module's, in one transaction (review W1T3d2-L2, tested in rmm's TestJitAlertEscalation); the JIT module never
	// resolves the alert itself, which could leave none open. The hooks here record each raise.
	var calls []string
	h := getHooks()
	h.RaiseAlert = func(_ context.Context, al Alert) bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		if strings.HasPrefix(al.Key, "jit:lease:") {
			calls = append(calls, al.Severity)
		}
		e.raised = append(e.raised, al)
		return true
	}
	h.ResolveAlert = func(_ context.Context, _ int64, key, _ string) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.resolved = append(e.resolved, key)
	}
	SetHooks(h)
	_, g5, a5 := release("X5")
	lid5 := newUUID()
	key5 := "jit:lease:" + lid5
	report := func(account string) {
		t.Helper()
		e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid5, "grant_id": g5["grant_id"], "local_id": "X5", "attempt_id": a5["attempt_id"],
			"kind": "native", "route": "native_uac", "state": "closure_unverified", "exchange": nil, "workload": nil,
			"account": map[string]any{"sid": "S-1-5-21-1-2-3-2005", "name": "itkj-tmp-x5", "state": account},
			"access": map[string]any{"checks": []any{map[string]any{"check": "account_disabled", "result": "pass", "detail": "disabled"}},
				"closed_at": now},
			"disposal": map[string]any{"state": "pending", "steps": []any{}, "updated_at": now}}))
	}
	raisedAs := func() string {
		e.mu.Lock()
		defer e.mu.Unlock()
		return strings.Join(calls, " ")
	}
	accountState := func() string {
		t.Helper()
		var st string
		e.must(e.a.DB.QueryRow(e.ctx, `select state from jit_temp_accounts where device_id = $1 and lease_uid = $2`, e.deviceID, lid5).Scan(&st))
		return st
	}
	report("disabled")
	report("disabled")
	if got := raisedAs(); got != "major major" || accountState() != "disabled" {
		t.Fatalf("an unverified closure, account disabled: raised %q, account %s", got, accountState())
	}
	report("unknown")
	if got := raisedAs(); got != "major major critical" || accountState() != "unknown" {
		t.Fatalf("an unverified closure, account unknown: raised %q, account %s", got, accountState())
	}
	// A later, less severe report is raised at its own severity; the hook leaves the critical alert open.
	report("disabled")
	if got := raisedAs(); got != "major major critical major" || e.wasResolved(key5) {
		t.Fatalf("a less severe report after a critical one: raised %q, resolved by the JIT module %v", got, e.wasResolved(key5))
	}
}

// TestIntegrationLifecycleNativeServer: the server's checks on the native route: the route kept when an approval is
// rechecked at signing, renewal of the work a prompt started, the RMM policy's switch, D21 for a prompt's command
// line, and the file evidence a broker sends with a prompt (D21, D27, section 11.5).
func TestIntegrationLifecycleNativeServer(t *testing.T) {
	// The managed launch route is off on this device; only the native route is certified. A recheck that lost the
	// request's route would evaluate the prompt as a managed launch and refuse it.
	e := newLifeEnv(t, sampleCaps(func(c map[string]any) {
		ml := c["routes"].(map[string]any)["managed_launch"].(map[string]any)
		ml["state"], ml["reason"] = "off", "policy"
	}))
	now := func() string { return time.Now().UTC().Format(time.RFC3339) }
	open := func(local string, edit func(map[string]any)) (int64, func() map[string]any) {
		t.Helper()
		req, att := e.nativeOwn(local, "displayed")
		if edit != nil {
			edit(req)
		}
		rs := find(e.up("request", req), "request_state")
		if rs == nil || rs["state"] != "awaiting_approval" {
			t.Fatalf("native request %s: %v", local, rs)
		}
		id := int64(rs["request_id"].(float64))
		return id, func() map[string]any { return att(id) }
	}

	// 1. The precheck at approval and the recheck at signing both see the native route.
	id, att := open("K1", nil)
	e.approve(id)
	a1 := att()
	fs := e.up("attempt", a1)
	g := e.grant(fs)
	if g == nil || g["route"] != "native_uac" || g["type"] != "native_release" {
		t.Fatalf("native grant after the recheck at signing: %v %v", kinds(fs), attemptStateOf(fs, a1["attempt_id"]))
	}
	e.up("grant_state", grantStateBody(g, "consumed", ""))

	// 2. A renewal extends the running work's deadline on the native route (its recheck keeps the route too), and is
	// refused once the work ended.
	lid := newUUID()
	lease := func(workload string) {
		var ended any
		if workload == "ended" {
			ended = now()
		}
		e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g["grant_id"], "local_id": "K1", "attempt_id": a1["attempt_id"],
			"kind": "native", "route": "native_uac", "exchange": map[string]any{"state": "started", "prepared_at": now(), "released_at": now(),
				"authenticated_at": now(), "started_at": now(), "credential_closed_at": now(), "reason_code": nil},
			"workload": map[string]any{"state": workload, "first_process": map[string]any{"pid": 5200, "image": `C:\Users\pat\Downloads\setup.exe`,
				"created_at": now(), "matches": true}, "ended_at": ended, "untracked": []any{}}}))
	}
	lease("running")
	// The broker saw the sign-in but not the first process (N11): a native warning event on the lease, and the floor's
	// major alert; one warning holds nothing (TestIntegrationLifecycleNativeUnseen covers the floor).
	e.up("event", map[string]any{"category": "native_first_process_unseen", "severity": "warning",
		"message": "The account signed in, but its first process was not seen.", "data": map[string]any{"lease_id": lid}})
	if e.events("native.first_process_unseen") != 1 || e.count(`select count(*) from jit_events where device_id = $1
		and kind = 'native.first_process_unseen' and request_id = $2`, e.deviceID, id) != 1 {
		t.Fatalf("native_first_process_unseen not recorded on the lease's request")
	}
	if al := e.alert(nativeUnseenAlert(e.deviceID)); al == nil || al.Severity != "major" || e.m.nativeHeld(e.ctx, e.deviceID) {
		t.Fatalf("one native_first_process_unseen: alert %+v, held %v", al, e.m.nativeHeld(e.ctx, e.deviceID))
	}
	var leaseRow int64
	e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid).Scan(&leaseRow))
	// 20 minutes: past the test lease's 15-minute deadline (a renewal only extends) and well under the 30-minute limit,
	// which counts the time since the lease started (a slow database must not make the limit answer first).
	renew := func() (int, map[string]any) {
		return call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(leaseRow)}, map[string]any{"minutes": 20})
	}
	if code, out := renew(); code != 200 || out["grant_state"] != "issued" {
		t.Fatalf("renewing a running native lease: %d %v", code, out)
	}
	if rg := e.grant(e.sent.take()); rg == nil || rg["type"] != "renewal" || rg["route"] != "native_uac" || rg["lease_id"] != lid {
		t.Fatalf("native renewal grant: %v", rg)
	}
	lease("ended")
	if code, out := renew(); code != 409 || out["code"] != "grant_refused" {
		t.Fatalf("renewing a native lease whose work ended: %d %v", code, out)
	}

	// 3. The RMM policy turns the native route off (jit.native_uac): an approval given while it was on is not signed,
	// a prompt waiting for a technician cannot be approved, a new prompt is refused, and the policy sweep cancels what
	// is still open on the native route and nothing else (review M2).
	id3, att3 := open("K3", nil)
	e.approve(id3)
	waitID, _ := open("K3w", nil)
	otherID, _ := open("K3o", nil)
	lifeNativeOff.Store(true)
	t.Cleanup(func() { lifeNativeOff.Store(false) })
	a3 := att3()
	fs = e.up("attempt", a3)
	if st := attemptStateOf(fs, a3["attempt_id"]); e.grant(fs) != nil || st == nil || st["reason_code"] != "unsupported_route" {
		t.Fatalf("an attempt with the native route off in the RMM policy: %v %v", kinds(fs), st)
	}
	req4, _ := e.nativeOwn("K4", "displayed")
	if rs := find(e.up("request", req4), "request_state"); rs == nil || rs["state"] != "denied" || rs["reason_code"] != "unsupported_route" {
		t.Fatalf("a native request with the native route off in the RMM policy: %v", rs)
	}
	if code, out := e.decide(e.alice, waitID, map[string]any{"action": "approve"}); code != 409 || out["code"] != "native_route_off" {
		t.Fatalf("approving a native prompt with the native route off in the RMM policy: %d %v", code, out)
	}
	// The sweep's scope: a request on another route stays (its route set by hand: managed launches are off here).
	_, err := e.a.DB.Exec(e.ctx, `update jit_requests set route = 'managed_launch' where id = $1`, otherID)
	e.must(err)
	if unknown := e.m.applyPolicyOff(e.ctx, e.deviceID); unknown {
		t.Fatalf("the lifecycle policy hook was not resolved")
	}
	if st, reason := e.requestState(waitID); st != "canceled" || reason != "policy_denied" {
		t.Fatalf("a waiting native prompt after the sweep with the native route off: %s %s", st, reason)
	}
	if st, _ := e.decisionOf(id3); st == "redeemable" || st == "reserved" {
		t.Fatalf("a native approval stayed open after the sweep with the native route off: %s", st)
	}
	if st, _ := e.requestState(otherID); st != "awaiting_approval" {
		t.Fatalf("the native-only sweep touched a request on another route: %s", st)
	}
	if n := e.count(`select count(*) from jit_events where request_id = $1 and kind = 'request.canceled'
		and body::jsonb->'data'->>'why' = $2`, waitID, nativeOffReason); n != 1 {
		t.Fatalf("%d request.canceled events naming the native switch", n)
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set route = 'native_uac' where id = $1`, otherID)
	e.must(err)
	lifeNativeOff.Store(false)

	// 4. D21: a prompt whose command line is cut or redacted for the approver needs admin access security, also for a
	// request recorded before needs_security covered native prompts. The command line stays hidden from the others.
	h := sha256.Sum256([]byte(e.t.Name() + "/K5/" + now()))
	sum := hex.EncodeToString(h[:]) // a digest of its own: the block below must not touch other tests' rows
	id5, _ := open("K5", func(r map[string]any) {
		args := map[string]any{"exact": "/S /KEY=4F2A-99C1", "display": "/S /KEY=*********", "redacted": 1, "truncated": false, "exact_length": 17}
		ev := evidenceFor(sum, "")
		ev["arguments"] = args
		r["evidence"] = ev
		r["native"].(map[string]any)["observation"].(map[string]any)["arguments"] = args
	})
	var flags []string
	var needsSecurity bool
	var stored string
	e.must(e.a.DB.QueryRow(e.ctx, `select flags, needs_security, coalesce(sha256, '') from jit_requests where id = $1`, id5).
		Scan(&flags, &needsSecurity, &stored))
	if !slices.Contains(flags, "arguments_redacted") || !needsSecurity {
		t.Fatalf("a native request with a redacted command line: flags %v, needs_security %v", flags, needsSecurity)
	}
	// The broker opened the file the prompt named: the request keeps the file's evidence and digest.
	if stored != sum {
		t.Fatalf("native request with file evidence stored digest %q", stored)
	}
	carol := *e.alice
	carol.Perms = map[string]bool{"jit.view": true, "jit.approve": true, "jit.policy": true}
	carol.Role = "technician"
	_, detail := call(t, e.m.getRequest, &carol, "GET", map[string]string{"id": fmt.Sprint(id5)}, nil)
	shown := detail["native"].(map[string]any)["observation"].(map[string]any)["arguments"].(map[string]any)
	if _, ok := shown["exact"]; ok || shown["exact_hidden"] != true || strings.Contains(fmt.Sprint(detail), "4F2A-99C1") {
		raw, _ := json.Marshal(detail)
		t.Fatalf("the prompt's exact command line shown without admin access security: %v %s", shown, raw)
	}
	if code, _ := e.decide(&carol, id5, map[string]any{"action": "approve"}); code != 403 {
		t.Fatalf("approving a redacted native prompt without admin access security: %d", code)
	}
	// approve_needs_security (review W7R-L2): the list and the record say whether approving needs admin access
	// security, for any reason the approval checks, whoever reads them.
	approveFlag := func(step string, id int64, want bool) {
		t.Helper()
		code, one := call(t, e.m.getRequest, &carol, "GET", map[string]string{"id": fmt.Sprint(id)}, nil)
		if code != 200 {
			t.Fatalf("%s: get request %d: %d %v", step, id, code, one)
		}
		code, list := callPath(t, e.m.listRequests, &carol, "GET", fmt.Sprintf("/api/v1/jit/requests?device_id=%d&limit=500", e.deviceID), nil, nil)
		if code != 200 {
			t.Fatalf("%s: list requests: %d %v", step, code, list)
		}
		var listed map[string]any
		for _, it := range list["items"].([]any) {
			if row := it.(map[string]any); row["id"] == float64(id) {
				listed = row
			}
		}
		if one["approve_needs_security"] != want || listed == nil || listed["approve_needs_security"] != want {
			t.Fatalf("%s: approve_needs_security of request %d: record %v, list %v; want %v", step, id, one["approve_needs_security"],
				listed["approve_needs_security"], want)
		}
	}
	approveFlag("a redacted prompt sent to security review", id5, true)
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set needs_security = false where id = $1`, id5)
	e.must(err)
	if code, _ := e.decide(&carol, id5, map[string]any{"action": "approve"}); code != 403 {
		t.Fatalf("approving a redacted native prompt recorded without needs_security: %d", code)
	}
	approveFlag("a redacted prompt recorded without needs_security", id5, true)
	// A command line read and shown (null arguments are a command line not read, which needs admin access security).
	shownArgs := func(r map[string]any) {
		r["native"].(map[string]any)["observation"].(map[string]any)["arguments"] = map[string]any{"exact": "/S", "display": "/S",
			"redacted": 0, "truncated": false, "exact_length": 2}
	}
	plain, _ := open("K5p", shownArgs)
	approveFlag("a native prompt whose command line is shown", plain, false)
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set needs_security = true where id = $1`, plain)
	e.must(err)
	approveFlag("a native prompt sent to security review", plain, true)
	// The grant built from an approval refuses on the same rule (the issuer's own check, behind the approval's): an
	// approval by a technician without admin access security, given while the command line was shown, gets no grant
	// once the stored prompt reads redacted. The issuer loads the approver from the database, so Dave is a real user.
	var daveRole, daveID int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into roles(name, description, permissions) values($1, 'JIT approver without admin access security',
		array['jit.view', 'jit.approve']) returning id`, "JIT approver "+newUUID()[:8]).Scan(&daveRole))
	e.must(e.a.DB.QueryRow(e.ctx, `insert into users(email, name, password_hash, role_id) values($1, 'Dave', 'x', $2) returning id`,
		"dave-life-"+newUUID()[:8]+"@jit.test", daveRole).Scan(&daveID))
	dave, err := auth.LoadUser(e.ctx, e.a.DB, daveID)
	e.must(err)
	dave.SecondFactor = "totp"
	if !dave.Can("jit.approve") || dave.Can("jit.security") {
		t.Fatalf("Dave's permissions: %v", dave.Perms)
	}
	shownID, shownAtt := open("K5s", shownArgs)
	if code, out := e.decide(dave, shownID, map[string]any{"action": "approve"}); code != 200 {
		t.Fatalf("approving a prompt whose command line is shown, without admin access security: %d %v", code, out)
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set native = jsonb_set(native, '{observation,arguments}',
		'{"exact": "/S /KEY=1", "display": "/S /KEY=*", "redacted": 1, "truncated": false, "exact_length": 9}') where id = $1`, shownID)
	e.must(err)
	approveFlag("a prompt whose stored command line reads redacted", shownID, true)
	sa := shownAtt()
	fs = e.up("attempt", sa)
	if st := attemptStateOf(fs, sa["attempt_id"]); e.grant(fs) != nil || st == nil || st["reason_code"] != "outside_technician_scope" {
		t.Fatalf("a grant for an approval without admin access security of a redacted prompt: %v %v", kinds(fs), st)
	}
	if code, _ := call(t, e.m.ruleDraft, &carol, "POST", map[string]string{"id": fmt.Sprint(id5)}, nil); code != 400 && code != 403 {
		t.Fatalf("a rule drafted from a redacted native prompt: %d", code)
	}
	if code, out := e.decide(e.alice, id5, map[string]any{"action": "approve"}); code != 200 || out["grant_state"] != "none" ||
		out["request"].(map[string]any)["approve_needs_security"] != true {
		t.Fatalf("approving a redacted native prompt with admin access security: %d %v", code, out)
	}

	// 6. Every deny check runs on a native prompt's file evidence (review drift 1): blocking the digest denies the open
	// native approval, and a new prompt for the same file is denied at arrival.
	if code, out := call(t, e.m.emergency, e.alice, "POST", nil, map[string]any{"action": "block_digest", "sha256": sum,
		"client_id": e.clientID, "reason": "test"}); code != 200 || out["requests_denied"] != float64(1) {
		t.Fatalf("blocking the native file's digest: %d %v", code, out)
	}
	if st, reason := e.requestState(id5); st != "denied" {
		t.Fatalf("an approved native request after its digest was blocked: %s %s", st, reason)
	}
	if st, _ := e.decisionOf(id5); st == "redeemable" || st == "reserved" {
		t.Fatalf("the native approval stayed open after its digest was blocked: %s", st)
	}
	req7, _ := e.nativeOwn("K7", "displayed")
	req7["evidence"] = evidenceFor(sum, "")
	if rs := find(e.up("request", req7), "request_state"); rs == nil || rs["state"] != "denied" || rs["reason_code"] != "policy_denied" {
		t.Fatalf("a native prompt for a blocked file: %v", rs)
	}
}

// TestIntegrationLifecycleNativeAutoContinue: continuation auto is read again when the grant is signed (review L4). An
// approval given while the tenant allowed it gets an auto grant; once the tenant turns native_auto_continue off, the
// grant for the same kind of approval asks for the user's own Yes.
func TestIntegrationLifecycleNativeAutoContinue(t *testing.T) {
	e := newLifeEnv(t, sampleCaps(func(c map[string]any) {
		c["routes"].(map[string]any)["native_uac"].(map[string]any)["continuation"] = "auto"
	}))
	setAuto := func(on string) {
		_, err := e.a.DB.Exec(e.ctx, `insert into jit_settings(client_id, body) values($1, jsonb_build_object('native_auto_continue', $2::text))
			on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, e.clientID, on)
		e.must(err)
	}
	setAuto("on")
	grantFor := func(local string, turnOff bool) string {
		t.Helper()
		req, att := e.nativeOwn(local, "displayed")
		rs := find(e.up("request", req), "request_state")
		if rs == nil || rs["state"] != "awaiting_approval" {
			t.Fatalf("native request %s: %v", local, rs)
		}
		id := int64(rs["request_id"].(float64))
		if code, out := e.decide(e.alice, id, map[string]any{"action": "approve", "continuation": "auto"}); code != 200 || out["continuation"] != "auto" {
			t.Fatalf("approving %s with auto: %d %v", local, code, out)
		}
		if turnOff {
			setAuto("off")
		}
		g := e.grant(e.up("attempt", att(id)))
		if g == nil {
			t.Fatalf("no grant for %s", local)
		}
		return fmt.Sprint(g["native"].(map[string]any)["continuation"])
	}
	if c := grantFor("A1", false); c != "auto" {
		t.Fatalf("grant continuation with the setting on: %s", c)
	}
	if c := grantFor("A2", true); c != "user_yes" {
		t.Fatalf("grant continuation after the setting turned off: %s", c)
	}
}

// TestIntegrationLifecycleReviewLows: the WS1 review's low findings that change what the server records: native
// requester fields (L2), grant_state ids (L2), lease process storage (L2), evidence of use holding the slot (L5), and a
// native lease without its grant (L6).
func TestIntegrationLifecycleReviewLows(t *testing.T) {
	e := newLifeEnv(t, nil)
	now := func() string { return time.Now().UTC().Format(time.RFC3339) }
	own := func(local string) string {
		h := sha256.Sum256([]byte(e.t.Name() + "/" + local))
		return hex.EncodeToString(h[:])
	}
	granted := func(local string) (int64, map[string]any, map[string]any) {
		t.Helper()
		sum := own(local)
		id := e.waiting(local, sum)
		e.approve(id)
		att := attemptBody(t, e.a, local, id, e.digest(sum), e.pat)
		g := e.grant(e.up("attempt", att))
		if g == nil {
			t.Fatalf("no grant for %s", local)
		}
		return id, att, g
	}

	// L2: a native request's requester basis and initiator have one value each; anything else is refused.
	for _, c := range []struct{ field, value string }{{"initiator", "user"}, {"requester_basis", "process_token"}} {
		req, _ := e.nativeOwn("R-"+c.field, "displayed")
		req["native"].(map[string]any)[c.field] = c.value
		if rs := find(e.up("request", req), "request_state"); rs == nil || rs["state"] != "canceled" || rs["reason_code"] != "bad_request" {
			t.Fatalf("native request with %s %q: %v", c.field, c.value, rs)
		}
	}

	// L2: grant_state ids are checked before they are recorded; ids other than the grant's own are recorded as a mismatch.
	_, att1, g1 := granted("R1")
	bad := grantStateBody(g1, "consumed", "")
	bad["attempt_id"] = "not an id!"
	e.up("grant_state", bad)
	if e.events("grant.state_malformed") != 1 || e.count(`select count(*) from jit_grants where id = $1::text::uuid and fate is null`, g1["grant_id"]) != 1 {
		t.Fatalf("a grant_state with a malformed attempt id was applied")
	}
	other := grantStateBody(g1, "consumed", "")
	other["slot_id"] = newUUID()
	e.up("grant_state", other)
	if e.events("grant.state_mismatch") != 1 || e.events("grant.consumed") != 1 {
		t.Fatalf("a grant_state naming another slot: %d mismatches, %d consumed", e.events("grant.state_mismatch"), e.events("grant.consumed"))
	}

	// L2: a lease's process and children are stored as cleaned, not as sent.
	lid1 := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid1, "grant_id": g1["grant_id"], "local_id": "R1", "attempt_id": att1["attempt_id"],
		"process":  map[string]any{"pid": 4100, "image": "C:\\Tools\\setup\u0007.exe", "created_at": now(), "extra": "dropped"},
		"children": []any{map[string]any{"pid": 4101, "image": "C:\\Tools\\child\u001b.exe", "note": "dropped"}}}))
	var proc, children string
	e.must(e.a.DB.QueryRow(e.ctx, `select process::text, children::text from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid1).
		Scan(&proc, &children))
	if strings.Contains(proc, "extra") || strings.Contains(proc, `\u0007`) || !strings.Contains(proc, "setup.exe") ||
		strings.Contains(children, "note") || strings.Contains(children, `\u001b`) || !strings.Contains(children, "child.exe") {
		t.Fatalf("lease process stored as sent: %s %s", proc, children)
	}

	// L5: a lease from a grant the device reported void proves it ran: the approval the void freed is spent, and the
	// grant-reuse alert is raised. The in-use-after-revocation alert follows from the worker pass once the broker has
	// held the lease's revoke for revokeHeldFor by the server's clock (review W1T3d4c-L1); the device's start time no
	// longer decides it.
	id2, att2, g2 := granted("R2")
	e.up("grant_state", grantStateBody(g2, "void", ""))
	if st, _ := e.decisionOf(id2); st != "redeemable" {
		t.Fatalf("decision after a void: %s", st)
	}
	lid2 := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid2, "grant_id": g2["grant_id"], "local_id": "R2", "attempt_id": att2["attempt_id"]}))
	if st, reason := e.decisionOf(id2); st != "spent" || reason != "grant_reused" {
		t.Fatalf("decision after a lease from a voided grant: %s %s", st, reason)
	}
	if e.alert("jit:grant-reuse:"+fmt.Sprint(g2["grant_id"])) == nil || e.alert(staleAlertKey(lid2)) != nil {
		t.Fatalf("a lease from a voided grant: grant-reuse alert %v, in-use alert %v", e.alert("jit:grant-reuse:"+fmt.Sprint(g2["grant_id"])),
			e.alert(staleAlertKey(lid2)))
	}
	e.connected(time.Now().Add(-time.Hour))
	e.m.noteFrame(e.deviceID, time.Now().Add(revokeHeldFor+time.Minute)) // a heartbeat
	e.m.revokedInUse(e.ctx, time.Now().Add(revokeHeldFor+time.Minute))
	if e.alert(staleAlertKey(lid2)) == nil {
		t.Fatal("the lease from a voided grant, still in use: no alert from the worker pass")
	}
	e.sent.take()
	if more := attemptBody(t, e.a, "R2", id2, e.digest(own("R2")), e.pat); e.grant(e.up("attempt", more)) != nil {
		t.Fatalf("a second grant on an approval a voided grant already ran")
	}

	// L5: a native release whose lease shows a sign-in cannot free its slot by a void; the approval is spent.
	nreq, natt := e.nativeOwn("R3", "displayed")
	rs := find(e.up("request", nreq), "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" {
		t.Fatalf("native request R3: %v", rs)
	}
	id3 := int64(rs["request_id"].(float64))
	e.approve(id3)
	a3 := natt(id3)
	g3 := e.grant(e.up("attempt", a3))
	if g3 == nil {
		t.Fatalf("no native grant for R3")
	}
	lid3 := newUUID()
	nativeLease := func(lid string, grant, attempt any, state string) map[string]any {
		return leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": grant, "local_id": "R3", "attempt_id": attempt, "kind": "native",
			"route": "native_uac", "exchange": map[string]any{"state": state, "prepared_at": now(), "released_at": now(),
				"authenticated_at": now(), "started_at": nil, "credential_closed_at": now(), "reason_code": nil},
			"workload": map[string]any{"state": "not_started", "first_process": nil, "ended_at": nil, "untracked": []any{}}})
	}
	e.up("lease", nativeLease(lid3, g3["grant_id"], a3["attempt_id"], "authenticated"))
	if e.alert("jit:native-ungranted:"+lid3) != nil {
		t.Fatalf("a native lease with its own grant flagged as ungranted")
	}
	e.up("grant_state", grantStateBody(g3, "void", ""))
	if st, reason := e.decisionOf(id3); st != "spent" || reason != "grant_reused" || e.alert("jit:grant-reuse:"+fmt.Sprint(g3["grant_id"])) == nil {
		t.Fatalf("a native void after a sign-in: decision %s %s", st, reason)
	}

	// L6: a native lease whose credential left the broker without a native_release grant for its attempt.
	for _, c := range []struct {
		grant, attempt any
	}{{nil, newUUID()}, {newUUID(), newUUID()}, {g1["grant_id"], att1["attempt_id"]}, {g3["grant_id"], newUUID()}} {
		lid := newUUID()
		e.up("lease", nativeLease(lid, c.grant, c.attempt, "released"))
		if al := e.alert("jit:native-ungranted:" + lid); al == nil || al.Severity != "critical" {
			t.Fatalf("a native lease with grant %v and attempt %v: alert %v", c.grant, c.attempt, al)
		}
	}
	if n := e.events("native.ungranted"); n != 4 {
		t.Fatalf("%d native.ungranted events", n)
	}
}

// TestIntegrationLifecyclePolicyAck: a grant waits for the device to acknowledge the newest policy (D26). An attempt
// is answered once the device caught up, or stale with connectivity_required when it does not in time; a renewal a
// technician asks for is refused the same way.
func TestIntegrationLifecyclePolicyAck(t *testing.T) {
	e := newLifeEnv(t, nil)
	saved := grantAckWait
	grantAckWait = 600 * time.Millisecond
	t.Cleanup(func() { grantAckWait = saved })
	behind := func() {
		e.sent.acksPolicies(nil)
		_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set policy_revision_acked = policy_revision_sent - 1 where device_id = $1`, e.deviceID)
		e.must(err)
	}
	caughtUp := func() {
		_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set policy_revision_acked = policy_revision_sent where device_id = $1`, e.deviceID)
		e.must(err)
		e.sent.acksPolicies(e.a)
	}
	// wait collects what the server sends from the background until done says so, for at most 5 seconds.
	wait := func(done func([]map[string]any) bool) []map[string]any {
		var all []map[string]any
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if all = append(all, e.sent.take()...); done(all) {
				break
			}
		}
		return all
	}
	sum := strings.Repeat("d", 64)
	id := e.waiting("P1", sum)
	e.approve(id)

	// Behind: no answer at once, then stale for want of connectivity; the approval stays redeemable.
	behind()
	a1 := attemptBody(t, e.a, "P1", id, e.digest(sum), e.pat)
	if fs := e.up("attempt", a1); e.grant(fs) != nil || attemptStateOf(fs, a1["attempt_id"]) != nil {
		t.Fatalf("an attempt while the device is behind on policy was answered at once: %v", kinds(fs))
	}
	fs := wait(func(fs []map[string]any) bool { return attemptStateOf(fs, a1["attempt_id"]) != nil })
	if st := attemptStateOf(fs, a1["attempt_id"]); e.grant(fs) != nil || st == nil || st["state"] != "stale" || st["reason_code"] != "connectivity_required" {
		t.Fatalf("an attempt the device never caught up for: %v %v", kinds(fs), st)
	}
	if st, _ := e.decisionOf(id); st != "redeemable" {
		t.Fatalf("decision after an attempt refused for policy: %s", st)
	}
	if e.events("attempt.refused") < 1 {
		t.Fatalf("no attempt.refused event")
	}

	// Behind, then caught up within the wait: the grant follows.
	a2 := attemptBody(t, e.a, "P1", id, e.digest(sum), e.pat)
	if fs := e.up("attempt", a2); e.grant(fs) != nil {
		t.Fatalf("an attempt while the device is behind on policy got a grant at once")
	}
	caughtUp()
	fs = wait(func(fs []map[string]any) bool { return e.grant(fs) != nil })
	g := e.grant(fs)
	if g == nil || g["attempt_id"] != a2["attempt_id"] {
		t.Fatalf("grant after the device caught up: %v", kinds(fs))
	}
	e.up("grant_state", grantStateBody(g, "consumed", ""))

	// A renewal while the device is behind is refused with the reason; once it caught up, issued.
	lid := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "grant_id": g["grant_id"], "local_id": "P1", "attempt_id": a2["attempt_id"]}))
	var leaseRow int64
	e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid).Scan(&leaseRow))
	// 20 minutes: past the test lease's 15-minute deadline (a renewal only extends) and well under the 30-minute limit,
	// which counts the time since the lease started (a slow database must not make the limit answer first).
	renew := func() (int, map[string]any) {
		return call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(leaseRow)}, map[string]any{"minutes": 20})
	}
	behind()
	if code, out := renew(); code != 409 || out["code"] != "grant_refused" || !strings.Contains(fmt.Sprint(out), "acknowledged") {
		t.Fatalf("renewal while the device is behind on policy: %d %v", code, out)
	}
	caughtUp()
	if code, out := renew(); code != 200 || out["grant_state"] != "issued" {
		t.Fatalf("renewal once the device caught up: %d %v", code, out)
	}
}

// TestIntegrationLifecycleClosure: access closure and disposal are reported and alerted apart (item 53).
func TestIntegrationLifecycleClosure(t *testing.T) {
	e := newLifeEnv(t, nil)
	now := func() string { return time.Now().UTC().Format(time.RFC3339) }
	disposal := func(state string) map[string]any {
		return map[string]any{"state": state, "steps": []any{map[string]any{"step": "delete_profile", "result": "retry", "attempts": 2, "detail": nil}},
			"updated_at": now()}
	}
	// Access closed and verified while the profile is still being removed: no incident, and fresh disposal is quiet.
	lid := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid}))
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "state": "access_closed", "access": closedAccess(), "disposal": disposal("pending")}))
	if e.alert("jit:lease:"+lid) != nil || e.alert("jit:disposal:"+lid) != nil || !e.wasResolved("jit:lease:"+lid) {
		t.Fatalf("access closed with disposal pending: lease alert %v, disposal alert %v", e.alert("jit:lease:"+lid), e.alert("jit:disposal:"+lid))
	}
	// Disposal retrying: maintenance (minor), never the access incident.
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "state": "access_closed", "access": closedAccess(), "disposal": disposal("retrying")}))
	if al := e.alert("jit:disposal:" + lid); al == nil || al.Severity != "minor" || e.alert("jit:lease:"+lid) != nil {
		t.Fatalf("disposal retrying: %v", al)
	}
	// Open for more than 7 days: major.
	_, err := e.a.DB.Exec(e.ctx, `update jit_leases set disposal_since = now() - interval '8 days' where device_id = $1 and lease_uid = $2`, e.deviceID, lid)
	e.must(err)
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "state": "access_closed", "access": closedAccess(), "disposal": disposal("retrying")}))
	if al := e.alert("jit:disposal:" + lid); al == nil || al.Severity != "major" {
		t.Fatalf("disposal open for 8 days: %v", al)
	}
	// Complete: resolved; the lease stays access_closed throughout.
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid, "state": "access_closed", "access": closedAccess(), "disposal": disposal("complete")}))
	var st, ds string
	e.must(e.a.DB.QueryRow(e.ctx, `select state, disposal_state from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid).Scan(&st, &ds))
	if !e.wasResolved("jit:disposal:"+lid) || st != "access_closed" || ds != "complete" || e.events("lease.disposal") < 3 {
		t.Fatalf("disposal complete: lease %s disposal %s, resolved %v, %d events", st, ds, e.wasResolved("jit:disposal:"+lid), e.events("lease.disposal"))
	}
	// A closure not verified, with the account still enabled: the access incident is critical; disposal intervention
	// is a separate major alert.
	lid2 := newUUID()
	access := closedAccess()
	access["checks"].([]any)[2] = map[string]any{"check": "account_disabled", "result": "fail", "detail": "access denied"}
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": lid2, "state": "closure_unverified", "access": access, "disposal": disposal("intervention"),
		"account": map[string]any{"sid": "S-1-5-21-1-2-3-2001", "name": "itkjjit_0a1b2c3d", "state": "enabled", "profile": "present"}}))
	if al := e.alert("jit:lease:" + lid2); al == nil || al.Severity != "critical" {
		t.Fatalf("unverified closure with the account enabled: %v", al)
	}
	if al := e.alert("jit:disposal:" + lid2); al == nil || al.Severity != "major" {
		t.Fatalf("disposal intervention: %v", al)
	}
	// The lease list and summary tell the two apart.
	_, sum := call(t, e.m.summary, e.alice, "GET", nil, nil)
	if sum["closure_unverified"] == nil || sum["disposal_open"] == nil {
		t.Fatalf("summary: %v", sum)
	}
}

// TestIntegrationLifecycleKeyChangeProto: a changed key is held with the contract it registered with, and accepting
// it adopts that contract, never the old record's (D31). An old contract 1 record that accepts a contract 2 key gets a
// version 2 bundle at once; a contract 2 record that accepts a key that registered without proto 2 is issued nothing
// and halted; and a key held before the server kept its proto needs an update until it registers again.
// TestIntegrationLifecyclePortalApp: review C13. A portal launch of an application item is signed with what the broker
// binds: the item's pinned digest, its exact arguments, and no working folder. An item without a pinned digest is
// refused at launch (the server has no digest to sign; it is proposed from the palette instead).
func TestIntegrationLifecyclePortalApp(t *testing.T) {
	e := newLifeEnv(t, nil)
	pinnedSum := strings.Repeat("c", 63) + "1"
	saveApp := func(title string, allowed map[string]any) string {
		t.Helper()
		code, item := call(t, e.m.saveCatalog, e.alice, "POST", nil, map[string]any{"client_id": e.clientID, "kind": "app", "title": title,
			"allowed": allowed, "techmode_only": true})
		if code != 200 {
			t.Fatalf("catalog item %s: %d %v", title, code, item)
		}
		return item["item_id"].(string)
	}
	pinned := saveApp("Contoso tool", map[string]any{"path": `C:\Program Files\Contoso\tool.exe`, "sha256": pinnedSum, "arguments": "/quiet /log"})
	unpinned := saveApp("Contoso viewer", map[string]any{"path": `C:\Program Files\Contoso\viewer.exe`, "arguments": ""})
	raced := saveApp("Contoso agent", map[string]any{"path": `C:\Program Files\Contoso\agent.exe`, "sha256": strings.Repeat("d", 64), "arguments": ""})
	gone := saveApp("Contoso helper", map[string]any{"path": `C:\Program Files\Contoso\helper.exe`, "sha256": strings.Repeat("e", 64), "arguments": ""})
	e.sent.take()
	trs := find(e.up("techmode_request", map[string]any{"local_id": "TM1", "requester": e.pat, "note": "tools"}), "request_state")
	if trs == nil || trs["state"] != "awaiting_approval" {
		t.Fatalf("techmode request: %v", trs)
	}
	code, tm := call(t, e.m.startTechmode, e.bob, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
		map[string]any{"minutes": 10, "request_id": trs["request_id"], "items": []string{pinned, unpinned, raced, gone}})
	if code != 200 || tm["grant_state"] != "issued" {
		t.Fatalf("start Technician Mode: %d %v", code, tm)
	}
	e.sent.take()
	leasePath := map[string]string{"lease_id": fmt.Sprint(int64(tm["lease"].(map[string]any)["id"].(float64)))}
	intentFor := func(item string) map[string]any {
		t.Helper()
		code, launch := call(t, e.m.techmodeLaunch, e.bob, "POST", leasePath, map[string]any{"item_id": item})
		li := find(e.sent.take(), "launch_intent")
		if code != 200 || launch["grant_state"] != "none" || li == nil {
			t.Fatalf("launch %s: %d %v", item, code, launch)
		}
		return li
	}
	// attemptFor sends the broker's attempt for a launch intent, with the digest it measured, and returns the grant and
	// the attempt's state.
	attemptFor := func(li map[string]any, sum, args string) (map[string]any, map[string]any) {
		t.Helper()
		now := time.Now().UTC()
		a := map[string]any{"attempt_id": newUUID(), "local_id": li["local_id"], "request_id": li["request_id"],
			"decision_id": li["decision_id"], "slot_id": li["slot_id"], "route": "managed_launch", "manifest_version": 2,
			"manifest_digest": manifest("techmode_launch", sum, args, ""), "requester": e.pat, "state": "waiting",
			"created_at": now.Format(time.RFC3339), "expires_at": now.Add(time.Minute).Format(time.RFC3339), "intent_id": li["intent_id"], "native": nil}
		fs := e.up("attempt", a)
		return e.grant(fs), attemptStateOf(fs, a["attempt_id"])
	}

	// The pinned item: the grant names the catalog's digest and arguments and no working folder.
	g, _ := attemptFor(intentFor(pinned), pinnedSum, "/quiet /log")
	if g == nil {
		t.Fatalf("no grant for the pinned item's attempt")
	}
	op := g["operation"].(map[string]any)
	if op["sha256"] != pinnedSum || op["arguments"] != "/quiet /log" || op["working_dir"] != nil || op["item_id"] != pinned {
		t.Fatalf("portal launch operation: %v", op)
	}

	// The item without a pinned digest: refused at launch, no intent sent.
	code, launch := call(t, e.m.techmodeLaunch, e.bob, "POST", leasePath, map[string]any{"item_id": unpinned})
	if code != 200 || launch["grant_state"] != "refused" || !strings.Contains(fmt.Sprint(launch["grant_refusal"]), "palette") {
		t.Fatalf("launch the unpinned item: %d %v", code, launch)
	}
	if fs := e.sent.take(); find(fs, "launch_intent") != nil || find(fs, "grant") != nil {
		t.Fatalf("an unpinned item was sent: %v", kinds(fs))
	}

	// What changed between a launch and its attempt, written straight to the table as a save racing the launch's end
	// would leave it: the issuer reads the catalog again and signs nothing.
	li := intentFor(raced)
	_, err := e.a.DB.Exec(e.ctx, `update jit_catalog_items set allowed = jsonb_set(allowed, '{sha256}', to_jsonb($2::text))
		where ('c-' || id) = $1`, raced, strings.Repeat("f", 64))
	e.must(err)
	if g, st := attemptFor(li, strings.Repeat("d", 64), ""); g != nil || st == nil || st["reason_code"] != "changed_artifact" {
		t.Fatalf("an attempt after the item's digest changed: %v %v", g, st)
	}
	li = intentFor(gone)
	_, err = e.a.DB.Exec(e.ctx, `update jit_catalog_items set enabled = false where ('c-' || id) = $1`, gone)
	e.must(err)
	if g, st := attemptFor(li, strings.Repeat("e", 64), ""); g != nil || st == nil || st["reason_code"] != "policy_denied" {
		t.Fatalf("an attempt after the item was turned off: %v %v", g, st)
	}
}

// TestIntegrationLifecycleBundleSize: a bundle is capped below the 4 MiB every hop after the server takes. A save that
// would push a client's widest bundle over 90% of the limit is refused in its own transaction (a blocklist entry,
// enabling a blocklist profile, a catalog item, publishing a rule), counting rules that start later or are held back;
// a save that shrinks a bundle already over is accepted. What only a build finds gives the device its fail-safe bundle,
// the current policy without automatic rules or else its last bundle, with the current halt flag either way, and a
// major alert resolved once the bundle fits again. An emergency block is never refused, but says when it went over.
func TestIntegrationLifecycleBundleSize(t *testing.T) {
	e := newLifeEnv(t, nil)
	widest := func() int {
		_, n, err := e.m.widestBundle(e.ctx, e.a.DB, e.clientID)
		e.must(err)
		return n
	}
	digests := func(from, n int) string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%064x", from+i)
		}
		raw, _ := json.Marshal(map[string]any{"sha256": out})
		return string(raw)
	}
	entryLen := func(id int64) int {
		return e.count(`select jsonb_array_length(match->'sha256') from jit_blocklist_entries where id = $1`, id)
	}
	profile := func(enabled bool) int64 {
		var id int64
		e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_blocklist_profiles(client_id, name, description, enabled) values($1, $2, '', $3) returning id`,
			e.clientID, "size "+newUUID()[:8], enabled).Scan(&id))
		return id
	}
	entry := func(profileID int64, match string) int64 {
		var id int64
		e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_blocklist_entries(profile_id, category, match, user_message, note, enabled)
			values($1, 'test', $2::text::jsonb, 'Blocked.', '', true) returning id`, profileID, match).Scan(&id))
		return id
	}
	t.Cleanup(func() {
		_, _ = e.a.DB.Exec(context.Background(), `delete from jit_blocklist_entries where profile_id in (select id from jit_blocklist_profiles where client_id = $1)`, e.clientID)
		_, _ = e.a.DB.Exec(context.Background(), `delete from jit_blocklist_profiles where client_id = $1`, e.clientID)
	})
	refusedForSize := func(code int, out map[string]any) bool {
		msg := fmt.Sprint(out["error"])
		return code == 400 && (strings.Contains(msg, "A change may leave it at most 1.80 MiB") || strings.Contains(msg, "over the 1.80 MiB a change may leave it"))
	}
	stored := func() (*broker, wire.Policy) {
		b, err := e.m.loadBroker(e.ctx, e.deviceID)
		e.must(err)
		var p wire.Policy
		e.must(json.Unmarshal(b.PolicyStatement, &p))
		return b, p
	}
	dirty := func() {
		_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set policy_dirty = true where device_id = $1`, e.deviceID)
		e.must(err)
	}
	// A save marks the client's bundles for rebuilding and rebuilds them in the background: wait for that before the next
	// step, so it cannot overwrite what the step checks.
	settle := func() {
		for i := 0; i < 200 && e.count(`select count(*) from jit_brokers where device_id = $1 and policy_dirty`, e.deviceID) > 0; i++ {
			time.Sleep(25 * time.Millisecond)
		}
	}
	publish := func(body map[string]any) (int64, int, map[string]any) {
		code, rule := call(t, e.m.createRule, e.alice, "POST", nil, body)
		if code != 200 {
			t.Fatalf("create the rule %v: %d %v", body["name"], code, rule)
		}
		id := int64(rule["id"].(float64))
		code, out := call(t, e.m.ruleStep("publish"), e.alice, "POST", map[string]string{"id": fmt.Sprint(id)},
			map[string]any{"revision": rule["revision"], "content_hash": rule["content_hash"]})
		return id, code, out
	}
	halt := func() int64 {
		var id int64
		e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_halts(scope_type, scope_id, reason, created_by) values('client', $1, 'size test', $2) returning id`,
			e.clientID, e.alice.ID).Scan(&id))
		return id
	}
	resume := func(id int64) {
		_, err := e.a.DB.Exec(e.ctx, `update jit_halts set resumed_at = now() where id = $1`, id)
		e.must(err)
	}
	t.Cleanup(func() {
		_, _ = e.a.DB.Exec(context.Background(), `update jit_halts set resumed_at = now() where scope_type = 'client' and scope_id = $1 and resumed_at is null`, e.clientID)
	})

	// 0. An emergency block is never refused for size, but its answer says when it leaves a client's policy too large
	// to send (review W1T3-L2). A client with no devices, so the block rebuilds nothing of this device in the background.
	var other int64
	otherName := "JIT size other " + newUUID()[:8]
	e.must(e.a.DB.QueryRow(e.ctx, `insert into clients(name) values($1) returning id`, otherName).Scan(&other))
	t.Cleanup(func() {
		_, _ = e.a.DB.Exec(context.Background(), `delete from jit_blocked_digests where client_id = $1`, other)
		_, _ = e.a.DB.Exec(context.Background(), `delete from jit_blocklist_entries where profile_id in (select id from jit_blocklist_profiles where client_id = $1)`, other)
		_, _ = e.a.DB.Exec(context.Background(), `delete from jit_blocklist_profiles where client_id = $1`, other)
		_, _ = e.a.DB.Exec(context.Background(), `delete from clients where id = $1`, other)
	})
	block := func(sum string) (int, map[string]any) {
		return call(t, e.m.emergency, e.alice, "POST", nil, map[string]any{"action": "block_digest", "sha256": sum, "client_id": other, "reason": "size test"})
	}
	if code, out := block(fmt.Sprintf("%064x", 1<<27)); code != 200 || out["warning"] != nil || out["over_limit"] != nil {
		t.Fatalf("a block that leaves the policy within the limit: %d %v", code, out)
	}
	var otherProfile int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_blocklist_profiles(client_id, name, description, enabled) values($1, 'size', '', true) returning id`,
		other).Scan(&otherProfile))
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_blocklist_entries(profile_id, category, match, user_message, note, enabled)
		values($1, 'test', $2::text::jsonb, 'Blocked.', '', true)`, otherProfile, digests(1<<26, 33000))
	e.must(err)
	if code, out := block(fmt.Sprintf("%064x", 1<<27+1)); code != 200 || !strings.Contains(fmt.Sprint(out["warning"]), "over the 2.00 MiB a device can take") ||
		fmt.Sprint(out["over_limit"]) != "["+otherName+"]" {
		t.Fatalf("a block that leaves the policy over the limit: %d %v", code, out)
	}

	// Fill the client's bundle to within about 5,000 bytes of what a save may leave it (saveLimit, 90% of what a device
	// can take) with one blocklist entry.
	p1 := profile(true)
	n := (saveLimit - 5000 - widest() - 300) / 67
	big := entry(p1, digests(0, n))
	if size := widest(); size > saveLimit-4000 || size < saveLimit-8000 {
		t.Fatalf("calibration: %d bytes", size)
	}
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, true, false))
	b, err := e.m.loadBroker(e.ctx, e.deviceID)
	e.must(err)
	if isFailSafe(b.PolicyDigest) || len(b.PolicyStatement) > saveLimit || len(b.PolicyStatement) < saveLimit-10000 {
		t.Fatalf("the full bundle near the save limit: %q, %d bytes", b.PolicyDigest, len(b.PolicyStatement))
	}

	// 1. A blocklist entry: 1,000 digests more is refused and nothing changes; 10 more fit.
	entryPath := map[string]string{"id": fmt.Sprint(big)}
	save := func(from, n int) (int, map[string]any) {
		var m map[string]any
		_ = json.Unmarshal([]byte(digests(from, n)), &m)
		return call(t, e.m.saveEntry, e.alice, "PUT", entryPath, map[string]any{"category": "test", "match": m, "user_message": "Blocked."})
	}
	if code, out := save(0, n+1000); !refusedForSize(code, out) || entryLen(big) != n {
		t.Fatalf("an entry over the limit: %d %v, %d digests stored", code, out["error"], entryLen(big))
	}
	if code, out := save(0, n+10); code != 200 || entryLen(big) != n+10 {
		t.Fatalf("an entry within the limit: %d %v", code, out["error"])
	}
	settle()
	// A new entry that would not fit is refused and not stored.
	var over map[string]any
	_ = json.Unmarshal([]byte(digests(1<<21, 1000)), &over)
	entries := `select count(*) from jit_blocklist_entries where profile_id = $1`
	before := e.count(entries, p1)
	if code, out := callPath(t, e.m.saveEntry, e.alice, "POST", "/api/v1/jit/blocklist/entries", nil,
		map[string]any{"profile_id": p1, "category": "test", "match": over, "user_message": "Blocked."}); !refusedForSize(code, out) || e.count(entries, p1) != before {
		t.Fatalf("a new entry over the limit: %d %v", code, out["error"])
	}

	// 2. Enabling a profile whose entries would not fit is refused; it stays disabled.
	p2 := profile(false)
	entry(p2, digests(1<<20, 1000))
	if code, out := call(t, e.m.saveProfile, e.alice, "PUT", map[string]string{"id": fmt.Sprint(p2)}, map[string]any{"name": "more", "enabled": true}); !refusedForSize(code, out) ||
		e.count(`select count(*) from jit_blocklist_profiles where id = $1 and enabled`, p2) != 0 {
		t.Fatalf("enabling a profile over the limit: %d %v", code, out["error"])
	}

	// 3. A catalog item that would not fit is refused and not stored.
	title := "Big arguments " + newUUID()[:8]
	if code, out := call(t, e.m.saveCatalog, e.alice, "POST", nil, map[string]any{"client_id": e.clientID, "kind": "app", "title": title,
		"allowed": map[string]any{"path": `C:\Program Files\Contoso\tool.exe`, "sha256": strings.Repeat("e", 64), "arguments": strings.Repeat("x", 8000)}}); !refusedForSize(code, out) ||
		e.count(`select count(*) from jit_catalog_items where title = $1`, title) != 0 {
		t.Fatalf("a catalog item over the limit: %d %v", code, out["error"])
	}

	// 4. Publishing an automatic rule that would not fit is refused; the rule stays unpublished.
	ruleSums := make([]string, 200)
	for i := range ruleSums {
		ruleSums[i] = fmt.Sprintf("%064x", 1<<21+i)
	}
	ruleID, code, out := publish(map[string]any{"name": "Big rule " + newUUID()[:8], "scope_type": "device",
		"scope_id": e.deviceID, "kind": "app", "action": "auto_approve", "match": map[string]any{"sha256": ruleSums, "arguments_exact": "/S"}})
	if !refusedForSize(code, out) || e.count(`select count(*) from jit_rules where id = $1 and published_revision is null`, ruleID) != 1 {
		t.Fatalf("publishing a rule over the limit: %d %v", code, out["error"])
	}
	// The same rule scoped to a folder the device is not in is refused too: the check builds the bundle of the widest
	// device the client could have.
	_, err = e.a.DB.Exec(e.ctx, `insert into device_folders(client_id, kind) values ($1, 'client')
		on conflict (client_id) where kind = 'client' do nothing`, e.clientID)
	e.must(err)
	var folder int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into device_folders(client_id, parent_id, kind, name)
		select $1, id, 'folder', $2 from device_folders where client_id = $1 and kind = 'client' returning id`, e.clientID, "Size "+newUUID()[:8]).Scan(&folder))
	code, rule := call(t, e.m.createRule, e.alice, "POST", nil, map[string]any{"name": "Big folder rule " + newUUID()[:8], "scope_type": "folder",
		"scope_id": folder, "kind": "app", "action": "auto_approve", "match": map[string]any{"sha256": ruleSums, "arguments_exact": "/S"}})
	if code != 200 {
		t.Fatalf("create the folder rule: %d %v", code, rule)
	}
	// Automatic approval beyond one device needs a second person first.
	folderRule := map[string]string{"id": fmt.Sprint(int64(rule["id"].(float64)))}
	review := map[string]any{"revision": rule["revision"], "content_hash": rule["content_hash"]}
	if code, out := call(t, e.m.ruleStep("submit"), e.alice, "POST", folderRule, nil); code != 200 {
		t.Fatalf("submit the folder rule: %d %v", code, out)
	}
	if code, out := call(t, e.m.ruleStep("approve"), e.bob, "POST", folderRule, review); code != 200 {
		t.Fatalf("approve the folder rule: %d %v", code, out)
	}
	if code, out := call(t, e.m.ruleStep("publish"), e.alice, "POST", folderRule, review); !refusedForSize(code, out) ||
		e.count(`select count(*) from jit_rules where id = $1 and published_revision is null`, int64(rule["id"].(float64))) != 1 {
		t.Fatalf("publishing a folder rule over the limit: %d %v", code, out["error"])
	}
	// A rule that needs a scan counts even while no level requires scans: turning the guardrail on later would add it
	// to every bundle with no save of its own to check.
	var globalGuard []byte
	e.must(e.a.DB.QueryRow(e.ctx, `select body from jit_guardrails where scope_type = 'global'`).Scan(&globalGuard))
	restoreGuard := func() {
		_, _ = e.a.DB.Exec(context.Background(), `update jit_guardrails set body = $1 where scope_type = 'global'`, globalGuard)
	}
	t.Cleanup(restoreGuard)
	_, err = e.a.DB.Exec(e.ctx, `update jit_guardrails set body = body || '{"require_scan": false}' where scope_type = 'global'`)
	e.must(err)
	if _, code, out := publish(map[string]any{"name": "Big scan rule " + newUUID()[:8], "scope_type": "device",
		"scope_id": e.deviceID, "kind": "app", "action": "auto_approve", "require_scan": true,
		"match": map[string]any{"sha256": ruleSums, "arguments_exact": "/S"}}); !refusedForSize(code, out) {
		t.Fatalf("publishing a rule that needs a scan, over the limit, while no level requires scans: %d %v", code, out["error"])
	}
	restoreGuard()
	// Counted although in no bundle yet (review W1T3-L2): a rule that starts tomorrow, and a rule a deny rule holds back
	// (archiving the deny rule later would put it in every bundle with no save of its own to check).
	if _, code, out := publish(map[string]any{"name": "Later rule " + newUUID()[:8], "scope_type": "device", "scope_id": e.deviceID,
		"kind": "app", "action": "auto_approve", "effective_from": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		"match": map[string]any{"sha256": ruleSums, "arguments_exact": "/S"}}); !refusedForSize(code, out) {
		t.Fatalf("publishing a rule that starts tomorrow, over the limit: %d %v", code, out["error"])
	}
	if _, code, out := publish(map[string]any{"name": "Holder " + newUUID()[:8], "scope_type": "device", "scope_id": e.deviceID,
		"kind": "app", "action": "deny", "match": map[string]any{"sha256": ruleSums[:1]}}); code != 200 {
		t.Fatalf("publish the deny rule: %d %v", code, out)
	}
	settle()
	if _, code, out := publish(map[string]any{"name": "Held rule " + newUUID()[:8], "scope_type": "device", "scope_id": e.deviceID,
		"kind": "app", "action": "auto_approve", "match": map[string]any{"sha256": ruleSums, "arguments_exact": "/S"}}); !refusedForSize(code, out) {
		t.Fatalf("publishing a rule a deny rule holds back, over the limit: %d %v", code, out["error"])
	}

	// 4b. A client already over what a save may leave it (here written past the API): a change that makes the bundle
	// larger is refused and says so, one that makes it smaller is accepted (review W1T3-N1).
	past := entry(p1, digests(1<<23, 600))
	if code, out := save(0, n+20); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "is already") || entryLen(big) != n+10 {
		t.Fatalf("growing an entry while over: %d %v, %d digests", code, out["error"], entryLen(big))
	}
	if code, out := save(0, n); code != 200 || entryLen(big) != n {
		t.Fatalf("shrinking an entry while over: %d %v, %d digests", code, out["error"], entryLen(big))
	}
	settle()
	_, err = e.a.DB.Exec(e.ctx, `delete from jit_blocklist_entries where id = $1`, past)
	e.must(err)

	// 5. Growth only a build finds (written past the API). 5a: automatic rules push the bundle over. The device gets the
	// current policy without them (review W1T3-L1), marked for rebuilding, and a major alert names the size.
	smallID, code, out := publish(map[string]any{"name": "Small rule " + newUUID()[:8], "scope_type": "device", "scope_id": e.deviceID,
		"kind": "app", "action": "auto_approve", "match": map[string]any{"sha256": []string{fmt.Sprintf("%064x", 1<<24)}, "arguments_exact": "/S"}})
	if code != 200 {
		t.Fatalf("publish the small rule: %d %v", code, out)
	}
	settle()
	if _, p := stored(); len(p.AutoRules) != 1 {
		t.Fatalf("the small rule's bundle: %d automatic rules", len(p.AutoRules))
	}
	growth := make([]string, 4000)
	for i := range growth {
		growth[i] = fmt.Sprintf("%064x", 1<<25+i)
	}
	growthRaw, _ := json.Marshal(growth)
	_, err = e.a.DB.Exec(e.ctx, `update jit_rule_revisions set body = jsonb_set(body, '{match,sha256}', $2::text::jsonb) where rule_id = $1 and state = 'published'`,
		smallID, string(growthRaw))
	e.must(err)
	dirty()
	e.sent.take()
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, false))
	b, p := stored()
	al := e.alert(bundleSizeAlertKey)
	if !isFailSafe(b.PolicyDigest) || !b.PolicyDirty || len(b.PolicyStatement) > maxBundleBytes || len(p.AutoRules) != 0 || p.Halt ||
		find(e.sent.take(), "policy") == nil || al == nil || al.DeviceID != e.deviceID || al.Severity != "major" || !al.Notify ||
		!strings.Contains(al.Message, "its current policy without automatic or offline rules") {
		t.Fatalf("a bundle too large at build time: digest %q dirty %v, %d bytes, %d rules, alert %+v", b.PolicyDigest, b.PolicyDirty,
			len(b.PolicyStatement), len(p.AutoRules), al)
	}
	if d, _ := al.Data.(map[string]any); d == nil || d["bytes"].(int) <= maxBundleBytes || d["fail_safe"] != true {
		t.Fatalf("the size alert's data: %v", al.Data)
	}
	// Grants wait for a current bundle meanwhile.
	if ok, _ := ackState(1, 1, b.PolicyDirty); ok {
		t.Fatalf("a device holding the fail-safe bundle counts as current")
	}
	// While it stays too large, a state report does not build it again (review W1T3-N7); a change does.
	h1 := halt()
	fs := e.up("state", map[string]any{"policy_revision": b.RevisionSent, "policy_status": "ok", "online": true, "halted": false,
		"supervisor": "running", "clock": map[string]any{"rollback_detected": false}})
	if b2, _ := stored(); find(fs, "policy") != nil || b2.RevisionSent != b.RevisionSent {
		t.Fatalf("a state report built the bundle again while it is too large: %v, revision %d -> %d", kinds(fs), b.RevisionSent, b2.RevisionSent)
	}
	// A device that is behind meanwhile gets the bundle it was last sent, as stored and with no build, at most once a
	// minute (review W1T3d-N1).
	e.m.mu.Lock()
	delete(e.m.lastResend, e.deviceID)
	e.m.mu.Unlock()
	behindState := map[string]any{"policy_revision": b.RevisionSent - 1, "policy_status": "ok", "online": true, "halted": false,
		"supervisor": "running", "clock": map[string]any{"rollback_detected": false}}
	fs = e.up("state", behindState)
	if held, _ := stored(); held.RevisionSent != b.RevisionSent || find(fs, "policy") == nil ||
		find(fs, "policy")["signed"].(map[string]any)["statement"] != base64.StdEncoding.EncodeToString(held.PolicyStatement) ||
		find(fs, "policy")["signed"].(map[string]any)["key_id"] != held.PolicyKeyID {
		t.Fatalf("a device behind while the bundle is too large: %v, revision %d -> %d", kinds(fs), b.RevisionSent, held.RevisionSent)
	}
	if fs = e.up("state", behindState); find(fs, "policy") != nil {
		t.Fatalf("the stored bundle was sent again within a minute: %v", kinds(fs))
	}
	// Not a bundle signed with a key other than the one the broker pins now.
	held, _ := stored()
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set policy_key_id = 'not-the-pinned-key' where device_id = $1`, e.deviceID)
	e.must(err)
	e.m.mu.Lock()
	delete(e.m.lastResend, e.deviceID)
	e.m.mu.Unlock()
	if fs = e.up("state", behindState); find(fs, "policy") != nil {
		t.Fatalf("a stored bundle signed with another key was sent: %v", kinds(fs))
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set policy_key_id = $2 where device_id = $1`, e.deviceID, held.PolicyKeyID)
	e.must(err)
	// The client is halted: the next fail-safe revision carries the halt, and so does the one after it.
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, true))
	b2, pol2 := stored()
	if !isFailSafe(b2.PolicyDigest) || b2.RevisionSent <= b.RevisionSent || !pol2.Halt || len(pol2.AutoRules) != 0 {
		t.Fatalf("the current fail-safe after a halt: %q revision %d, halt %v", b2.PolicyDigest, b2.RevisionSent, pol2.Halt)
	}
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, true))
	if b3, pol3 := stored(); b3.RevisionSent <= b2.RevisionSent || !pol3.Halt {
		t.Fatalf("the next fail-safe revision lifted the halt: revision %d, halt %v", b3.RevisionSent, pol3.Halt)
	}
	resume(h1)
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, true))
	b, p = stored()
	if !isFailSafe(b.PolicyDigest) || p.Halt {
		t.Fatalf("the current fail-safe after the resume: %q, halt %v", b.PolicyDigest, p.Halt)
	}

	// 5b. Blocklist entries push it over even without automatic rules: the device gets its last bundle without them,
	// with the halt flag the configuration has now. The last bundle says halt false; the client is then halted, and the
	// next fail-safe revision says halt true, as does the one after it (review W1T3-L1).
	extra := entry(p1, digests(1<<22, 4000))
	dirty()
	e.sent.take()
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, false))
	b2, pol2 = stored()
	al = e.alert(bundleSizeAlertKey)
	if !isFailSafe(b2.PolicyDigest) || !b2.PolicyDirty || pol2.Halt || len(pol2.HardDenies) != len(p.HardDenies) || len(pol2.AutoRules) != 0 ||
		find(e.sent.take(), "policy") == nil || al == nil || !strings.Contains(al.Message, "its last policy without automatic or offline rules") {
		t.Fatalf("a bundle too large without automatic rules: digest %q dirty %v halt %v, %d hard denies (last bundle %d), alert %+v",
			b2.PolicyDigest, b2.PolicyDirty, pol2.Halt, len(pol2.HardDenies), len(p.HardDenies), al)
	}
	h2 := halt()
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, true))
	b3, pol3 := stored()
	if !isFailSafe(b3.PolicyDigest) || b3.RevisionSent <= b2.RevisionSent || !pol3.Halt || len(pol3.HardDenies) != len(p.HardDenies) {
		t.Fatalf("the last bundle's fail-safe after a halt: %q revision %d -> %d, halt %v", b3.PolicyDigest, b2.RevisionSent, b3.RevisionSent, pol3.Halt)
	}
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, true))
	if b4, pol4 := stored(); b4.RevisionSent <= b3.RevisionSent || !pol4.Halt {
		t.Fatalf("the next fail-safe revision lifted the halt: revision %d, halt %v", b4.RevisionSent, pol4.Halt)
	}
	// No fail-safe bundle can be built (no last bundle): nothing is sent, and the bundle stays marked for rebuilding, so
	// the next pass tries again (review W1T3-N2).
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set policy_statement = null, policy_dirty = false where device_id = $1`, e.deviceID)
	e.must(err)
	e.sent.take()
	if err := e.m.syncPolicyErr(e.ctx, e.deviceID, false, false); err == nil || find(e.sent.take(), "policy") != nil ||
		e.count(`select count(*) from jit_brokers where device_id = $1 and policy_dirty`, e.deviceID) != 1 {
		t.Fatalf("no fail-safe bundle: err %v, dirty %d", err, e.count(`select count(*) from jit_brokers where device_id = $1 and policy_dirty`, e.deviceID))
	}
	resume(h2)

	// 6. Once it fits again, the full bundle follows, the alert closes, and state reports build it again.
	_, err = e.a.DB.Exec(e.ctx, `delete from jit_blocklist_entries where id = $1`, extra)
	e.must(err)
	_, err = e.a.DB.Exec(e.ctx, `update jit_rules set state = 'archived' where id = $1`, smallID)
	e.must(err)
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, false, false))
	b, err = e.m.loadBroker(e.ctx, e.deviceID)
	e.must(err)
	if isFailSafe(b.PolicyDigest) || b.PolicyDirty || !e.wasResolved(bundleSizeAlertKey) || e.m.tooLargeRecently(e.deviceID) {
		t.Fatalf("after the bundle fits: digest %q dirty %v resolved %v, held %v", b.PolicyDigest, b.PolicyDirty, e.wasResolved(bundleSizeAlertKey),
			e.m.tooLargeRecently(e.deviceID))
	}
}

// TestIntegrationLifecycleTaskRenewal: the broker renews no task run (its renewal modes are elevated_app,
// technician_mode and technician_login), so a renewal of a task lease is refused before a grant is built (gate review,
// suspected item, confirmed). An app lease of the same device still renews.
func TestIntegrationLifecycleTaskRenewal(t *testing.T) {
	e := newLifeEnv(t, nil)
	lease := func(kind, route string) int64 {
		var id int64
		e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline)
			values($1, $2, $3, $4, $5, 'active', now() + interval '2 minutes') returning id`, newUUID(), e.clientID, e.deviceID, kind, route).Scan(&id))
		return id
	}
	task := lease("task", "fixed_task")
	e.sent.take()
	code, out := call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(task)}, map[string]any{"minutes": 10})
	if code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "cannot be renewed") || find(e.sent.take(), "grant") != nil {
		t.Fatalf("renewing a task lease: %d %v", code, out)
	}
	app := lease("app", "managed_launch")
	if code, out := call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(app)}, map[string]any{"minutes": 10}); code != 200 {
		t.Fatalf("renewing an app lease: %d %v", code, out)
	}
	g := e.grant(e.sent.take())
	if g == nil || g["type"] != "renewal" || g["privilege_mode"] != "elevated_app" {
		t.Fatalf("the app lease's renewal grant: %v", g)
	}
}

// TestIntegrationLifecycleRenewMax: GET /jit/leases and /jit/leases/{id} show renew_max_deadline, the latest deadline
// a renewal may set: the lease's renewal start (its Technician Mode lease's start, else when the server first stored
// it) plus the limit buildRenewal enforces (renewLimit): the device's client's maximum for the kind, lowered to what
// the device acknowledged, and never past the original: for elevated work the decision's maximum, for Technician Mode
// its stored max_deadline (a maximum raised after the start extends nothing; one lowered still tightens). It is null
// for a lease that cannot be renewed (a task run, a lease not active, ended native work, another route, a Technician
// Mode lease with no Technician Mode lease behind it) and when the limit cannot be read; a decision whose maximum is
// unreadable refuses the renewal too. A renewal up to it is issued, a minute past it refused, for an app lease and for
// a Technician Mode lease whose maximum was raised after it started.
func TestIntegrationLifecycleRenewMax(t *testing.T) {
	e := newLifeEnv(t, nil)
	settings := func(body string) {
		_, err := e.a.DB.Exec(e.ctx, `insert into jit_settings(client_id, body) values($1, $2::jsonb)
			on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, e.clientID, body)
		e.must(err)
	}
	settings(`{"app_max_s": 2400, "login_max_s": 3000, "techmode_max_s": 3300}`)
	acked := func(body string) { // "" for none
		_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set acked_settings = nullif($2, '')::jsonb where device_id = $1`, e.deviceID, body)
		e.must(err)
	}
	acked("")
	start := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	request := func(local string, maxS int) int64 {
		h := sha256.Sum256([]byte(t.Name() + local))
		id := e.waiting(local, hex.EncodeToString(h[:]))
		_, err := e.a.DB.Exec(e.ctx, `update jit_requests set eval_result = jsonb_set(eval_result, '{max_seconds}', to_jsonb($2::int))
			where id = $1`, id, maxS)
		e.must(err)
		return id
	}
	lease := func(kind, route, state string, requestID, techmodeID *int64) int64 {
		var id int64
		e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline, request_id,
				techmode_id, created_at) values($1, $2, $3, $4, $5, $6, now() + interval '2 minutes', $7, $8, $9) returning id`,
			newUUID(), e.clientID, e.deviceID, kind, route, state, requestID, techmodeID, start).Scan(&id))
		return id
	}
	r600, r9000, r0 := request("RM1", 600), request("RM2", 9000), request("RM3", 0)
	appLow := lease("app", "managed_launch", "active", &r600, nil)
	appHigh := lease("app", "managed_launch", "active", &r9000, nil)
	appZero := lease("app", "managed_launch", "active", &r0, nil)
	appBare := lease("app", "managed_launch", "active", nil, nil)
	native := lease("native", "native_uac", "active", &r600, nil)
	nativeEnded := lease("native", "native_uac", "active", &r600, nil)
	_, err := e.a.DB.Exec(e.ctx, `update jit_leases set workload = '{"state": "ended"}' where id = $1`, nativeEnded)
	e.must(err)
	login := lease("login", "technician_login", "active", nil, nil)
	// A Technician Mode lease started when its maximum was 30 minutes; the client's is 55 now.
	tmStart := start.Add(7 * time.Minute)
	var tm int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_techmode_leases(lease_uid, client_id, device_id, state, started_at, deadline, max_deadline)
		values($1, $2, $3, 'active', $4, now() + interval '2 minutes', $4::timestamptz + interval '30 minutes') returning id`,
		newUUID(), e.clientID, e.deviceID, tmStart).Scan(&tm))
	techmode := lease("techmode", "managed_launch", "active", nil, &tm)
	techmodeAlone := lease("techmode", "managed_launch", "active", nil, nil)
	task := lease("task", "fixed_task", "active", nil, nil)
	starting := lease("app", "managed_launch", "starting", nil, nil)
	closing := lease("app", "managed_launch", "closing", nil, nil)
	closed := lease("app", "managed_launch", "access_closed", nil, nil)
	_, err = e.a.DB.Exec(e.ctx, `update jit_leases set verified = true, disposal_state = 'complete', closed_at = now() where id = $1`, closed)
	e.must(err) // closed as a device closes it (TestIntegrationMigrationV2 checks every closed lease)
	otherRoute := lease("app", "native_uac", "active", nil, nil)

	// shown is renew_max_deadline of each lease on both endpoints, as the time it names, or nil for null.
	shown := func(id int64) [2]*time.Time {
		t.Helper()
		var out [2]*time.Time
		code, one := call(t, e.m.getLease, e.alice, "GET", map[string]string{"id": fmt.Sprint(id)}, nil)
		if code != 200 {
			t.Fatalf("get lease %d: %d %v", id, code, one)
		}
		code, list := callPath(t, e.m.listLeases, e.alice, "GET", fmt.Sprintf("/api/v1/jit/leases?device_id=%d&limit=500", e.deviceID), nil, nil)
		if code != 200 {
			t.Fatalf("list leases: %d %v", code, list)
		}
		var listed map[string]any
		for _, it := range list["items"].([]any) {
			if row := it.(map[string]any); row["id"] == float64(id) {
				listed = row
			}
		}
		for i, row := range []map[string]any{one, listed} {
			v, has := row["renew_max_deadline"]
			if !has {
				t.Fatalf("lease %d: no renew_max_deadline (endpoint %d): %v", id, i, row)
			}
			if v == nil {
				continue
			}
			at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(v))
			if err != nil {
				t.Fatalf("lease %d: renew_max_deadline %v: %v", id, v, err)
			}
			out[i] = &at
		}
		return out
	}
	expect := func(step string, want map[int64]*time.Time) {
		t.Helper()
		for id, w := range want {
			for i, got := range shown(id) {
				if (got == nil) != (w == nil) || (got != nil && !got.Equal(*w)) {
					t.Errorf("%s: lease %d on endpoint %d: renew_max_deadline %v, want %v", step, id, i, got, w)
				}
			}
		}
	}
	after := func(from time.Time, s int) *time.Time { at := from.Add(time.Duration(s) * time.Second); return &at }
	expect("client maximums", map[int64]*time.Time{
		appLow: after(start, 600), appHigh: after(start, 2400), appZero: after(start, 2400), appBare: after(start, 2400),
		native: after(start, 600), nativeEnded: nil, login: after(start, 3000), techmode: after(tmStart, 1800), techmodeAlone: nil,
		task: nil, starting: nil, closing: nil, closed: nil, otherRoute: nil})
	// A maximum lowered after the start still tightens.
	settings(`{"app_max_s": 2400, "login_max_s": 3000, "techmode_max_s": 1200}`)
	expect("Technician Mode maximum lowered", map[int64]*time.Time{techmode: after(tmStart, 1200)})
	settings(`{"app_max_s": 2400, "login_max_s": 3000, "techmode_max_s": 3300}`)

	// What the device acknowledged lowers a maximum, never raises it.
	acked(`{"app_max_s": 1200, "login_max_s": 3600, "techmode_max_s": 1500}`)
	expect("acknowledged maximums", map[int64]*time.Time{
		appLow: after(start, 600), appHigh: after(start, 1200), appBare: after(start, 1200), native: after(start, 600),
		login: after(start, 3000), techmode: after(tmStart, 1500)}) // lower than the stored 30 minutes
	acked("")

	// A decision whose maximum cannot be read: no ceiling shown, and the renewal refused rather than uncapped.
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set eval_result = '{"max_seconds": "ten"}' where id = $1`, r0)
	e.must(err)
	expect("unreadable decision", map[int64]*time.Time{appZero: nil, appBare: after(start, 2400)})
	e.sent.take()
	code, out := call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(appZero)}, map[string]any{"minutes": 5})
	if code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "cannot be read") || find(e.sent.take(), "grant") != nil {
		t.Fatalf("renewing under an unreadable decision: %d %v", code, out)
	}

	// Settings that cannot be read: no ceiling anywhere.
	settings(`{"app_max_s": "x"}`)
	expect("unreadable settings", map[int64]*time.Time{appBare: nil, login: nil, techmode: nil})
	settings(`{"app_max_s": 2400, "login_max_s": 3000, "techmode_max_s": 3300}`)

	// buildRenewal agrees: with 14.5 minutes left before the ceiling, 14 minutes renew and 15 do not.
	var fresh int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline, created_at)
		values($1, $2, $3, 'app', 'managed_launch', 'active', now() + interval '2 minutes', now() - interval '1530 seconds') returning id`,
		newUUID(), e.clientID, e.deviceID).Scan(&fresh))
	ceiling := shown(fresh)[0]
	if ceiling == nil || time.Until(*ceiling) < 14*time.Minute || time.Until(*ceiling) > 15*time.Minute {
		t.Fatalf("the fresh lease's ceiling: %v", ceiling)
	}
	if code, out := call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(fresh)}, map[string]any{"minutes": 15}); code != 409 ||
		!strings.Contains(fmt.Sprint(out["error"]), "maximum of 40 minutes") {
		t.Fatalf("renewing past the ceiling: %d %v", code, out)
	}
	if code, out := call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(fresh)}, map[string]any{"minutes": 14}); code != 200 ||
		out["grant_state"] != "issued" {
		t.Fatalf("renewing up to the ceiling: %d %v", code, out)
	}
	if g := e.grant(e.sent.take()); g == nil || g["type"] != "renewal" || g["execution_seconds"] != float64(14*60) {
		t.Fatalf("the renewal grant: %v", g)
	}

	// And for Technician Mode: started 19.5 minutes ago with a 30-minute maximum, which the client has raised to 55
	// since. The ceiling is the stored maximum: 10 minutes renew and 11 do not.
	var tmFresh, tmLease int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_techmode_leases(lease_uid, client_id, device_id, technician_id, state, started_at, deadline,
			max_deadline) values($1, $2, $3, $4, 'active', now() - interval '1170 seconds', now() + interval '2 minutes',
			now() - interval '1170 seconds' + interval '30 minutes') returning id`, newUUID(), e.clientID, e.deviceID, e.alice.ID).Scan(&tmFresh))
	e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline, techmode_id, technician_id)
		values($1, $2, $3, 'techmode', 'managed_launch', 'active', now() + interval '2 minutes', $4, $5) returning id`,
		newUUID(), e.clientID, e.deviceID, tmFresh, e.alice.ID).Scan(&tmLease))
	var maxDeadline time.Time
	e.must(e.a.DB.QueryRow(e.ctx, `select max_deadline from jit_techmode_leases where id = $1`, tmFresh).Scan(&maxDeadline))
	for i, got := range shown(tmLease) {
		if got == nil || !got.Equal(maxDeadline) {
			t.Fatalf("the Technician Mode lease's ceiling on endpoint %d: %v, want its max_deadline %v", i, got, maxDeadline)
		}
	}
	if code, out := call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(tmLease)}, map[string]any{"minutes": 11}); code != 409 ||
		!strings.Contains(fmt.Sprint(out["error"]), "maximum of 30 minutes") {
		t.Fatalf("renewing Technician Mode past its stored maximum: %d %v", code, out)
	}
	if code, out := call(t, e.m.renewLease, e.alice, "POST", map[string]string{"id": fmt.Sprint(tmLease)}, map[string]any{"minutes": 10}); code != 200 ||
		out["grant_state"] != "issued" {
		t.Fatalf("renewing Technician Mode up to its stored maximum: %d %v", code, out)
	}
	if g := e.grant(e.sent.take()); g == nil || g["type"] != "renewal" || g["privilege_mode"] != "technician_mode" ||
		g["execution_seconds"] != float64(10*60) {
		t.Fatalf("the Technician Mode renewal grant: %v", g)
	}
}

// TestIntegrationLifecycleSuspected: the gate review's "suspected, not confirmed" items on the server. (1) A request
// without a message of its own sends user_message null, so the device keeps its text. (2) The resends after a
// register stay inside the 64-frame queue of the agents released before WS4's b716b99, which dropped past it
// silently: at most resendRevokesMax grant revokes and resendDecisionsMax open approvals, the newest. The agent of
// b716b99 queues 4096 frames or 16 MiB and reconnects when that overflows; the caps stay until the lab devices run it
// (review W4T3-N3). (3) A stored route override naming a route no broker knows was never signed (the shared
// enum refuses it when the settings are read: the fail-safe bundle and its alert); what was broken is that nobody
// could save over it, and now an administrator can.
func TestIntegrationLifecycleSuspected(t *testing.T) {
	e := newLifeEnv(t, nil)
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_settings(client_id, body) values($1, '{"request_rate_per_hour": 200}'::jsonb)
		on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, e.clientID)
	e.must(err)

	// 1. user_message.
	id0 := e.waiting("Q0", strings.Repeat("a", 63)+"0")
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set user_message = '' where id = $1`, id0)
	e.must(err)
	e.sent.take()
	e.m.sendRequestState(e.ctx, id0)
	rs := find(e.sent.take(), "request_state")
	if v, ok := rs["user_message"]; rs == nil || !ok || v != nil {
		t.Fatalf("request_state without a message: %v", rs)
	}

	// 2. Resends: 40 grants taken back, and 40 open approvals.
	for i := range 40 {
		h := sha256.Sum256([]byte(fmt.Sprint(t.Name(), i)))
		sum, local := hex.EncodeToString(h[:]), fmt.Sprintf("Q%d", i+1)
		id := e.waiting(local, sum)
		e.approve(id)
		if g := e.grant(e.up("attempt", attemptBody(t, e.a, local, id, e.digest(sum), e.pat))); g == nil {
			t.Fatalf("no grant for %s", local)
		}
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_grants set state = 'invalidated' where device_id = $1 and state = 'issued'`, e.deviceID)
	e.must(err)
	e.sent.take()
	e.m.resendGrantRevocations(e.ctx, e.deviceID)
	e.m.resendDecisions(e.ctx, e.deviceID)
	fs := e.sent.take()
	decisions := map[any]bool{}
	for _, f := range framesFor(fs, "decision") {
		decisions[f["decision_id"]] = true
	}
	if n := len(framesFor(fs, "revoke")); n != resendRevokesMax || len(decisions) != resendDecisionsMax || len(fs) >= resendQueue {
		t.Fatalf("resends: %d revokes, %d decisions, %d frames", n, len(decisions), len(fs))
	}
	var newest float64
	e.must(e.a.DB.QueryRow(e.ctx, `select max(id) from jit_decisions where device_id = $1`, e.deviceID).Scan(&newest))
	if !decisions[newest] {
		t.Fatalf("the newest approval was not resent")
	}

	// 3. A stored override for a route no broker knows: the settings do not load, and only an administrator may save.
	_, err = e.a.DB.Exec(e.ctx, `update jit_settings set body = body || '{"route_overrides": [{"route": "teleport", "min_build": null, "max_build": null, "reason": null}]}'::jsonb
		where client_id = $1`, e.clientID)
	e.must(err)
	if _, err := e.m.loadSettings(e.ctx, e.clientID); err == nil || !strings.Contains(err.Error(), "unknown route") {
		t.Fatalf("settings with an unknown route override: %v", err)
	}
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, true, false))
	b, err := e.m.loadBroker(e.ctx, e.deviceID)
	e.must(err)
	if !isFailSafe(b.PolicyDigest) || e.alert(failSafeAlertKey) == nil {
		t.Fatalf("an unreadable override: digest %q, alert %v", b.PolicyDigest, e.alert(failSafeAlertKey))
	}
	// Halted while the configuration still does not load: the next fail-safe revision carries the halt, although the
	// bundle it starts from does not (review W1T3-L1).
	halted := func() bool {
		t.Helper()
		b, err := e.m.loadBroker(e.ctx, e.deviceID)
		e.must(err)
		var p wire.Policy
		e.must(json.Unmarshal(b.PolicyStatement, &p))
		return p.Halt
	}
	if halted() {
		t.Fatal("the fail-safe bundle is halted before the halt")
	}
	var haltID int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into jit_halts(scope_type, scope_id, reason, created_by) values('client', $1, 'config test', $2)
		returning id`, e.clientID, e.alice.ID).Scan(&haltID))
	t.Cleanup(func() {
		_, _ = e.a.DB.Exec(context.Background(), `update jit_halts set resumed_at = now() where id = $1 and resumed_at is null`, haltID)
	})
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, true, false))
	if b, err = e.m.loadBroker(e.ctx, e.deviceID); err != nil || !isFailSafe(b.PolicyDigest) || !halted() {
		t.Fatalf("a fail-safe bundle while halted: digest %q, halt %v (%v)", b.PolicyDigest, halted(), err)
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_halts set resumed_at = now() where id = $1`, haltID)
	e.must(err)
	// With no bundle to start from, nothing is sent and the bundle stays marked for rebuilding (review W1T3-N2).
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set policy_statement = null, policy_dirty = false where device_id = $1`, e.deviceID)
	e.must(err)
	e.sent.take()
	if err := e.m.syncPolicyErr(e.ctx, e.deviceID, true, false); err == nil || find(e.sent.take(), "policy") != nil ||
		e.count(`select count(*) from jit_brokers where device_id = $1 and policy_dirty`, e.deviceID) != 1 {
		t.Fatalf("no fail-safe bundle while the configuration does not load: err %v", err)
	}
	var techRole int64
	e.must(e.a.DB.QueryRow(e.ctx, `select id from roles where builtin <> 'admin' and builtin is not null order by id limit 1`).Scan(&techRole))
	var techID int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into users(email, name, password_hash, role_id) values($1, 'Tess', 'x', $2) returning id`,
		"tess-life-"+newUUID()[:8]+"@jit.test", techRole).Scan(&techID))
	tess, err := auth.LoadUser(e.ctx, e.a.DB, techID)
	e.must(err)
	fix := map[string]any{"client_id": e.clientID, "settings": map[string]any{"route_overrides": nil}}
	if code, out := callQ(t, e.m.putSettings, tess, "PUT", "", fix); code != 409 || out["code"] != "settings_unreadable" {
		t.Fatalf("a technician saving over unreadable settings: %d %v", code, out)
	}
	if code, out := callQ(t, e.m.putSettings, e.alice, "PUT", "", fix); code != 200 {
		t.Fatalf("an administrator fixing the settings: %d %v", code, out)
	}
	if _, err := e.m.loadSettings(e.ctx, e.clientID); err != nil {
		t.Fatalf("settings after the fix: %v", err)
	}

	// 4. A stored level that is not a JSON object (review W1T3-N8): a technician's save is refused the same way, not
	// with a server error, and an administrator's save replaces the level with the keys sent.
	_, err = e.a.DB.Exec(e.ctx, `update jit_settings set body = '["not", "an", "object"]'::jsonb where client_id = $1`, e.clientID)
	e.must(err)
	save := map[string]any{"client_id": e.clientID, "settings": map[string]any{"native_wait_s": 60}}
	if code, out := callQ(t, e.m.putSettings, tess, "PUT", "", save); code != 409 || out["code"] != "settings_unreadable" {
		t.Fatalf("a technician saving over a level that is not an object: %d %v", code, out)
	}
	if code, out := callQ(t, e.m.putSettings, e.alice, "PUT", "", save); code != 200 {
		t.Fatalf("an administrator replacing a level that is not an object: %d %v", code, out)
	}
	if n := e.count(`select count(*) from jit_settings where client_id = $1 and jsonb_typeof(body) = 'object'
		and body->>'native_wait_s' = '60'`, e.clientID); n != 1 {
		t.Fatal("the administrator's save did not replace the level")
	}
	if _, err := e.m.loadSettings(e.ctx, e.clientID); err != nil {
		t.Fatalf("settings after the replace: %v", err)
	}
}

// TestIntegrationLifecycleAttemptGrantCap: review C14. A grant's redemption window never exceeds the attempt_grant_s
// of the bundle the device acknowledged, which the broker enforces; a smaller current value still applies.
func TestIntegrationLifecycleAttemptGrantCap(t *testing.T) {
	e := newLifeEnv(t, nil)
	window := func(local, sum string) time.Duration {
		t.Helper()
		id := e.waiting(local, sum)
		e.approve(id)
		g := e.grant(e.up("attempt", attemptBody(t, e.a, local, id, e.digest(sum), e.pat)))
		if g == nil {
			t.Fatalf("no grant for %s", local)
		}
		issued, err1 := time.Parse(time.RFC3339, g["issued_at"].(string))
		redeemBy, err2 := time.Parse(time.RFC3339, g["redeem_by"].(string))
		if err1 != nil || err2 != nil {
			t.Fatalf("grant times: %v %v", g["issued_at"], g["redeem_by"])
		}
		return redeemBy.Sub(issued)
	}
	// The tenant's window (60 seconds) with the acknowledged bundle at the same value.
	if w := window("G1", strings.Repeat("a", 63)+"1"); w < 55*time.Second || w > 61*time.Second {
		t.Fatalf("window with the bundle acknowledged: %v", w)
	}
	// The acknowledged bundle says 20 seconds (an administrator raised the setting since): the grant keeps to 20.
	_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set acked_settings = jsonb_set(acked_settings, '{attempt_grant_s}', '20') where device_id = $1`, e.deviceID)
	e.must(err)
	if w := window("G2", strings.Repeat("a", 63)+"2"); w > 21*time.Second || w < 15*time.Second {
		t.Fatalf("window above the acknowledged attempt_grant_s: %v", w)
	}
}

// TestIntegrationLifecyclePolicyStatus: review C7. An approved broker that reports its policy as not ok for more than
// policyStatusCap in a row raises the policy alert, from its own report or, when it goes quiet, from the worker; ok
// clears it. Reports from a pending key keep the streak; a broker that needs an update or is retired raises none.
func TestIntegrationLifecyclePolicyStatus(t *testing.T) {
	e := newLifeEnv(t, nil)
	report := func(br *fakeBroker, status string) {
		t.Helper()
		var rev int64
		e.must(e.a.DB.QueryRow(e.ctx, `select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID).Scan(&rev))
		HandleUp(e.ctx, e.deviceID, e.clientID, br.envelope("state", map[string]any{"policy_revision": rev, "policy_status": status,
			"online": true, "halted": false, "supervisor": "running", "clock": map[string]any{"rollback_detected": false}}))
		e.sent.take()
	}
	since := func() *string {
		t.Helper()
		var v *string
		e.must(e.a.DB.QueryRow(e.ctx, `select last_state->>'policy_status_since' from jit_brokers where device_id = $1`, e.deviceID).Scan(&v))
		return v
	}
	backdate := func() {
		t.Helper()
		_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set last_state = jsonb_set(last_state, '{policy_status_since}', to_jsonb($2::text))
			where device_id = $1`, e.deviceID, time.Now().Add(-policyStatusCap-time.Minute).UTC().Format(startingSinceLayout))
		e.must(err)
	}
	// The worker checks every device; count only this test's (earlier runs may leave devices behind).
	raisedCount := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		n := 0
		for _, al := range e.raised {
			if al.Key == policyAlertKey && al.DeviceID == e.deviceID {
				n++
			}
		}
		return n
	}
	last := func() *Alert {
		e.mu.Lock()
		defer e.mu.Unlock()
		for i := len(e.raised) - 1; i >= 0; i-- {
			if al := e.raised[i]; al.Key == policyAlertKey && al.DeviceID == e.deviceID {
				return &al
			}
		}
		return nil
	}
	resolvedCount := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		n := 0
		for _, k := range e.resolved {
			if k == policyAlertKey {
				n++
			}
		}
		return n
	}

	// 1. Not ok for a moment (a bundle on its way): no alert, and the streak starts at the first report.
	report(e.br, "journal_unavailable")
	first := since()
	if first == nil || raisedCount() != 0 {
		t.Fatalf("a policy not ok for a moment: since %v, %d alerts", first, raisedCount())
	}
	report(e.br, "journal_unavailable")
	if s := since(); s == nil || *s != *first || raisedCount() != 0 {
		t.Fatalf("a second report restarted the streak or alerted: since %v (was %s), %d alerts", s, *first, raisedCount())
	}
	e.m.checkPolicyStatus(e.ctx)
	if raisedCount() != 0 {
		t.Fatalf("the worker alerted on a policy not ok for a moment")
	}

	// 2. Not ok for longer than the cap: the next report alerts, quoting the status.
	backdate()
	report(e.br, "journal_unavailable")
	al := last()
	if al == nil || al.Severity != "major" || !al.Notify || al.DeviceID != e.deviceID {
		t.Fatalf("a policy not ok for too long: %+v", al)
	}
	if d, _ := al.Data.(map[string]any); d["policy_status"] != "journal_unavailable" || !strings.Contains(al.Message, `"journal_unavailable"`) {
		t.Fatalf("the alert does not quote the status: %+v", al)
	}

	// 3. Ok clears it and ends the streak.
	before := resolvedCount()
	report(e.br, "ok")
	if resolvedCount() != before+1 || since() != nil {
		t.Fatalf("an ok report: %d resolved (was %d), since %v", resolvedCount(), before, since())
	}

	// Delegation item 103: a refused newer bundle's revision is kept with the report, and the status streak covers it.
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.envelope("state", map[string]any{"policy_revision": 1, "policy_status": "policy_refused",
		"policy_refused_revision": 99, "online": true, "halted": false, "supervisor": "running", "clock": map[string]any{"rollback_detected": false}}))
	e.sent.take()
	var refusedRev *string
	e.must(e.a.DB.QueryRow(e.ctx, `select last_state->>'policy_refused_revision' from jit_brokers where device_id = $1`, e.deviceID).Scan(&refusedRev))
	if derefS(refusedRev) != "99" || since() == nil {
		t.Fatalf("a refused newer bundle: refused revision %v, since %v", derefS(refusedRev), since())
	}
	report(e.br, "ok")

	// 4. A broker gone quiet after a report not ok: the worker alerts, once per streak. Free text in the status is not
	// quoted.
	raised := raisedCount()
	report(e.br, "Bad <status> text")
	backdate()
	e.m.checkPolicyStatus(e.ctx)
	e.m.checkPolicyStatus(e.ctx)
	if raisedCount() != raised+1 {
		t.Fatalf("the worker on a quiet broker: %d alerts, want 1", raisedCount()-raised)
	}
	if al := last(); al.Data.(map[string]any)["policy_status"] != "not ok" || strings.Contains(al.Message, "<status>") {
		t.Fatalf("the alert quotes free text from the device: %+v", al)
	}
	// It keeps reporting: the alert stays raised (idempotent while open) and the streak keeps its start.
	report(e.br, "Bad <status> text")
	if raisedCount() != raised+2 {
		t.Fatalf("a report after the worker's alert: %d alerts, want 2", raisedCount()-raised)
	}
	report(e.br, "ok")

	// 5. A pending key's reports change nothing: they start no streak, and the approved broker's streak stays.
	br2 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.registerCaps(sampleCaps(nil)))
	e.sent.take()
	raised = raisedCount()
	before = resolvedCount()
	report(br2, "none")
	if s := since(); s != nil || raisedCount() != raised {
		t.Fatalf("a pending key's report started a streak: since %v, %d raised", s, raisedCount()-raised)
	}
	backdate()
	kept := since()
	report(br2, "ok")
	report(br2, "none")
	if s := since(); s == nil || *s != *kept || raisedCount() != raised || resolvedCount() != before {
		t.Fatalf("a pending key's reports: since %v (was %s), %d raised, %d resolved", s, *kept, raisedCount()-raised,
			resolvedCount()-before)
	}
	if code, out := call(t, e.m.rejectKey, e.alice, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
		map[string]any{"key_id": KeyID(br2.key.Public().(ed25519.PublicKey))}); code != 200 {
		t.Fatalf("reject the new key: %d %v", code, out)
	}
	e.sent.take()
	report(e.br, "ok")
	if since() != nil {
		t.Fatalf("an ok report after the key was rejected kept the streak")
	}

	// 5b. A key accepted while the old installation's streak is open (review W1T2-N1): the streak goes with the old
	// installation, so the new one's first report not ok (its first bundle on the way) starts its own and alerts on
	// nothing.
	report(e.br, "none")
	backdate()
	br3 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br3.registerCaps(sampleCaps(nil)))
	e.sent.take()
	if code, out := call(t, e.m.approveKey, e.alice, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
		map[string]any{"key_id": KeyID(br3.key.Public().(ed25519.PublicKey))}); code != 200 {
		t.Fatalf("accept the new key: %d %v", code, out)
	}
	e.sent.take()
	e.br = br3
	if s := since(); s != nil {
		t.Fatalf("the old installation's streak survived the key's acceptance: since %s", *s)
	}
	raised = raisedCount()
	report(e.br, "none")
	if s := since(); s == nil || raisedCount() != raised {
		t.Fatalf("the new installation's first report: since %v, %d raised", s, raisedCount()-raised)
	}
	report(e.br, "ok")

	// 6. A broker that needs an update is sent no policy: its status raises nothing, ends the streak and clears the alert.
	report(e.br, "none")
	backdate()
	_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set proto = 1 where device_id = $1`, e.deviceID)
	e.must(err)
	raised, before = raisedCount(), resolvedCount()
	report(e.br, "none")
	e.m.checkPolicyStatus(e.ctx)
	if raisedCount() != raised || resolvedCount() != before+1 || since() != nil {
		t.Fatalf("a broker that needs an update: %d raised, %d resolved, since %v", raisedCount()-raised,
			resolvedCount()-before, since())
	}

	// 7. A retired broker (being removed) raises none, from its report or the worker.
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set proto = 2, state = 'retired',
		last_state = last_state || jsonb_build_object('policy_status_since', $2::text) where device_id = $1`,
		e.deviceID, time.Now().Add(-policyStatusCap-time.Minute).UTC().Format(startingSinceLayout))
	e.must(err)
	e.m.checkPolicyStatus(e.ctx)
	report(e.br, "none")
	if raisedCount() != raised {
		t.Fatalf("a retired broker raised the policy alert")
	}

	// 8. The retired key registering again returns the record to approved without the old streak (review W1T2-N1).
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set retired_at = now(), last_state = last_state || jsonb_build_object('policy_status_since', $2::text)
		where device_id = $1`, e.deviceID, time.Now().Add(-policyStatusCap-time.Minute).UTC().Format(startingSinceLayout))
	e.must(err)
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(sampleCaps(nil)))
	e.sent.take()
	var state string
	e.must(e.a.DB.QueryRow(e.ctx, `select state from jit_brokers where device_id = $1`, e.deviceID).Scan(&state))
	if state != "approved" || since() != nil {
		t.Fatalf("a retired record back to approved: %s, since %q", state, derefS(since()))
	}
	report(e.br, "none")
	if raisedCount() != raised {
		t.Fatalf("the first report after returning from retire alerted on the old streak")
	}
}

func TestIntegrationLifecycleKeyChangeProto(t *testing.T) {
	e := newLifeEnv(t, nil)
	pins, err := e.m.pinsBody(e.ctx)
	e.must(err)
	policyPub, _ := base64.StdEncoding.DecodeString(pins["policy_key"].(string))
	brokerRow := func() (proto int, pending *int, state string) {
		e.must(e.a.DB.QueryRow(e.ctx, `select proto, pending_proto, state from jit_brokers where device_id = $1`, e.deviceID).Scan(&proto, &pending, &state))
		return
	}
	accept := func(br *fakeBroker) []map[string]any {
		t.Helper()
		e.sent.take()
		if code, out := call(t, e.m.approveKey, e.alice, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
			map[string]any{"key_id": KeyID(br.key.Public().(ed25519.PublicKey))}); code != 200 {
			t.Fatalf("accept key: %d %v", code, out)
		}
		return e.sent.take()
	}

	// 1. The record is an old contract 1 installation's; the new key registers with proto 2 and is accepted.
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set proto = 1 where device_id = $1`, e.deviceID)
	e.must(err)
	br2 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.registerCaps(sampleCaps(nil)))
	if proto, pending, state := brokerRow(); proto != 1 || pending == nil || *pending != 2 || state != "changed_pending" {
		t.Fatalf("held key: proto %d, pending %v, state %s", proto, pending, state)
	}
	fs := accept(br2)
	pol := find(fs, "policy")
	if pol == nil {
		t.Fatalf("accepting a contract 2 key on a contract 1 record sent no bundle: %v", kinds(fs))
	}
	if st := verifySigned(t, pol, domainPolicy, policyPub); st["v"] != float64(2) || st["aud"] != KeyID(br2.key.Public().(ed25519.PublicKey)) {
		t.Fatalf("bundle after accepting the key: v %v, aud %v", st["v"], st["aud"])
	}
	if proto, pending, _ := brokerRow(); proto != 2 || pending != nil || find(fs, "halt") != nil {
		t.Fatalf("after accepting: proto %d, pending %v, frames %v", proto, pending, kinds(fs))
	}
	e.br = br2 // the accepted key sends from here on
	e.state()

	// 2. A key that registers without proto 2 is held with proto 1; accepted, it is issued nothing and halted, and
	// what the device had open ends with update_required.
	id := e.waiting("K1", strings.Repeat("3", 63)+"b")
	before := e.events("broker.update_required")
	br3 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br3.registerOld())
	if proto, pending, _ := brokerRow(); proto != 2 || pending == nil || *pending != 1 {
		t.Fatalf("held contract 1 key: proto %d, pending %v", proto, pending)
	}
	fs = accept(br3)
	if find(fs, "policy") != nil || find(fs, "grant") != nil {
		t.Fatalf("a contract 1 key was sent a bundle or a grant on acceptance: %v", kinds(fs))
	}
	if h := find(fs, "halt"); h == nil || h["on"] != true {
		t.Fatalf("a contract 1 key was not halted on acceptance: %v", kinds(fs))
	}
	if st, reason := e.requestState(id); st != "canceled" || reason != "update_required" || e.events("broker.update_required") != before+1 {
		t.Fatalf("after accepting a contract 1 key: request %s %s, %d events", st, reason, e.events("broker.update_required")-before)
	}
	if code, dev := call(t, e.m.getDevice, e.alice, "GET", map[string]string{"id": fmt.Sprint(e.deviceID)}, nil); code != 200 ||
		dev["module_update_required"] != true {
		t.Fatalf("device after accepting a contract 1 key: %d %v", code, dev["module_update_required"])
	}
	if proto, _, _ := brokerRow(); proto != 1 {
		t.Fatalf("the record kept proto %d after accepting a contract 1 key", proto)
	}

	// 3. A key held before the server kept its proto (pending_proto null) needs an update until it registers again.
	br4 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br4.registerCaps(sampleCaps(nil)))
	_, err = e.a.DB.Exec(e.ctx, `update jit_brokers set pending_proto = null where device_id = $1`, e.deviceID)
	e.must(err)
	fs = accept(br4)
	if find(fs, "policy") != nil || find(fs, "halt") == nil {
		t.Fatalf("a key held without its proto: %v", kinds(fs))
	}
	// Its next register (at every start) says proto 2: from then on it is served.
	HandleUp(e.ctx, e.deviceID, e.clientID, br4.registerCaps(sampleCaps(nil)))
	if proto, _, _ := brokerRow(); proto != 2 {
		t.Fatalf("after the accepted key registered with proto 2: proto %d", proto)
	}
	if pol := find(e.sent.take(), "policy"); pol == nil || verifySigned(t, pol, domainPolicy, policyPub)["v"] != float64(2) {
		t.Fatalf("no version 2 bundle after the accepted key registered with proto 2")
	}

	// 4. The installation changes contract while its key is held (review W1C-L1): each register of the held key
	// refreshes the contract that accepting it adopts, in either direction, and grants nothing meanwhile.
	br5 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br5.registerOld())
	for i, reg := range []func() []byte{func() []byte { return br5.registerCaps(sampleCaps(nil)) }, br5.registerOld,
		func() []byte { return br5.registerCaps(sampleCaps(nil)) }} {
		HandleUp(e.ctx, e.deviceID, e.clientID, reg())
		want := []int{2, 1, 2}[i]
		if proto, pending, state := brokerRow(); proto != 2 || pending == nil || *pending != want || state != "changed_pending" {
			got := "none"
			if pending != nil {
				got = fmt.Sprint(*pending)
			}
			t.Fatalf("held key, register %d: proto %d, pending %s (want %d), state %s", i+1, proto, got, want, state)
		}
	}
	if fs := e.sent.take(); find(fs, "policy") != nil || find(fs, "grant") != nil {
		t.Fatalf("the held key's registers were sent %v", kinds(fs))
	}
	fs = accept(br5)
	if find(fs, "policy") == nil || find(fs, "halt") != nil {
		t.Fatalf("accepting a key held as contract 1 that registered with proto 2 since: %v", kinds(fs))
	}
	if proto, pending, _ := brokerRow(); proto != 2 || pending != nil {
		t.Fatalf("after accepting the updated key: proto %d, pending %v", proto, pending)
	}
}

// TestIntegrationLifecycleUpdateRequired: a broker that registers without proto 2 is refused with update_required
// (D31). It is issued nothing (no capability report stored, no bundle, grant, or approval), what it had open is taken
// back, it is told to halt, its lease reports are revoked, and the device shows that the module needs an update.
func TestIntegrationLifecycleUpdateRequired(t *testing.T) {
	e := newLifeEnv(t, nil)
	// A lease the server holds open for the device in each open state (review W1C-L2), and one already closed. The
	// closing one was already asked to end by a technician (not urgent): it keeps that reason.
	openLeases := []string{newUUID(), newUUID(), newUUID()}
	closedLease := newUUID()
	const techReason = "Ended by a technician."
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline,
			revoke_requested_at, revoke_reason, revoke_urgent)
		values($1, $4, $5, 'app', 'managed_launch', 'active', now() + interval '10 minutes', null, null, false),
		      ($2, $4, $5, 'app', 'managed_launch', 'starting', now() + interval '10 minutes', null, null, false),
		      ($3, $4, $5, 'app', 'managed_launch', 'closing', now() + interval '10 minutes', now() - interval '1 minute', $6, false)`,
		openLeases[0], openLeases[1], openLeases[2], e.clientID, e.deviceID, techReason)
	e.must(err)
	// The closed one as a verified closure leaves it (TestIntegrationMigrationV2 checks every closed lease).
	_, err = e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline, closed_at,
			verified, disposal_state)
		values($1, $2, $3, 'app', 'managed_launch', 'access_closed', now() - interval '1 minute', now() - interval '1 minute', true, 'complete')`,
		closedLease, e.clientID, e.deviceID)
	e.must(err)
	leaseRevokes := func(fs []map[string]any) (open, closed bool) {
		seen := map[any]bool{}
		for _, r := range framesFor(fs, "revoke") {
			want := userText("update_required")
			if r["id"] == openLeases[2] {
				want = techReason
			}
			if r["scope"] == "lease" && r["urgent"] == true && r["reason"] == want {
				seen[r["id"]] = true
			}
			closed = closed || r["id"] == closedLease
		}
		return seen[openLeases[0]] && seen[openLeases[1]] && seen[openLeases[2]], closed
	}
	waiting := e.waiting("C1", strings.Repeat("1", 63)+"a")
	sumR := strings.Repeat("2", 63) + "a"
	reserved := e.waiting("C2", sumR)
	e.approve(reserved)
	g := e.grant(e.up("attempt", attemptBody(t, e.a, "C2", reserved, e.digest(sumR), e.pat)))
	redeemable := e.waiting("C3", strings.Repeat("3", 63)+"a")
	e.approve(redeemable)
	revBefore := e.count(`select capabilities_rev from jit_brokers where device_id = $1`, e.deviceID)
	// The same key registers again without proto 2 (an older module put back).
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerOld())
	fs := e.sent.take()
	if st, reason := e.requestState(waiting); st != "canceled" || reason != "update_required" {
		t.Fatalf("waiting request after a proto 1 register: %s %s", st, reason)
	}
	for _, id := range []int64{reserved, redeemable} {
		if st, reason := e.decisionOf(id); st != "revoked" || reason != "update_required" {
			t.Fatalf("approval %d after a proto 1 register: %s %s", id, st, reason)
		}
	}
	revoked := false
	for _, r := range framesFor(fs, "revoke") {
		revoked = revoked || (r["scope"] == "grant" && r["id"] == g["grant_id"])
	}
	if !revoked {
		t.Fatalf("the unanswered grant was not revoked: %v", kinds(fs))
	}
	if open, closed := leaseRevokes(fs); !open || closed || e.count(`select count(*) from jit_leases where device_id = $1
		and revoke_requested_at is not null and revoke_urgent and revoke_reason = $2`, e.deviceID, userText("update_required")) != 2 ||
		e.count(`select count(*) from jit_leases where lease_uid = $1 and revoke_urgent and revoke_reason = $2
			and revoke_requested_at < now() - interval '30 seconds'`, openLeases[2], techReason) != 1 ||
		e.events("lease.revoke_requested") != 2 {
		t.Fatalf("the open lease when the broker turned: revoke %v (closed one %v), %d events", open, closed, e.events("lease.revoke_requested"))
	}
	refused := func(fs []map[string]any, when string) {
		t.Helper()
		if h := find(fs, "halt"); h == nil || h["on"] != true {
			t.Fatalf("%s: no halt: %v", when, kinds(fs))
		}
		for _, k := range []string{"policy", "pins", "grant"} {
			if find(fs, k) != nil {
				t.Fatalf("%s: %s sent: %v", when, k, kinds(fs))
			}
		}
		// Decisions reach it only to say they were taken back.
		for _, d := range framesFor(fs, "decision") {
			if d["state"] != "revoked" {
				t.Fatalf("%s: decision %v sent", when, d["state"])
			}
		}
	}
	refused(fs, "register")
	if ks := find(fs, "key_status"); ks == nil || ks["state"] != "approved" {
		t.Fatalf("key_status: %v", ks)
	}
	if n := e.events("broker.update_required"); n != 1 {
		t.Fatalf("%d broker.update_required events", n)
	}
	if p := e.count(`select proto from jit_brokers where device_id = $1`, e.deviceID); p != 1 {
		t.Fatalf("proto %d stored", p)
	}
	// Registering again the same way is refused the same way, records no second event, and stores no report.
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerOld())
	refused(e.sent.take(), "second register")
	if n := e.events("broker.update_required"); n != 1 {
		t.Fatalf("%d broker.update_required events after a second register", n)
	}
	// The lease's revoke is repeated at connect (an event only the first time), and so is the grant's (review W4T3-L1).
	e.m.onConnect(e.ctx, e.deviceID)
	fs = e.sent.take()
	grantAgain := false
	for _, r := range framesFor(fs, "revoke") {
		grantAgain = grantAgain || (r["scope"] == "grant" && r["id"] == g["grant_id"])
	}
	if open, _ := leaseRevokes(fs); !open || !grantAgain || e.events("lease.revoke_requested") != 2 {
		t.Fatalf("the revokes at connect: leases %v, grant %v, %d events", open, grantAgain, e.events("lease.revoke_requested"))
	}
	if h := find(fs, "halt"); h == nil || h["on"] != true || find(fs, "policy") != nil || find(fs, "grant") != nil {
		t.Fatalf("connect of a broker that needs an update: %v", kinds(fs))
	}
	if rev := e.count(`select capabilities_rev from jit_brokers where device_id = $1`, e.deviceID); rev != revBefore {
		t.Fatalf("capability report stored: rev %d -> %d", revBefore, rev)
	}
	// The device shows the update, and every route unsupported for it.
	_, dev := call(t, e.m.getDevice, e.alice, "GET", map[string]string{"id": fmt.Sprint(e.deviceID)}, nil)
	if dev["module_update_required"] != true || dev["proto"] != float64(1) {
		t.Fatalf("device: update required %v, proto %v", dev["module_update_required"], dev["proto"])
	}
	if _, ok := dev["capabilities_flat"]; ok {
		t.Fatal("capabilities_flat is still returned")
	}
	routes, _ := dev["routes"].(map[string]any)
	for _, rt := range []string{"fixed_task", "managed_launch", "native_uac", "technician_login"} {
		if r, _ := routes[rt].(map[string]any); r == nil || r["state"] != "unsupported" || r["reason"] != "update_required" {
			t.Fatalf("route %s: %v", rt, routes[rt])
		}
	}
	_, list := callQ(t, e.m.getCapabilities, e.alice, "GET", fmt.Sprintf("client_id=%d", e.clientID), nil)
	if items, _ := list["items"].([]any); len(items) != 1 || items[0].(map[string]any)["module_update_required"] != true {
		t.Fatalf("capabilities list: %v", list["items"])
	}
	// New requests and attempts are refused with update_required, and nothing is recorded.
	rs := find(e.up("request", e.appRequest("C4", strings.Repeat("4", 63)+"a")), "request_state")
	if rs == nil || rs["state"] != "canceled" || rs["reason_code"] != "update_required" || rs["request_id"] != nil {
		t.Fatalf("request from a proto 1 broker: %v", rs)
	}
	if n := e.count(`select count(*) from jit_requests where device_id = $1 and local_id = 'C4'`, e.deviceID); n != 0 {
		t.Fatalf("a proto 1 request was recorded")
	}
	att := attemptBody(t, e.a, "C3", redeemable, e.digest(strings.Repeat("3", 63)+"a"), e.pat)
	fs = e.up("attempt", att)
	if st := attemptStateOf(fs, att["attempt_id"]); e.grant(fs) != nil || st == nil || st["reason_code"] != "update_required" {
		t.Fatalf("attempt from a proto 1 broker: %v (%v)", st, kinds(fs))
	}
	// Anything else it sends is dropped unread, and no bundle is built for it even when one is asked for.
	e.up("native_attempt", map[string]any{})
	if n := e.events("native.attempt_malformed"); n != 0 {
		t.Fatalf("a native attempt from a proto 1 broker was read: %d events", n)
	}
	e.must(e.m.syncPolicyErr(e.ctx, e.deviceID, true, true))
	if fs := e.sent.take(); find(fs, "policy") != nil {
		t.Fatalf("a bundle was sent to a proto 1 broker: %v", kinds(fs))
	}
	// A lease it reports is recorded as an event, never stored, and revoked while open.
	lid := newUUID()
	fs = e.up("lease", map[string]any{"lease_id": lid, "grant_id": nil, "local_id": "C9", "state": "active", "outcome": nil})
	revokedLease := false
	for _, r := range framesFor(fs, "revoke") {
		revokedLease = revokedLease || (r["scope"] == "lease" && r["id"] == lid)
	}
	if !revokedLease || e.events("lease.update_required") != 1 {
		t.Fatalf("lease from a proto 1 broker: revoke %v, %d events", revokedLease, e.events("lease.update_required"))
	}
	if n := e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid); n != 0 || e.alert("jit:lease-unaccounted:"+lid) != nil {
		t.Fatalf("a proto 1 lease was stored")
	}
	// A state report that does not say halted gets the halt again, and no bundle.
	refused(e.up("state", map[string]any{"policy_revision": 0, "policy_status": "ok", "online": true, "halted": false, "supervisor": "running",
		"clock": map[string]any{"rollback_detected": false}}), "state")
	// Back on proto 2: the device gets its bundle, and requests work again.
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.register())
	if fs := e.sent.take(); find(fs, "policy") == nil {
		t.Fatalf("no bundle after registering with proto 2: %v", kinds(fs))
	} else if open, _ := leaseRevokes(fs); !open {
		t.Fatalf("the open lease's revoke was not repeated to the updated broker: %v", kinds(fs))
	}
	if p := e.count(`select proto from jit_brokers where device_id = $1`, e.deviceID); p != 2 {
		t.Fatalf("proto %d after the update", p)
	}
	e.state()
	e.waiting("C5", strings.Repeat("5", 63)+"a")

	// A new device whose first register is without proto 2: its key is trusted on first use and recorded, but it is
	// refused the same way.
	var dev2 int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'LIFE-PC2', 'approved')
		returning id`, e.clientID, "jit-life-old-"+newUUID()).Scan(&dev2))
	e.sent.device.Store(dev2)
	defer e.sent.device.Store(e.deviceID)
	HandleUp(e.ctx, dev2, e.clientID, newBroker().registerOld())
	fs = e.sent.take()
	refused(fs, "first register")
	if find(fs, "ack") == nil {
		t.Fatalf("the first register was not acknowledged: %v", kinds(fs))
	}
	var state string
	var proto, rev int
	e.must(e.a.DB.QueryRow(e.ctx, `select state, proto, capabilities_rev from jit_brokers where device_id = $1`, dev2).Scan(&state, &proto, &rev))
	if state != "approved" || proto != 1 || rev != 0 {
		t.Fatalf("first register: %s, proto %d, capabilities rev %d", state, proto, rev)
	}
	if n := e.count(`select count(*) from jit_events where device_id = $1 and kind = 'broker.update_required'`, dev2); n != 1 {
		t.Fatalf("%d broker.update_required events for the new device", n)
	}
}

// TestIntegrationLifecycleUpdateRequiredUnverified (review W1T3-N6): when a broker turns out to need an update, a
// lease whose closure is unverified is asked to end again, as a technician's revoke asks it, and the revoke is repeated
// at connect until the updated broker reports. What takes access away still happens when canceling the waiting
// requests fails, and the next register cancels them.
func TestIntegrationLifecycleUpdateRequiredUnverified(t *testing.T) {
	e := newLifeEnv(t, nil)
	const techReason = "Ended by a technician."
	unverified, active := newUUID(), newUUID()
	// The unverified closure was asked to end an hour ago and the device has reported since, so connects no longer
	// repeat it.
	_, err := e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline, closed_at,
			verified, disposal_state, revoke_requested_at, revoke_reason, revoke_urgent, updated_at)
		values($1, $3, $4, 'app', 'managed_launch', 'closure_unverified', now() - interval '1 hour', now() - interval '50 minutes',
			false, 'pending', now() - interval '1 hour', $5, false, now() - interval '30 minutes'),
		      ($2, $3, $4, 'app', 'managed_launch', 'active', now() + interval '10 minutes', null, null, null, null, null, false, now())`,
		unverified, active, e.clientID, e.deviceID, techReason)
	e.must(err)
	// Not asked again when the broker turns (review W1T3d-L3): a closure settled as no-record, and one that closed
	// longer ago than updateAskClosures (6 days: the broker keeps a closure it verified 7 days from its own close,
	// W1T3d3-N4), here 6 days and 2 hours. One that closed 5 days ago still is.
	settled, old, sixDays := newUUID(), newUUID(), newUUID()
	_, err = e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state, deadline, closed_at,
			verified, disposal_state, revoke_requested_at, revoke_reason, revoke_urgent, updated_at, outcome)
		values($1, $4, $5, 'app', 'managed_launch', 'closure_unverified', now() - interval '1 hour', now() - interval '50 minutes',
			false, 'pending', now() - interval '1 hour', $6, false, now() - interval '30 minutes', '{"no_record": true}'::jsonb),
		      ($2, $4, $5, 'app', 'managed_launch', 'closure_unverified', now() - interval '6 days 2 hours', now() - interval '6 days 2 hours',
			false, 'pending', now() - interval '6 days 3 hours', $6, false, now() - interval '6 days 2 hours', null),
		      ($3, $4, $5, 'app', 'managed_launch', 'closure_unverified', now() - interval '5 days', now() - interval '5 days',
			false, 'pending', now() - interval '5 days 1 hour', $6, false, now() - interval '5 days', null)`,
		settled, old, sixDays, e.clientID, e.deviceID, techReason)
	e.must(err)
	leaseRevokes := func(fs []map[string]any) map[any]int {
		got := map[any]int{}
		for _, r := range framesFor(fs, "revoke") {
			if r["scope"] == "lease" && r["urgent"] == true {
				got[r["id"]]++
			}
		}
		return got
	}
	e.m.resendRevocations(e.ctx, e.deviceID)
	if got := leaseRevokes(e.sent.take()); len(got) != 0 {
		t.Fatalf("revokes at connect before the broker turned: %v", got)
	}
	// A waiting request whose cancel fails (its version cannot go up), and an approval whose grant is not redeemed.
	waiting := e.waiting("U1", strings.Repeat("5", 63)+"a")
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set version = 2147483647 where id = $1`, waiting)
	e.must(err)
	sumR := strings.Repeat("6", 63) + "a"
	reserved := e.waiting("U2", sumR)
	e.approve(reserved)
	g := e.grant(e.up("attempt", attemptBody(t, e.a, "U2", reserved, e.digest(sumR), e.pat)))
	if g == nil {
		t.Fatal("no grant")
	}
	e.sent.take()
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerOld())
	fs := e.sent.take()
	if st, _ := e.requestState(waiting); st == "canceled" {
		t.Fatal("the cancel did not fail: the test proves nothing")
	}
	grantRevoked := false
	for _, r := range framesFor(fs, "revoke") {
		grantRevoked = grantRevoked || (r["scope"] == "grant" && r["id"] == g["grant_id"])
	}
	if st, reason := e.decisionOf(reserved); st != "revoked" || reason != "update_required" || !grantRevoked {
		t.Fatalf("after the cancel failed: approval %s %s, grant revoked %v", st, reason, grantRevoked)
	}
	if got := leaseRevokes(fs); got[unverified] != 1 || got[active] != 1 || got[sixDays] != 1 || got[settled] != 0 || got[old] != 0 {
		t.Fatalf("lease revokes when the broker turned: %v (settled %s, old %s, six days %s)", got, settled, old, sixDays)
	}
	if n := e.count(`select count(*) from jit_leases where lease_uid in ($1, $2) and (revoke_requested_at >= updated_at
		or updated_at > now() - interval '20 minutes')`, settled, old); n != 0 {
		t.Fatalf("%d settled or old closures were asked again", n)
	}
	// The unverified closure keeps its reason, is now urgent, and its revoke is repeated at connect. Its event was
	// recorded when it was first asked; the active one's is recorded now.
	if n := e.count(`select count(*) from jit_leases where lease_uid = $1 and revoke_reason = $2 and revoke_urgent
		and revoke_requested_at >= updated_at`, unverified, techReason); n != 1 || e.events("lease.revoke_requested") != 1 {
		t.Fatalf("the unverified closure was not asked again (%d), %d events", n, e.events("lease.revoke_requested"))
	}
	e.m.resendRevocations(e.ctx, e.deviceID)
	if got := leaseRevokes(e.sent.take()); got[unverified] != 1 || got[active] != 1 || got[sixDays] != 1 || len(got) != 3 {
		t.Fatalf("lease revokes at connect: %v", got)
	}
	// Once the cancel can run, the next register ends the request.
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set version = 1 where id = $1`, waiting)
	e.must(err)
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerOld())
	e.sent.take()
	if st, reason := e.requestState(waiting); st != "canceled" || reason != "update_required" {
		t.Fatalf("the next register: %s %s", st, reason)
	}
}

// TestIntegrationLifecycleUnaccountedLease (review M3): a lease no grant, request, or Technician Mode session accounts
// for (a broker acting on its own) is recorded with a major alert and revoked; a later report gets the revoke again.
func TestIntegrationLifecycleUnaccountedLease(t *testing.T) {
	e := newLifeEnv(t, nil)
	lid := newUUID()
	body := leaseBodyV2(map[string]any{"lease_id": lid, "local_id": "C9"})
	for i := 0; i < 2; i++ {
		fs := e.up("lease", body)
		revokedLease := false
		for _, r := range framesFor(fs, "revoke") {
			revokedLease = revokedLease || (r["scope"] == "lease" && r["id"] == lid)
		}
		if al := e.alert("jit:lease-unaccounted:" + lid); al == nil || al.Severity != "major" || !revokedLease {
			t.Fatalf("an unaccounted lease (report %d): alert %v, revoke sent %v", i+1, al, revokedLease)
		}
	}
	if n := e.events("lease.unaccounted"); n != 1 {
		t.Fatalf("%d lease.unaccounted events", n)
	}
}

// Grants and decisions outlive their device (0153): deleting a device leaves them with no device_id. One of those must
// not end a sweep that reads device ids, neither the grant query for the grants after it (a failed scan closes the rows)
// nor the take-back when the technician who approved it is suspended.
func TestIntegrationLifecycleDeletedDevice(t *testing.T) {
	e := newLifeEnv(t, nil)
	issue := func(local, sum string) map[string]any {
		t.Helper()
		id := e.waiting(local, sum)
		e.approve(id)
		g := e.grant(e.up("attempt", attemptBody(t, e.a, local, id, e.digest(sum), e.pat)))
		if g == nil {
			t.Fatalf("no grant for %s", local)
		}
		// A minute past, not a second: the database's clock, which sets it, and this process's can be more than a second apart.
		_, err := e.a.DB.Exec(e.ctx, `update jit_grants set redeem_by = now() - interval '1 minute' where id = $1::text::uuid`, g["grant_id"])
		e.must(err)
		return g
	}
	// What deleting a device leaves (its foreign keys set null), made on a grant and its decision that Alice approved,
	// with the grant past redeem_by and never queried: the sweep would pick it up.
	gone := issue("D1", strings.Repeat("d", 64))
	_, err := e.a.DB.Exec(e.ctx, `update jit_grants set device_id = null, client_id = null where id = $1::text::uuid`, gone["grant_id"])
	e.must(err)
	_, err = e.a.DB.Exec(e.ctx, `update jit_decisions set device_id = null, client_id = null
		where id = (select decision_id from jit_grants where id = $1::text::uuid)`, gone["grant_id"])
	e.must(err)
	t.Cleanup(func() { // the test's own orphans go when it ends; the grant first, since it holds its decision
		ctx := context.Background()
		var decision *int64
		if e.a.DB.QueryRow(ctx, `delete from jit_grants where id = $1::text::uuid returning decision_id`, gone["grant_id"]).Scan(&decision) == nil &&
			decision != nil {
			_, _ = e.a.DB.Exec(ctx, `delete from jit_decisions where id = $1`, *decision)
		}
	})

	live := issue("D2", strings.Repeat("e", 64))
	e.m.queryGrants(e.ctx, 0)
	if q := find(e.sent.take(), "grant_query"); q == nil || q["grant_id"] != live["grant_id"] {
		t.Fatalf("grant_query with a grant of a deleted device in the sweep: %v", q)
	}
	if n := e.count(`select count(*) from jit_grants where id = $1::text::uuid and queried_at is not null`, gone["grant_id"]); n != 0 {
		t.Fatal("the grant of a deleted device was queried")
	}

	// Suspending Alice reaches the device that remains: its grant is taken back and the device told.
	code, out := call(t, e.m.emergency, e.bob, "POST", nil, map[string]any{"action": "suspend_technician", "technician_id": e.alice.ID,
		"reason": "a test"})
	if code != 200 || out["devices_notified"] != float64(1) {
		t.Fatalf("suspend with a grant of a deleted device: %d %v", code, out)
	}
	if rv := find(e.sent.take(), "revoke"); rv == nil || rv["scope"] != "technician" {
		t.Fatalf("no technician revoke: %v", rv)
	}
	if n := e.count(`select count(*) from jit_grants where id = $1::text::uuid and state = 'issued'`, live["grant_id"]); n != 0 {
		t.Fatal("the grant on the remaining device is still issued")
	}
}

// A lab certification build (matrix_rev with "-lab") is refused unless the server allows lab builds
// (KAJIGGER_JIT_ALLOW_LAB_BROKERS, review B1): it is treated as a broker that needs an update, the alert
// jit:broker-lab-build is raised, and the device shows why. Allowed, it is used like a release build; refused again
// since it registered, it loses what it holds at the next connect; and it cannot pass on a release build's report
// through a key change.
func TestIntegrationLifecycleLabBuild(t *testing.T) {
	labBuildsAllowed.Store(false)
	t.Cleanup(func() { labBuildsAllowed.Store(false) })
	e := newLifeEnv(t, nil)
	const labRev = "2026.12.1-lab"
	labCaps := func() map[string]any { return sampleCaps(func(c map[string]any) { c["matrix_rev"] = labRev }) }
	halted := func(fs []map[string]any, when string, pinsToo bool) {
		t.Helper()
		if h := find(fs, "halt"); h == nil || h["on"] != true {
			t.Fatalf("%s: no halt: %v", when, kinds(fs))
		}
		for _, k := range []string{"policy", "pins", "grant"} {
			if find(fs, k) != nil && (k != "pins" || !pinsToo) {
				t.Fatalf("%s: %s sent: %v", when, k, kinds(fs))
			}
		}
	}
	device := func() map[string]any {
		t.Helper()
		code, dev := call(t, e.m.getDevice, e.alice, "GET", map[string]string{"id": fmt.Sprint(e.deviceID)}, nil)
		if code != 200 {
			t.Fatalf("device: %d %v", code, dev)
		}
		return dev
	}
	raisedN := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		n := 0
		for _, al := range e.raised {
			if al.Key == labAlertKey {
				n++
			}
		}
		return n
	}

	// 1. A release build with a waiting request, an approval with its grant out, and an approval not yet used.
	waiting := e.waiting("L1", strings.Repeat("4", 63)+"a")
	sumR := strings.Repeat("5", 63) + "a"
	reserved := e.waiting("L2", sumR)
	e.approve(reserved)
	g := e.grant(e.up("attempt", attemptBody(t, e.a, "L2", reserved, e.digest(sumR), e.pat)))
	if g == nil {
		t.Fatal("no grant for L2")
	}
	redeemable := e.waiting("L3", strings.Repeat("6", 63)+"a")
	e.approve(redeemable)
	revSent := e.count(`select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID)

	// 2. The same key registers as a lab build: refused, what it held ends, the alert opens, the device shows why.
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(labCaps()))
	fs := e.sent.take()
	halted(fs, "lab register", false)
	if st, reason := e.requestState(waiting); st != "canceled" || reason != "update_required" {
		t.Fatalf("waiting request: %s %s", st, reason)
	}
	for _, id := range []int64{reserved, redeemable} {
		if st, reason := e.decisionOf(id); st != "revoked" || reason != "update_required" {
			t.Fatalf("approval %d: %s %s", id, st, reason)
		}
	}
	revoked := false
	for _, r := range framesFor(fs, "revoke") {
		revoked = revoked || (r["scope"] == "grant" && r["id"] == g["grant_id"])
	}
	if !revoked {
		t.Fatalf("the grant out was not revoked: %v", kinds(fs))
	}
	if al := e.alert(labAlertKey); al == nil || al.Severity != "major" || !strings.Contains(al.Message, labRev) {
		t.Fatalf("lab alert: %+v", al)
	}
	if n := e.events("broker.lab_build_refused"); n != 1 {
		t.Fatalf("%d broker.lab_build_refused events", n)
	}
	dev := device()
	if dev["module_update_required"] != true || dev["module_refusal"] != "lab_build" || dev["lab_build"] != true || dev["lab_builds_allowed"] != false {
		t.Fatalf("device: update %v, refusal %v, lab %v, allowed %v", dev["module_update_required"], dev["module_refusal"], dev["lab_build"],
			dev["lab_builds_allowed"])
	}
	routes, _ := dev["routes"].(map[string]any)
	for _, rt := range []string{"fixed_task", "managed_launch", "native_uac", "technician_login"} {
		if r, _ := routes[rt].(map[string]any); r == nil || r["state"] != "unsupported" || r["reason"] != "lab_build" {
			t.Fatalf("route %s: %v", rt, routes[rt])
		}
	}
	if caps, _ := dev["capabilities"].(map[string]any); caps == nil || caps["matrix_rev"] != labRev {
		t.Fatalf("the device does not show the lab build's matrix_rev: %v", dev["capabilities"])
	}
	// What it asks for is refused as from a broker that needs an update.
	rs := find(e.up("request", e.appRequest("L4", strings.Repeat("7", 63)+"a")), "request_state")
	if rs == nil || rs["state"] != "canceled" || rs["reason_code"] != "update_required" {
		t.Fatalf("a lab build's request: %v", rs)
	}
	trs := find(e.up("techmode_request", map[string]any{"local_id": "LT1", "requester": e.pat, "note": "tools"}), "request_state")
	if trs == nil || trs["state"] != "canceled" || trs["reason_code"] != "update_required" {
		t.Fatalf("a lab build's Technician Mode request: %v", trs)
	}
	// A lease it reports is recorded as an event, never stored, and revoked while open.
	lid := newUUID()
	revokedLease := false
	for _, r := range framesFor(e.up("lease", map[string]any{"lease_id": lid, "grant_id": nil, "local_id": "LL1", "state": "active", "outcome": nil}), "revoke") {
		revokedLease = revokedLease || (r["scope"] == "lease" && r["id"] == lid)
	}
	if !revokedLease || e.count(`select count(*) from jit_leases where device_id = $1 and lease_uid = $2`, e.deviceID, lid) != 0 {
		t.Fatalf("a lab build's lease: revoked %v", revokedLease)
	}
	// Registering again records no second event; a connect halts it and sends no bundle.
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(labCaps()))
	halted(e.sent.take(), "second lab register", false)
	e.m.onConnect(e.ctx, e.deviceID)
	halted(e.sent.take(), "connect", true)
	if n := e.events("broker.lab_build_refused"); n != 1 {
		t.Fatalf("%d broker.lab_build_refused events after registering again", n)
	}
	if rev := e.count(`select policy_revision_sent from jit_brokers where device_id = $1`, e.deviceID); rev != revSent {
		t.Fatalf("a refused lab build was sent a bundle: revision %d -> %d", revSent, rev)
	}

	// 3. Allowed (the lab server): the same build is used like a release build, and the alert is resolved.
	labBuildsAllowed.Store(true)
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(labCaps()))
	fs = e.sent.take()
	if find(fs, "policy") == nil || find(fs, "pins") == nil {
		t.Fatalf("an allowed lab build got no bundle: %v", kinds(fs))
	}
	if !e.wasResolved(labAlertKey) {
		t.Fatal("the lab alert was not resolved once lab builds were allowed")
	}
	if dev := device(); dev["module_update_required"] != false || dev["module_refusal"] != nil || dev["lab_build"] != true || dev["lab_builds_allowed"] != true {
		t.Fatalf("allowed: update %v, refusal %v, lab %v, allowed %v", dev["module_update_required"], dev["module_refusal"], dev["lab_build"],
			dev["lab_builds_allowed"])
	}
	e.state()
	allowed := e.waiting("L5", strings.Repeat("8", 63)+"a")
	e.approve(allowed)

	// 4. Refused again (the server restarted without the setting): the next connect takes back what it holds.
	labBuildsAllowed.Store(false)
	before := raisedN()
	e.m.onConnect(e.ctx, e.deviceID)
	halted(e.sent.take(), "connect after the setting turned off", true)
	if st, reason := e.decisionOf(allowed); st != "revoked" || reason != "update_required" {
		t.Fatalf("approval after the setting turned off: %s %s", st, reason)
	}
	if raisedN() <= before {
		t.Fatal("the lab alert was not raised at connect")
	}

	// 5. A release build again, then a lab build installed with a new key: held with its own report, and accepted, it
	// is refused on that report, not on the release build's the record held.
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(sampleCaps(nil)))
	if fs := e.sent.take(); find(fs, "policy") == nil {
		t.Fatalf("the release build got no bundle: %v", kinds(fs))
	}
	e.state()
	br2 := newBroker()
	HandleUp(e.ctx, e.deviceID, e.clientID, br2.registerCaps(labCaps()))
	e.sent.take()
	if n := e.count(`select count(*) from jit_brokers where device_id = $1 and state = 'changed_pending'
		and capabilities->>'matrix_rev' = '2026.12.1' and pending_capabilities->>'matrix_rev' = $2`, e.deviceID, labRev); n != 1 {
		t.Fatal("the held lab build's report was not kept with its key")
	}
	refusedBefore := e.events("broker.lab_build_refused")
	if code, out := call(t, e.m.approveKey, e.alice, "POST", map[string]string{"id": fmt.Sprint(e.deviceID)},
		map[string]any{"key_id": KeyID(br2.key.Public().(ed25519.PublicKey))}); code != 200 || out["module_refusal"] != "lab_build" {
		t.Fatalf("accept the lab build's key: %d refusal %v", code, out["module_refusal"])
	}
	halted(e.sent.take(), "accepted lab key", true)
	if n := e.count(`select count(*) from jit_brokers where device_id = $1 and capabilities->>'matrix_rev' = $2 and pending_capabilities is null`,
		e.deviceID, labRev); n != 1 {
		t.Fatal("accepting the key did not adopt its report")
	}
	if n := e.events("broker.lab_build_refused"); n != refusedBefore+1 {
		t.Fatalf("%d broker.lab_build_refused events after accepting the key", n-refusedBefore)
	}

	// 6. The checks under the broker's lock read the stored report too: a record that turned into a lab build after a
	// request was made (set here directly, so nothing ended the request) approves nothing.
	e.br = br2
	HandleUp(e.ctx, e.deviceID, e.clientID, e.br.registerCaps(sampleCaps(nil)))
	e.sent.take()
	e.state()
	late := e.waiting("L6", strings.Repeat("9", 63)+"a")
	_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set capabilities = jsonb_set(capabilities, '{matrix_rev}', to_jsonb($2::text)) where device_id = $1`,
		e.deviceID, labRev)
	e.must(err)
	if code, out := e.decide(e.alice, late, map[string]any{"action": "approve"}); code != 409 || out["code"] != "update_required" {
		t.Fatalf("approving for a record that turned into a lab build: %d %v", code, out)
	}

	// 7. The same for an approval made while the record was a release build: redeeming an attempt on a connection that
	// still holds the release record, and the issuer's checks for the approval, both refuse it.
	setRev := func(rev string) {
		t.Helper()
		_, err := e.a.DB.Exec(e.ctx, `update jit_brokers set capabilities = jsonb_set(capabilities, '{matrix_rev}', to_jsonb($2::text)) where device_id = $1`,
			e.deviceID, rev)
		e.must(err)
	}
	setRev("2026.12.1")
	sumLate := strings.Repeat("9", 63) + "a"
	e.approve(late)
	release, err := e.m.loadBroker(e.ctx, e.deviceID)
	e.must(err)
	raw, err := json.Marshal(attemptBody(t, e.a, "L6", late, e.digest(sumLate), e.pat))
	e.must(err)
	var at wire.Attempt
	e.must(json.Unmarshal(raw, &at))
	setRev(labRev)
	e.must(e.m.redeemAttempt(e.ctx, &upCtx{DeviceID: e.deviceID, ClientID: e.clientID, Broker: release}, at))
	fs = e.sent.take()
	if as := find(fs, "attempt_state"); as == nil || as["reason_code"] != "update_required" || find(fs, "grant") != nil {
		t.Fatalf("redeeming on a record that turned into a lab build: %v", fs)
	}
	var decID int64
	e.must(e.a.DB.QueryRow(e.ctx, `select id from jit_decisions where request_id = $1 order by id desc limit 1`, late).Scan(&decID))
	var rf *refusal
	if err := e.m.issuer.Precheck(e.ctx, decID); !errors.As(err, &rf) || rf.Code != "update_required" {
		t.Fatalf("issuing on a record that turned into a lab build: %v", err)
	}
}

// approverWithoutSecurity is a real technician who may approve (jit.approve) but has no admin access security
// (jit.security): the issuer loads the approver from the database, so an in-memory copy of another user is not enough.
func (e *lifeEnv) approverWithoutSecurity() *auth.User {
	e.t.Helper()
	var role, id int64
	e.must(e.a.DB.QueryRow(e.ctx, `insert into roles(name, description, permissions) values($1, 'JIT approver without admin access security',
		array['jit.view', 'jit.approve']) returning id`, "JIT approver "+newUUID()[:8]).Scan(&role))
	e.must(e.a.DB.QueryRow(e.ctx, `insert into users(email, name, password_hash, role_id) values($1, 'Erin', 'x', $2) returning id`,
		"erin-life-"+newUUID()[:8]+"@jit.test", role).Scan(&id))
	u, err := auth.LoadUser(e.ctx, e.a.DB, id)
	e.must(err)
	u.SecondFactor = "totp"
	if !u.Can("jit.approve") || u.Can("jit.security") {
		e.t.Fatalf("the approver's permissions: %v", u.Perms)
	}
	return u
}

// TestIntegrationLifecycleNativeNoDetails (Fable's assessment of the lab's native requests: ND-H1, ND-M1, ND-M2,
// ND-L1): a prompt whose details were not read is unidentified, reported so by the broker (class reason
// details_not_read) or read so by the server from what it has (reported displayed with no location: the lab case).
// It is denied by default with the hand-off; where the tenant lets technicians review unidentified prompts, only a
// technician with admin access security approves it, acknowledging what is unknown. A command line that was not read
// needs admin access security too. A native lease says when nothing was compared, and stores the broker's warning.
func TestIntegrationLifecycleNativeNoDetails(t *testing.T) {
	e := newLifeEnv(t, nil)
	now := func() string { return time.Now().UTC().Format(time.RFC3339) }
	// unread is a prompt whose details were not read, with the native part's class, reason, and observation exactly
	// as the lab's 0.1.29 broker sent them on 2026-12-09 (displayed, path_not_shown: labNoDetailsFrame) or as the
	// contract's sample has them (unidentified, details_not_read: docs/jit-samples/up-request-native-details-not-read.json).
	// Kind unknown, no location, command line, or class ID, details not opened, no evidence. The ids and the host are
	// this test's, so its attempts match.
	sample, err := os.ReadFile("../../../docs/jit-samples/up-request-native-details-not-read.json")
	e.must(err)
	var contract struct {
		Native map[string]any `json:"native"`
	}
	var lab map[string]any
	e.must(json.Unmarshal(sample, &contract))
	e.must(json.Unmarshal([]byte(labNoDetailsFrame), &lab))
	frames := map[string]map[string]any{"displayed": lab, "unidentified": contract.Native}
	unread := func(local, class string) (map[string]any, func(int64) map[string]any) {
		req, att := e.nativeOwn(local, class)
		n, frame := req["native"].(map[string]any), frames[class]
		n["evidence_class"], n["class_reason"], n["observation"] = frame["evidence_class"], frame["class_reason"], frame["observation"]
		return req, att
	}
	stored := func(id int64) (class, reason, trace, msg string) {
		e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(evidence_class, ''), coalesce(native->>'class_reason', ''), coalesce(trace::text, ''),
			coalesce(user_message, '') from jit_requests where id = $1`, id).Scan(&class, &reason, &trace, &msg))
		return
	}
	approveFlag := func(step string, id int64, want bool) {
		t.Helper()
		_, one := call(t, e.m.getRequest, e.alice, "GET", map[string]string{"id": fmt.Sprint(id)}, nil)
		_, list := call(t, e.m.listRequests, e.alice, "GET", nil, nil)
		inList := any(nil)
		for _, it := range list["items"].([]any) {
			if row := it.(map[string]any); row["id"] == float64(id) {
				inList = row["approve_needs_security"]
			}
		}
		if one["approve_needs_security"] != want || inList != want {
			t.Fatalf("%s: approve_needs_security %v on the record, %v in the list, want %v", step, one["approve_needs_security"], inList, want)
		}
	}

	// 1. Denied by default (native_unidentified deny), whichever way the broker reported it, and recorded as
	// unidentified / details_not_read; the user is sent to the desktop request (the hand-off).
	for _, class := range []string{"unidentified", "displayed"} {
		req, _ := unread("D-"+class, class)
		rs := find(e.up("request", req), "request_state")
		if rs == nil || rs["state"] != "denied" || rs["reason_code"] != "program_unidentified" {
			t.Fatalf("details not read (reported %s), by default: %v", class, rs)
		}
		c, r, trace, msg := stored(int64(rs["request_id"].(float64)))
		if c != "unidentified" || r != "details_not_read" || !strings.Contains(msg, "on your desktop") ||
			(class == "displayed") != strings.Contains(trace, "evaluated as unidentified (details_not_read)") {
			t.Fatalf("details not read (reported %s): stored %s %s %q, trace %s", class, c, r, msg, trace)
		}
	}

	// 2. Where the tenant lets technicians review unidentified prompts: admin access security and the
	// acknowledgment; a technician without admin access security may still deny.
	_, err = e.a.DB.Exec(e.ctx, `insert into jit_settings(client_id, body) values($1, '{"native_unidentified": "technician"}')
		on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, e.clientID)
	e.must(err)
	erin := e.approverWithoutSecurity()
	both := map[string]any{"action": "approve", "acknowledge_unidentified": true}
	var grantedLease string
	for _, class := range []string{"unidentified", "displayed"} {
		req, att := unread("T-"+class, class)
		rs := find(e.up("request", req), "request_state")
		if rs == nil || rs["state"] != "awaiting_approval" {
			t.Fatalf("details not read (reported %s), technician review: %v", class, rs)
		}
		id := int64(rs["request_id"].(float64))
		var notices string
		e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(eval_result->'notices', '[]')::text from jit_requests where id = $1`, id).Scan(&notices))
		if !strings.Contains(notices, nativeUnknowns) || !strings.Contains(notices, detailsNotReadReuse) ||
			strings.Contains(notices, unidentifiedReuse) || !strings.Contains(notices, "Approving it needs a technician with admin access security.") {
			t.Fatalf("details not read (reported %s): the approver is not told what is unknown and how far the approval reaches: %s",
				class, notices)
		}
		approveFlag("details not read, reported "+class, id, true)
		if code, out := e.decide(erin, id, both); code != 403 || !strings.Contains(fmt.Sprint(out["error"]), "nothing identifies the program") {
			t.Fatalf("details not read (reported %s), approved without admin access security: %d %v", class, code, out)
		}
		if code, out := e.decide(e.alice, id, map[string]any{"action": "approve", "acknowledge_no_verified_publisher": true}); code != 400 ||
			!strings.Contains(fmt.Sprint(out["error"]), "acknowledge_unidentified") {
			t.Fatalf("details not read (reported %s), approved without the acknowledgment: %d %v", class, code, out)
		}
		code, out := e.decide(e.alice, id, both)
		if code != 200 || out["grant_state"] != "none" || out["request"].(map[string]any)["approve_needs_security"] != true {
			t.Fatalf("details not read (reported %s), approved with the acknowledgment: %d %v", class, code, out)
		}
		var note string
		e.must(e.a.DB.QueryRow(e.ctx, `select coalesce(d.internal_note, '') from jit_decisions d join jit_requests r on r.decision_id = d.id
			where r.id = $1`, id).Scan(&note))
		if !strings.Contains(note, ackDetailsNotRead.Sentence) || strings.Contains(note, unidentifiedReuse) {
			t.Fatalf("details not read (reported %s): the approval does not record what was acknowledged: %q", class, note)
		}
		a := att(id)
		fs := e.up("attempt", a)
		g := e.grant(fs)
		if class == "displayed" {
			// The approval is for an unidentified prompt; a broker that still reports it displayed gets none.
			if st := attemptStateOf(fs, a["attempt_id"]); g != nil || st == nil || st["reason_code"] != "evidence_changed" {
				t.Fatalf("an attempt reporting the prompt displayed: %v %v", kinds(fs), st)
			}
			continue
		}
		if g == nil || g["native"].(map[string]any)["evidence_class"] != "unidentified" {
			t.Fatalf("the grant for an unidentified prompt: %v", kinds(fs))
		}
		e.up("grant_state", grantStateBody(g, "consumed", ""))
		grantedLease = newUUID()
		e.up("lease", leaseBodyV2(map[string]any{"lease_id": grantedLease, "grant_id": g["grant_id"], "local_id": "T-" + class,
			"attempt_id": a["attempt_id"], "kind": "native", "route": "native_uac", "exchange": map[string]any{"state": "started",
				"prepared_at": now(), "released_at": now(), "authenticated_at": now(), "started_at": now(), "credential_closed_at": now(),
				"reason_code": nil},
			"workload": map[string]any{"state": "running", "first_process": map[string]any{"pid": 5300, "image": `C:\Windows\System32\cmd.exe`,
				"created_at": now(), "matches": nil}, "ended_at": nil, "untracked": []any{}}}))
	}
	// A technician without admin access security denies one.
	req, _ := unread("T-deny", "unidentified")
	denyID := int64(find(e.up("request", req), "request_state")["request_id"].(float64))
	if code, out := e.decide(erin, denyID, map[string]any{"action": "deny", "user_note": "Use the desktop request."}); code != 200 {
		t.Fatalf("denying an unidentified prompt without admin access security: %d %v", code, out)
	}

	// 3. ND-M1: a command line that was not read (arguments null) needs admin access security; one that was read and
	// shown does not.
	notRead, _ := e.nativeOwn("M-null", "displayed")
	nullID := int64(find(e.up("request", notRead), "request_state")["request_id"].(float64))
	approveFlag("a command line not read", nullID, true)
	if code, out := e.decide(erin, nullID, map[string]any{"action": "approve"}); code != 403 ||
		!strings.Contains(fmt.Sprint(out["error"]), "command line was not read") {
		t.Fatalf("approving a prompt whose command line was not read, without admin access security: %d %v", code, out)
	}
	shownReq, shownAtt := e.nativeOwn("M-shown", "displayed")
	shownReq["native"].(map[string]any)["observation"].(map[string]any)["arguments"] = map[string]any{"exact": "/S", "display": "/S",
		"redacted": 0, "truncated": false, "exact_length": 2}
	shownID := int64(find(e.up("request", shownReq), "request_state")["request_id"].(float64))
	approveFlag("a command line read and shown", shownID, false)
	if code, out := e.decide(erin, shownID, map[string]any{"action": "approve"}); code != 200 {
		t.Fatalf("approving a prompt whose command line is shown, without admin access security: %d %v", code, out)
	}
	// The grant refuses on the same rule (the issuer's own check): once the stored prompt has no location, it reads as
	// unidentified, which this approver may not approve.
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set native = jsonb_set(native, '{observation,path}', 'null') where id = $1`, shownID)
	e.must(err)
	approveFlag("a stored prompt without a location", shownID, true)
	sa := shownAtt(shownID)
	fs := e.up("attempt", sa)
	if st := attemptStateOf(fs, sa["attempt_id"]); e.grant(fs) != nil || st == nil || st["reason_code"] != "outside_technician_scope" {
		t.Fatalf("a grant for an approval without admin access security of a prompt without a location: %v %v", kinds(fs), st)
	}

	// 4. ND-L1: nothing_compared on lease rows, and the broker's warning stored as a native event on its lease.
	leaseOf := func(uid string) map[string]any {
		t.Helper()
		row, err := e.a.QueryMap(e.ctx, `select `+leaseRow+` from `+leaseFrom+` where l.device_id = $1 and l.lease_uid = $2`, e.deviceID, uid)
		e.must(err)
		return row
	}
	if row := leaseOf(grantedLease); row["nothing_compared"] != true {
		t.Fatalf("a native lease whose prompt's details were not read: nothing_compared %v", row["nothing_compared"])
	}
	// A program prompt whose file the broker opened: compared, until the broker says it held none.
	heldReq, heldAtt := e.nativeOwn("L-held", "displayed")
	h := sha256.Sum256([]byte(t.Name() + "/held"))
	heldReq["evidence"] = evidenceFor(hex.EncodeToString(h[:]), "")
	heldReq["native"].(map[string]any)["observation"].(map[string]any)["arguments"] = map[string]any{"exact": "", "display": "",
		"redacted": 0, "truncated": false, "exact_length": 0}
	heldID := int64(find(e.up("request", heldReq), "request_state")["request_id"].(float64))
	e.approve(heldID)
	ha := heldAtt(heldID)
	g := e.grant(e.up("attempt", ha))
	if g == nil {
		t.Fatalf("no grant for the held prompt")
	}
	e.up("grant_state", grantStateBody(g, "consumed", ""))
	heldLease := newUUID()
	e.up("lease", leaseBodyV2(map[string]any{"lease_id": heldLease, "grant_id": g["grant_id"], "local_id": "L-held", "attempt_id": ha["attempt_id"],
		"kind": "native", "route": "native_uac", "exchange": map[string]any{"state": "started", "prepared_at": now(), "released_at": now(),
			"authenticated_at": now(), "started_at": now(), "credential_closed_at": now(), "reason_code": nil},
		"workload": map[string]any{"state": "running", "first_process": nil, "ended_at": nil, "untracked": []any{}}}))
	if row := leaseOf(heldLease); row["nothing_compared"] != false {
		t.Fatalf("a program prompt whose file was held: nothing_compared %v", row["nothing_compared"])
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set native = jsonb_set(native, '{observation,kind}', '"installer_package"') where id = $1`, heldID)
	e.must(err)
	if row := leaseOf(heldLease); row["nothing_compared"] != true {
		t.Fatalf("an installer prompt: nothing_compared %v", row["nothing_compared"])
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set native = jsonb_set(native, '{observation,kind}', '"program"') where id = $1`, heldID)
	e.must(err)
	// A program prompt whose request carries no opened file: the broker held none.
	var heldSum string
	e.must(e.a.DB.QueryRow(e.ctx, `update jit_requests set sha256 = '' where id = $1 returning (select sha256 from jit_requests where id = $1)`,
		heldID).Scan(&heldSum))
	if row := leaseOf(heldLease); row["nothing_compared"] != true {
		t.Fatalf("a program prompt without an opened file: nothing_compared %v", row["nothing_compared"])
	}
	_, err = e.a.DB.Exec(e.ctx, `update jit_requests set sha256 = $2 where id = $1`, heldID, heldSum)
	e.must(err)
	if row := leaseOf(heldLease); row["nothing_compared"] != false {
		t.Fatalf("the held prompt restored: nothing_compared %v", row["nothing_compared"])
	}
	// The broker's warning, with the details WS5b sends (80869a1: no image path).
	e.up("event", map[string]any{"category": nativeNotComparedCategory, "severity": "warning",
		"message": "No file was held, so the first process will not be compared.", "data": map[string]any{"lease_id": heldLease,
			"pid": 4321, "prompt_kind": "program", "evidence_class": "displayed", "class_reason": "location_from_requester"}})
	if n := e.count(`select count(*) from jit_events where device_id = $1 and lease_uid = $2 and kind = $3 and request_id = $4`,
		e.deviceID, heldLease, nativeNotComparedEvent, heldID); n != 1 {
		t.Fatalf("the broker's warning that nothing was compared: %d events on the lease", n)
	}
	// Where the lease view finds it, as with the other native warnings: the kind; the lease the server matched at the
	// body's top level (lease_id); the broker's details under data.data, beside data.category and data.severity.
	_, one := call(t, e.m.getLease, e.alice, "GET", map[string]string{"id": fmt.Sprint(leaseOf(heldLease)["id"])}, nil)
	var warning map[string]any
	for _, ev := range one["events"].([]any) {
		if ev := ev.(map[string]any); ev["kind"] == nativeNotComparedEvent {
			warning = ev["body"].(map[string]any)
		}
	}
	if warning == nil {
		t.Fatalf("the lease's events do not carry the warning: %v", one["events"])
	}
	data, _ := warning["data"].(map[string]any)
	inner, _ := data["data"].(map[string]any)
	if warning["kind"] != nativeNotComparedEvent || warning["lease_id"] != heldLease || warning["actor_type"] != "broker" ||
		data["category"] != nativeNotComparedCategory || data["severity"] != "warning" || inner["lease_id"] != heldLease ||
		inner["pid"] != float64(4321) || inner["prompt_kind"] != "program" || inner["class_reason"] != "location_from_requester" {
		t.Fatalf("the warning warning: %v", warning)
	}
	if row := leaseOf(heldLease); row["nothing_compared"] != true {
		t.Fatalf("a lease the broker's warning names: nothing_compared %v", row["nothing_compared"])
	}
	// Other routes carry no flag.
	appLease := newUUID()
	_, err = e.a.DB.Exec(e.ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state) values($1, $2, $3, 'app',
		'managed_launch', 'active')`, appLease, e.clientID, e.deviceID)
	e.must(err)
	if row := leaseOf(appLease); row["nothing_compared"] != nil {
		t.Fatalf("a lease on another route: nothing_compared %v", row["nothing_compared"])
	}
}
