//go:build integration

package jit

// End-to-end checks of the server side against a real database. Run against a throwaway copy only:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_cr_jit KAJIGGER_MASTER_KEY=... go test -tags integration ./internal/jit -run Integration -v

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	kjconfig "kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
	"kajigger/internal/vault"
)

func testApp(t *testing.T) *app.App {
	t.Helper()
	cfg, err := kjconfig.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a kajigger_cr_* copy database")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg.PublicURL = "https://itkj.example.test"
	return &app.App{Cfg: cfg, DB: pool, Vault: v}
}

// frames records what the server sends to devices. The test database keeps devices from earlier runs and the test
// hooks report every device online, so only frames for the device the test names are kept.
type frames struct {
	mu       sync.Mutex
	list     []map[string]any
	device   atomic.Int64
	onPolicy atomic.Pointer[func(deviceID int64)]
}

func (f *frames) send(deviceID int64, payload any) bool {
	if d := f.device.Load(); d != 0 && d != deviceID {
		return true
	}
	raw, _ := json.Marshal(payload)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["_device"] = deviceID
	f.mu.Lock()
	f.list = append(f.list, m)
	f.mu.Unlock()
	if fn := f.onPolicy.Load(); fn != nil && m["kind"] == "policy" {
		(*fn)(deviceID)
	}
	return true
}

// acksPolicies makes the fake broker acknowledge every policy bundle it is sent, as a device does once it verified the
// bundle: a grant waits for that acknowledgment (D26). nil stops it.
func (f *frames) acksPolicies(a *app.App) {
	if a == nil {
		f.onPolicy.Store(nil)
		return
	}
	fn := func(deviceID int64) {
		_, _ = a.DB.Exec(context.Background(), `update jit_brokers set policy_revision_acked = policy_revision_sent where device_id = $1`, deviceID)
	}
	f.onPolicy.Store(&fn)
}

func (f *frames) take() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.list
	f.list = nil
	return out
}

func kinds(fs []map[string]any) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f["kind"].(string))
	}
	return out
}

func find(fs []map[string]any, kind string) map[string]any {
	for i := len(fs) - 1; i >= 0; i-- {
		if fs[i]["kind"] == kind {
			return fs[i]["body"].(map[string]any)
		}
	}
	return nil
}

// fakeBroker signs envelopes like the endpoint broker.
type fakeBroker struct {
	key  ed25519.PrivateKey
	seq  int64
	boot string
}

func newBroker() *fakeBroker {
	_, k, _ := ed25519.GenerateKey(nil)
	return &fakeBroker{key: k, boot: "0000002a-1765000000"}
}

func (b *fakeBroker) envelope(kind string, body any) []byte {
	b.seq++
	return b.envelopeSeq(b.seq, kind, body)
}

func (b *fakeBroker) envelopeSeq(seq int64, kind string, body any) []byte {
	return b.envelopeAt(seq, time.Now(), kind, body)
}

func (b *fakeBroker) envelopeAt(seq int64, at time.Time, kind string, body any) []byte {
	raw, _ := json.Marshal(map[string]any{"v": 1, "seq": seq, "kind": kind, "at": at.UTC().Format(time.RFC3339), "boot_id": b.boot, "body": body})
	frame, _ := json.Marshal(map[string]any{"type": "jit_up", "payload": Sign(domainUp, raw, b.key)})
	return frame
}

// sampleCaps is the capability report v2 of docs/jit-samples/up-register.json: every route certified, enforcement
// baseline. edit changes it before it is sent.
func sampleCaps(edit func(map[string]any)) map[string]any {
	raw, err := os.ReadFile("../../../docs/jit-samples/up-register.json")
	if err != nil {
		panic(err)
	}
	var sample map[string]any
	if err := json.Unmarshal(raw, &sample); err != nil {
		panic(err)
	}
	caps := sample["capabilities"].(map[string]any)
	caps["is_vm"] = true
	if edit != nil {
		edit(caps)
	}
	return caps
}

// register is a contract 2 register (D31): proto 2 and the capability report v2.
func (b *fakeBroker) register() []byte { return b.registerCaps(sampleCaps(nil)) }

func (b *fakeBroker) registerCaps(caps map[string]any) []byte {
	return b.envelope("register", map[string]any{"public_key": base64.StdEncoding.EncodeToString(b.key.Public().(ed25519.PublicKey)),
		"broker_version": "0.2.0", "os": map[string]any{"build": "26100", "product_type": "workstation", "arch": "x64"},
		"proto": 2, "capabilities": caps, "pins": nil})
}

// registerOld is the register of a broker that needs an update: contract 1's, with no proto and the flat
// capabilities.
func (b *fakeBroker) registerOld() []byte {
	return b.envelope("register", map[string]any{"public_key": base64.StdEncoding.EncodeToString(b.key.Public().(ed25519.PublicKey)),
		"broker_version": "0.1.0", "os": map[string]any{"build": "26100", "product_type": "workstation", "arch": "x64"},
		"capabilities": map[string]any{"elevated_app": true, "task": true, "techmode": true, "qr_login": true, "strict_descendants": false,
			"admin_protection": false, "defender_scan": true, "offline": true, "is_vm": true}, "pins": nil})
}

// openDecision is the decision a request's approval recorded: id, slot, route.
func openDecision(t *testing.T, a *app.App, requestID int64) (int64, string, string) {
	t.Helper()
	var id int64
	var slot, route string
	if err := a.DB.QueryRow(context.Background(), `select d.id, coalesce(d.slot_id::text, ''), coalesce(d.route, '') from jit_requests r
		join jit_decisions d on d.id = r.decision_id where r.id = $1`, requestID).Scan(&id, &slot, &route); err != nil {
		t.Fatal(err)
	}
	return id, slot, route
}

// attemptBody is a Run now attempt for a request's open decision (section 5.2).
func attemptBody(t *testing.T, a *app.App, local string, requestID int64, digest string, requester map[string]any) map[string]any {
	decisionID, slot, route := openDecision(t, a, requestID)
	now := time.Now().UTC()
	return map[string]any{"attempt_id": newUUID(), "local_id": local, "request_id": requestID, "decision_id": decisionID, "slot_id": slot,
		"route": route, "manifest_version": 2, "manifest_digest": digest, "requester": requester, "state": "waiting",
		"created_at": now.Format(time.RFC3339), "expires_at": now.Add(time.Minute).Format(time.RFC3339), "intent_id": nil, "native": nil}
}

// grantStateBody is the broker's signed answer to a grant.
func grantStateBody(g map[string]any, state, reason string) map[string]any {
	var rc any
	if reason != "" {
		rc = reason
	}
	return map[string]any{"grant_id": g["grant_id"], "attempt_id": g["attempt_id"], "slot_id": g["slot_id"], "state": state,
		"reason_code": rc, "at": time.Now().UTC().Format(time.RFC3339)}
}

// leaseBodyV2 is a contract 2 lease report with every field written; f overrides.
func leaseBodyV2(f map[string]any) map[string]any {
	now := time.Now().UTC()
	b := map[string]any{"lease_id": newUUID(), "grant_id": nil, "local_id": nil, "attempt_id": nil, "route": "managed_launch", "kind": "app",
		"state": "active", "started_at": now.Format(time.RFC3339), "deadline": now.Add(15 * time.Minute).Format(time.RFC3339), "account": nil,
		"logon_id": nil, "process": nil, "children": []any{}, "parent_lease": nil, "technician": nil,
		"access":   map[string]any{"checks": []any{}, "closed_at": nil},
		"disposal": map[string]any{"state": "not_required", "steps": []any{}, "updated_at": now.Format(time.RFC3339)},
		"exchange": nil, "workload": nil, "no_record": false, "details": []any{}}
	for k, v := range f {
		b[k] = v
	}
	return b
}

// closedAccess is the access report of a closure every check passed.
func closedAccess() map[string]any {
	var checks []any
	for _, c := range []string{"processes_ended", "sessions_logged_off", "account_disabled", "admin_membership_removed", "logon_rights_removed",
		"desktop_access_removed"} {
		checks = append(checks, map[string]any{"check": c, "result": "pass", "detail": nil})
	}
	return map[string]any{"checks": checks, "closed_at": time.Now().UTC().Format(time.RFC3339)}
}

// noRecordBody is the contract 2 short form a broker sends for a revoked lease it has no journal record of.
func noRecordBody(id string) map[string]any {
	return map[string]any{"lease_id": id, "grant_id": nil, "local_id": nil, "attempt_id": nil, "route": nil, "kind": nil,
		"state": "closure_unverified", "started_at": nil, "deadline": nil, "account": nil, "logon_id": nil, "process": nil, "children": nil,
		"parent_lease": nil, "technician": nil, "access": nil, "disposal": nil, "exchange": nil, "workload": nil, "no_record": true,
		"details": []string{"no journal record"}}
}

func verifySigned(t *testing.T, body map[string]any, domain string, pub []byte) map[string]any {
	t.Helper()
	sm := body["signed"].(map[string]any)
	s := Signed{KeyID: sm["key_id"].(string), Statement: sm["statement"].(string), Signature: sm["signature"].(string)}
	raw, err := Verify(s, domain, pub)
	if err != nil {
		t.Fatalf("%s does not verify: %v", domain, err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func call(t *testing.T, h httpx.Handler, u *auth.User, method string, params map[string]string, body any) (int, map[string]any) {
	t.Helper()
	return callPath(t, h, u, method, "/api/v1/jit/x", params, body)
}

// callPath is call with the request's path, for a handler that reads it (saveEntry tells a new entry by it).
func callPath(t *testing.T, h httpx.Handler, u *auth.User, method, path string, params map[string]string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, rd)
	rctx := chi.NewRouteContext()
	for k, v := range params {
		rctx.URLParams.Add(k, v)
	}
	ctx := context.WithValue(auth.WithUser(r.Context(), u), chi.RouteCtxKey, rctx)
	w := httptest.NewRecorder()
	httpx.H(h)(w, r.WithContext(ctx))
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func evidenceFor(sum, args string) map[string]any {
	return map[string]any{"path_requested": `C:\Users\pat\Downloads\setup.exe`, "path_final": `C:\ProgramData\ITKJ\JIT\staging\x\setup.exe`,
		"size": 1234, "sha256": sum, "location": map[string]any{"protected": false, "staged": true, "reasons": []string{"user_writable_parent"}},
		"signature": map[string]any{"state": "trusted", "subject": "CN=Contoso Ltd", "thumbprint": strings.Repeat("ab", 20)},
		"version":   map[string]any{"product_name": "Contoso Setup", "original_filename": "setup.exe"},
		"scan":      map[string]any{"engine": "defender", "result": "no_detection", "sha256": sum}, "posture": map[string]any{"defender_active": true},
		"arguments": map[string]any{"exact": args, "display": args}, "working_dir": `C:\Users\pat`, "file_type": "exe",
		"collected_at": time.Now().UTC().Format(time.RFC3339)}
}

// manifest is the v2 manifest digest (docs/jit-admin.md D24, section 5.1) of a managed launch of an application, as
// the broker computes it: SHA-256 over "itkj-jit-manifest-v2", a newline, and the canonical JSON of the 16-key object.
// The server never computes a digest; tests need real ones that differ with their inputs.
// TestManifestHelperMatchesVector holds it to docs/jit-samples/manifest-v2-managed.json.
func manifest(kind, sum, args, wd string) string {
	return manifestV2(map[string]any{"v": 2, "kind": kind, "route": "managed_launch", "identity": "temp_account", "adapter_rev": 1,
		"closure": "job", "sha256": nilIfEmpty(sum), "arguments": args, "working_dir": nilIfEmpty(wd), "item_id": nil, "params": nil,
		"evidence_class": nil, "path": nil, "program_name": nil, "prompt_kind": nil, "publisher": nil})
}

// manifestV2 digests a manifest object: canonical JSON (keys sorted at every depth, no whitespace, no HTML escaping).
func manifestV2(m map[string]any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(m) // encoding/json writes map keys sorted
	h := sha256.Sum256(append([]byte("itkj-jit-manifest-v2\n"), bytes.TrimSuffix(b.Bytes(), []byte("\n"))...))
	return hex.EncodeToString(h[:])
}

// The test helper's digest is the contract's: the managed vector's manifest digests to its published digest.
func TestManifestHelperMatchesVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "jit-samples", "manifest-v2-managed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Manifest map[string]any `json:"manifest"`
		Digest   string         `json:"digest"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if got := manifestV2(v.Manifest); got != v.Digest {
		t.Fatalf("manifest digest %s, the vector says %s", got, v.Digest)
	}
	m := v.Manifest
	if got := manifest("app", m["sha256"].(string), m["arguments"].(string), m["working_dir"].(string)); got != v.Digest {
		t.Fatalf("manifest(app, ...) %s, the vector says %s", got, v.Digest)
	}
}

func TestIntegrationJIT(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := get(a)
	m.a = a // the module outlives the app of an integration test that ran before this one
	sent := &frames{}
	sent.acksPolicies(a)
	policyQR := true // the device's RMM policy jit.qr_login
	var hookMu sync.Mutex
	var notices []Notice
	var alertKeys []string
	SetHooks(Hooks{Send: sent.send, Online: func(int64) bool { return true },
		PolicyJIT: func(context.Context, int64) (JITPolicy, error) {
			return JITPolicy{Enabled: true, QRLogin: policyQR}, nil
		},
		Notify: func(n Notice) { hookMu.Lock(); notices = append(notices, n); hookMu.Unlock() },
		RaiseAlert: func(_ context.Context, al Alert) bool {
			hookMu.Lock()
			alertKeys = append(alertKeys, al.Key)
			hookMu.Unlock()
			return true
		}})
	noticesTitled := func(title string) int {
		time.Sleep(200 * time.Millisecond) // notify runs in its own goroutine
		hookMu.Lock()
		defer hookMu.Unlock()
		c := 0
		for _, n := range notices {
			if n.Title == title {
				c++
			}
		}
		return c
	}
	alertRaised := func(key string) bool {
		hookMu.Lock()
		defer hookMu.Unlock()
		return slices.Contains(alertKeys, key)
	}
	stamp := time.Now().Format("150405.000")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	var clientID, deviceID, adminRole int64
	must(a.DB.QueryRow(ctx, `insert into clients(name) values($1) returning id`, "JIT test "+stamp).Scan(&clientID))
	// What the test made goes when it ends, however it ends: a run that stops partway must not leave its client, devices,
	// rules, or a VirusTotal key to later tests. Grants, attempts, and decisions outlive their device (0153), so they go
	// first, a grant before the decision it holds: left behind without a device, they would be swept with everyone
	// else's (queryGrants, the migration checks). Then the devices (a client with devices cannot be deleted) take their
	// requests, leases, and broker rows; the client takes its rules, catalog items, settings, and blocklist profiles;
	// then the users the test made. Events stay: they are hash-chained per device.
	var userIDs []int64
	var vtUser *auth.User // set while the test has a VirusTotal key configured
	t.Cleanup(func() {
		ctx := context.Background()
		if vtUser != nil {
			call(t, m.putVT, vtUser, "PUT", nil, map[string]any{"clear_api_key": true})
		}
		SetHooks(Hooks{})
		for _, q := range []string{
			`update jit_halts set resumed_at = now() where scope_type = 'device' and resumed_at is null
				and scope_id in (select id from devices where client_id = $1)`,
			`delete from jit_grants where client_id = $1 or device_id in (select id from devices where client_id = $1)`,
			`delete from jit_attempts where client_id = $1 or device_id in (select id from devices where client_id = $1)`,
			`delete from jit_decisions where client_id = $1 or device_id in (select id from devices where client_id = $1)`,
			`delete from devices where client_id = $1`,
			`delete from clients where id = $1`,
		} {
			if _, err := a.DB.Exec(ctx, q, clientID); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
		if _, err := a.DB.Exec(ctx, `delete from users where id = any($1)`, userIDs); err != nil {
			t.Errorf("cleanup of the test's users: %v", err)
		}
	})
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'JIT-PC', 'approved') returning id`,
		clientID, "jit-"+stamp).Scan(&deviceID))
	sent.device.Store(deviceID)
	must(a.DB.QueryRow(ctx, `select id from roles where builtin = 'admin'`).Scan(&adminRole))
	mkUser := func(name string) *auth.User {
		var id int64
		must(a.DB.QueryRow(ctx, `insert into users(email, name, password_hash, role_id) values($1, $2, 'x', $3) returning id`,
			name+stamp+"@jit.test", name, adminRole).Scan(&id))
		userIDs = append(userIDs, id)
		u, err := auth.LoadUser(ctx, a.DB, id)
		must(err)
		return u
	}
	alice, bob := mkUser("Alice"), mkUser("Bob")
	// Signed in with an authenticator code (D-b: QR approval and Technician Mode need a second factor).
	alice.SecondFactor, bob.SecondFactor = "totp", "totp"
	apiAlice := *alice
	apiAlice.ViaAPIKey = true
	noMFA := *alice
	noMFA.SecondFactor = ""

	// Registration: trust on first use, then pins, key status, halt, policy, ack.
	br := newBroker()
	HandleUp(ctx, deviceID, clientID, br.register())
	fs := sent.take()
	if got := strings.Join(kinds(fs), ","); !strings.Contains(got, "pins") || !strings.Contains(got, "policy") || !strings.Contains(got, "ack") {
		t.Fatalf("after register: %s", got)
	}
	pins := find(fs, "pins")
	policyPub, _ := base64.StdEncoding.DecodeString(pins["policy_key"].(string))
	grantPub, _ := base64.StdEncoding.DecodeString(pins["grant_key"].(string))
	pol := verifySigned(t, find(fs, "policy"), domainPolicy, policyPub)
	if pol["aud"] != KeyID(br.key.Public().(ed25519.PublicKey)) || int64(pol["device_id"].(float64)) != deviceID || pol["halt"] != false {
		t.Fatalf("policy bundle: %v", pol)
	}
	revision := int64(pol["revision"].(float64))
	if revision < time.Now().Add(-time.Minute).Unix() {
		t.Fatalf("revision %d is below the issue time", revision)
	}
	if denies := pol["hard_denies"].([]any); len(denies) < 5 {
		t.Fatalf("seeded deny entries missing: %d", len(denies))
	}

	// State acknowledges the revision.
	HandleUp(ctx, deviceID, clientID, br.envelope("state", map[string]any{"policy_revision": revision, "policy_status": "ok", "online": true,
		"halted": false, "supervisor": "running", "clock": map[string]any{"rollback_detected": false}}))
	sent.take()

	// A request with no rule waits for a technician.
	sum := strings.Repeat("c", 64)
	args := "/S"
	md := manifest("app", sum, args, `C:\Users\pat`)
	reqBody := func(local string) map[string]any {
		return map[string]any{"local_id": local, "requester": map[string]any{"sid": "S-1-5-21-1-2-3-1104", "name": "pat", "logon_id": "0x0000000000A1B2C3",
			"session_id": 2}, "kind": "app", "route": "managed_launch", "manifest_version": 2, "evidence": evidenceFor(sum, args), "manifest_digest": md,
			"reason": "install the printer tool", "ticket": nil, "item_id": nil, "params": nil, "local_decision": nil, "attempts": 1, "native": nil,
			"handoff_attempt": nil}
	}
	pat := map[string]any{"sid": "S-1-5-21-1-2-3-1104", "name": "pat", "logon_id": "0x0000000000A1B2C3", "session_id": 2}
	HandleUp(ctx, deviceID, clientID, br.envelope("request", reqBody("L1")))
	fs = sent.take()
	rs := find(fs, "request_state")
	if rs == nil || rs["state"] != "awaiting_approval" {
		t.Fatalf("request_state: %v", fs)
	}
	reqID := int64(rs["request_id"].(float64))

	// The same thing again joins the request: one more attempt, same expiry.
	var expires1, expires2 time.Time
	must(a.DB.QueryRow(ctx, `select expires_at from jit_requests where id = $1`, reqID).Scan(&expires1))
	HandleUp(ctx, deviceID, clientID, br.envelope("request", reqBody("L2")))
	var attempts int
	must(a.DB.QueryRow(ctx, `select attempts, expires_at from jit_requests where id = $1`, reqID).Scan(&attempts, &expires2))
	if attempts != 2 || !expires1.Equal(expires2) {
		t.Fatalf("dedupe: attempts %d, expiry moved %v", attempts, !expires1.Equal(expires2))
	}
	if rs := find(sent.take(), "request_state"); rs == nil || int64(rs["request_id"].(float64)) != reqID {
		t.Fatalf("dedupe answer: %v", rs)
	}
	// The broker joined another identical request itself and reports the count: stored, never lowered.
	_, err := a.DB.Exec(ctx, `update jit_requests set last_seen_at = now() - interval '1 hour' where id = $1`, reqID)
	must(err)
	for _, n := range []int{5, 3} {
		HandleUp(ctx, deviceID, clientID, br.envelope("request_update", map[string]any{"local_id": "L1", "state": "awaiting_approval",
			"reason_code": nil, "message": nil, "attempts": n}))
	}
	var seenRecently bool
	must(a.DB.QueryRow(ctx, `select attempts, last_seen_at > now() - interval '1 minute' from jit_requests where id = $1`, reqID).
		Scan(&attempts, &seenRecently))
	if attempts != 5 || !seenRecently {
		t.Fatalf("attempts from request_update: %d, seen again %v", attempts, seenRecently)
	}
	sent.take()

	// A replayed envelope (old seq) is acknowledged and ignored.
	HandleUp(ctx, deviceID, clientID, br.envelopeSeq(1, "request", reqBody("L9")))
	var n int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_requests where device_id = $1 and (local_id = 'L9' or 'L9' = any(local_ids))`, deviceID).Scan(&n))
	if n != 0 {
		t.Fatalf("replayed envelope was processed")
	}
	if k := kinds(sent.take()); len(k) != 1 || k[0] != "ack" {
		t.Fatalf("replay answer: %v", k)
	}
	// Envelopes are taken in order: one after a gap waits, unacknowledged, until the gap is filled.
	gapState := map[string]any{"policy_revision": revision, "policy_status": "ok", "supervisor": "running"}
	later := br.envelopeSeq(br.seq+2, "state", gapState)
	HandleUp(ctx, deviceID, clientID, later)
	if k := kinds(sent.take()); len(k) != 0 {
		t.Fatalf("an envelope after a gap was answered: %v", k)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("state", gapState)) // fills the gap
	HandleUp(ctx, deviceID, clientID, later)                          // the broker resends
	br.seq++
	acks := 0
	for _, f := range sent.take() {
		if f["kind"] == "ack" && int64(f["body"].(map[string]any)["seq"].(float64)) == br.seq {
			acks++
		}
	}
	if acks != 1 {
		t.Fatalf("the envelope after the filled gap was not acknowledged")
	}

	// Decisions: a stale version gets 409; the right one records an approval the broker redeems with an attempt (D23).
	idp := map[string]string{"id": fmt.Sprint(reqID)}
	if code, _ := call(t, m.decideRequest, alice, "POST", idp, map[string]any{"version": 99, "action": "approve"}); code != http.StatusConflict {
		t.Fatalf("stale decide: %d", code)
	}
	var version int
	must(a.DB.QueryRow(ctx, `select version from jit_requests where id = $1`, reqID).Scan(&version))
	// API keys cannot produce grants (D-b).
	if code, _ := call(t, m.decideRequest, &apiAlice, "POST", idp, map[string]any{"version": version, "action": "approve"}); code != 403 {
		t.Fatalf("decide with an API key: %d", code)
	}
	code, out := call(t, m.decideRequest, alice, "POST", idp, map[string]any{"version": version, "action": "approve", "minutes": 15, "idempotency_key": "k1"})
	if code != 200 || out["grant_state"] != "none" || out["decision"].(map[string]any)["state"] != "redeemable" {
		t.Fatalf("approve: %d %v", code, out)
	}
	// The same click again returns the same decision.
	code, out2 := call(t, m.decideRequest, alice, "POST", idp, map[string]any{"version": version, "action": "approve", "minutes": 15, "idempotency_key": "k1"})
	if code != 200 || out2["decision_id"] != out["decision_id"] {
		t.Fatalf("idempotent decide: %d %v", code, out2)
	}
	fs = sent.take()
	if find(fs, "grant") != nil {
		t.Fatalf("an approval sent a grant before any attempt: %v", kinds(fs))
	}
	if d := find(fs, "decision"); d == nil || d["state"] != "redeemable" || d["route"] != "managed_launch" || d["slot_id"] == nil ||
		int64(d["request_id"].(float64)) != reqID || int(d["limits"].(map[string]any)["execution_seconds"].(float64)) != 900 {
		t.Fatalf("decision frame: %v", d)
	}
	// One frame for each local_id the request joined.
	var decLocals []string
	for _, f := range fs {
		if f["kind"] == "decision" {
			decLocals = append(decLocals, f["body"].(map[string]any)["local_id"].(string))
		}
	}
	if strings.Join(decLocals, ",") != "L1,L2" {
		t.Fatalf("decision frames for %v", decLocals)
	}
	var reqState string
	must(a.DB.QueryRow(ctx, `select state from jit_requests where id = $1`, reqID).Scan(&reqState))
	if reqState != "approved" {
		t.Fatalf("approved request is %s", reqState)
	}
	// The broker redeems the approval with an attempt; the grant names that attempt and the decision's slot.
	att := attemptBody(t, a, "L2", reqID, md, pat)
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", att))
	fs = sent.take()
	if find(fs, "grant") == nil {
		t.Fatalf("no grant for the attempt: %v", kinds(fs))
	}
	g := verifySigned(t, find(fs, "grant"), domainGrantV2, grantPub)
	if g["type"] != "launch" || g["aud"] != KeyID(br.key.Public().(ed25519.PublicKey)) || g["boot_id"] != br.boot ||
		int(g["execution_seconds"].(float64)) != 900 || g["local_id"] != "L2" || g["attempt_id"] != att["attempt_id"] || g["slot_id"] != att["slot_id"] ||
		g["route"] != "managed_launch" || int(g["v"].(float64)) != 2 {
		t.Fatalf("grant: %v", g)
	}
	if d := find(fs, "decision"); d == nil || d["state"] != "reserved" {
		t.Fatalf("decision after the grant: %v", d)
	}
	op := g["operation"].(map[string]any)
	if op["manifest_digest"] != md || op["sha256"] != sum || op["arguments"] != args || op["working_dir"] != `C:\Users\pat` || int(op["manifest_version"].(float64)) != 2 {
		t.Fatalf("grant operation: %v", op)
	}
	// The requester is echoed exactly as the broker sent it (logon ID case included).
	if rq := g["requester"].(map[string]any); rq["logon_id"] != "0x0000000000A1B2C3" || rq["sid"] != "S-1-5-21-1-2-3-1104" {
		t.Fatalf("grant requester: %v", rq)
	}
	redeemBy, _ := time.Parse(time.RFC3339, g["redeem_by"].(string))
	if d := time.Until(redeemBy); d < 30*time.Second || d > 65*time.Second {
		t.Fatalf("redeem_by in %v", d)
	}
	// The same attempt again (a lost grant) gets the grant it holds, not a second one.
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", att))
	if again := find(sent.take(), "grant"); again == nil || verifySigned(t, again, domainGrantV2, grantPub)["grant_id"] != g["grant_id"] {
		t.Fatalf("a repeated attempt got another grant")
	}
	var grants int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_grants where request_id = $1`, reqID).Scan(&grants))
	if grants != 1 {
		t.Fatalf("%d grants for one attempt", grants)
	}
	// Another attempt while the slot is reserved is stale.
	att2 := attemptBody(t, a, "L2", reqID, md, pat)
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", att2))
	if st := find(sent.take(), "attempt_state"); st == nil || st["state"] != "stale" || st["attempt_id"] != att2["attempt_id"] {
		t.Fatalf("second attempt on a reserved slot: %v", st)
	}
	// The detail view never carries the signed grant.
	_, detail := call(t, m.getRequest, alice, "GET", idp, nil)
	if raw, _ := json.Marshal(detail); bytes.Contains(raw, []byte(`"signature"`)) && bytes.Contains(raw, []byte(`"statement"`)) {
		t.Fatalf("request detail exposes a signed grant")
	}

	// Lease reports: the first one consumes the grant and spends the decision; the close is verified access closure.
	grantID := g["grant_id"].(string)
	leaseID := newUUID()
	lease := func(state string, extra map[string]any) {
		f := map[string]any{"lease_id": leaseID, "grant_id": grantID, "local_id": "L2", "attempt_id": att["attempt_id"], "state": state,
			"account": map[string]any{"sid": "S-1-5-21-1-2-3-2001", "name": "itkjjit_0a1b2c3d", "state": "enabled", "profile": "none"}}
		for k, v := range extra {
			f[k] = v
		}
		HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(f)))
	}
	lease("active", nil)
	// A child process seen inside the lease's job is in the lease's history.
	HandleUp(ctx, deviceID, clientID, br.envelope("event", map[string]any{"category": "child_process", "severity": "info", "message": "child",
		"data": map[string]any{"lease_id": leaseID, "pid": 4242, "image": `C:\Windows\System32\msiexec.exe`}}))
	var children, linked int
	must(a.DB.QueryRow(ctx, `select jsonb_array_length(children), (select count(*) from jit_events where device_id = $1 and lease_uid = $2 and kind = 'lease.child_process')
		from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, leaseID).Scan(&children, &linked))
	if children != 1 || linked != 1 {
		t.Fatalf("child process: %d children, %d events", children, linked)
	}
	var rstate, gstate, dstate string
	must(a.DB.QueryRow(ctx, `select r.state, g.state, d.state from jit_requests r join jit_grants g on g.request_id = r.id
		join jit_decisions d on d.id = r.decision_id where r.id = $1`, reqID).Scan(&rstate, &gstate, &dstate))
	if rstate != "approved" || gstate != "consumed" || dstate != "spent" {
		t.Fatalf("after lease active: request %s, grant %s, decision %s", rstate, gstate, dstate)
	}
	var attLease string
	must(a.DB.QueryRow(ctx, `select coalesce(lease_uid, '') from jit_attempts where device_id = $1 and attempt_id = $2`, deviceID, att["attempt_id"]).Scan(&attLease))
	if attLease != leaseID {
		t.Fatalf("the attempt does not name its lease: %q", attLease)
	}
	// The broker's own answer to the grant comes after the lease: recorded as the grant's fate, changing nothing else.
	HandleUp(ctx, deviceID, clientID, br.envelope("grant_state", grantStateBody(g, "consumed", "")))
	HandleUp(ctx, deviceID, clientID, br.envelope("grant_state", grantStateBody(g, "void", "credential_dropped")))
	var fate string
	must(a.DB.QueryRow(ctx, `select coalesce(fate, ''), state from jit_grants where id = $1::uuid`, grantID).Scan(&fate, &gstate))
	if fate != "consumed" || gstate != "consumed" {
		t.Fatalf("grant fate after consumed then void: %s %s", fate, gstate)
	}
	lease("access_closed", map[string]any{"account": map[string]any{"sid": "S-1-5-21-1-2-3-2001", "name": "itkjjit_0a1b2c3d", "state": "deleted",
		"profile": "deleted"}, "access": closedAccess(), "disposal": map[string]any{"state": "complete", "steps": []any{},
		"updated_at": time.Now().UTC().Format(time.RFC3339)}})
	var closedAt *time.Time
	var lstate, disposal string
	must(a.DB.QueryRow(ctx, `select state, closed_at, coalesce(disposal_state, '') from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, leaseID).
		Scan(&lstate, &closedAt, &disposal))
	if lstate != "access_closed" || closedAt == nil || disposal != "complete" {
		t.Fatalf("closed lease: %s closed_at %v disposal %s", lstate, closedAt, disposal)
	}
	must(a.DB.QueryRow(ctx, `select state from jit_requests where id = $1`, reqID).Scan(&rstate))
	if rstate != "approved" {
		t.Fatalf("after lease closed the request is %s", rstate)
	}
	sent.take()

	// A revoke of a lease the device has no record of is answered with the short no_record form (contract 2, D25).
	noRecord := func(id string, extra map[string]any) {
		body := noRecordBody(id)
		for k, v := range extra {
			body[k] = v
		}
		HandleUp(ctx, deviceID, clientID, br.envelope("lease", body))
	}
	const noRecordTitle = "Admin access lease closed without a device record"
	// The lease names request L1, so a request accounts for it (a lease nothing accounts for is revoked at once, review
	// M3: then its no_record answer would be accepted).
	orphan := newUUID()
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(map[string]any{"lease_id": orphan, "local_id": "L1"})))
	if alertRaised("jit:lease-unaccounted:" + orphan) {
		t.Fatalf("a lease a request accounts for raised the unaccounted alert")
	}
	var nrState string
	var nrVerified *bool
	var nrFlag bool
	var nrClosed *time.Time
	leaseNR := func(dev int64, id string) {
		t.Helper()
		must(a.DB.QueryRow(ctx, `select state, verified, coalesce(outcome->'no_record' = 'true'::jsonb, false), closed_at from jit_leases
			where device_id = $1 and lease_uid = $2`, dev, id).Scan(&nrState, &nrVerified, &nrFlag, &nrClosed))
	}
	// The short form only answers a revoke: without one it is refused.
	noRecord(orphan, nil)
	leaseNR(deviceID, orphan)
	if nrState != "active" || nrFlag {
		t.Fatalf("no_record accepted without a revoke: %s", nrState)
	}
	var orphanRow int64
	must(a.DB.QueryRow(ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, orphan).Scan(&orphanRow))
	if code, out := call(t, m.revokeLease, alice, "POST", map[string]string{"id": fmt.Sprint(orphanRow)}, map[string]any{"reason": "end it"}); code != 200 {
		t.Fatalf("revoke before no_record: %d %v", code, out)
	}
	noRecord(orphan, nil)
	leaseNR(deviceID, orphan)
	if nrState != "closure_unverified" || nrVerified == nil || *nrVerified || !nrFlag || nrClosed == nil {
		t.Fatalf("no_record: lease %s verified %v no_record %v closed_at %v", nrState, nrVerified, nrFlag, nrClosed)
	}
	var nrEvents, nrAudit int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and lease_uid = $2 and kind = 'lease.closure_unverified'
		and body::jsonb->'data'->>'no_record' = 'true'`, deviceID, orphan).Scan(&nrEvents))
	must(a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'jit.lease_no_record' and summary like '%' || $1 || '%'`, orphan).Scan(&nrAudit))
	if nrEvents != 1 || nrAudit != 1 || noticesTitled(noRecordTitle) != 1 || alertRaised("jit:lease:"+orphan) {
		t.Fatalf("no_record: %d events, %d audit rows, %d warnings, alert %v", nrEvents, nrAudit, noticesTitled(noRecordTitle), alertRaised("jit:lease:"+orphan))
	}
	row, err := a.QueryMap(ctx, `select `+leaseRow+` from `+leaseFrom+` where l.device_id = $1 and l.lease_uid = $2`, deviceID, orphan)
	must(err)
	if row["no_record"] != true {
		t.Fatalf("lease row no_record %v", row["no_record"])
	}
	// Sent again, it changes nothing and warns no one: the lease is closed.
	noRecord(orphan, nil)
	must(a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'jit.lease_no_record' and summary like '%' || $1 || '%'`, orphan).Scan(&nrAudit))
	if nrAudit != 1 || noticesTitled(noRecordTitle) != 1 {
		t.Fatalf("repeated no_record: %d audit rows, %d warnings", nrAudit, noticesTitled(noRecordTitle))
	}
	// Later reports are ignored: they cannot clear no_record, claim verified cleanup, or record an account.
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(map[string]any{"lease_id": orphan, "state": "access_closed",
		"account": map[string]any{"sid": "S-1-5-21-1-2-3-2009", "name": "itkjjit_late", "state": "deleted", "profile": "deleted"},
		"access":  closedAccess(), "disposal": map[string]any{"state": "complete", "steps": []any{}, "updated_at": time.Now().UTC().Format(time.RFC3339)}})))
	leaseNR(deviceID, orphan)
	var lateAccounts int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_temp_accounts where device_id = $1 and lease_uid = $2`, deviceID, orphan).Scan(&lateAccounts))
	var lateAccount *string
	must(a.DB.QueryRow(ctx, `select account::text from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, orphan).Scan(&lateAccount))
	if nrVerified == nil || *nrVerified || !nrFlag || lateAccounts != 0 || lateAccount != nil {
		t.Fatalf("full report after no_record: verified %v no_record %v accounts %d account %v", nrVerified, nrFlag, lateAccounts, lateAccount)
	}
	// Refused for a lease that already closed (with verified cleanup).
	noRecord(leaseID, nil)
	leaseNR(deviceID, leaseID)
	if nrVerified == nil || !*nrVerified || nrFlag {
		t.Fatalf("no_record changed a closed lease: verified %v no_record %v", nrVerified, nrFlag)
	}
	// Refused for another device's lease, and no row appears for this device.
	var otherDevice int64
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'JIT-PC2', 'approved') returning id`,
		clientID, "jit2-"+stamp).Scan(&otherDevice))
	foreign := newUUID()
	_, err = a.DB.Exec(ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, route, state) values($1, $2, $3, 'app', 'managed_launch', 'active')`, foreign, clientID, otherDevice)
	must(err)
	noRecord(foreign, nil)
	leaseNR(otherDevice, foreign)
	if nrState != "active" || nrFlag {
		t.Fatalf("no_record closed another device's lease: %s", nrState)
	}
	must(a.DB.QueryRow(ctx, `select count(*) from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, foreign).Scan(&n))
	if n != 0 {
		t.Fatalf("no_record created a lease")
	}
	// Refused for a lease never reported, and for a form with extra fields.
	unknown := newUUID()
	noRecord(unknown, nil)
	must(a.DB.QueryRow(ctx, `select count(*) from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, unknown).Scan(&n))
	if n != 0 {
		t.Fatalf("no_record created an unknown lease")
	}
	open := newUUID()
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(map[string]any{"lease_id": open})))
	noRecord(open, map[string]any{"grant_id": grantID})
	noRecord(open, map[string]any{"account": map[string]any{"sid": "S-1-5-21-1-2-3-2002", "name": "itkjjit_x", "state": "deleted"}})
	leaseNR(deviceID, open)
	if nrState != "active" || nrFlag {
		t.Fatalf("no_record with extra fields was accepted: %s", nrState)
	}
	sent.take()

	// An unverified closure can be revoked again (the device retries closure); a device without a record of it answers
	// no_record, which settles it.
	pending := newUUID()
	unverified := leaseBodyV2(map[string]any{"lease_id": pending, "state": "closure_unverified",
		"disposal": map[string]any{"state": "intervention", "steps": []any{}, "updated_at": time.Now().UTC().Format(time.RFC3339)}})
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", unverified))
	var pendingRow int64
	must(a.DB.QueryRow(ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, pending).Scan(&pendingRow))
	sent.take()
	revokeFor := func(fs []map[string]any, uid string) bool {
		for _, f := range fs {
			if b, _ := f["body"].(map[string]any); f["kind"] == "revoke" && b["scope"] == "lease" && b["id"] == uid {
				return true
			}
		}
		return false
	}
	code, rout := call(t, m.revokeLease, alice, "POST", map[string]string{"id": fmt.Sprint(pendingRow)}, map[string]any{"reason": "settle", "urgent": true})
	if code != 200 || !revokeFor(sent.take(), pending) {
		t.Fatalf("revoke of an unverified closure: %d %v", code, rout)
	}
	var revAudit, revEvents int
	must(a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'jit.revoke' and entity_id = $1`, fmt.Sprint(pendingRow)).Scan(&revAudit))
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = 'lease.revoke_requested'
		and body::jsonb->'data'->>'lease_id' = $2 and body::jsonb->'data'->>'state' = 'closure_unverified'`, deviceID, pending).Scan(&revEvents))
	if revAudit != 1 || revEvents != 1 {
		t.Fatalf("revoke of an unverified closure: %d audit rows, %d events", revAudit, revEvents)
	}
	// Until the device answers, a reconnect repeats it; once it reports, a reconnect does not.
	m.resendRevocations(ctx, deviceID)
	if !revokeFor(sent.take(), pending) {
		t.Fatalf("unanswered revoke of an unverified closure not resent on reconnect")
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", unverified))
	m.resendRevocations(ctx, deviceID)
	if revokeFor(sent.take(), pending) {
		t.Fatalf("answered revoke of an unverified closure resent on reconnect")
	}
	noRecord(pending, nil)
	leaseNR(deviceID, pending)
	if nrState != "closure_unverified" || !nrFlag {
		t.Fatalf("no_record after revoking an unverified closure: %s %v", nrState, nrFlag)
	}
	// A lease whose access closed cannot be revoked, and an unknown one is not found.
	var closedRow int64
	must(a.DB.QueryRow(ctx, `select id from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, leaseID).Scan(&closedRow))
	for _, row := range []int64{closedRow, pendingRow} {
		if code, rout = call(t, m.revokeLease, alice, "POST", map[string]string{"id": fmt.Sprint(row)}, map[string]any{"reason": "again"}); code != 409 || rout["code"] != "not_active" {
			t.Fatalf("revoke of a closed or settled lease: %d %v", code, rout)
		}
	}
	if code, _ = call(t, m.revokeLease, alice, "POST", map[string]string{"id": "999999999"}, map[string]any{"reason": "x"}); code != 404 {
		t.Fatalf("revoke of an unknown lease: %d", code)
	}
	sent.take()

	// A manual denial starts a cooldown for the same fingerprint.
	sum2 := strings.Repeat("d", 64)
	md2 := manifest("app", sum2, "", `C:\Users\pat`)
	req2 := func(local string) map[string]any {
		b := reqBody(local)
		b["evidence"], b["manifest_digest"] = evidenceFor(sum2, ""), md2
		return b
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("request", req2("D1")))
	rid2 := int64(find(sent.take(), "request_state")["request_id"].(float64))
	must(a.DB.QueryRow(ctx, `select version from jit_requests where id = $1`, rid2).Scan(&version))
	if code, _ := call(t, m.decideRequest, alice, "POST", map[string]string{"id": fmt.Sprint(rid2)}, map[string]any{"version": version, "action": "deny"}); code != 400 {
		t.Fatalf("denial without a note: %d", code)
	}
	if code, _ := call(t, m.decideRequest, alice, "POST", map[string]string{"id": fmt.Sprint(rid2)},
		map[string]any{"version": version, "action": "deny", "user_note": "Use the company portal version."}); code != 200 {
		t.Fatalf("deny: %d", code)
	}
	sent.take()
	HandleUp(ctx, deviceID, clientID, br.envelope("request", req2("D2")))
	if rs := find(sent.take(), "request_state"); rs == nil || rs["reason_code"] != "cooldown" {
		t.Fatalf("cooldown: %v", rs)
	}

	// Rules: automatic approval for the whole client needs a second person.
	empty := ""
	sum3 := strings.Repeat("e", 64)
	ruleBody := map[string]any{"name": "Contoso tool", "scope_type": "client", "scope_id": clientID, "kind": "app", "action": "auto_approve",
		"match": map[string]any{"sha256": []string{sum3}, "arguments_exact": empty}, "max_seconds": 600}
	// A draft made from a request remembers it; the editor can fill the user and device from it.
	code, draft := call(t, m.ruleDraft, alice, "POST", map[string]string{"id": fmt.Sprint(reqID)}, nil)
	if code != 200 || draft["source_request"] == nil {
		t.Fatalf("rule draft: %d %v", code, draft["source_request"])
	}
	if sr := draft["source_request"].(map[string]any); int64(sr["id"].(float64)) != reqID || sr["requester_sid"] != "S-1-5-21-1-2-3-1104" ||
		int64(sr["device_id"].(float64)) != deviceID {
		t.Fatalf("source request: %v", sr)
	}
	if sids, _ := draft["body"].(map[string]any)["requester_sids"].([]any); len(sids) != 0 {
		t.Fatalf("the draft filled requester_sids: %v", sids)
	}
	code, rule := call(t, m.createRule, alice, "POST", nil, ruleBody)
	if rule["source_request"] != nil {
		t.Fatalf("a rule created by hand has a source request")
	}
	if code != 200 {
		t.Fatalf("create rule: %d %v", code, rule)
	}
	rp := map[string]string{"id": fmt.Sprint(int64(rule["id"].(float64)))}
	review := map[string]any{"revision": rule["revision"], "content_hash": rule["content_hash"]}
	if code, _ := call(t, m.ruleStep("publish"), alice, "POST", rp, map[string]any{"revision": rule["revision"], "content_hash": "0000"}); code != 409 {
		t.Fatalf("publish with a stale content hash: %d", code)
	}
	if code, _ := call(t, m.ruleStep("publish"), alice, "POST", rp, review); code != 403 {
		t.Fatalf("publish without a second person: %d", code)
	}
	if code, _ := call(t, m.ruleStep("submit"), alice, "POST", rp, nil); code != 200 {
		t.Fatalf("submit: %d", code)
	}
	if code, _ := call(t, m.ruleStep("approve"), alice, "POST", rp, review); code != 403 {
		t.Fatalf("author approving: %d", code)
	}
	if code, _ := call(t, m.ruleStep("approve"), bob, "POST", rp, review); code != 200 {
		t.Fatalf("second person approving: %d", code)
	}
	if code, out := call(t, m.ruleStep("publish"), alice, "POST", rp, review); code != 200 || out["state"] != "published" {
		t.Fatalf("publish: %d %v", code, out)
	}
	// items_changed: false for a published rule naming no items; true once its published revision names an item with
	// no recorded hashes (out of force), in the detail and in the list.
	itemsChangedNow := func() (any, any) {
		_, detail := call(t, m.getRule, alice, "GET", rp, nil)
		_, list := call(t, m.listRules, alice, "GET", nil, nil)
		var listed any = "missing"
		for _, it := range list["items"].([]any) {
			if row := it.(map[string]any); fmt.Sprint(row["id"]) == rp["id"] {
				listed = row["items_changed"]
			}
		}
		return detail["items_changed"], listed
	}
	if d, l := itemsChangedNow(); d != false || l != false {
		t.Fatalf("items_changed for a rule without items: %v %v", d, l)
	}
	_, xerr := a.DB.Exec(ctx, `update jit_rule_revisions v set body = jsonb_set(v.body, '{match,item_ids}', '["c-1"]'), item_hashes = null
		from jit_rules r where r.id = $1 and v.rule_id = r.id and v.revision = r.published_revision`, int64(rule["id"].(float64)))
	must(xerr)
	if d, l := itemsChangedNow(); d != true || l != true {
		t.Fatalf("items_changed for a rule with unbound items: %v %v", d, l)
	}
	// A revision without a binding is bound by the upgrade step only when migration 0157 marked it.
	must(m.upgradeBindings(ctx))
	if d, _ := itemsChangedNow(); d != true {
		t.Fatalf("an unmarked revision without a binding was bound")
	}
	ruleNum := int64(rule["id"].(float64))
	// A new database has no catalog item yet (this test saves its own further down), so it gets one here.
	var itemCount int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_catalog_items`).Scan(&itemCount))
	if itemCount == 0 {
		_, xerr = a.DB.Exec(ctx, `insert into jit_catalog_items(kind, title, adapter) values('task', 'Flush the DNS cache', 'network.flush_dns')`)
		must(xerr)
	}
	var anyItem string
	must(a.DB.QueryRow(ctx, `select 'c-' || id from jit_catalog_items order by id limit 1`).Scan(&anyItem))
	setPublished := func(set string, args ...any) {
		t.Helper()
		_, err := a.DB.Exec(ctx, `update jit_rule_revisions v set `+set+`
			from jit_rules r where r.id = $1 and v.rule_id = r.id and v.revision = r.published_revision`, append([]any{ruleNum}, args...)...)
		must(err)
	}
	published := func() (hashes map[string]string, backfill, v1 bool) {
		t.Helper()
		var raw []byte
		must(a.DB.QueryRow(ctx, `select item_hashes, item_hashes_backfill, item_hashes_v1 from jit_rule_revisions v join jit_rules r
			on r.id = v.rule_id and v.revision = r.published_revision where r.id = $1`, ruleNum).Scan(&raw, &backfill, &v1))
		_ = json.Unmarshal(raw, &hashes)
		return
	}
	unboundEvents := func() (n int) {
		must(a.DB.QueryRow(ctx, `select count(*) from jit_events where kind = 'rule.items_unbound' and (body::jsonb->'data'->>'rule_id')::bigint = $1`,
			ruleNum).Scan(&n))
		return
	}
	// L1: an item edited after the revision was reviewed is not bound; the mark is cleared and an event says why.
	setPublished(`body = jsonb_set(v.body, '{match,item_ids}', jsonb_build_array($2::text)), item_hashes = null, item_hashes_backfill = true`, anyItem)
	_, xerr = a.DB.Exec(ctx, `update jit_catalog_items set updated_at = now() + interval '1 minute' where 'c-' || id = $1`, anyItem)
	must(xerr)
	unboundBefore := unboundEvents()
	must(m.upgradeBindings(ctx))
	if h, backfill, _ := published(); h != nil || backfill || unboundEvents() != unboundBefore+1 {
		t.Fatalf("a revision whose item changed after review was bound: %v %v", h, backfill)
	}
	if d, _ := itemsChangedNow(); d != true {
		t.Fatalf("the unbound revision is in force")
	}
	// Items unchanged since review: bound to their content now (version 2 hashes).
	_, xerr = a.DB.Exec(ctx, `update jit_catalog_items set updated_at = now() - interval '1 day' where 'c-' || id = $1`, anyItem)
	must(xerr)
	setPublished(`item_hashes_backfill = true`)
	must(m.upgradeBindings(ctx))
	if h, backfill, _ := published(); !strings.HasPrefix(h[anyItem], itemHashVersion) || backfill {
		t.Fatalf("the upgrade did not bind the revision: %v %v", h, backfill)
	}
	if d, l := itemsChangedNow(); d != false || l != false {
		t.Fatalf("items_changed after the upgrade bound the revision: %v %v", d, l)
	}
	// L3: a version 1 hash that still describes the item is rebound to version 2; a stale one stays stale.
	items, ierr := m.itemsByID(ctx, []string{anyItem})
	must(ierr)
	it := items[anyItem]
	v1 := itemContentHashV1(it.Kind, it.Adapter, it.Allowed)
	setPublished(`item_hashes = jsonb_build_object($2::text, $3::text), item_hashes_v1 = true`, anyItem, v1)
	if d, _ := itemsChangedNow(); d != true {
		t.Fatalf("a version 1 hash counts as bound before the upgrade")
	}
	must(m.upgradeBindings(ctx))
	if h, _, v1Mark := published(); h[anyItem] != it.contentHash() || v1Mark {
		t.Fatalf("version 1 hash not rebound: %v %v", h, v1Mark)
	}
	setPublished(`item_hashes = jsonb_build_object($2::text, 'deadbeef'), item_hashes_v1 = true`, anyItem)
	must(m.upgradeBindings(ctx))
	if h, _, _ := published(); h[anyItem] != "deadbeef" {
		t.Fatalf("a stale version 1 hash was rebound: %v", h)
	}
	// Review 4 finding 1: a version 1 hash that still matches, on an item changed after the review (a client or
	// Technician Mode change v1 cannot see), is not rebound: the rule stays out of force and someone is warned.
	_, xerr = a.DB.Exec(ctx, `update jit_catalog_items set updated_at = now() + interval '1 minute' where 'c-' || id = $1`, anyItem)
	must(xerr)
	setPublished(`item_hashes = jsonb_build_object($2::text, $3::text), item_hashes_v1 = true`, anyItem, v1)
	const outOfForce = "An admin access rule is out of force until it is reviewed again"
	unboundBefore, warnedBefore := unboundEvents(), noticesTitled(outOfForce)
	must(m.upgradeBindings(ctx))
	if h, _, v1Mark := published(); h[anyItem] != v1 || v1Mark || unboundEvents() != unboundBefore+1 || noticesTitled(outOfForce) != warnedBefore+1 {
		t.Fatalf("a version 1 hash on an item changed after review: %v %v, %d events, %d warnings", h, v1Mark, unboundEvents()-unboundBefore,
			noticesTitled(outOfForce)-warnedBefore)
	}
	if d, _ := itemsChangedNow(); d != true {
		t.Fatalf("a rule with an item changed after review is in force")
	}
	_, xerr = a.DB.Exec(ctx, `update jit_catalog_items set updated_at = now() - interval '1 day' where 'c-' || id = $1`, anyItem)
	must(xerr)
	_, xerr = a.DB.Exec(ctx, `update jit_rule_revisions v set body = v.body #- '{match,item_ids}', item_hashes = null
		from jit_rules r where r.id = $1 and v.rule_id = r.id and v.revision = r.published_revision`, int64(rule["id"].(float64)))
	must(xerr)
	must(m.syncPolicyErr(ctx, deviceID, false, false))
	pol = verifySigned(t, find(sent.take(), "policy"), domainPolicy, policyPub)
	if rules := pol["auto_rules"].([]any); len(rules) != 1 || rules[0].(map[string]any)["offline"] != false {
		t.Fatalf("auto rules in the bundle: %v", pol["auto_rules"])
	}
	revision = int64(pol["revision"].(float64))
	HandleUp(ctx, deviceID, clientID, br.envelope("state", map[string]any{"policy_revision": revision, "policy_status": "ok", "supervisor": "running"}))
	sent.take()
	// A request it matches is approved automatically. It names no working folder: a rule without `working_dir` allows only
	// the program's own folder (review W1T3a-L3).
	ownFolder := func(ev map[string]any) map[string]any { delete(ev, "working_dir"); return ev }
	req3 := reqBody("A1")
	req3["evidence"], req3["manifest_digest"] = ownFolder(evidenceFor(sum3, "")), manifest("app", sum3, "", "")
	HandleUp(ctx, deviceID, clientID, br.envelope("request", req3))
	fs = sent.take()
	rs3 := find(fs, "request_state")
	if d := find(fs, "decision"); d == nil || d["state"] != "redeemable" || d["actor"] != "rule" || d["approver"] != nil || find(fs, "grant") != nil ||
		rs3 == nil || rs3["state"] != "approved" {
		t.Fatalf("automatic approval: %v", kinds(fs))
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", attemptBody(t, a, "A1", int64(rs3["request_id"].(float64)), req3["manifest_digest"].(string), pat)))
	fs = sent.take()
	if gr := find(fs, "grant"); gr == nil {
		t.Fatalf("no grant for an automatic rule: %v", kinds(fs))
	} else if g := verifySigned(t, gr, domainGrantV2, grantPub); int(g["execution_seconds"].(float64)) != 600 || g["technician"] != nil {
		t.Fatalf("automatic grant: %v", g)
	}

	// A local approval reported two hours late, with evidence collected then: judged as of the decision, it stands.
	late := time.Now().Add(-2 * time.Hour)
	reqL := reqBody("LA1")
	evL := ownFolder(evidenceFor(sum3, ""))
	evL["collected_at"] = late.UTC().Format(time.RFC3339)
	reqL["evidence"], reqL["manifest_digest"] = evL, manifest("app", sum3, "", "")
	reqL["requester"] = map[string]any{"sid": "S-1-5-21-1-2-3-1106", "name": "lee", "logon_id": "0x0000000000A1B2C4", "session_id": 4}
	reqL["local_decision"] = map[string]any{"action": "approve", "rule_id": fmt.Sprintf("r-%d", int64(rule["id"].(float64))), "rule_revision": 1}
	br.seq++
	HandleUp(ctx, deviceID, clientID, br.envelopeAt(br.seq, late, "request", reqL))
	if k := kinds(sent.take()); slices.Contains(k, "revoke") {
		t.Fatalf("a delayed local approval was revoked: %v", k)
	}
	var laState string
	must(a.DB.QueryRow(ctx, `select state from jit_requests where device_id = $1 and local_id = 'LA1'`, deviceID).Scan(&laState))
	var laDecision string
	must(a.DB.QueryRow(ctx, `select coalesce(d.state, '') from jit_requests r join jit_decisions d on d.id = r.decision_id
		where r.device_id = $1 and r.local_id = 'LA1'`, deviceID).Scan(&laDecision))
	if laState != "approved" || laDecision != "spent" {
		t.Fatalf("delayed local approval: request %s, decision %s", laState, laDecision)
	}
	// C9: the local approval's own attempt, `local:<local_id>`, is recorded on its request; the same form naming another
	// request's local ID is malformed, and an attempt of a request the server does not know is not recorded.
	countUpd := func(kind string) int {
		var n int
		must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = $2`, deviceID, kind).Scan(&n))
		return n
	}
	malformedBefore, unknownBefore := countUpd("attempt.update_malformed"), countUpd("attempt.update_unknown")
	laLease := newUUID()
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt_update", map[string]any{"attempt_id": "local:LA1", "local_id": "LA1", "state": "ready",
		"reason_code": nil, "message": "Approved on the device by a published rule.", "grant_id": nil, "lease_id": laLease,
		"at": time.Now().UTC().Format(time.RFC3339)}))
	var laAttReq int64
	var laAttState, laAttLease string
	must(a.DB.QueryRow(ctx, `select coalesce(t.request_id, 0), t.state, coalesce(t.lease_uid, '') from jit_attempts t
		where t.device_id = $1 and t.attempt_id = 'local:LA1'`, deviceID).Scan(&laAttReq, &laAttState, &laAttLease))
	var laReq int64
	must(a.DB.QueryRow(ctx, `select id from jit_requests where device_id = $1 and local_id = 'LA1'`, deviceID).Scan(&laReq))
	if laAttReq != laReq || laAttState != "ready" || laAttLease != laLease {
		t.Fatalf("local attempt: request %d (want %d), state %s, lease %s", laAttReq, laReq, laAttState, laAttLease)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt_update", map[string]any{"attempt_id": "local:LA1", "local_id": "LA1", "state": "released",
		"reason_code": nil, "message": nil, "grant_id": nil, "lease_id": laLease, "at": time.Now().UTC().Format(time.RFC3339)}))
	must(a.DB.QueryRow(ctx, `select state from jit_attempts where device_id = $1 and attempt_id = 'local:LA1'`, deviceID).Scan(&laAttState))
	if laAttState != "released" {
		t.Fatalf("local attempt after released: %s", laAttState)
	}
	for _, bad := range []map[string]any{
		{"attempt_id": "local:LA1", "local_id": "LD1"}, // another request's local ID
		{"attempt_id": "local:", "local_id": ""},
		{"attempt_id": "local:LA1:x", "local_id": "LA1:x"},
	} {
		bad["state"], bad["at"] = "ready", time.Now().UTC().Format(time.RFC3339)
		HandleUp(ctx, deviceID, clientID, br.envelope("attempt_update", bad))
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt_update", map[string]any{"attempt_id": "never-taken", "local_id": "NO-SUCH-REQUEST", "state": "canceled",
		"at": time.Now().UTC().Format(time.RFC3339)}))
	sent.take()
	if n := countUpd("attempt.update_malformed") - malformedBefore; n != 3 {
		t.Fatalf("%d attempt.update_malformed events, want 3", n)
	}
	if n := countUpd("attempt.update_unknown") - unknownBefore; n != 1 {
		t.Fatalf("%d attempt.update_unknown events, want 1", n)
	}
	var stray int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_attempts where device_id = $1 and attempt_id in ('never-taken', 'local:LA1:x', 'local:')`,
		deviceID).Scan(&stray))
	if stray != 0 {
		t.Fatalf("%d attempts recorded that the server never took", stray)
	}
	// A local denial is a denial: nothing is revoked.
	reqD := reqBody("LD1")
	reqD["evidence"], reqD["manifest_digest"] = evidenceFor(strings.Repeat("4", 64), ""), manifest("app", strings.Repeat("4", 64), "", `C:\Users\pat`)
	reqD["requester"] = map[string]any{"sid": "S-1-5-21-1-2-3-1107", "name": "kim", "logon_id": "0x0000000000A1B2C5", "session_id": 5}
	reqD["local_decision"] = map[string]any{"action": "deny", "rule_id": "bl-1", "rule_revision": nil}
	HandleUp(ctx, deviceID, clientID, br.envelope("request", reqD))
	if k := kinds(sent.take()); slices.Contains(k, "revoke") {
		t.Fatalf("a local denial sent a revocation: %v", k)
	}
	must(a.DB.QueryRow(ctx, `select state from jit_requests where device_id = $1 and local_id = 'LD1'`, deviceID).Scan(&laState))
	if laState != "denied" {
		t.Fatalf("local denial recorded as %s", laState)
	}

	// Simulation shows the rule's effect on history.
	code, sim := call(t, m.simulateRule, alice, "POST", nil, map[string]any{"rule": ruleBody})
	if code != 200 || sim["request_count"].(float64) < 1 {
		t.Fatalf("simulate: %d %v", code, sim)
	}

	// QR sign-in needs the RMM policy (installs the tile) and the JIT setting (default on; false turns it off).
	qrState := func() map[string]any {
		_, dev := call(t, m.getDevice, alice, "GET", map[string]string{"id": fmt.Sprint(deviceID)}, nil)
		q, _ := dev["qr_login"].(map[string]any)
		return q
	}
	_, err = a.DB.Exec(ctx, `insert into jit_settings(client_id, body) values($1, '{"qr_login": false}')
		on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, clientID)
	must(err)
	if q := qrState(); q["effective"] != false || q["off_because"] != "setting" || q["rmm_policy"] != true || q["device_offers"] != true {
		t.Fatalf("QR state with the setting off: %v", q)
	}
	policyQR = false
	if q := qrState(); q["effective"] != false || q["off_because"] != "rmm_policy" {
		t.Fatalf("QR state with the RMM policy off: %v", q)
	}
	_, err = a.DB.Exec(ctx, `insert into jit_settings(client_id, body) values($1, '{"qr_login": true}')
		on conflict ((coalesce(client_id, 0))) do update set body = excluded.body`, clientID)
	must(err)
	HandleUp(ctx, deviceID, clientID, br.envelope("login_challenge", map[string]any{"local_challenge_id": "Q0", "surface": "logon", "session_id": 1}))
	if st := find(sent.take(), "login_challenge_state"); st == nil || st["state"] != "refused" || st["reason_code"] != "policy_denied" {
		t.Fatalf("QR challenge without the RMM policy: %v", st)
	}
	policyQR = true
	if q := qrState(); q["effective"] != true || q["off_because"] != nil {
		t.Fatalf("QR state with both switches on: %v", q)
	}
	// A challenge the device gives up ("Get a new code", cancel) is canceled, not failed, and cannot be approved.
	HandleUp(ctx, deviceID, clientID, br.envelope("login_challenge", map[string]any{"local_challenge_id": "Q0b", "surface": "logon", "session_id": 1}))
	gaveUp := find(sent.take(), "login_challenge")
	if gaveUp == nil {
		t.Fatalf("no challenge to cancel")
	}
	gid := gaveUp["challenge_id"].(string)
	HandleUp(ctx, deviceID, clientID, br.envelope("login_state", map[string]any{"local_challenge_id": "Q0b", "challenge_id": gid,
		"state": "failed", "account": nil, "logon": nil}))
	if _, page := call(t, m.getQR, alice, "GET", map[string]string{"challenge_id": gid}, nil); page["state"] != "canceled" {
		t.Fatalf("a challenge the device gave up: %v", page["state"])
	}
	if code, out := call(t, m.approveQR, alice, "POST", map[string]string{"challenge_id": gid},
		map[string]any{"match_code": gaveUp["match_code"]}); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "canceled") {
		t.Fatalf("approving a canceled challenge: %d %v", code, out)
	}
	sent.take()
	// Wrong code is refused, the right one issues a login grant.
	must(m.syncPolicyErr(ctx, deviceID, true, false))
	pol = verifySigned(t, find(sent.take(), "policy"), domainPolicy, policyPub)
	HandleUp(ctx, deviceID, clientID, br.envelope("state", map[string]any{"policy_revision": pol["revision"], "policy_status": "ok", "supervisor": "running"}))
	HandleUp(ctx, deviceID, clientID, br.envelope("login_challenge", map[string]any{"local_challenge_id": "Q1", "surface": "logon", "session_id": 1}))
	lc := find(sent.take(), "login_challenge")
	if lc == nil || len(lc["match_code"].(string)) != 6 || !strings.HasPrefix(lc["qr_url"].(string), "https://itkj.example.test/jit/qr/") {
		t.Fatalf("login challenge: %v", lc)
	}
	cp := map[string]string{"challenge_id": lc["challenge_id"].(string)}
	_, page := call(t, m.getQR, alice, "GET", cp, nil)
	if _, leaked := page["match_code"]; leaked {
		t.Fatalf("the approval page received the match code")
	}
	wrongCode := "000000"
	if lc["match_code"] == wrongCode {
		wrongCode = "111111"
	}
	if code, _ := call(t, m.approveQR, alice, "POST", cp, map[string]any{"match_code": wrongCode}); code != 422 {
		t.Fatalf("wrong code: %d", code)
	}
	if code, _ := call(t, m.approveQR, &noMFA, "POST", cp, map[string]any{"match_code": lc["match_code"], "minutes": 20}); code != 403 {
		t.Fatalf("QR approval without two-factor sign-in: %d", code)
	}
	if code, out := call(t, m.approveQR, alice, "POST", cp, map[string]any{"match_code": lc["match_code"], "minutes": 20}); code != 200 || out["grant_state"] != "issued" {
		t.Fatalf("approve QR: %d %v", code, out)
	}
	lg := verifySigned(t, find(sent.take(), "grant"), domainGrantV2, grantPub)
	if lg["type"] != "login" || lg["requester"] != nil || int(lg["execution_seconds"].(float64)) != 1200 {
		t.Fatalf("login grant: %v", lg)
	}
	// Challenges that end without a sign-in are ended on the device (login_challenge_state).
	challengeState := func(local string) map[string]any {
		t.Helper()
		for _, f := range sent.take() {
			if f["kind"] == "login_challenge_state" {
				if b := f["body"].(map[string]any); b["local_challenge_id"] == local {
					return b
				}
			}
		}
		t.Fatalf("no login_challenge_state for %s", local)
		return nil
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("login_challenge", map[string]any{"local_challenge_id": "Q2", "surface": "logon", "session_id": 1}))
	q2 := find(sent.take(), "login_challenge")
	if code, _ := call(t, m.denyQR, alice, "POST", map[string]string{"challenge_id": q2["challenge_id"].(string)}, nil); code != 200 {
		t.Fatalf("deny QR: %d", code)
	}
	if st := challengeState("Q2"); st["state"] != "denied" || st["challenge_id"] != q2["challenge_id"] {
		t.Fatalf("denied challenge: %v", st)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("login_challenge", map[string]any{"local_challenge_id": "Q3", "surface": "logon", "session_id": 1}))
	sent.take()
	// A minute past, not a second: the database's clock, which sets it, and this process's can be more than a second apart.
	_, err = a.DB.Exec(ctx, `update jit_qr_challenges set expires_at = now() - interval '1 minute' where device_id = $1 and local_challenge_id = 'Q3'`, deviceID)
	must(err)
	m.expire(ctx)
	if st := challengeState("Q3"); st["state"] != "expired" || st["reason_code"] != "expired_grant" {
		t.Fatalf("expired challenge: %v", st)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("login_challenge", map[string]any{"local_challenge_id": "Q4", "surface": "elsewhere", "session_id": 1}))
	if st := challengeState("Q4"); st["state"] != "refused" || st["challenge_id"] != nil {
		t.Fatalf("refused challenge: %v", st)
	}
	// Security review 3, L2: a device report never overwrites a challenge that ended meanwhile, and a challenge the
	// device gives up after approval loses its unredeemed login grant.
	qrRow := func(id string) string {
		var st string
		must(a.DB.QueryRow(ctx, `select state from jit_qr_challenges where id = $1::text::uuid`, id).Scan(&st))
		return st
	}
	q2id := q2["challenge_id"].(string)
	HandleUp(ctx, deviceID, clientID, br.envelope("login_state", map[string]any{"local_challenge_id": "Q2", "challenge_id": q2id,
		"state": "failed", "account": nil, "logon": nil}))
	if st := qrRow(q2id); st != "denied" {
		t.Fatalf("a device report overwrote a denied challenge: %s", st)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("login_challenge", map[string]any{"local_challenge_id": "Q5", "surface": "logon", "session_id": 1}))
	q5 := find(sent.take(), "login_challenge")
	q5id := q5["challenge_id"].(string)
	if code, out := call(t, m.approveQR, alice, "POST", map[string]string{"challenge_id": q5id}, map[string]any{"match_code": q5["match_code"], "minutes": 20}); code != 200 || out["grant_state"] != "issued" {
		t.Fatalf("approve Q5: %d %v", code, out)
	}
	q5grant := verifySigned(t, find(sent.take(), "grant"), domainGrantV2, grantPub)["grant_id"]
	HandleUp(ctx, deviceID, clientID, br.envelope("login_state", map[string]any{"local_challenge_id": "Q5", "challenge_id": q5id,
		"state": "failed", "account": nil, "logon": nil}))
	var q5GrantState string
	must(a.DB.QueryRow(ctx, `select g.state from jit_grants g join jit_decisions d on d.id = g.decision_id where d.challenge_id = $1::text::uuid`, q5id).Scan(&q5GrantState))
	grantRevoked := false
	for _, f := range sent.take() {
		if b, _ := f["body"].(map[string]any); f["kind"] == "revoke" && b["scope"] == "grant" && b["id"] == q5grant {
			grantRevoked = true
		}
	}
	if st := qrRow(q5id); st != "canceled" || q5GrantState != "invalidated" || !grantRevoked {
		t.Fatalf("approved challenge canceled on the device: state %s, grant %s, revoke sent %v (grant %v)", st, q5GrantState, grantRevoked, q5grant)
	}
	// Review 4 finding 3: a lease started from that revoked grant is revoked again. Its first report raises no alert
	// (review W1T3d3-N1): nothing shows it was used after a revoke reached the device. The agent connected to this
	// server an hour ago (noteConnected), so the time the broker held the revoke counts from the revoke.
	m.noteConnected(deviceID, time.Now().Add(-time.Hour))
	m.noteState(deviceID, true) // the broker's state: it has caught up (review W1T3d4c3-N1)
	staleLease := newUUID()
	staleBody := leaseBodyV2(map[string]any{"lease_id": staleLease, "grant_id": q5grant, "kind": "login", "route": "technician_login"})
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", staleBody))
	staleRevoked := false
	for _, f := range sent.take() {
		if b, _ := f["body"].(map[string]any); f["kind"] == "revoke" && b["scope"] == "lease" && b["id"] == staleLease && b["urgent"] == true {
			staleRevoked = true
		}
	}
	var staleRequested *time.Time
	must(a.DB.QueryRow(ctx, `select revoke_requested_at from jit_leases where device_id = $1 and lease_uid = $2`, deviceID, staleLease).Scan(&staleRequested))
	if !staleRevoked || staleRequested == nil || alertRaised(staleAlertKey(staleLease)) {
		t.Fatalf("lease from a revoked grant: revoke sent %v, requested %v, alert %v", staleRevoked, staleRequested, alertRaised(staleAlertKey(staleLease)))
	}
	// Sent again with each report while it stays in use; the event is recorded once.
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", staleBody))
	if fs := sent.take(); find(fs, "revoke") == nil {
		t.Fatalf("revoke not sent again: %v", kinds(fs))
	}
	var staleEvents int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and lease_uid = $2 and kind = 'lease.revoke_requested'`, deviceID, staleLease).Scan(&staleEvents))
	if staleEvents != 1 {
		t.Fatalf("lease from a revoked grant: %d revoke events", staleEvents)
	}
	if alertRaised(staleAlertKey(staleLease)) {
		t.Fatal("lease from a revoked grant reported again right after the revoke: alert raised")
	}
	// Still in use five minutes after the revoke, by the server's clock: the alert (review W1T3d4c-L1).
	if _, err := a.DB.Exec(ctx, `update jit_leases set revoke_requested_at = now() - interval '5 minutes' where device_id = $1 and lease_uid = $2`,
		deviceID, staleLease); err != nil {
		t.Fatal(err)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", staleBody))
	sent.take()
	if !alertRaised(staleAlertKey(staleLease)) {
		t.Fatal("lease from a revoked grant in use five minutes after the revoke: no alert")
	}

	// Review 4 finding 4: a cancellation that lands while the grant is being issued is seen by the final check, which
	// waits for the challenge row.
	HandleUp(ctx, deviceID, clientID, br.envelope("login_challenge", map[string]any{"local_challenge_id": "Q6", "surface": "logon", "session_id": 1}))
	q6 := find(sent.take(), "login_challenge")
	q6id := q6["challenge_id"].(string)
	if code, out := call(t, m.approveQR, alice, "POST", map[string]string{"challenge_id": q6id}, map[string]any{"match_code": q6["match_code"], "minutes": 20}); code != 200 || out["grant_state"] != "issued" {
		t.Fatalf("approve Q6: %d %v", code, out)
	}
	sent.take()
	var q6dec int64
	must(a.DB.QueryRow(ctx, `select id from jit_decisions where challenge_id = $1::text::uuid`, q6id).Scan(&q6dec))
	// Issue it again from the start: take the first grant back and reopen the decision.
	_, xerr = a.DB.Exec(ctx, `update jit_grants set state = 'invalidated' where decision_id = $1`, q6dec)
	must(xerr)
	_, xerr = a.DB.Exec(ctx, `update jit_decisions set grant_state = 'none' where id = $1`, q6dec)
	must(xerr)
	holder, xerr := a.DB.Begin(ctx)
	must(xerr)
	_, xerr = holder.Exec(ctx, `select 1 from jit_qr_challenges where id = $1::text::uuid for update`, q6id)
	must(xerr)
	issued := make(chan error, 1)
	go func() { _, err := m.issuer.Issue(ctx, q6dec); issued <- err }()
	select {
	case err := <-issued:
		_ = holder.Rollback(ctx)
		t.Fatalf("issuing did not wait for the challenge row: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	_, xerr = holder.Exec(ctx, `update jit_qr_challenges set state = 'canceled' where id = $1::text::uuid`, q6id)
	must(xerr)
	must(holder.Commit(ctx))
	var q6ref *refusal
	if err := <-issued; !errors.As(err, &q6ref) || q6ref.Code != "already_consumed" {
		t.Fatalf("grant issued for a challenge canceled meanwhile: %v", err)
	}
	if fs := sent.take(); find(fs, "grant") != nil {
		t.Fatalf("a grant was sent for a canceled challenge")
	}

	// Technician Mode: the hotkey request, a lease the technician starts, then a confirmed palette item.
	code, item := call(t, m.saveCatalog, alice, "POST", nil, map[string]any{"client_id": clientID, "kind": "task", "title": "Flush DNS",
		"adapter": "network.flush_dns", "allowed": map[string]any{}, "techmode_only": true})
	if code != 200 || item["category"] != "tasks" {
		t.Fatalf("catalog item: %d %v", code, item)
	}
	itemID := item["item_id"].(string)
	if code, _ := call(t, m.startTechmode, alice, "POST", map[string]string{"id": fmt.Sprint(deviceID)}, map[string]any{"minutes": 10}); code != 409 {
		t.Fatalf("Technician Mode without a hotkey request: %d", code)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("techmode_request", map[string]any{"local_id": "T1",
		"requester": map[string]any{"sid": "S-1-5-21-1-2-3-1104", "name": "pat", "logon_id": "0x0000000000A1B2C3", "session_id": 2}, "note": "printer"}))
	trs := find(sent.take(), "request_state")
	if trs == nil || trs["state"] != "awaiting_approval" {
		t.Fatalf("techmode request: %v", trs)
	}
	code, tm := call(t, m.startTechmode, bob, "POST", map[string]string{"id": fmt.Sprint(deviceID)},
		map[string]any{"minutes": 10, "request_id": trs["request_id"], "items": []string{itemID}})
	if code != 200 || tm["grant_state"] != "issued" {
		t.Fatalf("start Technician Mode: %d %v", code, tm)
	}
	tg := verifySigned(t, find(sent.take(), "grant"), domainGrantV2, grantPub)
	tmBody := tg["techmode"].(map[string]any)
	if tg["type"] != "techmode" || tmBody["convenience"] != false || tmBody["items"].([]any)[0] != itemID {
		t.Fatalf("techmode grant: %v", tg)
	}
	// The hotkey request's local_id and logon ID are echoed (contract 4.3).
	if tg["local_id"] != "T1" || tg["requester"].(map[string]any)["logon_id"] != "0x0000000000A1B2C3" {
		t.Fatalf("techmode grant does not echo the request: local_id %v requester %v", tg["local_id"], tg["requester"])
	}
	tmLease := tm["lease"].(map[string]any)
	code, launch := call(t, m.techmodeLaunch, bob, "POST", map[string]string{"lease_id": fmt.Sprint(int64(tmLease["id"].(float64)))},
		map[string]any{"item_id": itemID})
	if code != 200 || launch["grant_state"] != "none" {
		t.Fatalf("techmode launch: %d %v", code, launch)
	}
	fs = sent.take()
	li := find(fs, "launch_intent")
	if li == nil || li["item_id"] != itemID || li["lease_id"] != tmLease["lease_uid"] || find(fs, "grant") != nil ||
		li["technician"].(map[string]any)["name"] != "Bob" {
		t.Fatalf("launch intent: %v %v", kinds(fs), li)
	}
	if p, ok := li["params"].(map[string]any); !ok || len(p) != 0 {
		t.Fatalf("a task item with no parameters is launched with params {} (C1): %#v", li["params"])
	}
	// The broker measures the item and answers the intent with an attempt; the grant answers that attempt.
	itemDigest := strings.Repeat("7", 64)
	now := time.Now().UTC()
	intentAttempt := func(intent map[string]any, attemptID string) map[string]any {
		return map[string]any{"attempt_id": attemptID, "local_id": intent["local_id"], "request_id": intent["request_id"],
			"decision_id": intent["decision_id"], "slot_id": intent["slot_id"], "route": "fixed_task", "manifest_version": 2, "manifest_digest": itemDigest,
			"requester": pat, "state": "waiting", "created_at": now.Format(time.RFC3339), "expires_at": now.Add(time.Minute).Format(time.RFC3339),
			"intent_id": intent["intent_id"], "native": nil}
	}
	// An attempt that does not name the intent gets nothing.
	noIntent := intentAttempt(li, newUUID())
	noIntent["intent_id"] = nil
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", noIntent))
	if st := find(sent.take(), "attempt_state"); st == nil || st["state"] != "stale" {
		t.Fatalf("an attempt without the launch intent: %v", st)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", intentAttempt(li, newUUID())))
	lg2Body := find(sent.take(), "grant")
	lg2 := verifySigned(t, lg2Body, domainGrantV2, grantPub)
	// C1: a task grant is signed with the params the manifest binds ({} when the item takes none) and carries evidence
	// bounds for the item's measurement, with no scan required and no class.
	lg2Raw, _ := base64.StdEncoding.DecodeString(lg2Body["signed"].(map[string]any)["statement"].(string))
	if !bytes.Contains(lg2Raw, []byte(`"params":{}`)) {
		t.Fatalf("a portal task with no parameters must be signed params {} (C1): %s", lg2Raw)
	}
	checkTaskEvidence := func(what string, g map[string]any) {
		t.Helper()
		ev, _ := g["evidence"].(map[string]any)
		if ev == nil || ev["max_age_s"] != float64(600) || ev["scan_max_age_s"] != float64(600) || ev["require_scan"] != false ||
			ev["class"] != nil {
			t.Fatalf("%s: a task grant carries evidence bounds with require_scan false and class null (C1): %#v", what, g["evidence"])
		}
	}
	checkTaskEvidence("portal task grant", lg2)
	if lg2["type"] != "task" || lg2["lease_id"] != tmLease["lease_uid"] || int(lg2["execution_seconds"].(float64)) > 600 || lg2["route"] != "fixed_task" {
		t.Fatalf("palette grant: %v", lg2)
	}
	// A portal launch is a request of its own: a server-minted local_id and the digest the broker measured (section 5.2).
	if l, _ := lg2["local_id"].(string); !uuidRe.MatchString(l) || l != li["local_id"] || lg2["operation"].(map[string]any)["manifest_digest"] != itemDigest {
		t.Fatalf("portal launch grant: local_id %v operation %v", lg2["local_id"], lg2["operation"])
	}
	var portalSource string
	must(a.DB.QueryRow(ctx, `select source from jit_requests where local_id = $1`, lg2["local_id"]).Scan(&portalSource))
	if portalSource != "portal" {
		t.Fatalf("portal launch request source %q", portalSource)
	}
	// A waiting Technician Mode request can be denied (not approved) through decide.
	HandleUp(ctx, deviceID, clientID, br.envelope("techmode_request", map[string]any{"local_id": "T2",
		"requester": map[string]any{"sid": "S-1-5-21-1-2-3-1105", "name": "sam", "logon_id": "0x0000000000A1B2C9", "session_id": 3}}))
	t2 := find(sent.take(), "request_state")
	var t2v int
	must(a.DB.QueryRow(ctx, `select version from jit_requests where id = $1`, int64(t2["request_id"].(float64))).Scan(&t2v))
	t2p := map[string]string{"id": fmt.Sprint(int64(t2["request_id"].(float64)))}
	if code, _ := call(t, m.decideRequest, alice, "POST", t2p, map[string]any{"version": t2v, "action": "approve"}); code != 400 {
		t.Fatalf("approving a Technician Mode request through decide: %d", code)
	}
	if code, _ := call(t, m.decideRequest, alice, "POST", t2p, map[string]any{"version": t2v, "action": "deny", "user_note": "Not now."}); code != 200 {
		t.Fatalf("denying a Technician Mode request: %d", code)
	}
	sent.take()
	// A palette proposal (kind techmode_launch) confirmed by the technician: a task grant naming that local_id, echoing
	// the params exactly as sent.
	rawParams := `{"b":1,"a":"x y"}`
	HandleUp(ctx, deviceID, clientID, br.envelope("request", map[string]any{"local_id": "P1", "requester": pat, "kind": "techmode_launch",
		"route": "fixed_task", "manifest_version": 2, "evidence": nil, "reason": "", "ticket": nil, "item_id": itemID,
		"params": json.RawMessage(rawParams), "manifest_digest": strings.Repeat("6", 64), "local_decision": nil, "attempts": 1, "native": nil,
		"handoff_attempt": nil}))
	prs := find(sent.take(), "request_state")
	if prs == nil || prs["state"] != "awaiting_approval" {
		t.Fatalf("palette proposal: %v", prs)
	}
	// A task's params are an object (C1): any other JSON is a request that cannot be read.
	for i, bad := range []string{`[1]`, `"x"`, `3`} {
		HandleUp(ctx, deviceID, clientID, br.envelope("request", map[string]any{"local_id": fmt.Sprintf("PX%d", i), "requester": pat,
			"kind": "techmode_launch", "route": "fixed_task", "manifest_version": 2, "evidence": nil, "reason": "", "ticket": nil,
			"item_id": itemID, "params": json.RawMessage(bad), "manifest_digest": strings.Repeat("6", 64), "local_decision": nil,
			"attempts": 1, "native": nil, "handoff_attempt": nil}))
		if rs := find(sent.take(), "request_state"); rs == nil || rs["state"] != "canceled" || rs["reason_code"] != "bad_request" {
			t.Fatalf("task params %s: %v", bad, rs)
		}
	}
	code, out = call(t, m.techmodeLaunch, bob, "POST", map[string]string{"lease_id": fmt.Sprint(int64(tmLease["id"].(float64)))},
		map[string]any{"request_id": prs["request_id"]})
	if code != 200 || out["grant_state"] != "none" {
		t.Fatalf("confirm proposal: %d %v", code, out)
	}
	if fs = sent.take(); find(fs, "decision") == nil || find(fs, "launch_intent") != nil {
		t.Fatalf("confirmed proposal: %v", kinds(fs))
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", attemptBody(t, a, "P1", int64(prs["request_id"].(float64)), strings.Repeat("6", 64), pat)))
	pgBody := find(sent.take(), "grant")
	pg := verifySigned(t, pgBody, domainGrantV2, grantPub)
	if pg["type"] != "task" || pg["local_id"] != "P1" || pg["lease_id"] != tmLease["lease_uid"] {
		t.Fatalf("proposal grant: %v", pg)
	}
	checkTaskEvidence("proposal grant", pg)
	pgRaw, _ := base64.StdEncoding.DecodeString(pgBody["signed"].(map[string]any)["statement"].(string))
	if !bytes.Contains(pgRaw, []byte(`"params":`+rawParams)) || !bytes.Contains(pgRaw, []byte(`"manifest_digest":"`+strings.Repeat("6", 64)+`"`)) {
		t.Fatalf("proposal grant does not echo the request: %s", pgRaw)
	}
	// A proposal for a task item that sends no params is signed params {}, as the manifest binds it (C1).
	HandleUp(ctx, deviceID, clientID, br.envelope("request", map[string]any{"local_id": "P2", "requester": pat, "kind": "techmode_launch",
		"route": "fixed_task", "manifest_version": 2, "evidence": nil, "reason": "", "ticket": nil, "item_id": itemID,
		"params": nil, "manifest_digest": strings.Repeat("5", 64), "local_decision": nil, "attempts": 1, "native": nil,
		"handoff_attempt": nil}))
	prs2 := find(sent.take(), "request_state")
	if prs2 == nil || prs2["state"] != "awaiting_approval" {
		t.Fatalf("palette proposal without params: %v", prs2)
	}
	if code, out := call(t, m.techmodeLaunch, bob, "POST", map[string]string{"lease_id": fmt.Sprint(int64(tmLease["id"].(float64)))},
		map[string]any{"request_id": prs2["request_id"]}); code != 200 || out["grant_state"] != "none" {
		t.Fatalf("confirm proposal without params: %d %v", code, out)
	}
	sent.take()
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", attemptBody(t, a, "P2", int64(prs2["request_id"].(float64)), strings.Repeat("5", 64), pat)))
	pg2Body := find(sent.take(), "grant")
	pg2 := verifySigned(t, pg2Body, domainGrantV2, grantPub)
	pg2Raw, _ := base64.StdEncoding.DecodeString(pg2Body["signed"].(map[string]any)["statement"].(string))
	if pg2["type"] != "task" || !bytes.Contains(pg2Raw, []byte(`"params":{}`)) {
		t.Fatalf("a task proposal without params must be signed params {} (C1): %s", pg2Raw)
	}
	checkTaskEvidence("proposal grant without params", pg2)
	// P2 counts toward pat's hourly request rate; it is moved out of the window so the steps below see the rate they did.
	_, err = a.DB.Exec(ctx, `update jit_requests set created_at = now() - interval '2 hours' where device_id = $1 and local_id = 'P2'`, deviceID)
	must(err)

	// Presence: no state for two minutes holds the lease; no more grants until the device reports again.
	_, err = a.DB.Exec(ctx, `update jit_brokers set last_state_at = now() - interval '3 minutes' where device_id = $1`, deviceID)
	must(err)
	_, err = a.DB.Exec(ctx, `update jit_techmode_leases set started_at = now() - interval '3 minutes' where device_id = $1`, deviceID)
	must(err)
	m.checkPresence(ctx)
	if code, out := call(t, m.techmodeLaunch, bob, "POST", map[string]string{"lease_id": fmt.Sprint(int64(tmLease["id"].(float64)))},
		map[string]any{"item_id": itemID}); code != 200 || out["grant_state"] != "refused" {
		t.Fatalf("launch while presence is lost: %d %v", code, out)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("state", map[string]any{"policy_revision": pol["revision"], "policy_status": "ok", "supervisor": "running"}))
	sent.take()

	// Review L7 (WS1): a launch approved inside Technician Mode and not used yet is revoked when the lease ends (below).
	code, _ = call(t, m.techmodeLaunch, bob, "POST", map[string]string{"lease_id": fmt.Sprint(int64(tmLease["id"].(float64)))},
		map[string]any{"item_id": itemID})
	openIntent := find(sent.take(), "launch_intent")
	if code != 200 || openIntent == nil {
		t.Fatalf("a launch left open before the lease ends: %d %v", code, openIntent)
	}

	// Security review 3, M3: changing a listed item's content ends the Technician Mode lease; a title change does not.
	itemPath := map[string]string{"id": fmt.Sprint(int64(item["id"].(float64)))}
	tmState := func() (string, string) {
		var st, why string
		must(a.DB.QueryRow(ctx, `select state, coalesce(end_reason, '') from jit_techmode_leases where id = $1`, int64(tmLease["id"].(float64))).Scan(&st, &why))
		return st, why
	}
	if code, _ := call(t, m.saveCatalog, alice, "PUT", itemPath, map[string]any{"client_id": clientID, "kind": "task", "title": "Flush the DNS cache",
		"adapter": "network.flush_dns", "allowed": map[string]any{}, "techmode_only": true}); code != 200 {
		t.Fatalf("rename item: %d", code)
	}
	if st, _ := tmState(); st == "ended" {
		t.Fatalf("a title change ended the Technician Mode lease")
	}
	if code, _ := call(t, m.saveCatalog, alice, "PUT", itemPath, map[string]any{"client_id": clientID, "kind": "task", "title": "Flush the DNS cache",
		"adapter": "network.flush_dns", "allowed": map[string]any{}, "techmode_only": false}); code != 200 {
		t.Fatalf("edit item: %d", code)
	}
	if st, why := tmState(); st != "ended" || why != "a listed catalog item changed" {
		t.Fatalf("editing a listed item left the Technician Mode lease %s (%s)", st, why)
	}
	var openState, openReason string
	must(a.DB.QueryRow(ctx, `select state, coalesce(reason_code, '') from jit_decisions where id = $1`, int64(openIntent["decision_id"].(float64))).
		Scan(&openState, &openReason))
	if openState != "revoked" || openReason != "techmode_ended" {
		t.Fatalf("the open launch after its Technician Mode lease ended: %s %s", openState, openReason)
	}
	tmRevoked := false
	for _, f := range sent.take() {
		if b, _ := f["body"].(map[string]any); f["kind"] == "revoke" && b["scope"] == "lease" && b["id"] == tmLease["lease_uid"] && b["urgent"] == true {
			tmRevoked = true
		}
	}
	var tmEvents int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = 'techmode.revoked' and body::jsonb->'data'->>'item_id' = $2`,
		deviceID, itemID).Scan(&tmEvents))
	if !tmRevoked || tmEvents != 1 {
		t.Fatalf("Technician Mode revocation: revoke sent %v, events %d", tmRevoked, tmEvents)
	}
	// Review 4 finding 3: the device still reporting the ended Technician Mode lease in use gets the revoke again.
	tmUID := tmLease["lease_uid"].(string)
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(map[string]any{"lease_id": tmUID, "kind": "techmode"})))
	tmAgain := false
	for _, f := range sent.take() {
		if b, _ := f["body"].(map[string]any); f["kind"] == "revoke" && b["scope"] == "lease" && b["id"] == tmUID {
			tmAgain = true
		}
	}
	if !tmAgain || alertRaised(staleAlertKey(tmUID)) {
		t.Fatalf("ended Technician Mode lease reported in use: revoke sent %v, alert %v", tmAgain, alertRaised(staleAlertKey(tmUID)))
	}
	// Still in use ten minutes after the revoke, by the server's clock: the alert (review W1T3d4c-L1).
	if _, err := a.DB.Exec(ctx, `update jit_leases set revoke_requested_at = now() - interval '10 minutes' where device_id = $1 and lease_uid = $2`,
		deviceID, tmUID); err != nil {
		t.Fatal(err)
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(map[string]any{"lease_id": tmUID, "kind": "techmode"})))
	sent.take()
	if !alertRaised(staleAlertKey(tmUID)) {
		t.Fatal("an ended Technician Mode lease in use ten minutes after its revoke: no alert")
	}

	// Review 4 finding 2: an item a restrictive rule names cannot be copied, disabled, emptied, or deleted by a policy
	// editor without the publish permission. A publisher can, and the rule's history shows each attempt.
	editor := *alice
	editor.Perms = map[string]bool{"jit.view": true, "jit.policy": true, "jit.approve": true}
	editor.Role = "technician"
	uniqDigest := func(label string) string {
		h := sha256.Sum256([]byte(stamp + "/catalog/" + label))
		return hex.EncodeToString(h[:])
	}
	badSum := uniqDigest("bad tool")
	appItem := func(title, path, sum, args string) map[string]any {
		allowed := map[string]any{"path": path, "arguments": args}
		if sum != "" {
			allowed["sha256"] = sum
		}
		return map[string]any{"client_id": clientID, "kind": "app", "title": title, "allowed": allowed}
	}
	code, bad := call(t, m.saveCatalog, alice, "POST", nil, appItem("Bad tool", `C:\Tools\bad-`+stamp+`.exe`, badSum, ""))
	if code != 200 {
		t.Fatalf("catalog item for a deny rule: %d %v", code, bad)
	}
	badID := bad["item_id"].(string)
	badPath := map[string]string{"id": fmt.Sprint(int64(bad["id"].(float64)))}
	code, denyRule := call(t, m.createRule, alice, "POST", nil, map[string]any{"name": "No bad tool " + stamp, "scope_type": "client", "scope_id": clientID,
		"kind": "app", "action": "deny", "match": map[string]any{"item_ids": []string{badID}}})
	if code != 200 {
		t.Fatalf("deny rule: %d %v", code, denyRule)
	}
	denyPath := map[string]string{"id": fmt.Sprint(int64(denyRule["id"].(float64)))}
	if code, out := call(t, m.ruleStep("publish"), alice, "POST", denyPath, map[string]any{"revision": denyRule["revision"], "content_hash": denyRule["content_hash"]}); code != 200 {
		t.Fatalf("publish deny rule: %d %v", code, out)
	}
	guardEvents := func(made bool) (n int) {
		must(a.DB.QueryRow(ctx, `select count(*) from jit_events where kind = 'rule.items_changed' and (body::jsonb->'data'->>'rule_id')::bigint = $1
			and body::jsonb->'data'->>'made' = $2`, int64(denyRule["id"].(float64)), fmt.Sprint(made)).Scan(&n))
		return
	}
	for _, c := range []map[string]any{
		appItem("Copy by digest", `C:\Other\renamed.exe`, badSum, "/quiet"),
		appItem("Copy by path", strings.ToUpper(`C:\Tools\bad-`+stamp+`.exe`), "", "/x"),
	} {
		before := guardEvents(false)
		if code, out := call(t, m.saveCatalog, &editor, "POST", nil, c); code != 403 || guardEvents(false) != before+1 {
			t.Fatalf("copy of a denied item by a policy editor: %d %v, %d events", code, out, guardEvents(false)-before)
		}
	}
	madeBefore := guardEvents(true)
	code, cloned := call(t, m.saveCatalog, alice, "POST", nil, appItem("Copy by a publisher", `C:\Other\copy.exe`, badSum, ""))
	if code != 200 || guardEvents(true) != madeBefore+1 {
		t.Fatalf("copy of a denied item by a publisher: %d %v", code, cloned)
	}
	disabled := appItem("Bad tool", `C:\Tools\bad-`+stamp+`.exe`, badSum, "")
	disabled["enabled"] = false
	if code, _ := call(t, m.saveCatalog, &editor, "PUT", badPath, disabled); code != 403 {
		t.Fatalf("disabling a denied item by a policy editor: %d", code)
	}
	if code, _ := call(t, m.saveCatalog, &editor, "PUT", badPath, appItem("Bad tool", `C:\Tools\bad-`+stamp+`.exe`, uniqDigest("other"), "")); code != 403 {
		t.Fatalf("changing a denied item's digest by a policy editor: %d", code)
	}
	if code, _ := call(t, m.saveCatalog, &editor, "PUT", badPath, appItem("Bad tool (renamed)", `C:\Tools\bad-`+stamp+`.exe`, badSum, "")); code != 200 {
		t.Fatalf("retitling a denied item: %d", code)
	}
	if code, _ := call(t, m.deleteCatalog, &editor, "DELETE", badPath, nil); code != 403 {
		t.Fatalf("deleting a denied item by a policy editor: %d", code)
	}
	if code, _ := call(t, m.saveCatalog, &editor, "POST", nil, appItem("Unrelated", `C:\Tools\fine-`+stamp+`.exe`, uniqDigest("fine"), "")); code != 200 {
		t.Fatalf("an unrelated item by a policy editor: %d", code)
	}

	// Review 4 finding 9: approving or publishing a rule that names a missing item is refused by the API.
	code, gone := call(t, m.saveCatalog, alice, "POST", nil, appItem("Soon gone", `C:\Tools\gone-`+stamp+`.exe`, uniqDigest("gone"), ""))
	if code != 200 {
		t.Fatalf("catalog item: %d %v", code, gone)
	}
	code, goneRule := call(t, m.createRule, alice, "POST", nil, map[string]any{"name": "Gone " + stamp, "scope_type": "client", "scope_id": clientID,
		"kind": "app", "action": "support_approval", "match": map[string]any{"item_ids": []string{gone["item_id"].(string)}}})
	if code != 200 {
		t.Fatalf("rule naming an item: %d %v", code, goneRule)
	}
	if code, _ := call(t, m.deleteCatalog, alice, "DELETE", map[string]string{"id": fmt.Sprint(int64(gone["id"].(float64)))}, nil); code != 200 {
		t.Fatalf("delete item: %d", code)
	}
	_, goneRule = call(t, m.getRule, alice, "GET", map[string]string{"id": fmt.Sprint(int64(goneRule["id"].(float64)))}, nil)
	if code, out := call(t, m.ruleStep("publish"), alice, "POST", map[string]string{"id": fmt.Sprint(int64(goneRule["id"].(float64)))},
		map[string]any{"revision": goneRule["revision"], "content_hash": goneRule["content_hash"]}); code != 409 || out["code"] != "missing_item" {
		t.Fatalf("publishing a rule naming a deleted item: %d %v", code, out)
	}

	// VirusTotal (section 10), against a fake service: settings keep the key write-only; results feed decisions.
	var vtMalicious atomic.Int64
	var vtCalls atomic.Int64
	uniq := func(label string) string { // digests new to this database on every run (results are cached)
		h := sha256.Sum256([]byte(stamp + label))
		return hex.EncodeToString(h[:])
	}
	sumR, sumBad, sumQuota, sumKey := uniq("R"), uniq("bad"), uniq("quota"), uniq("key")
	fakeVT(t, func(w http.ResponseWriter, r *http.Request) {
		vtCalls.Add(1)
		if r.Header.Get("x-apikey") != "vt-test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := vtMalicious.Load()
		if strings.HasSuffix(r.URL.Path, sumBad) {
			n = 7
		}
		fmt.Fprintf(w, `{"data":{"attributes":{"last_analysis_stats":{"malicious":%d,"suspicious":0,"harmless":1,"undetected":60},"last_analysis_date":1765000000}}}`, n)
	})
	vtUser = alice // the cleanup clears the key if the test stops before it does
	code, vt := call(t, m.putVT, alice, "PUT", nil, map[string]any{"api_key": "vt-test-key", "per_minute": 100, "per_day": 1000})
	if code != 200 || vt["has_api_key"] != true {
		t.Fatalf("put virustotal: %d %v", code, vt)
	}
	if raw, _ := json.Marshal(vt); bytes.Contains(raw, []byte("vt-test-key")) {
		t.Fatalf("the API key came back: %s", raw)
	}
	if code, out := call(t, m.testVT, alice, "POST", nil, nil); code != 200 || out["ok"] != true {
		t.Fatalf("virustotal test: %d %v", code, out)
	}
	// One engine: support approval with the flag, evidence carries the reputation beside scan and signature.
	vtMalicious.Store(1)
	reqR := reqBody("R1")
	reqR["evidence"], reqR["manifest_digest"] = evidenceFor(sumR, ""), manifest("app", sumR, "", `C:\Users\pat`)
	HandleUp(ctx, deviceID, clientID, br.envelope("request", reqR))
	sent.take()
	var rflags []string
	var rstateR string
	var repState string
	var repMal int
	must(a.DB.QueryRow(ctx, `select state, flags, evidence->'reputation'->>'state', (evidence->'reputation'->>'malicious')::int, evidence->'scan'->>'result'
		from jit_requests where device_id = $1 and local_id = 'R1'`, deviceID).Scan(&rstateR, &rflags, &repState, &repMal, new(string)))
	if rstateR != "awaiting_approval" || !contains(rflags, "reputation_flagged") || repState != "found" || repMal != 1 {
		t.Fatalf("flagged request: %s %v %s %d", rstateR, rflags, repState, repMal)
	}
	if code, rep := call(t, m.getReputation, alice, "GET", map[string]string{"sha256": sumR}, nil); code != 200 || rep["state"] != "found" ||
		rep["link"] != "https://www.virustotal.com/gui/file/"+sumR {
		t.Fatalf("get reputation: %d %v", code, rep)
	}
	// Approve it, start the lease; then VirusTotal starts flagging it: the lease is revoked urgently and the digest
	// becomes a hard deny in the bundle.
	var ridR int64
	must(a.DB.QueryRow(ctx, `select id, version from jit_requests where device_id = $1 and local_id = 'R1'`, deviceID).Scan(&ridR, &version))
	if code, out := call(t, m.decideRequest, alice, "POST", map[string]string{"id": fmt.Sprint(ridR)}, map[string]any{"version": version, "action": "approve"}); code != 200 || out["grant_state"] != "none" {
		t.Fatalf("approve flagged request: %d %v", code, out)
	}
	sent.take()
	attR := attemptBody(t, a, "R1", ridR, reqR["manifest_digest"].(string), pat)
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", attR))
	gR := verifySigned(t, find(sent.take(), "grant"), domainGrantV2, grantPub)
	leaseR := newUUID()
	HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(map[string]any{"lease_id": leaseR, "grant_id": gR["grant_id"], "local_id": "R1",
		"attempt_id": attR["attempt_id"]})))
	sent.take()
	vtMalicious.Store(5)
	if code, out := call(t, m.refreshReputation, alice, "POST", map[string]string{"id": fmt.Sprint(ridR)}, nil); code != 200 {
		t.Fatalf("refresh: %d %v", code, out)
	}
	fs = sent.take()
	revoked := false
	for _, f := range fs {
		if f["kind"] == "revoke" {
			b := f["body"].(map[string]any)
			revoked = revoked || (b["id"] == leaseR && b["urgent"] == true)
		}
	}
	if !revoked {
		t.Fatalf("running lease not revoked: %v", kinds(fs))
	}
	must(m.syncPolicyErr(ctx, deviceID, true, false))
	pol = verifySigned(t, find(sent.take(), "policy"), domainPolicy, policyPub)
	inBundle := false
	for _, h := range pol["hard_denies"].([]any) {
		hd := h.(map[string]any)
		inBundle = inBundle || (hd["category"] == "reputation_malicious" && hd["match"].(map[string]any)["sha256"].([]any)[0] == sumR)
	}
	if !inBundle {
		t.Fatalf("flagged digest missing from hard_denies")
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("state", map[string]any{"policy_revision": pol["revision"], "policy_status": "ok", "supervisor": "running"}))
	// A new request for it is denied outright.
	reqR2 := reqBody("R2")
	reqR2["evidence"], reqR2["manifest_digest"] = evidenceFor(sumR, "/x"), manifest("app", sumR, "/x", `C:\Users\pat`)
	HandleUp(ctx, deviceID, clientID, br.envelope("request", reqR2))
	sent.take()
	var r2state, r2reason string
	must(a.DB.QueryRow(ctx, `select state, coalesce(reason_code, '') from jit_requests where device_id = $1 and local_id = 'R2'`, deviceID).Scan(&r2state, &r2reason))
	if r2state != "denied" || r2reason != "malware_detected" {
		t.Fatalf("flagged digest request: %s %s", r2state, r2reason)
	}
	// An automatic rule naming a flagged digest cannot be published.
	m.lookup(ctx, sumBad, true, vtScope{Priority: true})
	code, badRule := call(t, m.createRule, alice, "POST", nil, map[string]any{"name": "bad", "scope_type": "device", "scope_id": deviceID, "kind": "app",
		"action": "auto_approve", "match": map[string]any{"sha256": []string{sumBad}, "arguments_exact": ""}})
	if code != 200 {
		t.Fatalf("create rule: %d", code)
	}
	if code, out := call(t, m.ruleStep("publish"), alice, "POST", map[string]string{"id": fmt.Sprint(int64(badRule["id"].(float64)))},
		map[string]any{"revision": badRule["revision"], "content_hash": badRule["content_hash"]}); code != 409 || out["code"] != "reputation_malicious" {
		t.Fatalf("publishing a flagged digest: %d %v", code, out)
	}
	// Quota: once the minute is used up, lookups are deferred (rate_limited) and queued for the worker.
	var used int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_vt_calls where at > now() - interval '1 minute'`).Scan(&used))
	call(t, m.putVT, alice, "PUT", nil, map[string]any{"per_minute": used})
	before := vtCalls.Load()
	if rep := m.lookup(ctx, sumQuota, false, vtScope{Priority: true}); rep.State != "unavailable" || rep.Reason == nil || *rep.Reason != "rate_limited" {
		t.Fatalf("over quota: %+v", rep)
	}
	if vtCalls.Load() != before {
		t.Fatalf("a lookup over the quota reached VirusTotal")
	}
	var queued bool
	must(a.DB.QueryRow(ctx, `select wanted_at is not null from jit_reputation where sha256 = $1`, sumQuota).Scan(&queued))
	if !queued {
		t.Fatalf("deferred lookup not queued")
	}
	// A refused key is reported once and stops lookups.
	call(t, m.putVT, alice, "PUT", nil, map[string]any{"api_key": "wrong-key", "per_minute": 100})
	if rep := m.lookup(ctx, sumKey, false, vtScope{Priority: true}); rep.Reason == nil || *rep.Reason != "invalid_key" {
		t.Fatalf("refused key: %+v", rep)
	}
	_, vt = call(t, m.getVT, alice, "GET", nil, nil)
	if vt["usage"].(map[string]any)["key_invalid"] != true {
		t.Fatalf("usage after a refused key: %v", vt["usage"])
	}
	call(t, m.putVT, alice, "PUT", nil, map[string]any{"clear_api_key": true})
	vtUser = nil
	if _, vt = call(t, m.getVT, alice, "GET", nil, nil); vt["has_api_key"] != false {
		t.Fatalf("key not cleared")
	}
	sent.take()

	// Emergency halt: the device is told, and new requests are denied.
	code, _ = call(t, m.emergency, alice, "POST", nil, map[string]any{"action": "halt", "device_id": deviceID, "reason": "test"})
	if code != 200 {
		t.Fatalf("halt: %d", code)
	}
	if h := find(sent.take(), "halt"); h == nil || h["on"] != true {
		t.Fatalf("halt frame missing")
	}
	HandleUp(ctx, deviceID, clientID, br.envelope("request", reqBody("H1")))
	sent.take()
	var hstate, hreason string
	must(a.DB.QueryRow(ctx, `select state, coalesce(reason_code, '') from jit_requests where device_id = $1 and local_id = 'H1'`, deviceID).Scan(&hstate, &hreason))
	if hstate != "denied" || hreason != "halted" {
		t.Fatalf("halted request: %s %s", hstate, hreason)
	}
	revBefore := pol["revision"].(float64)
	call(t, m.emergency, alice, "POST", nil, map[string]any{"action": "resume", "device_id": deviceID})
	// The halt frame cannot lift a halt: resuming sends a newer signed policy with halt: false.
	if rp := find(sent.take(), "policy"); rp == nil {
		t.Fatalf("resume sent no policy")
	} else if rpol := verifySigned(t, rp, domainPolicy, policyPub); rpol["halt"] != false || rpol["revision"].(float64) <= revBefore {
		t.Fatalf("policy after resume: halt %v revision %v (before %v)", rpol["halt"], rpol["revision"], revBefore)
	}

	// A different key for the device is held: no grants until a technician accepts it.
	br2 := newBroker()
	HandleUp(ctx, deviceID, clientID, br2.register())
	if ks := find(sent.take(), "key_status"); ks == nil || ks["state"] != "changed_pending" {
		t.Fatalf("key change: %v", ks)
	}
	if _, sum := call(t, m.summary, alice, "GET", nil, nil); len(sum["key_change_devices"].([]any)) == 0 {
		t.Fatalf("summary lists no key-changed device: %v", sum)
	}
	HandleUp(ctx, deviceID, clientID, br2.envelope("request", reqBody("K1")))
	sent.take()
	// Everything but register and state from an unaccepted key is dropped (security review finding 7).
	var k1 int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_requests where device_id = $1 and local_id = 'K1'`, deviceID).Scan(&k1))
	if k1 != 0 {
		t.Fatalf("a request from a changed key was recorded")
	}
	newKeyID := KeyID(br2.key.Public().(ed25519.PublicKey))
	if code, _ := call(t, m.approveKey, alice, "POST", map[string]string{"id": fmt.Sprint(deviceID)}, map[string]any{"key_id": "ffffffffffffffff"}); code != 409 {
		t.Fatalf("approving the wrong key: %d", code)
	}
	if code, _ := call(t, m.approveKey, alice, "POST", map[string]string{"id": fmt.Sprint(deviceID)}, map[string]any{"key_id": newKeyID}); code != 200 {
		t.Fatalf("approve key: %d", code)
	}
	fs = sent.take()
	if pol := verifySigned(t, find(fs, "policy"), domainPolicy, policyPub); pol["aud"] != newKeyID {
		t.Fatalf("policy after key approval names %v", pol["aud"])
	}
	// A third key is rejected: the accepted key stays, and the rejected one never becomes pending again.
	br3 := newBroker()
	HandleUp(ctx, deviceID, clientID, br3.register())
	sent.take()
	if code, _ := call(t, m.rejectKey, alice, "POST", map[string]string{"id": fmt.Sprint(deviceID)},
		map[string]any{"key_id": KeyID(br3.key.Public().(ed25519.PublicKey))}); code != 200 {
		t.Fatalf("reject key: %d", code)
	}
	HandleUp(ctx, deviceID, clientID, br3.register())
	var kstate, kid string
	var pendingKey *string
	must(a.DB.QueryRow(ctx, `select state, key_id, pending_key_id from jit_brokers where device_id = $1`, deviceID).Scan(&kstate, &kid, &pendingKey))
	if kstate != "approved" || kid != newKeyID || pendingKey != nil {
		t.Fatalf("after rejecting a key: %s %s %v", kstate, kid, pendingKey)
	}
	sent.take()

	// Key rotation: the device keeps getting policy signed with the key it pinned until it re-registers with the new one.
	// Devices left by earlier runs of this test on the throwaway database must not hold keys back.
	_, err = a.DB.Exec(ctx, `update jit_brokers set state = 'revoked' where device_id <> $1 and pins ? 'policy_key_id'`, deviceID)
	must(err)
	m.retireKeys(ctx)
	code, rot := call(t, m.rotateKey, alice, "POST", nil, map[string]any{"purpose": "policy"})
	if code != 200 {
		t.Fatalf("rotate: %d %v", code, rot)
	}
	_, err = a.DB.Exec(ctx, `update jit_brokers set pins = jsonb_build_object('policy_key_id', $2::text, 'grant_key_id', 'x') where device_id = $1`,
		deviceID, rot["old_key_id"])
	must(err)
	code, keys := call(t, m.listKeys, alice, "GET", nil, nil)
	pinning := map[string]any{}
	for _, it := range keys["items"].([]any) {
		k := it.(map[string]any)
		if _, ok := k["key_enc"]; ok {
			t.Fatalf("the key list returned private material")
		}
		pinning[k["key_id"].(string)+"/"+k["state"].(string)] = k["devices_pinning"]
	}
	if code != 200 || pinning[rot["old_key_id"].(string)+"/retiring"] != float64(1) || pinning[rot["new_key_id"].(string)+"/active"] != float64(0) {
		t.Fatalf("key list: %d %v", code, pinning)
	}
	if !m.sendRotations(ctx, deviceID) {
		t.Fatalf("no rotation sent to a device pinning the old key")
	}
	rf := sent.take()
	var rotation map[string]any
	for _, f := range rf {
		if f["kind"] == "rotate" {
			rotation = f["body"].(map[string]any)
		}
	}
	rotSigned := Signed{KeyID: rotation["key_id"].(string), Statement: rotation["statement"].(string), Signature: rotation["signature"].(string)}
	if _, err := Verify(rotSigned, domainRotate, policyPub); err != nil || rotSigned.KeyID != rot["old_key_id"] {
		t.Fatalf("rotation statement does not verify with the old key: %v", err)
	}
	must(m.syncPolicyErr(ctx, deviceID, true, true))
	if p := find(sent.take(), "policy"); p["signed"].(map[string]any)["key_id"] != rot["old_key_id"] {
		t.Fatalf("policy not signed with the pinned key before the device took the rotation")
	}
	_, err = a.DB.Exec(ctx, `update jit_brokers set pins = jsonb_build_object('policy_key_id', $2::text, 'grant_key_id', 'x') where device_id = $1`,
		deviceID, rot["new_key_id"])
	must(err)
	must(m.syncPolicyErr(ctx, deviceID, true, true))
	if p := find(sent.take(), "policy"); p["signed"].(map[string]any)["key_id"] != rot["new_key_id"] {
		t.Fatalf("policy not signed with the new key after the device took the rotation")
	}
	m.retireKeys(ctx)
	var oldState string
	must(a.DB.QueryRow(ctx, `select state from jit_keys where key_id = $1`, rot["old_key_id"]).Scan(&oldState))
	if oldState != "retired" {
		t.Fatalf("old key %s after every device moved", oldState)
	}

	// The old key is no longer accepted.
	HandleUp(ctx, deviceID, clientID, br.envelope("request", reqBody("OLD1")))
	must(a.DB.QueryRow(ctx, `select count(*) from jit_requests where device_id = $1 and local_id = 'OLD1'`, deviceID).Scan(&n))
	if n != 0 {
		t.Fatalf("an envelope from the replaced key was accepted")
	}

	// The seeded deny entries hash the signer subject text exactly as the broker reports it (UTF-8, SHA-256, hex).
	subject := "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
	want := sha256.Sum256([]byte(subject))
	var seeded string
	must(a.DB.QueryRow(ctx, `select e.match->'signer_subject_sha256'->>0 from jit_blocklist_entries e join jit_blocklist_profiles p on p.id = e.profile_id
		where p.builtin and e.match->'original_filename' ? 'mshta.exe'`).Scan(&seeded))
	if seeded != hex.EncodeToString(want[:]) {
		t.Fatalf("seeded subject hash %s", seeded)
	}

	// The device's event chain is intact.
	if !m.chainOK(ctx, deviceID, true) {
		t.Fatalf("event chain broken")
	}
	// And a row cannot be changed.
	if _, err := a.DB.Exec(ctx, `update jit_events set kind = 'x' where device_id = $1`, deviceID); err == nil {
		t.Fatalf("jit_events accepted an update")
	}
	_ = os.Getenv
}
