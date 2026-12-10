//go:build integration

package jit

// Contract 2 policy and capabilities (WS2) against a real database: migration 0161 on existing rows, capability
// reports with history, events and alerts, GET /jit/capabilities, route overrides, the v2 bundle, the wait for
// acknowledgement, and pilot expiry. Run it as jit_integration_test.go says, against a throwaway copy only.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

// callQ is call with a query string.
func callQ(t *testing.T, h httpx.Handler, u *auth.User, method, query string, body any) (int, map[string]any) {
	t.Helper()
	raw := []byte(nil)
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, "/api/v1/jit/x?"+query, bytes.NewReader(raw))
	ctx := context.WithValue(auth.WithUser(r.Context(), u), chi.RouteCtxKey, chi.NewRouteContext())
	w := httptest.NewRecorder()
	httpx.H(h)(w, r.WithContext(ctx))
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestIntegrationJITPolicyV2(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := get(a)
	m.a = a
	sent := &frames{}
	var mu sync.Mutex
	raisedN, resolvedN := map[string]int{}, map[string]int{}
	SetHooks(Hooks{Send: sent.send, Online: func(int64) bool { return true },
		PolicyJIT: func(context.Context, int64) (JITPolicy, error) { return JITPolicy{Enabled: true, QRLogin: true}, nil },
		RaiseAlert: func(_ context.Context, al Alert) bool {
			mu.Lock()
			raisedN[al.Key]++
			mu.Unlock()
			return true
		},
		ResolveAlert: func(_ context.Context, _ int64, key, _ string) {
			mu.Lock()
			resolvedN[key]++
			mu.Unlock()
		}})
	t.Cleanup(func() { SetHooks(Hooks{}) })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	// 1. Migration 0161 on the copy's existing rows: every revision lists routes, the column and the body agree, and
	// no revision written before contract 2 covers the native route.
	var bad, native, total int
	must(a.DB.QueryRow(ctx, `select count(*) filter (where cardinality(routes) = 0 or not (body ? 'routes')
			or routes <> array(select jsonb_array_elements_text(body -> 'routes'))),
		count(*) filter (where 'native_uac' = any(routes)), count(*) from jit_rule_revisions
		where created_at < (select applied_at from schema_migrations where name = '0161_jit_v2_policy.sql')`).Scan(&bad, &native, &total))
	if bad != 0 || native != 0 {
		t.Fatalf("migrated revisions: %d of %d inconsistent, %d cover native_uac", bad, total, native)
	}
	var mixed int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_rule_revisions where (kind = 'task') <> (routes = array['fixed_task'])
		and created_at < (select applied_at from schema_migrations where name = '0161_jit_v2_policy.sql')`).Scan(&mixed))
	if mixed != 0 {
		t.Fatalf("%d revisions got routes other than their kind's", mixed)
	}
	var withConflict int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_settings where body ? 'conflict_result'`).Scan(&withConflict))
	if withConflict != 0 {
		t.Fatal("conflict_result left in stored settings")
	}
	t.Logf("migration checked on %d existing revisions", total)

	// Fixtures.
	stamp := time.Now().Format("150405.000")
	var clientID, deviceID, adminRole int64
	must(a.DB.QueryRow(ctx, `insert into clients(name) values($1) returning id`, "JIT v2 policy "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'JIT-V2', 'approved') returning id`,
		clientID, "jit-v2-"+stamp).Scan(&deviceID))
	sent.device.Store(deviceID)
	must(a.DB.QueryRow(ctx, `select id from roles where builtin = 'admin'`).Scan(&adminRole))
	mkUser := func(name string) *auth.User {
		var id int64
		must(a.DB.QueryRow(ctx, `insert into users(email, name, password_hash, role_id) values($1, $2, 'x', $3) returning id`,
			name+stamp+"@jit.test", name, adminRole).Scan(&id))
		u, err := auth.LoadUser(ctx, a.DB, id)
		must(err)
		return u
	}
	alice := mkUser("Alice")
	br := newBroker()
	HandleUp(ctx, deviceID, clientID, br.register())
	fs := sent.take()
	pins := find(fs, "pins")
	if pins == nil {
		t.Fatalf("no pins after register: %v", kinds(fs))
	}
	policyPub, _ := base64.StdEncoding.DecodeString(pins["policy_key"].(string))

	// 2. Capability reports: the register's own (revision 1, stored by the gateway), contract 1's flat report (stored as
	// unreadable: only a v2 report is read), the same again, then a v2 report.
	flat := json.RawMessage(`{"elevated_app": true, "task": true, "techmode": true, "qr_login": true, "strict_descendants": false,
		"admin_protection": false, "defender_scan": true, "offline": true, "is_vm": false}`)
	changed, err := m.storeCapabilities(ctx, deviceID, flat)
	must(err)
	if !changed {
		t.Fatal("first report not recorded")
	}
	if changed, err := m.storeCapabilities(ctx, deviceID, flat); err != nil || changed {
		t.Fatalf("the same report again: changed %v, %v", changed, err)
	}
	var reg struct {
		Capabilities wire.Capabilities `json:"capabilities"`
	}
	must(json.Unmarshal(readSample(t, "up-register.json"), &reg))
	v2 := func(native wire.RouteState) json.RawMessage {
		c := reg.Capabilities
		c.Routes.NativeUAC.State = native
		c.Routes.NativeUAC.Reason = nil
		if native != wire.RouteCertified {
			c.Routes.NativeUAC.Reason = strp("uac_setting")
		}
		raw, _ := json.Marshal(c)
		return raw
	}
	changed, err = m.storeCapabilities(ctx, deviceID, v2(wire.RouteCertified))
	must(err)
	b, err := m.loadBroker(ctx, deviceID)
	must(err)
	if !changed || b.ReportV != 2 || !b.ReportOK || b.CapsRev != 3 || !b.certified(wire.RouteManagedLaunch) {
		t.Fatalf("v2 report: changed %v, v%d ok %v, rev %d, report %+v", changed, b.ReportV, b.ReportOK, b.CapsRev, b.Report)
	}
	var hist int
	var lastChanges []byte
	must(a.DB.QueryRow(ctx, `select count(*), (array_agg(changes order by id desc))[1] from jit_capability_history where device_id = $1`, deviceID).
		Scan(&hist, &lastChanges))
	if hist != 3 || !strings.Contains(string(lastChanges), `"native_uac"`) {
		t.Fatalf("history: %d rows, last changes %s", hist, lastChanges)
	}
	var events int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where device_id = $1 and kind = 'capabilities.changed'`, deviceID).Scan(&events))
	if events != 3 {
		t.Fatalf("capabilities.changed events: %d", events)
	}

	// 3. A rule covering the native route, created through the API, then published.
	args := "/S"
	code, body := callQ(t, m.createRule, alice, "POST", "", Rule{Name: "native " + stamp, ScopeType: "device", ScopeID: deviceID, Kind: "app",
		Action: "auto_approve", Routes: []wire.Route{wire.RouteManagedLaunch, wire.RouteNativeUAC},
		Match: RuleMatch{SHA256: []string{digestA}, ArgumentsExact: &args, Path: strp(`c:/Program Files/Contoso/setup.exe`)}})
	if code != 200 {
		t.Fatalf("create rule: %d %v", code, body)
	}
	ruleID := int64(body["id"].(float64))
	var routes []string
	must(a.DB.QueryRow(ctx, `select routes from jit_rule_revisions where rule_id = $1 and revision = 1`, ruleID).Scan(&routes))
	if !slices.Equal(routes, []string{"managed_launch", "native_uac"}) {
		t.Fatalf("routes column %v", routes)
	}
	// match.path is stored normalized; the same rule without it is refused (H24).
	var storedPath string
	must(a.DB.QueryRow(ctx, `select body -> 'match' ->> 'path' from jit_rule_revisions where rule_id = $1 and revision = 1`, ruleID).Scan(&storedPath))
	if storedPath != `c:\Program Files\Contoso\setup.exe` {
		t.Fatalf("stored path %q", storedPath)
	}
	if code, body := callQ(t, m.createRule, alice, "POST", "", Rule{Name: "no path " + stamp, ScopeType: "device", ScopeID: deviceID, Kind: "app",
		Action: "auto_approve", Routes: []wire.Route{wire.RouteNativeUAC}, Match: RuleMatch{SHA256: []string{digestA}, ArgumentsExact: &args}}); code != 400 {
		t.Fatalf("automatic native rule without a path: %d %v", code, body)
	}
	_, err = a.DB.Exec(ctx, `update jit_rule_revisions set state = 'published' where rule_id = $1 and revision = 1`, ruleID)
	must(err)
	_, err = a.DB.Exec(ctx, `update jit_rules set published_revision = 1, state = 'published' where id = $1`, ruleID)
	must(err)

	// 4. The native route stops being certified: an alert, because the rule relies on it; certified again: resolved.
	_, err = m.storeCapabilities(ctx, deviceID, v2(wire.RouteUnsupported))
	must(err)
	mu.Lock()
	raised, resolvedBefore := raisedN["jit:route:native_uac"], resolvedN["jit:route:native_uac"]
	mu.Unlock()
	if raised != 1 {
		t.Fatalf("route alert: raised %v", raisedN)
	}

	// 5. GET /jit/capabilities: the device, its routes, and the rule inactive on it.
	code, body = callQ(t, m.getCapabilities, alice, "GET", fmt.Sprintf("client_id=%d", clientID), nil)
	if code != 200 || body["total"].(float64) != 1 {
		t.Fatalf("capabilities: %d %v", code, body)
	}
	item := body["items"].([]any)[0].(map[string]any)
	nat := item["routes"].(map[string]any)["native_uac"].(map[string]any)
	if nat["state"] != "unsupported" || nat["reason"] != "uac_setting" || item["proto"].(float64) != 2 || item["matrix_rev"] != "2026.12.1" ||
		nat["automatic"].(map[string]any)["available"] != false || nat["automatic"].(map[string]any)["reason"] != "uac_setting" ||
		item["routes"].(map[string]any)["managed_launch"].(map[string]any)["automatic"].(map[string]any)["available"] != true {
		t.Fatalf("device row: %v", item)
	}
	inactive := body["inactive_rules"].([]any)
	if len(inactive) != 1 || inactive[0].(map[string]any)["route"] != "native_uac" || inactive[0].(map[string]any)["devices"].(float64) != 1 {
		t.Fatalf("inactive rules: %v", inactive)
	}
	if code, body = callQ(t, m.getCapabilities, alice, "GET", fmt.Sprintf("client_id=%d&route=native_uac&state=certified", clientID), nil); body["total"].(float64) != 0 {
		t.Fatalf("filter: %d %v", code, body)
	}
	_, err = m.storeCapabilities(ctx, deviceID, v2(wire.RouteCertified))
	must(err)
	mu.Lock()
	resolved := resolvedN["jit:route:native_uac"] - resolvedBefore
	mu.Unlock()
	if resolved != 1 {
		t.Fatalf("route alert not resolved: %v", resolvedN)
	}

	// 6. A route override in the client's settings turns the route off for the device's build.
	code, body = callQ(t, m.putSettings, alice, "PUT", "", map[string]any{"client_id": clientID, "settings": map[string]any{
		"route_overrides": []map[string]any{{"route": "native_uac", "min_build": "10.0.26200", "max_build": nil, "reason": "test"}},
		"native_wait_s":   90}})
	if code != 200 {
		t.Fatalf("put settings: %d %v", code, body)
	}
	code, body = callQ(t, m.getCapabilities, alice, "GET", fmt.Sprintf("client_id=%d&route=native_uac&state=off", clientID), nil)
	if code != 200 || body["total"].(float64) != 1 {
		t.Fatalf("override not applied: %d %v", code, body)
	}
	if code, body = callQ(t, m.putSettings, alice, "PUT", "", map[string]any{"client_id": clientID, "settings": map[string]any{"native_wait_s": 500}}); code != 400 {
		t.Fatalf("native_wait_s 500 accepted: %d %v", code, body)
	}

	// 7. The bundle a contract 2 broker gets is v2, signed under the policy domain, with the override and with the
	// native route held out of automatic rules (gate condition C1).
	must(m.syncPolicyErr(ctx, deviceID, true, true))
	pol := verifySigned(t, find(sent.take(), "policy"), domainPolicy, policyPub)
	if pol["v"].(float64) != 2 || len(pol["route_overrides"].([]any)) != 1 {
		t.Fatalf("bundle v2: %v", pol)
	}
	for _, r := range pol["auto_rules"].([]any) {
		for _, rt := range r.(map[string]any)["routes"].([]any) {
			if rt == "native_uac" {
				t.Fatalf("native route in a bundle rule while C1 holds: %v", r)
			}
		}
	}
	if s := pol["settings"].(map[string]any); s["native_wait_s"].(float64) != 90 || s["native_displayed"] != "technician" {
		t.Fatalf("bundle settings: %v", s)
	}
	// The version follows the contract the broker registered with, not its report (delegation item 95; a contract 2
	// broker refuses any other version): a proto 2 broker gets a v2 bundle with no report stored yet (the column's
	// default, as the first registration leaves it until storeCapabilities runs) and with a report that could not be
	// read (canonicalCapabilities's marker, here as an older server wrote it).
	var savedCaps string
	must(a.DB.QueryRow(ctx, `select capabilities::text from jit_brokers where device_id = $1`, deviceID).Scan(&savedCaps))
	for _, caps := range []string{`{}`, `{"v":1,"unreadable":true}`} {
		_, err = a.DB.Exec(ctx, `update jit_brokers set capabilities = $2::text::jsonb where device_id = $1`, deviceID, caps)
		must(err)
		must(m.syncPolicyErr(ctx, deviceID, true, true))
		if pol := verifySigned(t, find(sent.take(), "policy"), domainPolicy, policyPub); pol["v"].(float64) != 2 {
			t.Fatalf("report %s: bundle v%v", caps, pol["v"])
		}
	}
	_, err = a.DB.Exec(ctx, `update jit_brokers set capabilities = $2::text::jsonb where device_id = $1`, deviceID, savedCaps)
	must(err)

	// 8. The wait for acknowledgement: refused with a reason while the device is behind, at once when it caught up.
	why, err := m.awaitPolicyAck(ctx, deviceID, 300*time.Millisecond)
	must(err)
	if why == "" {
		t.Fatal("not acknowledged, yet no reason")
	}
	_, err = a.DB.Exec(ctx, `update jit_brokers set policy_revision_acked = policy_revision_sent, policy_dirty = false where device_id = $1`, deviceID)
	must(err)
	if why, err := m.awaitPolicyAck(ctx, deviceID, 300*time.Millisecond); err != nil || why != "" {
		t.Fatalf("acknowledged: %q %v", why, err)
	}

	// 9. Pilot expiry: a field of the rule, reported once, out of force for evaluation.
	past := time.Now().Add(-time.Minute).UTC()
	_, err = a.DB.Exec(ctx, `update jit_rules set pilot_until = $2 where id = $1`, ruleID, past)
	must(err)
	if code, body := call(t, m.getRule, alice, "GET", map[string]string{"id": fmt.Sprint(ruleID)}, nil); code != 200 || body["pilot_until"] == nil ||
		strings.Contains(fmt.Sprint(body["body"]), "pilot_until") {
		t.Fatalf("rule record: %d pilot %v", code, body["pilot_until"])
	}
	must(m.expirePilots(ctx))
	must(m.expirePilots(ctx))
	must(a.DB.QueryRow(ctx, `select count(*) from jit_events where client_id = $1 and kind = 'rule.pilot_expired'`, clientID).Scan(&events))
	if events != 1 {
		t.Fatalf("rule.pilot_expired events: %d", events)
	}
	d, err := m.loadDevice(ctx, deviceID)
	must(err)
	cfg, err := m.loadConfig(ctx, d)
	must(err)
	b, _ = m.loadBroker(ctx, deviceID)
	res := evaluate(d, b, cfg, appReq(cleanEvidence(digestA, args)), time.Now())
	if res.RuleID == ruleID {
		t.Fatalf("expired pilot still decided: %+v", res)
	}
	// Publishing a later revision is the review that ends the pilot.
	code, body = call(t, m.updateRule, alice, "PUT", map[string]string{"id": fmt.Sprint(ruleID)}, Rule{Name: "native " + stamp + " reviewed",
		ScopeType: "device", ScopeID: deviceID, Kind: "app", Action: "support_approval", Match: RuleMatch{SHA256: []string{digestA}}})
	if code != 200 {
		t.Fatalf("update rule: %d %v", code, body)
	}
	_, rec := call(t, m.getRule, alice, "GET", map[string]string{"id": fmt.Sprint(ruleID)}, nil)
	if code, body = call(t, m.ruleStep("publish"), alice, "POST", map[string]string{"id": fmt.Sprint(ruleID)},
		map[string]any{"revision": rec["revision"], "content_hash": rec["content_hash"]}); code != 200 || body["pilot_until"] != nil {
		t.Fatalf("publish revision 2: %d pilot %v %v", code, body["pilot_until"], body["error"])
	}
	// L2: a published rule the server cannot read fails the configuration load instead of vanishing.
	_, err = a.DB.Exec(ctx, `update jit_rule_revisions set body = jsonb_set(body, '{routes}', '["teleport"]') where rule_id = $1 and state = 'published'`, ruleID)
	must(err)
	if _, err := m.loadConfig(ctx, d); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("published rule %d", ruleID)) {
		t.Fatalf("unreadable rule: %v", err)
	}
	// N2: a body of JSON null is unreadable too.
	var saved []byte
	must(a.DB.QueryRow(ctx, `select body from jit_rule_revisions where rule_id = $1 and state = 'published'`, ruleID).Scan(&saved))
	_, err = a.DB.Exec(ctx, `update jit_rule_revisions set body = 'null'::jsonb where rule_id = $1 and state = 'published'`, ruleID)
	must(err)
	if _, err := m.loadConfig(ctx, d); err == nil || !strings.Contains(err.Error(), "not an object") {
		t.Fatalf("null rule body: %v", err)
	}
	// N5: while the configuration does not load, the device gets its last bundle without automatic rules, the alert
	// opens, and the bundle stays marked for rebuilding. A second pass sends nothing new.
	type policyRow struct {
		digest    string
		statement []byte
		dirty     bool
		revision  int64
	}
	readPolicy := func() policyRow {
		var r policyRow
		must(a.DB.QueryRow(ctx, `select policy_digest, policy_statement, policy_dirty, policy_revision_sent from jit_brokers where device_id = $1`,
			deviceID).Scan(&r.digest, &r.statement, &r.dirty, &r.revision))
		return r
	}
	alerts := func(key string) (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return raisedN[key], resolvedN[key]
	}
	sent.take()
	must(m.syncPolicyErr(ctx, deviceID, true, false))
	fsRow := readPolicy()
	var fsPolicy wire.Policy
	must(json.Unmarshal(fsRow.statement, &fsPolicy))
	if raised, _ := alerts(failSafeAlertKey); !isFailSafe(fsRow.digest) || !fsRow.dirty || len(fsPolicy.AutoRules) != 0 || raised < 1 ||
		find(sent.take(), "policy") == nil {
		t.Fatalf("fail-safe bundle: digest %q dirty %v rules %d raised %d", fsRow.digest, fsRow.dirty, len(fsPolicy.AutoRules), raised)
	}
	must(m.syncPolicyErr(ctx, deviceID, false, false))
	if again := readPolicy(); again.digest != fsRow.digest || again.revision != fsRow.revision || !again.dirty {
		t.Fatalf("second fail-safe pass: %q rev %d dirty %v", again.digest, again.revision, again.dirty)
	}
	// A local approval the server cannot check while the configuration does not load is taken back.
	HandleUp(ctx, deviceID, clientID, br.envelope("request", map[string]any{"local_id": "N5-LA", "requester": map[string]any{
		"sid": "S-1-5-21-1-2-3-1104", "name": "pat", "logon_id": "0x0000000000A1B2C3", "session_id": 2}, "kind": "app",
		"route": "managed_launch", "manifest_version": 2, "evidence": evidenceFor(digestA, args),
		"manifest_digest": manifest("app", digestA, args, `C:\Users\pat`), "reason": "n5", "ticket": nil, "item_id": nil, "params": nil,
		"native": nil, "handoff_attempt": nil, "attempts": 1, "local_decision": map[string]any{"action": "auto_approve", "rule_id": fmt.Sprintf("r-%d", ruleID), "rule_revision": 2}}))
	if fs := sent.take(); !slices.ContainsFunc(fs, func(f map[string]any) bool {
		b, _ := f["body"].(map[string]any)
		return f["kind"] == "revoke" && b["scope"] == "request" && b["id"] == "N5-LA" && b["urgent"] == true
	}) {
		t.Fatalf("no revoke of a local approval while the configuration does not load: %v", kinds(fs))
	}
	_, err = a.DB.Exec(ctx, `update jit_rule_revisions set body = jsonb_set($2::jsonb, '{routes}', '[]') where rule_id = $1 and state = 'published'`,
		ruleID, string(saved))
	must(err)
	// Once it loads again, the full bundle follows on the next pass and the alert closes.
	must(m.syncPolicyErr(ctx, deviceID, false, false))
	if row := readPolicy(); isFailSafe(row.digest) || row.dirty || row.revision <= fsRow.revision {
		t.Fatalf("after the configuration loads: %q dirty %v rev %d", row.digest, row.dirty, row.revision)
	}
	if _, resolved := alerts(failSafeAlertKey); resolved < 1 {
		t.Fatal("the fail-safe alert was not resolved")
	}
	// conflict_result is not a setting any more.
	if code, body := callQ(t, m.putSettings, alice, "PUT", "", map[string]any{"client_id": clientID, "settings": map[string]any{"conflict_result": "deny"}}); code != 400 {
		t.Fatalf("conflict_result accepted: %d %v", code, body)
	}
}
