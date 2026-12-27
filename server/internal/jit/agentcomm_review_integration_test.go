//go:build integration

package jit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	kjconfig "kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/vault"
)

// reviewApp is testApp for the agent communication review's tests, which also run on kajigger_features.
func reviewApp(t *testing.T) *app.App {
	t.Helper()
	cfg, err := kjconfig.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.DatabaseURL, "/kajigger_cr_") && !strings.Contains(cfg.DatabaseURL, "/kajigger_features") {
		t.Skip("set KAJIGGER_DATABASE_URL to kajigger_features or a kajigger_cr_* copy database")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	// Not closed when the test ends: the package's module is a singleton that keeps the first app it was given, and
	// later tests in the run use it.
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

// TestDeviceDrivenEvents: what a device reports cannot poison the event trail's readers (B-22), file refused attempts
// under another device's request (B-23), or add lease rows without bound (B-24).
func TestDeviceDrivenEvents(t *testing.T) {
	a := reviewApp(t)
	ctx := context.Background()
	m := get(a)
	sent := &frames{}
	sent.acksPolicies(a)
	var alerts []string
	SetHooks(Hooks{Send: sent.send, Online: func(int64) bool { return true },
		PolicyJIT: func(context.Context, int64) (JITPolicy, error) { return JITPolicy{Enabled: true}, nil },
		Notify:    func(Notice) {},
		RaiseAlert: func(_ context.Context, al Alert) bool {
			alerts = append(alerts, al.Key)
			return true
		}})
	stamp := time.Now().Format("150405.000000")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var clientID, deviceID, otherDevice, otherRequest int64
	must(a.DB.QueryRow(ctx, `insert into clients(name) values($1) returning id`, "JIT review "+stamp).Scan(&clientID))
	t.Cleanup(func() {
		ctx := context.Background()
		SetHooks(Hooks{})
		for _, q := range []string{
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
	})
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'JR-A', 'approved') returning id`,
		clientID, "jr-a-"+stamp).Scan(&deviceID))
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'JR-B', 'approved') returning id`,
		clientID, "jr-b-"+stamp).Scan(&otherDevice))
	must(a.DB.QueryRow(ctx, `insert into jit_requests(client_id, device_id, local_id, kind, requester_sid, fingerprint, state, expires_at, route)
		values($1, $2, 'other-req', 'app', 'S-1-5-21-1-2-3-1104', 'fp-'||$3, 'awaiting_approval', now() + interval '1 hour', 'managed_launch') returning id`,
		clientID, otherDevice, stamp).Scan(&otherRequest))
	sent.device.Store(deviceID)
	br := newBroker()
	HandleUp(ctx, deviceID, clientID, br.register())
	sent.take()

	readable := func(where string, args ...any) {
		t.Helper()
		var n int
		if err := a.DB.QueryRow(ctx, `select count(*) from (select body::jsonb from jit_events where `+where+`) x`, args...).Scan(&n); err != nil {
			t.Fatalf("events are not readable as jsonb: %v", err)
		}
		if n == 0 {
			t.Fatalf("no event matched %s", where)
		}
	}

	// B-22: a NUL character and a lone surrogate in the device's data, and in data the server builds.
	br.seq++
	raw, _ := json.Marshal(map[string]any{"v": 1, "seq": br.seq, "kind": "event", "at": time.Now().UTC().Format(time.RFC3339), "boot_id": br.boot,
		"body": map[string]any{"category": "other", "severity": "info", "message": "poison", "data": map[string]any{"x": "PLACEHOLDER"}}})
	raw = []byte(strings.Replace(string(raw), "PLACEHOLDER", `a\u0000b\ud800`, 1))
	frame, _ := json.Marshal(map[string]any{"type": "jit_up", "payload": Sign(domainUp, raw, br.key)})
	HandleUp(ctx, deviceID, clientID, frame)
	m.event(ctx, deviceID, clientID, 0, "review.poison", systemActor, map[string]any{"x": "a\x00b", "raw": json.RawMessage(`"\ud800"`)})
	readable(`device_id = $1 and kind = 'broker.event' and body like '%poison%'`, deviceID)
	readable(`device_id = $1 and kind = 'review.poison'`, deviceID)
	if !jsonbSafe([]byte(`{"a":"\ud83d\ude00","b":"\\u0000"}`)) || jsonbSafe([]byte(`{"a":"\u0000"}`)) || jsonbSafe([]byte(`{"a":"\udc00"}`)) {
		t.Fatal("jsonbSafe")
	}

	// A number with an exponent takes nine bytes here and 131,072 digits in the database, which every page with the broker
	// would read. The gateway cannot see the ones in a signed statement.
	HandleUp(ctx, deviceID, clientID, br.envelope("state", map[string]any{"policy_revision": 1, "policy_status": "ok", "online": true,
		"clock": map[string]any{}, "supervisor": "running", "leases": json.RawMessage(`[1e131071,{"a":1e-16383,"b":12}]`)}))
	var leases string
	must(a.DB.QueryRow(ctx, `select left(last_state->>'leases', 200) from jit_brokers where device_id = $1`, deviceID).Scan(&leases))
	if leases != `[null, {"a": 0, "b": 12}]` {
		t.Errorf("leases with huge numbers: %s", leases)
	}

	// B-23: a refused attempt that names another device's request is not filed under it.
	HandleUp(ctx, deviceID, clientID, br.envelope("attempt", map[string]any{"attempt_id": newUUID(), "local_id": "att-" + strings.ReplaceAll(stamp, ".", ""),
		"request_id": otherRequest, "decision_id": 999999999, "slot_id": newUUID(), "route": "managed_launch", "manifest_version": 2,
		"manifest_digest": strings.Repeat("ab", 32), "requester": map[string]any{"sid": "S-1-5-21-1-2-3-1104", "name": "pat",
			"logon_id": "0x0000000000A1B2C3", "session_id": 2}, "state": "waiting", "created_at": time.Now().UTC().Format(time.RFC3339),
		"expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "intent_id": nil, "native": nil}))
	var onOther, refused int
	must(a.DB.QueryRow(ctx, `select count(*) filter (where request_id = $2), count(*) filter (where request_id is null
		and body::jsonb->'data'->>'claimed_request_id' = $2::text) from jit_events where device_id = $1 and kind = 'attempt.refused'`,
		deviceID, otherRequest).Scan(&onOther, &refused))
	if onOther != 0 || refused != 1 {
		t.Fatalf("refused attempt naming another device's request: filed under it %d, kept as a claim %d", onOther, refused)
	}

	// B-24: unaccounted leases stop being recorded past the daily bound, and a non-UUID grant id is clipped.
	for i := 0; i <= maxUnaccountedLeasesPerDay; i++ {
		HandleUp(ctx, deviceID, clientID, br.envelope("lease", leaseBodyV2(map[string]any{"grant_id": strings.Repeat("g", 5000),
			"started_at": strings.Repeat("9", 5000)})))
	}
	var rows int
	must(a.DB.QueryRow(ctx, `select count(*) from jit_leases where device_id = $1`, deviceID).Scan(&rows))
	if rows != maxUnaccountedLeasesPerDay {
		t.Fatalf("lease rows: %d, want %d", rows, maxUnaccountedLeasesPerDay)
	}
	var longest int
	must(a.DB.QueryRow(ctx, `select coalesce(max(length(body)), 0) from jit_events where device_id = $1 and kind = 'lease.unaccounted'`,
		deviceID).Scan(&longest))
	if longest > 2000 {
		t.Fatalf("a lease event stored %d bytes", longest)
	}
	found := false
	for _, k := range alerts {
		found = found || k == leaseCapAlertKey
	}
	if !found {
		t.Fatalf("no lease cap alert: %v", alerts)
	}

	// A2-17: launching in another technician's Technician Mode lease needs admin access security.
	var ownerID, tmID int64
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&ownerID))
	must(a.DB.QueryRow(ctx, `insert into jit_techmode_leases(lease_uid, client_id, device_id, technician_id, items, state, deadline, max_deadline)
		values($1, $2, $3, $4, '{c-1}', 'active', now() + interval '30 minutes', now() + interval '1 hour') returning id`,
		newUUID(), clientID, deviceID, ownerID).Scan(&tmID))
	other := &auth.User{ID: ownerID + 100000, Name: "Other Tech", Role: "technician", AllClients: true, SecondFactor: "totp",
		Perms: map[string]bool{"jit.view": true, "jit.technician": true, "jit.approve": true, "jit.policy": true}}
	if st, res := call(t, m.techmodeLaunch, other, "POST", map[string]string{"lease_id": fmt.Sprint(tmID)}, map[string]any{"item_id": "c-1"}); st != 403 {
		t.Fatalf("launch in another technician's Technician Mode: %d %v", st, res)
	}

	// A2-18: a linked ticket's number and subject need tickets.view, and linking one needs tickets.edit.
	var ticketID int64
	must(a.DB.QueryRow(ctx, `insert into tickets(client_id, subject, status, priority, source) values($1, 'Secret subject', 'new', 'medium', 'api')
		returning id`, clientID).Scan(&ticketID))
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from tickets where id = $1`, ticketID) })
	must2(a.DB.Exec(ctx, `update jit_requests set ticket_id = $2 where id = $1`, otherRequest, ticketID))
	st, res := call(t, m.getRequest, other, "GET", map[string]string{"id": fmt.Sprint(otherRequest)}, nil)
	if st != 200 || res["ticket_number"] != nil || res["ticket_subject"] != nil {
		t.Fatalf("request detail without tickets.view: %d ticket %v %v", st, res["ticket_number"], res["ticket_subject"])
	}
	var version int
	must(a.DB.QueryRow(ctx, `select version from jit_requests where id = $1`, otherRequest).Scan(&version))
	if st, res := call(t, m.decideRequest, other, "POST", map[string]string{"id": fmt.Sprint(otherRequest)},
		map[string]any{"version": version, "action": "needs_info", "user_note": "x", "ticket_id": ticketID}); st != 403 {
		t.Fatalf("linking a ticket without tickets.edit: %d %v", st, res)
	}

	// A2-19: a technician limited to some clients cannot simulate a rule for every client.
	limited := *other
	limited.AllClients, limited.ClientIDs = false, []int64{clientID}
	if st, res := call(t, m.simulateRule, &limited, "POST", nil, map[string]any{"rule": map[string]any{"name": "x", "scope_type": "global",
		"kind": "app", "action": "deny", "match": map[string]any{"sha256": []string{strings.Repeat("ab", 32)}}}}); st != 403 {
		t.Fatalf("simulating a rule for every client as a limited technician: %d %v", st, res)
	}

	// A2-30: a renewal the issuer refuses is audited as refused, never as done.
	var leaseRow int64
	must(a.DB.QueryRow(ctx, `insert into jit_leases(lease_uid, client_id, device_id, kind, state, route, started_at, deadline)
		values($1, $2, $3, 'app', 'active', 'managed_launch', now(), now() + interval '30 minutes') returning id`,
		newUUID(), clientID, deviceID).Scan(&leaseRow))
	renewer := *other
	renewer.ID = ownerID
	if st, res := call(t, m.renewLease, &renewer, "POST", map[string]string{"id": fmt.Sprint(leaseRow)}, map[string]any{"minutes": 5}); st != 409 {
		t.Fatalf("renewing a lease the issuer refuses: %d %v", st, res)
	}
	var done, refusedAudit int
	must(a.DB.QueryRow(ctx, `select count(*) filter (where action = 'jit.renew'), count(*) filter (where action = 'jit.renew_refused')
		from audit_log where entity_type = 'jit_lease' and entity_id = $1::text`, fmt.Sprint(leaseRow)).Scan(&done, &refusedAudit))
	if done != 0 || refusedAudit != 1 {
		t.Fatalf("renewal audit: done %d, refused %d", done, refusedAudit)
	}

	// A2-34: an API key cannot lift a stop, accept a changed key, create an exception, change guardrails or settings,
	// or approve or publish a rule.
	apiUser := &auth.User{ID: ownerID, Name: "API key", Role: "admin", AllClients: true, ViaAPIKey: true, Perms: map[string]bool{auth.Admin: true}}
	for name, c := range map[string]func() (int, map[string]any){
		"resume": func() (int, map[string]any) {
			return call(t, m.emergency, apiUser, "POST", nil, map[string]any{"action": "resume", "device_id": deviceID})
		},
		"resume_technician": func() (int, map[string]any) {
			return call(t, m.emergency, apiUser, "POST", nil, map[string]any{"action": "resume_technician", "technician_id": ownerID})
		},
		"approve-key": func() (int, map[string]any) {
			return call(t, m.approveKey, apiUser, "POST", map[string]string{"id": fmt.Sprint(deviceID)}, map[string]any{"key_id": "x"})
		},
		"exception": func() (int, map[string]any) {
			return call(t, m.createException, apiUser, "POST", nil, map[string]any{"scope_type": "device", "scope_id": deviceID,
				"restriction": "require_scan", "sha256": []string{strings.Repeat("cd", 32)}, "justification": "x",
				"expires_at": time.Now().Add(time.Hour)})
		},
		"guardrails": func() (int, map[string]any) {
			return call(t, m.putGuardrails, apiUser, "PUT", nil, map[string]any{"scope_type": "global", "guardrails": map[string]any{}})
		},
		"settings": func() (int, map[string]any) {
			return call(t, m.putSettings, apiUser, "PUT", nil, map[string]any{"client_id": clientID, "settings": map[string]any{}})
		},
		"publish": func() (int, map[string]any) {
			return call(t, m.ruleStep("publish"), apiUser, "POST", map[string]string{"id": "1"}, map[string]any{"revision": 1, "content_hash": "x"})
		},
	} {
		if st, res := c(); st != 403 || !strings.Contains(fmt.Sprint(res["error"]), "API keys") {
			t.Fatalf("%s with an API key: %d %v", name, st, res)
		}
	}

	// A2-35: the same automatic rule on a third device of the client needs a second person.
	var thirdDevice int64
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, $2, '', 'JR-C', 'approved') returning id`,
		clientID, "jr-c-"+stamp).Scan(&thirdDevice))
	author := &auth.User{ID: ownerID, Name: "Author", Role: "admin", AllClients: true, SecondFactor: "totp", Perms: map[string]bool{auth.Admin: true}}
	sum := strings.Repeat("7", 64)
	for i, dev := range []int64{deviceID, otherDevice, thirdDevice} {
		code, rule := call(t, m.createRule, author, "POST", nil, map[string]any{"name": fmt.Sprintf("Tool on device %d", i), "scope_type": "device",
			"scope_id": dev, "kind": "app", "action": "auto_approve", "match": map[string]any{"sha256": []string{sum}, "arguments_exact": ""},
			"max_seconds": 600})
		if code != 200 {
			t.Fatalf("create device rule %d: %d %v", i, code, rule)
		}
		code, out := call(t, m.ruleStep("publish"), author, "POST", map[string]string{"id": fmt.Sprint(int64(rule["id"].(float64)))},
			map[string]any{"revision": rule["revision"], "content_hash": rule["content_hash"]})
		if want := map[bool]int{true: 403, false: 200}[i == 2]; code != want {
			t.Fatalf("publish the same automatic rule on device %d: %d %v", i+1, code, out)
		}
	}
}

func must2(_ any, err error) {
	if err != nil {
		panic(err)
	}
}
