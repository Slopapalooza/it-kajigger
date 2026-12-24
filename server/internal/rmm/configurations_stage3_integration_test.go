//go:build integration

package rmm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// TestConfigurationsStage3 drives the server side of the stage 3 types: client_code from the client's abbreviation,
// secrets for domain_join and L2TP VPN parts, enterprise Wi-Fi without a secret and only for agents with
// config.wifi_enterprise, certificate details, the cross-device lockout once a domain refuses the join password
// (also when a rename reports it), and the local administrator password escrow, settle, list, reveal, rotate, and
// delete flow.
func TestConfigurationsStage3(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	certs := makeTestCerts(t)

	var userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	var clientA, clientB int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name, abbreviation) values('Stage3 A '||$1, 'acme co_') returning id`, stamp).Scan(&clientA))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Stage3 B '||$1) returning id`, stamp).Scan(&clientB))
	newDevice := func(client int64, name string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
			values($1, 's3-'||$2||$3, 'x', $3, 'approved', true, '0.1.44', 'windows') returning id`, client, stamp, name).Scan(&id))
		return id
	}
	devA, devB, devC := newDevice(clientA, "S3-A-"+stamp), newDevice(clientA, "S3-B-"+stamp), newDevice(clientB, "S3-C-"+stamp)
	all := []string{"configurations", "config.domain_join", "config.device_name", "config.admin_password", "config.vpn", "config.wifi",
		"config.certificates", "config.wifi_enterprise"}
	newConn := func(dev, client int64, caps []string) *agentConn {
		c := &agentConn{deviceID: dev, clientID: client, approved: true, version: "0.1.44", caps: map[string]bool{},
			send: make(chan []byte, 256), done: make(chan struct{})}
		for _, k := range caps {
			c.caps[k] = true
		}
		m.hub.add(c)
		return c
	}
	connA := newConn(devA, clientA, all)
	connB := newConn(devB, clientA, all[:len(all)-1]) // no config.wifi_enterprise
	frames := func(c *agentConn) []map[string]any {
		var out []map[string]any
		for {
			select {
			case b := <-c.send:
				var f map[string]any
				_ = json.Unmarshal(b, &f)
				out = append(out, f)
			default:
				return out
			}
		}
	}
	frameOf := func(c *agentConn, typ string) map[string]any {
		t.Helper()
		for _, f := range frames(c) {
			if f["type"] == typ {
				return f
			}
		}
		t.Fatalf("no %s frame", typ)
		return nil
	}

	var policyID int64
	t.Cleanup(func() {
		ctx := context.Background()
		for _, d := range []int64{devA, devB, devC} {
			_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, d)
			_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, d)
		}
		_, _ = a.DB.Exec(ctx, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where summary like '%'||$1||'%' or client_id = any($2)`, stamp, []int64{clientA, clientB})
		_, _ = a.DB.Exec(ctx, `delete from admin_passwords where client_id = any($1) or device_id = any($2)`, []int64{clientA, clientB},
			[]int64{devA, devB, devC})
		_, _ = a.DB.Exec(ctx, `delete from configurations where name like '%'||$1`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from device_folders where client_id = any($1)`, []int64{clientA, clientB})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{clientA, clientB})
	})

	admin := &auth.User{ID: userID, Name: "Stage3 test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), admin)))
		})
	})
	r.Route("/configurations", m.mountConfigurations)
	m.mountAdminPasswords(r)
	r.Delete("/devices/{id}/admin-passwords/{pid}", httpx.H(m.deleteAdminPassword))
	r.Delete("/admin-passwords/{pid}", httpx.H(m.deleteAdminPassword))
	r.Patch("/devices/{id}", httpx.H(m.updateDevice))
	var lastBody string
	call := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rd io.Reader = strings.NewReader("")
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, rd)
		if body == nil {
			req.ContentLength = 0
		}
		r.ServeHTTP(rec, req)
		lastBody = rec.Body.String()
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}
	partsOf := func(res map[string]any) []map[string]any {
		var out []map[string]any
		for _, p := range res["parts"].([]any) {
			out = append(out, p.(map[string]any))
		}
		return out
	}
	idOf := func(v any) int64 { return int64(v.(float64)) }

	// ---- A bundle with a domain join, a device name, and a managed administrator.
	join := map[string]any{"type": "domain_join", "settings": map[string]any{"domain": "corp.example", "username": `CORP\svc-join`,
		"restart": map[string]any{"mode": "when_idle"}}}
	name := map[string]any{"type": "device_name", "settings": map[string]any{"pattern": "{client}-{serial:6}"}}
	adminPw := map[string]any{"type": "admin_password", "settings": map[string]any{"account": "named", "name": "itkj-admin"}}
	code, res := call("POST", "/configurations", map[string]any{"name": "Join " + stamp, "all_clients": true, "parts": []any{join, name, adminPw}})
	if code != 400 || !strings.Contains(lastBody, "parts[0].secrets.password") {
		t.Fatalf("join without a password: %d %s", code, lastBody)
	}
	join["secrets"] = map[string]any{"password": "Join-pass-1"}
	code, res = call("POST", "/configurations", map[string]any{"name": "Join " + stamp, "all_clients": true, "parts": []any{join, name, adminPw}})
	if code != 201 {
		t.Fatalf("create Join: %d %s", code, lastBody)
	}
	joinID := idOf(res["id"])
	joinPart, namePart, adminPart := idOf(partsOf(res)[0]["id"]), idOf(partsOf(res)[1]["id"]), idOf(partsOf(res)[2]["id"])
	if strings.Contains(lastBody, "Join-pass-1") || partsOf(res)[0]["credentials_refused"] != nil ||
		fmt.Sprint(partsOf(res)[0]["secrets_needed"]) != "[password]" {
		t.Fatalf("Join row: %s", lastBody)
	}

	// ---- A bundle with a root certificate, an enterprise network that trusts it, and an L2TP VPN.
	netCfg := map[string]any{"name": "Net " + stamp, "all_clients": true, "parts": []any{
		map[string]any{"type": "certificates", "settings": map[string]any{"certificates": []any{
			map[string]any{"store": "root", "name": "Acme Root", "data": certs.rootPEM}}}},
		map[string]any{"type": "wifi", "settings": map[string]any{"ssid": "Corp " + stamp, "security": "wpa2_enterprise", "eap": map[string]any{
			"method": "peap_mschapv2", "server_names": []string{"nps01.corp.example"}, "trusted_root_thumbprints": []string{certs.rootThumb}}}},
		map[string]any{"type": "vpn", "settings": map[string]any{"name": "Branch " + stamp, "server": "vpn.corp.example", "tunnel": "l2tp"},
			"secrets": map[string]any{"psk": "pre-shared-1"}},
	}}
	code, res = call("POST", "/configurations", netCfg)
	if code != 201 {
		t.Fatalf("create Net: %d %s", code, lastBody)
	}
	certPart, wifiPart, vpnPart := idOf(partsOf(res)[0]["id"]), idOf(partsOf(res)[1]["id"]), idOf(partsOf(res)[2]["id"])
	netID := idOf(res["id"])
	details := partsOf(res)[0]["details"].(map[string]any)["certificates"].([]any)[0].(map[string]any)
	if details["thumbprint"] != certs.rootThumb || details["self_signed"] != true || !strings.Contains(details["subject"].(string), "Acme Root CA 2026") {
		t.Fatalf("certificate details: %v", details)
	}
	if fmt.Sprint(partsOf(res)[1]["secrets_needed"]) != "[]" || partsOf(res)[1]["has_secrets"].(map[string]any)["password"] != false {
		t.Fatalf("enterprise network secrets: %s", lastBody)
	}

	cfgJSON, _ := json.Marshal(map[string]any{"configurations": []map[string]any{{"id": "j", "configuration_id": joinID}, {"id": "n", "configuration_id": netID}}})
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config, device_class) values('Stage3 policy '||$1, $2::text::jsonb, 'all') returning id`,
		stamp, string(cfgJSON)).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position)
		select f.id, $1, -1 from device_folders f where f.client_id = any($2) and f.kind = 'client'`, policyID, []int64{clientA, clientB})
	m.policies.clear()

	items := func(dev int64) map[int64]map[string]any {
		t.Helper()
		ep, err := m.resolvePolicy(ctx, dev)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(ep.AgentCfg["configurations"])
		var sec struct {
			Items []map[string]any `json:"items"`
		}
		mustDo(t, json.Unmarshal(raw, &sec))
		out := map[int64]map[string]any{}
		for _, it := range sec.Items {
			out[idOf(it["id"])] = it
		}
		return out
	}
	ia := items(devA)
	if s := ia[namePart]["settings"].(map[string]any); s["client_code"] != "ACMECO" {
		t.Fatalf("client_code: %v", s)
	}
	if ia[joinPart]["secret_version"] != float64(1) || ia[vpnPart]["secret_version"] != float64(1) {
		t.Fatalf("secret versions: %v %v", ia[joinPart], ia[vpnPart])
	}
	if _, has := ia[wifiPart]["secret_version"]; has || ia[wifiPart] == nil || ia[certPart] == nil {
		t.Fatalf("enterprise item: %v", ia[wifiPart])
	}
	if _, has := ia[namePart]["secret_version"]; has {
		t.Fatalf("device_name has no secret: %v", ia[namePart])
	}
	if _, ok := items(devC)[namePart]["settings"].(map[string]any)["client_code"]; ok {
		t.Fatal("a client without an abbreviation gets no client_code")
	}
	if ib := items(devB); ib[wifiPart] != nil || ib[vpnPart] == nil {
		t.Fatalf("device B lacks config.wifi_enterprise: %v", ib[wifiPart])
	}

	// ---- Secrets: the join password and the pre-shared key.
	ask := func(c *agentConn, part int64, version int) map[string]any {
		t.Helper()
		frames(c)
		raw, _ := json.Marshal(map[string]any{"type": "config_secret_request", "id": "r", "item_id": part, "secret_version": version})
		mustDo(t, m.onConfigSecretRequest(ctx, c, raw))
		return frameOf(c, "config_secret")
	}
	if f := ask(connA, joinPart, 1); f["values"].(map[string]any)["password"] != "Join-pass-1" {
		t.Fatalf("join password: %v", f)
	}
	if f := ask(connA, vpnPart, 1); f["values"].(map[string]any)["psk"] != "pre-shared-1" {
		t.Fatalf("psk: %v", f)
	}
	if f := ask(connA, wifiPart, 0); f["error"] != "this part has no secrets" {
		t.Fatalf("enterprise network: %v", f)
	}
	if f := ask(connB, joinPart, 1); f["values"] == nil {
		t.Fatalf("device B join password: %v", f)
	}

	// ---- The domain refuses the join account on device A: no device gets the password again until it changes.
	report := func(c *agentConn, items ...map[string]any) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"items": items})
		mustDo(t, m.ingestConfigurations(ctx, c, data))
	}
	refusedKey := func(detail string, version int) []any {
		k := map[string]any{"key": "domain:join", "state": "failed", "detail": detail, "reason": "credentials_refused"}
		if version > 0 {
			k["secret_version"] = version
		}
		return []any{k}
	}
	// A refusal that names no secret_version is ignored: it can't say which password the domain refused.
	report(connA, map[string]any{"id": joinPart, "configuration_id": joinID, "revision": 1, "type": "domain_join", "state": "failed",
		"keys": refusedKey("no version", 0)})
	if f := ask(connB, joinPart, 1); f["values"] == nil {
		t.Fatalf("a refusal without a version locked the password: %v", f)
	}
	report(connA, map[string]any{"id": joinPart, "configuration_id": joinID, "revision": 1, "type": "domain_join", "state": "failed",
		"detail": "the domain refused the sign-in (1326)", "keys": refusedKey("logon failure (1326)", 1)})
	if f := ask(connB, joinPart, 1); f["error"] != cfgCredentialsRefused {
		t.Fatalf("after the refusal: %v", f)
	}
	code, res = call("GET", fmt.Sprintf("/configurations/%d", joinID), nil)
	cr, _ := partsOf(res)[0]["credentials_refused"].(map[string]any)
	if code != 200 || cr == nil || cr["detail"] != "logon failure (1326)" || cr["secret_version"] != float64(1) ||
		cr["device"].(map[string]any)["name"] != "S3-A-"+stamp {
		t.Fatalf("refusal on the configuration: %d %s", code, lastBody)
	}
	// A new password ends it.
	join["id"], join["secrets"] = joinPart, map[string]any{"password": "Join-pass-2"}
	name["id"], adminPw["id"] = namePart, adminPart
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", joinID), map[string]any{"parts": []any{join, name, adminPw}})
	if code != 200 || partsOf(res)[0]["credentials_refused"] != nil || partsOf(res)[0]["secret_version"] != float64(2) {
		t.Fatalf("new password: %d %s", code, lastBody)
	}
	m.policies.clear()
	if f := ask(connB, joinPart, 2); f["values"].(map[string]any)["password"] != "Join-pass-2" {
		t.Fatalf("new password reaches devices: %v", f)
	}
	// A late report from device A, which tried version 1, never locks out version 2.
	report(connA, map[string]any{"id": joinPart, "revision": 2, "type": "domain_join", "state": "failed", "keys": refusedKey("late", 1)})
	if f := ask(connB, joinPart, 2); f["values"] == nil {
		t.Fatalf("late report locked out the new password: %v", f)
	}
	// A rename on a joined device uses the bundle's join part; its refusal locks the join password too.
	report(connB, map[string]any{"id": namePart, "revision": 2, "type": "device_name", "state": "failed",
		"keys": []any{map[string]any{"key": "device:name", "state": "failed", "detail": "account locked out (1909)", "reason": "credentials_refused",
			"secret_version": 2}}})
	if f := ask(connA, joinPart, 2); f["error"] != cfgCredentialsRefused {
		t.Fatalf("after the rename's refusal: %v", f)
	}
	var refusedBy int64
	mustDo(t, a.DB.QueryRow(ctx, `select refused_device_id from configuration_parts where id = $1`, joinPart).Scan(&refusedBy))
	if refusedBy != devB {
		t.Fatalf("refused by %d, want device B", refusedBy)
	}
	// Fixing the cause ends the refusal: entering the same password again (the account was unlocked), or changing the
	// join account without a new password. Each gives a new secret_version, so devices try again.
	clearedAt := func(version int) {
		t.Helper()
		if code != 200 || partsOf(res)[0]["credentials_refused"] != nil || partsOf(res)[0]["secret_version"] != float64(version) {
			t.Fatalf("refusal not cleared at version %d: %d %s", version, code, lastBody)
		}
		m.policies.clear()
		if f := ask(connA, joinPart, version); f["values"] == nil {
			t.Fatalf("version %d still refused: %v", version, f)
		}
	}
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", joinID), map[string]any{"parts": []any{join, name, adminPw}})
	clearedAt(3)
	report(connA, map[string]any{"id": joinPart, "revision": 3, "type": "domain_join", "state": "failed", "keys": refusedKey("again", 3)})
	if f := ask(connB, joinPart, 3); f["error"] != cfgCredentialsRefused {
		t.Fatalf("refusal of version 3: %v", f)
	}
	joinSettings := join["settings"].(map[string]any)
	joinSettings["username"] = `CORP\svc-join2`
	delete(join, "secrets")
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", joinID), map[string]any{"parts": []any{join, name, adminPw}})
	clearedAt(4)
	// An unchanged join part keeps its version.
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", joinID), map[string]any{"description": "unchanged join part",
		"parts": []any{join, name, adminPw}})
	if code != 200 || partsOf(res)[0]["secret_version"] != float64(4) {
		t.Fatalf("unchanged join part: %d %s", code, lastBody)
	}

	// ---- A restart a configuration scheduled (reboot_initiated with source configuration, 16.18).
	report(connB, map[string]any{"id": joinPart, "revision": 2, "type": "domain_join", "state": "waiting_restart"},
		map[string]any{"id": namePart, "revision": 2, "type": "device_name", "state": "waiting_restart"})
	ev, _ := json.Marshal(map[string]any{"type": "event", "kind": "reboot_initiated", "severity": "info", "message": "Restarting for parts 1 and 2",
		"data": map[string]any{"delay_seconds": 900, "reason": "configuration", "source": "configuration", "item_ids": []int64{joinPart, namePart, 999999999}}})
	mustDo(t, m.onEvent(ctx, connB, ev))
	var restartMsg, restartData string
	mustDo(t, a.DB.QueryRow(ctx, `select message, data::text from activities where device_id = $1 and kind = 'configuration.restart_scheduled'
		order by id desc limit 1`, devB).Scan(&restartMsg, &restartData))
	if restartMsg != "Restart scheduled by a configuration in 15 minutes: Join "+stamp+": Domain join, Join "+stamp+": Device name" ||
		!strings.Contains(restartData, `"delay_seconds": 900`) || !strings.Contains(restartData, fmt.Sprintf(`"item_ids": [%d, %d, 999999999]`, joinPart, namePart)) {
		t.Fatalf("restart activity: %q %s", restartMsg, restartData)
	}

	// ---- A test of outbound block rules (16.27) shows in the device's activity, with its data.
	ev, _ = json.Marshal(map[string]any{"type": "event", "kind": "configuration", "severity": "warning", "message": "Rules were turned off for 61 seconds",
		"data": map[string]any{"action": "firewall_test", "result": "removed", "started_at": "2026-12-22T15:04:05Z", "seconds": 61,
			"parts": []any{map[string]any{"item_id": joinPart, "configuration_id": joinID, "name": "Rules", "rules": 1, "state": "removed"}}}})
	mustDo(t, m.onEvent(ctx, connB, ev))
	var testMsg, testData string
	mustDo(t, a.DB.QueryRow(ctx, `select message, data::text from activities where device_id = $1 and kind = 'configuration.firewall_test'
		order by id desc limit 1`, devB).Scan(&testMsg, &testData))
	if testMsg != "Rules were turned off for 61 seconds" || !strings.Contains(testData, `"started_at": "2026-12-22T15:04:05Z"`) || !strings.Contains(testData, `"seconds": 61`) {
		t.Fatalf("firewall test activity: %q %s", testMsg, testData)
	}

	// ---- Local administrator password escrow.
	escrow := func(c *agentConn, rid, pw string, account map[string]any) map[string]any {
		t.Helper()
		frames(c)
		raw, _ := json.Marshal(map[string]any{"type": "admin_password_escrow", "item_id": adminPart, "rotation_id": rid, "account": account, "password": pw})
		mustDo(t, m.onAdminPasswordEscrow(ctx, c, raw))
		return frameOf(c, "admin_password_escrow_ack")
	}
	settle := func(c *agentConn, rid, result string) {
		t.Helper()
		frames(c)
		raw, _ := json.Marshal(map[string]any{"type": "admin_password_set", "item_id": adminPart, "rotation_id": rid, "result": result, "error": nil})
		mustDo(t, m.onAdminPasswordSet(ctx, c, raw))
		if f := frameOf(c, "admin_password_set_ack"); f["rotation_id"] != rid {
			t.Fatalf("set ack: %v", f)
		}
	}
	acct := map[string]any{"sid": "S-1-5-21-111-222-333-1004", "name": "itkj-admin", "builtin": false}
	const r1, r2, r3, r4 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	const p1, p2, p3 = "Abcdefgh23456789!#%A", "Abcdefgh23456789!#%B", "Abcdefgh23456789!#%C"
	if f := escrow(connA, r1, "short", acct); f["stored"] != false {
		t.Fatalf("bad password: %v", f)
	}
	if f := escrow(connA, r1, p1, map[string]any{"sid": "S-1-5-21-111-222-333-1004", "name": "other", "builtin": false}); f["stored"] != false ||
		f["error"] != "the account does not match the part" {
		t.Fatalf("other account: %v", f)
	}
	if f := escrow(connA, r1, p1, map[string]any{"sid": "S-1-5-21-111-222-333-500", "name": "itkj-admin", "builtin": true}); f["stored"] != false {
		t.Fatalf("built-in for a named part: %v", f)
	}
	if f := escrow(connA, r1, p1, map[string]any{"sid": "", "name": "Administrator", "builtin": true}); f["stored"] != false {
		t.Fatalf("built-in without a SID: %v", f)
	}
	// The account does not exist yet: the agent makes it with the password that is stored here first.
	if f := escrow(connA, r1, p1, map[string]any{"sid": "", "name": "itkj-admin", "builtin": false}); f["stored"] != true || f["error"] != nil || f["rotation_id"] != r1 {
		t.Fatalf("escrow: %v", f)
	}
	if f := escrow(connA, r1, p1, acct); f["stored"] != true {
		t.Fatalf("repeat: %v", f)
	}
	if f := escrow(connA, r1, p2, acct); f["stored"] != false {
		t.Fatalf("repeat with another password: %v", f)
	}
	states := func() string {
		t.Helper()
		rows, err := a.DB.Query(ctx, `select rotation_id::text, state from admin_passwords where device_id = $1 order by escrowed_at, id`, devA)
		mustDo(t, err)
		defer rows.Close()
		var out []string
		for rows.Next() {
			var rid, st string
			mustDo(t, rows.Scan(&rid, &st))
			out = append(out, rid[:1]+"="+st)
		}
		return strings.Join(out, " ")
	}
	if got := states(); got != "1=pending" {
		t.Fatalf("after escrow: %s", got)
	}
	settle(connA, r1, "set")
	if got := states(); got != "1=current" {
		t.Fatalf("after set: %s", got)
	}
	storedSID := func(rid string) (sid string) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select account_sid from admin_passwords where device_id = $1 and rotation_id = $2::text::uuid`, devA, rid).Scan(&sid))
		return sid
	}
	// The next report names the account that was made.
	named := func(sid string) {
		t.Helper()
		report(connA, map[string]any{"id": adminPart, "revision": 2, "type": "admin_password", "state": "applied",
			"rotation": map[string]any{"account": `S3-A\itkj-admin`, "sid": sid, "rotated_at": time.Now().UTC().Format(time.RFC3339), "due_at": nil}})
	}
	if named("S-1-5-18"); storedSID(r1) != "" {
		t.Fatalf("not a local account: %q", storedSID(r1))
	}
	if named("S-1-5-21-111-222-333-1004"); storedSID(r1) != "S-1-5-21-111-222-333-1004" {
		t.Fatalf("the new account's SID: %q", storedSID(r1))
	}
	escrow(connA, r2, p2, acct)
	settle(connA, r2, "unknown")
	if got := states(); got != "1=current 2=unknown" {
		t.Fatalf("after unknown: %s", got)
	}
	escrow(connA, r3, p3, acct)
	settle(connA, r3, "set")
	settle(connA, r3, "not_set") // a repeat of a settled rotation changes nothing
	if got := states(); got != "1=replaced 2=replaced 3=current" {
		t.Fatalf("after the next set: %s", got)
	}
	escrow(connA, r4, p1, acct)
	settle(connA, r4, "not_set")
	if got := states(); got != "1=replaced 2=replaced 3=current" {
		t.Fatalf("after not_set: %s", got)
	}
	var leaked int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and (message like '%Abcdefgh%' or data::text like '%Abcdefgh%')`,
		devA).Scan(&leaked))
	if leaked != 0 {
		t.Fatal("a password reached the activity feed")
	}

	// The report's rotation, and the device summary.
	report(connA, map[string]any{"id": adminPart, "revision": 2, "type": "admin_password", "state": "applied",
		"rotation": map[string]any{"account": `S3-A\itkj-admin`, "sid": "S-1-5-21-111-222-333-1004", "rotated_at": "2026-12-20T10:00:00Z",
			"due_at": "2027-01-19T10:00:00Z"}})
	ep, _ := m.resolvePolicy(ctx, devA)
	sum := m.adminPasswordSummary(ctx, devA, ep)
	if sum["managed"] != true || sum["has_password"] != true || sum["account"] != "itkj-admin" || sum["last_rotated_at"] == nil ||
		sum["due_at"] != "2027-01-19T10:00:00Z" || sum["unconfirmed"] != false {
		t.Fatalf("summary: %v", sum)
	}
	if s := m.adminPasswordSummary(ctx, devC, nil); s["managed"] != false || s["has_password"] != false {
		t.Fatalf("device C summary: %v", s)
	}

	// ---- The API: list (never the passwords), reveal (audited), rotate, delete.
	code, res = call("GET", fmt.Sprintf("/devices/%d/admin-passwords", devA), nil)
	if code != 200 || res["total"] != float64(3) || strings.Contains(lastBody, "Abcdefgh") || strings.Contains(lastBody, "password_enc") {
		t.Fatalf("list: %d %s", code, lastBody)
	}
	list := res["items"].([]any)
	current := list[0].(map[string]any)
	replaced := list[1].(map[string]any)
	if current["state"] != "current" || current["rotated"] != true || current["delete_after"] != nil || replaced["delete_after"] == nil {
		t.Fatalf("list rows: %s", lastBody)
	}
	if p := res["parts"].([]any); len(p) != 1 || p[0].(map[string]any)["rotation"].(map[string]any)["due_at"] != "2027-01-19T10:00:00Z" {
		t.Fatalf("list parts: %s", lastBody)
	}
	code, res = call("POST", fmt.Sprintf("/devices/%d/admin-passwords/%d/reveal", devA, idOf(current["id"])), nil)
	if code != 200 || res["password"] != p3 || res["account_name"] != "itkj-admin" {
		t.Fatalf("reveal: %d %s", code, lastBody)
	}
	code, _ = call("POST", fmt.Sprintf("/devices/%d/admin-passwords/%d/reveal", devB, idOf(current["id"])), nil)
	if code != 404 {
		t.Fatalf("reveal through another device: %d", code)
	}
	var audited int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'admin_password' and action = 'view_secret' and entity_id = $1::text`,
		fmt.Sprint(idOf(current["id"]))).Scan(&audited))
	if audited != 1 {
		t.Fatalf("reveal audited %d times", audited)
	}
	frames(connA)
	code, res = call("POST", fmt.Sprintf("/devices/%d/admin-passwords/rotate", devA), nil)
	if code != 200 || len(res["requested"].([]any)) != 1 {
		t.Fatalf("rotate: %d %s", code, lastBody)
	}
	if f := frameOf(connA, "admin_password_rotate"); idOf(f["item_id"]) != adminPart || f["id"] == "" {
		t.Fatalf("rotate frame: %v", f)
	}
	if code, _ = call("POST", fmt.Sprintf("/devices/%d/admin-passwords/rotate", devA), nil); code != 409 {
		t.Fatalf("second rotate within 5 minutes: %d", code)
	}
	if code, _ = call("POST", fmt.Sprintf("/devices/%d/admin-passwords/rotate", devC), nil); code != 409 || !strings.Contains(lastBody, "offline") {
		t.Fatalf("offline device: %d %s", code, lastBody)
	}
	if code, _ = call("DELETE", fmt.Sprintf("/devices/%d/admin-passwords/%d", devA, idOf(replaced["id"])), nil); code != 200 {
		t.Fatalf("delete replaced: %d %s", code, lastBody)
	}
	if code, _ = call("DELETE", fmt.Sprintf("/devices/%d/admin-passwords/%d", devA, idOf(current["id"])), nil); code != 409 {
		t.Fatalf("delete current: %d %s", code, lastBody)
	}
	// Once the part is removed the server keeps the last password ("no longer rotated") until a technician deletes it.
	code, _ = call("PATCH", fmt.Sprintf("/configurations/%d", joinID), map[string]any{"parts": []any{map[string]any{"id": joinPart}, map[string]any{"id": namePart}}})
	if code != 200 {
		t.Fatalf("remove the part: %d %s", code, lastBody)
	}
	m.policies.clear()
	code, res = call("GET", fmt.Sprintf("/devices/%d/admin-passwords", devA), nil)
	if code != 200 || res["items"].([]any)[0].(map[string]any)["rotated"] != false {
		t.Fatalf("no longer rotated: %s", lastBody)
	}
	if code, _ = call("DELETE", fmt.Sprintf("/devices/%d/admin-passwords/%d", devA, idOf(current["id"])), nil); code != 200 {
		t.Fatalf("delete once no longer rotated: %d %s", code, lastBody)
	}
	// set is answered after the part is gone, so a rotation in flight settles.
	frames(connA)
	raw, _ := json.Marshal(map[string]any{"type": "admin_password_set", "item_id": adminPart, "rotation_id": r4, "result": "set"})
	mustDo(t, m.onAdminPasswordSet(ctx, connA, raw))
	frameOf(connA, "admin_password_set_ack")
	// An escrow for a part that no longer applies is refused.
	if f := escrow(connA, "55555555-5555-4555-8555-555555555555", p1, acct); f["stored"] != false || f["error"] != "not assigned to this device" {
		t.Fatalf("escrow after removal: %v", f)
	}

	// ---- A device moved to another client takes its passwords along: the old client's technicians no longer find or
	// reveal them.
	var moved int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from admin_passwords where device_id = $1 order by id limit 1`, devA).Scan(&moved))
	limited := &auth.User{ID: userID, Name: "Stage3 limited", Perms: map[string]bool{"devices.view": true, "credentials.reveal": true},
		ClientIDs: []int64{clientA}}
	lr := chi.NewRouter()
	lr.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), limited)))
		})
	})
	lr.Route("/api/v1/rmm", func(r chi.Router) {
		r.Use(access.Middleware(a.DB))
		m.mountAdminPasswords(r)
	})
	asLimited := func(method, path string) (int, string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/api/v1/rmm"+path, strings.NewReader(""))
		req.ContentLength = 0
		lr.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := asLimited("POST", fmt.Sprintf("/admin-passwords/%d/reveal", moved)); code != 200 {
		t.Fatalf("client A technician before the move: %d %s", code, body)
	}
	moveTo := func(client int64) {
		t.Helper()
		if code, _ := call("PATCH", fmt.Sprintf("/devices/%d", devA), map[string]any{"client_id": client}); code != 200 {
			t.Fatalf("move device A to %d: %d %s", client, code, lastBody)
		}
		var stale int
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from admin_passwords where device_id = $1 and client_id is distinct from $2`,
			devA, client).Scan(&stale))
		if stale != 0 {
			t.Fatalf("%d passwords kept the old client", stale)
		}
	}
	moveTo(clientB)
	if code, body := asLimited("POST", fmt.Sprintf("/admin-passwords/%d/reveal", moved)); code != 403 || strings.Contains(body, "password\":") {
		t.Fatalf("client A technician after the move: %d %s", code, body)
	}
	if code, body := asLimited("GET", "/admin-passwords?q=S3-A-"+stamp); code != 200 || !strings.Contains(body, `"total":0`) {
		t.Fatalf("client A technician's list after the move: %d %s", code, body)
	}
	// A row the device update missed (written before the move) still follows the live device's client.
	mustExec(t, ctx, a.DB, `update admin_passwords set client_id = $2 where id = $1`, moved, clientA)
	if code, _ := asLimited("POST", fmt.Sprintf("/admin-passwords/%d/reveal", moved)); code != 403 {
		t.Fatalf("stale client on the row: %d", code)
	}
	moveTo(clientA)

	// ---- Passwords outlive the device record, as recovery keys do: found by name, revealed, and deleted by their own id.
	var left int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from admin_passwords where device_id = $1`, devA).Scan(&left))
	mustExec(t, ctx, a.DB, `delete from devices where id = $1`, devA)
	code, res = call("GET", "/admin-passwords?orphaned=1&q=S3-A-"+stamp, nil)
	if code != 200 || res["total"] != float64(1) || strings.Contains(lastBody, "Abcdefgh") {
		t.Fatalf("orphaned list: %d %s", code, lastBody)
	}
	row := res["items"].([]any)[0].(map[string]any)
	if idOf(row["id"]) != left || row["device_exists"] != false || row["device_id"] != nil || row["device_name"] != "S3-A-"+stamp ||
		idOf(row["client_id"]) != clientA || row["account_name"] != "itkj-admin" {
		t.Fatalf("orphaned row: %v", row)
	}
	code, res = call("POST", fmt.Sprintf("/admin-passwords/%d/reveal", left), nil)
	if code != 200 || (res["password"] != p1 && res["password"] != p2) || res["device_name"] != "S3-A-"+stamp {
		t.Fatalf("reveal without the device: %d %s", code, lastBody)
	}
	if code, _ = call("GET", fmt.Sprintf("/admin-passwords?client_id=%d", clientB), nil); code != 200 || !strings.Contains(lastBody, `"total":0`) {
		t.Fatalf("other client: %s", lastBody)
	}
	if code, _ = call("DELETE", fmt.Sprintf("/admin-passwords/%d", left), nil); code != 200 {
		t.Fatalf("delete without the device: %d %s", code, lastBody)
	}
}
