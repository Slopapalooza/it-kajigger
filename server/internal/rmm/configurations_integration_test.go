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

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// TestConfigurations drives configurations end to end: creating them (settings checked, the Wi-Fi password sealed and
// never returned), the policy section an agent gets (order, conflicts, scope, agent support, unchanged for old agents),
// the secret an agent asks for, what agents report and what the API shows per device, revisions, the alert, policies
// and deleting, Retry, and what a technician limited to one client sees.
func TestConfigurations(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	var clientA, clientB int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Config A '||$1) returning id`, stamp).Scan(&clientA))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Config B '||$1) returning id`, stamp).Scan(&clientB))
	newDevice := func(client int64, name, version string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
			values($1, 'cfg-'||$2||$3, 'x', $3, 'approved', true, $4, 'windows') returning id`, client, stamp, name, version).Scan(&id))
		return id
	}
	devA := newDevice(clientA, "CFG-A-"+stamp, "0.1.44")
	devOld := newDevice(clientA, "CFG-OLD-"+stamp, "0.1.43")
	devB := newDevice(clientB, "CFG-B-"+stamp, "0.1.44")
	connA := &agentConn{deviceID: devA, clientID: clientA, approved: true, version: "0.1.44",
		caps: map[string]bool{"configurations": true, "config.wifi": true, "config.browser": true},
		send: make(chan []byte, 256), done: make(chan struct{})}
	m.hub.add(connA)

	var policyID int64
	t.Cleanup(func() {
		ctx := context.Background()
		for _, d := range []int64{devA, devOld, devB} {
			_, _ = a.DB.Exec(ctx, `delete from alerts where device_id = $1`, d)
			_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, d)
			_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, d)
		}
		_, _ = a.DB.Exec(ctx, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(ctx, `delete from policies where name = 'Config parent '||$1`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type in ('configuration', 'policy') and summary like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from configurations where name like '%'||$1`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from device_folders where client_id = any($1)`, []int64{clientA, clientB})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{clientA, clientB})
	})

	admin := &auth.User{ID: userID, Name: "Config test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	limited := &auth.User{ID: userID, Name: "Limited", Perms: map[string]bool{"devices.view": true}, ClientIDs: []int64{clientB}}
	who := admin
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), who)))
		})
	})
	r.Route("/configurations", m.mountConfigurations)
	r.Get("/devices/{id}/configurations", httpx.H(m.deviceConfigurations))
	var lastBody string
	call := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rd io.Reader = strings.NewReader("")
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(method, path, rd))
		lastBody = rec.Body.String()
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}
	want := func(code int, res map[string]any, status int, what string) {
		t.Helper()
		if code != status {
			t.Fatalf("%s: %d %v; want %d", what, code, res, status)
		}
	}
	idOf := func(res map[string]any) int64 { return int64(res["id"].(float64)) }
	frames := func() []map[string]any {
		var out []map[string]any
		for {
			select {
			case b := <-connA.send:
				var f map[string]any
				_ = json.Unmarshal(b, &f)
				out = append(out, f)
			default:
				return out
			}
		}
	}

	// Creating: settings are checked; the password is sealed and never comes back.
	const password = "correct horse battery"
	code, res := call("POST", "/configurations", map[string]any{"name": "Office Wi-Fi " + stamp, "type": "wifi", "client_ids": []int64{clientA},
		"settings": map[string]any{"ssid": "Acme", "security": "wpa2_personal"}})
	want(code, res, 400, "Wi-Fi without a password")
	code, res = call("POST", "/configurations", map[string]any{"name": "Office Wi-Fi " + stamp, "type": "wifi", "client_ids": []int64{clientA},
		"settings": map[string]any{"ssid": "Acme", "security": "wpa2_personal"}, "secrets": map[string]any{"password": password}})
	want(code, res, 201, "create Wi-Fi")
	wifiID := idOf(res)
	if strings.Contains(lastBody, password) || res["has_secrets"].(map[string]any)["password"] != true || res["scope"] != "machine" ||
		res["secret_version"].(float64) != 1 || res["revision"].(float64) != 1 {
		t.Fatalf("Wi-Fi row: %s", lastBody)
	}
	code, res = call("POST", "/configurations", map[string]any{"name": "office wi-fi " + stamp, "type": "wifi", "all_clients": true,
		"settings": map[string]any{"ssid": "Other", "security": "open"}})
	want(code, res, 409, "duplicate name")
	code, res = call("POST", "/configurations", map[string]any{"name": "Browsers " + stamp, "type": "browser", "all_clients": true,
		"settings": map[string]any{"browsers": []string{"chrome"}, "policies": []any{
			map[string]any{"name": "HomepageLocation", "value": "https://weak.example"},
			map[string]any{"name": "PasswordManagerEnabled", "value": false}}}})
	want(code, res, 201, "create browser")
	browserWeak := idOf(res)
	code, res = call("POST", "/configurations", map[string]any{"name": "Homepage " + stamp, "type": "browser", "all_clients": true,
		"settings": map[string]any{"browsers": []string{"chrome"}, "policies": []any{map[string]any{"name": "homepagelocation", "value": "https://strong.example"}}}})
	want(code, res, 201, "create second browser")
	browserStrong := idOf(res)
	code, res = call("POST", "/configurations", map[string]any{"name": "Taskbar " + stamp, "type": "taskbar", "client_ids": []int64{clientA},
		"settings": map[string]any{"values": map[string]any{"search": map[string]any{"value": "hidden"}}}})
	want(code, res, 201, "create taskbar")
	taskbarID := idOf(res)

	// A policy on both clients' root folders lists three; device A's overrides add the stronger homepage.
	cfgJSON, _ := json.Marshal(map[string]any{"configurations": []map[string]any{{"id": "c1", "configuration_id": browserWeak},
		{"id": "c2", "configuration_id": wifiID}, {"id": "c3", "configuration_id": taskbarID}}})
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config, device_class) values('Config policy '||$1, $2::text::jsonb, 'all') returning id`,
		stamp, string(cfgJSON)).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position)
		select f.id, $1, -1 from device_folders f where f.client_id = any($2) and f.kind = 'client'`, policyID, []int64{clientA, clientB})
	over, _ := json.Marshal(map[string]any{"configurations": []map[string]any{{"id": "o1", "configuration_id": browserStrong}}})
	mustExec(t, ctx, a.DB, `update devices set policy_overrides = $2::text::jsonb where id = $1`, devA, string(over))

	ep, err := m.resolvePolicy(ctx, devA)
	if err != nil {
		t.Fatal(err)
	}
	section, _ := json.Marshal(ep.AgentCfg["configurations"])
	var sec struct {
		Items []struct {
			ID            int64          `json:"id"`
			Type          string         `json:"type"`
			Skip          []string       `json:"skip"`
			SecretVersion *int           `json:"secret_version"`
			Settings      map[string]any `json:"settings"`
		} `json:"items"`
	}
	mustDo(t, json.Unmarshal(section, &sec))
	if len(sec.Items) != 3 || sec.Items[0].ID != browserStrong || sec.Items[1].ID != browserWeak ||
		strings.Join(sec.Items[1].Skip, ",") != "chrome:HomepageLocation" || sec.Items[2].ID != wifiID || sec.Items[2].SecretVersion == nil ||
		*sec.Items[2].SecretVersion != 1 || sec.Items[0].SecretVersion != nil {
		t.Fatalf("device A section: %s", section)
	}
	if strings.Contains(string(section), password) {
		t.Fatal("the password is in the policy")
	}
	if rc := ep.configFor(taskbarID); rc == nil || !rc.Unsupported {
		t.Fatalf("taskbar on an agent without config.taskbar: %+v", rc)
	}
	// An older agent gets no section at all, so its policy version is what it was.
	epOld, err := m.resolvePolicy(ctx, devOld)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := epOld.AgentCfg["configurations"]; ok || epOld.ConfigsSupported {
		t.Fatalf("old agent got configurations: %v", epOld.AgentCfg["configurations"])
	}
	// Device B (offline, 0.1.44): the all-clients browser configuration and client A's taskbar are not its; Wi-Fi is A's.
	epB, err := m.resolvePolicy(ctx, devB)
	if err != nil {
		t.Fatal(err)
	}
	sectionB, _ := json.Marshal(epB.AgentCfg["configurations"])
	if !strings.Contains(string(sectionB), fmt.Sprintf(`"id":%d`, browserWeak)) || strings.Contains(string(sectionB), fmt.Sprintf(`"id":%d,`, wifiID)) ||
		strings.Contains(string(sectionB), `"type":"taskbar"`) {
		t.Fatalf("device B section: %s", sectionB)
	}

	// Within one policy, its own items are stronger than those it inherits: a parent listing the stronger homepage loses
	// to the child's own browser configuration on device B (no overrides there).
	var parentID int64
	parentCfg, _ := json.Marshal(map[string]any{"configurations": []map[string]any{{"id": "pp", "configuration_id": browserStrong}}})
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config, device_class) values('Config parent '||$1, $2::text::jsonb, 'all') returning id`,
		stamp, string(parentCfg)).Scan(&parentID))
	mustExec(t, ctx, a.DB, `update policies set parent_id = $2 where id = $1`, policyID, parentID)
	epB, err = m.resolvePolicy(ctx, devB)
	if err != nil {
		t.Fatal(err)
	}
	if rc := epB.configFor(browserStrong); rc == nil || !rc.Overridden || rc.OverriddenBy[0].ConfigurationID != browserWeak {
		t.Fatalf("parent's item beat the child's own: %+v", rc)
	}
	if rc := epB.configFor(browserWeak); rc == nil || len(rc.Skip) != 0 {
		t.Fatalf("child's own item: %+v", rc)
	}
	mustExec(t, ctx, a.DB, `update policies set parent_id = null where id = $1`, policyID)
	mustExec(t, ctx, a.DB, `delete from policies where id = $1`, parentID)
	m.policies.clear()

	// Secrets: only for a configuration the device has, at the current version.
	ask := func(cid int64, version int) map[string]any {
		t.Helper()
		frames()
		raw, _ := json.Marshal(map[string]any{"type": "config_secret_request", "id": "r1", "configuration_id": cid, "secret_version": version})
		mustDo(t, m.onConfigSecretRequest(ctx, connA, raw))
		for _, f := range frames() {
			if f["type"] == "config_secret" {
				return f
			}
		}
		t.Fatal("no config_secret answer")
		return nil
	}
	if f := ask(wifiID, 1); f["values"].(map[string]any)["password"] != password || f["id"] != "r1" {
		t.Fatalf("secret answer: %v", f)
	}
	if f := ask(wifiID, 2); f["error"] == nil || f["values"] != nil {
		t.Fatalf("old version: %v", f)
	}
	if f := ask(browserWeak, 0); f["error"] != "this configuration has no secrets" {
		t.Fatalf("no secrets: %v", f)
	}
	if f := ask(taskbarID, 0); f["error"] != "not assigned to this device" {
		t.Fatalf("not sent: %v", f)
	}
	var sentLogged int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'configuration.secret_sent'`, devA).Scan(&sentLogged))
	if sentLogged != 1 {
		t.Fatalf("secret releases logged: %d", sentLogged)
	}

	// Reports: unknown configurations are dropped; the API combines reports with what the server resolved.
	report := func(items ...map[string]any) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"items": items})
		mustDo(t, m.ingestConfigurations(ctx, connA, data))
	}
	report(map[string]any{"id": wifiID, "revision": 1, "type": "wifi", "state": "applied", "keys": []any{}, "users": []any{}},
		map[string]any{"id": browserWeak, "revision": 1, "type": "browser", "state": "failed", "detail": "access denied"},
		map[string]any{"id": 999999999, "revision": 1, "type": "wifi", "state": "applied"})
	var rows int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from device_configurations where device_id = $1`, devA).Scan(&rows))
	if rows != 2 {
		t.Fatalf("stored reports: %d", rows)
	}
	// A report never attaches a configuration the device's policy does not apply (another client's); a row that exists
	// (a configuration being removed) is still updated.
	code, res = call("POST", "/configurations", map[string]any{"name": "B only " + stamp, "type": "wifi", "client_ids": []int64{clientB},
		"settings": map[string]any{"ssid": "B", "security": "open"}})
	want(code, res, 201, "create B-only")
	bOnly := idOf(res)
	base := []map[string]any{{"id": wifiID, "revision": 1, "type": "wifi", "state": "applied"},
		{"id": browserWeak, "revision": 1, "type": "browser", "state": "failed", "detail": "access denied"}}
	report(append(base, map[string]any{"id": bOnly, "revision": 1, "type": "wifi", "state": "applied"})...)
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from device_configurations where device_id = $1`, devA).Scan(&rows))
	if rows != 2 {
		t.Fatalf("another client's configuration was attached: %d rows", rows)
	}
	mustExec(t, ctx, a.DB, `insert into device_configurations(device_id, configuration_id, revision, state) values($1, $2, 1, 'applied')`, devA, bOnly)
	report(append(base, map[string]any{"id": bOnly, "revision": 1, "type": "wifi", "state": "removing"})...)
	var removing string
	mustDo(t, a.DB.QueryRow(ctx, `select state from device_configurations where device_id = $1 and configuration_id = $2`, devA, bOnly).Scan(&removing))
	if removing != "removing" {
		t.Fatalf("existing row not updated: %s", removing)
	}
	report(base...)
	code, res = call("GET", fmt.Sprintf("/devices/%d/configurations", devA), nil)
	want(code, res, 200, "device configurations")
	states := map[int64]string{}
	for _, it := range res["items"].([]any) {
		im := it.(map[string]any)
		states[int64(im["configuration_id"].(float64))] = im["state"].(string)
	}
	if states[wifiID] != "applied" || states[browserWeak] != "failed" || states[browserStrong] != "pending" || states[taskbarID] != "unsupported" ||
		res["supported"] != true {
		t.Fatalf("device states: %v", res)
	}
	code, res = call("GET", fmt.Sprintf("/configurations/%d/devices", wifiID), nil)
	want(code, res, 200, "configuration devices")
	devStates := map[int64]string{}
	for _, it := range res["items"].([]any) {
		im := it.(map[string]any)
		devStates[int64(im["device_id"].(float64))] = im["state"].(string)
	}
	if devStates[devA] != "applied" || devStates[devOld] != "unsupported" || len(devStates) != 2 {
		t.Fatalf("Wi-Fi devices: %v", devStates)
	}

	// The alert opens after an hour of failure and resolves when nothing fails.
	m.evalConfigAlert(ctx, devA)
	var open int
	countOpen := func() int {
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and condition_key = 'configuration' and status <> 'resolved'`, devA).Scan(&open))
		return open
	}
	if countOpen() != 0 {
		t.Fatal("alert before an hour")
	}
	mustExec(t, ctx, a.DB, `update device_configurations set state_since = now() - interval '2 hours' where device_id = $1 and state = 'failed'`, devA)
	m.evalConfigAlert(ctx, devA)
	if countOpen() != 1 {
		t.Fatal("no alert after an hour of failure")
	}
	// Retry with no devices named goes to the failing ones.
	frames()
	code, res = call("POST", fmt.Sprintf("/configurations/%d/retry", browserWeak), map[string]any{})
	if code != 200 || res["sent"].(float64) != 1 {
		t.Fatalf("retry: %d %v", code, res)
	}
	if f := frames(); len(f) != 1 || f[0]["type"] != "configurations_retry" {
		t.Fatalf("retry frames: %v", f)
	}
	report(map[string]any{"id": wifiID, "revision": 1, "type": "wifi", "state": "applied"},
		map[string]any{"id": browserWeak, "revision": 1, "type": "browser", "state": "applied"})
	if countOpen() != 0 {
		t.Fatal("alert not resolved")
	}

	// A new password makes a new revision and secret version; devices are pending until they report it.
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", wifiID), map[string]any{"secrets": map[string]any{"password": "another password"}, "note": "rotated"})
	want(code, res, 200, "change password")
	if res["revision"].(float64) != 2 || res["secret_version"].(float64) != 2 {
		t.Fatalf("after password change: %v", res)
	}
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", wifiID), map[string]any{"description": "Main office"})
	if code != 200 || res["revision"].(float64) != 2 {
		t.Fatalf("description only must not make a revision: %v", res)
	}
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", wifiID), map[string]any{"type": "browser"})
	want(code, res, 400, "type change")
	m.policies.clear()
	code, res = call("GET", fmt.Sprintf("/configurations/%d/devices?state=waiting", wifiID), nil)
	if code != 200 || res["total"].(float64) != 1 {
		t.Fatalf("pending after the change: %v", res)
	}
	var audit string
	mustDo(t, a.DB.QueryRow(ctx, `select summary from audit_log where entity_type = 'configuration' and entity_id = $1 and action = 'update'
		order by id limit 1`, fmt.Sprint(wifiID)).Scan(&audit))
	if !strings.Contains(audit, "password changed") || strings.Contains(audit, "another password") {
		t.Fatalf("audit: %s", audit)
	}

	// Revisions: changing the network name and restoring the first settings.
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", wifiID), map[string]any{"settings": map[string]any{"ssid": "Acme-5G", "security": "wpa3_personal"}})
	want(code, res, 200, "change settings")
	code, res = call("GET", fmt.Sprintf("/configurations/%d/revisions", wifiID), nil)
	if code != 200 || res["total"].(float64) != 3 {
		t.Fatalf("revisions: %v", res)
	}
	code, res = call("POST", fmt.Sprintf("/configurations/%d/revisions/1/restore", wifiID), nil)
	if code != 200 || res["revision"].(float64) != 4 || res["settings"].(map[string]any)["ssid"] != "Acme" || res["secret_version"].(float64) != 2 {
		t.Fatalf("restore: %d %v", code, res)
	}

	// Policies: add (refused when already there), remove, and deleting is refused while listed.
	code, res = call("POST", fmt.Sprintf("/configurations/%d/policies", taskbarID), map[string]any{"policy_id": policyID})
	want(code, res, 409, "already listed")
	code, res = call("DELETE", fmt.Sprintf("/configurations/%d/policies/%d", taskbarID, policyID), nil)
	if code != 200 || len(res["used_by"].([]any)) != 0 {
		t.Fatalf("remove from policy: %d %v", code, res)
	}
	code, res = call("POST", fmt.Sprintf("/configurations/%d/policies", taskbarID), map[string]any{"policy_id": policyID})
	if code != 200 || len(res["used_by"].([]any)) != 1 {
		t.Fatalf("add to policy: %d %v", code, res)
	}
	code, res = call("DELETE", fmt.Sprintf("/configurations/%d", browserStrong), nil)
	if code != 409 || res["code"] != "InUse" || len(res["fields"].(map[string]any)["overrides"].([]any)) != 1 {
		t.Fatalf("delete while in overrides: %d %v", code, res)
	}
	if err := m.validatePolicyConfig(map[string]any{"configurations": []any{map[string]any{"id": "x", "configuration_id": float64(999999999)}}}); err == nil {
		t.Fatal("a policy naming a missing configuration was accepted")
	}

	// A technician limited to client B sees the all-clients configurations and B's, not client A's, and only B's devices.
	who = limited
	code, res = call("GET", "/configurations?q="+stamp, nil)
	if code != 200 || res["total"].(float64) != 3 {
		t.Fatalf("limited list: %d %v", code, res)
	}
	code, _ = call("GET", fmt.Sprintf("/configurations/%d", wifiID), nil)
	want(code, nil, 404, "limited get")
	code, res = call("GET", fmt.Sprintf("/configurations/%d/devices", browserWeak), nil)
	if code != 200 {
		t.Fatalf("limited devices: %d", code)
	}
	for _, it := range res["items"].([]any) {
		if int64(it.(map[string]any)["client_id"].(float64)) != clientB {
			t.Fatalf("limited technician sees another client's device: %v", it)
		}
	}
	who = admin

	// Once nothing lists it, it can be deleted, and its reports go with it.
	mustExec(t, ctx, a.DB, `update devices set policy_overrides = '{}'::jsonb where id = $1`, devA)
	code, res = call("DELETE", fmt.Sprintf("/configurations/%d", browserStrong), nil)
	want(code, res, 200, "delete")
}
