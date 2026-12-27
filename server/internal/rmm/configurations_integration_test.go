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

// TestConfigurations drives configuration bundles end to end: creating them (parts checked, the Wi-Fi password sealed
// and never returned), the policy section an agent gets (order, conflicts, scope, agent support, unchanged for old agents),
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

	partsOf := func(res map[string]any) []map[string]any {
		var out []map[string]any
		for _, p := range res["parts"].([]any) {
			out = append(out, p.(map[string]any))
		}
		return out
	}
	partID := func(res map[string]any, i int) int64 { return int64(partsOf(res)[i]["id"].(float64)) }

	// Creating: settings are checked; the password is sealed and never comes back; a bundle holds parts of several types.
	const password = "correct horse battery"
	acme := map[string]any{"type": "wifi", "settings": map[string]any{"ssid": "Acme", "security": "wpa2_personal"}}
	guest := map[string]any{"type": "wifi", "settings": map[string]any{"ssid": "Guest", "security": "open"}}
	taskbar := map[string]any{"type": "taskbar", "settings": map[string]any{"values": map[string]any{"search": map[string]any{"value": "hidden"}}}}
	code, res := call("POST", "/configurations", map[string]any{"name": "Office " + stamp, "client_ids": []int64{clientA},
		"parts": []any{acme, guest, taskbar}})
	want(code, res, 400, "Wi-Fi without a password")
	if !strings.Contains(lastBody, "parts[0].secrets.password") {
		t.Fatalf("error names the part: %s", lastBody)
	}
	acme["secrets"] = map[string]any{"password": password}
	code, res = call("POST", "/configurations", map[string]any{"name": "Office " + stamp, "client_ids": []int64{clientA},
		"parts": []any{acme, map[string]any{"type": "wifi", "settings": map[string]any{"ssid": "ACME", "security": "open"}}}})
	want(code, res, 400, "one SSID twice")
	code, res = call("POST", "/configurations", map[string]any{"name": "Office " + stamp, "client_ids": []int64{clientA},
		"parts": []any{acme, guest, taskbar}})
	want(code, res, 201, "create Office")
	officeID := idOf(res)
	acmePart, guestPart, taskbarPart := partID(res, 0), partID(res, 1), partID(res, 2)
	if strings.Contains(lastBody, password) || partsOf(res)[0]["has_secrets"].(map[string]any)["password"] != true ||
		partsOf(res)[1]["has_secrets"].(map[string]any)["password"] != false || partsOf(res)[0]["scope"] != "machine" ||
		partsOf(res)[0]["secret_version"].(float64) != 1 || partsOf(res)[0]["label"] != "Acme" || partsOf(res)[2]["label"] != "Taskbar and Start" ||
		res["revision"].(float64) != 1 || fmt.Sprint(res["types"]) != "[wifi taskbar]" {
		t.Fatalf("Office row: %s", lastBody)
	}
	code, res = call("POST", "/configurations", map[string]any{"name": "office " + stamp, "all_clients": true, "parts": []any{guest}})
	want(code, res, 409, "duplicate name")
	code, res = call("POST", "/configurations", map[string]any{"name": "Browsers " + stamp, "all_clients": true,
		"parts": []any{map[string]any{"type": "browser", "settings": map[string]any{"browsers": []string{"chrome"}, "policies": []any{
			map[string]any{"name": "HomepageLocation", "value": "https://weak.example"},
			map[string]any{"name": "PasswordManagerEnabled", "value": false}}}}}})
	want(code, res, 201, "create browser")
	browserWeak, weakPart := idOf(res), partID(res, 0)
	code, res = call("POST", "/configurations", map[string]any{"name": "Homepage " + stamp, "all_clients": true,
		"parts": []any{map[string]any{"type": "browser", "settings": map[string]any{"browsers": []string{"chrome"},
			"policies": []any{map[string]any{"name": "homepagelocation", "value": "https://strong.example"}}}}}})
	want(code, res, 201, "create second browser")
	browserStrong, strongPart := idOf(res), partID(res, 0)

	// Firefox policies, nested JSON among them, come back as they were sent.
	firefox := map[string]any{"policies": []any{
		map[string]any{"name": `Homepage\URL`, "value": "https://intranet.example"},
		map[string]any{"name": "PrivateBrowsingModeAvailability", "value": 1},
		map[string]any{"name": "ExtensionSettings", "value": map[string]any{"*": map[string]any{"installation_mode": "blocked"}, "a@b": map[string]any{"n": 7, "l": []any{"<x>"}}}}}}
	code, res = call("POST", "/configurations", map[string]any{"name": "Firefox " + stamp, "all_clients": true,
		"parts": []any{map[string]any{"type": "firefox", "settings": firefox}}})
	want(code, res, 201, "create firefox")
	firefoxID := idOf(res)
	code, res = call("GET", fmt.Sprintf("/configurations/%d", firefoxID), nil)
	want(code, res, 200, "read firefox")
	sent, _ := json.Marshal(firefox)
	if got, _ := json.Marshal(partsOf(res)[0]["settings"]); string(got) != string(sent) || partsOf(res)[0]["label"] != "Firefox" {
		t.Fatalf("firefox settings: %s, want %s", got, sent)
	}
	code, res = call("DELETE", fmt.Sprintf("/configurations/%d", firefoxID), nil)
	if code >= 300 {
		t.Fatalf("delete firefox: %d %v", code, res)
	}

	// A policy on both clients' root folders lists two; device A's overrides add the stronger homepage.
	cfgJSON, _ := json.Marshal(map[string]any{"configurations": []map[string]any{{"id": "c1", "configuration_id": browserWeak},
		{"id": "c2", "configuration_id": officeID}}})
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config, device_class) values('Config policy '||$1, $2::text::jsonb, 'all') returning id`,
		stamp, string(cfgJSON)).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position)
		select f.id, $1, -1 from device_folders f where f.client_id = any($2) and f.kind = 'client'`, policyID, []int64{clientA, clientB})
	over, _ := json.Marshal(map[string]any{"configurations": []map[string]any{{"id": "o1", "configuration_id": browserStrong}}})
	mustExec(t, ctx, a.DB, `update devices set policy_overrides = $2::text::jsonb where id = $1`, devA, string(over))

	// One agent item per part: bundles strongest first, parts in bundle order; the taskbar part this agent cannot apply
	// is left out without holding back the Wi-Fi parts.
	ep, err := m.resolvePolicy(ctx, devA)
	if err != nil {
		t.Fatal(err)
	}
	section, _ := json.Marshal(ep.AgentCfg["configurations"])
	var sec struct {
		Items []struct {
			ID              int64          `json:"id"`
			ConfigurationID int64          `json:"configuration_id"`
			Revision        int            `json:"revision"`
			Name            string         `json:"name"`
			Type            string         `json:"type"`
			Skip            []string       `json:"skip"`
			SecretVersion   *int           `json:"secret_version"`
			Settings        map[string]any `json:"settings"`
		} `json:"items"`
	}
	mustDo(t, json.Unmarshal(section, &sec))
	if len(sec.Items) != 4 || sec.Items[0].ID != strongPart || sec.Items[0].ConfigurationID != browserStrong || sec.Items[1].ID != weakPart ||
		strings.Join(sec.Items[1].Skip, ",") != "chrome:HomepageLocation" || sec.Items[2].ID != acmePart || sec.Items[2].ConfigurationID != officeID ||
		sec.Items[2].Name != "Office "+stamp+": Acme" || sec.Items[2].Revision != 1 || sec.Items[2].SecretVersion == nil || *sec.Items[2].SecretVersion != 1 ||
		sec.Items[3].ID != guestPart || sec.Items[3].SecretVersion == nil || *sec.Items[3].SecretVersion != 0 || sec.Items[0].SecretVersion != nil ||
		sec.Items[0].Name != "Homepage "+stamp+": Chrome" {
		t.Fatalf("device A section: %s", section)
	}
	if strings.Contains(string(section), password) {
		t.Fatal("the password is in the policy")
	}
	if _, rp := ep.partFor(taskbarPart); rp == nil || !rp.Unsupported {
		t.Fatalf("taskbar on an agent without config.taskbar: %+v", rp)
	}
	// An older agent gets no section at all, so its policy version is what it was.
	epOld, err := m.resolvePolicy(ctx, devOld)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := epOld.AgentCfg["configurations"]; ok || epOld.ConfigsSupported {
		t.Fatalf("old agent got configurations: %v", epOld.AgentCfg["configurations"])
	}
	// Device B (offline, 0.1.44): the all-clients browser configuration is its; client A's Office is not.
	epB, err := m.resolvePolicy(ctx, devB)
	if err != nil {
		t.Fatal(err)
	}
	sectionB, _ := json.Marshal(epB.AgentCfg["configurations"])
	if !strings.Contains(string(sectionB), fmt.Sprintf(`"id":%d,`, weakPart)) || strings.Contains(string(sectionB), fmt.Sprintf(`"configuration_id":%d,`, officeID)) {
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
	if _, rp := epB.partFor(strongPart); rp == nil || !rp.Overridden || rp.OverriddenBy[0].ConfigurationID != browserWeak || rp.OverriddenBy[0].PartID != weakPart {
		t.Fatalf("parent's item beat the child's own: %+v", rp)
	}
	if _, rp := epB.partFor(weakPart); rp == nil || len(rp.Skip) != 0 {
		t.Fatalf("child's own item: %+v", rp)
	}
	mustExec(t, ctx, a.DB, `update policies set parent_id = null where id = $1`, policyID)
	mustExec(t, ctx, a.DB, `delete from policies where id = $1`, parentID)
	m.policies.clear()

	// Secrets: only for a part the device has, at the current version.
	ask := func(part int64, version int) map[string]any {
		t.Helper()
		frames()
		raw, _ := json.Marshal(map[string]any{"type": "config_secret_request", "id": "r1", "item_id": part, "secret_version": version})
		mustDo(t, m.onConfigSecretRequest(ctx, connA, raw))
		for _, f := range frames() {
			if f["type"] == "config_secret" {
				return f
			}
		}
		t.Fatal("no config_secret answer")
		return nil
	}
	if f := ask(acmePart, 1); f["values"].(map[string]any)["password"] != password || f["id"] != "r1" || int64(f["item_id"].(float64)) != acmePart {
		t.Fatalf("secret answer: %v", f)
	}
	if f := ask(acmePart, 2); f["error"] == nil || f["values"] != nil {
		t.Fatalf("old version: %v", f)
	}
	if f := ask(weakPart, 0); f["error"] != "this part has no secrets" {
		t.Fatalf("no secrets: %v", f)
	}
	if f := ask(taskbarPart, 0); f["error"] != "not assigned to this device" {
		t.Fatalf("not sent: %v", f)
	}
	if f := ask(guestPart, 0); f["error"] != "this part has no secrets" { // an open network uses none
		t.Fatalf("open network: %v", f)
	}
	var sentLogged int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'configuration.secret_sent'`, devA).Scan(&sentLogged))
	if sentLogged != 1 {
		t.Fatalf("secret releases logged: %d", sentLogged)
	}

	// Reports, keyed by part: unknown parts are dropped; the API combines reports with what the server resolved.
	report := func(items ...map[string]any) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"items": items})
		mustDo(t, m.ingestConfigurations(ctx, connA, data))
	}
	base := []map[string]any{{"id": acmePart, "revision": 1, "type": "wifi", "state": "applied", "keys": []any{}, "users": []any{}},
		{"id": guestPart, "revision": 1, "type": "wifi", "state": "applied"},
		{"id": weakPart, "revision": 1, "type": "browser", "state": "failed", "detail": "access denied"}}
	report(append(base, map[string]any{"id": 999999999, "revision": 1, "type": "wifi", "state": "applied"})...)
	var rows int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from device_configurations where device_id = $1`, devA).Scan(&rows))
	if rows != 3 {
		t.Fatalf("stored reports: %d", rows)
	}
	// A report never attaches a part the device's policy does not apply (another client's); a row that exists (a part
	// being removed) is still updated.
	code, res = call("POST", "/configurations", map[string]any{"name": "B only " + stamp, "client_ids": []int64{clientB},
		"parts": []any{map[string]any{"type": "wifi", "settings": map[string]any{"ssid": "B", "security": "open"}}}})
	want(code, res, 201, "create B-only")
	bOnly, bPart := idOf(res), partID(res, 0)
	report(append(base, map[string]any{"id": bPart, "revision": 1, "type": "wifi", "state": "applied"})...)
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from device_configurations where device_id = $1`, devA).Scan(&rows))
	if rows != 3 {
		t.Fatalf("another client's configuration was attached: %d rows", rows)
	}
	mustExec(t, ctx, a.DB, `insert into device_configurations(device_id, part_id, configuration_id, revision, state) values($1, $2, $3, 1, 'applied')`,
		devA, bPart, bOnly)
	report(append(base, map[string]any{"id": bPart, "revision": 1, "type": "wifi", "state": "removing"})...)
	var removing string
	mustDo(t, a.DB.QueryRow(ctx, `select state from device_configurations where device_id = $1 and part_id = $2`, devA, bPart).Scan(&removing))
	if removing != "removing" {
		t.Fatalf("existing row not updated: %s", removing)
	}
	report(base...)
	code, res = call("GET", fmt.Sprintf("/devices/%d/configurations", devA), nil)
	want(code, res, 200, "device configurations")
	states := map[int64]string{}
	var office map[string]any
	for _, it := range res["items"].([]any) {
		im := it.(map[string]any)
		cid := int64(im["configuration_id"].(float64))
		states[cid] = im["state"].(string)
		if cid == officeID {
			office = im
		}
	}
	if states[officeID] != "applied" || states[browserWeak] != "failed" || states[browserStrong] != "pending" || res["supported"] != true ||
		len(states) != 3 {
		t.Fatalf("device states: %v", res)
	}
	if ps := partsOf(office); len(ps) != 3 || ps[0]["state"] != "applied" || ps[2]["state"] != "unsupported" ||
		int64(ps[2]["part_id"].(float64)) != taskbarPart || office["current_revision"].(float64) != 1 {
		t.Fatalf("Office parts on device A: %v", office)
	}
	code, res = call("GET", fmt.Sprintf("/configurations/%d/devices", officeID), nil)
	want(code, res, 200, "configuration devices")
	devStates := map[int64]string{}
	for _, it := range res["items"].([]any) {
		im := it.(map[string]any)
		devStates[int64(im["device_id"].(float64))] = im["state"].(string)
		if len(partsOf(im)) != 3 {
			t.Fatalf("device row parts: %v", im)
		}
	}
	if devStates[devA] != "applied" || devStates[devOld] != "unsupported" || len(devStates) != 2 {
		t.Fatalf("Office devices: %v", devStates)
	}
	code, res = call("GET", fmt.Sprintf("/configurations/%d", officeID), nil)
	if code != 200 || res["devices"].(map[string]any)["applied"].(float64) != 1 {
		t.Fatalf("a device counts once: %v", res["devices"])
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
	// Retry with no devices named goes to the failing ones, naming the configuration's parts.
	frames()
	code, res = call("POST", fmt.Sprintf("/configurations/%d/retry", browserWeak), map[string]any{})
	if code != 200 || res["sent"].(float64) != 1 {
		t.Fatalf("retry: %d %v", code, res)
	}
	if f := frames(); len(f) != 1 || f[0]["type"] != "configurations_retry" || fmt.Sprint(f[0]["ids"]) != fmt.Sprintf("[%d]", weakPart) {
		t.Fatalf("retry frames: %v", f)
	}
	// Acknowledged, the failure is out of the alert, the counts, and Retry, until the part fails for another reason.
	weakState := func() (part, whole string) {
		t.Helper()
		_, res := call("GET", fmt.Sprintf("/devices/%d/configurations", devA), nil)
		for _, it := range res["items"].([]any) {
			if im := it.(map[string]any); int64(im["configuration_id"].(float64)) == browserWeak {
				return partsOf(im)[0]["state"].(string), im["state"].(string)
			}
		}
		t.Fatal("the configuration is gone")
		return
	}
	counts := func() string {
		t.Helper()
		_, res := call("GET", fmt.Sprintf("/configurations/%d", browserWeak), nil)
		d := res["devices"].(map[string]any)
		return fmt.Sprint(d["failed"], d["other"], d["acknowledged"])
	}
	ackPath, undoPath := fmt.Sprintf("/configurations/%d/acknowledge", browserWeak), fmt.Sprintf("/configurations/%d/unacknowledge", browserWeak)
	onA := map[string]any{"device_ids": []int64{devA}, "part_ids": []int64{weakPart}, "note": "Replaced in March"}
	code, res = call("POST", ackPath, map[string]any{})
	want(code, res, 400, "acknowledge without devices")
	who = limited
	code, res = call("POST", ackPath, onA)
	want(code, res, 404, "acknowledge on another client's device")
	who = admin
	code, res = call("POST", ackPath, onA)
	if code != 200 || res["devices"].(float64) != 1 || res["parts"].(float64) != 1 {
		t.Fatalf("acknowledge: %d %v", code, res)
	}
	if part, whole := weakState(); part != "acknowledged" || whole != "acknowledged" || countOpen() != 0 || counts() != "0 1 1" {
		t.Fatalf("acknowledged: %s %s, %d alerts, counts %s", part, whole, open, counts())
	}
	if !strings.Contains(func() string { call("GET", fmt.Sprintf("/devices/%d/configurations", devA), nil); return lastBody }(), "Replaced in March") {
		t.Fatalf("the note is missing: %s", lastBody)
	}
	for state, n := range map[string]float64{"failed": 0, "acknowledged": 1, "other": 1} {
		code, res = call("GET", fmt.Sprintf("/configurations/%d/devices?state=%s&client_id=%d&q=CFG-A", browserWeak, state, clientA), nil)
		if code != 200 || res["total"].(float64) != n {
			t.Fatalf("devices %s: %d %v", state, code, res)
		}
	}
	code, res = call("POST", fmt.Sprintf("/configurations/%d/retry", browserWeak), map[string]any{})
	if code != 200 || res["sent"].(float64) != 0 {
		t.Fatalf("retry of acknowledged failures: %d %v", code, res)
	}
	report(base...)
	if part, _ := weakState(); part != "acknowledged" {
		t.Fatalf("reported again: %s", part)
	}
	base[2]["detail"] = "the disk is full"
	report(base...)
	if part, _ := weakState(); part != "failed" || countOpen() != 0 || counts() != "1 0 0" {
		t.Fatalf("a new reason: %s, %d alerts (the hour starts over), counts %s", part, open, counts())
	}
	// Both reasons are known now: going back to the first one is no news either.
	code, res = call("POST", ackPath, onA)
	want(code, res, 200, "acknowledge the second reason")
	base[2]["detail"] = "access denied"
	report(base...)
	if part, _ := weakState(); part != "acknowledged" {
		t.Fatalf("back to the first reason: %s", part)
	}
	code, res = call("POST", undoPath, map[string]any{"device_ids": []int64{devA}})
	if part, _ := weakState(); code != 200 || res["parts"].(float64) != 1 || part != "failed" {
		t.Fatalf("undo: %d %v %s", code, res, part)
	}
	// Once the part applied, the same failure is news again.
	code, res = call("POST", ackPath, onA)
	want(code, res, 200, "acknowledge again")
	base[2]["state"] = "applied"
	report(base...)
	base[2]["state"] = "failed"
	report(base...)
	if part, _ := weakState(); part != "failed" {
		t.Fatalf("failed again after it applied: %s", part)
	}
	mustExec(t, ctx, a.DB, `update device_configurations set state_since = now() - interval '2 hours' where device_id = $1 and state = 'failed'`, devA)
	m.evalConfigAlert(ctx, devA)
	if countOpen() != 1 {
		t.Fatal("no alert for the failure that came back")
	}
	base[2]["state"] = "applied"
	report(base...)
	if countOpen() != 0 {
		t.Fatal("alert not resolved")
	}

	// A new password makes a new revision and secret version; part ids stay; devices are pending until they report it.
	ref := func(ids ...int64) []any {
		out := []any{}
		for _, id := range ids {
			out = append(out, map[string]any{"id": id})
		}
		return out
	}
	newPass := ref(acmePart, guestPart, taskbarPart)
	newPass[0].(map[string]any)["secrets"] = map[string]any{"password": "another password"}
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", officeID), map[string]any{"parts": newPass, "note": "rotated"})
	want(code, res, 200, "change password")
	if res["revision"].(float64) != 2 || partsOf(res)[0]["secret_version"].(float64) != 2 || partID(res, 0) != acmePart || partID(res, 2) != taskbarPart {
		t.Fatalf("after password change: %v", res)
	}
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", officeID), map[string]any{"description": "Main office", "parts": ref(acmePart, guestPart, taskbarPart)})
	if code != 200 || res["revision"].(float64) != 2 {
		t.Fatalf("description only must not make a revision: %v", res)
	}
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", officeID), map[string]any{"parts": []any{map[string]any{"id": acmePart, "type": "browser"}}})
	want(code, res, 400, "type change")
	m.policies.clear()
	code, res = call("GET", fmt.Sprintf("/configurations/%d/devices?state=waiting", officeID), nil)
	if code != 200 || res["total"].(float64) != 1 {
		t.Fatalf("pending after the change: %v", res)
	}
	var audit string
	mustDo(t, a.DB.QueryRow(ctx, `select summary from audit_log where entity_type = 'configuration' and entity_id = $1 and action = 'update'
		order by id limit 1`, fmt.Sprint(officeID)).Scan(&audit))
	if !strings.Contains(audit, "Wi-Fi network Acme: password changed") || strings.Contains(audit, "another password") {
		t.Fatalf("audit: %s", audit)
	}

	// Revisions: rename a network, drop Guest, add Lobby; a new part gets an id never used before.
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", officeID), map[string]any{"parts": []any{
		map[string]any{"id": acmePart, "settings": map[string]any{"ssid": "Acme-5G", "security": "wpa3_personal"}},
		map[string]any{"id": taskbarPart}, map[string]any{"type": "wifi", "settings": map[string]any{"ssid": "Lobby", "security": "open"}}}})
	want(code, res, 200, "change parts")
	if lobby := partID(res, 2); lobby <= bPart || res["revision"].(float64) != 3 {
		t.Fatalf("new part: %v", res)
	}
	code, res = call("GET", fmt.Sprintf("/configurations/%d/revisions", officeID), nil)
	if code != 200 || res["total"].(float64) != 3 || len(res["items"].([]any)[2].(map[string]any)["parts"].([]any)) != 3 {
		t.Fatalf("revisions: %v", res)
	}
	// Restoring revision 1: Acme keeps its stored password; Guest (removed since, open) comes back with a new id.
	code, res = call("POST", fmt.Sprintf("/configurations/%d/revisions/1/restore", officeID), nil)
	if code != 200 || res["revision"].(float64) != 4 || len(partsOf(res)) != 3 || partsOf(res)[0]["settings"].(map[string]any)["ssid"] != "Acme" ||
		partsOf(res)[0]["secret_version"].(float64) != 2 || partID(res, 0) != acmePart || partID(res, 1) == guestPart || partsOf(res)[1]["label"] != "Guest" {
		t.Fatalf("restore: %d %v", code, res)
	}
	// A removed part that needs a password cannot come back from a revision.
	code, res = call("PATCH", fmt.Sprintf("/configurations/%d", officeID), map[string]any{"parts": ref(partID(res, 1), taskbarPart)})
	want(code, res, 200, "drop Acme")
	code, res = call("POST", fmt.Sprintf("/configurations/%d/revisions/4/restore", officeID), nil)
	if code != 400 || !strings.Contains(lastBody, "Acme was removed since") {
		t.Fatalf("restore without the password: %d %s", code, lastBody)
	}

	// The type filter finds bundles with a part of the type.
	code, res = call("GET", "/configurations?type=wifi&q="+stamp, nil)
	if code != 200 || res["total"].(float64) != 2 {
		t.Fatalf("type filter: %v", res)
	}

	// Policies: add (refused when already there), remove, and deleting is refused while listed.
	code, res = call("POST", fmt.Sprintf("/configurations/%d/policies", officeID), map[string]any{"policy_id": policyID})
	want(code, res, 409, "already listed")
	code, res = call("DELETE", fmt.Sprintf("/configurations/%d/policies/%d", officeID, policyID), nil)
	if code != 200 || len(res["used_by"].([]any)) != 0 {
		t.Fatalf("remove from policy: %d %v", code, res)
	}
	code, res = call("POST", fmt.Sprintf("/configurations/%d/policies", officeID), map[string]any{"policy_id": policyID})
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
	code, _ = call("GET", fmt.Sprintf("/configurations/%d", officeID), nil)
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
