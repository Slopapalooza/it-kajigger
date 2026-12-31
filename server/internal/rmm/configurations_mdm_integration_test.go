//go:build integration

package rmm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/compliance"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// TestConfigurationPilots covers baselines, copies, pilots (who gets what, secrets included), releasing and undoing
// them, report-only configurations, automatic BitLocker, and the compliance answers built on all of it.
func TestConfigurationPilots(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var userID, clientID, otherClient, policyID, groupID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Pilot '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Pilot other '||$1) returning id`, stamp).Scan(&otherClient))
	newDevice := func(name string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family,
				os_name, os_version, os_build, chassis, last_seen_at)
			values($1, 'pil-'||$2, 'x', $2, 'approved', true, '0.1.44', 'windows', 'Microsoft Windows 11 Pro', '10.0.26200', '26200', 'laptop', now()) returning id`,
			clientID, name+"-"+stamp).Scan(&id))
		return id
	}
	pilotDev, otherDev := newDevice("PILOT"), newDevice("OTHER")
	caps := map[string]bool{"configurations": true, "config.wifi": true, "config.hardening": true, "config.report": true, bitlockerJobKind: true, bitlockerResumeJob: true}
	conns := map[int64]*agentConn{}
	for _, d := range []int64{pilotDev, otherDev} {
		conns[d] = &agentConn{deviceID: d, clientID: clientID, approved: true, version: "0.1.44", caps: caps, send: make(chan []byte, 256), done: make(chan struct{})}
		m.hub.add(conns[d])
	}
	t.Cleanup(func() {
		for _, s := range []string{`delete from alerts where client_id = $1`, `delete from activities where client_id = $1`, `delete from devices where client_id = $1`} {
			_, _ = a.DB.Exec(ctx, s, clientID)
		}
		_, _ = a.DB.Exec(ctx, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(ctx, `delete from device_groups where id = $1`, groupID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where summary like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from configurations where name like '%'||$1`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from device_folders where client_id = any($1)`, []int64{clientID, otherClient})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{clientID, otherClient})
	})

	who := &auth.User{ID: userID, Name: "Pilot test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), who)))
		})
	})
	r.Route("/configurations", m.mountConfigurations)
	r.Get("/configuration-templates", httpx.H(m.listConfigurationTemplates))
	r.Get("/devices/{id}/configurations", httpx.H(m.deviceConfigurations))
	r.Get("/compliance/summary", httpx.H(m.complianceSummary))
	r.Get("/compliance/devices", httpx.H(m.complianceDevices))
	// The compliance check asks this test's module, which knows the made-up connections.
	of := compliance.ConfigurationsOf
	compliance.ConfigurationsOf = func(ctx context.Context, _ *app.App, ids []int64) (map[int64]compliance.Configurations, error) {
		return m.complianceConfigurations(ctx, ids)
	}
	t.Cleanup(func() { compliance.ConfigurationsOf = of })
	r.Post("/devices/{id}/actions", httpx.H(m.deviceVerb("actions")))
	r.Post("/devices/bulk", httpx.H(m.bulkDevices))
	r.Post("/policies/{id}/refresh", httpx.H(m.refreshPolicyDevices))
	r.Get("/devices/{id}/compliance", httpx.H(m.deviceCompliance))
	r.Put("/devices/{id}/compliance/{check}/exception", httpx.H(m.putComplianceException))
	r.Delete("/devices/{id}/compliance/{check}/exception", httpx.H(m.deleteComplianceException))
	var lastBody string
	call := func(want int, method, path string, body any) map[string]any {
		t.Helper()
		var rd io.Reader = strings.NewReader("")
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(method, path, rd))
		lastBody = rec.Body.String()
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s; want %d", method, path, rec.Code, lastBody, want)
		}
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return res
	}
	num := func(v any) int64 { f, _ := v.(float64); return int64(f) }
	parts := func(res map[string]any) []any { return res["parts"].([]any) }
	partID := func(res map[string]any, i int) int64 { return num(parts(res)[i].(map[string]any)["id"]) }

	// The baselines are listed with their parts.
	if res := call(200, "GET", "/configuration-templates", nil); len(res["items"].([]any)) != len(cfgTemplates) {
		t.Fatalf("templates: %s", lastBody)
	}

	// A Wi-Fi network with a password, on both devices through a policy.
	office := call(201, "POST", "/configurations", map[string]any{"name": "Pilot Wi-Fi " + stamp, "client_ids": []int64{clientID}, "parts": []any{
		map[string]any{"type": "wifi", "settings": map[string]any{"ssid": "Office", "security": "wpa2_personal"}, "secrets": map[string]any{"password": "first password"}}}})
	id, part := num(office["id"]), partID(office, 0)
	if office["mode"] != "apply" || office["rollout"] != nil {
		t.Fatalf("new configuration: %s", lastBody)
	}
	listed := func(ids ...int64) {
		t.Helper()
		items := []map[string]any{}
		for i, c := range ids {
			items = append(items, map[string]any{"id": fmt.Sprintf("c%d", i), "configuration_id": c})
		}
		raw, _ := json.Marshal(map[string]any{"configurations": items})
		mustExec(t, ctx, a.DB, `update policies set config = $2::text::jsonb where id = $1`, policyID, string(raw))
		m.policies.clear()
	}
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config, device_class) values('Pilot policy '||$1, '{}', 'all') returning id`, stamp).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position)
		select f.id, $1, -1 from device_folders f where f.client_id = $2 and f.kind = 'client'`, policyID, clientID)
	listed(id)
	groupFilter, _ := json.Marshal(map[string]any{"q": "PILOT-" + stamp})
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_groups(name, filters, created_by) values('Pilot group '||$1, $2::text::jsonb, $3) returning id`,
		stamp, string(groupFilter), userID).Scan(&groupID))

	type item struct {
		ID            int64          `json:"id"`
		Revision      int            `json:"revision"`
		Mode          string         `json:"mode"`
		SecretVersion *int           `json:"secret_version"`
		Settings      map[string]any `json:"settings"`
	}
	section := func(dev int64) map[int64]item {
		t.Helper()
		ep, err := m.resolvePolicy(ctx, dev)
		mustDo(t, err)
		raw, _ := json.Marshal(ep.AgentCfg["configurations"])
		var sec struct {
			Items []item `json:"items"`
		}
		mustDo(t, json.Unmarshal(raw, &sec))
		out := map[int64]item{}
		for _, it := range sec.Items {
			out[it.ID] = it
		}
		return out
	}
	secret := func(dev, part int64, version int) (string, bool) {
		t.Helper()
		c := conns[dev]
		for len(c.send) > 0 {
			<-c.send
		}
		raw, _ := json.Marshal(map[string]any{"type": "config_secret_request", "id": "r", "item_id": part, "secret_version": version})
		mustDo(t, m.onConfigSecretRequest(ctx, c, raw))
		for len(c.send) > 0 {
			var f map[string]any
			_ = json.Unmarshal(<-c.send, &f)
			if f["type"] == "config_secret" {
				v, _ := f["values"].(map[string]any)
				pw, ok := v["password"].(string)
				return pw, ok
			}
		}
		t.Fatal("no answer to a secret request")
		return "", false
	}

	// Refused: a pilot without a change to try, without anyone in it, or with an unknown group.
	call(400, "PATCH", fmt.Sprintf("/configurations/%d", id), map[string]any{"rollout": map[string]any{"stage": "pilot", "percent": 10}})
	change := func(ssid, password string, rollout any) map[string]any {
		p := map[string]any{"id": part, "settings": map[string]any{"ssid": ssid, "security": "wpa2_personal"}}
		if password != "" {
			p["secrets"] = map[string]any{"password": password}
		}
		out := map[string]any{"parts": []any{p}}
		if rollout != nil {
			out["rollout"] = rollout
		}
		return out
	}
	call(400, "PATCH", fmt.Sprintf("/configurations/%d", id), change("Office", "second password", map[string]any{"stage": "pilot"}))
	call(400, "PATCH", fmt.Sprintf("/configurations/%d", id), change("Office", "second password", map[string]any{"stage": "pilot", "group_id": 999999999}))
	call(409, "POST", fmt.Sprintf("/configurations/%d/rollout/release", id), nil)

	// A pilot for the group: its device gets the new password, the other one keeps the old one, each at its version.
	res := call(200, "PATCH", fmt.Sprintf("/configurations/%d", id), change("Office", "second password",
		map[string]any{"stage": "pilot", "group_id": groupID, "release_hours": 24}))
	ro, _ := res["rollout"].(map[string]any)
	if ro == nil || num(res["revision"]) != 2 || num(ro["everyone_revision"]) != 1 || num(ro["group_id"]) != groupID || ro["group_name"] != "Pilot group "+stamp ||
		ro["releases_at"] == nil {
		t.Fatalf("pilot: %s", lastBody)
	}
	if p, o := section(pilotDev)[part], section(otherDev)[part]; p.Revision != 2 || *p.SecretVersion != 2 || o.Revision != 1 || *o.SecretVersion != 1 {
		t.Fatalf("pilot device %+v, other device %+v", p, o)
	}
	if pw, ok := secret(pilotDev, part, 2); !ok || pw != "second password" {
		t.Fatalf("pilot device's password: %q", pw)
	}
	if pw, ok := secret(otherDev, part, 1); !ok || pw != "first password" {
		t.Fatalf("other device's password: %q", pw)
	}
	if _, ok := secret(otherDev, part, 2); ok {
		t.Fatal("a device outside the pilot got the pilot's password")
	}
	if _, ok := secret(pilotDev, part, 1); ok {
		t.Fatal("a pilot device got the earlier password")
	}
	// Reports are stored with the side the device is on, and the device list tells them apart.
	report := func(dev int64, items ...map[string]any) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"items": items})
		mustDo(t, m.ingestConfigurations(ctx, conns[dev], data))
	}
	report(pilotDev, map[string]any{"id": part, "revision": 2, "type": "wifi", "state": "applied"})
	report(otherDev, map[string]any{"id": part, "revision": 1, "type": "wifi", "state": "applied"})
	m.policies.clear()
	res = call(200, "GET", fmt.Sprintf("/configurations/%d/devices?pilot=true", id), nil)
	if num(res["total"]) != 1 || num(res["items"].([]any)[0].(map[string]any)["device_id"]) != pilotDev {
		t.Fatalf("pilot devices: %s", lastBody)
	}
	res = call(200, "GET", fmt.Sprintf("/configurations/%d", id), nil)
	if n := res["rollout"].(map[string]any)["devices"].(map[string]any); num(n["applied"]) != 1 || num(res["devices"].(map[string]any)["applied"]) != 2 {
		t.Fatalf("pilot counts: %s", lastBody)
	}
	res = call(200, "GET", fmt.Sprintf("/configurations/%d/devices?state=applied", id), nil)
	if num(res["total"]) != 2 {
		t.Fatalf("a device outside the pilot with the earlier revision is up to date: %s", lastBody)
	}

	// A new device joining the group later is not added: the pilot is the devices it started with.
	late := newDevice("PILOT-" + stamp + "-LATE")
	if it := section(late)[part]; it.Revision != 1 {
		t.Fatalf("a late device joined the pilot: %+v", it)
	}

	// The release waits: not due, then held by a failure, then done.
	m.releaseDuePilots(ctx)
	stage := func() (s, hold string) {
		mustDo(t, a.DB.QueryRow(ctx, `select rollout_stage, pilot_hold from configurations where id = $1`, id).Scan(&s, &hold))
		return
	}
	if s, _ := stage(); s != "pilot" {
		t.Fatal("released before its time")
	}
	mustExec(t, ctx, a.DB, `update configurations set pilot_started_at = now() - interval '25 hours' where id = $1`, id)
	report(pilotDev, map[string]any{"id": part, "revision": 2, "type": "wifi", "state": "failed", "detail": "no adapter"})
	m.releaseDuePilots(ctx)
	if s, hold := stage(); s != "pilot" || hold != "1 pilot device failed" {
		t.Fatalf("a failed pilot: %s, %q", s, hold)
	}
	report(pilotDev, map[string]any{"id": part, "revision": 2, "type": "wifi", "state": "applied"})
	m.releaseDuePilots(ctx)
	if s, _ := stage(); s != "all" {
		t.Fatal("not released")
	}
	if o := section(otherDev)[part]; o.Revision != 2 || *o.SecretVersion != 2 {
		t.Fatalf("after the release: %+v", o)
	}
	var left int
	mustDo(t, a.DB.QueryRow(ctx, `select (select count(*) from configuration_everyone_parts where configuration_id = $1) +
		(select count(*) from configuration_pilot_devices where configuration_id = $1)`, id).Scan(&left))
	if left != 0 {
		t.Fatalf("%d rows of the ended pilot are left", left)
	}

	// Undo: a second pilot that adds a part, removes nothing, and changes the password goes back as a new revision.
	body := change("Office", "third password", map[string]any{"stage": "pilot", "percent": 100})
	body["parts"] = append(body["parts"].([]any), map[string]any{"type": "wifi", "settings": map[string]any{"ssid": "Guest", "security": "open"}})
	res = call(200, "PATCH", fmt.Sprintf("/configurations/%d", id), body)
	guest := partID(res, 1)
	if s := section(otherDev); len(s) != 2 || s[guest].Revision != 3 {
		t.Fatalf("100%% pilot: %+v", s)
	}
	res = call(200, "POST", fmt.Sprintf("/configurations/%d/rollout/undo", id), nil)
	if num(res["revision"]) != 4 || len(parts(res)) != 1 || partID(res, 0) != part || res["rollout"] != nil {
		t.Fatalf("undo: %s", lastBody)
	}
	sv := *section(otherDev)[part].SecretVersion
	if pw, ok := secret(otherDev, part, sv); !ok || pw != "second password" || sv <= 3 {
		t.Fatalf("after the undo: version %d, password %q", sv, pw)
	}
	call(409, "POST", fmt.Sprintf("/configurations/%d/rollout/undo", id), nil)

	// A copy has the parts and the stored password under its own ids, and no policy lists it.
	cp := call(201, "POST", fmt.Sprintf("/configurations/%d/copy", id), map[string]any{"name": "Copied " + stamp})
	if num(cp["id"]) == id || partID(cp, 0) == part || num(cp["used_by_count"]) != 0 || num(cp["revision"]) != 1 {
		t.Fatalf("copy: %s", lastBody)
	}
	call(409, "POST", fmt.Sprintf("/configurations/%d/copy", id), map[string]any{"name": "Copied " + stamp})
	call(400, "POST", fmt.Sprintf("/configurations/%d/copy", id), map[string]any{"name": ""})
	listed(num(cp["id"]))
	if pw, ok := secret(pilotDev, partID(cp, 0), 1); !ok || pw != "second password" {
		t.Fatalf("the copy's password: %q", pw)
	}

	// A new configuration can start as a pilot: the other device gets nothing until it is released.
	hard := call(201, "POST", "/configurations", map[string]any{"name": "Hardening " + stamp, "client_ids": []int64{clientID}, "mode": "report",
		"parts":   []any{map[string]any{"type": "hardening", "settings": map[string]any{"smb1_off": true}}},
		"rollout": map[string]any{"stage": "pilot", "group_id": groupID}})
	hid, hpart := num(hard["id"]), partID(hard, 0)
	listed(hid)
	if it, ok := section(pilotDev)[hpart]; !ok || it.Mode != "report" {
		t.Fatalf("report-only item: %+v", it)
	}
	if len(section(otherDev)) != 0 {
		t.Fatal("the other device got a new configuration that is on a pilot")
	}
	call(409, "POST", fmt.Sprintf("/configurations/%d/rollout/undo", hid), nil)

	// "differs" is its own state: counted and filtered apart from failures, and never an alert.
	report(pilotDev, map[string]any{"id": hpart, "revision": 1, "type": "hardening", "state": "differs", "mode": "report",
		"keys": []any{map[string]any{"key": "feature:smb1protocol", "state": "differs"}}})
	m.policies.clear()
	mustExec(t, ctx, a.DB, `update device_configurations set state_since = now() - interval '2 hours' where device_id = $1`, pilotDev)
	m.evalConfigAlert(ctx, pilotDev)
	var alerts int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and condition_key = 'configuration'`, pilotDev).Scan(&alerts))
	res = call(200, "GET", fmt.Sprintf("/configurations/%d", hid), nil)
	if n := res["devices"].(map[string]any); num(n["differs"]) != 1 || num(n["failed"]) != 0 || alerts != 0 {
		t.Fatalf("differs: %s, %d alerts", lastBody, alerts)
	}
	if res = call(200, "GET", fmt.Sprintf("/configurations/%d/devices?state=differs", hid), nil); num(res["total"]) != 1 {
		t.Fatalf("differs filter: %s", lastBody)
	}

	// BitLocker: no item goes to the agent; the server queues the job once, and follows what the device reports.
	bl := call(201, "POST", "/configurations", map[string]any{"name": "Encryption " + stamp, "client_ids": []int64{clientID},
		"parts": []any{map[string]any{"type": "bitlocker", "settings": map[string]any{}}}})
	blID, blPart := num(bl["id"]), partID(bl, 0)
	listed(blID)
	encryption := func(dev int64, doc string) {
		t.Helper()
		mustExec(t, ctx, a.DB, `update devices set encryption = $2::text::jsonb, encryption_at = now() where id = $1`, dev, doc)
	}
	const off = `{"supported": true, "volumes": [{"mount_point": "C:", "volume_type": "operating_system", "status": "fully_decrypted", "protection": "off", "protectors": []}],
		"readiness": {"mount_point": "C:", "state": "ready", "ready": true, "checks": []}}`
	const on = `{"supported": true, "volumes": [{"mount_point": "C:", "volume_type": "operating_system", "status": "fully_encrypted", "protection": "on",
		"protectors": ["tpm", "recovery_password"]}], "readiness": {"mount_point": "C:", "state": "protected", "ready": false, "checks": []}}`
	encryption(pilotDev, off)
	if len(section(pilotDev)) != 0 {
		t.Fatal("a bitlocker part was sent to the agent")
	}
	jobs := func() (n int) {
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from jobs where device_id = $1 and kind = $2 and source = 'policy'`, pilotDev, bitlockerJobKind).Scan(&n))
		return
	}
	state := func() (s string) {
		mustDo(t, a.DB.QueryRow(ctx, `select state from device_configurations where device_id = $1 and part_id = $2`, pilotDev, blPart).Scan(&s))
		return
	}
	m.sweepBitlocker(ctx)
	m.sweepBitlocker(ctx)
	if jobs() != 1 || state() != "in_progress" {
		t.Fatalf("%d jobs, state %s", jobs(), state())
	}
	mustExec(t, ctx, a.DB, `update jobs set status = 'failed', error = 'TPM is not ready', finished_at = now() where device_id = $1 and kind = $2`, pilotDev, bitlockerJobKind)
	m.sweepBitlocker(ctx)
	if jobs() != 1 || state() != "failed" {
		t.Fatalf("after a failure: %d jobs, state %s", jobs(), state())
	}
	// Refresh policy: the policy goes out although the device has it, its configurations run again, BitLocker is tried
	// without the wait, and the drive is read again.
	frames := func(dev int64) (types []string) {
		for {
			select {
			case b := <-conns[dev].send:
				var f struct {
					Type string `json:"type"`
				}
				_ = json.Unmarshal(b, &f)
				types = append(types, f.Type)
			default:
				return
			}
		}
	}
	m.pushPolicy(ctx, conns[pilotDev])
	frames(pilotDev)
	if m.pushPolicy(ctx, conns[pilotDev]); len(frames(pilotDev)) != 0 {
		t.Fatal("an unchanged policy was sent")
	}
	call(200, "POST", fmt.Sprintf("/devices/%d/actions", pilotDev), map[string]any{"action": "policy_refresh"})
	if f := frames(pilotDev); !slices.Contains(f, "policy") || !slices.Contains(f, "configurations_retry") || jobs() != 2 {
		t.Fatalf("Refresh policy: %v, %d jobs", f, jobs())
	}
	reads := func() (n int) {
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from jobs where device_id = $1 and kind = 'inventory' and payload = '{"sections": ["encryption"]}'`, pilotDev).Scan(&n))
		return
	}
	if reads() != 1 {
		t.Fatalf("%d reports of the drive asked for", reads())
	}
	// The report a refresh asked for counts without the wait, once: here the drive is ready only now.
	mustExec(t, ctx, a.DB, `update jobs set status = 'failed', error = 'TPM is not ready', finished_at = now() where device_id = $1 and kind = $2`, pilotDev, bitlockerJobKind)
	encryption(pilotDev, strings.Replace(strings.Replace(off, `"state": "ready", "ready": true`, `"state": "blocked", "ready": false`, 1),
		`"checks": []`, `"checks": [{"id": "tpm", "label": "TPM", "status": "fail", "detail": "Not ready.", "fix": ""}]`, 1))
	if err := m.recheckBitlocker(ctx, pilotDev); err != nil || jobs() != 2 || state() != "failed" {
		t.Fatalf("blocked: %v, %d jobs, state %s", err, jobs(), state())
	}
	// Acknowledged, it stays so when the configuration changes, and is a failure again for another reason.
	shown := func() string {
		t.Helper()
		if _, err := m.evalBitlocker(ctx, pilotDev, false); err != nil {
			t.Fatal(err)
		}
		n := call(200, "GET", fmt.Sprintf("/configurations/%d", blID), nil)["devices"].(map[string]any)
		row := call(200, "GET", fmt.Sprintf("/configurations/%d/devices?q=PILOT", blID), nil)["items"].([]any)[0].(map[string]any)
		return fmt.Sprintf("%v, %v failed, %v acknowledged", row["state"], n["failed"], n["acknowledged"])
	}
	call(200, "POST", fmt.Sprintf("/configurations/%d/acknowledge", blID), map[string]any{"device_ids": []int64{pilotDev}})
	if s := shown(); s != "acknowledged, 0 failed, 1 acknowledged" {
		t.Fatalf("acknowledged: %s", s)
	}
	changed := call(200, "PATCH", fmt.Sprintf("/configurations/%d", blID), map[string]any{
		"parts": []any{map[string]any{"id": blPart, "type": "bitlocker", "settings": map[string]any{"method": "XtsAes256"}}}})
	if s := shown(); num(changed["revision"]) != 2 || s != "acknowledged, 0 failed, 1 acknowledged" {
		t.Fatalf("after a new revision: %s", s)
	}
	mustExec(t, ctx, a.DB, `update devices set encryption = replace(encryption::text, 'Not ready.', 'No TPM was found.')::jsonb where id = $1`, pilotDev)
	if s := shown(); s != "failed, 1 failed, 0 acknowledged" {
		t.Fatalf("another reason: %s", s)
	}
	encryption(pilotDev, off)
	if m.noteEncryptionReport(ctx, pilotDev); jobs() != 3 || state() != "in_progress" {
		t.Fatalf("the report after a refresh: %d jobs, state %s", jobs(), state())
	}
	mustExec(t, ctx, a.DB, `update jobs set status = 'failed', error = 'TPM is not ready', finished_at = now() where device_id = $1 and kind = $2`, pilotDev, bitlockerJobKind)
	encryption(pilotDev, off)
	if m.noteEncryptionReport(ctx, pilotDev); jobs() != 3 || state() != "failed" {
		t.Fatalf("a later report waits again: %d jobs, state %s", jobs(), state())
	}
	if _, err := m.evalBitlocker(ctx, pilotDev, true); err != nil || jobs() != 4 {
		t.Fatalf("Retry: %v, %d jobs", err, jobs())
	}
	// For a policy: its online devices, and how many are offline.
	waitFor := func(dev int64) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if slices.Contains(frames(dev), "policy") {
				return
			}
		}
		t.Fatalf("device %d got no policy", dev)
	}
	frames(pilotDev)
	frames(otherDev)
	m.hub.remove(conns[otherDev])
	if res := call(200, "POST", fmt.Sprintf("/policies/%d/refresh", policyID), nil); num(res["sent"]) != 1 || num(res["offline"]) != 2 {
		t.Fatalf("refresh of a policy: %s", lastBody)
	}
	waitFor(pilotDev)
	res = call(200, "POST", "/devices/bulk", map[string]any{"device_ids": []int64{pilotDev, otherDev}, "action": "policy_refresh"})
	if num(res["done"]) != 1 || len(res["failed"].([]any)) != 1 || !strings.Contains(lastBody, "offline") {
		t.Fatalf("bulk refresh: %s", lastBody)
	}
	waitFor(pilotDev)
	call(409, "POST", fmt.Sprintf("/devices/%d/actions", otherDev), map[string]any{"action": "policy_refresh"})
	call(404, "POST", "/policies/999999999/refresh", nil)
	m.hub.add(conns[otherDev])
	mustExec(t, ctx, a.DB, `update jobs set status = 'success', finished_at = now() where device_id = $1 and kind = $2 and status <> 'failed'`, pilotDev, bitlockerJobKind)
	encryption(pilotDev, on)
	m.noteEncryptionReport(ctx, pilotDev)
	if state() != "applied" || jobs() != 4 {
		t.Fatalf("protected: %d jobs, state %s", jobs(), state())
	}
	// The agent's own report never touches the part, and a part that no longer applies leaves no row.
	report(pilotDev)
	if state() != "applied" {
		t.Fatal("the agent's report removed the server's row")
	}
	res = call(200, "GET", fmt.Sprintf("/devices/%d/configurations", pilotDev), nil)
	if it := res["items"].([]any); len(it) != 1 || it[0].(map[string]any)["state"] != "applied" {
		t.Fatalf("device view: %s", lastBody)
	}

	// Compliance: the pilot device is encrypted; the rest it has not reported is unknown, until it is excused.
	res = call(200, "GET", fmt.Sprintf("/devices/%d/compliance", pilotDev), nil)
	check := func(id string) map[string]any {
		for _, c := range res["checks"].([]any) {
			if c.(map[string]any)["id"] == id {
				return c.(map[string]any)
			}
		}
		return nil
	}
	if check("encryption")["state"] != "pass" || check("windows")["state"] != "pass" || check("configurations")["state"] != "pass" ||
		check("firewall")["state"] != "unknown" || res["state"] != "unknown" {
		t.Fatalf("compliance: %s", lastBody)
	}
	mustExec(t, ctx, a.DB, `update devices set inventory = jsonb_build_object('system', '{"firewall": {"running": true, "profiles": {"domain": true, "private": true, "public": false}, "products": []}}'::jsonb),
		av = '{"status": {"antivirus_enabled": true, "realtime_enabled": true, "signature_age_days": 0}}', av_reported_at = now(), av_report_due_at = now() + interval '4 hours', patch_summary = jsonb_build_object('last_scan_at', now()) where id = $1`, pilotDev)
	mustExec(t, ctx, a.DB, `insert into device_patches(device_id, kind, update_id, title, status, severity, missing_since)
		values($1, 'os', 'u1', 'An old update', 'pending', 'critical', now() - interval '20 days'), ($1, 'os', 'u2', 'A new one', 'pending', 'critical', now())`, pilotDev)
	res = call(200, "GET", fmt.Sprintf("/devices/%d/compliance", pilotDev), nil)
	if check("firewall")["state"] != "fail" || check("updates")["state"] != "fail" || !strings.Contains(check("updates")["detail"].(string), "1 critical") ||
		check("antivirus")["state"] != "pass" || res["state"] != "fail" {
		t.Fatalf("compliance: %s", lastBody)
	}
	exc := fmt.Sprintf("/devices/%d/compliance/firewall/exception", pilotDev)
	call(400, "PUT", exc, map[string]any{"reason": ""})
	call(400, "PUT", exc, map[string]any{"reason": "Lab", "until": "2020-01-01"})
	// Today as the last day would bring the device back tomorrow.
	var today string
	if err := a.DB.QueryRow(ctx, `select current_date::text`).Scan(&today); err != nil {
		t.Fatal(err)
	}
	call(400, "PUT", exc, map[string]any{"reason": "Lab", "until": today})
	if !strings.Contains(lastBody, "must be after today") {
		t.Fatalf("an excuse until today: %s", lastBody)
	}
	call(404, "PUT", fmt.Sprintf("/devices/%d/compliance/tpm/exception", pilotDev), map[string]any{"reason": "Lab"})
	res = call(200, "PUT", exc, map[string]any{"reason": "Lab network", "until": time.Now().AddDate(1, 0, 0).Format("2006-01-02")})
	if check("firewall")["state"] != "excepted" || check("firewall")["exception"].(map[string]any)["reason"] != "Lab network" || res["state"] != "fail" {
		t.Fatalf("exception: %s", lastBody)
	}
	mustExec(t, ctx, a.DB, `update device_patches set status = 'installed' where device_id = $1`, pilotDev)
	if res = call(200, "GET", fmt.Sprintf("/devices/%d/compliance", pilotDev), nil); res["state"] != "pass" {
		t.Fatalf("excused and patched: %s", lastBody)
	}
	res = call(200, "GET", fmt.Sprintf("/compliance/summary?client_id=%d", clientID), nil)
	if d := res["devices"].(map[string]any); num(d["total"]) != 3 || num(d["pass"]) != 1 || num(d["unknown"]) != 2 {
		t.Fatalf("summary: %s", lastBody)
	}
	res = call(200, "GET", fmt.Sprintf("/compliance/devices?client_id=%d&check=firewall&state=excepted", clientID), nil)
	if num(res["total"]) != 1 {
		t.Fatalf("devices by check: %s", lastBody)
	}
	call(400, "GET", "/compliance/devices?state=excepted", nil)
	mustExec(t, ctx, a.DB, `update compliance_exceptions set until = current_date - 1 where device_id = $1`, pilotDev)
	if res = call(200, "GET", fmt.Sprintf("/devices/%d/compliance", pilotDev), nil); check("firewall")["state"] != "fail" || check("firewall")["exception"] != nil {
		t.Fatalf("an exception that ended still counts: %s", lastBody)
	}
	// It says so, on the device and in the list, and excusing the device again without an end lasts.
	if x, _ := check("firewall")["ended_exception"].(map[string]any); x["reason"] != "Lab network" || x["until"] == nil {
		t.Fatalf("the exception that ended is not shown: %s", lastBody)
	}
	call(200, "GET", fmt.Sprintf("/compliance/devices?client_id=%d&check=firewall&state=fail", clientID), nil)
	if !strings.Contains(lastBody, `"ended_exceptions":{"firewall":{`) {
		t.Fatalf("the exception that ended is not listed: %s", lastBody)
	}
	res = call(200, "PUT", exc, map[string]any{"reason": "Lab network"})
	if check("firewall")["state"] != "excepted" || check("firewall")["ended_exception"] != nil || check("firewall")["exception"].(map[string]any)["until"] != nil {
		t.Fatalf("excused again without an end: %s", lastBody)
	}
	call(200, "DELETE", exc, nil)
	call(404, "DELETE", exc, nil)

	// A configuration counts from the moment a policy gives it to the device, not only once the device has reported it.
	wifi := func(name string) (int64, int64) {
		c := call(201, "POST", "/configurations", map[string]any{"name": name, "client_ids": []int64{clientID}, "parts": []any{
			map[string]any{"type": "wifi", "settings": map[string]any{"ssid": name[:12], "security": "wpa2_personal"}, "secrets": map[string]any{"password": "a password"}}}})
		return num(c["id"]), partID(c, 0)
	}
	first, firstPart := wifi("Check first " + stamp)
	second, secondPart := wifi("Check second " + stamp)
	old := newDevice("OLD")
	mustExec(t, ctx, a.DB, `update devices set agent_version = '0.1.43', online = false where id = $1`, old)
	expect := func(what string, dev int64, state, detail string) {
		t.Helper()
		res = call(200, "GET", fmt.Sprintf("/devices/%d/compliance", dev), nil)
		if c := check("configurations"); c["state"] != state || !strings.Contains(c["detail"].(string), detail) {
			t.Fatalf("%s: %v; want %s, %q", what, c, state, detail)
		}
	}
	listed()
	expect("none", pilotDev, "not_applicable", "No configuration applies")
	listed(first, second)
	both := "Not applied yet: Check first " + stamp + ", Check second " + stamp
	expect("not reported yet", pilotDev, "unknown", both)
	expect("an agent that is too old", old, "unknown", both)
	secondIs := func(state string) {
		t.Helper()
		report(pilotDev, map[string]any{"id": firstPart, "revision": 1, "type": "wifi", "state": "applied"},
			map[string]any{"id": secondPart, "revision": 1, "type": "wifi", "state": state})
	}
	for _, c := range []struct{ state, want, detail string }{
		{"waiting_restart", "unknown", "Not applied yet: Check second"},
		{"failed", "fail", "Failed: Check second"},
		{"waiting_sign_in", "pass", "All are applied"},
		{"applied", "pass", "All are applied"},
	} {
		secondIs(c.state)
		expect(c.state, pilotDev, c.want, c.detail)
	}
	// Acknowledging a failure leaves the device not compliant; excusing that failure does not, until it fails for another
	// reason. The compliance report says why.
	fails := func(detail string) {
		t.Helper()
		report(pilotDev, map[string]any{"id": firstPart, "revision": 1, "type": "wifi", "state": "applied"},
			map[string]any{"id": secondPart, "revision": 1, "type": "wifi", "state": "failed", "detail": detail})
	}
	ack := func(code int, extra map[string]any) {
		t.Helper()
		body := map[string]any{"device_ids": []int64{pilotDev}}
		maps.Copy(body, extra)
		call(code, "POST", fmt.Sprintf("/configurations/%d/acknowledge", second), body)
	}
	fails("Access is denied")
	ack(200, map[string]any{"note": "Known"})
	expect("acknowledged only", pilotDev, "fail", "Failed: Check second")
	ack(400, map[string]any{"excuse": true})
	everyone := who
	who = &auth.User{ID: userID, Name: "Editor", Perms: map[string]bool{"automation.edit": true, "devices.view": true}, AllClients: true}
	ack(403, map[string]any{"excuse": true, "note": "Windows refuses the change"})
	who = everyone
	ack(200, map[string]any{"excuse": true, "note": "Windows refuses the change"})
	expect("excused", pilotDev, "excepted", "apart from excused failures")
	if x, _ := check("configurations")["excused"].([]any); len(x) != 1 || x[0].(map[string]any)["reason"] != "Windows refuses the change" ||
		x[0].(map[string]any)["detail"] != "Access is denied" || res["state"] != "pass" && check("firewall")["state"] == "pass" {
		t.Fatalf("the excused failure: %s", lastBody)
	}
	// Acknowledging again without saying whether to excuse changes neither the excuse nor its reason.
	ack(200, nil)
	expect("acknowledged again", pilotDev, "excepted", "apart from excused failures")
	if !strings.Contains(lastBody, "Windows refuses the change") {
		t.Fatalf("the reason is gone: %s", lastBody)
	}
	// A server or agent update reports the same failure again, and a new revision does not bring it back either.
	fails("Access is denied")
	expect("the same failure again", pilotDev, "excepted", "apart from excused failures")
	fails("The disk is full")
	expect("another reason", pilotDev, "fail", "Failed: Check second")
	ack(200, nil)
	expect("another reason, only acknowledged", pilotDev, "fail", "Failed: Check second")
	fails("Access is denied")
	expect("the excused reason again", pilotDev, "excepted", "apart from excused failures")
	ack(200, map[string]any{"excuse": false, "note": "Counts again"})
	expect("the excuse taken back", pilotDev, "fail", "Failed: Check second")
	ack(200, map[string]any{"excuse": true, "note": "Windows refuses the change"})
	secondIs("applied")
	expect("it applied", pilotDev, "pass", "All are applied")
	fails("Access is denied")
	expect("the excuse ended when it applied", pilotDev, "fail", "Failed: Check second")
	secondIs("applied")
	// Changed since: the earlier revision does not count.
	mustExec(t, ctx, a.DB, `update configurations set revision = 2 where id = $1`, first)
	m.policies.clear()
	expect("an earlier revision", pilotDev, "unknown", "Not applied yet: Check first")
	// No longer given to the device: what it still reports does not count.
	secondIs("failed")
	listed(first)
	expect("a failed one that was taken away", pilotDev, "unknown", "Not applied yet: Check first")

	// A technician of another client sees none of it.
	who = &auth.User{ID: userID, Name: "Limited", Perms: map[string]bool{"devices.view": true}, ClientIDs: []int64{otherClient}}
	if res = call(200, "GET", "/compliance/summary", nil); num(res["devices"].(map[string]any)["total"]) != 0 {
		t.Fatalf("limited summary: %s", lastBody)
	}
	who = &auth.User{ID: userID, Name: "Pilot test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}

	listed()
	m.sweepBitlocker(ctx)
	var rows int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from device_configurations where device_id = $1 and type = 'bitlocker'`, pilotDev).Scan(&rows))
	if rows != 0 {
		t.Fatal("a part that no longer applies left its row")
	}
}
