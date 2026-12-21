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
)

// TestConfigurationsStage2 drives the server side of the stage 2 types: wallpaper parts name library files (checked
// against the configuration's clients, filled in per device, a new version changing the policy without a new
// revision, the file kept from deletion), registry parts refused at typed and protected places, and per-type agent
// support.
func TestConfigurationsStage2(t *testing.T) {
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
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Stage2 A '||$1) returning id`, stamp).Scan(&clientA))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Stage2 B '||$1) returning id`, stamp).Scan(&clientB))
	newDevice := func(client int64, name string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
			values($1, 's2-'||$2||$3, 'x', $3, 'approved', true, '0.1.44', 'windows') returning id`, client, stamp, name).Scan(&id))
		return id
	}
	devA, devB := newDevice(clientA, "S2-A-"+stamp), newDevice(clientB, "S2-B-"+stamp)
	connA := &agentConn{deviceID: devA, clientID: clientA, approved: true, version: "0.1.44",
		caps: map[string]bool{"configurations": true, "config.wallpaper": true, "config.registry": true},
		send: make(chan []byte, 256), done: make(chan struct{})}
	m.hub.add(connA)
	newFile := func(name, fileName string, all bool, clients ...int64) (int64, int64) {
		var fid, vid int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into library_files(name, file_name, all_clients) values($1, $2, $3) returning id`,
			name+" "+stamp, stamp+"-"+fileName, all).Scan(&fid))
		for _, c := range clients {
			mustExec(t, ctx, a.DB, `insert into library_file_clients(file_id, client_id) values($1, $2)`, fid, c)
		}
		mustDo(t, a.DB.QueryRow(ctx, `insert into library_versions(file_id, version, sha256, size) values($1, 1, repeat('a', 64), 1000) returning id`,
			fid).Scan(&vid))
		mustExec(t, ctx, a.DB, `update library_files set current_version_id = $2 where id = $1`, fid, vid)
		return fid, vid
	}
	imgA, _ := newFile("Wallpaper A", "wall.jpg", false, clientA)
	imgAll, imgAllV1 := newFile("Lock", "lock.png", true)
	notImage, _ := newFile("Tool", "tool.exe", true)

	var policyID int64
	t.Cleanup(func() {
		ctx := context.Background()
		for _, d := range []int64{devA, devB} {
			_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, d)
		}
		_, _ = a.DB.Exec(ctx, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'configuration' and summary like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from configurations where name like '%'||$1`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from library_files where name like '%'||$1`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from device_folders where client_id = any($1)`, []int64{clientA, clientB})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{clientA, clientB})
	})

	admin := &auth.User{ID: userID, Name: "Stage2 test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), admin)))
		})
	})
	r.Route("/configurations", m.mountConfigurations)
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
	wallpaper := func(desktop, lock int64) map[string]any {
		s := map[string]any{}
		if desktop > 0 {
			s["desktop"] = map[string]any{"file": map[string]any{"file_id": desktop}, "style": "fit"}
		}
		if lock > 0 {
			s["lock_screen"] = map[string]any{"file": map[string]any{"file_id": lock}}
		}
		return map[string]any{"type": "wallpaper", "settings": s}
	}

	// The file must be an image available to every client of the configuration.
	code, _ := call("POST", "/configurations", map[string]any{"name": "Look " + stamp, "all_clients": true, "parts": []any{wallpaper(imgA, 0)}})
	if code != 400 || !strings.Contains(lastBody, "not available to all clients") {
		t.Fatalf("file of one client in an all-clients configuration: %d %s", code, lastBody)
	}
	code, _ = call("POST", "/configurations", map[string]any{"name": "Look " + stamp, "client_ids": []int64{clientA, clientB},
		"parts": []any{wallpaper(imgA, 0)}})
	if code != 400 || !strings.Contains(lastBody, "not available to every client") {
		t.Fatalf("file of client A in an A+B configuration: %d %s", code, lastBody)
	}
	code, _ = call("POST", "/configurations", map[string]any{"name": "Look " + stamp, "all_clients": true, "parts": []any{wallpaper(0, notImage)}})
	if code != 400 || !strings.Contains(lastBody, "is not an image") {
		t.Fatalf("not an image: %d %s", code, lastBody)
	}
	// Registry parts never write typed or protected places.
	code, _ = call("POST", "/configurations", map[string]any{"name": "Reg " + stamp, "all_clients": true, "parts": []any{map[string]any{
		"type": "registry", "settings": map[string]any{"hive": "machine", "values": []any{map[string]any{
			"path": `SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP`, "name": "LockScreenImagePath", "type": "sz", "data": "x"}}}}}})
	if code != 400 || !strings.Contains(lastBody, "use the wallpaper type") {
		t.Fatalf("typed place: %d %s", code, lastBody)
	}

	code, res := call("POST", "/configurations", map[string]any{"name": "Look " + stamp, "client_ids": []int64{clientA},
		"parts": []any{wallpaper(imgA, imgAll), map[string]any{"type": "time", "settings": map[string]any{"time_zone": "UTC"}}}})
	if code != 201 {
		t.Fatalf("create: %d %s", code, lastBody)
	}
	lookID := int64(res["id"].(float64))
	parts := res["parts"].([]any)
	wpPart := int64(parts[0].(map[string]any)["id"].(float64))
	timePart := int64(parts[1].(map[string]any)["id"].(float64))
	if parts[0].(map[string]any)["scope"] != "user" || fmt.Sprint(res["types"]) != "[wallpaper time]" {
		t.Fatalf("row: %s", lastBody)
	}
	// Widening the configuration to client B is refused while its image is client A's.
	code, _ = call("PATCH", fmt.Sprintf("/configurations/%d", lookID), map[string]any{"client_ids": []int64{clientA, clientB}})
	if code != 400 || !strings.Contains(lastBody, "not available to every client") {
		t.Fatalf("widen: %d %s", code, lastBody)
	}

	cfgJSON, _ := json.Marshal(map[string]any{"configurations": []map[string]any{{"id": "w", "configuration_id": lookID}}})
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config, device_class) values('Stage2 policy '||$1, $2::text::jsonb, 'all') returning id`,
		stamp, string(cfgJSON)).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position)
		select f.id, $1, -1 from device_folders f where f.client_id = any($2) and f.kind = 'client'`, policyID, []int64{clientA, clientB})

	type item struct {
		ID       int64          `json:"id"`
		Scope    string         `json:"scope"`
		Settings map[string]any `json:"settings"`
	}
	section := func(dev int64) ([]item, uint64, *effectivePolicy) {
		t.Helper()
		ep, err := m.resolvePolicy(ctx, dev)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(ep.AgentCfg["configurations"])
		var sec struct {
			Items []item `json:"items"`
		}
		mustDo(t, json.Unmarshal(raw, &sec))
		return sec.Items, uint64(ep.AgentVer), ep
	}
	items, ver1, ep := section(devA)
	if len(items) != 1 || items[0].ID != wpPart || items[0].Scope != "user" {
		t.Fatalf("device A items: %+v", items)
	}
	lock := items[0].Settings["lock_screen"].(map[string]any)["file"].(map[string]any)
	if int64(lock["version_id"].(float64)) != imgAllV1 || lock["sha256"] != strings.Repeat("a", 64) || lock["size"].(float64) != 1000 ||
		!strings.HasSuffix(lock["name"].(string), "lock.png") {
		t.Fatalf("filled-in file: %v", lock)
	}
	if _, rp := ep.partFor(timePart); rp == nil || !rp.Unsupported {
		t.Fatalf("time part on an agent without config.time: %+v", rp)
	}
	// A new version of the image reaches devices without a new revision.
	var v2 int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into library_versions(file_id, version, sha256, size) values($1, 2, repeat('b', 64), 2000) returning id`, imgAll).Scan(&v2))
	mustExec(t, ctx, a.DB, `update library_files set current_version_id = $2 where id = $1`, imgAll, v2)
	items, ver2, _ := section(devA)
	lock = items[0].Settings["lock_screen"].(map[string]any)["file"].(map[string]any)
	if int64(lock["version_id"].(float64)) != v2 || ver2 == ver1 {
		t.Fatalf("new version: %v (policy %d -> %d)", lock, ver1, ver2)
	}
	if code, res = call("GET", fmt.Sprintf("/configurations/%d", lookID), nil); res["revision"].(float64) != 1 {
		t.Fatalf("a new file version made a revision: %v", res["revision"])
	}
	// The image leaves client A: the part is not sent and shows failed on the device.
	mustExec(t, ctx, a.DB, `delete from library_file_clients where file_id = $1`, imgA)
	mustExec(t, ctx, a.DB, `insert into library_file_clients(file_id, client_id) values($1, $2)`, imgA, clientB)
	m.policies.clear()
	items, _, ep = section(devA)
	if len(items) != 0 {
		t.Fatalf("an image not available to the client was sent: %+v", items)
	}
	_, rp := ep.partFor(wpPart)
	rc := ep.configFor(lookID)
	if st, detail := cfgDeviceState(rc, rp, nil); st != "failed" || detail != "the image is not available to this client" {
		t.Fatalf("device state: %s %s", st, detail)
	}
	// A rename is not refused because the image's scope narrowed since; a change of clients is.
	if code, _ = call("PATCH", fmt.Sprintf("/configurations/%d", lookID), map[string]any{"name": "Look renamed " + stamp}); code != 200 {
		t.Fatalf("rename after the image's scope narrowed: %d %s", code, lastBody)
	}
	if code, _ = call("PATCH", fmt.Sprintf("/configurations/%d", lookID), map[string]any{"client_ids": []int64{clientA}, "all_clients": false,
		"parts": []any{wallpaper(imgA, imgAll), map[string]any{"id": timePart}}}); code != 400 {
		t.Fatalf("parts saved with an image the client cannot have: %d %s", code, lastBody)
	}
	// Library files a configuration uses are listed as used, which keeps them from being deleted.
	uses, err := m.libraryUses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if u := uses[imgAll]; len(u) != 1 || u[0].Kind != "configuration" || u[0].ID != lookID || u[0].Detail != "lock screen image" {
		t.Fatalf("library uses: %+v", u)
	}
	// Device states for the stage 2 waiting states.
	data, _ := json.Marshal(map[string]any{"items": []any{map[string]any{"id": wpPart, "configuration_id": lookID, "revision": 1, "type": "wallpaper",
		"state": "waiting_download"}}})
	mustExec(t, ctx, a.DB, `insert into library_file_clients(file_id, client_id) values($1, $2)`, imgA, clientA)
	m.policies.clear()
	mustDo(t, m.ingestConfigurations(ctx, connA, data))
	var state string
	mustDo(t, a.DB.QueryRow(ctx, `select state from device_configurations where device_id = $1 and part_id = $2`, devA, wpPart).Scan(&state))
	code, res = call("GET", fmt.Sprintf("/configurations/%d", lookID), nil)
	if state != "waiting_download" || res["devices"].(map[string]any)["waiting"].(float64) != 1 {
		t.Fatalf("waiting_download: %s %v", state, res["devices"])
	}
	// The images are library files: the library inventory section lists them, and they are stored as the
	// configuration's.
	libData, _ := json.Marshal(map[string]any{"folder": map[string]any{"state": "ok"}, "files": []any{
		map[string]any{"file_id": imgA, "version_id": 1, "state": "present", "sources": []string{}},
		map[string]any{"file_id": imgAll, "version_id": v2, "state": "downloading", "sources": []string{}}}})
	mustDo(t, m.ingestLibrary(ctx, connA, libData))
	var kept int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from device_library_files where device_id = $1 and 'configuration' = any(sources)`, devA).Scan(&kept))
	if kept != 2 {
		t.Fatalf("configuration images in the library report: %d", kept)
	}
	// A part the agent leaves out of its report (a script that has not run at this revision, 16.8) is pending, not
	// removed.
	empty, _ := json.Marshal(map[string]any{"items": []any{}})
	mustDo(t, m.ingestConfigurations(ctx, connA, empty))
	code, res = call("GET", fmt.Sprintf("/configurations/%d/devices", lookID), nil)
	if code != 200 || res["total"].(float64) != 1 {
		t.Fatalf("devices: %d %s", code, lastBody)
	}
	row := res["items"].([]any)[0].(map[string]any)
	if p := row["parts"].([]any)[0].(map[string]any); p["state"] != "pending" || row["state"] != "pending" {
		t.Fatalf("unreported part: %v", row)
	}

	// Deleting waits while devices still undo it.
	report := func(items ...any) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"items": items})
		mustDo(t, m.ingestConfigurations(ctx, connA, data))
	}
	report(map[string]any{"id": wpPart, "configuration_id": lookID, "revision": 1, "type": "wallpaper", "state": "applied"})
	mustExec(t, ctx, a.DB, `update policies set config = '{}'::jsonb where id = $1`, policyID)
	m.policies.clear()
	code, res = call("DELETE", fmt.Sprintf("/configurations/%d", lookID), nil)
	if code != 409 || res["code"] != "StillRemoving" || res["fields"].(map[string]any)["devices"].(float64) != 1 {
		t.Fatalf("delete before the device reported the removal: %d %s", code, lastBody)
	}
	report(map[string]any{"id": wpPart, "configuration_id": lookID, "revision": 1, "type": "wallpaper", "state": "removing"})
	if code, _ = call("DELETE", fmt.Sprintf("/configurations/%d", lookID), nil); code != 409 {
		t.Fatalf("delete while removing: %d %s", code, lastBody)
	}
	report()
	if code, _ = call("DELETE", fmt.Sprintf("/configurations/%d", lookID), nil); code != 200 {
		t.Fatalf("delete once removed: %d %s", code, lastBody)
	}

	// Size: a configuration takes at most 1 MiB, and a device's section at most 3 MiB, so its policy frame stays under
	// the agent's 4 MiB limit.
	scripts := func(n int) []any {
		out := []any{}
		for i := 0; i < n; i++ {
			out = append(out, map[string]any{"type": "script", "settings": map[string]any{"run_as": "system",
				"detect": strings.Repeat("x", 65000), "fix": "exit 0"}})
		}
		return out
	}
	if code, _ = call("POST", "/configurations", map[string]any{"name": "Too big " + stamp, "all_clients": true, "parts": scripts(17)}); code != 400 ||
		!strings.Contains(lastBody, "at most 1 MiB") {
		t.Fatalf("over 1 MiB: %d %s", code, lastBody)
	}
	devBig := newDevice(clientA, "S2-BIG-"+stamp)
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from devices where id = $1`, devBig) })
	m.hub.add(&agentConn{deviceID: devBig, clientID: clientA, approved: true, version: "0.1.44",
		caps: map[string]bool{"configurations": true, "config.script": true}, send: make(chan []byte, 16), done: make(chan struct{})})
	var big []map[string]any
	for i := 0; i < 5; i++ {
		code, res = call("POST", "/configurations", map[string]any{"name": fmt.Sprintf("Big %d %s", i, stamp), "all_clients": true, "parts": scripts(15)})
		if code != 201 {
			t.Fatalf("big %d: %d %s", i, code, lastBody)
		}
		big = append(big, map[string]any{"id": fmt.Sprintf("b%d", i), "configuration_id": res["id"]})
	}
	over, _ := json.Marshal(map[string]any{"configurations": big})
	mustExec(t, ctx, a.DB, `update devices set policy_overrides = $2::text::jsonb where id = $1`, devBig, string(over))
	epBig, err := m.resolvePolicy(ctx, devBig)
	if err != nil {
		t.Fatal(err)
	}
	frame, _ := json.Marshal(map[string]any{"type": "policy", "version": epBig.AgentVer, "config": epBig.AgentCfg})
	sent, held := 0, 0
	for _, rc := range epBig.Configs {
		for _, rp := range rc.Parts {
			if rp.Sent() {
				sent++
			} else if rp.Problem == cfgTooLarge {
				held++
			}
		}
	}
	if len(frame) >= 4<<20 || sent < 15 || held == 0 || sent+held != 75 {
		t.Fatalf("policy frame %d bytes, %d parts sent, %d held back", len(frame), sent, held)
	}
	if !epBig.Configs[0].Parts[14].Sent() || epBig.Configs[4].Parts[14].Sent() {
		t.Fatal("the strongest parts are not the ones kept")
	}
	_ = devB
}
