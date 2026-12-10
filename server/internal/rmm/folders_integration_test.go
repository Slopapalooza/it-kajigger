//go:build integration

// Device folders and layered policies against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'Folder' -v
//
// TestFolderMigrationKeepsEffectivePolicies also needs an UNMIGRATED copy (from before 0130) named
// kajigger_cr_folders_pre next to the test database, and KAJIGGER_FOLDERS_MIGRATION=1. It migrates that copy, so
// recreate it (createdb -T kajigger_features kajigger_cr_folders_pre) before running it again.
package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// testFolder makes a folder under a client's root with these policies (top first) and returns its id.
func testFolder(t *testing.T, ctx context.Context, m *module, clientID int64, name string, replace bool, policyIDs ...int64) int64 {
	t.Helper()
	var id int64
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name, replace_inherited)
		values($1, (select id from device_folders where client_id = $1 and kind = 'client'), 'folder', $2, $3) returning id`,
		clientID, name, replace).Scan(&id))
	for i, p := range policyIDs {
		mustExec(t, ctx, m.a.DB, `insert into folder_policies(folder_id, policy_id, position) values($1,$2,$3)`, id, p, i)
	}
	t.Cleanup(func() {
		_, _ = m.a.DB.Exec(context.Background(), `update devices set folder_id = null where folder_id = $1`, id)
		_, _ = m.a.DB.Exec(context.Background(), `delete from device_folders where id = $1`, id)
	})
	return id
}

func mustExec(t *testing.T, ctx context.Context, q interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, sql string, args ...any) {
	t.Helper()
	if _, err := q.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

func adminRequest(method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	u := &auth.User{ID: 1, Name: "Folder test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	return r.WithContext(auth.WithUser(r.Context(), u))
}

// The old resolver (before 0130): the device's own policy, else its client's default for its class, else the global
// default; then its overrides.
const oldDevicePolicyID = `coalesce(
	(select p.id from policies p where p.id = d.policy_id and p.enabled),
	(select cp.policy_id from client_policies cp join policies p on p.id = cp.policy_id and p.enabled
		where cp.client_id = d.client_id and cp.device_class = ` + deviceClassSQL + `),
	(select p.id from policies p where p.is_default and p.enabled and p.device_class = ` + deviceClassSQL + `))`

func (m *module) oldResolve(ctx context.Context, deviceID int64) (*effectivePolicy, error) {
	var policyID *int64
	var rawOverrides []byte
	var osFamily, arch string
	if err := m.a.DB.QueryRow(ctx, `select `+oldDevicePolicyID+`, d.policy_overrides, d.os_family, coalesce(d.arch, '')
		from devices d where d.id = $1`, deviceID).Scan(&policyID, &rawOverrides, &osFamily, &arch); err != nil {
		return nil, err
	}
	merged := map[string]any{}
	if policyID != nil {
		var err error
		if merged, err = m.chainConfig(ctx, *policyID); err != nil {
			return nil, err
		}
	}
	var overrides map[string]any
	if json.Unmarshal(rawOverrides, &overrides) == nil && len(overrides) > 0 {
		merged = mergeConfig(merged, overrides)
	}
	ep, err := m.buildEffective(ctx, deref64(policyID), "", merged)
	if err != nil {
		return nil, err
	}
	m.applyRemote(ctx, ep, deviceID, osFamily, arch)
	return ep, nil
}

// Every device keeps exactly the same effective policy (merged config and what its agent is sent) across 0130, on a
// copy of real data plus edge cases: parent chains, a device policy that is disabled, client defaults for two
// classes, a class without any default, and device overrides.
func TestFolderMigrationKeepsEffectivePolicies(t *testing.T) {
	if os.Getenv("KAJIGGER_FOLDERS_MIGRATION") != "1" {
		t.Skip("set KAJIGGER_FOLDERS_MIGRATION=1 and create kajigger_cr_folders_pre (an unmigrated copy)")
	}
	u, err := url.Parse(testApp.Cfg.DatabaseURL)
	mustDo(t, err)
	u.Path = "/kajigger_cr_folders_pre"
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, u.String())
	mustDo(t, err)
	defer pool.Close()
	var migrated bool
	mustDo(t, pool.QueryRow(ctx, `select exists(select 1 from schema_migrations where name = '0130_device_folders.sql')`).Scan(&migrated))
	if migrated {
		t.Fatal("kajigger_cr_folders_pre is already migrated; recreate it from kajigger_features")
	}
	m := &module{a: &app.App{Cfg: testApp.Cfg, DB: pool, Vault: testApp.Vault}, started: time.Now(), hub: newHub(),
		policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}

	// Edge cases, written in the old model.
	stamp := time.Now().Format("150405")
	policy := func(name, class string, parent *int64, enabled bool, cfg string) int64 {
		var id int64
		mustDo(t, pool.QueryRow(ctx, `insert into policies(name, device_class, parent_id, enabled, config) values($1,$2,$3,$4,$5::text::jsonb) returning id`,
			name+" "+stamp, class, parent, enabled, cfg).Scan(&id))
		return id
	}
	base := policy("Mig base", "windows_workstation", nil, true,
		`{"patching":{"enabled":true,"defer_days":3,"approvals":{"critical":"approve","low":"manual"}},"conditions":[{"id":"c1","name":"CPU","type":"cpu","params":{"threshold":90},"severity":"major"}],"third_party":{"exclude":["a","b"]}}`)
	child := policy("Mig child", "windows_workstation", &base, true,
		`{"patching":{"defer_days":7,"approvals":{"low":"approve"}},"conditions":[{"id":"c2","name":"Disk","type":"disk_free","params":{"percent":10},"severity":"minor"}],"third_party":{"exclude":["c"]}}`)
	server := policy("Mig server", "windows_server", nil, true, `{"patching":{"enabled":false},"tray":{"company_name":"Mig"}}`)
	disabled := policy("Mig disabled", "windows_workstation", nil, false, `{"patching":{"defer_days":30}}`)
	client := func(name string) int64 {
		var id int64
		mustDo(t, pool.QueryRow(ctx, `insert into clients(name) values($1) returning id`, name+" "+stamp).Scan(&id))
		return id
	}
	cx, cy, cz := client("Mig X"), client("Mig Y"), client("Mig Z")
	mustExec(t, ctx, pool, `insert into client_policies(client_id, device_class, policy_id) values($1,'windows_workstation',$2),
		($3,'windows_workstation',$4),($3,'windows_server',$5)`, cx, child, cy, base, server)
	device := func(clientID int64, host, role, os string, policyID *int64, overrides string) {
		mustExec(t, ctx, pool, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval, policy_id, policy_overrides)
			values($1, $2, 'x', $2, $3, $4, 'approved', $5, $6::text::jsonb)`, clientID, "mig-"+stamp+"-"+host, role, os, policyID, overrides)
	}
	device(cx, "x1", "workstation", "windows", nil, `{}`)                                        // client default (a child policy)
	device(cx, "x2", "server", "windows", nil, `{}`)                                             // no client default for servers: global
	device(cx, "x3", "workstation", "windows", &disabled, `{}`)                                  // own policy disabled: client default
	device(cx, "x4", "workstation", "windows", &base, `{"patching":{"defer_days":1}}`)           // own policy plus overrides
	device(cx, "x5", "workstation", "linux", nil, `{}`)                                          // no policy at all
	device(cy, "y1", "server", "windows", nil, `{}`)                                             // client default for servers
	device(cy, "y2", "workstation", "windows", nil, `{"antivirus":{"asr_rules":{"x":"block"}}}`) // client default plus overrides
	device(cy, "y3", "workstation", "windows", &child, `{}`)                                     // own policy beats a client default
	device(cz, "z1", "workstation", "windows", &child, `{}`)                                     // own policy, global default otherwise
	device(cz, "z2", "workstation", "windows", nil, `{}`)                                        // global default
	var tokenID int64
	mustDo(t, pool.QueryRow(ctx, `insert into enrollment_tokens(name, token_prefix, token_hash, client_id, policy_id)
		values('Mig', 'kje_mig', 'mig-'||$1, $2, $3) returning id`, stamp, cz, child).Scan(&tokenID))

	type result struct {
		raw string
		ver int
	}
	snapshot := func(resolve func(context.Context, int64) (*effectivePolicy, error)) map[int64]result {
		rows, err := pool.Query(ctx, `select id from devices order by id`)
		mustDo(t, err)
		var ids []int64
		for rows.Next() {
			var id int64
			mustDo(t, rows.Scan(&id))
			ids = append(ids, id)
		}
		rows.Close()
		out := map[int64]result{}
		for _, id := range ids {
			ep, err := resolve(ctx, id)
			mustDo(t, err)
			b, _ := json.Marshal(ep.Raw)
			out[id] = result{string(b), ep.AgentVer}
		}
		return out
	}
	before := snapshot(m.oldResolve)
	mustDo(t, db.Migrate(ctx, pool))
	m.policies.clear()
	after := snapshot(m.resolvePolicy)
	if len(before) != len(after) || len(before) < 10 {
		t.Fatalf("devices before %d, after %d", len(before), len(after))
	}
	for id, b := range before {
		a := after[id]
		if b.raw != a.raw {
			t.Errorf("device %d: config changed\n before %s\n after  %s", id, b.raw, a.raw)
		}
		if b.ver != a.ver {
			t.Errorf("device %d: agent version %d -> %d", id, b.ver, a.ver)
		}
	}
	t.Logf("%d devices compared", len(before))
	// The token's policy became a folder.
	var folder *int64
	mustDo(t, pool.QueryRow(ctx, `select folder_id from enrollment_tokens where id = $1`, tokenID).Scan(&folder))
	if folder == nil {
		t.Error("the enrollment token lost its policy (no folder)")
	}
}

// Layers merge per setting: deeper levels and higher list positions win, lists with ids merge by id, other lists are
// replaced, "replace inherited" stops the levels above, and each setting reports where it came from.
func TestFolderLayering(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Folder layering '||$1) returning id`, stamp).Scan(&clientID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	policy := func(name, class, cfg string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, device_class, config) values($1||' '||$2, $3, $4::text::jsonb) returning id`,
			name, stamp, class, cfg).Scan(&id))
		t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from policies where id = $1`, id) })
		return id
	}
	rootP := policy("Layer root", "all", `{"patching":{"enabled":true,"defer_days":3},"third_party":{"exclude":["a","b"]},"conditions":[{"id":"c1","name":"CPU","type":"cpu","params":{},"severity":"major"}]}`)
	lowP := policy("Layer low", "windows_workstation", `{"patching":{"defer_days":10},"tray":{"company_name":"Low"}}`)
	topP := policy("Layer top", "windows_workstation", `{"patching":{"defer_days":5},"conditions":[{"id":"c2","name":"Disk","type":"disk_free","params":{},"severity":"minor"}]}`)
	serverP := policy("Layer server", "windows_server", `{"patching":{"defer_days":99}}`)
	subP := policy("Layer sub", "windows_workstation", `{"third_party":{"exclude":["z"]},"conditions":[{"id":"c1","name":"CPU strict","type":"cpu","params":{},"severity":"critical"}]}`)

	var rootID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, clientID).Scan(&rootID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position) values($1,$2,0)`, rootID, rootP)
	// The client root replaces the global level, so the database's global defaults stay out of this test.
	mustExec(t, ctx, a.DB, `update device_folders set replace_inherited = true where id = $1`, rootID)
	work := testFolder(t, ctx, m, clientID, "Workstations "+stamp, false, topP, lowP, serverP)
	var sub int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name) values($1,$2,'folder','Remote') returning id`, clientID, work).Scan(&sub))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position) values($1,$2,0)`, sub, subP)

	var dev int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval, folder_id)
		values($1, 'layer-'||$2, 'x', 'LAYER-'||$2, 'workstation', 'windows', 'approved', $3) returning id`, clientID, stamp, sub).Scan(&dev))

	ep, err := m.resolvePolicy(ctx, dev)
	mustDo(t, err)
	pat := ep.Raw["patching"].(map[string]any)
	if pat["defer_days"] != float64(5) || pat["enabled"] != true {
		t.Errorf("patching = %v, want defer_days 5 (top of Workstations beats Low and the root) and enabled from the root", pat)
	}
	if ex := ep.Raw["third_party"].(map[string]any)["exclude"]; !reflect.DeepEqual(ex, []any{"z"}) {
		t.Errorf("exclude = %v, want [z] (a plain list is replaced by the deeper folder)", ex)
	}
	conds := ep.Raw["conditions"].([]any)
	if len(conds) != 2 || conds[0].(map[string]any)["severity"] != "critical" {
		t.Errorf("conditions = %v, want c1 replaced by Remote's (critical) and c2 kept", conds)
	}
	if ep.Raw["tray"].(map[string]any)["company_name"] != "Low" {
		t.Error("a setting only the lower policy sets is lost")
	}
	src := func(path string) string {
		if l := ep.sourceOf(path); l != nil {
			return l.PolicyName
		}
		return ""
	}
	for path, want := range map[string]int64{"patching.defer_days": topP, "patching.enabled": rootP, "third_party.exclude": subP,
		"conditions[c1]": subP, "conditions[c2]": topP, "tray.company_name": lowP} {
		var name string
		mustDo(t, a.DB.QueryRow(ctx, `select name from policies where id = $1`, want).Scan(&name))
		if got := src(path); got != name {
			t.Errorf("source of %s = %q, want %q", path, got, name)
		}
	}
	var serverLayer *policyLayer
	for i := range ep.Layers {
		if ep.Layers[i].PolicyID == serverP {
			serverLayer = &ep.Layers[i]
		}
	}
	if serverLayer == nil || serverLayer.Applied || serverLayer.Reason != "other_class" {
		t.Errorf("server policy layer = %+v, want listed, not applied, other_class", serverLayer)
	}

	// Replace inherited on Remote: the root and Workstations no longer apply.
	mustExec(t, ctx, a.DB, `update device_folders set replace_inherited = true where id = $1`, sub)
	ep, err = m.resolvePolicy(ctx, dev)
	mustDo(t, err)
	if _, ok := ep.Raw["patching"]; ok {
		t.Errorf("with replace inherited, patching = %v, want nothing (only Remote's policy applies)", ep.Raw["patching"])
	}
	for _, l := range ep.Layers {
		if l.PolicyID == rootP && (l.Applied || l.Reason != "replaced") {
			t.Errorf("root layer = %+v, want replaced", l)
		}
	}

	// Device overrides win and are reported as such.
	mustExec(t, ctx, a.DB, `update devices set policy_overrides = '{"third_party":{"exclude":["dev"]}}' where id = $1`, dev)
	ep, err = m.resolvePolicy(ctx, dev)
	mustDo(t, err)
	if l := ep.sourceOf("third_party.exclude"); l == nil || l.Kind != "overrides" {
		t.Errorf("source of an overridden setting = %+v, want the device's overrides", l)
	}
	if l := ep.sourceOf("conditions[c1]"); l == nil || l.PolicyID != subP {
		t.Errorf("source of conditions[c1] after overrides = %+v, want Layer sub", l)
	}
}

// The template is applied to new clients by the database (any creation path), new devices land in the deepest folder
// that takes their class, and applying the template to existing clients adds only what is missing.
func TestFolderTemplateAndPlacement(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	// Keep whatever template the database had.
	saved, err := m.loadFolderTemplate(ctx)
	mustDo(t, err)
	t.Cleanup(func() {
		body, _ := json.Marshal(map[string]any{"folders": saved})
		_ = m.putFolderTemplate(httptest.NewRecorder(), adminRequest("PUT", "/", string(body)))
	})
	w := httptest.NewRecorder()
	mustDo(t, m.putFolderTemplate(w, adminRequest("PUT", "/", `{"folders":[
		{"name":"Workstations","auto_classes":["windows_workstation","macos"],"children":[{"name":"Remote"},{"name":"Local"}]},
		{"name":"Servers","children":[{"name":"Windows","auto_classes":["windows_server"]},{"name":"Linux","auto_classes":["linux"]}]}]}`)))
	if w.Code != 200 {
		t.Fatalf("put template: %d %s", w.Code, w.Body.String())
	}
	var clientID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Folder template '||$1) returning id`, stamp).Scan(&clientID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	var n int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from device_folders where client_id = $1 and kind = 'folder'`, clientID).Scan(&n))
	if n != 6 {
		t.Fatalf("new client has %d folders, want the template's 6", n)
	}
	for class, want := range map[string]string{"windows_workstation": "Workstations", "windows_server": "Windows", "linux": "Linux", "macos": "Workstations"} {
		fid, err := m.placeFolder(ctx, clientID, class)
		mustDo(t, err)
		var name string
		mustDo(t, a.DB.QueryRow(ctx, `select name from device_folders where id = $1`, fid).Scan(&name))
		if name != want {
			t.Errorf("a new %s lands in %q, want %q", class, name, want)
		}
	}
	// Enrollment puts the device there too.
	token := "kjt_fold_" + stamp
	mustExec(t, ctx, a.DB, `insert into enrollment_tokens(name, token_prefix, token_hash, client_id) values('Folder test', 'kjt_fol', $1, $2)`,
		auth.HashToken(token), clientID)
	body, _ := json.Marshal(map[string]any{"token": token, "machine_id": "fold-" + stamp, "hostname": "FOLD-" + stamp, "os_family": "windows", "role_hint": "server"})
	w = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/agent/v1/enroll", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	mustDo(t, m.enroll(w, r))
	var folderName string
	mustDo(t, a.DB.QueryRow(ctx, `select f.name from devices d join device_folders f on f.id = d.folder_id where d.client_id = $1`, clientID).Scan(&folderName))
	if folderName != "Windows" {
		t.Errorf("an enrolled server went into %q, want Windows", folderName)
	}

	// Apply again after adding a folder: only the new one is created, and a device at the root is placed.
	w = httptest.NewRecorder()
	mustDo(t, m.putFolderTemplate(w, adminRequest("PUT", "/", `{"folders":[
		{"name":"Workstations","auto_classes":["windows_workstation","macos"],"children":[{"name":"Remote"},{"name":"Local"},{"name":"Kiosk"}]},
		{"name":"Servers","children":[{"name":"Windows","auto_classes":["windows_server"]},{"name":"Linux","auto_classes":["linux"]}]}]}`)))
	var rootDevice int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval)
		values($1, 'fold-root-'||$2, 'x', 'FOLD-ROOT', 'workstation', 'linux', 'approved') returning id`, clientID, stamp).Scan(&rootDevice))
	// Its admin access policy is marked when it is placed (review W1T3d3-L3).
	mustExec(t, ctx, a.DB, `insert into jit_brokers(device_id, public_key, key_id) values($1, decode(repeat('00', 32), 'hex'), $2)`,
		rootDevice, "fold-"+itoa64(rootDevice))
	w = httptest.NewRecorder()
	mustDo(t, m.applyFolderTemplate(w, adminRequest("POST", "/", `{"client_ids":[`+itoa64(clientID)+`],"place_devices":true}`)))
	var res struct {
		Created int `json:"folders_created"`
		Placed  int `json:"devices_placed"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &res))
	if res.Created != 1 || res.Placed != 1 {
		t.Errorf("apply: %s, want 1 folder created and 1 device placed", w.Body.String())
	}
	var gen int64
	mustDo(t, a.DB.QueryRow(ctx, `select policy_gen from jit_brokers where device_id = $1 and policy_dirty`, rootDevice).Scan(&gen))
	if gen != 1 {
		t.Errorf("the placed device's admin access policy: generation %d, want 1", gen)
	}
}

// The folder API: create, reorder policies, refuse a folder from another client, delete moves devices up.
func TestFolderAPI(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var c1, c2 int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Folder API A '||$1) returning id`, stamp).Scan(&c1))
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Folder API B '||$1) returning id`, stamp).Scan(&c2))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = any($1)`, []int64{c1, c2})
		_, _ = a.DB.Exec(ctx, `delete from clients where id = any($1)`, []int64{c1, c2})
	})
	var root1, p1, p2 int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, c1).Scan(&root1))
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config) values('Folder API 1 '||$1, '{}') returning id`, stamp).Scan(&p1))
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config) values('Folder API 2 '||$1, '{}') returning id`, stamp).Scan(&p2))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `delete from policies where id = any($1)`, []int64{p1, p2})
	})

	call := func(handler func(http.ResponseWriter, *http.Request) error, method, id, body string) *httptest.ResponseRecorder {
		r := adminRequest(method, "/", body)
		if id != "" {
			rc := chi.NewRouteContext()
			rc.URLParams.Add("id", id)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
		}
		w := httptest.NewRecorder()
		if err := handler(w, r); err != nil {
			w.Code = statusOf(err)
		}
		return w
	}
	w := call(m.createFolder, "POST", "", `{"parent_id":`+itoa64(root1)+`,"name":"Laptops","policy_ids":[`+itoa64(p1)+`,`+itoa64(p2)+`]}`)
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var created struct{ ID int64 }
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &created))
	fid := itoa64(created.ID)
	if w := call(m.createFolder, "POST", "", `{"parent_id":`+itoa64(root1)+`,"name":"laptops"}`); w.Code != 409 {
		t.Errorf("duplicate name: %d, want 409", w.Code)
	}
	if w := call(m.updateFolder, "PATCH", fid, `{"policy_ids":[`+itoa64(p2)+`,`+itoa64(p1)+`]}`); w.Code != 200 {
		t.Fatalf("reorder: %d %s", w.Code, w.Body.String())
	}
	var first int64
	mustDo(t, a.DB.QueryRow(ctx, `select policy_id from folder_policies where folder_id = $1 order by position limit 1`, created.ID).Scan(&first))
	if first != p2 {
		t.Errorf("after reorder the top policy is %d, want %d", first, p2)
	}
	if w := call(m.updateFolder, "PATCH", fid, `{"parent_id":`+fid+`}`); w.Code != 400 {
		t.Errorf("move into itself: %d, want 400", w.Code)
	}
	var dev, other int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, 'fapi-'||$2, 'x', 'FAPI', 'approved') returning id`, c1, stamp).Scan(&dev))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, 'fapi2-'||$2, 'x', 'FAPI2', 'approved') returning id`, c2, stamp).Scan(&other))
	if w := call(m.moveDevicesToFolder, "POST", fid, `{"device_ids":[`+itoa64(other)+`]}`); w.Code != 400 {
		t.Errorf("moving another client's device: %d, want 400", w.Code)
	}
	if w := call(m.moveDevicesToFolder, "POST", fid, `{"device_ids":[`+itoa64(dev)+`]}`); w.Code != 200 {
		t.Fatalf("move: %d %s", w.Code, w.Body.String())
	}
	ep, err := m.resolvePolicy(ctx, dev)
	mustDo(t, err)
	if ep.PolicyID != p2 {
		t.Errorf("strongest policy = %d, want %d", ep.PolicyID, p2)
	}
	if w := call(m.deleteFolder, "DELETE", fid, ``); w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	var now *int64
	mustDo(t, a.DB.QueryRow(ctx, `select folder_id from devices where id = $1`, dev).Scan(&now))
	if now == nil || *now != root1 {
		t.Errorf("after delete the device is in %v, want the client root %d", now, root1)
	}
	// Patch rules scoped to policies rank by the device's stack: the rule on the stronger policy comes first.
	var weak, strong int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into patch_rules(action, match, global) values('approve', 'fapi-pkg-'||$1, false) returning id`, stamp).Scan(&weak))
	mustDo(t, a.DB.QueryRow(ctx, `insert into patch_rules(action, match, global) values('reject', 'fapi-pkg2-'||$1, false) returning id`, stamp).Scan(&strong))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `delete from patch_rules where id = any($1)`, []int64{weak, strong})
	})
	mustExec(t, ctx, a.DB, `insert into patch_rule_policies(rule_id, policy_id) values($1,$2),($3,$4)`, weak, p1, strong, p2)
	rules, err := m.loadPatchRules(ctx, []int64{p2, p1})
	mustDo(t, err)
	rank := map[int64]int{}
	for _, r := range rules {
		rank[r.ID] = r.Rank
	}
	if rank[strong] != 0 || rank[weak] != 1 {
		t.Errorf("ranks: rule on the stronger policy %d, on the weaker %d; want 0 and 1", rank[strong], rank[weak])
	}
	rules, err = m.loadPatchRules(ctx, nil)
	mustDo(t, err)
	for _, r := range rules {
		if r.ID == weak || r.ID == strong {
			t.Error("a device with no policies got a policy-scoped rule")
		}
	}
}

func statusOf(err error) int {
	var he *httpx.Error
	if errors.As(err, &he) {
		return he.Status
	}
	return 500
}
