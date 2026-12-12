//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"fmt"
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

// TestGhostRegistryChanges covers the registry routes against a stand-in agent: secret writes are refused before
// anything is recorded, a change is audited with what it sends and later with its before and after, the change lists
// leave out exports, the export serves the .reg text, and Undo sends the change the agent named, recorded as a change
// of its own.
func TestGhostRegistryChanges(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var clientID, userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	var deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
		values($1, 'gr-'||$2, 'x', 'GR-'||$2, 'approved', true, '0.1.32', 'windows') returning id`, clientID, stamp).Scan(&deviceID))
	var savedSwitches []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = $1`, ghostSettingKey).Scan(&savedSwitches)
	t.Cleanup(func() {
		ctx := context.Background()
		if savedSwitches != nil {
			_, _ = a.DB.Exec(ctx, `update settings set value = $2::text::jsonb where key = $1`, ghostSettingKey, string(savedSwitches))
		} else {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = $1`, ghostSettingKey)
		}
		_, _ = a.DB.Exec(ctx, `delete from ghost_operations where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from ghost_workspaces where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'device' and entity_id = $1`, fmt.Sprint(deviceID))
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
	})
	mustDo(t, a.SetSetting(ctx, ghostSettingKey, ghostSwitches{HostTools: true, Terminal: true}))

	admin := &auth.User{ID: userID, Name: "Registry test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), admin)))
		})
	})
	r.Post("/devices/{id}/ghost", httpx.H(m.openGhost))
	r.Post("/ghost/{wid}/call", httpx.H(m.callGhost))
	r.Get("/ghost/{wid}/operations", httpx.H(m.ghostOperations))
	r.Get("/ghost/{wid}/registry/changes", httpx.H(m.registryChanges))
	r.Get("/ghost/{wid}/registry/changes/{op}", httpx.H(m.registryChangeExport))
	r.Post("/ghost/{wid}/registry/undo", httpx.H(m.undoRegistryChange))
	call := func(method, path string, body any) (int, map[string]any) {
		var s string
		if body != nil {
			raw, _ := json.Marshal(body)
			s = string(raw)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(s))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}

	c := &agentConn{deviceID: deviceID, clientID: clientID, approved: true, version: "0.1.32", caps: map[string]bool{"ghost": true},
		send: make(chan []byte, 256), done: make(chan struct{})}
	m.hub.add(c)
	// nextCall waits for the next ghost_call frame pushed to the agent.
	nextCall := func() map[string]any {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case b := <-c.send:
				var f map[string]any
				_ = json.Unmarshal(b, &f)
				if f["type"] == "ghost_call" {
					return f
				}
			case <-deadline:
				t.Fatal("no ghost_call reached the agent")
				return nil
			}
		}
	}
	answer := func(f map[string]any, status string, result any) {
		t.Helper()
		opID, _ := f["op_id"].(string)
		raw, _ := json.Marshal(map[string]any{"request_id": f["request_id"], "workspace_id": f["workspace_id"], "op_id": opID,
			"status": status, "result": result})
		mustDo(t, m.onGhostResult(ctx, c, raw))
	}
	// send runs a request whose answer comes from the stand-in agent.
	send := func(method, path string, body any, agent func(f map[string]any)) (int, map[string]any) {
		t.Helper()
		type result struct {
			st  int
			res map[string]any
		}
		done := make(chan result, 1)
		go func() {
			st, res := call(method, path, body)
			done <- result{st, res}
		}()
		agent(nextCall())
		res := <-done
		return res.st, res.res
	}

	// Open a workspace and play the agent's "ready".
	opened := make(chan map[string]any, 1)
	go func() {
		_, res := call("POST", fmt.Sprintf("/devices/%d/ghost", deviceID), map[string]any{})
		opened <- res
	}()
	var wid int64
	for deadline := time.Now().Add(5 * time.Second); wid == 0 && time.Now().Before(deadline); {
		if err := a.DB.QueryRow(ctx, `select id from ghost_workspaces where device_id = $1 and closed_at is null`, deviceID).Scan(&wid); err == nil {
			m.ghost.mu.Lock()
			waiting := m.ghost.opens[wid] != nil
			m.ghost.mu.Unlock()
			if !waiting {
				wid = 0
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if wid == 0 {
		t.Fatal("the workspace was never offered to the agent")
	}
	raw, _ := json.Marshal(ghostStateFrame{WorkspaceID: wid, Generation: 0, State: "ready"})
	mustDo(t, m.onGhostState(ctx, c, raw))
	<-opened
	base := fmt.Sprintf("/ghost/%d", wid)
	var read, write []string
	mustDo(t, a.DB.QueryRow(ctx, `select read_panels, write_panels from ghost_workspaces where id = $1`, wid).Scan(&read, &write))
	if !strings.Contains(strings.Join(read, ","), "registry") || !strings.Contains(strings.Join(write, ","), "registry") {
		t.Fatalf("the default policy must grant the registry panel: read %v write %v", read, write)
	}

	// A write that would store a secret is refused before anything is recorded; so is a key tree from the browser.
	winlogon := map[string]any{"root": "HKLM", "path": `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "view": "64",
		"name": "DefaultPassword", "type": "REG_SZ", "data": "Spring2026!"}
	if st, res := call("POST", base+"/call", map[string]any{"operation": "registry.set_value", "params": winlogon,
		"expect": map[string]any{"exists": false}}); st != 403 {
		t.Errorf("a secret write: %d %v", st, res)
	}
	if st, res := call("POST", base+"/call", map[string]any{"operation": "registry.restore_key",
		"params": map[string]any{"root": "HKLM", "path": `SOFTWARE\X`, "keys": []any{map[string]any{"path": ""}}}, "expect": map[string]any{"exists": false}}); st != 403 {
		t.Errorf("a key tree from the browser: %d %v", st, res)
	}
	var leaked int
	mustDo(t, a.DB.QueryRow(ctx, `select (select count(*) from ghost_operations where device_id = $1) +
		(select count(*) from audit_log where entity_type = 'device' and entity_id = $2 and (summary like '%Spring2026%' or meta::text like '%Spring2026%'))`,
		deviceID, fmt.Sprint(deviceID)).Scan(&leaked))
	if leaked != 0 {
		t.Fatalf("a refused secret write left %d records", leaked)
	}

	// A value change: recorded and audited with what it sends, then with its before and after.
	params := map[string]any{"root": "HKLM", "path": `SOFTWARE\Contoso`, "view": "64", "name": "Port", "type": "REG_DWORD", "data": 8080}
	undo := map[string]any{"operation": "registry.set_value",
		"params": map[string]any{"root": "HKLM", "path": `SOFTWARE\Contoso`, "view": "64", "name": "Port", "type": "REG_DWORD", "hex": "50000000"},
		"expect": map[string]any{"exists": true, "type": "REG_DWORD", "fingerprint": "s1:after"}}
	reg := "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso]\r\n\"Port\"=dword:00000050\r\n"
	st, res := send("POST", base+"/call", map[string]any{"operation": "registry.set_value", "params": params,
		"expect": map[string]any{"exists": true, "fingerprint": "s1:before"}}, func(f map[string]any) {
		if f["operation"] != "registry.set_value" || f["op_id"] == nil {
			t.Errorf("frame: %v", f)
		}
		answer(f, "ok", map[string]any{"key": `HKEY_LOCAL_MACHINE\SOFTWARE\Contoso`,
			"before": map[string]any{"exists": true, "name": "Port", "type": "REG_DWORD", "format": "dword", "data": 80},
			"after":  map[string]any{"exists": true, "name": "Port", "type": "REG_DWORD", "format": "dword", "data": 8080},
			"reg":    reg, "undo": undo})
	})
	if st != 200 || res["status"] != "ok" {
		t.Fatalf("set_value: %d %v", st, res)
	}
	opID := res["op_id"].(string)
	var sent, outcome string
	mustDo(t, a.DB.QueryRow(ctx, `select coalesce((select meta::text from audit_log where action = 'ghost_change' and meta->>'op_id' = $1), ''),
		coalesce((select summary from audit_log where action = 'ghost_change_outcome' and meta->>'op_id' = $1), '')`, opID).Scan(&sent, &outcome))
	if !strings.Contains(sent, `"data": 8080`) || !strings.Contains(sent, `"fingerprint": "s1:before"`) {
		t.Errorf("the change's audit details: %s", sent)
	}
	if !strings.Contains(outcome, "Before: 80 (0x50) (REG_DWORD). After: 8080 (0x1f90) (REG_DWORD).") {
		t.Errorf("the outcome's audit entry: %q", outcome)
	}

	// The change lists leave the export and undo out; the export route serves the .reg text.
	for _, path := range []string{base + "/operations", base + "/registry/changes"} {
		st, res := call("GET", path, nil)
		items, _ := res["items"].([]any)
		if st != 200 || len(items) != 1 {
			t.Fatalf("%s: %d %v", path, st, res)
		}
		row := items[0].(map[string]any)
		result, _ := row["result"].(map[string]any)
		if _, ok := result["reg"]; ok || result["undo"] != nil || row["can_undo"] != true || result["before"] == nil {
			t.Errorf("%s: %v", path, row)
		}
	}
	if st, res := call("GET", base+"/registry/changes/"+opID, nil); st != 200 || res["reg"] != reg {
		t.Errorf("export: %d %v", st, res)
	}
	if st, _ := call("GET", base+"/registry/changes/op-nothing", nil); st != 404 {
		t.Errorf("export of an unknown change: %d", st)
	}

	// Undo sends the change the agent named, recorded as a change of its own, and the agent's preconditions decide.
	st, res = send("POST", base+"/registry/undo", map[string]any{"op_id": opID}, func(f map[string]any) {
		p, _ := f["params"].(map[string]any)
		e, _ := f["expect"].(map[string]any)
		if f["operation"] != "registry.set_value" || p["hex"] != "50000000" || e["fingerprint"] != "s1:after" || f["op_id"] == opID {
			t.Errorf("undo frame: %v", f)
		}
		answer(f, "stale", map[string]any{"actual": map[string]any{"exists": true, "type": "REG_DWORD", "format": "dword", "data": 9090}})
	})
	if st != 200 || res["status"] != "stale" {
		t.Fatalf("undo: %d %v", st, res)
	}
	var staleText string
	mustDo(t, a.DB.QueryRow(ctx, `select summary from audit_log where action = 'ghost_change_outcome' and meta->>'op_id' = $1`, res["op_id"]).Scan(&staleText))
	if !strings.Contains(staleText, "The device found 9090 (0x2382) (REG_DWORD), not what the change expected.") {
		t.Errorf("a stale undo's audit entry: %q", staleText)
	}
	var undoSummary, undoMeta string
	mustDo(t, a.DB.QueryRow(ctx, `select o.summary, coalesce(l.meta::text, '') from ghost_operations o
		left join audit_log l on l.action = 'ghost_change' and l.meta->>'op_id' = o.op_id where o.op_id = $1`, res["op_id"]).Scan(&undoSummary, &undoMeta))
	if undoSummary != "Undo "+opID+`: Set value "Port" (REG_DWORD) in HKLM\SOFTWARE\Contoso to 80 (0x50)` || !strings.Contains(undoMeta, `"undo_of": "`+opID+`"`) {
		t.Errorf("undo record: %q %s", undoSummary, undoMeta)
	}

	// A change that deleted a secret has nothing to put back, and one that did not happen cannot be undone.
	st, res = send("POST", base+"/call", map[string]any{"operation": "registry.delete_value",
		"params": map[string]any{"root": "HKLM", "path": `SOFTWARE\Contoso`, "view": "64", "name": "ApiSecret"},
		"expect": map[string]any{"exists": true, "fingerprint": "k1:x"}}, func(f map[string]any) {
		answer(f, "ok", map[string]any{"key": `HKEY_LOCAL_MACHINE\SOFTWARE\Contoso`,
			"before": map[string]any{"exists": true, "name": "ApiSecret", "type": "REG_SZ", "format": "string", "data": nil, "masked": true},
			"after":  map[string]any{"exists": false}, "reg": "Windows Registry Editor Version 5.00\r\n", "undo": nil})
	})
	if st != 200 || res["status"] != "ok" {
		t.Fatalf("delete a secret: %d %v", st, res)
	}
	if st, r2 := call("POST", base+"/registry/undo", map[string]any{"op_id": res["op_id"]}); st != 409 {
		t.Errorf("undo of a deleted secret: %d %v", st, r2)
	}

	// Undo needs write access to the registry panel.
	if _, err := a.DB.Exec(ctx, `update ghost_workspaces set write_panels = array['services'] where id = $1`, wid); err != nil {
		t.Fatal(err)
	}
	if st, res := call("POST", base+"/registry/undo", map[string]any{"op_id": opID}); st != 403 {
		t.Errorf("undo in a read-only registry panel: %d %v", st, res)
	}
	if _, err := a.DB.Exec(ctx, `update ghost_workspaces set read_panels = array['services'] where id = $1`, wid); err != nil {
		t.Fatal(err)
	}
	if st, res := call("GET", base+"/registry/changes", nil); st != 403 {
		t.Errorf("registry changes without the panel: %d %v", st, res)
	}
}
