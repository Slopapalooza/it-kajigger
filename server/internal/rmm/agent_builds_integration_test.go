//go:build integration

// Old agent builds, against a real database (TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'AgentOldBuilds' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// TestAgentOldBuilds: the versions something still needs keep their builds; deleting a build takes its tray build
// and rollout with it; keep_builds is validated and saved; the overview marks superseded builds; and the devices on
// a version are listed with what the server intends for each.
func TestAgentOldBuilds(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	osName := "oldtest-" + stamp
	ver := func(s string) string { return s + "-t" + stamp } // versions nothing else in the database uses
	var saved json.RawMessage
	had, err := a.GetSetting(ctx, agentUpdateSettingKey, &saved)
	mustDo(t, err)
	// Automatic rollouts off and every build kept, so the settings changes below start and delete nothing else.
	keepAll := 0
	mustDo(t, a.SetSetting(ctx, agentUpdateSettingKey, agentUpdateSettings{AutoRollout: "off", KeepBuilds: &keepAll}))
	var clientID, deviceID, policyID, userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, agent_version, policy_overrides, agent_update_requested)
		values($1, 'old-'||$2, 'x', 'OLD-'||$2, 'approved', $3, $4::text::jsonb, $5) returning id`,
		clientID, stamp, ver("1.0.0"), `{"agent_update":{"pin_version":"`+ver("2.0.0")+`"}}`, ver("4.0.0")).Scan(&deviceID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, config) values('Old builds test '||$1, $2::text::jsonb) returning id`,
		stamp, `{"agent_update":{"pin_version":"`+ver("3.0.0")+`"}}`).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into agent_update_attempts(device_id, version, status) values($1, $2, 'started'), ($1, $3, 'failed')`,
		deviceID, ver("5.0.0"), ver("6.0.0"))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID) // its attempts go with it
		_, _ = a.DB.Exec(bg, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(bg, `delete from agent_rollouts where os = $1`, osName)
		_, _ = a.DB.Exec(bg, `delete from agent_releases where os = $1`, osName)
		if had {
			_ = a.SetSetting(bg, agentUpdateSettingKey, saved)
		} else {
			_, _ = a.DB.Exec(bg, `delete from settings where key = $1`, agentUpdateSettingKey)
		}
	})

	// Pinned by a device's own settings or a policy, requested with Update now, or being installed: needed. A failed
	// attempt is not.
	needed, err := m.neededVersions(ctx)
	mustDo(t, err)
	for _, v := range []string{"2.0.0", "3.0.0", "4.0.0", "5.0.0"} {
		if !needed[ver(v)] {
			t.Errorf("%s is not needed", v)
		}
	}
	if needed[ver("6.0.0")] {
		t.Error("a failed attempt's version is needed")
	}

	// Deleting a build takes its tray build and its rollout; other versions stay.
	release := func(version, component string) {
		t.Helper()
		mustExec(t, ctx, a.DB, `insert into agent_releases(version, os, arch, component, storage_key, sha256, size)
			values($1, $2, 'x86_64', $3, 'oldtest-missing-file', 'x', 1)`, version, osName, component)
	}
	release(ver("1.0.0"), "agent")
	release(ver("1.0.0"), "tray")
	release(ver("1.1.0"), "agent")
	release(ver("1.1.0"), "tray")
	mustExec(t, ctx, a.DB, `insert into agent_rollouts(version, os, arch, stage) values($1, $2, 'x86_64', 'all'), ($3, $2, 'x86_64', 'all')`,
		ver("1.0.0"), osName, ver("1.1.0"))

	// The overview marks 1.0.0 superseded: 1.1.0 is offered to every device.
	user := &auth.User{ID: userID, Name: "Old builds test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/overview", httpx.H(m.updatesOverview))
	r.Get("/devices", httpx.H(m.listDevicesOnVersion))
	r.Get("/settings", httpx.H(m.getAgentUpdateSettings))
	r.Put("/settings", httpx.H(m.putAgentUpdateSettings))
	get := func(path string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		mustDo(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}
	superseded := map[string]any{}
	for _, it := range get("/overview")["releases"].([]any) {
		rel := it.(map[string]any)
		if rel["os"] == osName {
			superseded[rel["version"].(string)] = rel["superseded_by"]
		}
	}
	if superseded[ver("1.0.0")] != ver("1.1.0") || superseded[ver("1.1.0")] != nil {
		t.Errorf("superseded_by: %v", superseded)
	}

	// The device on 1.0.0, with the server's intent (its own settings pin 2.0.0, which is not published).
	devices := get("/devices?os=windows&version=" + ver("1.0.0"))
	items, _ := devices["items"].([]any)
	if devices["total"] != float64(1) || len(items) != 1 {
		t.Fatalf("devices on 1.0.0: %v", devices)
	}
	dev := items[0].(map[string]any)
	au, _ := dev["agent_update"].(map[string]any)
	if dev["id"] != float64(deviceID) || dev["client_name"] == nil || au == nil {
		t.Errorf("device row: %v", dev)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "/devices", nil))
	if rec.Code != 400 {
		t.Errorf("neither version nor behind: %d", rec.Code)
	}

	mustDo(t, m.deleteAgentBuild(ctx, agentBuild{Version: ver("1.0.0"), OS: osName, Arch: "x86_64"}))
	var left []string
	rows, err := a.DB.Query(ctx, `select version || '/' || component from agent_releases where os = $1 order by 1`, osName)
	mustDo(t, err)
	for rows.Next() {
		var s string
		mustDo(t, rows.Scan(&s))
		left = append(left, s)
	}
	rows.Close()
	if strings.Join(left, " ") != ver("1.1.0")+"/agent "+ver("1.1.0")+"/tray" {
		t.Errorf("left after deleting 1.0.0: %v", left)
	}
	var rollouts int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from agent_rollouts where os = $1`, osName).Scan(&rollouts))
	if rollouts != 1 {
		t.Errorf("rollouts left: %d", rollouts)
	}

	// keep_builds: 0 keeps every build (and prunes nothing, so this test leaves the database's own builds alone).
	put := func(body string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("PUT", "/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	for _, bad := range []string{`{}`, `{"keep_builds":-1}`, `{"keep_builds":101}`} {
		if st, _ := put(bad); st != 400 {
			t.Errorf("%s: %d", bad, st)
		}
	}
	if st, out := put(`{"keep_builds":0}`); st != 200 || out["keep_builds"] != float64(0) || len(out["deleted"].([]any)) != 0 {
		t.Errorf("keep 0: %d %v", st, out)
	}
	if got := get("/settings"); got["keep_builds"] != float64(0) {
		t.Errorf("settings: %v", got)
	}
}
