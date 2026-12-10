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

// requireTestDB skips unless KAJIGGER_DATABASE_URL names a throwaway test database: kajigger_features, or one of
// the code review copies (kajigger_cr_*). Never the dev or review databases.
func requireTestDB(t *testing.T) {
	t.Helper()
	u := testApp.Cfg.DatabaseURL
	if i := strings.LastIndex(u, "/"); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.IndexAny(u, "?"); i >= 0 {
		u = u[:i]
	}
	if u != "kajigger_features" && !strings.HasPrefix(u, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_* copy")
	}
}

// TestGhostShellGrants covers who may work in a workspace and what ends it: a new workspace replaces the old one on
// the device too, API keys cannot drive a workspace, renewing honors the kill switch, and the terminal kill switch
// stops input to running terminals. The device's ticket subjects are shown only to technicians who may see tickets.
func TestGhostShellGrants(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var clientID, userID int64
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	var deviceID int64
	if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, online, agent_version, os_family)
		values($1, 'gs-'||$2, 'x', 'GS-'||$2, 'approved', true, '0.1.19', 'windows') returning id`, clientID, stamp).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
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
	if err := a.SetSetting(ctx, ghostSettingKey, ghostSwitches{HostTools: true, Terminal: true}); err != nil {
		t.Fatal(err)
	}

	admin := &auth.User{ID: userID, Name: "Ghost test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	viewer := &auth.User{ID: userID, Name: "Ghost viewer", Perms: map[string]bool{"devices.view": true, "ghost.use": true}, AllClients: true}
	apiKey := &auth.User{ID: userID, Name: "Ghost API key", Perms: map[string]bool{auth.Admin: true}, AllClients: true, ViaAPIKey: true}
	as := admin
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), as)))
		})
	})
	r.Get("/devices/{id}/ghost", httpx.H(m.ghostEligibility))
	r.Post("/devices/{id}/ghost", httpx.H(m.openGhost))
	r.Post("/ghost/{wid}/renew", httpx.H(m.renewGhost))
	r.Post("/ghost/{wid}/call", httpx.H(m.callGhost))
	r.Post("/ghost/{wid}/terminals", httpx.H(m.openGhostTerm))
	r.Post("/ghost/{wid}/terminals/{tid}/input", httpx.H(m.ghostTermInput))
	r.Post("/ghost/{wid}/terminals/{tid}/close", httpx.H(m.ghostTermClose))
	r.Put("/ghost/settings", httpx.H(m.putGhostSettings))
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

	c := &agentConn{deviceID: deviceID, clientID: clientID, approved: true, version: "0.1.19", caps: map[string]bool{"ghost": true},
		send: make(chan []byte, 256), done: make(chan struct{})}
	m.hub.add(c)
	// frames returns what was pushed to the agent so far.
	frames := func() []map[string]any {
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
	// open starts a workspace and plays the agent's "ready".
	open := func() int64 {
		t.Helper()
		type result struct {
			st  int
			res map[string]any
		}
		done := make(chan result, 1)
		go func() {
			st, res := call("POST", fmt.Sprintf("/devices/%d/ghost", deviceID), map[string]any{})
			done <- result{st, res}
		}()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var wid int64
			if err := a.DB.QueryRow(ctx, `select id from ghost_workspaces where device_id = $1 and closed_at is null order by id desc limit 1`, deviceID).Scan(&wid); err == nil {
				m.ghost.mu.Lock()
				waiting := m.ghost.opens[wid] != nil
				m.ghost.mu.Unlock()
				if waiting {
					raw, _ := json.Marshal(ghostStateFrame{WorkspaceID: wid, Generation: 0, State: "ready"})
					if err := m.onGhostState(ctx, c, raw); err != nil {
						t.Fatal(err)
					}
					res := <-done
					if res.st != 200 {
						t.Fatalf("open: %d %v", res.st, res.res)
					}
					return wid
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("the workspace was never offered to the agent")
		return 0
	}

	// Ticket subjects are only for technicians who may see tickets.
	as = viewer
	if st, res := call("GET", fmt.Sprintf("/devices/%d/ghost", deviceID), nil); st != 200 || len(res["tickets"].([]any)) != 0 {
		t.Errorf("eligibility without tickets.view: %d %v", st, res["tickets"])
	}
	as = admin

	first := open()
	frames()
	second := open()
	if second == first {
		t.Fatal("the second open returned the same workspace")
	}
	var closed bool
	_ = a.DB.QueryRow(ctx, `select closed_at is not null from ghost_workspaces where id = $1`, first).Scan(&closed)
	if !closed {
		t.Error("the replaced workspace is still open")
	}
	told := false
	for _, f := range frames() {
		if f["type"] == "ghost" && f["action"] == "close" && f["workspace_id"] == float64(first) {
			told = true
		}
	}
	if !told {
		t.Error("the agent was not told to close the replaced workspace")
	}

	// An API key cannot drive a workspace, even its owner's.
	as = apiKey
	if st, res := call("POST", fmt.Sprintf("/ghost/%d/call", second), map[string]any{"operation": "services.list"}); st != 403 {
		t.Errorf("call with an API key: %d %v", st, res)
	}
	as = admin

	// A running terminal stops taking input when the terminal kill switch goes off.
	st, res := call("POST", fmt.Sprintf("/ghost/%d/terminals", second), map[string]any{"shell": "powershell"})
	if st != 200 {
		t.Fatalf("open terminal: %d %v", st, res)
	}
	tid := res["term_id"].(string)
	raw, _ := json.Marshal(map[string]any{"term_id": tid, "seq": 1, "state": "open"})
	if err := m.onGhostTermOut(ctx, c, raw); err != nil {
		t.Fatal(err)
	}
	input := fmt.Sprintf("/ghost/%d/terminals/%s/input", second, tid)
	if st, res := call("POST", input, map[string]any{"data": "ZGlyDQ=="}); st != 200 {
		t.Fatalf("input while allowed: %d %v", st, res)
	}
	if st, res := call("PUT", "/ghost/settings", ghostSwitches{HostTools: true, Terminal: false}); st != 200 {
		t.Fatalf("terminal switch off: %d %v", st, res)
	}
	if st, res := call("POST", input, map[string]any{"data": "ZGlyDQ=="}); st != 409 {
		t.Errorf("input after the terminal switch went off: %d %v", st, res)
	}
	m.ghost.mu.Lock()
	state := m.ghost.terms[tid].state
	m.ghost.mu.Unlock()
	if state != "closed" {
		t.Errorf("terminal state after the switch went off: %q", state)
	}
	// Closing it is still allowed.
	if st, res := call("POST", fmt.Sprintf("/ghost/%d/terminals/%s/close", second, tid), nil); st != 200 {
		t.Errorf("close after the switch went off: %d %v", st, res)
	}

	// Switching the terminal back on re-sends the grant with the terminal.
	frames()
	if st, res := call("PUT", "/ghost/settings", ghostSwitches{HostTools: true, Terminal: true}); st != 200 {
		t.Fatalf("terminal switch on: %d %v", st, res)
	}
	regranted := false
	for _, f := range frames() {
		if f["type"] == "ghost" && f["action"] == "open" && f["workspace_id"] == float64(second) && f["terminal"] == "system" {
			regranted = true
		}
	}
	if !regranted {
		t.Error("turning the terminal back on did not re-send the grant with the terminal")
	}

	// A policy change narrows the open workspace, then closes it when the policy turns Ghost Shell off.
	var policyID int64
	if err := a.DB.QueryRow(ctx, `insert into policies(name, device_class, config) values('Review test ghost '||$1, 'windows_workstation',
		'{"ghost": {"read": ["events", "services"], "write": ["services"], "terminal": "off", "hours": 1}}') returning id`, stamp).Scan(&policyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `update devices set folder_id = null where id = $1`, deviceID)
		_, _ = a.DB.Exec(context.Background(), `delete from policies where id = $1`, policyID)
	})
	var devClient int64
	mustDo(t, a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, deviceID).Scan(&devClient))
	ghostFolder := testFolder(t, ctx, m, devClient, "Review ghost "+stamp, true, policyID)
	if _, err := a.DB.Exec(ctx, `update devices set folder_id = $2 where id = $1`, deviceID, ghostFolder); err != nil {
		t.Fatal(err)
	}
	m.policies.clear()
	frames()
	m.reconcileGhost(ctx, deviceID)
	var read, write []string
	var term *string
	var left float64
	if err := a.DB.QueryRow(ctx, `select read_panels, write_panels, terminal, extract(epoch from expires_at - now()) from ghost_workspaces where id = $1`, second).
		Scan(&read, &write, &term, &left); err != nil {
		t.Fatal(err)
	}
	if strings.Join(read, ",") != "events,services" || strings.Join(write, ",") != "services" || term != nil || left > 3601 {
		t.Errorf("narrowed workspace: read %v write %v terminal %v seconds left %v", read, write, term, left)
	}
	narrowed := false
	for _, f := range frames() {
		if f["type"] == "ghost" && f["action"] == "open" && f["workspace_id"] == float64(second) && f["terminal"] == nil {
			narrowed = true
		}
	}
	if !narrowed {
		t.Error("the agent did not get the narrowed grant")
	}
	if st, res := call("POST", fmt.Sprintf("/ghost/%d/call", second), map[string]any{"operation": "processes.list"}); st != 403 {
		t.Errorf("a panel the policy took away: %d %v", st, res)
	}
	if _, err := a.DB.Exec(ctx, `update policies set config = '{"ghost": {"enabled": false}}' where id = $1`, policyID); err != nil {
		t.Fatal(err)
	}
	m.policies.clear()
	m.reconcileGhost(ctx, deviceID)
	_ = a.DB.QueryRow(ctx, `select closed_at is not null from ghost_workspaces where id = $1`, second).Scan(&closed)
	if !closed {
		t.Error("the workspace stayed open after the policy turned Ghost Shell off")
	}
	if _, err := a.DB.Exec(ctx, `update devices set folder_id = null where id = $1`, deviceID); err != nil {
		t.Fatal(err)
	}
	m.policies.clear()

	// A device that is no longer approved keeps no workspace.
	third := open()
	if _, err := a.DB.Exec(ctx, `update devices set approval = 'rejected' where id = $1`, deviceID); err != nil {
		t.Fatal(err)
	}
	m.reconcileGhost(ctx, deviceID)
	_ = a.DB.QueryRow(ctx, `select closed_at is not null from ghost_workspaces where id = $1`, third).Scan(&closed)
	if !closed {
		t.Error("the workspace stayed open after the device was rejected")
	}
	if _, err := a.DB.Exec(ctx, `update devices set approval = 'approved' where id = $1`, deviceID); err != nil {
		t.Fatal(err)
	}

	// The database allows one open workspace per technician and device.
	fourth := open()
	if _, err := a.DB.Exec(ctx, `insert into ghost_workspaces(device_id, client_id, user_id, expires_at) values($1, $2, $3, now() + interval '1 hour')`,
		deviceID, clientID, userID); err == nil || !strings.Contains(err.Error(), "23505") {
		t.Errorf("a second open workspace was allowed: %v", err)
	}
	second = fourth

	// Renewing needs Host tools on; turning it off closes the workspace anyway.
	if err := a.SetSetting(ctx, ghostSettingKey, ghostSwitches{HostTools: false, Terminal: true}); err != nil {
		t.Fatal(err)
	}
	if st, res := call("POST", fmt.Sprintf("/ghost/%d/renew", second), nil); st != 409 {
		t.Errorf("renew with Host tools off: %d %v", st, res)
	}
}
