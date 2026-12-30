//go:build integration

// Devices that got past a failed agent update, against a real database (TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'AgentUpdatesMovedOn' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
)

// TestAgentUpdatesMovedOn: a failed update stops needing attention once the device runs that version or a newer one,
// its alert closes then too, and the devices behind the newest build are listed, also those whose build is gone.
func TestAgentUpdatesMovedOn(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	arch := "movedon-" + stamp // a platform of its own, so other builds in the database do not count
	client, devs := reviewDevices(t, 5)
	stuck, reached, passed, old, silent := devs[0], devs[1], devs[2], devs[3], devs[4]
	var userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	mustExec(t, ctx, a.DB, `insert into agent_releases(version, os, arch, component, storage_key, sha256, size)
		values('9.0.3', 'windows', $1, 'agent', 'movedon-missing-file', 'x', 1)`, arch)
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from agent_releases where arch = $1`, arch) })
	for dev, version := range map[int64]string{stuck: "9.0.1", reached: "9.0.2", passed: "9.0.3", old: "8.0.0", silent: ""} {
		mustExec(t, ctx, a.DB, `update devices set approval = 'approved', os_family = 'windows', arch = $2, agent_version = nullif($3, '') where id = $1`, dev, arch, version)
	}
	for _, dev := range []int64{stuck, reached, passed} {
		mustExec(t, ctx, a.DB, `insert into agent_update_attempts(device_id, version, from_version, source, status, failures, finished_at)
			values($1, '9.0.2', '9.0.1', 'rollout', 'failed', 3, now())`, dev)
	}

	user := &auth.User{ID: userID, Name: "Moved on test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	m.mountUpdates(r, chi.NewRouter())
	// rows returns the rows of ours under key, by device.
	rows := func(path, key, idKey string) map[int64]map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		mustDo(t, json.Unmarshal(rec.Body.Bytes(), &out))
		ours := map[int64]map[string]any{}
		for _, it := range out[key].([]any) {
			row := it.(map[string]any)
			if id := int64(row[idKey].(float64)); slices.Contains(devs, id) {
				ours[id] = row
			}
		}
		return ours
	}

	if got := rows("/agent-updates/overview", "attention", "device_id"); len(got) != 1 || got[stuck] == nil {
		t.Errorf("attention: %v; want only the device that is still on 9.0.1", got)
	}
	got := rows("/agent-updates?version=9.0.2", "items", "device_id")
	if len(got) != 3 || got[stuck]["moved_on"] != false || got[reached]["moved_on"] != true || got[passed]["moved_on"] != true {
		t.Errorf("attempts: %v", got)
	}

	behind := rows("/agent-updates/devices?behind=true&limit=100&arch="+arch, "items", "id")
	if len(behind) != 3 || behind[stuck] == nil || behind[reached] == nil || behind[old] == nil {
		t.Errorf("behind: %v; want the devices on 8.0.0, 9.0.1, and 9.0.2", behind)
	}
	if got := rows("/agent-updates/devices?version=unknown&limit=100&arch="+arch, "items", "id"); len(got) != 1 || got[silent] == nil {
		t.Errorf("unknown: %v", got)
	}
	// A technician sees only the devices of their own clients.
	user.Perms, user.AllClients, user.ClientIDs = map[string]bool{"devices.view": true}, false, []int64{client + 1_000_000}
	if got := rows("/agent-updates/devices?behind=true&limit=100&arch="+arch, "items", "id"); len(got) != 0 {
		t.Errorf("behind, for a technician without this client: %v", got)
	}

	// The alert closes when a newer version connects, however it got there, and not before.
	mustExec(t, ctx, a.DB, `insert into alerts(device_id, client_id, condition_key, kind, severity, title, message, data)
		values($1, $2, 'agent_update', 'agent_update', 'moderate', 'Agent update is failing', 'x', '{"version":"9.0.2"}')`, stuck, client)
	status := func() (s string) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select status from alerts where device_id = $1 and condition_key = 'agent_update'`, stuck).Scan(&s))
		return s
	}
	m.noteAgentVersion(ctx, stuck, "9.0.1")
	if s := status(); s == "resolved" {
		t.Error("the alert closed while the device was still on its old version")
	}
	m.noteAgentVersion(ctx, stuck, "9.0.3")
	if s := status(); s != "resolved" {
		t.Errorf("the alert is %s although the device runs a newer version", s)
	}
}
