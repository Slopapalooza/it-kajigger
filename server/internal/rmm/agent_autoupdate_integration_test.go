//go:build integration

// Updating agents automatically, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'AgentAutoRollout' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// TestAgentAutoRollout: off, a new build waits; turned on, the newest build of each platform starts its rollout (a
// pilot of 10% for 24 hours, or everyone), once: a rollout a technician stopped is not started again, and a newer
// build starts its own.
func TestAgentAutoRollout(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	osName := "autotest-" + stamp
	var saved json.RawMessage
	had, err := a.GetSetting(ctx, agentUpdateSettingKey, &saved)
	mustDo(t, err)
	var lastRollout, userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select coalesce(max(id), 0) from agent_rollouts`).Scan(&lastRollout))
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	t.Cleanup(func() {
		bg := context.Background()
		// Rollouts this test started, on its platform or (turned on) any other build of the database that had none.
		_, _ = a.DB.Exec(bg, `delete from agent_rollouts where id > $1`, lastRollout)
		_, _ = a.DB.Exec(bg, `delete from agent_releases where os = $1`, osName)
		if had {
			_ = a.SetSetting(bg, agentUpdateSettingKey, saved)
		} else {
			_, _ = a.DB.Exec(bg, `delete from settings where key = $1`, agentUpdateSettingKey)
		}
	})
	release := func(version, component string, active bool) {
		t.Helper()
		mustExec(t, ctx, a.DB, `insert into agent_releases(version, os, arch, component, storage_key, sha256, size, active)
			values($1, $2, 'x86_64', $3, 'test', 'x', 1, $4)`, version, osName, component, active)
	}
	release("1.0.0", "agent", true)
	release("1.2.0", "agent", true)
	release("9.0.0", "agent", false) // withdrawn
	release("5.0.0", "tray", true)
	rolloutOf := func(version string) (stage string, percent int, hours *int, auto bool, found bool) {
		t.Helper()
		var createdBy *int64
		err := a.DB.QueryRow(ctx, `select stage, pilot_percent, auto_promote_hours, created_by from agent_rollouts where os = $1 and version = $2`,
			osName, version).Scan(&stage, &percent, &hours, &createdBy)
		if err != nil {
			return "", 0, nil, false, false
		}
		return stage, percent, hours, createdBy == nil, true
	}

	// Off: nothing starts. Keeping every build stops the settings changes below from deleting the database's own
	// old builds (agent_builds.go).
	keepAll := 0
	mustDo(t, a.SetSetting(ctx, agentUpdateSettingKey, agentUpdateSettings{AutoRollout: "off", KeepBuilds: &keepAll}))
	m.autoRollout(ctx)
	if _, _, _, _, found := rolloutOf("1.2.0"); found {
		t.Fatal("a rollout started with the setting off")
	}

	user := &auth.User{ID: userID, Name: "Auto test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/settings", httpx.H(m.getAgentUpdateSettings))
	r.Put("/settings", httpx.H(m.putAgentUpdateSettings))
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
	if st, _ := put(`{"auto_rollout":"sometimes"}`); st != 400 {
		t.Errorf("bad value: %d", st)
	}

	// Turned on: the newest active agent build starts a pilot at once.
	st, out := put(`{"auto_rollout":"pilot"}`)
	started, _ := out["started"].([]any)
	if st != 200 || !slices.Contains(started, any("1.2.0")) {
		t.Fatalf("turn on: %d %v", st, out)
	}
	if stage, percent, hours, auto, found := rolloutOf("1.2.0"); !found || stage != "pilot" || percent != autoPilotPercent || hours == nil || *hours != autoPromoteHours || !auto {
		t.Errorf("1.2.0 rollout: %s %d %v %v %v", stage, percent, hours, auto, found)
	}
	if _, _, _, _, found := rolloutOf("1.0.0"); found {
		t.Error("an older build started a rollout")
	}

	// A technician stops it: it is not started again.
	mustExec(t, ctx, a.DB, `delete from agent_rollouts where os = $1 and version = '1.2.0'`, osName)
	m.autoRollout(ctx)
	if _, _, _, _, found := rolloutOf("1.2.0"); found {
		t.Error("a stopped rollout was started again")
	}

	// A newer build (a server update brings it) starts its own; with "all", everyone gets it at once.
	st, _ = put(`{"auto_rollout":"all"}`)
	if st != 200 {
		t.Fatalf("all: %d", st)
	}
	release("1.3.0", "agent", true)
	if got := m.autoRollout(ctx); !slices.Contains(got, "1.3.0") {
		t.Errorf("1.3.0 not started: %v", got)
	}
	if stage, _, _, _, found := rolloutOf("1.3.0"); !found || stage != "all" {
		t.Errorf("1.3.0 rollout: %s %v", stage, found)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "/settings", nil))
	if !strings.Contains(rec.Body.String(), `"auto_rollout":"all"`) {
		t.Errorf("get: %s", rec.Body.String())
	}
	var summary string
	mustDo(t, a.DB.QueryRow(ctx, `select summary from audit_log where entity_type = 'agent_rollout' and summary like '%agent 1.3.0 on its own%' order by id desc limit 1`).Scan(&summary))
	if !strings.Contains(summary, "every device at once") {
		t.Errorf("audit: %s", summary)
	}
}
