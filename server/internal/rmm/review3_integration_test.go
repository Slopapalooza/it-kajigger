//go:build integration

// Code review pass 3 fixes, against a real database (a throwaway copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'Review3' -v
package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func review3Admin(t *testing.T, ctx context.Context, m *module) *auth.User {
	t.Helper()
	var id int64
	mustDo(t, m.a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&id))
	u := &auth.User{ID: id, Name: "Review admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	u.Role = auth.Level(u.Perms)
	return u
}

// A device group that is the pilot ring of a rollout in its pilot stage cannot be deleted; once the rollout is
// halted it can.
func TestReview3GroupPilotDelete(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	admin := review3Admin(t, ctx, m)
	var groupID, rolloutID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_groups(name, filters, shared, created_by) values($1, '{"role":"server"}', true, $2) returning id`,
		"Review test pilot ring "+stamp, admin.ID).Scan(&groupID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into agent_rollouts(version, os, arch, stage, pilot_group_id, pilot_percent, max_failures, state)
		values($1, 'windows', 'x86_64', 'pilot', $2, 0, 2, 'active') returning id`, "9.9.8-review"+stamp, groupID).Scan(&rolloutID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from agent_rollouts where id = $1`, rolloutID)
		_, _ = a.DB.Exec(ctx, `delete from device_groups where id = $1`, groupID)
	})
	router := chi.NewRouter()
	router.Route("/groups", m.mountDeviceGroups)
	del := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("DELETE", "/groups/"+itoa64(groupID), nil)
		r = r.WithContext(auth.WithUser(r.Context(), admin))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	if w := del(); w.Code != http.StatusConflict {
		t.Fatalf("deleting the pilot ring of an active pilot: %d %s, want 409", w.Code, w.Body.String())
	}
	mustDo(t, func() error {
		_, err := a.DB.Exec(ctx, `update agent_rollouts set state = 'halted' where id = $1`, rolloutID)
		return err
	}())
	if w := del(); w.Code != http.StatusOK {
		t.Errorf("deleting the group once the rollout is halted: %d %s, want 200", w.Code, w.Body.String())
	}
}

// Only one patch install runs on a device at a time: while one is queued or running, another is not queued, and a
// manual request is told why.
func TestReview3InstallOneAtATime(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family, arch)
		values($1, 'review3-install-'||$2, 'x', 'REVIEW3-INSTALL', 'approved', 'windows', 'x86_64') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from devices where id = $1`, deviceID) })
	_, err := a.DB.Exec(ctx, `insert into device_patches(device_id, update_id, kind, kb, title, status) values($1, 'review3-upd', 'os', 'KB9999999', 'Review test update', 'approved')`, deviceID)
	mustDo(t, err)
	installJobs := func() int {
		var n int
		mustDo(t, a.DB.QueryRow(ctx, `select count(*) from jobs where device_id = $1 and kind = 'patch_install'`, deviceID).Scan(&n))
		return n
	}
	ep := &effectivePolicy{}
	if n, err := m.installApproved(ctx, deviceID, ep, "manual", 0, true, false, []int64{}); err != nil || n != 1 {
		t.Fatalf("first install: %d jobs, err %v; want 1", n, err)
	}
	n, err := m.installApproved(ctx, deviceID, ep, "manual", 0, true, false, []int64{})
	var he *httpx.Error
	if n != 0 || !errors.As(err, &he) || he.Status != http.StatusConflict {
		t.Errorf("second install while the first is queued: %d jobs, err %v; want 0 and a 409", n, err)
	}
	if got := installJobs(); got != 1 {
		t.Errorf("install jobs on the device = %d, want 1", got)
	}
	// The job's payload carries a complete reboot object even for a partial policy setting.
	var mode string
	mustDo(t, a.DB.QueryRow(ctx, `select payload->'reboot'->>'mode' from jobs where device_id = $1 and kind = 'patch_install'`, deviceID).Scan(&mode))
	if mode != "if_required" {
		t.Errorf("reboot mode in the job = %q, want if_required", mode)
	}
}

// Secret script variables: sealed at rest in tasks and policies, never returned, kept by the placeholder, sealed in
// job payloads, opened only for the agent, and legacy plain values sealed by the startup pass.
func TestReview3ScriptSecrets(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	admin := review3Admin(t, ctx, m)
	var scriptID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into scripts(name, category, content, variables) values($1, 'Review test', 'Write-Output $env:DOMAIN',
		'[{"name":"PASSWORD","type":"secret","required":true},{"name":"DOMAIN","type":"string"}]') returning id`, "Review test secret "+stamp).Scan(&scriptID))
	var taskID, parentID, childID, legacyTask int64
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from scheduled_tasks where id = any($1)`, []int64{taskID, legacyTask})
		_, _ = a.DB.Exec(ctx, `delete from policies where id = any($1)`, []int64{childID, parentID})
		_, _ = a.DB.Exec(ctx, `delete from scripts where id = $1`, scriptID)
	})
	call := func(router http.Handler, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(auth.WithUser(r.Context(), admin))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	sid := itoa64(scriptID)

	// ---- scheduled task
	tasks := chi.NewRouter()
	tasks.Route("/tasks", func(r chi.Router) { m.scheduledTasks().Mount(r, a) })
	w := call(tasks, "POST", "/tasks/", `{"name":"Review test secret task `+stamp+`","script_id":`+sid+`,"targets":{"all":false,"client_ids":[],"device_ids":[]},
		"schedule":{"type":"manual"},"run_as":"system","enabled":false,"variables":{"PASSWORD":"hunter2","DOMAIN":"corp"}}`)
	if w.Code != http.StatusCreated && w.Code != http.StatusOK {
		t.Fatalf("create task: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "hunter2") || !strings.Contains(w.Body.String(), secretPlaceholder) {
		t.Fatalf("create answer shows the secret or no placeholder: %s", w.Body.String())
	}
	mustDo(t, a.DB.QueryRow(ctx, `select id from scheduled_tasks where script_id = $1`, scriptID).Scan(&taskID))
	stored := func() map[string]string {
		var v map[string]string
		mustDo(t, a.DB.QueryRow(ctx, `select variables from scheduled_tasks where id = $1`, taskID).Scan(&v))
		return v
	}
	first := stored()
	if !isSealed(first["PASSWORD"]) || first["DOMAIN"] != "corp" {
		t.Fatalf("stored task variables = %v; want PASSWORD sealed", first)
	}
	if w := call(tasks, "GET", "/tasks/", ""); strings.Contains(w.Body.String(), first["PASSWORD"]) || strings.Contains(w.Body.String(), "hunter2") {
		t.Error("task list returns the secret")
	}
	if w := call(tasks, "PATCH", "/tasks/"+itoa64(taskID), `{"variables":{"PASSWORD":"`+secretPlaceholder+`","DOMAIN":"corp2"}}`); w.Code != http.StatusOK {
		t.Fatalf("save with the placeholder: %d %s", w.Code, w.Body.String())
	}
	if got := stored(); got["PASSWORD"] != first["PASSWORD"] || got["DOMAIN"] != "corp2" {
		t.Errorf("after saving the placeholder: %v; want the same sealed value and the new domain", got)
	}
	call(tasks, "PATCH", "/tasks/"+itoa64(taskID), `{"variables":{"PASSWORD":"new-pass","DOMAIN":"corp2"}}`)
	if got := stored(); got["PASSWORD"] == first["PASSWORD"] || !isSealed(got["PASSWORD"]) {
		t.Errorf("replacing the secret stored %v", got)
	} else if plain, _ := m.openValue(got["PASSWORD"]); plain != "new-pass" {
		t.Errorf("replaced secret opens to %q", plain)
	}
	call(tasks, "PATCH", "/tasks/"+itoa64(taskID), `{"variables":{"DOMAIN":"corp2"}}`)
	if _, ok := stored()["PASSWORD"]; ok {
		t.Error("clearing the secret (leaving it out) kept it")
	}

	// ---- job payload: sealed in the jobs table, opened for the agent
	s, err := m.loadScript(ctx, scriptID)
	mustDo(t, err)
	spec, err := m.scriptJob(context.Background(), s, 1, map[string]string{"PASSWORD": first["PASSWORD"], "DOMAIN": "corp"}, "", false)
	mustDo(t, err)
	payload, _ := json.Marshal(spec.Payload)
	if strings.Contains(string(payload), "hunter2") {
		t.Error("the job payload stores the secret in plain text")
	}
	if opened, err := m.openPayloadVariables(payload, map[string]bool{"PASSWORD": true}); err != nil || !strings.Contains(string(opened), `"PASSWORD":"hunter2"`) {
		t.Errorf("the payload sent to the agent = %s, %v; want the opened value", opened, err)
	}

	// ---- policies, including an inherited entry being overridden
	pol := chi.NewRouter()
	pol.Post("/policies", httpx.H(m.savePolicy))
	pol.Patch("/policies/{id}", httpx.H(m.savePolicy))
	pol.Get("/policies/{id}", httpx.H(m.getPolicy))
	entry := func(value string) string {
		return `{"scripts":[{"id":"rs1","name":"Join","script_id":` + sid + `,"schedule":{"type":"manual"},"variables":{"PASSWORD":"` + value + `","DOMAIN":"corp"}}]}`
	}
	w = call(pol, "POST", "/policies", `{"name":"Review test secret parent `+stamp+`","device_class":"windows_workstation","enabled":false,"config":`+entry("p@ss")+`}`)
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("create parent policy: %d %s", w.Code, w.Body.String())
	}
	mustDo(t, a.DB.QueryRow(ctx, `select id from policies where name = $1`, "Review test secret parent "+stamp).Scan(&parentID))
	parentSecret := func() string {
		var v string
		mustDo(t, a.DB.QueryRow(ctx, `select config->'scripts'->0->'variables'->>'PASSWORD' from policies where id = $1`, parentID).Scan(&v))
		return v
	}
	ps := parentSecret()
	if !isSealed(ps) {
		t.Fatalf("parent policy stores %q; want it sealed", ps)
	}
	w = call(pol, "POST", "/policies", `{"name":"Review test secret child `+stamp+`","device_class":"windows_workstation","enabled":false,"parent_id":`+itoa64(parentID)+`}`)
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("create child policy: %d %s", w.Code, w.Body.String())
	}
	mustDo(t, a.DB.QueryRow(ctx, `select id from policies where name = $1`, "Review test secret child "+stamp).Scan(&childID))
	got := call(pol, "GET", "/policies/"+itoa64(childID), "").Body.String()
	if strings.Contains(got, ps) || strings.Contains(got, "p@ss") || !strings.Contains(got, secretPlaceholder) {
		t.Errorf("child policy read shows the parent's secret or no placeholder: %s", got)
	}
	// Overriding the inherited entry sends the placeholder it was shown: the parent's value is kept.
	if w := call(pol, "PATCH", "/policies/"+itoa64(childID), `{"config":`+entry(secretPlaceholder)+`}`); w.Code != http.StatusOK {
		t.Fatalf("override with the placeholder: %d %s", w.Code, w.Body.String())
	}
	var childSecret string
	mustDo(t, a.DB.QueryRow(ctx, `select config->'scripts'->0->'variables'->>'PASSWORD' from policies where id = $1`, childID).Scan(&childSecret))
	if plain, err := m.openValue(childSecret); err != nil || plain != "p@ss" {
		t.Errorf("overridden entry keeps %q (%v); want the parent's value", plain, err)
	}

	// ---- startup pass seals values stored before sealing existed
	mustDo(t, a.DB.QueryRow(ctx, `insert into scheduled_tasks(name, script_id, targets, schedule, run_as, variables, enabled)
		values($1, $2, '{"all":false}', '{"type":"manual"}', 'system', '{"PASSWORD":"legacy-plain","DOMAIN":"x"}', false) returning id`,
		"Review test legacy "+stamp, scriptID).Scan(&legacyTask))
	_, err = a.DB.Exec(ctx, `update policies set config = jsonb_set(config, '{scripts,0,variables,PASSWORD}', '"legacy-policy"') where id = $1`, parentID)
	mustDo(t, err)
	m.sealStoredScriptSecrets(ctx)
	var lv map[string]string
	mustDo(t, a.DB.QueryRow(ctx, `select variables from scheduled_tasks where id = $1`, legacyTask).Scan(&lv))
	if plain, _ := m.openValue(lv["PASSWORD"]); !isSealed(lv["PASSWORD"]) || plain != "legacy-plain" || lv["DOMAIN"] != "x" {
		t.Errorf("startup pass left the task %v", lv)
	}
	if ps := parentSecret(); !isSealed(ps) {
		t.Errorf("startup pass left the policy value %q", ps)
	} else if plain, _ := m.openValue(ps); plain != "legacy-policy" {
		t.Errorf("sealed policy value opens to %q", plain)
	}
}
