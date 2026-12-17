//go:build integration

// Updates that wait out a deferral, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'PatchWaits' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// TestPatchWaitsForItsDeferral: a scan stores when a waiting update approves itself (and nothing for one that waits for
// a technician), both lists show it, a rule with its own deferral moves the date, the workers approve the update
// once the date passes, an update the policy no longer approves goes back to waiting for a technician, and a decision
// by hand clears the date.
func TestPatchWaitsForItsDeferral(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, root, policyID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Patch waits '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, clientID).Scan(&root))
	// Every setting explicit, so the instance's global policies cannot change the outcome.
	approvals := map[string]string{
		"security_critical": "approve", "security_important": "approve", "security_moderate": "manual", "security_low": "manual",
		"security_unspecified": "approve", "critical_updates": "approve", "rollups": "approve", "updates": "approve", "service_packs": "manual",
		"feature_packs": "manual", "upgrades": "manual", "drivers": "approve", "definitions": "approve", "tools": "approve", "optional": "manual",
		"critical": "approve", "important": "approve", "moderate": "manual", "low": "manual", "unspecified": "manual",
	}
	policyConfig := func() string {
		cfg := map[string]any{"patching": map[string]any{"enabled": true, "defer_days": 3, "approvals": approvals}}
		mustDo(t, m.validatePolicyConfig(cfg))
		raw, _ := json.Marshal(cfg)
		return string(raw)
	}
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, device_class, config) values('Patch waits '||$1, 'windows_workstation', $2::text::jsonb) returning id`,
		stamp, policyConfig()).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position) values($1, $2, 0)`, root, policyID)
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval)
		values($1, 'pwait-'||$2, 'x', 'PWAIT-'||$2, 'workstation', 'windows', 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	var ruleIDs []int64
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from patch_rules where id = any($1)`, ruleIDs)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID) // its patches go with it
		_, _ = a.DB.Exec(bg, `delete from folder_policies where policy_id = $1`, policyID)
		_, _ = a.DB.Exec(bg, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
	})

	released := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	old := time.Now().Add(-20 * 24 * time.Hour).UTC().Format(time.RFC3339)
	id := func(n string) string { return "pwait-" + stamp + "-" + n }
	update := func(n, category, severity, released string) map[string]any {
		return map[string]any{"update_id": id(n), "kind": "os", "kb": nil, "title": "Test " + n, "severity": severity, "category": category,
			"size_bytes": 1000, "released_at": released, "current_version": nil, "new_version": nil, "reboot_required": false, "optional": false}
	}
	report := func(missing ...map[string]any) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"scanned_at": time.Now().UTC().Format(time.RFC3339), "missing": missing, "recently_installed": []any{}})
		mustDo(t, m.ingestPatches(ctx, deviceID, b))
	}
	fresh := released.Format(time.RFC3339)
	all := []map[string]any{
		update("driver", "driver", "unspecified", fresh),         // the policy approves drivers after 3 days
		update("tool", "tool", "unspecified", fresh),             // and tools
		update("sec-low", "security", "low", old),                // waits for a technician
		update("definition", "definition", "unspecified", fresh), // never deferred
	}
	report(all...)

	type row struct {
		status, decidedBy string
		until             *time.Time
	}
	read := func(n string) row {
		t.Helper()
		var r row
		mustDo(t, a.DB.QueryRow(ctx, `select status, coalesce(decided_by, ''), auto_approve_at from device_patches where device_id = $1 and update_id = $2`,
			deviceID, id(n)).Scan(&r.status, &r.decidedBy, &r.until))
		return r
	}
	expect := func(step, n, status string, until *time.Time) {
		t.Helper()
		r := read(n)
		if r.status != status || !sameMoment(r.until, until) {
			t.Errorf("%s: %s is %s (by %q) approving itself at %v, want %s at %v", step, n, r.status, r.decidedBy, r.until, status, until)
		}
	}
	at := func(days int) *time.Time {
		when := released.Add(time.Duration(days) * 24 * time.Hour)
		return &when
	}
	expect("scan", "driver", "pending", at(3))
	expect("scan", "tool", "pending", at(3))
	expect("scan", "sec-low", "pending", nil)
	expect("scan", "definition", "approved", nil)

	// Both lists carry the date: the device's rows, and the update's row across devices.
	w := httptest.NewRecorder()
	mustDo(t, m.listPatches(w, adminRequest("GET", "/?device_id="+strconv.FormatInt(deviceID, 10), "")))
	var perDevice struct {
		Items []struct {
			UpdateID      string     `json:"update_id"`
			AutoApproveAt *time.Time `json:"auto_approve_at"`
		} `json:"items"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &perDevice))
	listed := 0
	for _, it := range perDevice.Items {
		if it.UpdateID == id("driver") {
			listed++
			if !sameMoment(it.AutoApproveAt, at(3)) {
				t.Errorf("device list: driver auto_approve_at %v, want %v", it.AutoApproveAt, at(3))
			}
		}
		if it.UpdateID == id("sec-low") && it.AutoApproveAt != nil {
			t.Errorf("device list: sec-low auto_approve_at %v, want none", it.AutoApproveAt)
		}
	}
	if listed != 1 {
		t.Errorf("device list: driver listed %d times, want once", listed)
	}
	w = httptest.NewRecorder()
	mustDo(t, m.listPatches(w, adminRequest("GET", "/?kind=os&q="+id("driver"), "")))
	var fleet struct {
		Items []struct {
			UpdateID string     `json:"update_id"`
			Pending  int        `json:"pending"`
			Waiting  int        `json:"waiting"`
			From     *time.Time `json:"auto_approve_from"`
			Until    *time.Time `json:"auto_approve_until"`
		} `json:"items"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &fleet))
	if len(fleet.Items) != 1 || fleet.Items[0].Pending != 1 || fleet.Items[0].Waiting != 1 || !sameMoment(fleet.Items[0].From, at(3)) || !sameMoment(fleet.Items[0].Until, at(3)) {
		t.Errorf("fleet list: %+v, want the driver with 1 pending, 1 waiting, from and until %v", fleet.Items, at(3))
	}

	// A drivers rule with its own 2 days: the shortest wait wins, so the driver's date moves; nothing is approved yet.
	w = httptest.NewRecorder()
	mustDo(t, m.createPatchRule(w, adminRequest("POST", "/",
		`{"action":"approve","match_type":"category","match":"drivers","defer_days":2,"global":false,"policy_ids":[`+itoa64(policyID)+`]}`)))
	var created struct {
		ID      int64 `json:"id"`
		Updated int64 `json:"updated"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &created))
	ruleIDs = append(ruleIDs, created.ID)
	if w.Code != http.StatusCreated || created.Updated != 0 {
		t.Errorf("drivers rule: %d with %d updated, want 201 with 0", w.Code, created.Updated)
	}
	expect("rule", "driver", "pending", at(2))
	expect("rule", "tool", "pending", at(3))

	// Nothing has come due.
	if n, err := m.approveWaitingPatches(ctx); err != nil || n != 0 {
		t.Errorf("before the date: %d decided (%v), want 0", n, err)
	}
	expect("before the date", "driver", "pending", at(2))

	// The dates pass, and meanwhile the policy stops approving tools. The driver approves itself by the rule; the tool
	// goes back to waiting for a technician.
	mustExec(t, ctx, a.DB, `update device_patches set released_at = now() - interval '5 days', auto_approve_at = now() - interval '1 minute'
		where device_id = $1 and update_id = any($2)`, deviceID, []string{id("driver"), id("tool")})
	approvals["tools"] = "manual"
	mustExec(t, ctx, a.DB, `update policies set config = $2::text::jsonb where id = $1`, policyID, policyConfig())
	m.policies.mu.Lock()
	delete(m.policies.m, deviceID)
	m.policies.mu.Unlock()
	if n, err := m.approveWaitingPatches(ctx); err != nil || n != 1 {
		t.Errorf("after the date: %d decided (%v), want 1", n, err)
	}
	expect("after the date", "driver", "approved", nil)
	if r := read("driver"); r.decidedBy != "rule" {
		t.Errorf("after the date: driver decided by %q, want rule", r.decidedBy)
	}
	expect("after the date", "tool", "pending", nil)
	var pending, approved int
	mustDo(t, a.DB.QueryRow(ctx, `select (patch_summary->>'pending')::int, (patch_summary->>'approved')::int from devices where id = $1`, deviceID).Scan(&pending, &approved))
	if pending != 2 || approved != 2 {
		t.Errorf("patch summary: %d pending, %d approved; want 2 and 2", pending, approved)
	}
	if n, err := m.approveWaitingPatches(ctx); err != nil || n != 0 {
		t.Errorf("second pass: %d decided (%v), want 0", n, err)
	}

	// A new driver waits; approving it by hand clears its date, and the next scan keeps the decision without a date.
	newer := update("driver-2", "driver", "unspecified", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	report(append(all, newer)...)
	if r := read("driver-2"); r.status != "pending" || r.until == nil {
		t.Fatalf("new driver: %s approving itself at %v, want pending with a date", r.status, r.until)
	}
	var newID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_patches where device_id = $1 and update_id = $2`, deviceID, id("driver-2")).Scan(&newID))
	mustDo(t, m.decidePatches(httptest.NewRecorder(), adminRequest("POST", "/", `{"action":"approve","ids":[`+strconv.FormatInt(newID, 10)+`]}`)))
	expect("by hand", "driver-2", "approved", nil)
	report(append(all, newer)...)
	expect("scan after", "driver-2", "approved", nil)
	expect("scan after", "driver", "approved", nil)
}
