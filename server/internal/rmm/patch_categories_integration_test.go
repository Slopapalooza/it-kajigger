//go:build integration

// Approval by Windows Update category, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'PatchCategories' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestPatchCategoriesIngest: a scan report is decided by category (security per severity, the other categories,
// Follow severity for updates of no known category), deferral applies to every category but definitions, optional
// updates wait for a technician, and an agent older than the optional flag keeps working. Then category rules: one
// approves its category and severity on the policy's devices at once, leaves held optional updates alone, and the
// database refuses a category rule that blocks.
func TestPatchCategoriesIngest(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, root, policyID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Patch categories '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, clientID).Scan(&root))
	// Every setting explicit, so the instance's global policies cannot change the outcome.
	approvals := map[string]string{
		"security_critical": "approve", "security_important": "approve", "security_moderate": "manual", "security_low": "manual",
		"security_unspecified": "approve", "critical_updates": "approve", "rollups": "reject", "updates": "approve", "service_packs": "manual",
		"feature_packs": "reject", "upgrades": "reject", "drivers": "reject", "definitions": "approve", "tools": "approve", "optional": "manual",
		"critical": "approve", "important": "approve", "moderate": "manual", "low": "manual", "unspecified": "manual",
	}
	cfg := map[string]any{"patching": map[string]any{"enabled": true, "defer_days": 3, "approvals": approvals}}
	mustDo(t, m.validatePolicyConfig(cfg))
	raw, _ := json.Marshal(cfg)
	mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, device_class, config) values('Patch categories '||$1, 'windows_workstation', $2::text::jsonb) returning id`,
		stamp, string(raw)).Scan(&policyID))
	mustExec(t, ctx, a.DB, `insert into folder_policies(folder_id, policy_id, position) values($1, $2, 0)`, root, policyID)
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval)
		values($1, 'pcat-'||$2, 'x', 'PCAT-'||$2, 'workstation', 'windows', 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	var ruleIDs []int64
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from patch_rules where id = any($1)`, ruleIDs)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID) // its patches go with it
		_, _ = a.DB.Exec(bg, `delete from folder_policies where policy_id = $1`, policyID)
		_, _ = a.DB.Exec(bg, `delete from policies where id = $1`, policyID)
		_, _ = a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
	})

	old := time.Now().Add(-20 * 24 * time.Hour).UTC().Format(time.RFC3339)
	fresh := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	id := func(n string) string { return "pcat-" + stamp + "-" + n }
	update := func(n, category, severity, released string, optional any) map[string]any {
		u := map[string]any{"update_id": id(n), "kind": "os", "kb": nil, "title": "Test " + n, "severity": severity, "category": category,
			"size_bytes": 1000, "released_at": released, "current_version": nil, "new_version": nil, "reboot_required": false}
		if optional != nil {
			u["optional"] = optional
		}
		return u
	}
	report := func(missing ...map[string]any) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"scanned_at": time.Now().UTC().Format(time.RFC3339), "missing": missing, "recently_installed": []any{}})
		mustDo(t, m.ingestPatches(ctx, deviceID, b))
	}
	all := []map[string]any{
		update("sec-important", "security", "important", old, false),
		update("sec-low", "security", "low", old, false),
		update("sec-unrated", "security", "unspecified", old, false),
		update("preview", "update", "unspecified", old, true),
		update("update-old-agent", "update", "unspecified", old, nil), // an agent older than the flag leaves it out
		update("rollup", "rollup", "unspecified", old, false),
		update("upgrade", "upgrade", "unspecified", old, false),
		update("definition", "definition", "unspecified", fresh, false), // definitions skip the deferral
		update("tool-fresh", "tool", "unspecified", fresh, false),       // other categories wait it out
		update("tool", "tool", "unspecified", old, false),
		update("unknown", "other", "critical", old, false), // no known category: Follow severity
	}
	report(all...)
	type row struct {
		status, decidedBy string
		optional          bool
	}
	read := func() map[string]row {
		t.Helper()
		rows, err := a.DB.Query(ctx, `select update_id, status, coalesce(decided_by, ''), optional from device_patches where device_id = $1`, deviceID)
		mustDo(t, err)
		defer rows.Close()
		out := map[string]row{}
		for rows.Next() {
			var uid string
			var r row
			mustDo(t, rows.Scan(&uid, &r.status, &r.decidedBy, &r.optional))
			out[uid] = r
		}
		return out
	}
	expect := func(got map[string]row, want map[string]string) {
		t.Helper()
		for n, w := range want {
			if r := got[id(n)]; r.status != w {
				t.Errorf("%s: %s (decided by %q), want %s", n, r.status, r.decidedBy, w)
			}
		}
	}
	got := read()
	expect(got, map[string]string{
		"sec-important": "approved", "sec-low": "pending", "sec-unrated": "approved", "preview": "pending", "update-old-agent": "approved",
		"rollup": "rejected", "upgrade": "rejected", "definition": "approved", "tool-fresh": "pending", "tool": "approved", "unknown": "approved",
	})
	if !got[id("preview")].optional || got[id("update-old-agent")].optional || got[id("sec-low")].optional {
		t.Errorf("optional flags stored: preview %v, older agent %v, not optional %v; want true, false, false",
			got[id("preview")].optional, got[id("update-old-agent")].optional, got[id("sec-low")].optional)
	}
	if r := got[id("sec-important")]; r.decidedBy != "policy" {
		t.Errorf("sec-important decided by %q, want policy", r.decidedBy)
	}

	// The update list says which updates are optional.
	w := httptest.NewRecorder()
	mustDo(t, m.listPatches(w, adminRequest("GET", "/?kind=os&q=pcat-"+stamp+"-preview", "")))
	var list struct {
		Items []struct {
			UpdateID string `json:"update_id"`
			Optional bool   `json:"optional"`
		} `json:"items"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &list))
	if len(list.Items) != 1 || !list.Items[0].Optional {
		t.Errorf("update list for the preview: %s, want one row with optional true", w.Body.String())
	}

	// A category rule with a severity, on this policy, approves now what it covers and nothing else.
	createRule := func(body string) (*httptest.ResponseRecorder, int64) {
		t.Helper()
		w := httptest.NewRecorder()
		if err := m.createPatchRule(w, adminRequest("POST", "/", body)); err != nil {
			w.Code = statusOf(err)
			return w, 0
		}
		var res struct {
			ID      int64 `json:"id"`
			Updated int64 `json:"updated"`
		}
		mustDo(t, json.Unmarshal(w.Body.Bytes(), &res))
		ruleIDs = append(ruleIDs, res.ID)
		return w, res.Updated
	}
	scope := `"global":false,"policy_ids":[` + itoa64(policyID) + `]`
	if w, n := createRule(`{"action":"approve","match_type":"category","match":"Security:Low",` + scope + `}`); w.Code != http.StatusCreated || n != 1 {
		t.Fatalf("security:low rule: %d %s, want 201 with 1 updated", w.Code, w.Body.String())
	}
	got = read()
	if r := got[id("sec-low")]; r.status != "approved" || r.decidedBy != "rule" {
		t.Errorf("sec-low after the rule: %s by %q, want approved by rule", r.status, r.decidedBy)
	}
	var match string
	mustDo(t, a.DB.QueryRow(ctx, `select match from patch_rules where id = $1`, ruleIDs[len(ruleIDs)-1]).Scan(&match))
	if match != "security:low" {
		t.Errorf("stored match %q, want security:low", match)
	}
	// A category rule leaves an optional update the policy holds back alone.
	if w, n := createRule(`{"action":"approve","match_type":"category","match":"updates",` + scope + `}`); w.Code != http.StatusCreated || n != 0 {
		t.Errorf("updates rule: %d %s, want 201 with nothing updated", w.Code, w.Body.String())
	}
	expect(read(), map[string]string{"preview": "pending"})
	// Category rules only approve, and only name known categories.
	if w, _ := createRule(`{"action":"reject","match_type":"category","match":"drivers",` + scope + `}`); w.Code != http.StatusBadRequest {
		t.Errorf("blocking by category: %d, want 400", w.Code)
	}
	if w, _ := createRule(`{"action":"approve","match_type":"category","match":"previews",` + scope + `}`); w.Code != http.StatusBadRequest {
		t.Errorf("unknown category: %d, want 400", w.Code)
	}
	for _, bad := range [][2]string{{"reject", "drivers"}, {"approve", "drivers:urgent"}, {"approve", "critical"}} {
		if _, err := a.DB.Exec(ctx, `insert into patch_rules(action, match_type, match, global) values($1, 'category', $2, false)`, bad[0], bad[1]); err == nil {
			t.Errorf("the database accepted a category rule %s %q", bad[0], bad[1])
			_, _ = a.DB.Exec(ctx, `delete from patch_rules where match_type = 'category' and match = $1 and action = $2`, bad[1], bad[0])
		}
	}

	// The same preview reported by an agent older than the flag is no longer known to be optional: its category
	// decides it, as for every update before the flag.
	preview := update("preview", "update", "unspecified", old, nil)
	report(append(all[:3:3], preview)...)
	got = read()
	if r := got[id("preview")]; r.optional || r.status != "approved" {
		t.Errorf("preview from an older agent: %s, optional %v; want approved and not optional", r.status, r.optional)
	}
	if _, ok := got[id("rollup")]; ok {
		t.Error("a rejected update no longer reported was kept")
	}
}
