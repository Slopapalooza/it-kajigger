//go:build integration

// The one rating of an update, against a real database (a throwaway copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run RatedSeverity -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
)

// patchTestDevice makes a client with one device whose policy leaves every decision to a technician, whatever the
// policies for all clients say, and removes them afterward.
func patchTestDevice(t *testing.T, ctx context.Context, m *module, stamp string) int64 {
	t.Helper()
	var clientID, root, policyID, deviceID int64
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into clients(name) values('Patch scans '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, m.a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, clientID).Scan(&root))
	approvals := map[string]string{}
	for _, key := range []string{"security_critical", "security_important", "security_moderate", "security_low", "security_unspecified",
		"critical_updates", "rollups", "updates", "service_packs", "feature_packs", "upgrades", "drivers", "definitions", "tools", "optional",
		"critical", "important", "moderate", "low", "unspecified"} {
		approvals[key] = "manual"
	}
	cfg := map[string]any{"patching": map[string]any{"enabled": true, "approvals": approvals}, "third_party": map[string]any{"enabled": false}}
	mustDo(t, m.validatePolicyConfig(cfg))
	raw, _ := json.Marshal(cfg)
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into policies(name, device_class, config) values('Patch scans '||$1, 'windows_workstation', $2::text::jsonb) returning id`,
		stamp, string(raw)).Scan(&policyID))
	mustExec(t, ctx, m.a.DB, `insert into folder_policies(folder_id, policy_id, position) values($1, $2, 0)`, root, policyID)
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval)
		values($1, 'pscan-'||$2, 'x', 'PSCAN-'||$2, 'workstation', 'windows', 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = m.a.DB.Exec(bg, `delete from devices where id = $1`, deviceID) // its patches go with it
		_, _ = m.a.DB.Exec(bg, `delete from folder_policies where policy_id = $1`, policyID)
		_, _ = m.a.DB.Exec(bg, `delete from policies where id = $1`, policyID)
		_, _ = m.a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
	})
	return deviceID
}

// TestRatedSeverityColumn: the database rates a stored update exactly as severityKey rates one in a report, for every
// severity and every way to write a category; the Patch failed alert, the lists, and their filter use that rating.
func TestRatedSeverityColumn(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	deviceID := patchTestDevice(t, ctx, m, stamp)
	categories := []string{"", "security", "critical", "definition", "rollup", "service_pack", "feature_pack", "upgrade", "driver", "tool", "update", "other",
		"software", "Security Updates", "Critical Updates", "CRITICAL_UPDATES", " security ", "Definition Updates", "Feature Packs", "Drivers", "Upgrades",
		"Security Driver", "Critical Security", "Sicherheitsupdates"}
	n := 0
	for _, category := range categories {
		for _, severity := range []string{"critical", "important", "moderate", "low", "unspecified", "", "Severe"} {
			n++
			id := "rated-" + strconv.Itoa(n)
			var got string
			mustDo(t, a.DB.QueryRow(ctx, `insert into device_patches(device_id, update_id, kind, title, severity, category, status)
				values($1, $2, 'os', $2, $3, nullif($4, ''), 'failed') returning rated_severity`, deviceID, id, severity, category).Scan(&got))
			if want := severityKey(&missingPatch{Kind: "os", Severity: severity, Category: category}); got != want {
				t.Errorf("category %q, severity %q: the database says %q, severityKey %q", category, severity, got, want)
			}
		}
	}
	var software string
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_patches(device_id, update_id, kind, title, severity, category, status)
		values($1, 'security-tool', 'software', 'x', 'critical', 'security', 'failed') returning rated_severity`, deviceID).Scan(&software))
	if software != "unspecified" {
		t.Errorf("a third-party update is rated %q", software)
	}

	mustExec(t, ctx, a.DB, `delete from device_patches where device_id = $1`, deviceID)
	mustExec(t, ctx, a.DB, `insert into device_patches(device_id, update_id, kind, title, severity, category, status) values
		($1, 'monthly-`+stamp+`', 'os', 'Monthly update', 'unspecified', 'security', 'failed'),
		($1, 'driver-`+stamp+`', 'os', 'A driver', 'unspecified', 'driver', 'failed')`, deviceID)
	failed, err := m.failedUpdatesAtOrAbove(ctx, deviceID, "important")
	mustDo(t, err)
	if len(failed) != 1 || failed[0].Title != "Monthly update" || failed[0].Severity != "important" {
		t.Errorf("failed updates from Important up: %+v", failed)
	}
	list := func(query string) (items []map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		mustDo(t, m.listPatches(rec, adminRequest("GET", "/rmm/patches?q="+stamp+query, "")))
		var out struct {
			Items []map[string]any `json:"items"`
		}
		mustDo(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out.Items
	}
	for _, scope := range []string{"", "&device_id=" + strconv.FormatInt(deviceID, 10)} {
		items := list("&severity=critical,important" + scope)
		if len(items) != 1 || items[0]["title"] != "Monthly update" || items[0]["rated_severity"] != "important" || items[0]["severity"] != "unspecified" {
			t.Errorf("the list from Important up (%q): %v", scope, items)
		}
		if items := list(scope); len(items) != 2 || items[0]["title"] != "Monthly update" {
			t.Errorf("the list does not start with the highest rating (%q): %v", scope, items)
		}
	}
}
