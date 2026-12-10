package rmm

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Each bulk action needs the permission of the single-device route that does the same thing.
func TestBulkPermissionMatchesSingleDeviceRoutes(t *testing.T) {
	single := map[string]string{
		"run":             "/rmm/devices/5/run",
		"reboot":          "/rmm/devices/5/actions",
		"av_enable":       "/rmm/devices/5/actions",
		"patch_install":   "/rmm/devices/5/actions",
		"isolate":         "/rmm/devices/5/isolate",
		"release":         "/rmm/devices/5/release",
		"approve":         "/rmm/devices/5/approve",
		"reject":          "/rmm/devices/5/reject",
		"maintenance":     "/rmm/devices/5/maintenance",
		"end_maintenance": "/rmm/devices/5/maintenance",
		"move_folder":     "/rmm/devices/5", // PATCH {folder_id}
		"update_agent":    "/rmm/devices/5/update-agent",
	}
	for action, path := range single {
		method := "POST"
		if action == "move_folder" {
			method = "PATCH"
		}
		want, ok := access.Match(method, path)
		if !ok || len(want) != 1 {
			t.Fatalf("%s %s: route table gives %v", method, path, want)
		}
		if got, _ := bulkPermission(action); got != want[0] {
			t.Errorf("bulk %s needs %s, but %s %s needs %s", action, got, method, path, want[0])
		}
	}
	for _, action := range []string{"shutdown", "inventory", "patch_scan", "av_scan", "av_update", "av_threat_action",
		"software_install", "software_uninstall", "software_upgrade", "process_kill", "list_processes", "not_an_action"} {
		if got, _ := bulkPermission(action); got != "devices.run" {
			t.Errorf("bulk %s needs %s, want devices.run", action, got)
		}
	}
}

// Every permission a bulk action can need must get a role through the route table to the handler, which then
// checks the one its action needs.
func TestBulkRouteLetsEveryBulkPermissionIn(t *testing.T) {
	route, ok := access.Match("POST", "/rmm/devices/bulk")
	if !ok {
		t.Fatal("no route table rule for POST /rmm/devices/bulk")
	}
	for _, action := range []string{"run", "reboot", "isolate", "release", "approve", "maintenance", "move_folder", "update_agent"} {
		perm, _ := bulkPermission(action)
		u := role(perm)
		if !u.CanAny(route...) {
			t.Errorf("bulk %s needs %s, but the route table (%v) refuses a role with only that", action, perm, route)
		}
	}
	if viewer := role(); viewer.CanAny(route...) {
		t.Errorf("a view-only role gets through the route table for bulk (%v)", route)
	}
}

func role(perms ...string) *auth.User {
	u := &auth.User{ID: 1, Perms: map[string]bool{"devices.view": true}, AllClients: true}
	for _, p := range perms {
		u.Perms[p] = true
	}
	u.Role = auth.Level(u.Perms)
	return u
}

func bulkRequest(u *auth.User, body string) *http.Request {
	r := httptest.NewRequest("POST", "/api/v1/rmm/devices/bulk", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r.WithContext(auth.WithUser(r.Context(), u))
}

var bulkBodies = map[string]string{
	"reboot":          `{"device_ids": [1, 2], "action": "reboot", "params": {}}`,
	"run":             `{"device_ids": [1, 2], "action": "run", "run": {"language": "powershell", "content": "Get-Date"}}`,
	"av_enable":       `{"device_ids": [1], "action": "av_enable", "params": {"all": true}}`,
	"isolate":         `{"device_ids": [1], "action": "isolate", "params": {"reason": "test"}}`,
	"release":         `{"device_ids": [1], "action": "release"}`,
	"approve":         `{"device_ids": [1], "action": "approve"}`,
	"reject":          `{"device_ids": [1], "action": "reject"}`,
	"maintenance":     `{"device_ids": [1], "action": "maintenance", "params": {"hours": 2}}`,
	"end_maintenance": `{"device_ids": [1], "action": "end_maintenance"}`,
	"move_folder":     `{"device_ids": [1], "action": "move_folder", "params": {}}`,
	"update_agent":    `{"device_ids": [1], "action": "update_agent"}`,
}

// expectForbidden calls the handler with no database for each action, so every refusal must come before the handler
// touches one.
func expectForbidden(t *testing.T, u *auth.User, actions ...string) {
	t.Helper()
	m := &module{}
	for _, action := range actions {
		body, ok := bulkBodies[action]
		if !ok {
			t.Fatalf("no test body for %s", action)
		}
		err := m.bulkDevices(httptest.NewRecorder(), bulkRequest(u, body))
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusForbidden {
			t.Errorf("%s: got %v, want 403", action, err)
		}
	}
}

// expectAllowed checks the permission each action needs; the handler would go on to the database from there.
func expectAllowed(t *testing.T, u *auth.User, actions ...string) {
	t.Helper()
	for _, action := range actions {
		if perm, _ := bulkPermission(action); !u.Can(perm) {
			t.Errorf("bulk %s should be allowed (needs %s)", action, perm)
		}
	}
}

// A role with devices.manage but not devices.run or devices.isolate gets past the route table for the bulk endpoint;
// the handler must refuse what the single-device routes refuse.
func TestBulkDevicesManageOnlyRole(t *testing.T) {
	u := role("devices.manage")
	expectForbidden(t, u, "reboot", "run", "av_enable", "isolate", "release")
	expectAllowed(t, u, "maintenance", "end_maintenance", "approve", "reject", "move_folder", "update_agent")

	// Maintenance gets past the permission check to the handler's own validation (no hours), which answers before
	// any database work.
	m := &module{}
	err := m.bulkDevices(httptest.NewRecorder(), bulkRequest(u, `{"device_ids": [1], "action": "maintenance", "params": {}}`))
	var he *httpx.Error
	if !errors.As(err, &he) || he.Status != http.StatusBadRequest || !strings.Contains(he.Message, "hours") {
		t.Errorf("maintenance: got %v, want the 400 about params.hours", err)
	}
}

// A run-only role can run scripts and device actions in bulk, and nothing else.
func TestBulkDevicesRunOnlyRole(t *testing.T) {
	u := role("devices.run")
	expectForbidden(t, u, "isolate", "release", "approve", "reject", "maintenance", "end_maintenance", "move_folder", "update_agent")
	expectAllowed(t, u, "run", "reboot", "av_enable", "patch_install", "patch_scan", "software_install")

	// A run without its script gets past the permission check to the handler's own validation, before any database work.
	m := &module{}
	err := m.bulkDevices(httptest.NewRecorder(), bulkRequest(u, `{"device_ids": [1], "action": "run"}`))
	var he *httpx.Error
	if !errors.As(err, &he) || he.Status != http.StatusBadRequest || !strings.Contains(he.Message, "run is required") {
		t.Errorf("run without a script: got %v, want the 400 about run", err)
	}
}

// An isolate-only role can lock devices down and release them in bulk, and nothing else.
func TestBulkDevicesIsolateOnlyRole(t *testing.T) {
	u := role("devices.isolate")
	expectForbidden(t, u, "reboot", "run", "av_enable", "approve", "reject", "maintenance", "end_maintenance", "move_folder", "update_agent")
	expectAllowed(t, u, "isolate", "release")
}
