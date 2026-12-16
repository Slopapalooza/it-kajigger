//go:build integration

// Failed updates and the Patch failed condition, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'PatchFailures' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPatchFailures: a failed third-party upgrade run marks the packages choco lists as failed (or every package of
// the run when it lists none), the Patch failed condition alerts only for failed updates at or above its severity, its
// alert lists them and follows the list while open, and the alert the run used to raise for itself is gone.
func TestPatchFailures(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Patch failures '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval)
		values($1, 'pfail-'||$2, 'x', 'PFAIL-'||$2, 'workstation', 'windows', 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from alerts where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
	})
	for _, p := range [][4]string{
		{"software", "zoom", "Zoom", "unspecified"}, {"software", "googlechrome", "Google Chrome", "unspecified"},
		{"software", "7zip", "7-Zip", "unspecified"}, {"os", "kb-sec", "2026-12 Security Update (KB5070001)", "important"},
	} {
		mustExec(t, ctx, a.DB, `insert into device_patches(device_id, kind, update_id, title, severity, category, status, kb)
			values($1, $2, $3, $4, $5, case when $2 = 'os' then 'security' end, 'approved', case when $2 = 'os' then 'KB5070001' end)`, deviceID, p[0], p[1], p[2], p[3])
	}
	// The fleet list shows a third-party update with the icon of the installed program its title starts.
	const zoomIcon = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	mustExec(t, ctx, a.DB, `insert into device_software(device_id, name, version, source, icon_hash) values($1, 'Zoom Workplace (64-bit)', '6.1', 'registry', $2),
		($1, 'zoom', '6.1', 'choco', null)`, deviceID, zoomIcon)
	w := httptest.NewRecorder()
	mustDo(t, m.listPatches(w, adminRequest("GET", "/?kind=software&client_id="+strconv.FormatInt(clientID, 10), "")))
	var fleet struct {
		Items []struct {
			UpdateID string `json:"update_id"`
			IconHash string `json:"icon_hash"`
		} `json:"items"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &fleet))
	icons := map[string]string{}
	for _, it := range fleet.Items {
		icons[it.UpdateID] = it.IconHash
	}
	if len(icons) != 3 || icons["zoom"] != zoomIcon || icons["googlechrome"] != "" {
		t.Errorf("icons in the fleet list: %v", icons)
	}

	// A third-party rule picked from the catalog is named before any device reports the package; a KB is not software.
	pkg := "pfail-app-" + stamp
	w = httptest.NewRecorder()
	mustDo(t, m.createPatchRule(w, adminRequest("POST", "/", `{"action":"approve","match_type":"update","match":"`+pkg+`","kind":"software","title":"Pfail App"}`)))
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from patch_rules where match = $1`, pkg) })
	var kind, title string
	mustDo(t, a.DB.QueryRow(ctx, `select kind, title from patch_rules where match = $1`, pkg).Scan(&kind, &title))
	if kind != "software" || title != "Pfail App" {
		t.Errorf("the picked package's rule: kind %q, title %q", kind, title)
	}
	if err := m.createPatchRule(httptest.NewRecorder(), adminRequest("POST", "/", `{"action":"approve","match_type":"update","match":"KB5070001","kind":"software"}`)); statusOf(err) != 400 {
		t.Errorf("a KB as third-party software: %v", err)
	}

	status := func() map[string]string {
		rows, err := a.DB.Query(ctx, `select update_id, status || coalesce(': ' || error, '') from device_patches where device_id = $1`, deviceID)
		mustDo(t, err)
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var id, s string
			mustDo(t, rows.Scan(&id, &s))
			out[id] = s
		}
		return out
	}
	run := func(output string, exit int, packages ...string) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"packages": packages, "all": false})
		var jobID int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, payload, source, status, output, exit_code, finished_at)
			values($1, 'software_upgrade', 'Update applications', $2::text::jsonb, 'policy', 'failed', $3, $4, now()) returning id`,
			deviceID, string(payload), output, exit).Scan(&jobID))
		m.afterJob(ctx, deviceID, jobID, "software_upgrade", "Update applications", "policy", "failed", nil, nil, payload)
	}

	// choco names its failure: only Zoom is marked failed, and the run raises no alert of its own.
	run("Chocolatey upgraded 1/2 packages. 1 packages failed.\r\n\r\nFailures\r\n - zoom (exited 1603) - Error while running 'chocolateyInstall.ps1'.\r\n", 1, "zoom", "googlechrome")
	got := status()
	if got["zoom"] != "failed: Exit code 1603: Error while running 'chocolateyInstall.ps1'." || got["googlechrome"] != "approved" {
		t.Errorf("after a run with a Failures list: %v", got)
	}
	var n int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and kind = 'software_failed'`, deviceID).Scan(&n))
	if n != 0 {
		t.Errorf("the run raised %d alert(s) of its own", n)
	}
	// No list (cut short): every package of the run still waiting is marked failed with the run's exit code.
	run("Upgrading 7zip...", 1, "7zip", "zoom")
	if got := status(); got["7zip"] != "failed: The update run failed (exit code 1)" {
		t.Errorf("after a run without a list: %v", got)
	}

	alert := func() (open bool, msg string, updates int) {
		var data []byte
		err := a.DB.QueryRow(ctx, `select message, data from alerts where device_id = $1 and condition_key = 'cond:pf' and status <> 'resolved'`, deviceID).Scan(&msg, &data)
		if err != nil {
			return false, "", 0
		}
		var d struct {
			Updates []failedUpdate `json:"updates"`
		}
		_ = json.Unmarshal(data, &d)
		return true, msg, len(d.Updates)
	}
	setPolicy := func(min string) {
		params := map[string]any{}
		if min != "" {
			params["min_severity"] = min
		}
		no := false
		m.policies.mu.Lock()
		m.policies.m[deviceID] = cachedPolicy{ep: &effectivePolicy{Cfg: PolicyConfig{Conditions: []Condition{
			{ID: "pf", Name: "Patch installation failed", Type: "patch_failed", Severity: "moderate", Notify: &no, Params: params}}}}, at: time.Now()}
		m.policies.mu.Unlock()
	}
	// The default, Important and above: the failed applications (unspecified) raise nothing.
	setPolicy("")
	m.evalConditions(ctx, deviceID, nil)
	if open, msg, _ := alert(); open {
		t.Errorf("an alert for failed applications at Important and above: %q", msg)
	}
	// The security update fails too: it is listed alone.
	mustExec(t, ctx, a.DB, `update device_patches set status = 'failed', error = 'Installation failed (0x80070643)' where device_id = $1 and update_id = 'kb-sec'`, deviceID)
	m.evalConditions(ctx, deviceID, nil)
	if open, msg, k := alert(); !open || k != 1 || msg != "1 update failed to install:\n- 2026-12 Security Update (KB5070001): Installation failed (0x80070643)" {
		t.Errorf("alert at Important and above: open %v, %d updates, %q", open, k, msg)
	}
	// From Unspecified up, the open alert lists all three, highest severity first.
	setPolicy("unspecified")
	m.evalConditions(ctx, deviceID, nil)
	if open, msg, k := alert(); !open || k != 3 || !strings.HasPrefix(msg, "3 updates failed to install:\n- 2026-12 Security Update") || !strings.Contains(msg, "\n- Zoom: Exit code 1603") {
		t.Errorf("alert from Unspecified up: open %v, %d updates, %q", open, k, msg)
	}
	// Once none is failed, the alert resolves.
	mustExec(t, ctx, a.DB, `update device_patches set status = 'installed' where device_id = $1`, deviceID)
	m.evalConditions(ctx, deviceID, nil)
	if open, _, _ := alert(); open {
		t.Error("the alert stayed open after the updates installed")
	}

	// An alert an upgrade run raised for itself before is resolved at startup.
	m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: "software:software_upgrade:Update 6 application(s)", Kind: "software_failed",
		Severity: "minor", Title: "Update 6 application(s) failed", Message: "exit code 1"})
	m.resolveOldSoftwareAlerts(ctx)
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and kind = 'software_failed' and status <> 'resolved'`, deviceID).Scan(&n))
	if n != 0 {
		t.Errorf("%d old upgrade alert(s) still open", n)
	}
}
