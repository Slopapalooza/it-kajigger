//go:build integration

// Windows updates that fail, and their repairs, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'UpdateFailure|UpdateRepair' -v
package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
)

const (
	win25H2 = "4b6d1d5a-22ab-4c35-9f6a-61a1d5d9a001"
	monthly = "0f8fad5b-d9cb-469f-a165-70867728950e"
)

type updRig struct {
	t        *testing.T
	ctx      context.Context
	m        *module
	deviceID int64
	userID   int64
	conn     *agentConn
}

func newUpdRig(t *testing.T) *updRig {
	ctx, m, stamp := reviewDB(t)
	r := &updRig{t: t, ctx: ctx, m: m}
	var clientID int64
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into clients(name) values('Update failures '||$1) returning id`, stamp).Scan(&clientID))
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, approval, online, last_boot_at)
		values($1, 'updfail-'||$2, 'x', 'UPDFAIL-'||$2, 'workstation', 'windows', 'approved', true, now() - interval '3 days') returning id`, clientID, stamp).Scan(&r.deviceID))
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into users(email, name, password_hash, role_id) values('updfail-'||$1||'@example.invalid', 'Folder test', 'x',
		(select id from roles order by id limit 1)) returning id`, stamp).Scan(&r.userID))
	t.Cleanup(func() {
		bg := context.Background()
		for _, q := range []string{`delete from alerts where device_id = $1`, `delete from activities where device_id = $1`, `delete from update_repairs where device_id = $1`,
			`delete from jobs where device_id = $1`, `delete from devices where id = $1`} {
			_, _ = m.a.DB.Exec(bg, q, r.deviceID)
		}
		_, _ = m.a.DB.Exec(bg, `delete from clients where id = $1`, clientID)
		_, _ = m.a.DB.Exec(bg, `delete from users where id = $1`, r.userID)
	})
	r.conn = &agentConn{deviceID: r.deviceID, clientID: clientID, approved: true, caps: map[string]bool{repairCapability: true}, send: make(chan []byte, 256), done: make(chan struct{})}
	m.hub.add(r.conn)
	r.policy(false, "if_required")
	return r
}

// policy sets what applies to the device: whether it repairs by itself, and its restart mode.
func (r *updRig) policy(auto bool, reboot string) *effectivePolicy {
	r.t.Helper()
	b, _ := json.Marshal(map[string]any{"patching": map[string]any{"enabled": true, "auto_repair": auto, "defer_days": 0,
		"approvals": map[string]string{"upgrades": "manual", "security": "manual"}, "reboot": map[string]any{"mode": reboot, "delay_minutes": 5}}})
	mustExec(r.t, r.ctx, r.m.a.DB, `update devices set policy_overrides = $2::text::jsonb where id = $1`, r.deviceID, string(b))
	ep, err := r.m.resolvePolicy(r.ctx, r.deviceID)
	mustDo(r.t, err)
	if ep.Cfg.Patching.AutoRepair != auto {
		r.t.Fatalf("patching.auto_repair did not reach the policy")
	}
	return ep
}

func rfcTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// scan sends a report that lists the updates in missing.
func (r *updRig) scan(booted time.Time, failures []map[string]any, installed []map[string]any, missing ...string) {
	r.t.Helper()
	list := []map[string]any{}
	for _, id := range missing {
		u := map[string]any{"update_id": id, "kind": "os", "title": "2026-12 Cumulative Update", "category": "security", "severity": "critical"}
		if id == win25H2 {
			u["title"], u["category"], u["severity"] = "Windows 11, version 25H2", "upgrade", "unspecified"
		}
		list = append(list, u)
	}
	if installed == nil {
		installed = []map[string]any{}
	}
	report := map[string]any{"scanned_at": rfcTime(time.Now()), "scans": map[string]any{"os": map[string]any{"state": "complete"}, "software": map[string]any{"state": "absent"}},
		"missing": list, "recently_installed": installed, "booted_at": rfcTime(booted)}
	if failures != nil {
		report["failures"] = failures
	}
	b, _ := json.Marshal(report)
	mustDo(r.t, r.m.ingestPatches(r.ctx, r.deviceID, b))
}

func failure(id, code string, at time.Time, evidence map[string]any) map[string]any {
	return map[string]any{"update_id": id, "code": code, "failed_at": rfcTime(at), "times": 2, "first_failed_at": rfcTime(at.Add(-24 * time.Hour)), "evidence": evidence}
}

func (r *updRig) state(id string) string {
	r.t.Helper()
	var s string
	err := r.m.a.DB.QueryRow(r.ctx, `select status || ' ' || failed_tries || coalesce(' by ' || decided_by, '') || coalesce(': ' || error, '') from device_patches where device_id = $1 and update_id = $2`,
		r.deviceID, id).Scan(&s)
	if err != nil {
		return "not listed"
	}
	return s
}

func (r *updRig) expect(when, id, want string) {
	r.t.Helper()
	if got := r.state(id); got != want {
		r.t.Errorf("%s: %q, want %q", when, got, want)
	}
}

func (r *updRig) approve(id string) {
	r.t.Helper()
	var row int64
	mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select id from device_patches where device_id = $1 and update_id = $2`, r.deviceID, id).Scan(&row))
	mustDo(r.t, r.m.decidePatches(httptest.NewRecorder(), adminRequest("POST", "/", `{"action":"approve","ids":[`+strconv.FormatInt(row, 10)+`]}`)))
}

// result is what a patch_install job reports for one update.
func (r *updRig) result(id, result string, hresult int64, ended time.Time, reboot bool) {
	u := map[string]any{"update_id": id, "result": result, "hresult": hresult, "reboot_required": reboot, "ended_at": rfcTime(ended)}
	b, _ := json.Marshal(map[string]any{"updates": []map[string]any{u}})
	r.m.applyPatchResults(r.ctx, r.deviceID, "success", nil, b)
}

func (r *updRig) failing() []failingUpdate {
	r.t.Helper()
	w := httptest.NewRecorder()
	req := withID(adminRequest("GET", "/", ""), itoa64(r.deviceID))
	mustDo(r.t, r.m.deviceUpdateFailures(w, req))
	var out struct {
		Items []failingUpdate `json:"items"`
	}
	mustDo(r.t, json.Unmarshal(w.Body.Bytes(), &out))
	return out.Items
}

// A failure is recorded with its code and what the device found, also one that happened outside our jobs, and it never
// approves anything: scheduled installs try failed updates again.
func TestUpdateFailureIsRecorded(t *testing.T) {
	r := newUpdRig(t)
	now := time.Now()
	boot := now.Add(-72 * time.Hour)

	// Windows tried it by itself. Nobody approved it here, so it stays pending, with the reason.
	evidence := map[string]any{"free_bytes": 78383153152, "hold": "", "log": []string{"SP an error"}}
	r.scan(boot, []map[string]any{failure(win25H2, "0xC19001E1", now.Add(-14*time.Hour), evidence)}, nil, win25H2, monthly)
	r.expect("a failure of Windows' own", win25H2, "pending 0")
	list := r.failing()
	if len(list) != 1 || list[0].Code != "0xC19001E1" || list[0].Times != 2 || list[0].Cause.Confidence != causeUnknown || len(list[0].Evidence.Log) != 1 {
		t.Fatalf("on the device's page: %+v", list)
	}

	// Approved, our job fails: one failed try with the code in words. The report that follows adds the evidence and no try.
	r.approve(win25H2)
	r.expect("approved", win25H2, "approved 0 by Folder test")
	r.scan(boot, []map[string]any{failure(win25H2, "0xC19001E1", now.Add(-14*time.Hour), evidence)}, nil, win25H2, monthly)
	r.expect("the old failure does not undo the approval", win25H2, "approved 0 by Folder test")
	ended := now.Add(-time.Hour)
	r.result(win25H2, "failed", -1047526943, ended, false)
	r.expect("our job failed", win25H2, "failed 1 by Folder test: Installation failed (0xC19001E1)")
	r.scan(boot, []map[string]any{failure(win25H2, "0xC19001E1", ended.Add(20*time.Second), map[string]any{"blocking_apps": []string{"Old VPN Client"}})}, nil, win25H2, monthly)
	r.expect("the report after the job", win25H2, "failed 1 by Folder test: Installation failed (0xC19001E1)")
	if list = r.failing(); len(list) != 1 || list[0].Cause.Key != "app" || list[0].Cause.Confidence != causeFound {
		t.Errorf("with the evidence: %+v", list)
	}
	// The Patching pages have the cause too, and nothing that only the server works with.
	w := httptest.NewRecorder()
	mustDo(t, r.m.listPatches(w, adminRequest("GET", "/rmm/patches?device_id="+itoa64(r.deviceID), "")))
	var page struct {
		Items []map[string]any `json:"items"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &page))
	for _, it := range page.Items {
		cause, _ := it["cause"].(map[string]any)
		if failed := it["update_id"] == win25H2; failed != (cause["key"] == "app") || failed != (it["failure_code"] == "0xC19001E1") {
			t.Errorf("in the list: %v", it)
		}
		for k := range it {
			if (strings.HasPrefix(k, "failure_") && k != "failure_code") || k == "result_at" || k == "await_restart" {
				t.Errorf("the list has %s", k)
			}
		}
	}
	if len(page.Items) != 2 {
		t.Errorf("%d updates in the list", len(page.Items))
	}
	// The activity names the update and the code.
	var n int
	mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select count(*) from activities where device_id = $1 and message like '%Windows 11, version 25H2: Installation failed (0xC19001E1)%'`, r.deviceID).Scan(&n))
	if n != 1 {
		t.Errorf("%d activity entries name the failure", n)
	}

	// Approved again after that failure: a report with the same failure leaves it approved; a new failure counts.
	r.approve(win25H2)
	old := []map[string]any{failure(win25H2, "0xC19001E1", ended.Add(20*time.Second), nil)}
	r.scan(boot, old, nil, win25H2, monthly)
	r.expect("approved again", win25H2, "approved 0 by Folder test")
	r.scan(boot, []map[string]any{failure(win25H2, "0x80070070", now.Add(-10*time.Minute), nil)}, nil, win25H2, monthly)
	r.expect("a new failure", win25H2, "failed 1 by Folder test: Installation failed (0x80070070)")
	// A person tries it on the device: the reason is the new one, and the try is not ours.
	r.scan(boot, []map[string]any{failure(win25H2, "0x80070020", now.Add(-5*time.Minute), nil)}, nil, win25H2, monthly)
	r.expect("someone else tried it", win25H2, "failed 1 by Folder test: Installation failed (0x80070020)")

	// An agent that cannot read the event log leaves the failures out: nothing changes. It installs: nothing is left.
	r.scan(boot, nil, nil, win25H2, monthly)
	r.expect("no word about failures", win25H2, "failed 1 by Folder test: Installation failed (0x80070020)")
	r.scan(boot, []map[string]any{}, nil, monthly)
	r.expect("it installed", win25H2, "installed 0 by Folder test")
	if list = r.failing(); len(list) != 0 {
		t.Errorf("still on the page: %+v", list)
	}
}

// A new version of Windows is installed only after the restart. Until then it counts as installed; when Windows lists it
// again afterwards, it failed, with its approval kept and its tries counted.
func TestUpdateFailureAfterTheRestart(t *testing.T) {
	r := newUpdRig(t)
	now := time.Now()
	boot, ended, restarted := now.Add(-72*time.Hour), now.Add(-3*time.Hour), now.Add(-2*time.Hour)
	history := []map[string]any{{"update_id": win25H2, "kind": "os", "title": "Windows 11, version 25H2", "installed_at": rfcTime(ended)}}
	install := func() {
		r.scan(boot, []map[string]any{}, nil, win25H2)
		r.approve(win25H2)
		r.result(win25H2, "installed", 0, ended, true)
	}

	install()
	r.scan(boot, []map[string]any{}, nil, win25H2)
	r.expect("before the restart", win25H2, "installed 0 by Folder test")
	// The restart went back to the old version. Windows' history still has the install.
	r.scan(restarted, []map[string]any{failure(win25H2, "0xC1900101", restarted.Add(time.Minute), map[string]any{"setupdiag": map[string]any{"rule": "FindRollbackFailure"}})}, history, win25H2)
	r.expect("after the restart", win25H2, "failed 1 by Folder test: Installation failed (0xC1900101)")
	r.scan(restarted, []map[string]any{failure(win25H2, "0xC1900101", restarted.Add(time.Minute), nil)}, history, win25H2)
	r.expect("at the next scan", win25H2, "failed 1 by Folder test: Installation failed (0xC1900101)")

	// The same without a word from Windows about why.
	mustExec(t, r.ctx, r.m.a.DB, `delete from device_patches where device_id = $1`, r.deviceID)
	install()
	r.scan(restarted, []map[string]any{}, history, win25H2)
	r.expect("listed again, no failure", win25H2, "failed 1 by Folder test: "+cameBackError)
	if list := r.failing(); len(list) != 1 || list[0].Cause.Key != "came_back" {
		t.Errorf("its cause: %+v", list)
	}

	// It worked: gone from the list.
	mustExec(t, r.ctx, r.m.a.DB, `delete from device_patches where device_id = $1`, r.deviceID)
	install()
	r.scan(restarted, []map[string]any{}, history)
	r.expect("installed", win25H2, "installed 0 by Folder test")
	var waits bool
	mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select await_restart from device_patches where device_id = $1 and update_id = $2`, r.deviceID, win25H2).Scan(&waits))
	if waits {
		t.Error("it still waits for a restart")
	}
	// Listed once more much later (a new revision, say): offered again as any update, not as a failure.
	r.scan(restarted, []map[string]any{}, nil, win25H2)
	r.expect("offered again", win25H2, "pending 0")
}

// finish ends the device's newest job of a kind, as its agent would.
func (r *updRig) finish(kind, status string) {
	r.t.Helper()
	var id int64
	var name, source string
	mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `update jobs set status = $3, finished_at = now() where id = (select max(id) from jobs where device_id = $1 and kind = $2) returning id, name, source`,
		r.deviceID, kind, status).Scan(&id, &name, &source))
	r.m.afterJob(r.ctx, r.deviceID, id, kind, name, source, status, nil, nil, nil)
}

// open lists the device's jobs that are not over: "update_repair:reset_update_files", "patch_install:<ids>".
func (r *updRig) open() string {
	r.t.Helper()
	var s string
	mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select coalesce(string_agg(kind || coalesce(':' || (payload ->> 'repair'), ':' || (payload -> 'update_ids' ->> 0) || '+' || (jsonb_array_length(payload -> 'update_ids') - 1), ''), ' ' order by id), '')
		from jobs where device_id = $1 and status in ('queued', 'sent', 'running')`, r.deviceID).Scan(&s))
	return s
}

func (r *updRig) repair(id, repair string, then bool) error {
	r.t.Helper()
	var row int64
	mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select id from device_patches where device_id = $1 and update_id = $2`, r.deviceID, id).Scan(&row))
	req := adminRequest("POST", "/", fmt.Sprintf(`{"patch_id":%d,"repair":"%s","then_install":%t}`, row, repair, then))
	req = req.WithContext(auth.WithUser(req.Context(), &auth.User{ID: r.userID, Name: "Folder test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}))
	return r.m.repairUpdate(httptest.NewRecorder(), withID(req, itoa64(r.deviceID)))
}

func TestUpdateRepairByHand(t *testing.T) {
	r := newUpdRig(t)
	now := time.Now()
	r.scan(now.Add(-72*time.Hour), []map[string]any{}, nil, win25H2, monthly)
	r.approve(monthly)
	r.result(monthly, "failed", -2147010798, now.Add(-time.Hour), false) // 0x80073712
	if list := r.failing(); len(list) != 1 || list[0].Cause.Key != "component_store" {
		t.Fatalf("the cause: %+v", list)
	}

	if err := r.repair(monthly, "format_c", true); statusOf(err) != 400 {
		t.Errorf("an unknown repair: %v", err)
	}
	if err := r.repair(win25H2, repairReset, true); statusOf(err) != 404 {
		t.Errorf("an update that did not fail: %v", err)
	}
	mustDo(t, r.repair(monthly, repairSystem, true))
	if got := r.open(); got != "update_repair:repair_system_files" {
		t.Fatalf("queued: %q", got)
	}
	// One at a time, and no installs meanwhile.
	if err := r.repair(monthly, repairReset, true); statusOf(err) != 409 {
		t.Errorf("a second repair: %v", err)
	}
	r.approve(win25H2)
	if _, err := r.m.installApproved(r.ctx, r.deviceID, nil, "manual", 0, true, true, []int64{}); statusOf(err) != 409 {
		t.Errorf("Install now during a repair: %v", err)
	}
	// It worked: only the repaired update is tried again, not what else is approved.
	r.finish("update_repair", "success")
	if got := r.open(); got != "patch_install:"+monthly+"+0" {
		t.Errorf("after the repair: %q", got)
	}
	// During an install no repair starts.
	if err := r.repair(monthly, repairReset, true); statusOf(err) != 409 {
		t.Errorf("a repair during an install: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	r.result(monthly, "failed", -2147010798, time.Now(), false)
	r.finish("patch_install", "failed")
	if list := r.failing(); len(list) != 1 || !list[0].Helpless || len(list[0].Repairs) != 1 || list[0].Repairs[0].Status != "success" || list[0].Repairs[0].InstallJobID == nil {
		t.Errorf("a repair that did not help: %+v", list)
	}
	// A repair that fails leads to nothing.
	mustDo(t, r.repair(monthly, repairReset, true))
	r.finish("update_repair", "failed")
	if got := r.open(); got != "" {
		t.Errorf("after a failed repair: %q", got)
	}

	// A restart: the update is tried once the device came back, also when it restarted before the job's answer arrived.
	mustDo(t, r.repair(monthly, repairRestart, true))
	mustExec(t, r.ctx, r.m.a.DB, `update jobs set sent_at = now() - interval '20 minutes' where device_id = $1 and kind = 'reboot'`, r.deviceID)
	r.finish("reboot", "success")
	r.m.advanceRepairs(r.ctx, r.deviceID)
	if got := r.open(); got != "" {
		t.Errorf("before the restart: %q", got)
	}
	mustExec(t, r.ctx, r.m.a.DB, `update devices set last_boot_at = now() - interval '10 minutes' where id = $1`, r.deviceID)
	r.m.advanceRepairs(r.ctx, r.deviceID)
	r.m.advanceRepairs(r.ctx, r.deviceID)
	if got := r.open(); got != "patch_install:"+monthly+"+0" {
		t.Errorf("after the restart: %q", got)
	}
	r.finish("patch_install", "failed")

	// Offline, too old, or in safe mode: refused with the reason.
	r.conn.safeMode = true
	if err := r.repair(monthly, repairReset, true); statusOf(err) != 409 || !strings.Contains(err.Error(), "safe mode") {
		t.Errorf("in safe mode: %v", err)
	}
	r.conn.safeMode, r.conn.caps = false, map[string]bool{}
	if err := r.repair(monthly, repairReset, true); statusOf(err) != 409 || !strings.Contains(err.Error(), "too old") {
		t.Errorf("an old agent: %v", err)
	}
	r.m.hub.remove(r.conn)
	if err := r.repair(monthly, repairReset, true); statusOf(err) != 409 || !strings.Contains(err.Error(), "offline") {
		t.Errorf("offline: %v", err)
	}
	// Every run is in the device's activity.
	var n int
	mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select count(*) from activities where device_id = $1 and kind = 'patch.repair' and message like '%(0x80073712)%Folder test%'`, r.deviceID).Scan(&n))
	if n != 3 {
		t.Errorf("%d repairs in the activity, want 3", n)
	}
}

func TestUpdateRepairByPolicy(t *testing.T) {
	r := newUpdRig(t)
	now := time.Now()
	r.scan(now.Add(-72*time.Hour), []map[string]any{}, nil, win25H2, monthly)
	r.approve(monthly)
	fail := func(code int64) {
		time.Sleep(10 * time.Millisecond)
		r.result(monthly, "failed", code, time.Now(), false)
		mustExec(t, r.ctx, r.m.a.DB, `update device_patches set retry_after = null where device_id = $1`, r.deviceID)
	}
	const damagedFiles, damagedDownload, needsRestart, suspended = -2147010798, -2145116154, -2145116140, -1047526943 // 0x80073712, 0x80242006, 0x80242014, 0xC19001E1
	fail(damagedFiles)

	if r.m.startAutoRepair(r.ctx, r.deviceID, r.policy(false, "if_required")) {
		t.Error("a policy that does not allow repairs started one")
	}
	fail(suspended)
	if r.m.startAutoRepair(r.ctx, r.deviceID, r.policy(true, "if_required")) {
		t.Error("0xC19001E1 alone started a repair")
	}
	fail(needsRestart)
	if r.m.startAutoRepair(r.ctx, r.deviceID, r.policy(true, "none")) {
		t.Error("a restart by a policy that never restarts devices")
	}
	fail(damagedFiles)
	ep := r.policy(true, "if_required")
	r.approve(win25H2)
	if !r.m.startAutoRepair(r.ctx, r.deviceID, ep) || r.open() != "update_repair:repair_system_files" {
		t.Fatalf("the first repair: %q", r.open())
	}
	// The window's installs follow it, all of them.
	r.finish("update_repair", "failed")
	if got := r.open(); !strings.HasPrefix(got, "patch_install:") || !strings.HasSuffix(got, "+1") {
		t.Errorf("after the repair: %q", got)
	}
	r.finish("patch_install", "failed")
	fail(damagedFiles)
	if r.m.startAutoRepair(r.ctx, r.deviceID, ep) {
		t.Error("the same repair again within 30 days")
	}
	fail(damagedDownload)
	if !r.m.startAutoRepair(r.ctx, r.deviceID, ep) || r.open() != "update_repair:reset_update_files" {
		t.Fatalf("the second repair: %q", r.open())
	}
	// It took too long: the installs wait for the next window.
	mustExec(t, r.ctx, r.m.a.DB, `update update_repairs set created_at = now() - interval '5 hours' where device_id = $1 and status = 'running'`, r.deviceID)
	r.finish("update_repair", "success")
	if got := r.open(); got != "" {
		t.Errorf("hours after the window opened: %q", got)
	}
	fail(needsRestart)
	if r.m.startAutoRepair(r.ctx, r.deviceID, ep) {
		t.Error("a third repair")
	}
	// After 30 days they no longer count.
	mustExec(t, r.ctx, r.m.a.DB, `update update_repairs set created_at = now() - interval '31 days' where device_id = $1`, r.deviceID)
	if !r.m.startAutoRepair(r.ctx, r.deviceID, ep) || r.open() != "reboot" {
		t.Errorf("a month later: %q", r.open())
	}
	r.finish("reboot", "success")
	mustExec(t, r.ctx, r.m.a.DB, `update update_repairs set give_up_at = now() - interval '1 minute' where device_id = $1 and status = 'restarting'`, r.deviceID)
	r.m.advanceRepairs(r.ctx, 0)
	var reason string
	mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select error from update_repairs where device_id = $1 order by id desc limit 1`, r.deviceID).Scan(&reason))
	if reason != "The device did not restart." {
		t.Errorf("a restart that never came: %q", reason)
	}
}

// The codes stored before this version are rewritten once: the statement of migration 0333 itself, on rows as they were.
// Another program disabled the Windows Update service during the installation: the page says so, and nothing is repaired.
func TestUpdateFailureServiceTurnedOff(t *testing.T) {
	r := newUpdRig(t)
	now := time.Now()
	booted := now.Add(-72 * time.Hour)
	r.scan(booted, []map[string]any{}, nil, win25H2)
	r.approve(win25H2)
	ep := r.policy(true, "if_required")
	cause := func(when, want string) updateCause {
		t.Helper()
		list := r.failing()
		if len(list) != 1 || list[0].Cause.Key != want {
			t.Fatalf("%s: %+v, want %s", when, list, want)
		}
		return list[0].Cause
	}
	const suspended = -1047526943 // 0xC19001E1
	first := now.Add(-3 * time.Hour)
	r.result(win25H2, "failed", suspended, first, false)
	cause("only the code", "unknown")

	off := map[string]any{"service_off": map[string]any{"at": rfcTime(first.Add(-9 * time.Second)), "times": 84}}
	r.scan(booted, []map[string]any{failure(win25H2, "0xC19001E1", first, off)}, nil, win25H2)
	c := cause("the device's records", "service_turned_off")
	if c.Confidence != causeFound || len(c.Repairs) != 0 || !strings.Contains(c.Detail, "disabled 9 seconds before the failure, and at least 84 times") {
		t.Errorf("the cause: %+v", c)
	}
	mustExec(t, r.ctx, r.m.a.DB, `update device_patches set retry_after = null where device_id = $1`, r.deviceID)
	if r.m.startAutoRepair(r.ctx, r.deviceID, ep) || r.open() != "" {
		t.Errorf("a repair started by itself: %q", r.open())
	}
	// What was found for one failure says nothing about the next.
	r.result(win25H2, "failed", suspended, now, false)
	cause("a new failure", "unknown")
}

func TestUpdateFailureOldCodes(t *testing.T) {
	r := newUpdRig(t)
	file, err := os.ReadFile("internal/db/migrations/0333_update_failures.sql")
	mustDo(t, err)
	_, rest, ok := strings.Cut(string(file), "update device_patches p set")
	statement, _, ok2 := strings.Cut(rest, ";")
	if !ok || !ok2 {
		t.Fatal("the statement is not in the migration any more")
	}
	want := map[string]string{
		"Installation failed (-1.047526943e+09)":                   "Installation failed (0xC19001E1)|0xC19001E1",
		"Installation failed (-1047526943)":                        "Installation failed (0xC19001E1)|0xC19001E1",
		"Installation failed (0)":                                  "Installation failed|",
		"Installation failed (0x80070643)":                         "Installation failed (0x80070643)|",
		"Update is no longer offered by Windows Update (12345678)": "Update is no longer offered by Windows Update (12345678)|",
	}
	for stored := range want {
		mustExec(t, r.ctx, r.m.a.DB, `insert into device_patches(device_id, update_id, title, status, error, last_failed_at) values($1, $2, $2, 'failed', $2, now())`, r.deviceID, stored)
	}
	mustExec(t, r.ctx, r.m.a.DB, "update device_patches p set"+statement)
	for stored, w := range want {
		var got string
		mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select error || '|' || coalesce(failure_code, '') from device_patches where device_id = $1 and update_id = $2`, r.deviceID, stored).Scan(&got))
		if got != w {
			t.Errorf("%s: %q, want %q", stored, got, w)
		}
	}
}
