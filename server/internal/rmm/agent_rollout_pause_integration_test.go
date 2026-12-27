//go:build integration

// Whether failures pause an agent rollout, and after how many devices, against a real database (a throwaway copy;
// TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RolloutPause' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

type pauseTest struct {
	t       *testing.T
	ctx     context.Context
	m       *module
	version string
	arch    string
	devs    []int64
	rollout int64
	user    *auth.User
	router  chi.Router
}

// newPauseTest makes a build with a rollout (stage all, no number of its own) and devices of one client, all on a
// platform of their own, and puts the "agent_updates" setting back afterwards.
func newPauseTest(t *testing.T, devices int) *pauseTest {
	t.Helper()
	ctx, m, stamp := reviewDB(t)
	a := m.a
	p := &pauseTest{t: t, ctx: ctx, m: m, version: "9.8.7", arch: "pausetest-" + stamp}
	var saved json.RawMessage
	had, err := a.GetSetting(ctx, agentUpdateSettingKey, &saved)
	mustDo(t, err)
	_, p.devs = reviewDevices(t, devices)
	mustExec(t, ctx, a.DB, `update devices set os_family = 'windows', arch = $2, agent_version = '1.0.0', created_at = now() - interval '2 days' where id = any($1)`, p.devs, p.arch)
	mustExec(t, ctx, a.DB, `insert into agent_releases(version, os, arch, component, storage_key, sha256, size, active)
		values($1, 'windows', $2, 'agent', 'test', 'x', 1, true)`, p.version, p.arch)
	mustDo(t, a.DB.QueryRow(ctx, `insert into agent_rollouts(version, os, arch, stage, started_at, failures_since)
		values($1, 'windows', $2, 'all', now() - interval '30 hours', now() - interval '30 hours') returning id`, p.version, p.arch).Scan(&p.rollout))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from agent_rollouts where arch = $1`, p.arch)
		_, _ = a.DB.Exec(bg, `delete from agent_releases where arch = $1`, p.arch)
		if had {
			_ = a.SetSetting(bg, agentUpdateSettingKey, saved)
		} else {
			_, _ = a.DB.Exec(bg, `delete from settings where key = $1`, agentUpdateSettingKey)
		}
	})
	p.setting(agentUpdateSettings{})

	var userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	p.user = &auth.User{ID: userID, Name: "Pause test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	p.user.Role = auth.Level(p.user.Perms)
	p.router = chi.NewRouter()
	p.router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), p.user)))
		})
	})
	// As rmm.go mounts them: what the technician routes and the admin routes need is part of the test.
	p.router.Route("/rmm", func(r chi.Router) { m.mountUpdates(r, chi.NewRouter()) })
	admin := p.router.With(auth.RequireAdmin)
	admin.Put("/rmm/agent-updates/settings", httpx.H(m.putAgentUpdateSettings))
	admin.Post("/rmm/agent-rollouts", httpx.H(m.createRollout))
	admin.Post("/rmm/agent-rollouts/{id}/resume", httpx.H(m.rolloutAction("resume")))
	return p
}

// setting saves the setting as given, keeping every build so that no test deletes the database's own.
func (p *pauseTest) setting(s agentUpdateSettings) {
	p.t.Helper()
	keepAll := 0
	s.KeepBuilds = &keepAll
	mustDo(p.t, p.m.a.SetSetting(p.ctx, agentUpdateSettingKey, s))
}

func (p *pauseTest) call(method, path, body string) (int, map[string]any) {
	p.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	p.router.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// Reasons as agents report them.
const (
	noLookup = "the download could not be started: error sending request for url (https://itkj.example/agent/v1/download/agent): " +
		"client error (Connect): dns error: No such host is known. (os error 11001)"
	badHash = "the SHA-256 of the download does not match (got 00)"
)

// offer offers a device the build, again if it had it before, as considerUpdate does.
func (p *pauseTest) offer(dev int64) {
	p.t.Helper()
	mustExec(p.t, p.ctx, p.m.a.DB, `insert into agent_update_attempts(device_id, version, source, status) values($1, $2, 'rollout', 'offered')
		on conflict (device_id, version) do update set status = 'offered', started_at = null, finished_at = null, reason = null`, dev, p.version)
}

// report has a device say how the update goes, as its agent does.
func (p *pauseTest) report(dev int64, state, reason string) {
	p.t.Helper()
	mustDo(p.t, p.m.onAgentUpdateEvent(p.ctx, &agentConn{deviceID: dev}, map[string]any{"version": p.version, "state": state, "reason": reason}, ""))
}

// fail has a device refuse the build it downloaded: a failure that counts.
func (p *pauseTest) fail(dev int64) {
	p.t.Helper()
	p.offer(dev)
	p.report(dev, "failed", badHash)
}

// noDownload has a device report that it could not download the build: a failure that does not count.
func (p *pauseTest) noDownload(dev int64) {
	p.t.Helper()
	p.offer(dev)
	p.report(dev, "failed", noLookup)
}

func (p *pauseTest) want(when, state string) {
	p.t.Helper()
	var got string
	mustDo(p.t, p.m.a.DB.QueryRow(p.ctx, `select state from agent_rollouts where id = $1`, p.rollout).Scan(&got))
	if got != state {
		p.t.Fatalf("%s: the rollout is %s; want %s", when, got, state)
	}
}

// Without a choice in the settings a rollout pauses at the second failed device; with a number, at that number; a
// number of the rollout's own goes before the setting's.
func TestRolloutPauseLimit(t *testing.T) {
	three, one := 3, 1
	for _, c := range []struct {
		name    string
		setting agentUpdateSettings
		own     *int
		halts   int // the failed device that halts it
	}{
		{"nothing set", agentUpdateSettings{}, nil, 2},
		{"three in the settings", agentUpdateSettings{MaxFailures: &three}, nil, 3},
		{"one in the settings", agentUpdateSettings{MaxFailures: &one}, nil, 1},
		{"three of its own", agentUpdateSettings{MaxFailures: &one}, &three, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPauseTest(t, 4)
			p.setting(c.setting)
			mustExec(t, p.ctx, p.m.a.DB, `update agent_rollouts set max_failures = $2 where id = $1`, p.rollout, c.own)
			// The same device failing again is still one device.
			for range 2 {
				p.fail(p.devs[0])
			}
			for n := 1; n < c.halts; n++ {
				p.want("below the limit", "active")
				p.fail(p.devs[n])
			}
			p.want("at the limit", "halted")
		})
	}
}

// With pausing off, failures are recorded and listed but the rollout goes on, for the devices that failed too. Turned
// on again, the next failure counts together with the earlier ones.
func TestRolloutPauseOff(t *testing.T) {
	p := newPauseTest(t, 5)
	one := 1
	mustExec(t, p.ctx, p.m.a.DB, `update agent_rollouts set max_failures = $2 where id = $1`, p.rollout, &one)
	if st, out := p.call("PUT", "/rmm/agent-updates/settings", `{"pause_on_failures":false}`); st != 200 || out["pause_on_failures"] != false || out["max_failures"] != 2.0 {
		t.Fatalf("turn off: %d %v", st, out)
	}
	for _, d := range p.devs[:3] {
		p.fail(d)
	}
	p.want("three failed devices with pausing off", "active")
	var listed int
	_, out := p.call("GET", "/rmm/agent-updates/overview", "")
	attention, _ := out["attention"].([]any)
	for _, a := range attention {
		if row, _ := a.(map[string]any); row["version"] == p.version && row["reason"] == badHash {
			listed++
		}
	}
	if listed != 3 {
		t.Errorf("%d failed devices listed; want 3", listed)
	}
	// Another device is offered the build, and a failed one again after its wait.
	mustExec(t, p.ctx, p.m.a.DB, `update agent_update_attempts set next_offer_at = now() - interval '1 minute' where device_id = $1`, p.devs[0])
	for _, d := range []int64{p.devs[4], p.devs[0]} {
		if dec, err := p.m.decideUpdate(p.ctx, d); err != nil || dec.State != "offer" || dec.Target != p.version {
			t.Errorf("device %d: %+v %v; want an offer of %s", d, dec, err, p.version)
		}
	}
	if st, _ := p.call("PUT", "/rmm/agent-updates/settings", `{"pause_on_failures":true}`); st != 200 {
		t.Fatalf("turn on: %d", st)
	}
	p.want("turned on, before another failure", "active")
	p.fail(p.devs[3])
	p.want("turned on, after another failure", "halted")
}

// A halted rollout stays halted whatever changes in the settings, until someone resumes it; then it counts from zero.
func TestRolloutPauseHaltedStays(t *testing.T) {
	p := newPauseTest(t, 4)
	p.fail(p.devs[0])
	p.fail(p.devs[1])
	p.want("two failures", "halted")
	for _, body := range []string{`{"max_failures":10}`, `{"pause_on_failures":false}`, `{"pause_on_failures":true,"max_failures":2}`} {
		if st, _ := p.call("PUT", "/rmm/agent-updates/settings", body); st != 200 {
			t.Fatalf("%s: %d", body, st)
		}
		p.m.sweepUpdates(p.ctx)
		p.want(body, "halted")
	}
	if st, _ := p.call("POST", "/rmm/agent-rollouts/"+itoa64(p.rollout)+"/resume", ""); st != 200 {
		t.Fatalf("resume: %d", st)
	}
	p.fail(p.devs[2])
	p.want("one failure since the resume", "active")
	p.fail(p.devs[3])
	p.want("two failures since the resume", "halted")
}

// A pilot does not promote itself while one of its devices has failed, unless failures do not pause rollouts. Without
// a single success it never does.
func TestRolloutPausePilot(t *testing.T) {
	p := newPauseTest(t, 2)
	mustExec(t, p.ctx, p.m.a.DB, `update agent_rollouts set stage = 'pilot', pilot_percent = 100, auto_promote_hours = 24 where id = $1`, p.rollout)
	stage := func(when, want string) {
		t.Helper()
		p.m.sweepUpdates(p.ctx)
		var got string
		mustDo(t, p.m.a.DB.QueryRow(p.ctx, `select stage from agent_rollouts where id = $1`, p.rollout).Scan(&got))
		if got != want {
			t.Fatalf("%s: stage %s; want %s", when, got, want)
		}
	}
	p.fail(p.devs[0])
	off := false
	p.setting(agentUpdateSettings{PauseOnFailures: &off})
	stage("pausing off, no success", "pilot")
	mustExec(t, p.ctx, p.m.a.DB, `insert into agent_update_attempts(device_id, version, source, status, finished_at) values($1, $2, 'rollout', 'succeeded', now())`, p.devs[1], p.version)
	p.setting(agentUpdateSettings{})
	stage("pausing on, one failure", "pilot")
	p.setting(agentUpdateSettings{PauseOnFailures: &off})
	stage("pausing off, one failure and one success", "all")
}

// Devices that could not download the build never pause a rollout, however many they are; they are listed as failed,
// marked, and offered the build again. Other failures count as before, beside them.
func TestRolloutPauseNoDownload(t *testing.T) {
	p := newPauseTest(t, 7)
	for i, reason := range []string{noLookup, "the download returned 503 Service Unavailable", "the download was interrupted: error decoding response body",
		trayDownloadFailure + noLookup} {
		p.offer(p.devs[i])
		p.report(p.devs[i], "failed", reason)
	}
	p.want("four devices without the download", "active")

	_, out := p.call("GET", "/rmm/agent-updates/overview", "")
	marked := func(rows any) (n int) {
		list, _ := rows.([]any)
		for _, a := range list {
			if row, _ := a.(map[string]any); row["version"] == p.version && row["status"] == "failed" && row["never_downloaded"] == true {
				n++
			}
		}
		return n
	}
	if n := marked(out["attention"]); n != 4 {
		t.Errorf("%d devices listed as failed and marked; want 4", n)
	}
	releases, _ := out["releases"].([]any)
	for _, r := range releases {
		if row, _ := r.(map[string]any); row["arch"] == p.arch && (row["failed"] != 4.0 || row["never_downloaded"] != 4.0) {
			t.Errorf("the build's counts: %v failed, %v never downloaded; want 4 and 4", row["failed"], row["never_downloaded"])
		}
	}
	if _, out := p.call("GET", "/rmm/agent-updates?version="+p.version, ""); marked(out["items"]) != 4 {
		t.Errorf("the attempts: %v", out)
	}
	var failures int
	var wait bool
	mustDo(t, p.m.a.DB.QueryRow(p.ctx, `select failures, next_offer_at > now() + interval '10 minutes' from agent_update_attempts where device_id = $1`,
		p.devs[0]).Scan(&failures, &wait))
	if failures != 1 || !wait {
		t.Errorf("after one failure: %d failures, retry scheduled %v", failures, wait)
	}

	p.fail(p.devs[4])
	p.want("one more device refused the file", "active")
	p.noDownload(p.devs[5])
	p.want("and another could not download it", "active")
	p.fail(p.devs[6])
	p.want("a second device refused the file", "halted")
	var reason string
	mustDo(t, p.m.a.DB.QueryRow(p.ctx, `select halted_reason from agent_rollouts where id = $1`, p.rollout).Scan(&reason))
	if reason != "2 devices failed to update or rolled back" {
		t.Errorf("why it halted: %q", reason)
	}
}

// What counts for one device, with a rollout that pauses at the first.
func TestRolloutPauseWhatCounts(t *testing.T) {
	type step struct{ state, reason string }
	for _, c := range []struct {
		name  string
		steps []step // "offered" starts another try
		want  string
	}{
		{"could not download, five times", []step{{"failed", noLookup}, {"offered", ""}, {"failed", noLookup}, {"offered", ""}, {"failed", noLookup},
			{"offered", ""}, {"failed", noLookup}, {"offered", ""}, {"failed", noLookup}}, "active"},
		{"refused the file", []step{{"failed", badHash}}, "halted"},
		{"no reason", []step{{"failed", ""}}, "halted"},
		{"installed and rolled back", []step{{"started", ""}, {"rolled_back", "the new version did not reach the server"}}, "halted"},
		{"rolled back, whatever the reason says", []step{{"started", ""}, {"rolled_back", noLookup}}, "halted"},
		{"had everything, then failed", []step{{"started", ""}, {"failed", noLookup}}, "halted"},
		{"could not download, then rolled back", []step{{"failed", noLookup}, {"offered", ""}, {"started", ""}, {"rolled_back", "x"}}, "halted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPauseTest(t, 1)
			one := 1
			p.setting(agentUpdateSettings{MaxFailures: &one})
			p.offer(p.devs[0])
			for _, s := range c.steps {
				if s.state == "offered" {
					p.offer(p.devs[0])
				} else {
					p.report(p.devs[0], s.state, s.reason)
				}
			}
			p.want("at the end", c.want)
		})
	}
}

// A device that rolled back still counts when its next try cannot download the build, until the rollout is resumed or
// the device succeeds.
func TestRolloutPauseRolledBackStillCounts(t *testing.T) {
	p := newPauseTest(t, 3)
	rolledBackThenNoDownload := func(dev int64) {
		t.Helper()
		p.offer(dev)
		p.report(dev, "started", "")
		p.report(dev, "rolled_back", "the new version did not reach the server")
		p.noDownload(dev)
	}
	rolledBackThenNoDownload(p.devs[0])
	p.want("one device", "active")
	_, out := p.call("GET", "/rmm/agent-updates?version="+p.version, "")
	if items, _ := out["items"].([]any); len(items) != 1 || items[0].(map[string]any)["never_downloaded"] != false {
		t.Errorf("a device that rolled back before is marked: %v", out)
	}
	p.fail(p.devs[1])
	p.want("and a second one", "halted")

	if st, _ := p.call("POST", "/rmm/agent-rollouts/"+itoa64(p.rollout)+"/resume", ""); st != 200 {
		t.Fatal("resume")
	}
	p.noDownload(p.devs[0])
	p.fail(p.devs[1])
	p.want("resumed: the first could not download, the second failed", "active")
	p.offer(p.devs[1])
	p.m.noteAgentVersion(p.ctx, p.devs[1], p.version)
	p.noDownload(p.devs[1])
	p.fail(p.devs[2])
	p.want("the second succeeded in between", "active")
}

// Pilot devices that could not download the build do not hold back the promotion, but the pilot still needs a success.
func TestRolloutPausePilotNoDownload(t *testing.T) {
	p := newPauseTest(t, 3)
	mustExec(t, p.ctx, p.m.a.DB, `update agent_rollouts set stage = 'pilot', pilot_percent = 100, auto_promote_hours = 24 where id = $1`, p.rollout)
	stage := func(when, want string) {
		t.Helper()
		p.m.sweepUpdates(p.ctx)
		var got string
		mustDo(t, p.m.a.DB.QueryRow(p.ctx, `select stage from agent_rollouts where id = $1`, p.rollout).Scan(&got))
		if got != want {
			t.Fatalf("%s: stage %s; want %s", when, got, want)
		}
	}
	for _, d := range p.devs {
		p.noDownload(d)
	}
	stage("no device could download it", "pilot")
	p.want("no device could download it", "active")
	p.offer(p.devs[0])
	p.m.noteAgentVersion(p.ctx, p.devs[0], p.version)
	p.fail(p.devs[1])
	stage("one success, one refused the file", "pilot")
	p.offer(p.devs[1])
	p.m.noteAgentVersion(p.ctx, p.devs[1], p.version)
	stage("two successes, one could not download it", "all")
}

// The upgrade sorts the attempts that failed before it the same way as new ones.
func TestRolloutPauseUpgrade(t *testing.T) {
	raw, err := os.ReadFile("internal/db/migrations/0335_rollout_failure_setting.sql") // TestMain runs from server/
	mustDo(t, err)
	_, backfill, ok := strings.Cut(string(raw), "add column install_failed_at timestamptz;")
	if !ok {
		t.Fatal("the migration has no such step")
	}
	p := newPauseTest(t, len(failureReasons)+2)
	for i, c := range failureReasons {
		mustExec(t, p.ctx, p.m.a.DB, `insert into agent_update_attempts(device_id, version, source, status, reason, finished_at)
			values($1, $2, 'rollout', 'failed', nullif($3, ''), now() - interval '1 day')`, p.devs[i], p.version, c.reason)
	}
	n := len(failureReasons)
	mustExec(t, p.ctx, p.m.a.DB, `insert into agent_update_attempts(device_id, version, source, status, reason, started_at, finished_at)
		values($1, $3, 'rollout', 'rolled_back', $4, now(), now()), ($2, $3, 'rollout', 'failed', $4, now(), now())`, p.devs[n], p.devs[n+1], p.version, noLookup)
	tx, err := p.m.a.DB.Begin(p.ctx)
	mustDo(t, err)
	defer tx.Rollback(p.ctx) // the other attempts in this database stay as they are
	_, err = tx.Exec(p.ctx, backfill)
	mustDo(t, err)
	for i, d := range p.devs {
		var counts bool
		mustDo(t, tx.QueryRow(p.ctx, `select install_failed_at is not distinct from finished_at from agent_update_attempts where device_id = $1`, d).Scan(&counts))
		reason, want := noLookup+" (started)", true
		if i < n {
			reason, want = failureReasons[i].reason, !failureReasons[i].never
		}
		if counts != want {
			t.Errorf("%q counts: %v; want %v", reason, counts, want)
		}
	}
}

// The settings are checked, shown, audited, and for administrators only; a rollout started without a number follows
// them.
func TestRolloutPauseSettings(t *testing.T) {
	p := newPauseTest(t, 1)
	if st, out := p.call("GET", "/rmm/agent-updates/settings", ""); st != 200 || out["pause_on_failures"] != true || out["max_failures"] != 2.0 {
		t.Fatalf("defaults: %d %v", st, out)
	}
	for _, body := range []string{`{}`, `{"max_failures":0}`, `{"max_failures":-3}`, `{"max_failures":1001}`, `{"max_failures":2.5}`, `{"max_failures":"3"}`,
		`{"pause_on_failures":"no"}`, `{"pause_on_failures":false,"max_failures":0}`} {
		if st, _ := p.call("PUT", "/rmm/agent-updates/settings", body); st != 400 {
			t.Errorf("%s: %d; want 400", body, st)
		}
	}
	if on, limit := p.m.failurePause(p.ctx); !on || limit != 2 {
		t.Fatalf("a refused change was saved: %v %d", on, limit)
	}
	var last int64
	mustDo(t, p.m.a.DB.QueryRow(p.ctx, `select coalesce(max(id), 0) from audit_log`).Scan(&last))
	if st, out := p.call("PUT", "/rmm/agent-updates/settings", `{"max_failures":7}`); st != 200 || out["max_failures"] != 7.0 || out["pause_on_failures"] != true || out["keep_builds"] != 0.0 {
		t.Fatalf("seven: %d %v", st, out)
	}
	if st, out := p.call("PUT", "/rmm/agent-updates/settings", `{"pause_on_failures":false}`); st != 200 || out["max_failures"] != 7.0 || out["pause_on_failures"] != false {
		t.Fatalf("off: %d %v", st, out)
	}
	rows, err := p.m.a.QueryMaps(p.ctx, `select summary, user_id from audit_log where id > $1 and entity_type = 'setting' order by id`, last)
	mustDo(t, err)
	if len(rows) != 2 || rows[0]["summary"] != "Pause an agent rollout after failures: yes, after 7 failed devices" ||
		rows[1]["summary"] != "Pause an agent rollout after failures: no" || rows[0]["user_id"] != p.user.ID {
		t.Errorf("audit: %v", rows)
	}

	number := func(body string) any {
		t.Helper()
		st, out := p.call("POST", "/rmm/agent-rollouts", `{"version":"`+p.version+`","arch":"`+p.arch+`","stage":"all"`+body+`}`)
		if st != 201 {
			t.Fatalf("rollout%s: %d %v", body, st, out)
		}
		return out["max_failures"]
	}
	if n := number(`,"max_failures":4`); n != 4.0 {
		t.Errorf("a rollout with a number of its own: %v", n)
	}
	if n := number(""); n != nil {
		t.Errorf("a rollout without a number: %v; want null", n)
	}
	if st, _ := p.call("POST", "/rmm/agent-rollouts", `{"version":"`+p.version+`","arch":"`+p.arch+`","stage":"all","max_failures":0}`); st != 400 {
		t.Errorf("a rollout that pauses after 0 devices: %d; want 400", st)
	}

	// Someone who manages devices but is no administrator can look, not change.
	p.user = &auth.User{ID: p.user.ID, Name: "Pause test", Perms: map[string]bool{"devices.view": true, "devices.manage": true, "automation.edit": true}, AllClients: true}
	p.user.Role = auth.Level(p.user.Perms)
	if st, _ := p.call("PUT", "/rmm/agent-updates/settings", `{"max_failures":3}`); st != 403 {
		t.Errorf("change by a technician: %d; want 403", st)
	}
	if st, _ := p.call("GET", "/rmm/agent-updates/settings", ""); st != 200 {
		t.Errorf("view by a technician: %d; want 200", st)
	}
}
