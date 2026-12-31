//go:build integration

// One agent update is offered to a device at a time (agentupdate.go, bundle.go), against a real database (a throwaway
// copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'AgentOffer' -v
package rmm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/app"
)

// connect connects a device to a module's hub, as its agent does.
func connect(m *module, dev int64) *agentConn {
	c := &agentConn{deviceID: dev, approved: true, version: "0.1.52", caps: map[string]bool{}, send: make(chan []byte, 256), done: make(chan struct{}), connected: time.Now()}
	m.hub.add(c)
	return c
}

// updatesSent takes what was sent to a connection and returns the versions of the update messages.
func updatesSent(t *testing.T, c *agentConn) []string {
	t.Helper()
	var out []string
	for {
		select {
		case raw := <-c.send:
			var frame struct{ Type, Version string }
			mustDo(t, json.Unmarshal(raw, &frame))
			if frame.Type == "update" {
				out = append(out, frame.Version)
			}
		default:
			return out
		}
	}
}

func TestAgentOfferStandsUntilAnswered(t *testing.T) {
	p := newPauseTest(t, 1)
	dev := p.devs[0]
	c := connect(p.m, dev)
	want := func(when string, versions ...string) {
		t.Helper()
		if got := updatesSent(t, c); strings.Join(got, " ") != strings.Join(versions, " ") {
			t.Fatalf("%s: offered %v; want %v", when, got, versions)
		}
	}
	waiting := func(when, reason string) {
		t.Helper()
		dec, err := p.m.decideUpdate(p.ctx, dev)
		mustDo(t, err)
		if dec.State != "waiting" || !strings.Contains(dec.Reason, reason) {
			t.Fatalf("%s: %+v; want waiting, %q", when, dec, reason)
		}
	}

	// While the server adds the builds it came with, nothing is offered.
	p.m.bundling.Store(true)
	p.m.considerUpdate(p.ctx, c)
	want("while builds are added")
	waiting("while builds are added", "still adding the builds")
	p.m.bundling.Store(false)

	// Several changes at the same moment: one offer.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); p.m.considerUpdate(p.ctx, c) }()
	}
	wg.Wait()
	want("considered eight times side by side", p.version)
	waiting("after the offer", "downloading it or waiting for running jobs")

	// It stands while the device waits for running jobs, also when a technician asks for it.
	p.report(dev, "deferred", "1 job(s) are running")
	p.m.considerUpdate(p.ctx, c)
	mustExec(t, p.ctx, p.m.a.DB, `update devices set agent_update_requested = 'latest' where id = $1`, dev)
	p.m.considerUpdate(p.ctx, c)
	want("while the device waits for jobs")
	mustExec(t, p.ctx, p.m.a.DB, `update devices set agent_update_requested = null where id = $1`, dev)

	// A newer build waits for the one the device is working on.
	const newer = "9.8.8"
	mustExec(t, p.ctx, p.m.a.DB, `insert into agent_releases(version, os, arch, component, storage_key, sha256, size, active)
		values($1, 'windows', $2, 'agent', 'test', 'x', 1, true)`, newer, p.arch)
	mustExec(t, p.ctx, p.m.a.DB, `insert into agent_rollouts(version, os, arch, stage) values($1, 'windows', $2, 'all')`, newer, p.arch)
	p.m.considerUpdate(p.ctx, c)
	want("a newer build during the offer")
	waiting("a newer build during the offer", "still working on "+p.version)

	// Once the device says that the update failed, the newer build goes out.
	p.report(dev, "failed", badHash)
	p.m.considerUpdate(p.ctx, c)
	want("after the failure", newer)

	// An offer nothing was heard of is repeated after an hour, and at once on a new connection.
	c.offer.Store(&updateOffer{version: newer, at: time.Now().Add(-updateOfferStands)})
	p.m.considerUpdate(p.ctx, c)
	want("an hour later", newer)
	c = connect(p.m, dev)
	p.m.considerUpdate(p.ctx, c)
	want("on a new connection", newer)
}

// After an update of the server, devices connect while it registers the builds that came with it. Each build has every
// connected device considered; the device is still offered the new agent once.
func TestAgentOfferWhileBundleRegisters(t *testing.T) {
	ctx, _, stamp := reviewDB(t)
	m := get(testApp) // the module ImportBuild uses
	_, devs := reviewDevices(t, 1)
	// Builds for Linux are stored as they are, so the test needs no signing.
	mustExec(t, ctx, m.a.DB, `update devices set os_family = 'linux', arch = 'aarch64', agent_version = '1.0.0' where id = $1`, devs[0])
	version, other := "9.8.7-offertest"+stamp, "1.0.0-offertest"+stamp

	oldCfg, oldMaint := *m.a.Cfg, m.a.Maint
	m.a.Cfg.DataDir, m.a.Cfg.BundleDir, m.a.Maint = t.TempDir(), t.TempDir(), app.NewMaintenance(m.a.DB)
	saved := map[string]json.RawMessage{bundleSettingKey: nil, agentUpdateSettingKey: nil}
	for key := range saved {
		var v json.RawMessage
		_, err := m.a.GetSetting(ctx, key, &v)
		mustDo(t, err)
		saved[key] = v
	}
	c := connect(m, devs[0])
	t.Cleanup(func() {
		bg := context.Background()
		m.hub.remove(c)
		_, _ = m.a.DB.Exec(bg, `delete from agent_rollouts where version like '%offertest'||$1||'%'`, stamp)
		_, _ = m.a.DB.Exec(bg, `delete from agent_releases where version like '%offertest'||$1||'%'`, stamp)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where summary like '%offertest'||$1||'%'`, stamp)
		_, _ = m.a.DB.Exec(bg, `delete from activities where message like '%offertest'||$1||'%'`, stamp)
		for key, v := range saved {
			if v != nil {
				_ = m.a.SetSetting(bg, key, v)
			} else {
				_, _ = m.a.DB.Exec(bg, `delete from settings where key = $1`, key)
			}
		}
		m.a.Cfg.DataDir, m.a.Cfg.BundleDir, m.a.Maint = oldCfg.DataDir, oldCfg.BundleDir, oldMaint
	})
	keepAll := 0
	mustDo(t, m.a.SetSetting(ctx, agentUpdateSettingKey, agentUpdateSettings{AutoRollout: "all", KeepBuilds: &keepAll}))

	file := filepath.Join(m.a.Cfg.BundleDir, "build")
	mustDo(t, os.WriteFile(file, []byte("a build"), 0o600))
	sum, size, err := fileSHA256(file)
	mustDo(t, err)
	build := func(component, version string) bundleBuild {
		return bundleBuild{Component: component, Version: version, OS: "linux", Arch: "aarch64", File: "build", SHA256: sum, Size: size}
	}
	builds := []bundleBuild{build("tray", version), build("agent", version)}
	for _, n := range []string{".1", ".2", ".3", ".4"} { // as many as the admin access module has
		builds = append(builds, build("tray", other+n))
	}
	raw, err := json.Marshal(map[string]any{"builds": builds})
	mustDo(t, err)
	mustDo(t, os.WriteFile(filepath.Join(m.a.Cfg.BundleDir, "bundle.json"), raw, 0o600))

	m.registerBundle(ctx)
	var registered int
	mustDo(t, m.a.DB.QueryRow(ctx, `select count(*) from agent_releases where version like '%offertest'||$1||'%'`, stamp).Scan(&registered))
	if registered != len(builds) {
		t.Fatalf("%d builds registered; want %d", registered, len(builds))
	}
	var got []string
	for deadline := time.Now().Add(20 * time.Second); len(got) == 0 && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		got = updatesSent(t, c)
	}
	time.Sleep(2 * time.Second) // whatever else is under way
	if got = append(got, updatesSent(t, c)...); len(got) != 1 || got[0] != version {
		t.Fatalf("offered %v; want %s once", got, version)
	}
}
