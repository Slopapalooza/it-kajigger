//go:build integration

// The JIT admin module's release plumbing against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'JitModule' -v
package rmm

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestJitModuleIntegration(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	// A version newer than anything real, so it is the newest complete build.
	version := "99.0." + strings.TrimLeft(stamp, "0")
	partial := "99.1." + strings.TrimLeft(stamp, "0")
	deleted := "99.2." + strings.TrimLeft(stamp, "0")
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `delete from agent_releases where version in ($1, $2, $3)`, version, partial, deleted)
		_, _ = a.DB.Exec(context.Background(), `delete from jit_release_history where version in ($1, $2, $3)`, version, partial, deleted)
		jitBuilds.mu.Lock()
		jitBuilds.offers, jitBuilds.last = nil, nil
		jitBuilds.mu.Unlock()
	})
	insert := func(v, component, sum string) error {
		_, err := a.DB.Exec(ctx, `insert into agent_releases(version, os, arch, component, storage_key, sha256, size, signature)
			values($1, 'windows', 'x86_64', $2, 'jit-test-'||$1||'-'||$2, $3, 1, '{"signed": true}'::jsonb)`, v, component, sum)
		return err
	}
	// Migrations 0151 and 0162: the four components are accepted (this version, from after the elevation provider,
	// needs all four), anything else still is not.
	for i, c := range jitComponents {
		mustDo(t, insert(version, c, strings.Repeat(string(rune('a'+i)), 64)))
	}
	if err := insert(version, "jit_other", strings.Repeat("d", 64)); err == nil {
		t.Fatal("an unknown component must be refused by the check constraint")
	}
	// A newer version with only two programs is never offered.
	mustDo(t, insert(partial, "jit_broker", strings.Repeat("e", 64)))
	mustDo(t, insert(partial, "jit_ui", strings.Repeat("f", 64)))

	jitBuilds.mu.Lock()
	jitBuilds.offers = nil
	jitBuilds.mu.Unlock()
	ep := &effectivePolicy{AgentCfg: map[string]any{}}
	ep.Cfg.Jit = jitPolicy{Enabled: true, QRLogin: true}
	mustDo(t, m.applyJit(ctx, ep, "windows", "x86_64", jitElevprovAgent))
	b, _ := json.Marshal(ep.AgentCfg["jit"])
	var sec struct {
		Enabled bool `json:"enabled"`
		QRLogin bool `json:"qr_login"`
		Package struct {
			Version   string `json:"version"`
			JitBroker struct {
				URL    string `json:"url"`
				SHA256 string `json:"sha256"`
				Signed bool   `json:"signed"`
			} `json:"jit_broker"`
			JitCredprov struct {
				SHA256 string `json:"sha256"`
			} `json:"jit_credprov"`
		} `json:"package"`
	}
	mustDo(t, json.Unmarshal(b, &sec))
	if !sec.Enabled || !sec.QRLogin || sec.Package.Version != version {
		t.Fatalf("jit key: %s", b)
	}
	if sec.Package.JitBroker.SHA256 != strings.Repeat("a", 64) || !sec.Package.JitBroker.Signed ||
		sec.Package.JitCredprov.SHA256 != strings.Repeat("c", 64) || !strings.Contains(sec.Package.JitBroker.URL, "version="+version) {
		t.Errorf("jit package: %s", b)
	}
	if ep.AgentVer == 0 {
		t.Error("the policy version is recomputed")
	}
	if strings.Contains(string(b), "allow_downgrade") {
		t.Errorf("the newest build ever published is no downgrade: %s", b)
	}
	if !strings.Contains(string(b), `"jit_elevprov":{`) {
		t.Errorf("the elevation provider is offered with the build: %s", b)
	}
	// An agent from before the elevation provider is never offered a build that has it.
	older := &effectivePolicy{AgentCfg: map[string]any{}}
	older.Cfg.Jit = jitPolicy{Enabled: true}
	mustDo(t, m.applyJit(ctx, older, "windows", "x86_64", "0.1.25"))
	if ob, _ := json.Marshal(older.AgentCfg["jit"]); strings.Contains(string(ob), version) || strings.Contains(string(ob), "jit_elevprov") {
		t.Errorf("an agent before %s: %s", jitElevprovAgent, ob)
	}

	// Migration 0153 and recordJitRelease: a complete build is remembered, an incomplete one is not.
	mustDo(t, m.recordJitRelease(ctx, "windows", "x86_64", version))
	mustDo(t, m.recordJitRelease(ctx, "windows", "x86_64", partial))
	var remembered []string
	rows, err := a.DB.Query(ctx, `select version from jit_release_history where version in ($1, $2) order by version`, version, partial)
	mustDo(t, err)
	for rows.Next() {
		var v string
		mustDo(t, rows.Scan(&v))
		remembered = append(remembered, v)
	}
	rows.Close()
	if len(remembered) != 1 || remembered[0] != version {
		t.Errorf("remembered builds: %v", remembered)
	}

	// A newer complete build published and then deleted: the remaining one is offered as a downgrade.
	for _, c := range jitComponents {
		mustDo(t, insert(deleted, c, strings.Repeat("9", 64)))
	}
	mustDo(t, m.recordJitRelease(ctx, "windows", "x86_64", deleted))
	_, err = a.DB.Exec(ctx, `delete from agent_releases where version = $1`, deleted)
	mustDo(t, err)
	jitBuilds.mu.Lock()
	jitBuilds.offers = nil
	jitBuilds.mu.Unlock()
	ep = &effectivePolicy{AgentCfg: map[string]any{}}
	ep.Cfg.Jit = jitPolicy{Enabled: true}
	mustDo(t, m.applyJit(ctx, ep, "windows", "x86_64", jitElevprovAgent))
	b, _ = json.Marshal(ep.AgentCfg["jit"])
	if !strings.Contains(string(b), `"allow_downgrade":true`) || !strings.Contains(string(b), `"version":"`+version+`"`) {
		t.Errorf("after deleting the newer build: %s", b)
	}

	// The policy editor's values are validated like every other section.
	if err := m.validatePolicyConfig(map[string]any{"jit": map[string]any{"enabled": "yes"}}); err == nil {
		t.Error("a non-boolean jit.enabled must be refused")
	}
	mustDo(t, m.validatePolicyConfig(map[string]any{"jit": map[string]any{"enabled": true, "qr_login": false}}))
	if err := m.validatePolicyConfig(map[string]any{"jit": map[string]any{"native_uac": "on"}}); err == nil {
		t.Error("a non-boolean jit.native_uac must be refused")
	}
	mustDo(t, m.validatePolicyConfig(map[string]any{"jit": map[string]any{"enabled": true, "native_uac": true}}))

	// The inventory section is stored on the device, cleaned.
	var deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from devices where approval = 'approved'
		and (maintenance_until is null or maintenance_until < now()) order by id limit 1`).Scan(&deviceID))
	var lastAlert int64
	mustDo(t, a.DB.QueryRow(ctx, `select coalesce(max(id), 0) from alerts`).Scan(&lastAlert))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `delete from alerts where id > $1 and device_id = $2 and condition_key = 'jit'`, lastAlert, deviceID)
	})
	var old []byte
	mustDo(t, a.DB.QueryRow(ctx, `select jit::text::bytea from devices where id = $1`, deviceID).Scan(&old))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `update devices set jit = $2::text::jsonb, jit_reported_at = null where id = $1`, deviceID, nullable(old))
	})
	// Notifications are recorded here instead of sent.
	sent := make(chan notification, 16)
	alertNotify = func(_ *module, n notification) { sent <- n }
	t.Cleanup(func() { alertNotify = (*module).notify })
	notified := func(wait time.Duration) int {
		n := 0
		for {
			select {
			case <-sent:
				n++
			case <-time.After(wait):
				return n
			}
		}
	}
	mustDo(t, m.ingestJit(ctx, deviceID, json.RawMessage(`{"installed": true, "version": "0.1.22", "broker": "running",
		"supervisor": "weird", "credential_provider": true, "elevation_provider": true, "error": "  the journal cannot be written  "}`)))
	var stored string
	mustDo(t, a.DB.QueryRow(ctx, `select jit::text from devices where id = $1 and jit_reported_at is not null`, deviceID).Scan(&stored))
	var rep jitReport
	mustDo(t, json.Unmarshal([]byte(stored), &rep))
	if !rep.Installed || rep.Version == nil || *rep.Version != "0.1.22" || rep.Broker != "running" || rep.Supervisor != "missing" ||
		!rep.CredentialProvider || !rep.ElevationProvider || rep.Error == nil || *rep.Error != "the journal cannot be written" {
		t.Errorf("stored: %s", stored)
	}

	// A reported error raises one major alert, kept current while it lasts, and resolved once it clears.
	openAlert := func() (status, severity, message string) {
		_ = a.DB.QueryRow(ctx, `select status, severity, message from alerts where id > $1 and device_id = $2
			and condition_key = 'jit' and kind = 'jit' order by id desc limit 1`, lastAlert, deviceID).Scan(&status, &severity, &message)
		return
	}
	countAlerts := func() (n int) {
		_ = a.DB.QueryRow(ctx, `select count(*) from alerts where id > $1 and device_id = $2 and condition_key = 'jit'`,
			lastAlert, deviceID).Scan(&n)
		return
	}
	if st, sev, msg := openAlert(); st == "resolved" || st == "" || sev != "major" || !strings.Contains(msg, "the journal cannot be written") {
		t.Errorf("alert after an error: %q %q %q", st, sev, msg)
	}
	mustDo(t, m.ingestJit(ctx, deviceID, json.RawMessage(`{"installed": true, "version": "0.1.22", "broker": "running",
		"supervisor": "running", "credential_provider": true, "error": "registrations keep being removed"}`)))
	if _, _, msg := openAlert(); !strings.Contains(msg, "registrations keep being removed") || countAlerts() != 1 {
		t.Errorf("a new error must update the open alert, not add one: %q, %d alerts", msg, countAlerts())
	}
	mustDo(t, m.ingestJit(ctx, deviceID, json.RawMessage(`{"installed": true, "version": "0.1.22", "broker": "running",
		"supervisor": "running", "credential_provider": true, "error": null}`)))
	if st, _, _ := openAlert(); st != "resolved" {
		t.Errorf("the alert must be resolved once the error clears, got %q", st)
	}
	if n := notified(300 * time.Millisecond); n != 1 {
		t.Errorf("one notification for the first alert, got %d", n)
	}

	// An error that comes back within an hour of the resolve raises the alert again, current, but notifies nobody.
	reportErr := func(e string) {
		t.Helper()
		v := "null"
		if e != "" {
			v = `"` + e + `"`
		}
		mustDo(t, m.ingestJit(ctx, deviceID, json.RawMessage(`{"installed": true, "version": "0.1.22", "broker": "running",
			"supervisor": "running", "credential_provider": true, "error": `+v+`}`)))
	}
	for i := 0; i < 3; i++ {
		reportErr("registrations keep being removed")
		if st, sev, msg := openAlert(); st == "resolved" || sev != "major" || !strings.Contains(msg, "registrations keep being removed") {
			t.Errorf("flap %d: the alert must be open and current: %q %q %q", i, st, sev, msg)
		}
		reportErr("")
		if st, _, _ := openAlert(); st != "resolved" {
			t.Errorf("flap %d: the alert must be resolved again, got %q", i, st)
		}
	}
	if n := notified(300 * time.Millisecond); n != 0 {
		t.Errorf("an error flapping within the hour must not notify again, got %d", n)
	}
	if countAlerts() != 4 {
		t.Errorf("each return of the error is its own alert: %d", countAlerts())
	}

	// An hour after the last resolve, a new alert notifies again.
	_, err = a.DB.Exec(ctx, `update alerts set resolved_at = resolved_at - interval '61 minutes'
		where id > $1 and device_id = $2 and condition_key = 'jit'`, lastAlert, deviceID)
	mustDo(t, err)
	reportErr("the journal cannot be written")
	if n := notified(300 * time.Millisecond); n != 1 {
		t.Errorf("an error an hour after the last resolve must notify, got %d", n)
	}
}

func nullable(b []byte) any {
	if b == nil {
		return nil
	}
	return string(b)
}
