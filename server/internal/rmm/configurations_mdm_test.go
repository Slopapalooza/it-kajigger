package rmm

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBitlockerPartSettings(t *testing.T) {
	typ := cfgTypes["bitlocker"]
	got, err := normalizeSettings(typ, json.RawMessage(`{}`))
	if err != nil || got["method"] != "XtsAes128" || got["used_space_only"] != true {
		t.Fatalf("defaults: %v, %v", got, err)
	}
	for _, bad := range []string{`{"method": "Aes128"}`, `{"drive": "D:"}`, `{"used_space_only": "yes"}`} {
		if _, err := normalizeSettings(typ, json.RawMessage(bad)); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	if !slices.Contains(cfgServerTypes(), "bitlocker") || slices.Contains(cfgServerTypes(), "wifi") {
		t.Errorf("server types: %v", cfgServerTypes())
	}
}

func TestFirewallProfileSettings(t *testing.T) {
	typ := cfgTypes["firewall_profiles"]
	got, err := normalizeSettings(typ, json.RawMessage(`{"profiles": ["public", "domain"], "block_inbound": true, "log_dropped": false}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"domain", "public"}; !reflect.DeepEqual(anyStrings(got["profiles"]), want) || got["block_inbound"] != true || got["log_dropped"] != false {
		t.Errorf("settings: %v", got)
	}
	if want := []string{"fwprofile:domain", "fwprofile:public"}; !reflect.DeepEqual(typ.keys(got), want) {
		t.Errorf("keys: %v", typ.keys(got))
	}
	for _, bad := range []string{`{"profiles": []}`, `{"profiles": ["home"]}`, `{"profiles": ["public", "public"]}`,
		`{"profiles": ["public"], "block_inbound": false}`, `{"profiles": ["public"], "enabled": false}`} {
		if _, err := normalizeSettings(typ, json.RawMessage(bad)); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// Every starting point must be savable as it is, in one configuration.
func TestConfigurationTemplates(t *testing.T) {
	seen := map[string]bool{}
	for _, tpl := range cfgTemplates {
		if seen[tpl.ID] || tpl.Name == "" || tpl.Description == "" || len(tpl.Notes) == 0 {
			t.Errorf("%s: the id repeats, or text is missing", tpl.ID)
		}
		seen[tpl.ID] = true
		in := cfgInput{Name: &tpl.Name, DeviceClass: &tpl.DeviceClass, AllClients: new(bool), Parts: &[]cfgPartInput{}}
		*in.AllClients = true
		for _, p := range tpl.Parts {
			*in.Parts = append(*in.Parts, cfgPartInput{Type: p.Type, Settings: p.Settings})
		}
		if _, err := in.apply(&cfgState{}); err != nil {
			t.Errorf("%s: %v", tpl.ID, err)
		}
	}
}

func TestDecideBitlocker(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	ready := func(state string, checks ...readinessCheck) *encryptionReadiness {
		return &encryptionReadiness{MountPoint: "C:", State: state, Ready: state == "ready" && firstFailure(checks) == nil, Checks: checks}
	}
	doc := func(r *encryptionReadiness, v ...encryptionVolume) *encryptionDoc {
		return &encryptionDoc{Supported: true, Readiness: r, Volumes: v}
	}
	suspended := doc(ready("blocked", readinessCheck{ID: "os_volume", Label: "Windows drive", Status: "fail", Detail: "BitLocker protection is suspended on C:."}),
		encryptionVolume{MountPoint: "C:", Status: "fully_encrypted", Protection: "off", Protectors: []string{"recovery_password", "tpm"}})
	noTPM := doc(ready("blocked", readinessCheck{ID: "tpm", Label: "TPM", Status: "fail", Detail: "No TPM was found.", Fix: "Turn it on."}))
	base := bitlockerFacts{Doc: doc(ready("ready")), Online: true, CanEnable: true, CanResume: true, Escrow: true, KeyStored: true, Now: now}
	with := func(f func(*bitlockerFacts)) bitlockerFacts { x := base; f(&x); return x }
	for _, c := range []struct {
		name          string
		f             bitlockerFacts
		report        bool
		state, action string
		detail        string
	}{
		{"nothing reported", with(func(f *bitlockerFacts) { f.Doc = nil }), false, "", "", ""},
		{"not Windows Pro", with(func(f *bitlockerFacts) { f.Doc = &encryptionDoc{Reason: "Home edition"} }), false, "not_applicable", "", "Home edition"},
		{"old agent", with(func(f *bitlockerFacts) { f.Doc = doc(nil) }), false, "unsupported", "", "update it"},
		{"ready", base, false, "in_progress", "enable", "being turned on"},
		{"ready, report only", base, true, "differs", "", "BitLocker is off"},
		{"ready, offline", with(func(f *bitlockerFacts) { f.Online = false }), false, "waiting_network", "", "online"},
		{"ready, keys not stored here", with(func(f *bitlockerFacts) { f.Escrow = false }), false, "failed", "", "Store BitLocker recovery keys"},
		{"ready, safe mode", with(func(f *bitlockerFacts) { f.SafeMode = true }), false, "unsupported", "", "safe mode"},
		{"a job runs", with(func(f *bitlockerFacts) { f.Running = true }), false, "in_progress", "", ""},
		{"a technician's job waits for the device", with(func(f *bitlockerFacts) { f.Running, f.Online = true, false }), false, "waiting_network", "", "when the device is online"},
		{"done, not reported yet", with(func(f *bitlockerFacts) { f.AwaitingReport = true }), false, "in_progress", "", "waiting for the device"},
		{"failed a moment ago", with(func(f *bitlockerFacts) { f.Failures, f.LastFailed, f.LastError = 1, *ago(time.Minute), "TPM error" }), false, "failed", "", "TPM error"},
		{"failed an hour ago", with(func(f *bitlockerFacts) { f.Failures, f.LastFailed = 1, *ago(61 * time.Minute) }), false, "in_progress", "enable", ""},
		{"failed three times", with(func(f *bitlockerFacts) { f.Failures, f.LastFailed = 3, *ago(23 * time.Hour) }), false, "failed", "", ""},
		{"failed, Retry", with(func(f *bitlockerFacts) { f.Failures, f.LastFailed, f.Force = 3, *ago(time.Minute), true }), false, "in_progress", "enable", ""},
		{"no TPM", with(func(f *bitlockerFacts) { f.Doc = noTPM }), false, "failed", "", "TPM: No TPM was found. Turn it on."},
		{"no TPM in a virtual machine", with(func(f *bitlockerFacts) { f.Doc, f.Virtual = noTPM, true }), false, "not_applicable", "", "No TPM"},
		{"protected", with(func(f *bitlockerFacts) { f.Doc = doc(ready("protected")) }), false, "applied", "", "is on"},
		{"encrypting", with(func(f *bitlockerFacts) { f.Doc = doc(ready("in_progress")) }), false, "in_progress", "", "being encrypted"},
		{"waits for a restart", with(func(f *bitlockerFacts) { f.Doc = doc(ready("pending_restart")) }), false, "waiting_restart", "", ""},
		{"just suspended", with(func(f *bitlockerFacts) { f.Doc = suspended }), false, "waiting_restart", "", "suspended"},
		{"suspended a day, not restarted", with(func(f *bitlockerFacts) {
			f.Doc, f.SuspendedSince, f.LastBoot = suspended, ago(30*time.Hour), ago(40*time.Hour)
		}), false, "waiting_restart", "", ""},
		{"restarted, not a day yet", with(func(f *bitlockerFacts) {
			f.Doc, f.SuspendedSince, f.LastBoot = suspended, ago(3*time.Hour), ago(time.Hour)
		}), false, "waiting_restart", "", ""},
		{"suspended a day and restarted", with(func(f *bitlockerFacts) {
			f.Doc, f.SuspendedSince, f.LastBoot = suspended, ago(30*time.Hour), ago(2*time.Hour)
		}), false, "in_progress", "resume", ""},
		{"suspended without a stored key", with(func(f *bitlockerFacts) {
			f.Doc, f.SuspendedSince, f.LastBoot, f.KeyStored = suspended, ago(30*time.Hour), ago(2*time.Hour), false
		}), false, "failed", "", "no recovery key"},
		{"suspended, report only", with(func(f *bitlockerFacts) { f.Doc = suspended }), true, "differs", "", "suspended"},
		{"suspended, a technician's job waits for the device", with(func(f *bitlockerFacts) { f.Doc, f.Running, f.Online = suspended, true, false }), false,
			"waiting_network", "", "turned back on when the device is online"},
		{"suspended, a technician's job runs", with(func(f *bitlockerFacts) { f.Doc, f.Running = suspended, true }), false, "in_progress", "", "being turned back on"},
	} {
		v := decideBitlocker(c.f, c.report)
		if v.State != c.state || v.Action != c.action || !strings.Contains(v.Detail, c.detail) {
			t.Errorf("%s: %q %q %q; want %q %q %q", c.name, v.State, v.Action, v.Detail, c.state, c.action, c.detail)
		}
	}
	if v := decideBitlocker(with(func(f *bitlockerFacts) { f.Doc, f.KeyStored = doc(ready("protected")), false }), false); len(v.Warnings) != 1 {
		t.Errorf("a protected drive without a stored key carries no warning: %+v", v)
	}
	if v := decideBitlocker(with(func(f *bitlockerFacts) { f.Doc = suspended }), false); v.SuspendedSince == nil || !v.SuspendedSince.Equal(now) {
		t.Errorf("the first sight of a suspended drive is not recorded: %+v", v)
	}
}

func TestPilotShare(t *testing.T) {
	in, other := 0, 0
	for id := int64(1); id <= 2000; id++ {
		if cfgPilotBucketed(id, cfgPilot{ID: 7, Percent: 10}) {
			in++
			if cfgPilotBucketed(id, cfgPilot{ID: 8, Percent: 10}) {
				other++
			}
		}
		if cfgPilotBucketed(id, cfgPilot{ID: 7}) || !cfgPilotBucketed(id, cfgPilot{ID: 7, Percent: 100}) {
			t.Fatalf("device %d: 0%% must be none and 100%% all", id)
		}
	}
	if in < 120 || in > 280 {
		t.Errorf("10%% of 2,000 devices gave %d", in)
	}
	if other > in/2 {
		t.Errorf("two configurations share %d of %d pilot devices", other, in)
	}
}

func TestReportOnlyLeavesKeysToOthers(t *testing.T) {
	part := func(id int64) resolvedPart {
		return resolvedPart{ID: id, Type: "hardening", Settings: map[string]any{"smb1_off": true}, Keys: []string{"feature:smb1protocol"}}
	}
	yes := func(string) bool { return true }
	loaded := func(mode1, mode2 string) map[int64]resolvedConfig {
		return map[int64]resolvedConfig{1: {ID: 1, Name: "Strong", Mode: mode1, Parts: []resolvedPart{part(11)}},
			2: {ID: 2, Name: "Weak", Mode: mode2, Parts: []resolvedPart{part(21)}}}
	}
	out := settleConflicts([]int64{1, 2}, loaded("report", "apply"), nil, yes, true)
	if len(out[0].Parts[0].Skip) != 0 || len(out[1].Parts[0].Skip) != 0 || out[1].Parts[0].Overridden {
		t.Errorf("a report-only configuration took a key: %+v", out)
	}
	out = settleConflicts([]int64{1, 2}, loaded("apply", "report"), nil, yes, true)
	if !out[1].Parts[0].Overridden {
		t.Errorf("a report-only part checks a setting a stronger configuration decides: %+v", out)
	}
	noReport := func(typ string) bool { return typ != "report" }
	if out = settleConflicts([]int64{1, 2}, loaded("report", "apply"), nil, noReport, true); !out[0].Parts[0].Unsupported || out[1].Parts[0].Unsupported {
		t.Errorf("an agent without config.report: %+v", out)
	}
	if item := cfgItem(&resolvedConfig{ID: 1, Mode: "report"}, &resolvedPart{ID: 11, Type: "hardening"}); item["mode"] != "report" {
		t.Errorf("item: %v", item)
	}
	if item := cfgItem(&resolvedConfig{ID: 1, Mode: "apply"}, &resolvedPart{ID: 11, Type: "hardening"}); item["mode"] != nil {
		t.Errorf("an ordinary item must stay as it was: %v", item)
	}
}
