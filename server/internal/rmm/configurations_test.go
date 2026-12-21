package rmm

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func mustNormalize(t *testing.T, typ, raw string) map[string]any {
	t.Helper()
	s, err := normalizeSettings(cfgTypes[typ], json.RawMessage(raw))
	if err != nil {
		t.Fatalf("%s %s: %v", typ, raw, err)
	}
	return s
}

func TestWifiSettings(t *testing.T) {
	s := mustNormalize(t, "wifi", `{"ssid": "Acme Office", "security": "wpa2_personal"}`)
	if s["auto_connect"] != true || s["hidden"] != false {
		t.Fatalf("defaults not filled in: %v", s)
	}
	if got := conflictKeys("wifi", s); len(got) != 1 || got[0] != "wifi:acme office" {
		t.Fatalf("keys = %v", got)
	}
	bad := map[string]string{
		`{"ssid": "", "security": "open"}`:                                "settings.ssid",
		`{"ssid": "` + strings.Repeat("x", 33) + `", "security": "open"}`: "32 bytes",
		`{"ssid": "a\u0007b", "security": "open"}`:                        "control",
		`{"ssid": "a", "security": "wpa3_transition"}`:                    "settings.security",
		`{"ssid": "a", "security": "open", "metered": true}`:              "unknown field",
		`[]`: "settings",
	}
	for raw, want := range bad {
		if _, err := normalizeSettings(cfgTypes["wifi"], json.RawMessage(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", raw, err, want)
		}
	}
	open := mustNormalize(t, "wifi", `{"ssid": "Guest", "security": "open"}`)
	if err := checkWifiSecrets(open, nil); err != nil {
		t.Fatalf("open network needs no password: %v", err)
	}
	for pw, ok := range map[string]bool{"": false, "short": false, "goodpassword": true, strings.Repeat("a", 63): true,
		strings.Repeat("g", 64): false, strings.Repeat("ab", 32): true, "pässwörd1": false, "tab\there1": false} {
		err := checkWifiSecrets(s, map[string]string{"password": pw})
		if (err == nil) != ok {
			t.Errorf("password %q: err = %v, want ok %v", pw, err, ok)
		}
	}
}

func TestBrowserSettings(t *testing.T) {
	s := mustNormalize(t, "browser", `{"browsers": ["chrome", "edge"], "policies": [
		{"name": "HomepageLocation", "value": "https://intranet.example"},
		{"name": "ExtensionInstallForcelist", "value": ["aapbdbdomjkkjkaonfhkkikfgjllcleb"], "level": "mandatory"},
		{"name": "PasswordManagerEnabled", "value": false, "level": "recommended"},
		{"name": "DefaultPopupsSetting", "value": 4294967295}]}`)
	pol := s["policies"].([]any)
	if pol[0].(map[string]any)["level"] != "mandatory" {
		t.Fatalf("level default: %v", pol[0])
	}
	if b, _ := json.Marshal(pol[3].(map[string]any)["value"]); string(b) != "4294967295" {
		t.Fatalf("number kept as %s", b)
	}
	keys := conflictKeys("browser", s)
	if len(keys) != 8 || keys[0] != "chrome:HomepageLocation" || keys[4] != "edge:HomepageLocation" {
		t.Fatalf("keys = %v", keys)
	}
	// Per-browser entries: the same name once per browser is fine, and only the listed browsers get keys.
	split := mustNormalize(t, "browser", `{"browsers": ["chrome", "edge"], "policies": [
		{"name": "HomepageLocation", "value": "https://a.example", "browsers": ["chrome"]},
		{"name": "HomepageLocation", "value": "https://b.example", "browsers": ["edge"]},
		{"name": "InPrivateModeAvailability", "value": 1, "browsers": ["edge"]},
		{"name": "IncognitoModeAvailability", "value": 1, "browsers": ["chrome"]}]}`)
	if got := strings.Join(conflictKeys("browser", split), ","); got != "chrome:HomepageLocation,chrome:IncognitoModeAvailability,edge:HomepageLocation,edge:InPrivateModeAvailability" {
		t.Fatalf("per-browser keys = %s", got)
	}
	if _, given := split["policies"].([]any)[0].(map[string]any)["browsers"]; !given {
		t.Fatal("an entry's browsers were dropped")
	}
	if _, given := s["policies"].([]any)[0].(map[string]any)["browsers"]; given {
		t.Fatal("an entry without browsers got some")
	}
	bad := map[string]string{
		`{"browsers": [], "policies": [{"name": "A", "value": 1}]}`:                                                                  "settings.browsers",
		`{"browsers": ["firefox"], "policies": [{"name": "A", "value": 1}]}`:                                                         "chrome or edge",
		`{"browsers": ["chrome", "chrome"], "policies": [{"name": "A", "value": 1}]}`:                                                "twice",
		`{"browsers": ["chrome"], "policies": []}`:                                                                                   "at least one",
		`{"browsers": ["chrome"], "policies": [{"name": "1A", "value": 1}]}`:                                                         "policy name",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": 1}, {"name": "a", "value": 2}]}`:                               "twice",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": -1}]}`:                                                         "whole number",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": 1.5}]}`:                                                        "whole number",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": 4294967296}]}`:                                                 "whole number",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": {"x": 1}}]}`:                                                   "JSON text",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": [1]}]}`:                                                        "only text",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": []}]}`:                                                         "1 to 1,000",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": null}]}`:                                                       "required",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": "a\u0000b"}]}`:                                                 "NUL",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": 1, "level": "forced"}]}`:                                       "mandatory or recommended",
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": 1, "browsers": []}]}`:                                          "at least one browser",
		`{"browsers": ["chrome"], "policies": [{"name": "Recommended", "value": ["a"]}]}`:                                            `settings.policies[0].name: "Recommended" is reserved`,
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": 1}, {"name": "rEcOmmended", "value": 1}]}`:                     `settings.policies[1].name: "Recommended" is reserved`,
		`{"browsers": ["chrome"], "policies": [{"name": "A", "value": 1, "browsers": ["edge"]}]}`:                                    "not one of",
		`{"browsers": ["chrome", "edge"], "policies": [{"name": "A", "value": 1, "browsers": ["edge", "edge"]}]}`:                    "twice",
		`{"browsers": ["chrome", "edge"], "policies": [{"name": "A", "value": 1}, {"name": "A", "value": 2, "browsers": ["edge"]}]}`: "twice for edge",
	}
	for raw, want := range bad {
		if _, err := normalizeSettings(cfgTypes["browser"], json.RawMessage(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", raw, err, want)
		}
	}
}

func TestTaskbarSettings(t *testing.T) {
	s := mustNormalize(t, "taskbar", `{"values": {"search": {"value": "hidden", "mode": "enforce"}, "start_alignment": {"value": "left"},
		"widgets": {"value": false}}}`)
	values := s["values"].(map[string]any)
	if values["start_alignment"].(map[string]any)["mode"] != "once" || s["skip_admins"] != false {
		t.Fatalf("defaults: %v", s)
	}
	if got := strings.Join(conflictKeys("taskbar", s), ","); got != "taskbar:search,taskbar:start_alignment,taskbar:widgets" {
		t.Fatalf("keys = %s", got)
	}
	bad := map[string]string{
		`{"values": {}}`:                                                "at least one",
		`{"values": {"clock": {"value": true}}}`:                        "unknown setting",
		`{"values": {"search": {"value": "huge"}}}`:                     "hidden, icon, box, icon_label",
		`{"values": {"widgets": {"value": "no"}}}`:                      "true or false",
		`{"values": {"widgets": {"value": null}}}`:                      "true or false",
		`{"values": {"widgets": {"value": true, "mode": "always"}}}`:    "once or enforce",
		`{"values": {"widgets": {"value": true}}, "skip_admins": "no"}`: "settings",
	}
	for raw, want := range bad {
		if _, err := normalizeSettings(cfgTypes["taskbar"], json.RawMessage(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", raw, err, want)
		}
	}
}

// TestConfigurationOrderAndConflicts: the strongest layer's configuration wins each conflict key; a weaker one skips
// it and keeps its other keys, or is overridden when it loses them all; one the agent cannot apply claims nothing.
func TestConfigurationOrderAndConflicts(t *testing.T) {
	ep := &effectivePolicy{
		Cfg: PolicyConfig{Configurations: []PolicyConfiguration{
			{ID: "a", ConfigurationID: 1},                 // from the global policy (layer 2)
			{ID: "b", ConfigurationID: 2},                 // folder policy (layer 1)
			{ID: "c", ConfigurationID: 3},                 // device overrides (layer 0)
			{ID: "d", ConfigurationID: 4, Disabled: true}, // canceled
			{ID: "e", ConfigurationID: 5},                 // global, after a
			{ID: "f", ConfigurationID: 2},                 // global again, naming 2
		}},
		Layers: []policyLayer{{Kind: "overrides", Applied: true}, {Kind: "folder", PolicyID: 20, PolicyName: "Folder", Applied: true},
			{Kind: "global", PolicyID: 10, PolicyName: "Global", Applied: true}},
		Sources: map[string]int{"configurations[a]": 2, "configurations[b]": 1, "configurations[c]": 0, "configurations[d]": 0,
			"configurations[e]": 2, "configurations[f]": 2},
	}
	ids, sources := orderedConfigIDs(ep)
	if got, _ := json.Marshal(ids); string(got) != "[3,2,1,5]" {
		t.Fatalf("order = %s", got)
	}
	if len(sources[2]) != 2 || sources[2][0].PolicyName != "Folder" || sources[2][1].PolicyName != "Global" || sources[3][0].Kind != "device" {
		t.Fatalf("sources = %+v", sources)
	}
	cfg := func(id int64, typ string, keys ...string) resolvedConfig {
		return resolvedConfig{ID: id, Name: "C" + string(rune('0'+id)), Type: typ, Keys: keys}
	}
	loaded := map[int64]resolvedConfig{
		3: cfg(3, "browser", "chrome:HomepageLocation"),
		2: cfg(2, "browser", "chrome:homepagelocation", "chrome:PasswordManagerEnabled"),
		1: cfg(1, "taskbar", "taskbar:search"),
		5: cfg(5, "browser", "chrome:HOMEPAGELOCATION"),
	}
	typeOK := func(typ string) bool { return typ != "taskbar" }
	out := settleConflicts(ids, loaded, sources, typeOK, true)
	if len(out) != 4 {
		t.Fatalf("got %d", len(out))
	}
	by := map[int64]resolvedConfig{}
	for _, rc := range out {
		by[rc.ID] = rc
	}
	if !by[3].Sent() || len(by[3].Skip) != 0 {
		t.Fatalf("strongest: %+v", by[3])
	}
	if !by[2].Sent() || strings.Join(by[2].Skip, ",") != "chrome:homepagelocation" || by[2].OverriddenBy[0].ConfigurationID != 3 {
		t.Fatalf("partly overridden: %+v", by[2])
	}
	if by[5].Sent() || !by[5].Overridden {
		t.Fatalf("fully overridden: %+v", by[5])
	}
	if by[1].Sent() || !by[1].Unsupported || len(by[1].Skip) != 0 {
		t.Fatalf("unsupported type: %+v", by[1])
	}
	// An agent without the capability: everything unsupported, nothing claimed.
	for _, rc := range settleConflicts(ids, loaded, sources, typeOK, false) {
		if !rc.Unsupported || rc.Overridden {
			t.Fatalf("no capability: %+v", rc)
		}
	}
}

func TestConfigSecretRateLimit(t *testing.T) {
	now := time.Now()
	for i := 0; i < cfgSecretLimit; i++ {
		if !allowSecretRequest(-1, -7, now.Add(time.Duration(i)*time.Minute)) {
			t.Fatalf("request %d refused", i)
		}
	}
	if allowSecretRequest(-1, -7, now.Add(15*time.Minute)) {
		t.Fatal("11th request in an hour allowed")
	}
	if !allowSecretRequest(-1, -8, now.Add(15*time.Minute)) {
		t.Fatal("another configuration counts on its own")
	}
	if !allowSecretRequest(-1, -7, now.Add(61*time.Minute)) {
		t.Fatal("the window did not move on")
	}
	// Across configurations, a device has its own limit; stale keys are swept.
	for i := 0; i < cfgSecretDeviceLimit; i++ {
		if !allowDeviceSecretRequest(-2, now) {
			t.Fatalf("device request %d refused", i)
		}
	}
	if allowDeviceSecretRequest(-2, now) {
		t.Fatal("device limit not applied")
	}
	later := now.Add(3 * time.Hour)
	cfgSecretRequests.mu.Lock()
	cfgSecretRequests.swept = time.Time{}
	cfgSecretRequests.mu.Unlock()
	if !allowDeviceSecretRequest(-2, later) {
		t.Fatal("device window did not move on")
	}
	cfgSecretRequests.mu.Lock()
	_, stale := cfgSecretRequests.m[[2]int64{-1, -8}]
	cfgSecretRequests.mu.Unlock()
	if stale {
		t.Fatal("a key without requests in the last hour was not swept")
	}
}

func TestPolicyConfigurationsCap(t *testing.T) {
	m := &module{}
	items := make([]PolicyConfiguration, 201)
	for i := range items {
		items[i] = PolicyConfiguration{ID: fmt.Sprintf("x%d", i), Disabled: true}
	}
	if err := m.validatePolicyConfigurations(items); err == nil || !strings.Contains(err.Error(), "at most 200") {
		t.Fatalf("201 disabled items: %v", err)
	}
	if err := m.validatePolicyConfigurations(items[:200]); err != nil {
		t.Fatalf("200 disabled items: %v", err)
	}
}

// An item without a known source is the weakest, never the strongest.
func TestConfigurationUnknownSourceIsWeakest(t *testing.T) {
	ep := &effectivePolicy{
		Cfg:     PolicyConfig{Configurations: []PolicyConfiguration{{ID: "lost", ConfigurationID: 1}, {ID: "known", ConfigurationID: 2}}},
		Layers:  []policyLayer{{Kind: "folder", PolicyID: 1, Applied: true}, {Kind: "global", PolicyID: 2, Applied: true}},
		Sources: map[string]int{"configurations[known]": 1},
	}
	if ids, _ := orderedConfigIDs(ep); len(ids) != 2 || ids[0] != 2 {
		t.Fatalf("order = %v", ids)
	}
}

func TestConfigurationDeviceState(t *testing.T) {
	rc := &resolvedConfig{ID: 1, Revision: 3}
	cases := []struct {
		rc        *resolvedConfig
		rep       *dcReport
		want, grp string
	}{
		{rc, nil, "pending", "waiting"},
		{rc, &dcReport{Revision: 2, State: "applied"}, "pending", "waiting"},
		{rc, &dcReport{Revision: 3, State: "failed", Detail: "boom"}, "failed", "failed"},
		{rc, &dcReport{Revision: 3, State: "applied"}, "applied", "applied"},
		{nil, &dcReport{Revision: 3, State: "applied"}, "removing", "waiting"},
		{&resolvedConfig{Unsupported: true}, nil, "unsupported", "other"},
		{&resolvedConfig{Overridden: true, OverriddenBy: []cfgOverride{{Name: "Strong"}, {Name: "Strong"}}}, nil, "overridden", "other"},
		{rc, &dcReport{Revision: 3, State: "not_applicable"}, "not_applicable", "other"},
	}
	for i, c := range cases {
		state, detail := cfgDeviceState(c.rc, c.rep)
		if state != c.want || cfgStateGroup(state) != c.grp {
			t.Errorf("case %d: %s (%s), want %s", i, state, detail, c.want)
		}
		if state == "overridden" && detail != "Overridden by Strong" {
			t.Errorf("overridden detail %q", detail)
		}
	}
	if s, _ := cfgDeviceState(nil, nil); s != "" {
		t.Fatal("nothing to show")
	}
}

func TestConfigurationReportBounds(t *testing.T) {
	keys := []json.RawMessage{json.RawMessage(`{"key": "chrome:A", "state": "contested", "detail": "x"}`),
		json.RawMessage(`{"key": "chrome:B", "state": "exploded"}`)}
	users := []json.RawMessage{json.RawMessage(`{"sid": "S-1-5-21-1-2-3-1001", "account": "PC\\pat", "state": "applied"}`),
		json.RawMessage(`{"sid": "not a sid", "state": "applied"}`),
		json.RawMessage(`{"sid": "S-1-5-21-1-2-3-1002", "state": "contested"}`)}
	when := "2026-12-20T10:00:00Z"
	bad := "yesterday"
	it, k, u, ok := cleanReportItem(cfgReportItem{ID: 7, Revision: -3, State: "applied", Detail: strings.Repeat("é", 600) + "\n",
		Warnings: make([]string, 12), Keys: keys, Users: users, AppliedAt: &when, CheckedAt: &bad, DriftCorrections: -5})
	if !ok || it.Revision != 0 || len([]rune(it.Detail)) != 500 || len(it.Warnings) != 10 || len(k) != 1 || len(u) != 1 ||
		it.AppliedAt == nil || it.CheckedAt != nil || it.DriftCorrections != 0 {
		t.Fatalf("bounds: %+v keys %v users %v", it, k, u)
	}
	if _, _, _, ok := cleanReportItem(cfgReportItem{ID: 7, State: "great"}); ok {
		t.Fatal("unknown state kept")
	}
	if _, _, _, ok := cleanReportItem(cfgReportItem{ID: 0, State: "applied"}); ok {
		t.Fatal("no id kept")
	}
	if got := cfgLine("a\tb\x00c  ", 10); got != "a b c" {
		t.Fatalf("cfgLine = %q", got)
	}
}
