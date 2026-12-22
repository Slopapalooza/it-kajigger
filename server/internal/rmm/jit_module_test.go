package rmm

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func jitRow(version, component, sum string, active bool) jitRelease {
	return jitRelease{OS: "windows", Arch: "x86_64", Version: version, Component: component, SHA256: sum, Active: active, Signed: true}
}

func TestPickJitBuildsOffersOnlyCompleteBuilds(t *testing.T) {
	rows := []jitRelease{
		jitRow("0.1.22", "jit_broker", "AA", true), jitRow("0.1.22", "jit_ui", "bb", true), jitRow("0.1.22", "jit_credprov", "cc", true),
		// 0.1.23 lacks its Credential Provider: never offered.
		jitRow("0.1.23", "jit_broker", "dd", true), jitRow("0.1.23", "jit_ui", "ee", true),
		// Something else entirely is ignored.
		jitRow("0.1.30", "remote", "ff", true),
	}
	builds := pickJitBuilds(rows, nil, true)
	b := builds["windows/x86_64"]
	if b == nil || b.Version != "0.1.22" || b.Withdrawn {
		t.Fatalf("want 0.1.22, got %+v", b)
	}
	if b.Parts["jit_broker"].SHA256 != "aa" {
		t.Errorf("checksums are lowercase: %q", b.Parts["jit_broker"].SHA256)
	}
	if _, ok := builds["windows/aarch64"]; ok {
		t.Error("a platform without builds gets none")
	}

	// Once 0.1.23 is complete it wins; prerelease ordering follows cmpVersion (rc.10 after rc.9).
	rows = append(rows, jitRow("0.1.23", "jit_credprov", "gg", true),
		jitRow("0.1.24-rc.9", "jit_broker", "1", true), jitRow("0.1.24-rc.9", "jit_ui", "2", true), jitRow("0.1.24-rc.9", "jit_credprov", "3", true),
		jitRow("0.1.24-rc.10", "jit_broker", "4", true), jitRow("0.1.24-rc.10", "jit_ui", "5", true), jitRow("0.1.24-rc.10", "jit_credprov", "6", true))
	if got := pickJitBuilds(rows, nil, true)["windows/x86_64"].Version; got != "0.1.24-rc.10" {
		t.Errorf("newest complete build: got %s", got)
	}

	// A withdrawn (inactive) newer program makes the newest active build a deliberate step back.
	rows = []jitRelease{
		jitRow("0.1.22", "jit_broker", "a", true), jitRow("0.1.22", "jit_ui", "b", true), jitRow("0.1.22", "jit_credprov", "c", true),
		jitRow("0.1.23", "jit_broker", "d", false), jitRow("0.1.23", "jit_ui", "e", true), jitRow("0.1.23", "jit_credprov", "f", true),
	}
	b = pickJitBuilds(rows, nil, true)["windows/x86_64"]
	if b == nil || b.Version != "0.1.22" || !b.Withdrawn {
		t.Fatalf("want 0.1.22 as a downgrade, got %+v", b)
	}

	// A newer complete build that was published and then deleted (only the history remembers it) makes the
	// remaining build a downgrade too; a lower or equal peak, or one for another platform, does not.
	rows = []jitRelease{jitRow("0.1.22", "jit_broker", "a", true), jitRow("0.1.22", "jit_ui", "b", true), jitRow("0.1.22", "jit_credprov", "c", true)}
	for peak, want := range map[string]bool{"0.1.23": true, "0.1.22": false, "0.1.21": false, "0.1.22+build.2": false, "0.1.23-rc.1": true} {
		history := map[string][]string{"windows/x86_64": {"0.1.20", peak}, "windows/aarch64": {"9.9.9"}}
		b = pickJitBuilds(rows, history, true)["windows/x86_64"]
		if b == nil || b.Withdrawn != want {
			t.Errorf("peak %s: want downgrade=%v, got %+v", peak, want, b)
		}
	}
}

func TestJitBuildsWithTheElevationProvider(t *testing.T) {
	three := func(v string) []jitRelease {
		return []jitRelease{jitRow(v, "jit_broker", "b"+v, true), jitRow(v, "jit_ui", "u"+v, true), jitRow(v, "jit_credprov", "c"+v, true)}
	}
	rows := append(three("0.1.25"), three("0.1.26")...)
	// 0.1.26 without its elevation provider is incomplete: it is offered to nobody.
	newest, legacy := pickJitBuilds(rows, nil, true)["windows/x86_64"], pickJitBuilds(rows, nil, false)["windows/x86_64"]
	if newest == nil || newest.Version != "0.1.25" || legacy == nil || legacy.Version != "0.1.25" {
		t.Fatalf("without the fourth program: newest %+v, legacy %+v", newest, legacy)
	}
	// So is a release candidate of 0.1.26: it already has the elevation provider.
	if b := pickJitBuilds(append(rows, three("0.1.26-rc.1")...), nil, true)["windows/x86_64"]; b.Version != "0.1.25" {
		t.Errorf("a 0.1.26 release candidate with three programs: %+v", b)
	}

	// With it, 0.1.26 is complete with four, and only for agents that install it. An older agent keeps the newest
	// three-program build, which is no step back for it.
	rows = append(rows, jitRow("0.1.26", "jit_elevprov", "E26", true))
	history := map[string][]string{"windows/x86_64": {"0.1.25", "0.1.26"}}
	offers := &jitOffers{newest: pickJitBuilds(rows, history, true), legacy: pickJitBuilds(rows, history, false)}
	newest, legacy = offers.newest["windows/x86_64"], offers.legacy["windows/x86_64"]
	if newest == nil || newest.Version != "0.1.26" || len(newest.Parts) != 4 || newest.Parts["jit_elevprov"].SHA256 != "e26" || newest.Withdrawn {
		t.Errorf("newest: %+v", newest)
	}
	if legacy == nil || legacy.Version != "0.1.25" || len(legacy.Parts) != 3 || legacy.Withdrawn {
		t.Errorf("legacy: %+v", legacy)
	}
	for agent, want := range map[string]string{"0.1.26": "0.1.26", "0.1.27": "0.1.26", "0.1.26-rc.2": "0.1.26", "1.0.0+build.3": "0.1.26",
		"0.1.25": "0.1.25", "0.1.9": "0.1.25", "": "0.1.25", "not a version": "0.1.25"} {
		if b := offers.forAgent("windows/x86_64", agent); b == nil || b.Version != want {
			t.Errorf("agent %q: want %s, got %+v", agent, want, b)
		}
	}
	if offers.forAgent("windows/aarch64", "0.1.26") != nil || (*jitOffers)(nil).forAgent("windows/x86_64", "0.1.26") != nil {
		t.Error("no build where none is published")
	}

	// An elevation provider published for a version before it existed is no part of that build.
	odd := append(three("0.1.25"), jitRow("0.1.25", "jit_elevprov", "x", true))
	if b := pickJitBuilds(odd, nil, true)["windows/x86_64"]; b == nil || len(b.Parts) != 3 {
		t.Errorf("0.1.25 with a stray elevation provider: %+v", b)
	}

	// A withdrawn elevation provider makes 0.1.25 a step back for new agents, but not for old ones, which never
	// had 0.1.26.
	rows[len(rows)-1].Active = false
	newest, legacy = pickJitBuilds(rows, history, true)["windows/x86_64"], pickJitBuilds(rows, history, false)["windows/x86_64"]
	if newest == nil || newest.Version != "0.1.25" || !newest.Withdrawn {
		t.Errorf("newest after the withdrawal: %+v", newest)
	}
	if legacy == nil || legacy.Version != "0.1.25" || legacy.Withdrawn {
		t.Errorf("legacy after the withdrawal: %+v", legacy)
	}
}

func TestJitVersionThresholds(t *testing.T) {
	for v, want := range map[string]bool{"0.1.26": true, "0.1.26-rc.1": true, "0.1.26+build.2": true, "0.2.0": true,
		"0.1.25": false, "0.1.25-rc.9": false, "": false, "0.1": false} {
		if got := jitHasElevprov(v); got != want {
			t.Errorf("jitHasElevprov(%q) = %v", v, got)
		}
		if got := jitAgentTakesElevprov(v); got != want {
			t.Errorf("jitAgentTakesElevprov(%q) = %v", v, got)
		}
	}
	if got := jitComponentsFor("0.1.25"); len(got) != 3 || got[2] != "jit_credprov" {
		t.Errorf("0.1.25: %v", got)
	}
	if got := jitComponentsFor("0.1.26"); len(got) != 4 || got[3] != "jit_elevprov" {
		t.Errorf("0.1.26: %v", got)
	}
}

func TestJitAgentSection(t *testing.T) {
	build := &jitBuild{Version: "0.1.22+build.7", Parts: map[string]jitPart{
		"jit_broker": {SHA256: "aa", Signed: true}, "jit_ui": {SHA256: "bb", Signed: true}, "jit_credprov": {SHA256: "cc"},
	}}
	sec := jitAgentSection(jitPolicy{Enabled: true, QRLogin: true}, build, "windows", "x86_64")
	b, _ := json.Marshal(sec)
	var got struct {
		Enabled   bool  `json:"enabled"`
		QRLogin   bool  `json:"qr_login"`
		NativeUAC *bool `json:"native_uac"`
		Package   map[string]json.RawMessage
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || !got.QRLogin || got.NativeUAC == nil || *got.NativeUAC {
		t.Errorf("flags: %s", b)
	}
	if _, ok := got.Package["jit_elevprov"]; ok {
		t.Errorf("a build before the elevation provider lists none: %s", b)
	}
	var version string
	_ = json.Unmarshal(got.Package["version"], &version)
	if version != "0.1.22+build.7" {
		t.Errorf("version: %s", b)
	}
	if _, ok := got.Package["allow_downgrade"]; ok {
		t.Errorf("no downgrade unless withdrawn: %s", b)
	}
	for _, c := range jitComponentsFor(version) {
		var part struct {
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
			Signed bool   `json:"signed"`
		}
		if err := json.Unmarshal(got.Package[c], &part); err != nil {
			t.Fatalf("%s: %v (%s)", c, err, b)
		}
		u, err := url.Parse(part.URL)
		if err != nil || u.Path != "/agent/v1/download/"+c {
			t.Errorf("%s url %q", c, part.URL)
		}
		// The exact version, with its "+" encoded, so the three downloads are always one build.
		if u.Query().Get("version") != "0.1.22+build.7" || !strings.Contains(part.URL, "%2B") {
			t.Errorf("%s url %q", c, part.URL)
		}
		if part.Signed != (c != "jit_credprov") {
			t.Errorf("%s signed %v", c, part.Signed)
		}
	}

	// No complete build: the device is told the module is on, and the agent reports that nothing can be installed.
	sec = jitAgentSection(jitPolicy{Enabled: true}, nil, "windows", "x86_64")
	if _, ok := sec["package"]; ok || sec["enabled"] != true || sec["qr_login"] != false || sec["native_uac"] != false {
		t.Errorf("without a build: %v", sec)
	}
	// The native route is its own switch (D27), off unless the policy turns it on.
	if sec := jitAgentSection(jitPolicy{Enabled: true, NativeUAC: true}, nil, "windows", "x86_64"); sec["native_uac"] != true || sec["qr_login"] != false {
		t.Errorf("native_uac: %v", sec)
	}
	build.Withdrawn = true
	if pkg := jitAgentSection(jitPolicy{Enabled: true}, build, "windows", "x86_64")["package"].(map[string]any); pkg["allow_downgrade"] != true {
		t.Errorf("withdrawn: %v", pkg)
	}

	// Contract 2: the native route switch, and the elevation provider as a fourth program.
	four := &jitBuild{Version: "0.1.26", Parts: map[string]jitPart{"jit_broker": {SHA256: "aa", Signed: true},
		"jit_ui": {SHA256: "bb", Signed: true}, "jit_credprov": {SHA256: "cc", Signed: true}, "jit_elevprov": {SHA256: "dd", Signed: true}}}
	sec = jitAgentSection(jitPolicy{Enabled: true, NativeUAC: true}, four, "windows", "aarch64")
	if sec["native_uac"] != true || sec["qr_login"] != false {
		t.Errorf("switches: %v", sec)
	}
	part, _ := sec["package"].(map[string]any)["jit_elevprov"].(map[string]any)
	if part == nil || part["sha256"] != "dd" || part["signed"] != true ||
		part["url"] != "/agent/v1/download/jit_elevprov?arch=aarch64&os=windows&version=0.1.26" {
		t.Errorf("jit_elevprov: %v", sec["package"])
	}
}

func TestApplyJitOnlyForWindowsWithJitOn(t *testing.T) {
	m := &module{}
	for _, tc := range []struct {
		on bool
		os string
	}{{false, "windows"}, {true, "linux"}, {true, "macos"}} {
		ep := &effectivePolicy{AgentCfg: map[string]any{"agent": map[string]any{}}}
		ep.Cfg.Jit.Enabled = tc.on
		ep.AgentVer = agentConfigVersion(ep.AgentCfg)
		before := ep.AgentVer
		if err := m.applyJit(t.Context(), ep, tc.os, "x86_64", jitElevprovAgent); err != nil {
			t.Errorf("%+v: %v", tc, err)
		}
		if _, ok := ep.AgentCfg["jit"]; ok || ep.AgentVer != before {
			t.Errorf("%+v: the jit key is absent and the version unchanged", tc)
		}
	}
}

func TestReleaseFileNames(t *testing.T) {
	for c, want := range map[string]string{"agent": "itkj-agent.exe", "jit_broker": "itkj-jit-broker.exe", "jit_ui": "itkj-jit-ui.exe",
		"jit_credprov": "itkj_jit_credprov.dll", "jit_elevprov": "itkj_jit_elevprov.dll"} {
		if got := releaseFileName(c, "windows"); got != want {
			t.Errorf("%s: %s", c, got)
		}
		if !releaseComponents[c] {
			t.Errorf("%s can be published", c)
		}
	}
	if releaseFileName("agent", "linux") != "itkj-agent" {
		t.Error("no extension elsewhere")
	}
	for _, c := range jitComponents {
		if signingDescriptions[c] == "" {
			t.Errorf("%s has a signature description", c)
		}
	}
}

func TestCleanJitReport(t *testing.T) {
	v, bad, long := "0.1.22", "0.1.22; drop table", strings.Repeat("é", 2000)
	got := cleanJitReport(jitReport{Installed: true, Version: &v, Broker: "running", Supervisor: "exploded", Error: &long,
		ElevationProvider: true})
	if got.Version == nil || *got.Version != v || got.Broker != "running" || got.Supervisor != "missing" || !got.ElevationProvider {
		t.Errorf("%+v", got)
	}
	if got.Error == nil || len(*got.Error) > 1000 || !strings.HasPrefix(*got.Error, "é") {
		t.Errorf("error is cut to size: %d bytes", len(*got.Error))
	}
	blank := "  "
	got = cleanJitReport(jitReport{Version: &bad, Error: &blank, Broker: "stopped"})
	if got.Version != nil || got.Error != nil || got.Broker != "stopped" || got.Supervisor != "missing" {
		t.Errorf("%+v", got)
	}
}
