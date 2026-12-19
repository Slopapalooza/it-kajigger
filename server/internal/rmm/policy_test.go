package rmm

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func mustJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMergeConfig(t *testing.T) {
	parent := mustJSON(t, `{
		"patching": {"enabled": true, "defer_days": 3, "approvals": {"critical": "approve", "low": "manual"}},
		"conditions": [{"id": "cpu", "type": "cpu", "severity": "moderate"}, {"id": "disk", "type": "disk_free", "severity": "major"}],
		"lockdown": {"allow": ["10.0.0.1"], "allow_dns": true}
	}`)
	child := mustJSON(t, `{
		"patching": {"defer_days": 7, "approvals": {"low": "reject"}},
		"conditions": [{"id": "cpu", "type": "cpu", "severity": "critical"}, {"id": "mem", "type": "memory", "severity": "minor"}],
		"lockdown": {"allow": ["192.168.1.1", "dc01.corp.local"]}
	}`)
	got := mergeConfig(parent, child)
	want := mustJSON(t, `{
		"patching": {"enabled": true, "defer_days": 7, "approvals": {"critical": "approve", "low": "reject"}},
		"conditions": [{"id": "cpu", "type": "cpu", "severity": "critical"}, {"id": "disk", "type": "disk_free", "severity": "major"}, {"id": "mem", "type": "memory", "severity": "minor"}],
		"lockdown": {"allow": ["192.168.1.1", "dc01.corp.local"], "allow_dns": true}
	}`)
	if !reflect.DeepEqual(got, want) {
		g, _ := json.MarshalIndent(got, "", " ")
		t.Fatalf("merge mismatch:\n%s", g)
	}
	// The inputs must not be modified.
	if parent["patching"].(map[string]any)["defer_days"].(float64) != 3 {
		t.Fatal("mergeConfig modified the parent")
	}
}

func TestMergeConfigEmptyChildListKeepsParentItems(t *testing.T) {
	parent := mustJSON(t, `{"scripts": [{"id": "a", "script_id": 1}]}`)
	got := mergeConfig(parent, mustJSON(t, `{"scripts": []}`))
	if len(got["scripts"].([]any)) != 1 {
		t.Fatalf("an empty id-keyed list in the child should inherit the parent's items, got %v", got["scripts"])
	}
}

func TestScheduleDue(t *testing.T) {
	loc := time.FixedZone("EST", -5*3600)
	at := func(s string) time.Time {
		tm, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	var never time.Time
	cases := []struct {
		name string
		s    Schedule
		now  time.Time
		last time.Time
		want bool
	}{
		{"interval never ran", Schedule{Type: "interval", EveryMinutes: 60}, at("2026-11-27 10:00"), never, true},
		{"interval too soon", Schedule{Type: "interval", EveryMinutes: 60}, at("2026-11-27 10:00"), at("2026-11-27 09:30"), false},
		{"interval elapsed", Schedule{Type: "interval", EveryMinutes: 60}, at("2026-11-27 10:00"), at("2026-11-27 08:59"), true},
		{"interval zero is never due", Schedule{Type: "interval"}, at("2026-11-27 10:00"), never, false},
		{"daily before time", Schedule{Type: "daily", Time: "18:00"}, at("2026-11-27 17:59"), at("2026-11-26 18:00"), false},
		{"daily after time", Schedule{Type: "daily", Time: "18:00"}, at("2026-11-27 18:01"), at("2026-11-26 18:00"), true},
		{"daily already ran today", Schedule{Type: "daily", Time: "18:00"}, at("2026-11-27 23:00"), at("2026-11-27 18:00"), false},
		{"daily first run inside window", Schedule{Type: "daily", Time: "08:00"}, at("2026-11-27 13:00"), never, true},
		// 2026-11-27 is a Friday (5).
		{"weekly wrong day, last run current", Schedule{Type: "weekly", Days: []int{2}, Time: "18:00"}, at("2026-11-27 19:00"), at("2026-11-24 18:00"), false},
		{"weekly missed while offline", Schedule{Type: "weekly", Days: []int{2}, Time: "18:00"}, at("2026-11-27 19:00"), at("2026-11-17 18:00"), true},
		{"weekly first run outside window", Schedule{Type: "weekly", Days: []int{2}, Time: "18:00"}, at("2026-11-27 19:00"), never, false},
		{"weekly on the day", Schedule{Type: "weekly", Days: []int{5}, Time: "18:00"}, at("2026-11-27 18:05"), at("2026-11-20 18:00"), true},
		{"monthly last day", Schedule{Type: "monthly", DayOfMonth: 0, Time: "02:00"}, at("2026-11-30 02:30"), at("2026-10-31 02:00"), true},
		{"monthly not yet", Schedule{Type: "monthly", DayOfMonth: 28, Time: "02:00"}, at("2026-11-27 12:00"), at("2026-10-28 02:00"), false},
		{"onboarding once", Schedule{Type: "onboarding"}, at("2026-11-27 12:00"), never, true},
		{"onboarding done", Schedule{Type: "onboarding"}, at("2026-11-27 12:00"), at("2026-11-01 12:00"), false},
		{"once pending", Schedule{Type: "once", At: "2026-11-27T18:00:00-05:00"}, at("2026-11-27 17:00"), never, false},
		{"once due", Schedule{Type: "once", At: "2026-11-27T18:00:00-05:00"}, at("2026-11-27 18:00"), never, true},
		{"once made up within a week", Schedule{Type: "once", At: "2026-11-27T18:00:00-05:00"}, at("2026-12-03 09:00"), never, true},
		{"once expired", Schedule{Type: "once", At: "2026-11-27T18:00:00-05:00"}, at("2026-12-05 09:00"), never, false},
		{"once already ran", Schedule{Type: "once", At: "2026-11-27T18:00:00-05:00"}, at("2026-11-28 09:00"), at("2026-11-27 18:00"), false},
		{"manual never", Schedule{Type: "manual"}, at("2026-11-27 18:00"), never, false},
	}
	for _, c := range cases {
		if got := c.s.Due(c.now, c.last, loc); got != c.want {
			t.Errorf("%s: Due = %v, want %v", c.name, got, c.want)
		}
	}

	// Install windows (DueNear) make up a missed occurrence only within a day of it (review D1-07).
	near := []struct {
		name string
		s    Schedule
		now  time.Time
		last time.Time
		want bool
	}{
		// 2026-11-28 is a Saturday (6); 2026-11-30 a Monday.
		{"weekly install on time", Schedule{Type: "weekly", Days: []int{6}, Time: "02:00"}, at("2026-11-28 02:01"), at("2026-11-21 02:00"), true},
		{"weekly install made up the same day", Schedule{Type: "weekly", Days: []int{6}, Time: "02:00"}, at("2026-11-28 20:00"), at("2026-11-21 02:00"), true},
		{"weekly install missed over the weekend", Schedule{Type: "weekly", Days: []int{6}, Time: "02:00"}, at("2026-11-30 08:30"), at("2026-11-21 02:00"), false},
		{"monthly install weeks late", Schedule{Type: "monthly", DayOfMonth: 1, Time: "02:00"}, at("2026-11-27 09:00"), at("2026-10-01 02:00"), false},
		{"daily install already ran", Schedule{Type: "daily", Time: "02:00"}, at("2026-11-27 09:00"), at("2026-11-27 02:00"), false},
		{"daily install made up the same morning", Schedule{Type: "daily", Time: "02:00"}, at("2026-11-27 09:00"), at("2026-11-25 02:00"), true},
		{"interval unaffected", Schedule{Type: "interval", EveryMinutes: 60}, at("2026-11-27 10:00"), at("2026-11-20 10:00"), true},
	}
	for _, c := range near {
		if got := c.s.DueNear(c.now, c.last, loc); got != c.want {
			t.Errorf("%s: DueNear = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDecidePatch(t *testing.T) {
	ep := &effectivePolicy{}
	ep.Cfg.Patching.Enabled = true
	ep.Cfg.Patching.DeferDays = 3
	ep.Cfg.Patching.Approvals = map[string]string{"critical": "approve", "important": "approve", "low": "manual", "drivers": "reject", "definitions": "approve"}
	ep.Cfg.ThirdParty.Enabled = true
	ep.Cfg.ThirdParty.Mode = "managed"
	ep.Cfg.ThirdParty.Exclude = []string{"firefox"}
	old := time.Now().Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	fresh := time.Now().Add(-24 * time.Hour).Format(time.RFC3339)
	rules := []patchRule{
		{Action: "approve", MatchType: "update", Match: "kb5000002", Rank: 0},
		{Action: "reject", MatchType: "update", Match: "kb5000001", Rank: globalRuleRank},
		{Action: "reject", MatchType: "update", Match: "kb5000002", Rank: globalRuleRank},
		{Action: "approve", MatchType: "update", Match: "zoom", Rank: globalRuleRank},
		{Action: "approve", MatchType: "update", Match: "kb5000001", Rank: globalRuleRank},
		{Action: "approve", MatchType: "severity", Match: "moderate", Rank: globalRuleRank},
		{Action: "approve", MatchType: "severity", Match: "critical", Rank: globalRuleRank},
	}
	managed := map[string]bool{"googlechrome": true, "notepadplusplus": false} // false: kept at a pinned version
	cases := []struct {
		name string
		p    missingPatch
		want string
	}{
		{"critical past deferral", missingPatch{UpdateID: "a", Kind: "os", Severity: "critical", ReleasedAt: &old}, "approved"},
		{"critical inside deferral", missingPatch{UpdateID: "a", Kind: "os", Severity: "critical", ReleasedAt: &fresh}, "pending"},
		{"low is manual", missingPatch{UpdateID: "b", Kind: "os", Severity: "low"}, "pending"},
		{"driver category wins over severity", missingPatch{UpdateID: "c", Kind: "os", Severity: "critical", Category: "Drivers"}, "rejected"},
		{"agent category key", missingPatch{UpdateID: "c2", Kind: "os", Severity: "unspecified", Category: "driver"}, "rejected"},
		{"security category without severity", missingPatch{UpdateID: "s1", Kind: "os", Severity: "unspecified", Category: "security", ReleasedAt: &old}, "approved"},
		{"critical category without severity", missingPatch{UpdateID: "s2", Kind: "os", Severity: "unspecified", Category: "Critical Updates", ReleasedAt: &old}, "approved"},
		{"definitions ignore deferral", missingPatch{UpdateID: "s3", Kind: "os", Severity: "unspecified", Category: "definition", ReleasedAt: &fresh}, "approved"},
		{"no rule for category", missingPatch{UpdateID: "d", Kind: "os", Severity: "unspecified", Category: "Update Rollups"}, "pending"},
		{"blocked by KB beats policy and a severity rule", missingPatch{UpdateID: "e", Kind: "os", KB: "KB5000001", Severity: "critical", ReleasedAt: &old}, "rejected"},
		{"policy rule beats a global block", missingPatch{UpdateID: "e2", Kind: "os", KB: "KB5000002", Severity: "low"}, "approved"},
		{"severity rule approves what the policy leaves manual", missingPatch{UpdateID: "m", Kind: "os", Severity: "moderate", ReleasedAt: &old}, "approved"},
		{"severity rule follows the deferral", missingPatch{UpdateID: "m2", Kind: "os", Severity: "moderate", ReleasedAt: &fresh}, "pending"},
		{"severity rule never covers drivers", missingPatch{UpdateID: "c3", Kind: "os", Severity: "critical", Category: "Drivers"}, "rejected"},
		{"managed package", missingPatch{UpdateID: "googlechrome", Kind: "software"}, "approved"},
		{"unmanaged package", missingPatch{UpdateID: "7zip", Kind: "software"}, "pending"},
		{"excluded package", missingPatch{UpdateID: "Firefox", Kind: "software"}, "rejected"},
		{"rule approves unmanaged package", missingPatch{UpdateID: "zoom", Kind: "software"}, "approved"},
		{"pinned managed package waits", missingPatch{UpdateID: "NotepadPlusPlus", Kind: "software"}, "pending"},
	}
	for _, c := range cases {
		if got, _ := decidePatch(&c.p, ep, rules, managed); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	if _, by := decidePatch(&missingPatch{UpdateID: "m", Kind: "os", Severity: "moderate", ReleasedAt: &old}, ep, rules, managed); by != "rule" {
		t.Errorf("severity rule: decided by %q, want rule", by)
	}
	ep.Cfg.ThirdParty.Mode = "all"
	if got, _ := decidePatch(&missingPatch{UpdateID: "notepadplusplus", Kind: "software"}, ep, nil, managed); got != "pending" {
		t.Errorf("pinned package in mode all: got %s, want pending", got)
	}
	ep.Cfg.ThirdParty.Mode = "managed"
	ep.Cfg.Patching.Enabled = false
	if got, _ := decidePatch(&missingPatch{UpdateID: "a", Kind: "os", Severity: "critical"}, ep, nil, nil); got != "pending" {
		t.Errorf("patching disabled: got %s, want pending", got)
	}
	// Rules still approve where the policy does not manage Windows updates, after its deferral.
	if got, by := decidePatch(&missingPatch{UpdateID: "m", Kind: "os", Severity: "moderate", ReleasedAt: &old}, ep, rules, managed); got != "approved" || by != "rule" {
		t.Errorf("patching disabled with a severity rule: got %s by %q, want approved by rule", got, by)
	}
	if got, _ := decidePatch(&missingPatch{UpdateID: "m2", Kind: "os", Severity: "moderate", ReleasedAt: &fresh}, ep, rules, managed); got != "pending" {
		t.Errorf("patching disabled with a severity rule inside the deferral: got %s, want pending", got)
	}
	if got, _ := decidePatch(&missingPatch{UpdateID: "c4", Kind: "os", Category: "driver", ReleasedAt: &old}, ep, rules, managed); got != "pending" {
		t.Errorf("patching disabled: the policy's own driver setting decides nothing: got %s, want pending", got)
	}
	ep.Cfg.Patching.Approvals["optional"] = "manual"
	if got, _ := decidePatch(&missingPatch{UpdateID: "m3", Kind: "os", Severity: "moderate", Optional: true, ReleasedAt: &old}, ep, rules, managed); got != "pending" {
		t.Errorf("patching disabled: an optional update the policy holds back: got %s, want pending", got)
	}
	delete(ep.Cfg.Patching.Approvals, "optional")
	if got, _ := decidePatch(&missingPatch{UpdateID: "e", Kind: "os", KB: "KB5000001"}, ep, rules, managed); got != "rejected" {
		t.Errorf("patching disabled with a block: got %s, want rejected", got)
	}
}

func TestCleanRuleMatch(t *testing.T) {
	ok := map[[2]string]string{
		{"update", "KB5046617"}: "KB5046617", {"update", "kb5046617"}: "KB5046617", {"update", " 5046617 "}: "KB5046617",
		{"update", "KB 890830"}: "KB890830", {"update", "googlechrome"}: "googlechrome",
		{"update", "c0b9a8f3-2f1e-4d7a-9c55-5e0d3a1b7711"}: "c0b9a8f3-2f1e-4d7a-9c55-5e0d3a1b7711", {"severity", "Critical"}: "critical",
	}
	for in, want := range ok {
		if got, err := cleanRuleMatch(in[0], in[1]); err != nil || got != want {
			t.Errorf("cleanRuleMatch(%q, %q) = %q, %v; want %q", in[0], in[1], got, err, want)
		}
	}
	for _, in := range [][2]string{{"update", ""}, {"update", "two words"}, {"update", "KB5046617; drop"}, {"severity", "urgent"}, {"title", "x"}} {
		if _, err := cleanRuleMatch(in[0], in[1]); err == nil {
			t.Errorf("cleanRuleMatch(%q, %q) should fail", in[0], in[1])
		}
	}
}

func TestValidateASR(t *testing.T) {
	ok := map[string]string{"56a863a9-875e-4185-98a7-b882c64b5ce5": "block", "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "warn",
		"00000000-1111-2222-3333-444444444444": "audit", "c1db55ab-c21a-4637-bb3f-a12568109d35": "off"}
	if err := validateASR(ok); err != nil {
		t.Fatalf("valid rules rejected: %v", err)
	}
	for name, bad := range map[string]map[string]string{
		"uppercase guid":         {"56A863A9-875E-4185-98A7-B882C64B5CE5": "block"},
		"not a guid":             {"x'; Remove-Item C:\\ -Recurse #": "block"},
		"unknown mode":           {"56a863a9-875e-4185-98a7-b882c64b5ce5": "enabled"},
		"warn where unsupported": {"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "warn"},
	} {
		if validateASR(bad) == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if len(asrCatalog) != 19 || len(asrByID) != 19 {
		t.Fatalf("catalog should hold Microsoft's 19 rules with unique ids, got %d / %d", len(asrCatalog), len(asrByID))
	}
	for _, r := range asrCatalog {
		if !guidRe.MatchString(r.ID) {
			t.Errorf("catalog id %q is not a lowercase GUID", r.ID)
		}
	}
}

func TestValidators(t *testing.T) {
	for _, ok := range []string{"googlechrome", "7zip", "microsoft-edge", "vcredist140", "dotnet-8.0-runtime", "notepadplusplus.install"} {
		if !validPackageID(ok) {
			t.Errorf("validPackageID(%q) should be true", ok)
		}
	}
	for _, bad := range []string{"", "a b", "pkg;rm", "pkg&calc", "$(x)", "a|b", "`x`", "../x", "a\nb"} {
		if validPackageID(bad) {
			t.Errorf("validPackageID(%q) should be false", bad)
		}
	}
	for _, ok := range []string{"DAYS", "_x", "Path2"} {
		if !validEnvName(ok) {
			t.Errorf("validEnvName(%q) should be true", ok)
		}
	}
	for _, bad := range []string{"", "2x", "A-B", "A B", "A=B"} {
		if validEnvName(bad) {
			t.Errorf("validEnvName(%q) should be false", bad)
		}
	}
}
