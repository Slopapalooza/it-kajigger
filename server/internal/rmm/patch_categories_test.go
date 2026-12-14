package rmm

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// legacyApprovalKey is approvalKey as it was before categories had settings of their own: the behavior a policy
// without category settings must keep.
func legacyApprovalKey(p *missingPatch) string {
	cat := strings.ReplaceAll(strings.ToLower(p.Category), "_", " ")
	switch {
	case strings.Contains(cat, "driver"):
		return "drivers"
	case strings.Contains(cat, "feature pack"), strings.Contains(cat, "upgrade"):
		return "feature_packs"
	case strings.Contains(cat, "definition"):
		return "definitions"
	}
	switch p.Severity {
	case "critical", "important", "moderate", "low":
		return p.Severity
	}
	switch {
	case strings.Contains(cat, "critical"):
		return "critical"
	case strings.Contains(cat, "security"):
		return "important"
	}
	return "unspecified"
}

// What agents report (their short keys, and Windows Update's own names), and the severities.
var (
	testCategories = []string{"security", "critical", "definition", "rollup", "service_pack", "feature_pack", "upgrade", "driver", "tool",
		"update", "other", "", "Security Updates", "Critical Updates", "Definition Updates", "Update Rollups", "Service Packs",
		"Feature Packs", "Upgrades", "Drivers", "Tools", "Updates"}
	testSeverities = []string{"critical", "important", "moderate", "low", "unspecified"}
)

func TestPatchCategoryKeys(t *testing.T) {
	want := map[string]string{
		"security": "security", "Security Updates": "security", "critical": "critical_updates", "Critical Updates": "critical_updates",
		"definition": "definitions", "Definition Updates": "definitions", "rollup": "rollups", "Update Rollups": "rollups",
		"service_pack": "service_packs", "Service Packs": "service_packs", "feature_pack": "feature_packs", "Feature Packs": "feature_packs",
		"upgrade": "upgrades", "Upgrades": "upgrades", "driver": "drivers", "Drivers": "drivers", "tool": "tools", "Tools": "tools",
		"update": "updates", "Updates": "updates", "other": "", "": "", "software": "",
	}
	for in, w := range want {
		if got := patchCategory(&missingPatch{Category: in}); got != w {
			t.Errorf("patchCategory(%q) = %q, want %q", in, got, w)
		}
	}
}

// A policy that sets none of the category settings (every policy saved before them) decides every update as before,
// and so does one that sets every category to Follow severity.
func TestFollowSeverityKeepsBehavior(t *testing.T) {
	legacy := map[string]string{"critical": "approve", "important": "manual", "moderate": "reject", "low": "manual", "unspecified": "reject",
		"definitions": "approve", "drivers": "reject", "feature_packs": "manual"}
	following := map[string]string{}
	for k, v := range legacy {
		following[k] = v
	}
	for _, k := range []string{"critical_updates", "rollups", "updates", "service_packs", "tools"} {
		following[k] = followSeverity
	}
	for _, s := range testSeverities {
		following["security_"+s] = followSeverity
	}
	following["optional"] = followCategory
	for _, approvals := range []map[string]string{legacy, following} {
		for _, cat := range testCategories {
			for _, sev := range testSeverities {
				for _, optional := range []bool{false, true} {
					p := &missingPatch{Kind: "os", Category: cat, Severity: sev, Optional: optional}
					want := legacy[legacyApprovalKey(p)]
					if got, key := policyApproval(p, approvals); got != want {
						t.Errorf("%q %s optional=%v (%d settings): got %q from %s, want %q", cat, sev, optional, len(approvals), got, key, want)
					}
				}
			}
		}
	}
}

func TestApprovalByCategory(t *testing.T) {
	approvals := map[string]string{
		"security_critical": "approve", "security_important": "approve", "security_moderate": "manual", "security_low": "reject",
		"security_unspecified": "approve", "critical_updates": "reject", "rollups": "approve", "updates": "manual", "service_packs": "reject",
		"feature_packs": "approve", "upgrades": "reject", "drivers": "manual", "definitions": "approve", "tools": "reject",
		// The severity settings decide only updates of no known category here.
		"critical": "reject", "important": "reject", "moderate": "reject", "low": "reject", "unspecified": "manual",
	}
	cases := []struct {
		cat, sev, want, key string
	}{
		{"security", "critical", "approve", "security_critical"},
		{"security", "important", "approve", "security_important"},
		{"security", "moderate", "manual", "security_moderate"},
		{"security", "low", "reject", "security_low"},
		{"security", "unspecified", "approve", "security_unspecified"},
		{"Security Updates", "low", "reject", "security_low"},
		{"critical", "unspecified", "reject", "critical_updates"},
		{"critical", "critical", "reject", "critical_updates"},
		{"rollup", "unspecified", "approve", "rollups"},
		{"update", "important", "manual", "updates"},
		{"service_pack", "unspecified", "reject", "service_packs"},
		{"feature_pack", "unspecified", "approve", "feature_packs"},
		{"upgrade", "unspecified", "reject", "upgrades"},
		{"driver", "critical", "manual", "drivers"},
		{"definition", "unspecified", "approve", "definitions"},
		{"tool", "unspecified", "reject", "tools"},
		{"other", "critical", "reject", "critical"},
		{"other", "unspecified", "manual", "unspecified"},
	}
	for _, c := range cases {
		got, key := policyApproval(&missingPatch{Kind: "os", Category: c.cat, Severity: c.sev}, approvals)
		if got != c.want || key != c.key {
			t.Errorf("%s %s: got %s from %s, want %s from %s", c.cat, c.sev, got, key, c.want, c.key)
		}
	}

	// Follow severity, set explicitly or not set at all, uses the severity settings; an unrated security update
	// counts as important there, an unrated critical update as critical.
	sev := map[string]string{"critical": "approve", "important": "manual", "moderate": "reject", "low": "reject", "unspecified": "reject",
		"security_critical": "reject", "security_important": followSeverity, "rollups": followSeverity}
	for _, c := range []struct{ cat, sev, want string }{
		{"security", "critical", "reject"},     // its own setting
		{"security", "important", "manual"},    // explicitly follows severity
		{"security", "moderate", "reject"},     // not set: follows severity
		{"security", "unspecified", "manual"},  // unrated security: important
		{"critical", "unspecified", "approve"}, // unrated critical update: critical
		{"rollup", "unspecified", "reject"},    // follows severity: unrated
		{"rollup", "critical", "approve"},      // follows severity: critical
		{"tool", "unspecified", "reject"},      // not set
		{"driver", "critical", ""},             // drivers never follow severity
		{"upgrade", "critical", ""},            // nor upgrades (through feature packs)
		{"definition", "important", ""},        // nor definitions
	} {
		if got, key := policyApproval(&missingPatch{Kind: "os", Category: c.cat, Severity: c.sev}, sev); got != c.want {
			t.Errorf("follow severity, %s %s: got %q from %s, want %q", c.cat, c.sev, got, key, c.want)
		}
	}

	// Upgrades without a setting of their own follow feature packs, which covered them before.
	for fp, want := range map[string]string{"approve": "approve", "reject": "reject", "manual": "manual"} {
		got, key := policyApproval(&missingPatch{Kind: "os", Category: "upgrade"}, map[string]string{"feature_packs": fp})
		if got != want || key != "feature_packs" {
			t.Errorf("upgrade with feature_packs %s: got %s from %s", fp, got, key)
		}
	}
}

func TestOptionalUpdates(t *testing.T) {
	base := map[string]string{"updates": "approve", "drivers": "reject", "security_critical": "approve"}
	with := func(optional string) map[string]string {
		out := map[string]string{"optional": optional}
		for k, v := range base {
			out[k] = v
		}
		return out
	}
	preview := &missingPatch{Kind: "os", Category: "update", Title: "2026-12 Cumulative Update Preview", Optional: true}
	cases := []struct {
		name      string
		p         *missingPatch
		approvals map[string]string
		want      string
	}{
		{"manual holds an optional update its category approves", preview, with("manual"), "manual"},
		{"reject rejects it", preview, with("reject"), "reject"},
		{"category lets the category decide", preview, with("category"), "approve"},
		{"no setting lets the category decide", preview, base, "approve"},
		{"manual never loosens a rejected category", &missingPatch{Kind: "os", Category: "driver", Optional: true}, with("manual"), "reject"},
		{"an update that is not optional ignores the setting", &missingPatch{Kind: "os", Category: "update"}, with("reject"), "approve"},
	}
	for _, c := range cases {
		if got, _ := policyApproval(c.p, c.approvals); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}

	// An agent older than the optional flag leaves it out: its updates are not optional.
	var old missingPatch
	if err := json.Unmarshal([]byte(`{"update_id":"x","kind":"os","title":"2026-12 Cumulative Update Preview","severity":"unspecified","category":"update"}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.Optional {
		t.Fatal("a report without the optional flag reads as optional")
	}
	if got, _ := policyApproval(&old, with("manual")); got != "approve" {
		t.Errorf("update from an older agent: got %s, want approve (its category)", got)
	}
	var newer missingPatch
	if err := json.Unmarshal([]byte(`{"update_id":"x","kind":"os","title":"Preview","category":"update","optional":true}`), &newer); err != nil || !newer.Optional {
		t.Fatalf("optional flag not read: %v %+v", err, newer)
	}
}

func TestCategoryRulesAndDeferral(t *testing.T) {
	ep := &effectivePolicy{}
	ep.Cfg.Patching.Enabled = true
	ep.Cfg.Patching.DeferDays = 5
	ep.Cfg.Patching.Approvals = map[string]string{"optional": "manual", "drivers": "reject", "definitions": "manual", "rollups": "manual",
		"security_important": "manual", "security_low": "manual", "unspecified": "manual", "important": "manual"}
	old := time.Now().Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	fresh := time.Now().Add(-24 * time.Hour).Format(time.RFC3339)
	rules := []patchRule{
		{Action: "approve", MatchType: "category", Match: "rollups", Rank: globalRuleRank},
		{Action: "approve", MatchType: "category", Match: "security:important", Rank: globalRuleRank},
		{Action: "approve", MatchType: "category", Match: "drivers", Rank: globalRuleRank},
		{Action: "approve", MatchType: "category", Match: "definitions", Rank: globalRuleRank},
		{Action: "approve", MatchType: "severity", Match: "unspecified", Rank: globalRuleRank},
		{Action: "approve", MatchType: "update", Match: "kb5070001", Rank: globalRuleRank},
	}
	cases := []struct {
		name string
		p    missingPatch
		want string
		by   string
	}{
		{"category rule approves its category", missingPatch{UpdateID: "r1", Kind: "os", Category: "rollup", ReleasedAt: &old}, "approved", "rule"},
		{"category rule follows the deferral", missingPatch{UpdateID: "r2", Kind: "os", Category: "rollup", ReleasedAt: &fresh}, "pending", ""},
		{"category rule with a severity", missingPatch{UpdateID: "s1", Kind: "os", Category: "security", Severity: "important", ReleasedAt: &old}, "approved", "rule"},
		{"other severity of the category", missingPatch{UpdateID: "s2", Kind: "os", Category: "security", Severity: "low", ReleasedAt: &old}, "pending", ""},
		// Unrated security updates count as important for Follow severity, but a rule names the severity Microsoft gave.
		{"unrated is its own severity for a category rule", missingPatch{UpdateID: "s3", Kind: "os", Category: "security", ReleasedAt: &old}, "pending", ""},
		{"a category rule can name drivers", missingPatch{UpdateID: "d1", Kind: "os", Category: "driver", ReleasedAt: &old}, "approved", "rule"},
		{"definitions approved by a rule skip the deferral", missingPatch{UpdateID: "def", Kind: "os", Category: "definition", ReleasedAt: &fresh}, "approved", "rule"},
		{"severity rule never covers upgrades", missingPatch{UpdateID: "u1", Kind: "os", Category: "upgrade", ReleasedAt: &old}, "pending", ""},
		{"severity rule covers an unrated update", missingPatch{UpdateID: "t1", Kind: "os", Category: "tool", ReleasedAt: &old}, "approved", "rule"},
		{"broad rules leave held optional updates alone", missingPatch{UpdateID: "o1", Kind: "os", Category: "rollup", Optional: true, ReleasedAt: &old}, "pending", ""},
		{"a rule for the update approves an optional one", missingPatch{UpdateID: "o2", Kind: "os", KB: "KB5070001", Category: "update", Optional: true, ReleasedAt: &old}, "approved", "rule"},
	}
	for _, c := range cases {
		got, by := decidePatch(&c.p, ep, rules, nil)
		if got != c.want || by != c.by {
			t.Errorf("%s: got %s by %q, want %s by %q", c.name, got, by, c.want, c.by)
		}
	}

	// Without a hold on optional updates, broad rules cover them like any other.
	ep.Cfg.Patching.Approvals["optional"] = followCategory
	if got, by := decidePatch(&missingPatch{UpdateID: "o1", Kind: "os", Category: "rollup", Optional: true, ReleasedAt: &old}, ep, rules, nil); got != "approved" || by != "rule" {
		t.Errorf("optional follows its category: got %s by %q, want approved by rule", got, by)
	}
	// Policy approval by category follows the deferral the same way, and definitions skip it.
	ep.Cfg.Patching.Approvals = map[string]string{"tools": "approve", "definitions": "approve"}
	for _, c := range []struct {
		p    missingPatch
		want string
	}{
		{missingPatch{UpdateID: "t2", Kind: "os", Category: "tool", ReleasedAt: &fresh}, "pending"},
		{missingPatch{UpdateID: "t3", Kind: "os", Category: "tool", ReleasedAt: &old}, "approved"},
		{missingPatch{UpdateID: "def2", Kind: "os", Category: "Definition Updates", ReleasedAt: &fresh}, "approved"},
	} {
		if got, _ := decidePatch(&c.p, ep, nil, nil); got != c.want {
			t.Errorf("%s deferral: got %s, want %s", c.p.Category, got, c.want)
		}
	}
}

func TestValidApprovals(t *testing.T) {
	good := []map[string]string{
		{"critical": "approve", "security_low": "severity", "rollups": "severity", "tools": "reject", "optional": "category", "upgrades": "manual"},
		{"optional": "reject", "drivers": "approve", "definitions": "manual", "feature_packs": "reject"},
	}
	for _, a := range good {
		if err := validApprovals(a); err != nil {
			t.Errorf("validApprovals(%v) = %v", a, err)
		}
	}
	bad := []map[string]string{
		{"critical": "severity"},        // a severity setting cannot follow itself
		{"drivers": "severity"},         // drivers never followed severity
		{"upgrades": "severity"},        // nor upgrades
		{"optional": "approve"},         // optional only holds back
		{"rollups": "category"},         // only optional follows its category
		{"security": "approve"},         // security is set per severity
		{"security_critcal": "approve"}, // a typo
		{"tools": "Approve"},            // values are lower case
	}
	for _, a := range bad {
		if err := validApprovals(a); err == nil {
			t.Errorf("validApprovals(%v) accepted it", a)
		}
	}
}

func TestCleanCategoryMatch(t *testing.T) {
	ok := map[[2]string]string{
		{"category", "rollups"}: "rollups", {"category", " Security:Important "}: "security:important",
		{"category", "drivers"}: "drivers", {"category", "updates:unspecified"}: "updates:unspecified",
	}
	for in, want := range ok {
		if got, err := cleanRuleMatch(in[0], in[1]); err != nil || got != want {
			t.Errorf("cleanRuleMatch(%q, %q) = %q, %v; want %q", in[0], in[1], got, err, want)
		}
	}
	for _, m := range []string{"", "security:", "security:urgent", "rollup", "other", "critical", "security:important:low"} {
		if _, err := cleanRuleMatch("category", m); err == nil {
			t.Errorf("cleanRuleMatch(category, %q) accepted it", m)
		}
	}
	for m, want := range map[string]string{
		"rollups": "every update rollup", "security:important": "every important security update",
		"security:unspecified": "every unrated security update", "definitions": "every definition update",
	} {
		if got := describeBroadRule("category", m); got != want {
			t.Errorf("describeBroadRule(%q) = %q, want %q", m, got, want)
		}
	}
}

// The built-in policies set every category explicitly (Follow severity is for policies saved before categories), hold
// optional updates for a technician, and pass the policy checks.
func TestDefaultPoliciesSetEveryCategory(t *testing.T) {
	for name, raw := range map[string]string{"workstation": workstationPolicy, "server": serverPolicy} {
		var cfg PolicyConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		a := cfg.Patching.Approvals
		if err := validApprovals(a); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for key := range approvalChoices {
			if v := a[key]; v == "" || v == followSeverity || v == followCategory {
				t.Errorf("%s: %s is %q, want an explicit decision", name, key, v)
			}
		}
		if a["optional"] != "manual" {
			t.Errorf("%s: optional updates are %q, want manual", name, a["optional"])
		}
		// The explicit defaults decide every update as the severity settings did before categories, except that
		// optional updates wait for a technician.
		legacy := map[string]string{}
		for _, k := range []string{"critical", "important", "moderate", "low", "unspecified", "drivers", "definitions", "feature_packs"} {
			legacy[k] = a[k]
		}
		for _, cat := range testCategories {
			for _, sev := range testSeverities {
				p := &missingPatch{Kind: "os", Category: cat, Severity: sev}
				// A rated update of a category other than security is rare; the explicit category setting decides it.
				if sev != "unspecified" && patchCategory(p) != "security" && patchCategory(p) != "" {
					continue
				}
				if got, want := mustDecision(policyApproval(p, a)), legacy[legacyApprovalKey(p)]; got != want {
					t.Errorf("%s: %q %s: got %s, want %s as before", name, cat, sev, got, want)
				}
			}
		}
	}
}

func mustDecision(decision, _ string) string { return decision }

// Rules from a severity up ("important+"), with optional updates, and with their own deferral: the choices a policy's
// approval settings offer.
func TestRuleLevelsAndOptions(t *testing.T) {
	ep := &effectivePolicy{}
	ep.Cfg.Patching.Enabled = true
	ep.Cfg.Patching.DeferDays = 7
	ep.Cfg.Patching.Approvals = map[string]string{"optional": "manual", "rollups": "manual", "critical_updates": "manual",
		"security_critical": "manual", "security_important": "manual", "security_moderate": "manual", "security_low": "manual", "security_unspecified": "manual",
		"critical": "manual", "important": "manual", "moderate": "manual", "low": "manual", "unspecified": "manual"}
	old := time.Now().Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	fresh := time.Now().Add(-2 * 24 * time.Hour).Format(time.RFC3339)
	zero, three := 0, 3
	decide := func(rules []patchRule, p missingPatch) string {
		got, _ := decidePatch(&p, ep, rules, nil)
		return got
	}
	sec := func(sev, released string) missingPatch {
		return missingPatch{UpdateID: "s-" + sev, Kind: "os", Category: "security", Severity: sev, ReleasedAt: &released}
	}

	important := []patchRule{{Action: "approve", MatchType: "severity", Match: "important+", Rank: globalRuleRank}}
	for sev, want := range map[string]string{"critical": "approved", "important": "approved", "moderate": "pending", "low": "pending",
		"": "approved"} { // an unrated security update counts as important
		if got := decide(important, sec(sev, old)); got != want {
			t.Errorf("important+ and a %q security update: got %s, want %s", sev, got, want)
		}
	}
	if got := decide(important, missingPatch{UpdateID: "c1", Kind: "os", Category: "critical", ReleasedAt: &old}); got != "approved" {
		t.Errorf("important+ and an unrated critical update (counts as critical): got %s, want approved", got)
	}
	if got := decide(important, missingPatch{UpdateID: "r1", Kind: "os", Category: "rollup", ReleasedAt: &old}); got != "pending" {
		t.Errorf("important+ and an unrated rollup: got %s, want pending", got)
	}
	every := []patchRule{{Action: "approve", MatchType: "severity", Match: "unspecified+", Rank: globalRuleRank}}
	for _, p := range []missingPatch{sec("low", old), {UpdateID: "r2", Kind: "os", Category: "rollup", ReleasedAt: &old}} {
		if got := decide(every, p); got != "approved" {
			t.Errorf("unspecified+ and %s %s: got %s, want approved", p.Category, p.Severity, got)
		}
	}
	if got := decide(every, missingPatch{UpdateID: "d1", Kind: "os", Category: "driver", ReleasedAt: &old}); got != "pending" {
		t.Errorf("a severity rule never covers drivers: got %s", got)
	}

	// A category rule from a level up rates updates as a policy does; one saved before names the rating Microsoft gave.
	secModerate := []patchRule{{Action: "approve", MatchType: "category", Match: "security:moderate+", Rank: globalRuleRank}}
	for sev, want := range map[string]string{"critical": "approved", "moderate": "approved", "low": "pending", "": "approved"} {
		if got := decide(secModerate, sec(sev, old)); got != want {
			t.Errorf("security:moderate+ and a %q security update: got %s, want %s", sev, got, want)
		}
	}
	legacy := []patchRule{{Action: "approve", MatchType: "category", Match: "security:important", Rank: globalRuleRank}}
	if got := decide(legacy, sec("", old)); got != "pending" {
		t.Errorf("a saved security:important rule still leaves unrated updates: got %s", got)
	}
	if got := decide([]patchRule{{Action: "approve", MatchType: "severity", Match: "important", Rank: globalRuleRank}}, sec("critical", old)); got != "pending" {
		t.Errorf("a saved important rule still names one severity: got %s", got)
	}

	// Optional updates the policy holds back: only a rule that includes them approves them.
	opt := missingPatch{UpdateID: "o1", Kind: "os", Category: "rollup", Optional: true, ReleasedAt: &old}
	if got := decide([]patchRule{{Action: "approve", MatchType: "category", Match: "rollups", Rank: globalRuleRank}}, opt); got != "pending" {
		t.Errorf("a rule without optional updates: got %s, want pending", got)
	}
	if got := decide([]patchRule{{Action: "approve", MatchType: "category", Match: "rollups", Rank: globalRuleRank, Optional: true}}, opt); got != "approved" {
		t.Errorf("a rule with optional updates: got %s, want approved", got)
	}

	// Deferral: the rule's own, or the policy's; the shortest wait of the rules that cover an update wins.
	ownZero := []patchRule{{Action: "approve", MatchType: "severity", Match: "critical", Rank: globalRuleRank, DeferDays: &zero}}
	if got := decide(ownZero, sec("critical", fresh)); got != "approved" {
		t.Errorf("a rule with no deferral and a 2-day-old update: got %s, want approved", got)
	}
	if got := decide(important, sec("critical", fresh)); got != "pending" {
		t.Errorf("a rule on the policy's 7 days and a 2-day-old update: got %s, want pending", got)
	}
	both := append(append([]patchRule{}, important...), patchRule{Action: "approve", MatchType: "severity", Match: "critical", Rank: globalRuleRank, DeferDays: &three})
	if got := decide(both, sec("critical", fresh)); got != "pending" {
		t.Errorf("3 days and a 2-day-old update: got %s, want pending", got)
	}
	if ok, days := broadRuleFor(ptr(sec("critical", old)), both, ep.Cfg.Patching.Approvals, 7); !ok || days != 3 {
		t.Errorf("broadRuleFor: got %v, %d days; want true, 3", ok, days)
	}
}

func ptr[T any](v T) *T { return &v }

func TestRuleMatchAndAbove(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"severity", "Important+"}: "important+", {"severity", "critical+"}: "critical", {"severity", "unspecified+"}: "unspecified+",
		{"severity", "low"}: "low", {"category", "security:moderate+"}: "security:moderate+", {"category", "rollups:unspecified+"}: "rollups",
		{"category", "critical_updates:critical+"}: "critical_updates:critical+",
	} {
		if got, err := cleanRuleMatch(in[0], in[1]); err != nil || got != want {
			t.Errorf("cleanRuleMatch(%q, %q) = %q, %v; want %q", in[0], in[1], got, err, want)
		}
	}
	for _, in := range [][2]string{{"severity", "+"}, {"severity", "urgent+"}, {"severity", "important++"}, {"category", "security:+"}, {"category", "security+"}} {
		if _, err := cleanRuleMatch(in[0], in[1]); err == nil {
			t.Errorf("cleanRuleMatch(%q, %q) accepted it", in[0], in[1])
		}
	}
	for in, want := range map[[2]string]string{
		{"severity", "important+"}: "every important or higher Windows update", {"severity", "unspecified+"}: "every Windows update",
		{"severity", "critical"}: "every critical Windows update", {"severity", "unspecified"}: "every unspecified Windows update",
		{"category", "security:moderate+"}: "every moderate or higher security update", {"category", "security:unspecified"}: "every unrated security update",
	} {
		if got := describeBroadRule(in[0], in[1]); got != want {
			t.Errorf("describeBroadRule(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
	five, neg, big := 5, -1, 366
	if _, _, err := cleanRuleOptions("update", true, nil); err == nil {
		t.Error("optional accepted on a rule for one update")
	}
	if _, _, err := cleanRuleOptions("update", false, &five); err == nil {
		t.Error("defer_days accepted on a rule for one update")
	}
	for _, d := range []*int{&neg, &big} {
		if _, _, err := cleanRuleOptions("severity", false, d); err == nil {
			t.Errorf("defer_days %d accepted", *d)
		}
	}
	if o, d, err := cleanRuleOptions("category", true, &five); err != nil || !o || d == nil || *d != 5 {
		t.Errorf("cleanRuleOptions(category, true, 5) = %v, %v, %v", o, d, err)
	}
}
