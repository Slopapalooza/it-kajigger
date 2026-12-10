package jit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/jit/wire"
)

const (
	digestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	userSID = "S-1-5-21-1000-2000-3000-1104"
)

func testDevice() *deviceCtx {
	return &deviceCtx{ID: 42, ClientID: 7, ClientName: "Contoso", Hostname: "PC-42", Approval: "approved", FolderPath: []int64{70, 71}}
}

// testBroker is a broker registered with proto 2 whose report certifies every route but the native one.
func testBroker() *broker {
	c := certifiedCaps()
	c.Routes.NativeUAC = wire.RouteReport{State: wire.RouteUnsupported, AdapterRev: 1, Reason: strp("not_installed"), Identity: wire.IdentityTempAccount}
	c.OS.ProductType, c.Offline, c.Surfaces = "workstation", true, []wire.SurfaceRow{}
	c.Security = wire.SecurityFacts{Join: "unknown", AppControl: "unknown", AppLocker: "unknown"}
	c.Providers.Enforcement = wire.EnforcementProvider{Profile: "baseline", Rev: 1}
	return &broker{DeviceID: 42, KeyID: "0011223344556677", State: "approved", BootID: "b1", RevisionAcked: 10, RevisionSent: 10,
		OS: brokerOS{ProductType: "workstation"}, Proto: wire.Proto, Report: c, ReportV: wire.CapabilitiesVersion, ReportOK: true}
}

// bundleRules is the automatic rules a device's bundle carries.
func bundleRules(d *deviceCtx, b *broker, cfg *config) []wire.AutoRule {
	return buildPolicyV2(d, b, cfg).AutoRules
}

func testConfig(rules ...Rule) *config {
	s := defaultSettings()
	s.clamp()
	return &config{Settings: s, Guard: combineGuardrails(Guardrails{}, nil), Rules: rules,
		Catalog: []catalogItem{{ItemID: "c-3", Kind: "task", Title: "Restart the print spooler", Adapter: "print.restart_spooler", Allowed: map[string]any{}}}}
}

func cleanEvidence(sum, args string) *Evidence {
	e := &Evidence{SHA256: sum}
	e.Signature.State = "trusted"
	e.Signature.Subject = "CN=Contoso Ltd"
	e.Scan.Result = "no_detection"
	scanned := sum
	e.Scan.SHA256 = &scanned // bound to the content, as the broker's bind_scan does
	e.Location.Protected = true
	e.Arguments.Exact = args
	e.Version.OriginalFilename = "setup.exe"
	return e
}

func appReq(e *Evidence) evalRequest {
	return evalRequest{Kind: "app", SHA256: e.SHA256, Evidence: e, RequesterSID: userSID, CollectedAt: time.Now()}
}

func autoRule(id int64, scope string, scopeID int64, sum, args string) Rule {
	a := args
	return Rule{ID: id, Revision: 1, Name: "r", ScopeType: scope, ScopeID: scopeID, Kind: "app", Action: "auto_approve", ChildPolicy: "none",
		Match: RuleMatch{SHA256: []string{sum}, ArgumentsExact: &a}}
}

func TestEvaluateDefaultIsSupportApproval(t *testing.T) {
	res := evaluate(testDevice(), testBroker(), testConfig(), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.Action != "support_approval" {
		t.Fatalf("action = %s, want support_approval", res.Action)
	}
	if last := res.Trace[len(res.Trace)-1]; last.Step != "result" {
		t.Fatalf("trace does not end with the result: %+v", last)
	}
}

func TestEvaluateExactAutoRule(t *testing.T) {
	cfg := testConfig(autoRule(1, "device", 42, digestA, "/quiet"))
	res := evaluate(testDevice(), testBroker(), cfg, appReq(cleanEvidence(digestA, "/quiet")), time.Now())
	if res.Action != "auto_approve" || res.RuleID != 1 {
		t.Fatalf("got %+v", res)
	}
	// Other arguments are another operation.
	res = evaluate(testDevice(), testBroker(), cfg, appReq(cleanEvidence(digestA, "/quiet /extra")), time.Now())
	if res.Action != "support_approval" {
		t.Fatalf("different arguments: %s", res.Action)
	}
	// A rule for another device does not apply.
	cfg = testConfig(autoRule(1, "device", 43, digestA, "/quiet"))
	cfg.Rules = filterScope(testDevice(), cfg.Rules)
	res = evaluate(testDevice(), testBroker(), cfg, appReq(cleanEvidence(digestA, "/quiet")), time.Now())
	if res.Action != "support_approval" {
		t.Fatalf("other device's rule: %s", res.Action)
	}
}

func filterScope(d *deviceCtx, rules []Rule) []Rule {
	var out []Rule
	for _, r := range rules {
		if d.inScope(r.ScopeType, r.ScopeID) {
			out = append(out, r)
		}
	}
	return out
}

// Two allow rules that disagree resolve to support approval, never to automatic approval chosen arbitrarily.
func TestEvaluateCombinesAllowRules(t *testing.T) {
	r1 := autoRule(1, "client", 7, digestA, "")
	r2 := autoRule(2, "device", 42, digestA, "")
	r2.MaxSeconds = 600
	// D29: no conflict any more; the same outcome with intersected limits (the shortest time).
	res := evaluate(testDevice(), testBroker(), testConfig(r1, r2), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.Action != "auto_approve" || res.RuleID != 1 || res.MaxSeconds != 600 || contains(res.Flags, "rule_conflict") {
		t.Fatalf("combined: %+v", res)
	}
	if !slices.Equal(res.Rules, []string{"r-1@1", "r-2@1"}) {
		t.Fatalf("rules that applied: %v", res.Rules)
	}
	// An explicit override lets the narrower rule win.
	r2.OverridesRuleID = &r1.ID
	res = evaluate(testDevice(), testBroker(), testConfig(r1, r2), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.Action != "auto_approve" || res.RuleID != 2 || res.MaxSeconds != 600 {
		t.Fatalf("override: %+v", res)
	}
	// Identical rules are not a conflict.
	r3 := autoRule(3, "client", 7, digestA, "")
	if res := evaluate(testDevice(), testBroker(), testConfig(r1, r3), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "auto_approve" || res.RuleID != 1 {
		t.Fatalf("identical rules: %+v", res)
	}
}

func TestEvaluateDenyWins(t *testing.T) {
	deny := Rule{ID: 9, Revision: 1, Name: "no", ScopeType: "global", Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestA}}}
	res := evaluate(testDevice(), testBroker(), testConfig(autoRule(1, "device", 42, digestA, ""), deny), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.Action != "deny" || res.ReasonCode != "policy_denied" || res.RuleID != 9 {
		t.Fatalf("deny: %+v", res)
	}
	// A narrower rule cannot override a deny, even when it says so.
	allow := autoRule(1, "device", 42, digestA, "")
	allow.OverridesRuleID = &deny.ID
	if res := evaluate(testDevice(), testBroker(), testConfig(allow, deny), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "deny" {
		t.Fatalf("override of a deny: %s", res.Action)
	}
}

func TestEvaluateHardDenies(t *testing.T) {
	now := time.Now()
	// Malware detected.
	e := cleanEvidence(digestA, "")
	e.Scan.Result = "detected"
	if res := evaluate(testDevice(), testBroker(), testConfig(autoRule(1, "device", 42, digestA, "")), appReq(e), now); res.ReasonCode != "malware_detected" {
		t.Fatalf("detected: %+v", res)
	}
	// C16: a quarantined device is denied; quarantine the broker cannot tell (null) is no such denial.
	yes := true
	e = cleanEvidence(digestA, "")
	e.Posture.Quarantined = &yes
	if res := evaluate(testDevice(), testBroker(), testConfig(autoRule(1, "device", 42, digestA, "")), appReq(e), now); res.Action != "deny" ||
		res.ReasonCode != "policy_denied" {
		t.Fatalf("quarantined: %+v", res)
	}
	no := false
	for _, q := range []*bool{nil, &no} {
		e.Posture.Quarantined = q
		if res := evaluate(testDevice(), testBroker(), testConfig(autoRule(1, "device", 42, digestA, "")), appReq(e), now); res.Action == "deny" {
			t.Fatalf("quarantine %v denied: %+v", q, res)
		}
	}
	// Active threat on the device.
	d := testDevice()
	d.ActiveThreats = 1
	if res := evaluate(d, testBroker(), testConfig(), appReq(cleanEvidence(digestA, "")), now); res.ReasonCode != "malware_detected" {
		t.Fatalf("threat: %+v", res)
	}
	// Blocklist by identity: original name plus signer, case-insensitive name; never the on-disk name alone.
	subject := "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
	sum := sha256.Sum256([]byte(subject))
	cfg := testConfig()
	cfg.HardDenies = []hardDeny{{ID: "bl-1", Category: "script_host", Match: denyMatch{OriginalFilename: []string{"mshta.exe"},
		SignerSubjectSHA256: []string{hex.EncodeToString(sum[:])}}}}
	e = cleanEvidence(digestB, "")
	e.Version.OriginalFilename, e.Signature.Subject = "MSHTA.EXE", subject
	e.PathFinal = `C:\Users\pat\Downloads\innocent.exe`
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(e), now); res.Action != "deny" || res.ReasonCode != "policy_denied" {
		t.Fatalf("blocklist identity: %+v", res)
	}
	e2 := cleanEvidence(digestB, "")
	e2.PathFinal = `C:\Windows\System32\mshta.exe` // the on-disk name alone matches nothing
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(e2), now); res.Action == "deny" {
		t.Fatalf("on-disk name matched: %+v", res)
	}
	// Halt.
	cfg = testConfig(autoRule(1, "device", 42, digestA, ""))
	cfg.Halted, cfg.HaltScope = true, "client"
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(cleanEvidence(digestA, "")), now); res.ReasonCode != "halted" {
		t.Fatalf("halt: %+v", res)
	}
}

func TestEvaluateIdentity(t *testing.T) {
	b := testBroker()
	b.State = "changed_pending"
	if res := evaluate(testDevice(), b, testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode != "authentication_required" {
		t.Fatalf("changed key: %+v", res)
	}
	if res := evaluate(testDevice(), nil, testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "deny" {
		t.Fatalf("no broker: %+v", res)
	}
	d := testDevice()
	d.Approval = "pending"
	if res := evaluate(d, testBroker(), testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "deny" {
		t.Fatalf("unapproved device: %+v", res)
	}
}

func TestEvaluatePlatformAndCapabilities(t *testing.T) {
	// Under Administrator protection or on a domain controller the managed launch route is refused, whatever the
	// report says of the route (D18, D26).
	b := testBroker()
	b.Report.Security.AdminProtection = true
	if res := evaluate(testDevice(), b, testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode != "enforcement_unavailable" {
		t.Fatalf("admin protection: %+v", res)
	}
	b = testBroker()
	b.OS.ProductType = "domain_controller"
	if res := evaluate(testDevice(), b, testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode != "enforcement_unavailable" {
		t.Fatalf("domain controller: %+v", res)
	}
	// Tasks still work there.
	if res := evaluate(testDevice(), b, testConfig(), evalRequest{Kind: "task", ItemID: "c-3", RequesterSID: userSID}, time.Now()); res.Action == "deny" {
		t.Fatalf("task on a domain controller: %+v", res)
	}
	// Strict descendants required (guardrail or rule) and unavailable: deny, never a silent downgrade.
	cfg := testConfig()
	cfg.Guard.RequireStrictDescendants = true
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode != "enforcement_unavailable" {
		t.Fatalf("strict guardrail: %+v", res)
	}
	r := autoRule(1, "device", 42, digestA, "")
	r.RequireStrictDescendants = true
	if res := evaluate(testDevice(), testBroker(), testConfig(r), appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode != "enforcement_unavailable" {
		t.Fatalf("strict rule: %+v", res)
	}
}

// TestScanForOtherContent: scan.sha256 and scan.file_id are kept as sent; a clean scan of other content than the
// evidence's counts as no scan, and a detection still denies (gate review, suspected item, confirmed).
func TestScanForOtherContent(t *testing.T) {
	other := strings.Repeat("b", 64)
	var e Evidence
	raw := `{"sha256": "` + digestA + `", "scan": {"engine": "defender", "result": "no_detection", "sha256": "` + other + `",
		"file_id": {"volume_serial": "0a1b", "file_id": "00ff"}}}`
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatal(err)
	}
	e.sanitize()
	if out, _ := json.Marshal(e.Scan); !strings.Contains(string(out), `"sha256":"`+other+`"`) || !strings.Contains(string(out), `"volume_serial":"0a1b"`) {
		t.Fatalf("scan stored as %s", out)
	}
	if e.scanResult() != "" {
		t.Fatalf("a clean scan of other content counts: %q", e.scanResult())
	}
	cfg := testConfig(autoRule(1, "device", 42, digestA, ""))
	ev := cleanEvidence(digestA, "")
	ev.Scan.SHA256 = &other
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(ev), time.Now()); res.Action != "support_approval" {
		t.Fatalf("automatic approval on a scan of other content: %+v", res)
	}
	cfg.Guard.DenyOnScanUnavailable = true
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(ev), time.Now()); res.ReasonCode != "scan_unavailable" {
		t.Fatalf("deny on scan unavailable, other content: %+v", res)
	}
	same := digestA
	ev.Scan.SHA256 = &same
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(ev), time.Now()); res.Action != "auto_approve" {
		t.Fatalf("a scan of the same content: %+v", res)
	}
	// A rule that needs a clean scan, while the guardrail does not.
	scanRule := autoRule(2, "device", 42, digestA, "")
	scanRule.RequireScan = true
	ruleCfg := testConfig(scanRule)
	ruleCfg.Guard.RequireScan = false
	if res := evaluate(testDevice(), testBroker(), ruleCfg, appReq(ev), time.Now()); res.Action != "auto_approve" {
		t.Fatalf("a rule that needs a scan, scan of the same content: %+v", res)
	}
	ev.Scan.SHA256 = &other
	if res := evaluate(testDevice(), testBroker(), ruleCfg, appReq(ev), time.Now()); res.Action == "auto_approve" {
		t.Fatalf("a rule that needs a scan approved on a scan of other content: %+v", res)
	}
	// A clean scan that names no content covers nothing (review W1T3-N4, the broker's scan_covers).
	ev.Scan.SHA256 = nil
	if ev.scanResult() != "" {
		t.Fatalf("a clean scan naming no content counts: %q", ev.scanResult())
	}
	if res := evaluate(testDevice(), testBroker(), ruleCfg, appReq(ev), time.Now()); res.Action == "auto_approve" {
		t.Fatalf("a rule that needs a scan approved on a scan naming no content: %+v", res)
	}
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(ev), time.Now()); res.ReasonCode != "scan_unavailable" {
		t.Fatalf("deny on scan unavailable, no content named: %+v", res)
	}
	ev.Scan.Result = "detected"
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(ev), time.Now()); res.ReasonCode != "malware_detected" {
		t.Fatalf("a detection naming no content: %+v", res)
	}
	ev.Scan.SHA256, ev.Scan.Result = &other, "detected"
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(ev), time.Now()); res.ReasonCode != "malware_detected" {
		t.Fatalf("a detection on other content: %+v", res)
	}
	if flags := requestFlags(ev, EvalResult{}, time.Now(), 0); !slices.Contains(flags, "detected") {
		t.Fatalf("flags: %v", flags)
	}
	ev.Scan.Result = "no_detection"
	if flags := requestFlags(ev, EvalResult{}, time.Now(), 0); !slices.Contains(flags, "scan_unavailable") {
		t.Fatalf("flags for a scan of other content: %v", flags)
	}
	upper := strings.ToUpper(digestA)
	ev.Scan.SHA256 = &upper
	if ev.exactValid(false) != "evidence.scan.sha256" {
		t.Fatalf("a scan digest that is not lowercase hex accepted")
	}
}

func TestEvaluateGuardrailsBlockAutomaticApproval(t *testing.T) {
	cfg := testConfig(autoRule(1, "device", 42, digestA, ""))
	// Scan unavailable: automatic approval becomes support approval (deny_on_scan_unavailable is off).
	e := cleanEvidence(digestA, "")
	e.Scan.Result = "unavailable"
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(e), time.Now()); res.Action != "support_approval" {
		t.Fatalf("scan unavailable: %+v", res)
	}
	cfg.Guard.DenyOnScanUnavailable = true
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(e), time.Now()); res.ReasonCode != "scan_unavailable" {
		t.Fatalf("deny on scan unavailable: %+v", res)
	}
	// An exception waives it for that digest only.
	cfg.Exceptions = []exception{{Restriction: "deny_on_scan_unavailable", SHA256: []string{digestA}}, {Restriction: "require_scan", SHA256: []string{digestA}}}
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(e), time.Now()); res.Action != "auto_approve" {
		t.Fatalf("exception: %+v", res)
	}
	// Unsigned.
	cfg = testConfig(autoRule(1, "device", 42, digestA, ""))
	e = cleanEvidence(digestA, "")
	e.Signature.State = "unsigned"
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(e), time.Now()); res.Action != "support_approval" {
		t.Fatalf("unsigned: %+v", res)
	}
	// Stale evidence.
	req := appReq(cleanEvidence(digestA, ""))
	req.CollectedAt = time.Now().Add(-time.Hour)
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "support_approval" {
		t.Fatalf("stale: %+v", res)
	}
}

func TestEvaluateTasks(t *testing.T) {
	cfg := testConfig()
	req := evalRequest{Kind: "task", ItemID: "c-3", RequesterSID: userSID}
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "support_approval" {
		t.Fatalf("plain task: %+v", res)
	}
	// An item marked automatic approves nothing by itself (D-a); a published rule naming it does.
	cfg.Catalog[0].Auto = true
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "support_approval" {
		t.Fatalf("item marked automatic: %+v", res)
	}
	cfg.Rules = []Rule{{ID: 5, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "task", Action: "auto_approve", Match: RuleMatch{ItemIDs: []string{"c-3"}},
		ItemHashes: map[string]string{"c-3": cfg.Catalog[0].contentHash()}}}
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "auto_approve" || res.RuleID != 5 {
		t.Fatalf("task rule: %+v", res)
	}
	cfg.Rules = nil
	req.ItemID = "c-99"
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "deny" {
		t.Fatalf("unknown item: %+v", res)
	}
	cfg.Catalog[0].TechmodeOnly = true
	req.ItemID = "c-3"
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "deny" {
		t.Fatalf("Technician Mode item from a user: %+v", res)
	}
}

func TestEvaluateIsDeterministic(t *testing.T) {
	cfg := testConfig(autoRule(2, "client", 7, digestA, ""), autoRule(1, "device", 42, digestA, ""))
	a := evaluate(testDevice(), testBroker(), cfg, appReq(cleanEvidence(digestA, "")), time.Unix(1765040000, 0))
	cfg.Rules[0], cfg.Rules[1] = cfg.Rules[1], cfg.Rules[0]
	b := evaluate(testDevice(), testBroker(), cfg, appReq(cleanEvidence(digestA, "")), time.Unix(1765040000, 0))
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) || a.RuleID != b.RuleID {
		t.Fatalf("order changed the result: %s vs %s", ja, jb)
	}
}

func TestSettingsLoosened(t *testing.T) {
	base := defaultSettings()
	base.clamp()
	if k := loosened(base, base); k != "" {
		t.Fatalf("unchanged settings loosened %s", k)
	}
	tighter := base
	tighter.AppMaxS, tighter.DenialCooldownS = 600, 900
	if k := loosened(base, tighter); k != "" {
		t.Fatalf("tightening reported as loosening %s", k)
	}
	for name, mut := range map[string]func(*Settings){
		"app_max_s":         func(s *Settings) { s.AppMaxS = 3600 },
		"denial_cooldown_s": func(s *Settings) { s.DenialCooldownS = 0 },
		"qr_login":          func(s *Settings) { s.QRLogin = true },
	} {
		before := base
		before.QRLogin = false
		after := before
		mut(&after)
		if k := loosened(before, after); k != name {
			t.Errorf("%s: loosened = %q", name, k)
		}
	}
	// Merging: the stored body keeps keys the request did not send.
	s, err := settingsFrom([]byte(`{"app_max_s": 600}`), []byte(`{"redeem_s": 120}`))
	if err != nil || s.AppMaxS != 600 || s.RedeemS != 120 {
		t.Fatalf("settingsFrom: %+v %v", s, err)
	}
}

func TestRuleNormalize(t *testing.T) {
	empty := ""
	ok := Rule{Name: "x", ScopeType: "device", ScopeID: 1, Kind: "app", Action: "auto_approve", Match: RuleMatch{SHA256: []string{strings.ToUpper(digestA)}, ArgumentsExact: &empty}}
	if err := ok.normalize(); err != nil {
		t.Fatal(err)
	}
	if ok.Match.SHA256[0] != digestA {
		t.Fatalf("digest not lower-cased")
	}
	cases := map[string]Rule{
		"publisher auto":  {Name: "x", ScopeType: "client", ScopeID: 1, Kind: "app", Action: "auto_approve", Match: RuleMatch{SignerSubject: []string{"CN=Contoso"}}},
		"no arguments":    {Name: "x", ScopeType: "client", ScopeID: 1, Kind: "app", Action: "auto_approve", Match: RuleMatch{SHA256: []string{digestA}}},
		"offline support": {Name: "x", ScopeType: "client", ScopeID: 1, Kind: "app", Action: "support_approval", Offline: true, Match: RuleMatch{SHA256: []string{digestA}}},
		"bad digest":      {Name: "x", ScopeType: "client", ScopeID: 1, Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{"abc"}}},
		"matches nothing": {Name: "x", ScopeType: "client", ScopeID: 1, Kind: "app", Action: "deny"},
		"bad sid":         {Name: "x", ScopeType: "client", ScopeID: 1, Kind: "app", Action: "deny", RequesterSIDs: []string{"pat"}, Match: RuleMatch{SHA256: []string{digestA}}},
	}
	for name, r := range cases {
		if err := r.normalize(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Offline needs a short maximum.
	off := Rule{Name: "x", ScopeType: "device", ScopeID: 1, Kind: "app", Action: "auto_approve", Offline: true, MaxSeconds: 3600,
		Match: RuleMatch{SHA256: []string{digestA}, ArgumentsExact: &empty}}
	if err := off.normalize(); err == nil {
		t.Errorf("offline rule with a 60-minute lease accepted")
	}
}

func TestNeedsSecondPerson(t *testing.T) {
	for scope, want := range map[string]bool{"global": true, "client": true, "folder": true, "device": false} {
		r := Rule{ScopeType: scope, Action: "auto_approve"}
		if r.needsSecondPerson() != want {
			t.Errorf("%s: %v", scope, !want)
		}
	}
	if (Rule{ScopeType: "global", Action: "support_approval"}).needsSecondPerson() {
		t.Errorf("support approval needs a second person")
	}
	other := int64(3)
	if !(Rule{ScopeType: "device", Action: "support_approval", OverridesRuleID: &other}).needsSecondPerson() {
		t.Errorf("an overriding rule does not need a second person")
	}
	// A narrower rule never drops a security review it names.
	review := Rule{ID: 9, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "app", Action: "security_review", Match: RuleMatch{SHA256: []string{digestA}}}
	allow := autoRule(1, "device", 42, digestA, "")
	allow.OverridesRuleID = &review.ID
	if res := evaluate(testDevice(), testBroker(), testConfig(allow, review), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "security_review" {
		t.Errorf("override dropped a security review: %+v", res)
	}
	// The content hash ignores formatting and follows the content.
	a, _ := json.Marshal(allow)
	if ruleContentHash(a) != ruleContentHash([]byte(" "+string(a))) {
		t.Errorf("content hash depends on formatting")
	}
	allow.MaxSeconds = 60
	b, _ := json.Marshal(allow)
	if ruleContentHash(a) == ruleContentHash(b) {
		t.Errorf("content hash ignores a change")
	}
}

func TestCombineGuardrails(t *testing.T) {
	f, tr := false, true
	// The global level may relax a default; a narrower level can only tighten.
	e := combineGuardrails(Guardrails{RequireScan: &f}, []Guardrails{{DenyUnsignedAuto: &f}})
	if e.RequireScan || !e.DenyUnsignedAuto {
		t.Fatalf("got %+v", e)
	}
	e = combineGuardrails(Guardrails{RequireScan: &f}, []Guardrails{{RequireScan: &tr}})
	if !e.RequireScan {
		t.Fatalf("narrower level could not tighten: %+v", e)
	}
	// offline_allow_vm needs an allow and no refusal.
	if combineGuardrails(Guardrails{OfflineAllowVM: &tr}, []Guardrails{{OfflineAllowVM: &f}}).OfflineAllowVM {
		t.Fatalf("a refusal was overridden")
	}
	if !combineGuardrails(Guardrails{}, []Guardrails{{OfflineAllowVM: &tr}}).OfflineAllowVM {
		t.Fatalf("an allow was ignored")
	}
}

func TestBundleCarriesOnlyExactAutomaticRules(t *testing.T) {
	args := ""
	exact := autoRule(1, "device", 42, digestA, "")
	exact.Offline, exact.MaxSeconds = true, 900
	support := Rule{ID: 2, Revision: 1, ScopeType: "device", ScopeID: 42, Kind: "app", Action: "support_approval", Match: RuleMatch{SHA256: []string{strings.Repeat("c", 64)}}}
	restricted := autoRule(3, "device", 42, digestB, "")
	restricted.RequesterSIDs = []string{userSID}
	publisher := Rule{ID: 4, Revision: 1, ScopeType: "device", ScopeID: 42, Kind: "app", Action: "auto_approve",
		Match: RuleMatch{SHA256: []string{digestB}, SignerSubject: []string{"CN=x"}, ArgumentsExact: &args}}
	rules := bundleRules(testDevice(), testBroker(), testConfig(exact, support, restricted))
	if len(rules) != 1 || rules[0].ID != "r-1" || !rules[0].Offline || rules[0].MaxS != 900 {
		t.Fatalf("auto rules: %+v", rules)
	}
	// A rule that also matches by publisher never travels.
	if pr := bundleRules(testDevice(), testBroker(), testConfig(publisher)); len(pr) != 0 {
		t.Fatalf("publisher rule in the bundle: %+v", pr)
	}
	// No offline rules on a VM unless the guardrail allows it.
	b := testBroker()
	b.Report.IsVM = true
	if r := bundleRules(testDevice(), b, testConfig(exact)); r[0].Offline {
		t.Fatalf("offline on a VM")
	}
	// The digest ignores the revision: same content, same digest.
	d1, _, _, _, _, _ := policyFor(testDevice(), testBroker(), testConfig(exact))
	d2, _, _, _, _, _ := policyFor(testDevice(), testBroker(), testConfig(exact))
	if d1 == "" || d1 != d2 {
		t.Fatalf("digest not stable")
	}
}

func TestEventChain(t *testing.T) {
	var rows []chainRow
	prev := genesisHash
	for i := int64(1); i <= 3; i++ {
		body, _ := json.Marshal(eventBody{DeviceID: 42, Seq: i, Kind: "x", ClientID: 7, RequestID: i, ActorType: "system"})
		h := chainHash(prev, body)
		rows = append(rows, chainRow{Seq: i, Body: string(body), PrevHash: prev, Hash: h, ClientID: 7, RequestID: i, Kind: "x"})
		prev = h
	}
	if !verifyChain(42, rows, 0, genesisHash, 3, prev) {
		t.Fatalf("intact chain failed")
	}
	// From a checkpoint: only the rows after it.
	if !verifyChain(42, rows[2:], 2, rows[1].Hash, 3, prev) {
		t.Fatalf("chain from a checkpoint failed")
	}
	if verifyChain(42, rows[:2], 0, genesisHash, 3, prev) {
		t.Fatalf("missing last row passed")
	}
	if verifyChain(42, append([]chainRow{rows[0]}, rows[2]), 0, genesisHash, 3, prev) {
		t.Fatalf("missing middle row passed")
	}
	tampered := append([]chainRow{}, rows...)
	tampered[1].Body = strings.Replace(tampered[1].Body, `"kind":"x"`, `"kind":"y"`, 1)
	if verifyChain(42, tampered, 0, genesisHash, 3, prev) {
		t.Fatalf("altered body passed")
	}
	// A column changed outside the hashed body is caught too.
	moved := append([]chainRow{}, rows...)
	moved[1].ClientID = 8
	if verifyChain(42, moved, 0, genesisHash, 3, prev) {
		t.Fatalf("altered client_id column passed")
	}
	relabeled := append([]chainRow{}, rows...)
	relabeled[2].Kind = "grant.issued"
	if verifyChain(42, relabeled, 0, genesisHash, 3, prev) {
		t.Fatalf("altered kind column passed")
	}
	if verifyChain(43, rows, 0, genesisHash, 3, prev) {
		t.Fatalf("another device's chain passed")
	}
	if !verifyChain(42, nil, 0, genesisHash, 0, genesisHash) {
		t.Fatalf("empty chain failed")
	}
}

func TestFingerprintAndClip(t *testing.T) {
	a := fingerprint(7, 42, userSID, "0x0000000000A1B2C3", "app", "managed_launch", digestA)
	if a != fingerprint(7, 42, userSID, "0x0000000000a1b2c3", "app", "managed_launch", digestA) {
		t.Fatalf("logon id case changes the fingerprint")
	}
	if a == fingerprint(7, 42, userSID, "0x0000000000a1b2c3", "app", "managed_launch", digestB) {
		t.Fatalf("manifest ignored")
	}
	if a == fingerprint(7, 42, userSID, "0x0000000000a1b2c3", "app", "native_uac", digestA) {
		t.Fatalf("route ignored (D24)")
	}
	if got := clip("a\x00b\u202ec\r\nd", 100); got != "abcd" {
		t.Fatalf("clip = %q", got)
	}
	if got := clip("ééé", 3); got != "é" {
		t.Fatalf("clip cut a character: %q", got)
	}
}

func TestMatchCode(t *testing.T) {
	for range 100 {
		c := newMatchCode()
		if len(c) != 6 || strings.Trim(c, "0123456789") != "" {
			t.Fatalf("match code %q", c)
		}
	}
	if matchCodeHash("a", "123456") == matchCodeHash("b", "123456") {
		t.Fatalf("hash not bound to the challenge")
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// The fields a grant echoes are validated, never rewritten.
// TestEvidenceAsSent: review C16. What the broker reports is stored as it sent it: `revoked` stays revoked (never
// rewritten to not_checked), and a null quarantine stays null (never a guessed false).
func TestEvidenceAsSent(t *testing.T) {
	var e Evidence
	if err := json.Unmarshal([]byte(`{"signature":{"state":"invalid","revocation":"revoked"},"posture":{"defender_active":true,"realtime":true,"quarantined":null}}`), &e); err != nil {
		t.Fatal(err)
	}
	e.sanitize()
	if derefS(e.Signature.Revocation) != "revoked" || e.Posture.Quarantined != nil {
		t.Fatalf("evidence rewritten: revocation %v, quarantined %v", derefS(e.Signature.Revocation), e.Posture.Quarantined)
	}
	out, _ := json.Marshal(e)
	if !strings.Contains(string(out), `"quarantined":null`) || !strings.Contains(string(out), `"revocation":"revoked"`) {
		t.Fatalf("stored evidence: %s", out)
	}
	for in, want := range map[string]string{"good": "good", "offline": "offline", "not_checked": "not_checked", "REVOKED": "not_checked", "weird": "not_checked"} {
		v := in
		e.Signature.Revocation = &v
		e.sanitize()
		if derefS(e.Signature.Revocation) != want {
			t.Errorf("revocation %q stored as %q, want %q", in, derefS(e.Signature.Revocation), want)
		}
	}
}

func TestEvidenceExactFields(t *testing.T) {
	e := cleanEvidence(digestA, `/S /D=C:\Program Files\X  `)
	e.WorkingDir = `C:\Users\pat\` + strings.Repeat("a", 600)
	if why := e.exactValid(false); why != "" {
		t.Fatalf("valid evidence refused: %s", why)
	}
	args, wd := e.Arguments.Exact, e.WorkingDir
	e.sanitize()
	if e.Arguments.Exact != args || e.WorkingDir != wd || e.SHA256 != digestA {
		t.Fatalf("sanitize changed a bound field")
	}
	for name, mut := range map[string]func(*Evidence){
		"upper digest": func(e *Evidence) { e.SHA256 = strings.ToUpper(digestA) },
		"long args":    func(e *Evidence) { e.Arguments.Exact = strings.Repeat("x", 8193) },
		"control wd":   func(e *Evidence) { e.WorkingDir = "C:/x\x00" },
		"bad utf-8":    func(e *Evidence) { e.Arguments.Exact = "\xff" },
	} {
		e := cleanEvidence(digestA, "")
		mut(e)
		if e.exactValid(false) == "" {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestNativeCommandLineLimit: review C15. A native request's arguments, in the prompt's observation and in its file
// evidence, take one limit: Windows' 32,767 UTF-16 units, which the contract names and the broker's parser takes. A
// managed request's arguments keep 8 KiB.
func TestNativeCommandLineLimit(t *testing.T) {
	obs := func(exact string) *wire.Observation {
		return &wire.Observation{Arguments: &wire.ArgumentsEvidence{Exact: exact}}
	}
	for exact, ok := range map[string]bool{
		strings.Repeat("x", 8193):                                   true,
		strings.Repeat("x", nativeCommandLineMax):                   true,
		strings.Repeat("x", nativeCommandLineMax+1):                 false,
		strings.Repeat("é", nativeCommandLineMax):                   true, // 2 bytes, 1 unit each
		strings.Repeat("中", nativeCommandLineMax):                   true, // 3 bytes, 1 unit each
		strings.Repeat("中", nativeCommandLineMax+1):                 false,
		strings.Repeat("\U0001F600", nativeCommandLineMax/2):        true, // 4 bytes, 2 units each
		strings.Repeat("\U0001F600", nativeCommandLineMax/2) + "x":  true,
		strings.Repeat("\U0001F600", nativeCommandLineMax/2) + "xy": false,
	} {
		e := cleanEvidence(digestA, exact)
		if got := observationValid(obs(exact)) == ""; got != ok {
			t.Errorf("observation of %d units: valid %v, want %v", utf16Len(exact), got, ok)
		}
		if got := e.exactValid(true) == ""; got != ok {
			t.Errorf("native evidence of %d units: valid %v, want %v", utf16Len(exact), got, ok)
		}
		if got := e.exactValid(false) == ""; got != (len(exact) <= 8192) {
			t.Errorf("managed evidence of %d bytes: valid %v", len(exact), got)
		}
	}
	e := cleanEvidence(digestA, "/S\x00")
	if e.exactValid(true) != "evidence.arguments.exact" {
		t.Fatalf("native evidence with a NUL accepted")
	}
}

// A request naming a catalog item must be exactly that item (security review finding 11).
func TestCatalogItemMustMatch(t *testing.T) {
	cfg := testConfig()
	cfg.Catalog = append(cfg.Catalog, catalogItem{ItemID: "c-9", Kind: "app", Title: "Tool", Allowed: map[string]any{"sha256": digestA, "arguments": "/quiet"}})
	ok := appReq(cleanEvidence(digestA, "/quiet"))
	ok.ItemID = "c-9"
	if res := evaluate(testDevice(), testBroker(), cfg, ok, time.Now()); res.Action == "deny" {
		t.Fatalf("matching app item denied: %+v", res)
	}
	for name, req := range map[string]evalRequest{
		"other digest":    func() evalRequest { r := appReq(cleanEvidence(digestB, "/quiet")); r.ItemID = "c-9"; return r }(),
		"other arguments": func() evalRequest { r := appReq(cleanEvidence(digestA, "/quiet /x")); r.ItemID = "c-9"; return r }(),
		"task for app":    {Kind: "task", ItemID: "c-9", RequesterSID: userSID},
		"app for task":    func() evalRequest { r := appReq(cleanEvidence(digestA, "")); r.ItemID = "c-3"; return r }(),
	} {
		if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "deny" {
			t.Errorf("%s: %+v", name, res)
		}
	}
	// Hidden arguments: never automatic (D-d).
	cfg.Rules = []Rule{autoRule(1, "device", 42, digestA, "/quiet")}
	e := cleanEvidence(digestA, "/quiet")
	e.Arguments.Redacted = 1
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(e), time.Now()); res.Action != "support_approval" || !contains(res.Flags, "arguments_redacted") {
		t.Fatalf("redacted arguments: %+v", res)
	}
}

func TestStillAllowedAndRates(t *testing.T) {
	d := testDevice()
	d.Isolated = true
	if err := stillAllowed(d, testBroker(), testConfig(), nil, time.Now()); err == nil {
		t.Fatal("isolated device allowed")
	}
	cfg := testConfig()
	cfg.Halted = true
	if err := stillAllowed(testDevice(), testBroker(), cfg, nil, time.Now()); err == nil {
		t.Fatal("halted device allowed")
	}
	if alertCategory("Journal") != "journal" || alertCategory("made-up-category") != "other" ||
		alertCategory("native_process_watch_stopped") != "native_process_watch_stopped" {
		t.Fatal("alert categories")
	}
	// C8: every category the contract 2 broker sends as error or critical has its own key.
	for _, c := range []string{"closure_mismatch", "closure_unverified", "journal_repaired", "pipe_squatted", "native_mismatch", "envelope_too_large"} {
		if alertCategory(c) != c || alertCategory(strings.ToUpper(c)) != c {
			t.Fatalf("alert category %s shares another key: %s", c, alertCategory(c))
		}
	}
	m := &module{rateLogged: map[int64]time.Time{}}
	allowed := 0
	for range 20 {
		if m.allowEnvelope(1, "techmode_request") {
			allowed++
		}
	}
	if allowed != int(envelopeRates["techmode_request"]) {
		t.Fatalf("%d techmode requests allowed in a burst", allowed)
	}
	if !m.allowEnvelope(2, "techmode_request") {
		t.Fatal("another device shares the bucket")
	}
}

// Bundles carry an automatic rule only where the server would decide the same way (functional review 2, 4; batch 4-8).
func TestBundleRuleFiltering(t *testing.T) {
	exact := autoRule(1, "device", 42, digestA, "")
	count := func(cfg *config) int { return len(bundleRules(testDevice(), testBroker(), cfg)) }
	if count(testConfig(exact)) != 1 {
		t.Fatal("plain exact rule left out")
	}
	deny := Rule{ID: 2, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestA}}}
	c := buildPolicyV2(testDevice(), testBroker(), testConfig(exact, deny))
	if len(c.AutoRules) != 0 {
		t.Fatal("automatic rule sent although a deny rule matches the same digest")
	}
	found := false
	for _, h := range c.HardDenies {
		found = found || (h.ID == "r-2" && slices.Contains(h.Match.SHA256, digestA))
	}
	if !found {
		t.Fatal("exact deny digest missing from hard_denies")
	}
	review := Rule{ID: 3, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "app", Action: "security_review", Match: RuleMatch{SignerSubject: []string{"CN=Contoso"}}}
	if count(testConfig(exact, review)) != 0 {
		t.Fatal("automatic rule sent although a publisher security review could match it")
	}
	other := autoRule(4, "client", 7, digestA, "")
	other.MaxSeconds = 120
	if count(testConfig(exact, other)) != 0 {
		t.Fatal("two automatic rules with different outcomes both sent")
	}
	unrelated := Rule{ID: 5, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestB}}}
	if count(testConfig(exact, unrelated)) != 1 {
		t.Fatal("a deny rule for another digest removed the automatic rule")
	}
	// VirusTotal review level: the digest never approves automatically on the device.
	cfg := testConfig(exact)
	cfg.VTFlagged = map[string]bool{digestA: true}
	if count(cfg) != 0 {
		t.Fatal("flagged digest sent in an automatic rule")
	}
	// Task rules travel only with item ids.
	taskByDigest := Rule{ID: 6, Revision: 1, ScopeType: "device", ScopeID: 42, Kind: "task", Action: "auto_approve",
		Match: RuleMatch{SHA256: []string{digestB}, ArgumentsExact: ptr("")}}
	if count(testConfig(taskByDigest)) != 0 {
		t.Fatal("task rule matching only by digest sent")
	}
}

func TestCatalogShapes(t *testing.T) {
	good := map[string]catalogInput{
		"app":     {Kind: "app", Title: "Tool", Allowed: map[string]any{"path": `C:\Program Files\Tool\tool.exe`, "sha256": digestA, "arguments": ""}},
		"service": {Kind: "task", Title: "Spooler", Adapter: ptr("service.restart"), Allowed: map[string]any{"services": []any{"Spooler"}}},
		"printer": {Kind: "task", Title: "Queue", Adapter: ptr("print.clear_queue"), Allowed: map[string]any{"printers": []any{"HP LaserJet"}}},
		"dhcp":    {Kind: "task", Title: "DHCP", Adapter: ptr("network.renew_dhcp"), Allowed: map[string]any{"adapters": []any{"Ethernet", "*"}}},
		"msi": {Kind: "task", Title: "Install", Adapter: ptr("software.install"), Allowed: map[string]any{"path": `C:\Packages\x.msi`,
			"sha256": digestA, "type": "msi", "properties": []any{"ALLUSERS=1"}, "timeout_s": float64(1800)}},
	}
	for name, in := range good {
		if err := in.validate(); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	bad := map[string]catalogInput{
		"app without path":  {Kind: "app", Title: "Tool", Allowed: map[string]any{"sha256": digestA, "arguments": ""}},
		"protected service": {Kind: "task", Title: "x", Adapter: ptr("service.restart"), Allowed: map[string]any{"services": []any{"WinDefend"}}},
		"no printers":       {Kind: "task", Title: "x", Adapter: ptr("print.clear_queue"), Allowed: map[string]any{}},
		"old install shape": {Kind: "task", Title: "x", Adapter: ptr("software.install"), Allowed: map[string]any{"sha256": digestA, "file_type": "msi", "arguments": "/qn"}},
		"relative package":  {Kind: "task", Title: "x", Adapter: ptr("software.install"), Allowed: map[string]any{"path": `Packages\x.msi`, "sha256": digestA, "type": "msi"}},
		"switches for msi":  {Kind: "task", Title: "x", Adapter: ptr("software.install"), Allowed: map[string]any{"path": `C:\P\x.msi`, "sha256": digestA, "type": "msi", "switches": []any{"/S"}}},
		"bad adapter name":  {Kind: "task", Title: "x", Adapter: ptr("network.renew_dhcp"), Allowed: map[string]any{"adapters": []any{"-x"}}},
		"params on flush":   {Kind: "task", Title: "x", Adapter: ptr("network.flush_dns"), Allowed: map[string]any{"x": 1}},
	}
	for name, in := range bad {
		if err := in.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	svc := &catalogItem{Kind: "task", Adapter: "service.restart", Allowed: map[string]any{"services": []any{"Spooler"}}}
	if validateParams(svc, map[string]any{"service": "Spooler"}) != nil || validateParams(svc, map[string]any{"service": "W32Time"}) == nil ||
		validateParams(svc, map[string]any{}) == nil {
		t.Error("service.restart params")
	}
	dhcp := &catalogItem{Kind: "task", Adapter: "network.renew_dhcp", Allowed: map[string]any{"adapters": []any{"Ethernet"}}}
	if validateParams(dhcp, map[string]any{}) == nil || validateParams(dhcp, map[string]any{"adapter": "Ethernet"}) != nil {
		t.Error("network.renew_dhcp params")
	}
	if validateParams(&catalogItem{Kind: "task", Adapter: "network.renew_dhcp", Allowed: map[string]any{}}, map[string]any{}) != nil {
		t.Error("all adapters refused where allowed")
	}
}

func TestLocalDecisionHelpers(t *testing.T) {
	cfg := testConfig(autoRule(7, "device", 42, digestA, ""))
	lreq := appReq(cleanEvidence(digestA, ""))
	if !localRuleCurrent(cfg, json.RawMessage(`"r-7"`), 1, lreq, time.Now()) || localRuleCurrent(cfg, json.RawMessage(`"r-7"`), 2, lreq, time.Now()) ||
		localRuleCurrent(cfg, json.RawMessage(`"techmode:x"`), 0, lreq, time.Now()) {
		t.Fatal("localRuleCurrent")
	}
	// The named rule must match this request, and no deny or security review may match it.
	if localRuleCurrent(cfg, json.RawMessage(`"r-7"`), 1, appReq(cleanEvidence(digestB, "")), time.Now()) {
		t.Fatal("a rule that does not match the request upheld it")
	}
	withDeny := testConfig(autoRule(7, "device", 42, digestA, ""),
		Rule{ID: 9, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "app", Action: "security_review", Match: RuleMatch{SHA256: []string{digestA}}})
	if localRuleCurrent(withDeny, json.RawMessage(`"r-7"`), 1, lreq, time.Now()) {
		t.Fatal("a matching security review did not take the local approval back")
	}
	past := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	if d := time.Since(localDecisionTime(past)); d < 119*time.Minute || d > 121*time.Minute {
		t.Fatalf("decision time %v ago", d)
	}
	if time.Until(localDecisionTime(time.Now().Add(time.Hour).Format(time.RFC3339))) > time.Second {
		t.Fatal("a future decision time was taken")
	}
	// Evidence that was fresh when the device decided is fresh, however late the report arrives.
	req := appReq(cleanEvidence(digestA, ""))
	req.CollectedAt = time.Now().Add(-2 * time.Hour)
	if res := evaluate(testDevice(), testBroker(), cfg, req, localDecisionTime(past)); res.Action != "auto_approve" {
		t.Fatalf("judged at the decision time: %+v", res)
	}
}

func TestSequenceGap(t *testing.T) {
	m := &module{}
	if m.gapExpired(1, 10) {
		t.Fatal("a new gap was skipped at once")
	}
	m.gaps[1] = gapNote{after: 10, since: time.Now().Add(-gapGrace - time.Second)}
	if !m.gapExpired(1, 10) {
		t.Fatal("an old gap was not skipped")
	}
	if m.gapExpired(1, 11) {
		t.Fatal("a gap after another seq inherited the old one's age")
	}
}

// An application item without a pinned digest runs only with a technician's confirmation (contract section 6).
func TestDigestlessAppItem(t *testing.T) {
	in := catalogInput{Kind: "app", Title: "Tool", Allowed: map[string]any{"path": `C:\Tools\tool.exe`, "arguments": ""}}
	if err := in.validate(); err != nil {
		t.Fatalf("digest-less app item refused: %v", err)
	}
	cfg := testConfig(Rule{ID: 8, Revision: 1, ScopeType: "device", ScopeID: 42, Kind: "techmode_launch", Action: "auto_approve",
		Match: RuleMatch{ItemIDs: []string{"c-9"}}})
	cfg.Catalog = append(cfg.Catalog, catalogItem{ItemID: "c-9", Kind: "app", Title: "Tool", Allowed: map[string]any{"path": `C:\Tools\tool.exe`, "arguments": ""}})
	ev9 := cleanEvidence(digestA, "")
	ev9.PathFinal = cfg.Catalog[len(cfg.Catalog)-1].Allowed["path"].(string)
	req := evalRequest{Kind: "techmode_launch", SHA256: digestA, Evidence: ev9, ItemID: "c-9", RequesterSID: userSID, CollectedAt: time.Now()}
	cfg.Rules[0].ItemHashes = map[string]string{"c-9": cfg.Catalog[len(cfg.Catalog)-1].contentHash()}
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "support_approval" {
		t.Fatalf("digest-less item approved automatically: %+v", res)
	}
	cfg.Rules[0].Kind = "task"
	if r := bundleRules(testDevice(), testBroker(), cfg); len(r) != 0 {
		t.Fatalf("rule covering a digest-less item sent in the bundle: %+v", r)
	}
}

// Security re-review, batch 5.
func TestRulesBoundToItemContent(t *testing.T) {
	item := catalogItem{ItemID: "c-3", Kind: "task", Title: "Restart the print spooler", Adapter: "print.restart_spooler", Allowed: map[string]any{}}
	rule := Rule{ID: 5, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "task", Action: "auto_approve", Match: RuleMatch{ItemIDs: []string{"c-3"}},
		ItemHashes: map[string]string{"c-3": item.contentHash()}}
	cfg := testConfig(rule)
	cfg.Catalog = []catalogItem{item}
	req := evalRequest{Kind: "task", ItemID: "c-3", RequesterSID: userSID}
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "auto_approve" {
		t.Fatalf("bound rule: %+v", res)
	}
	if len(bundleRules(testDevice(), testBroker(), cfg)) != 1 {
		t.Fatal("bound rule left out of the bundle")
	}
	// The item is edited into something else: the rule is out of force until reviewed again.
	cfg.Catalog[0] = catalogItem{ItemID: "c-3", Kind: "task", Title: "Restart the print spooler", Adapter: "software.install",
		Allowed: map[string]any{"path": `C:\P\mine.msi`, "sha256": digestB, "type": "msi"}}
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action == "auto_approve" {
		t.Fatalf("rule still approves an edited item: %+v", res)
	}
	if len(bundleRules(testDevice(), testBroker(), cfg)) != 0 {
		t.Fatal("rule for an edited item still in the bundle")
	}
	// A rule naming items with no recorded hashes is not in force at all.
	cfg.Catalog[0] = item
	cfg.Rules[0].ItemHashes = nil
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action == "auto_approve" {
		t.Fatal("unbound rule approved")
	}
	// An item's package digest is checked against the deny lists.
	cfg = testConfig()
	cfg.Catalog = []catalogItem{{ItemID: "c-4", Kind: "task", Adapter: "software.install", Allowed: map[string]any{"path": `C:\P\x.msi`, "sha256": digestB, "type": "msi"}}}
	cfg.HardDenies = []hardDeny{{ID: "bd-1", Category: "emergency_block", Match: denyMatch{SHA256: []string{digestB}}}}
	if res := evaluate(testDevice(), testBroker(), cfg, evalRequest{Kind: "task", ItemID: "c-4", RequesterSID: userSID}, time.Now()); res.Action != "deny" {
		t.Fatalf("blocked package installed: %+v", res)
	}
	// The review hash covers the items.
	body, _ := json.Marshal(rule)
	if ruleReviewHash(body, map[string]string{"c-3": "a"}) == ruleReviewHash(body, map[string]string{"c-3": "b"}) {
		t.Fatal("review hash ignores item content")
	}
}

func TestDisplayedArgumentsHidden(t *testing.T) {
	e := cleanEvidence(digestA, "/S")
	e.Arguments.Display = "/S"
	e.sanitize()
	if e.Arguments.Truncated {
		t.Fatal("matching display marked truncated")
	}
	e = cleanEvidence(digestA, "/S /secret")
	e.Arguments.Display = "/S"
	e.sanitize()
	if !e.Arguments.Truncated {
		t.Fatal("a display that differs from the exact string without redaction was not marked")
	}
	long := strings.Repeat("a", 5000)
	e = cleanEvidence(digestA, long)
	e.Arguments.Display = long
	e.sanitize()
	if !e.Arguments.Truncated || len(e.Arguments.Display) != maxDisplayArgs {
		t.Fatal("a display shortened by the server was not marked truncated")
	}
	e = cleanEvidence(digestA, strings.Repeat("b", 3000))
	e.Arguments.Display = e.Arguments.Exact
	e.sanitize()
	if e.Arguments.Truncated || len(e.Arguments.Display) != 3000 {
		t.Fatal("a display within the broker's limit was shortened")
	}
}

func TestGuardrailLoosening(t *testing.T) {
	f, tr := false, true
	if guardrailsLoosened(true, Guardrails{}, Guardrails{RequireScan: &f}) != "require_scan" {
		t.Fatal("turning off a default restriction globally")
	}
	if guardrailsLoosened(true, Guardrails{}, Guardrails{DenyOnScanUnavailable: &tr}) != "" {
		t.Fatal("tightening reported as loosening")
	}
	if guardrailsLoosened(false, Guardrails{RequireStrictDescendants: &tr}, Guardrails{}) != "require_strict_descendants" {
		t.Fatal("removing a client restriction")
	}
	if guardrailsLoosened(false, Guardrails{}, Guardrails{OfflineAllowVM: &tr}) != "offline_allow_vm" {
		t.Fatal("allowing offline grants on virtual machines")
	}
}

func TestPathsAlertsBuckets(t *testing.T) {
	if !samePath(`\\?\C:\Tools\Tool.exe`, `C:\tools\tool.exe`) || samePath(`C:\Tools\other.exe`, `C:\Tools\tool.exe`) || samePath("", "") {
		t.Fatal("samePath")
	}
	if !endpointAlert("jit:event:other") || !endpointAlert("jit:lease:x") || !endpointAlert(staleAlertKey("x")) || endpointAlert("jit:key_changed") ||
		endpointAlert("jit:reputation:x") || endpointAlert(staleLocalCapAlertKey) {
		t.Fatal("endpointAlert")
	}
	// Review V2: the security pool is the three security prefixes and every critical endpoint alert; server-raised
	// alerts are in neither pool.
	for key, sev := range map[string]string{"jit:native-mismatch:l": "critical", "jit:native-ungranted:l": "critical",
		"jit:lease-unaccounted:l": "major", "jit:lease:l": "critical", staleAlertKey("l"): "major"} {
		if !securityAlert(key, sev) {
			t.Errorf("securityAlert(%s, %s) is false", key, sev)
		}
	}
	for key, sev := range map[string]string{"jit:disposal:l": "minor", "jit:lease:l": "major", "jit:event:x": "moderate", "jit:key_changed": "critical"} {
		if securityAlert(key, sev) {
			t.Errorf("securityAlert(%s, %s) is true", key, sev)
		}
	}
	m := &module{rateLogged: map[int64]time.Time{}}
	for i := range 100 {
		m.allowEnvelope(1, fmt.Sprintf("made-up-%d", i))
	}
	if len(m.buckets) != 1 {
		t.Fatalf("unknown kinds made %d buckets", len(m.buckets))
	}
}

func TestCategoriesAndSetDNS(t *testing.T) {
	for _, c := range []struct{ kind, adapter, want string }{
		{"app", "", "applications"}, {"task", "software.install", "software"}, {"task", "network.set_dns", "settings"},
		{"task", "service.restart", "tasks"}, {"task", "network.renew_dhcp", "tasks"}, {"task", "diagnostics.collect", "diagnostics"},
	} {
		if got := itemCategory(c.kind, c.adapter); got != c.want {
			t.Errorf("%s/%s: %s", c.kind, c.adapter, got)
		}
	}
	allowed := map[string]any{"adapters": []any{"Ethernet"}, "server_sets": []any{
		map[string]any{"name": "Office DNS", "servers": []any{"10.0.0.10", "2001:db8::53"}},
		map[string]any{"name": "Automatic (DHCP)", "servers": []any{}}}}
	in := catalogInput{Kind: "task", Title: "DNS", Adapter: ptr("network.set_dns"), Allowed: allowed}
	if err := in.validate(); err != nil {
		t.Fatalf("set_dns refused: %v", err)
	}
	for name, al := range map[string]map[string]any{
		"no sets":        {"adapters": []any{"Ethernet"}, "server_sets": []any{}},
		"duplicate":      {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{}}, map[string]any{"name": "A", "servers": []any{}}}},
		"five servers":   {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5"}}}},
		"host name":      {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{"dns.example.com"}}}},
		"no adapters":    {"server_sets": []any{map[string]any{"name": "A", "servers": []any{}}}},
		"bad adapter":    {"adapters": []any{"-x"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{}}}},
		"unknown field":  {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{}, "x": 1}}},
		"no server_sets": {"adapters": []any{"Ethernet"}},
		"spaced name":    {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": " A", "servers": []any{}}}},
		"repeat server":  {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{"10.0.0.1", "10.0.0.1"}}}},
		"unspecified":    {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{"0.0.0.0"}}}},
		"unspecified v6": {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{"::"}}}},
		"broadcast":      {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{"255.255.255.255"}}}},
		"multicast":      {"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{"224.0.0.251"}}}},
	} {
		in := catalogInput{Kind: "task", Title: "DNS", Adapter: ptr("network.set_dns"), Allowed: al}
		if in.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	item := &catalogItem{Kind: "task", Adapter: "network.set_dns", Allowed: allowed}
	if validateParams(item, map[string]any{"adapter": "Ethernet", "server_set": "Office DNS"}) != nil {
		t.Error("valid set_dns params refused")
	}
	if validateParams(item, map[string]any{"adapter": "Wi-Fi", "server_set": "Office DNS"}) == nil ||
		validateParams(item, map[string]any{"adapter": "Ethernet", "server_set": "Other"}) == nil ||
		validateParams(item, map[string]any{"adapter": "Ethernet"}) == nil {
		t.Error("invalid set_dns params accepted")
	}
}

func TestItemsChanged(t *testing.T) {
	current := map[string]string{"c-1": "aa", "c-2": "bb"}
	cases := []struct {
		name string
		rule Rule
		want bool
	}{
		{"no items", Rule{}, false},
		{"no hashes recorded", Rule{Action: "auto_approve", Match: RuleMatch{ItemIDs: []string{"c-1"}}}, true},
		{"same content", Rule{Action: "auto_approve", Match: RuleMatch{ItemIDs: []string{"c-1", "c-2"}}, ItemHashes: map[string]string{"c-1": "aa", "c-2": "bb"}}, false},
		{"edited item", Rule{Action: "user_confirm", Match: RuleMatch{ItemIDs: []string{"c-1", "c-2"}}, ItemHashes: map[string]string{"c-1": "aa", "c-2": "zz"}}, true},
		{"deleted item", Rule{Action: "auto_approve", Match: RuleMatch{ItemIDs: []string{"c-3"}}, ItemHashes: map[string]string{"c-3": "cc"}}, false},
		{"restrictive rule, edited item", Rule{Action: "deny", Match: RuleMatch{ItemIDs: []string{"c-1"}}, ItemHashes: map[string]string{"c-1": "zz"}}, false},
		{"restrictive rule, no hashes", Rule{Action: "security_review", Match: RuleMatch{ItemIDs: []string{"c-1"}}}, false},
	}
	for _, c := range cases {
		if got := itemsChanged(c.rule, current); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// QR sign-in is allowed by default wherever the RMM policy installs the sign-in tile.
func TestQRLoginDefaultOn(t *testing.T) {
	if !defaultSettings().QRLogin {
		t.Fatal("qr_login defaults to off")
	}
}

// Security review 3, M1: only granting rules are bound to item content; restrictive rules keep matching by item ID.
func TestRestrictiveRulesIgnoreItemBinding(t *testing.T) {
	item := catalogItem{ItemID: "c-7", Kind: "task", Title: "Restart the print spooler", Adapter: "print.restart_spooler", Allowed: map[string]any{}}
	auto := Rule{ID: 1, Revision: 1, ScopeType: "device", ScopeID: 42, Kind: "task", Action: "auto_approve",
		Match: RuleMatch{ItemIDs: []string{"c-7"}}, ItemHashes: map[string]string{"c-7": item.contentHash()}}
	review := Rule{ID: 2, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "task", Action: "security_review",
		Match: RuleMatch{ItemIDs: []string{"c-7"}}, ItemHashes: map[string]string{"c-7": item.contentHash()}}
	cfg := testConfig(auto, review)
	edited := item
	edited.Adapter, edited.Allowed = "software.install", map[string]any{"path": `C:\P\x.msi`, "sha256": digestB, "type": "msi"}
	cfg.Catalog = []catalogItem{edited}
	// The item was edited, and the automatic rule republished against the new content.
	cfg.Rules[0].ItemHashes = map[string]string{"c-7": edited.contentHash()}
	req := evalRequest{Kind: "task", ItemID: "c-7", RequesterSID: userSID}
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action == "auto_approve" {
		t.Fatalf("the security review rule went out of force when its item changed: %+v", res)
	}
	// A deny rule with no recorded hashes still denies.
	deny := Rule{ID: 3, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "task", Action: "deny", Match: RuleMatch{ItemIDs: []string{"c-7"}}}
	cfg = testConfig(deny)
	cfg.Catalog = []catalogItem{edited}
	if res := evaluate(testDevice(), testBroker(), cfg, req, time.Now()); res.Action != "deny" {
		t.Fatalf("an unbound deny rule stopped denying: %+v", res)
	}
	if !ruleInForce(deny, cfg.Catalog) || ruleInForce(Rule{Action: "auto_approve", Match: RuleMatch{ItemIDs: []string{"c-7"}}}, cfg.Catalog) {
		t.Fatal("ruleInForce")
	}
}

// Security review 3, L3: the content hash covers the client and the Technician Mode flag, and is versioned.
func TestItemHashVersion2(t *testing.T) {
	one, two := int64(1), int64(2)
	base := catalogItem{ItemID: "c-1", Kind: "task", Adapter: "print.restart_spooler", Allowed: map[string]any{}, ClientID: &one}
	h := base.contentHash()
	if !strings.HasPrefix(h, itemHashVersion) || h == itemContentHashV1(base.Kind, base.Adapter, base.Allowed) {
		t.Fatalf("hash %q", h)
	}
	other := base
	other.ClientID = &two
	tm := base
	tm.TechmodeOnly = true
	global := base
	global.ClientID = nil
	for name, c := range map[string]catalogItem{"client": other, "techmode_only": tm, "global": global} {
		if c.contentHash() == h {
			t.Errorf("%s does not change the hash", name)
		}
	}
}

// Security review 3, L5: network.set_dns and renew_dhcp params as the broker checks them.
func TestSetDNSParamsLikeBroker(t *testing.T) {
	item := &catalogItem{Kind: "task", Adapter: "network.set_dns", Allowed: map[string]any{"adapters": []any{"*", "Ethernet"},
		"server_sets": []any{map[string]any{"name": "Office DNS", "servers": []any{"10.0.0.1"}}}}}
	good := []map[string]any{
		{"adapter": "Ethernet", "server_set": "Office DNS"},
		{"adapter": "ethernet", "server_set": "office dns"}, // names compare ignoring case
		{"adapter": "Wi-Fi 2", "server_set": "Office DNS"},  // "*" listed: any valid adapter name
	}
	for _, p := range good {
		if err := validateParams(item, p); err != nil {
			t.Errorf("%v refused: %v", p, err)
		}
	}
	bad := []map[string]any{
		{"adapter": "*", "server_set": "Office DNS"},
		{"adapter": "Ethernet", "server_set": "Home"},
		{"adapter": "Ethernet"},
		{"adapter": `bad\name`, "server_set": "Office DNS"},
	}
	for _, p := range bad {
		if err := validateParams(item, p); err == nil {
			t.Errorf("%v accepted", p)
		}
	}
	listed := &catalogItem{Kind: "task", Adapter: "network.set_dns", Allowed: map[string]any{"adapters": []any{"Ethernet"},
		"server_sets": []any{map[string]any{"name": "A", "servers": []any{}}}}}
	if validateParams(listed, map[string]any{"adapter": "Wi-Fi", "server_set": "A"}) == nil {
		t.Error(`an unlisted adapter accepted without "*"`)
	}
	dhcp := &catalogItem{Kind: "task", Adapter: "network.renew_dhcp", Allowed: map[string]any{"adapters": []any{"*"}}}
	if err := validateParams(dhcp, map[string]any{"adapter": "Ethernet 3"}); err != nil {
		t.Errorf(`renew_dhcp with "*" refused a real adapter: %v`, err)
	}
	// Set names that differ only in case are duplicates.
	dup := map[string]any{"adapters": []any{"Ethernet"}, "server_sets": []any{map[string]any{"name": "A", "servers": []any{}},
		map[string]any{"name": "a", "servers": []any{}}}}
	if adapters["network.set_dns"](dup) == nil {
		t.Error("set names differing only in case accepted")
	}
}

// Security review 3: removing a narrower level's explicit offline_allow_vm false loosens.
func TestGuardrailsOfflineVMRemoval(t *testing.T) {
	f := false
	if guardrailsLoosened(false, Guardrails{OfflineAllowVM: &f}, Guardrails{}) != "offline_allow_vm" {
		t.Fatal("removing an explicit offline_allow_vm false is not loosening")
	}
}

// Security review 3, L4: a device cannot claim a request came from the portal.
func TestDeviceCannotClaimPortalSource(t *testing.T) {
	if s := requestSource("portal", "task"); s == "portal" {
		t.Fatal("a device envelope set source portal")
	}
}

func TestSameContentCatchesCopies(t *testing.T) {
	sum := strings.Repeat("b", 64)
	base := catalogItem{Kind: "app", Allowed: map[string]any{"path": `C:\Tools\bad.exe`, "sha256": sum, "arguments": ""}}
	same := []catalogItem{
		{Kind: "app", Allowed: map[string]any{"path": `C:\Tools\bad.exe`, "sha256": sum, "arguments": ""}},
		{Kind: "app", Allowed: map[string]any{"path": `D:\elsewhere.exe`, "sha256": strings.ToUpper(sum), "arguments": "/q"}},
		{Kind: "app", Allowed: map[string]any{"path": `c:\tools\BAD.exe`, "arguments": "/x"}},
	}
	for _, c := range same {
		if !sameContent(c, base) {
			t.Errorf("copy not caught: %v", c.Allowed)
		}
	}
	other := []catalogItem{
		{Kind: "app", Allowed: map[string]any{"path": `C:\Tools\good.exe`, "sha256": strings.Repeat("c", 64), "arguments": ""}},
		{Kind: "task", Adapter: "network.flush_dns", Allowed: map[string]any{}},
	}
	for _, c := range other {
		if sameContent(c, base) {
			t.Errorf("different content matched: %v", c.Allowed)
		}
	}
	task := catalogItem{Kind: "task", Adapter: "service.restart", Allowed: map[string]any{"services": []any{"Spooler"}}}
	if !sameContent(catalogItem{Kind: "task", Adapter: "service.restart", Allowed: map[string]any{"services": []any{"Spooler"}}}, task) ||
		sameContent(catalogItem{Kind: "task", Adapter: "service.restart", Allowed: map[string]any{"services": []any{"W32Time"}}}, task) {
		t.Fatalf("task content comparison")
	}
}

func TestItemVisibleToReviewer(t *testing.T) {
	one, two := int64(1), int64(2)
	u := &auth.User{Perms: map[string]bool{}, ClientIDs: []int64{1}}
	cases := []struct {
		rule, item *int64
		want       bool
	}{
		{nil, nil, true}, {&one, nil, true}, {&one, &one, true}, {&one, &two, false}, {nil, &one, true}, {nil, &two, false},
	}
	for _, c := range cases {
		if got := itemVisible(u, c.rule, c.item); got != c.want {
			t.Errorf("rule %v item %v: %v", c.rule, c.item, got)
		}
	}
}

// TestInstallPropertiesLikeBroker: review C11. software.install properties and switches are checked at save as the
// broker checks them, so the device never leaves a signed item out of its catalog.
func TestInstallPropertiesLikeBroker(t *testing.T) {
	item := func(kind string, key string, list ...any) *catalogInput {
		al := map[string]any{"path": `C:\Packages\x.` + kind, "sha256": digestA, "type": kind}
		al[key] = list
		return &catalogInput{Kind: "task", Title: "Install", Adapter: ptr("software.install"), Allowed: al}
	}
	for _, p := range []string{"ALLUSERS=1", `INSTALLDIR="C:\Program Files\Contoso"`, "A.B_9=", `X=""`, `SERVER=app.example.com`, `DIR=C:\Tools\`} {
		if err := item("msi", "properties", p).validate(); err != nil {
			t.Errorf("property %q refused: %v", p, err)
		}
	}
	for _, p := range []string{
		`INSTALLDIR=C:\Program Files\Contoso`,                                                       // a space outside quotes: two tokens
		"allusers=1", "ALLusers=1", "1ABC=x", "_X=1", "ALL-USERS=1", strings.Repeat("A", 65) + "=1", // not public property names
		"TRANSFORMS=x.mst", "PATCH=x.msp", "REINSTALLMODE=vomus", "MSILOGGINGMODE=v", // denied
		"/qn", "ALLUSERS", // switches and names without a value
		`X="a"b"`, `X=a"b`, `X="`, `X=\\server\share`, `X="\\server\share"`, // quotes, network paths
		`X="C:\Program Files\"`, // ends in a backslash while it holds a space
		"X=a\x01b", "",          // control character, empty
		"A=1 B=2", // two properties in one entry
	} {
		if err := item("msi", "properties", p).validate(); err == nil {
			t.Errorf("property %q accepted", p)
		}
	}
	if err := item("msi", "properties", "ALLUSERS=1", "ALLUSERS=2").validate(); err == nil {
		t.Errorf("a property listed twice accepted")
	}
	for _, s := range []string{"/S", "/VERYSILENT", "--quiet", `/D=C:\Tools`} {
		if err := item("exe", "switches", s).validate(); err != nil {
			t.Errorf("switch %q refused: %v", s, err)
		}
	}
	for _, s := range []string{"", "/S /D", "/S\u00a0", "/S\u202e", "/S\x7f", "/S%x%", "a^b", "a&b", "a|b", "<a", "a>", `"/S"`, strings.Repeat("x", 257)} {
		if err := item("exe", "switches", s).validate(); err == nil {
			t.Errorf("switch %q accepted", s)
		}
	}
}
