package jit

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"kajigger/internal/jit/wire"
)

// Contract 2 policy and capabilities (docs/jit-admin.md D26 to D30), without a database.

const samplesDir = "../../../docs/jit-samples"

func readSample(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(samplesDir + "/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// v2Broker is testBroker with the capability report of the register sample, the native route set to state.
func v2Broker(t *testing.T, native wire.RouteState) *broker {
	t.Helper()
	var reg struct {
		Capabilities json.RawMessage `json:"capabilities"`
	}
	if err := json.Unmarshal(readSample(t, "up-register.json"), &reg); err != nil {
		t.Fatal(err)
	}
	var caps wire.Capabilities
	if err := json.Unmarshal(reg.Capabilities, &caps); err != nil {
		t.Fatal(err)
	}
	caps.Routes.NativeUAC.State = native
	off := wire.AutoRulesOff
	caps.Routes.NativeUAC.AutoRules = &off
	if native != wire.RouteCertified {
		caps.Routes.NativeUAC.Reason = strp("os_build")
	}
	raw, _ := json.Marshal(caps)
	b := testBroker()
	b.OS = brokerOS{Build: "10.0.26200.7840", ProductType: "workstation", Arch: "x86_64"}
	b.setCapabilities(raw)
	return b
}

// nativeEvalReq is a native prompt request without file evidence: class and kind as given, the class reason
// path_not_shown, and a verified publisher.
func nativeEvalReq(class wire.EvidenceClass, kind wire.PromptKind, args *string) evalRequest {
	req := evalRequest{Kind: "app", Route: wire.RouteNativeUAC, RequesterSID: userSID, CollectedAt: time.Now()}
	verified := true
	// A location was read (the prompt's details): without one the server reads the prompt as unidentified
	// (nativeDetailsChecked), which the tests of that clear it to check.
	obs := wire.Observation{Kind: kind, ProgramName: strp("Contoso Setup"), Publisher: strp("Contoso Ltd"), PublisherVerified: &verified,
		Path: strp(nativePath), DetailsOpened: true}
	if args != nil {
		obs.Arguments = &wire.ArgumentsEvidence{Exact: *args, Display: *args, ExactLength: len(*args)}
	}
	reason := wire.ClassPathNotShown
	req.Native = &wire.NativeRequest{EvidenceClass: class, ClassReason: &reason, Observation: obs, RequesterBasis: "session_user",
		Initiator: "unknown", SentByUser: true}
	return req
}

// nativeFileReq is a native prompt whose file the broker opened and found passing every check of section 11.3:
// displayed, the class reason location_from_requester, a verified publisher, and the file's evidence for sum (in a
// protected place unless protected is false).
func nativeFileReq(kind wire.PromptKind, sum string, args *string, protected bool) evalRequest {
	req := nativeEvalReq(wire.EvidenceDisplayed, kind, args)
	e := cleanEvidence(sum, "")
	e.PathFinal = `\\?\` + nativePath
	no, good := false, "good"
	e.Location.Protected, e.Location.OwnerAllowance = protected, &no
	e.Signature.Revocation = &good
	req.Evidence, req.SHA256 = e, sum
	req.Native.Observation.Path = strp(nativePath)
	reason := wire.ClassLocationFromRequester
	req.Native.ClassReason = &reason
	return req
}

// nativeRule is an automatic rule over routes; one that covers native_uac binds the evidence's path (H24).
func nativeRule(id int64, sum, args string, routes ...wire.Route) Rule {
	r := autoRule(id, "device", 42, sum, args)
	r.Routes = routes
	if slices.Contains(routes, wire.RouteNativeUAC) {
		r.Match.Path = strp(nativePath)
	}
	return r
}

const nativePath = `C:\Program Files\Contoso\setup.exe`

// withAutoRules sets the native route's auto_rules capability on b.
func withAutoRules(b *broker, on bool) *broker {
	v := wire.AutoRulesOff
	if on {
		v = wire.AutoRulesOn
	}
	b.Report.Routes.NativeUAC.AutoRules = &v
	return b
}

// nativeDowngraded reports whether a rule that would have approved a native prompt was sent to a technician with the
// reason native_auto_rules_off.
func nativeDowngraded(res EvalResult) bool {
	return res.Action == "support_approval" && contains(res.Flags, nativeAutoRulesOff) && slices.ContainsFunc(res.Trace, func(s TraceStep) bool {
		return s.Step == "rule" && s.Result == "downgraded" && s.Detail == nativeAutoRulesOff
	})
}

// traced reports whether a trace step's detail contains s.
func traced(res EvalResult, s string) bool {
	return slices.ContainsFunc(res.Trace, func(st TraceStep) bool { return strings.Contains(st.Detail, s) })
}

var allActions = []string{"deny", "security_review", "support_approval", "user_confirm", "auto_approve"}

func ruleWithAction(id int64, action string, maxS int, child string, scan bool) Rule {
	r := autoRule(id, "device", 42, digestA, "")
	r.Action, r.MaxSeconds, r.ChildPolicy, r.RequireScan = action, maxS, child, scan
	return r
}

// D29: every pair of actions resolves to the higher-precedence one, with intersected limits, in either order.
func TestRuleActionPairs(t *testing.T) {
	for _, a := range allActions {
		for _, b := range allActions {
			r1 := ruleWithAction(1, a, 900, "manifest", false)
			r2 := ruleWithAction(2, b, 600, "each_needs_rule", true)
			want := a
			if actionRank[b] < actionRank[a] {
				want = b
			}
			var results []string
			for _, rules := range [][]Rule{{r1, r2}, {r2, r1}} {
				res := evaluate(testDevice(), testBroker(), testConfig(rules...), appReq(cleanEvidence(digestA, "")), time.Unix(1765040000, 0))
				if res.Action != want {
					t.Fatalf("%s + %s: action %s, want %s", a, b, res.Action, want)
				}
				if want != "deny" {
					if res.MaxSeconds != 600 || res.ChildPolicy != "each_needs_rule" {
						t.Fatalf("%s + %s: limits not intersected: %ds, %s", a, b, res.MaxSeconds, res.ChildPolicy)
					}
					if !slices.Equal(res.Rules, []string{"r-1@1", "r-2@1"}) {
						t.Fatalf("%s + %s: rules %v", a, b, res.Rules)
					}
				}
				// The deciding rule is the lowest ID with the winning action.
				wantID := int64(1)
				if a != want {
					wantID = 2
				}
				if res.RuleID != wantID {
					t.Fatalf("%s + %s: deciding rule %d, want %d", a, b, res.RuleID, wantID)
				}
				j, _ := json.Marshal(res)
				results = append(results, string(j))
			}
			if results[0] != results[1] {
				t.Fatalf("%s + %s: order changed the result:\n%s\n%s", a, b, results[0], results[1])
			}
		}
	}
}

// Limits intersect across every rule that applies, not only those with the winning action.
func TestLimitsIntersect(t *testing.T) {
	review := ruleWithAction(1, "security_review", 300, "manifest", false)
	auto := ruleWithAction(2, "auto_approve", 1200, "none", true)
	res := evaluate(testDevice(), testBroker(), testConfig(review, auto), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.Action != "security_review" || res.MaxSeconds != 300 || res.ChildPolicy != "none" {
		t.Fatalf("%+v", res)
	}
	// A rule requiring a clean scan blocks automatic approval for all of them.
	a1, a2 := ruleWithAction(1, "auto_approve", 0, "none", false), ruleWithAction(2, "auto_approve", 0, "none", true)
	e := cleanEvidence(digestA, "")
	e.Scan.Result = "timeout"
	cfg := testConfig(a1, a2)
	cfg.Guard.RequireScan = false
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(e), time.Now()); res.Action != "support_approval" || !contains(res.Flags, "auto_blocked") {
		t.Fatalf("scan required by one rule: %+v", res)
	}
	// An unknown child policy reads as the narrowest.
	odd := ruleWithAction(3, "support_approval", 0, "something", false)
	if res := evaluate(testDevice(), testBroker(), testConfig(a1, odd), appReq(cleanEvidence(digestA, "")), time.Now()); res.ChildPolicy != "none" {
		t.Fatalf("unknown child policy: %+v", res)
	}
}

// Item 50: the result and the trace do not depend on the order of rules or of the groups they come from.
func TestEvaluationOrderIndependent(t *testing.T) {
	strict := ruleWithAction(6, "support_approval", 700, "none", false)
	strict.ScopeType, strict.ScopeID = "folder", 71
	narrow := ruleWithAction(5, "auto_approve", 400, "none", false)
	narrow.ScopeType, narrow.ScopeID = "folder", 70
	over := ruleWithAction(7, "user_confirm", 0, "none", false)
	over.OverridesRuleID = &narrow.ID
	over.ScopeType = "device"
	other := autoRule(8, "client", 7, digestB, "")
	otherDeny := Rule{ID: 9, Revision: 1, Name: "no", ScopeType: "global", Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestB}}}
	review := ruleWithAction(10, "security_review", 1200, "manifest", false)
	review.ScopeType, review.ScopeID = "folder", 71
	elsewhere := ruleWithAction(11, "deny", 0, "none", false)
	elsewhere.ScopeType, elsewhere.ScopeID = "folder", 99 // not in the device's path: filtered out by scope
	rules := []Rule{otherDeny, review, elsewhere, ruleWithAction(1, "auto_approve", 0, "manifest", false), ruleWithAction(2, "user_confirm", 1500, "each_needs_rule", true),
		ruleWithAction(3, "auto_approve", 900, "none", false), narrow, strict, over, other}
	rng := rand.New(rand.NewSource(1))
	var first string
	for i := 0; i < 200; i++ {
		shuffled := slices.Clone(rules)
		rng.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
		d := testDevice()
		rng.Shuffle(len(d.FolderPath), func(a, b int) { d.FolderPath[a], d.FolderPath[b] = d.FolderPath[b], d.FolderPath[a] })
		res := evaluate(d, testBroker(), testConfig(filterScope(d, shuffled)...), appReq(cleanEvidence(digestA, "")), time.Unix(1765040000, 0))
		j, _ := json.Marshal(struct {
			R EvalResult
			T []TraceStep
		}{res, res.Trace})
		if i == 0 {
			first = string(j)
			// r-5 is overridden by r-7; the security review of r-10 wins; r-9 is for another file and r-11 for another
			// folder; the shortest time left is r-6's 700 s and the narrowest child policy is none.
			if res.Action != "security_review" || res.RuleID != 10 || res.MaxSeconds != 700 || res.ChildPolicy != "none" ||
				!slices.Equal(res.Rules, []string{"r-1@1", "r-2@1", "r-3@1", "r-6@1", "r-7@1", "r-10@1"}) {
				t.Fatalf("unexpected combined result: %+v", res)
			}
		} else if string(j) != first {
			t.Fatalf("ordering %d changed the result:\n%s\n%s", i, first, j)
		}
	}
}

// A rule matching only by signer never approves automatically, even when stored that way.
func TestSignerRuleNeverAutomatic(t *testing.T) {
	r := Rule{ID: 1, Revision: 1, Name: "signer", ScopeType: "device", ScopeID: 42, Kind: "app", Action: "auto_approve",
		Match: RuleMatch{SignerSubject: []string{"CN=Contoso Ltd"}}}
	res := evaluate(testDevice(), testBroker(), testConfig(r), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.Action != "support_approval" {
		t.Fatalf("signer-only automatic rule: %+v", res)
	}
	if err := r.normalize(); err == nil {
		t.Fatal("normalize accepted a signer-only automatic rule")
	}
}

// N6: an automatic approval whose class rests on the publisher needs the signature's revocation good. With offline,
// not_checked, or none, a technician decides: auto_blocked and revocation_unconfirmed, and a rule step that says why.
// Revocation does not change the class.
func TestNativeRevocation(t *testing.T) {
	b := withAutoRules(v2Broker(t, wire.RouteCertified), true)
	args := "/S"
	rule := nativeRule(1, digestA, args, wire.RouteNativeUAC)
	req := func(rev *string) evalRequest {
		r := nativeFileReq(wire.PromptProgram, digestA, &args, true)
		r.Evidence.Signature.Revocation = rev
		return r
	}
	if res := evaluate(testDevice(), b, testConfig(rule), req(strp("good")), time.Now()); !nativeDowngraded(res) ||
		contains(res.Flags, "revocation_unconfirmed") {
		t.Fatalf("trusted, revocation good: %+v", res)
	}
	for name, rev := range map[string]*string{"offline": strp("offline"), "not_checked": strp("not_checked"), "null": nil,
		"unknown value": strp("revoked?")} {
		r := req(rev)
		r.Evidence.sanitize()
		res := evaluate(testDevice(), b, testConfig(rule), r, time.Now())
		if !nativeDowngraded(res) || !contains(res.Flags, "auto_blocked") || !contains(res.Flags, "revocation_unconfirmed") ||
			res.EvidenceClass != "displayed" || len(res.Notices) == 0 {
			t.Fatalf("trusted, revocation %s: %+v", name, res)
		}
		if !slices.ContainsFunc(res.Trace, func(s TraceStep) bool {
			return s.Step == "rule" && s.Result == "downgraded" && strings.Contains(s.Detail, "N6")
		}) {
			t.Fatalf("trusted, revocation %s: no rule/downgraded step for N6: %+v", name, res.Trace)
		}
		// Revocation does not change the class reason.
		if *r.Native.ClassReason != wire.ClassLocationFromRequester {
			t.Fatalf("trusted, revocation %s: class reason %s", name, *r.Native.ClassReason)
		}
	}
	// No rule would approve: no flag.
	if res := evaluate(testDevice(), b, testConfig(), req(strp("offline")), time.Now()); contains(res.Flags, "revocation_unconfirmed") {
		t.Fatalf("revocation offline without an automatic rule: %+v", res)
	}
}

// N6 on the general automatic path: a rule that matches the signer never approves automatically, whatever the
// revocation (Rule.exactOnly); an exact digest rule does not depend on revocation.
func TestSignerRuleRevocation(t *testing.T) {
	signer := Rule{ID: 1, Revision: 1, Name: "signer", ScopeType: "device", ScopeID: 42, Kind: "app", Action: "auto_approve",
		Match: RuleMatch{SignerSubject: []string{"CN=Contoso Ltd"}}}
	for _, rev := range []*string{strp("good"), strp("offline"), strp("not_checked"), nil} {
		e := cleanEvidence(digestA, "")
		e.Signature.Revocation = rev
		if res := evaluate(testDevice(), testBroker(), testConfig(signer), appReq(e), time.Now()); res.Action != "support_approval" {
			t.Fatalf("signer rule, revocation %v: %+v", rev, res)
		}
		if res := evaluate(testDevice(), testBroker(), testConfig(autoRule(2, "device", 42, digestA, "")), appReq(e), time.Now()); res.Action != "auto_approve" ||
			contains(res.Flags, "revocation_unconfirmed") {
			t.Fatalf("exact digest rule, revocation %v: %+v", rev, res)
		}
	}
}

// Delegation item 77: a deny or security_review rule that names a signer matches whenever the signature names one,
// whatever its state and revocation (a revoked certificate included); a rule that can approve matches a signer only
// on a trusted signature. A signature with no subject (or thumbprint) cannot match.
func TestRestrictingSignerRulesMatchBroadly(t *testing.T) {
	thumb := strings.Repeat("ef", 32)
	rule := func(action string, byThumb bool) Rule {
		m := RuleMatch{SignerSubject: []string{"CN=Contoso Ltd"}}
		if byThumb {
			m = RuleMatch{SignerThumbprint: []string{thumb}}
		}
		return Rule{ID: 1, Revision: 1, Name: "signer", ScopeType: "device", ScopeID: 42, Kind: "app", Action: action, Match: m}
	}
	ev := func(state string, rev *string) *Evidence {
		e := cleanEvidence(digestA, "")
		e.Signature.State, e.Signature.Revocation, e.Signature.Thumbprint = state, rev, thumb
		return e
	}
	for _, state := range []string{"trusted", "untrusted_root", "invalid", "error"} {
		for _, rev := range []*string{strp("good"), strp("offline"), strp("not_checked"), strp("revoked"), nil} {
			for _, byThumb := range []bool{false, true} {
				what := fmt.Sprintf("state %s, revocation %v, thumbprint %t", state, derefS(rev), byThumb)
				want := "signer subject (signature " + state + ")"
				if byThumb {
					want = "signer thumbprint (signature " + state + ")"
				}
				if ok, why := rule("deny", byThumb).matches(appReq(ev(state, rev)), time.Now()); !ok || why != want {
					t.Errorf("deny, %s: match %t, %q (want %q)", what, ok, why, want)
				}
				res := evaluate(testDevice(), testBroker(), testConfig(rule("deny", byThumb)), appReq(ev(state, rev)), time.Now())
				if res.Action != "deny" {
					t.Errorf("deny rule evaluated, %s: %s", what, res.Action)
				}
				res = evaluate(testDevice(), testBroker(), testConfig(rule("security_review", byThumb)), appReq(ev(state, rev)), time.Now())
				if !contains(res.Flags, "security_review") {
					t.Errorf("security_review rule evaluated, %s: %+v", what, res)
				}
				// A rule that can approve keeps the trusted-only test.
				if ok, _ := rule("support_approval", byThumb).matches(appReq(ev(state, rev)), time.Now()); ok != (state == "trusted") {
					t.Errorf("support_approval, %s: match %t", what, ok)
				}
			}
		}
	}
	// No subject and no thumbprint: nothing to match, whatever the rule.
	e := ev("unsigned", nil)
	e.Signature.Subject, e.Signature.Thumbprint = "", ""
	for _, byThumb := range []bool{false, true} {
		if ok, _ := rule("deny", byThumb).matches(appReq(e), time.Now()); ok {
			t.Errorf("deny rule matched a signature with no subject (thumbprint %t)", byThumb)
		}
	}
	// A different subject never matches.
	other := ev("invalid", strp("revoked"))
	other.Signature.Subject, other.Signature.Thumbprint = "CN=Fabrikam", strings.Repeat("01", 32)
	if ok, _ := rule("deny", false).matches(appReq(other), time.Now()); ok {
		t.Error("deny rule matched another signer")
	}
}

func TestThumbprintRules(t *testing.T) {
	sha1 := strings.Repeat("ab", 20)
	sha2 := strings.Repeat("cd", 32)
	for _, tc := range []struct {
		action, thumb string
		ok            bool
	}{
		{"support_approval", sha1, false}, {"support_approval", sha2, true}, {"deny", sha1, true},
		{"security_review", sha1, true}, {"security_review", sha2, true}, {"support_approval", "xyz", false},
	} {
		r := Rule{Name: "t", ScopeType: "global", Kind: "app", Action: tc.action, Match: RuleMatch{SignerThumbprint: []string{tc.thumb}}}
		if err := r.normalize(); (err == nil) != tc.ok {
			t.Errorf("%s with %d-character thumbprint: err %v", tc.action, len(tc.thumb), err)
		}
	}
}

func TestRuleRoutes(t *testing.T) {
	norm := func(r Rule) (Rule, error) { err := r.normalize(); return r, err }
	base := autoRule(0, "device", 42, digestA, "")
	r, err := norm(base)
	if err != nil || !slices.Equal(r.Routes, []wire.Route{wire.RouteManagedLaunch}) {
		t.Fatalf("app rule without routes: %v %v", r.Routes, err)
	}
	task := Rule{Name: "t", ScopeType: "global", Kind: "task", Action: "auto_approve", Match: RuleMatch{ItemIDs: []string{"c-3"}}}
	if r, err := norm(task); err != nil || !slices.Equal(r.Routes, []wire.Route{wire.RouteFixedTask}) {
		t.Fatalf("task rule: %v %v", r.Routes, err)
	}
	task.Routes = []wire.Route{wire.RouteNativeUAC}
	if _, err := norm(task); err == nil {
		t.Fatal("a task rule covering the native route was accepted")
	}
	both := base
	both.Routes = []wire.Route{wire.RouteNativeUAC, wire.RouteManagedLaunch, wire.RouteNativeUAC}
	if _, err := norm(both); err == nil {
		t.Fatal("an automatic native rule without match.path was accepted (H24)")
	}
	both.Match.Path = strp(nativePath)
	if r, err := norm(both); err != nil || !slices.Equal(r.Routes, []wire.Route{wire.RouteManagedLaunch, wire.RouteNativeUAC}) {
		t.Fatalf("both routes: %v %v", r.Routes, err)
	}
	none := base
	none.Routes = []wire.Route{}
	if r, err := norm(none); err != nil || len(r.Routes) != 0 || r.Routes == nil {
		t.Fatalf("an explicit empty list stays empty: %v %v", r.Routes, err)
	}
	login := base
	login.Routes = []wire.Route{wire.RouteTechnicianLogin}
	if _, err := norm(login); err == nil {
		t.Fatal("a rule covering technician_login was accepted")
	}
	off := both
	off.Offline, off.MaxSeconds = true, 900
	if _, err := norm(off); err == nil {
		t.Fatal("an offline rule covering the native route was accepted")
	}
	off.Routes = nil
	if r, err := norm(off); err != nil || r.OfflineMaxLaunches != defaultMaxLaunches {
		t.Fatalf("offline launch count default: %d %v", r.OfflineMaxLaunches, err)
	}
	// Clients never set the pilot period.
	p := base
	tm := time.Now().Add(time.Hour)
	p.PilotUntil = &tm
	if r, _ := norm(p); r.PilotUntil != nil {
		t.Fatal("normalize kept a client's pilot_until")
	}
	// A stored rule body without routes (written before contract 2) covers its kind's route; [] covers none.
	var legacy, empty Rule
	_ = json.Unmarshal([]byte(`{"kind": "app"}`), &legacy)
	_ = json.Unmarshal([]byte(`{"kind": "app", "routes": []}`), &empty)
	if !slices.Equal(legacy.routes(), []wire.Route{wire.RouteManagedLaunch}) || len(empty.routes()) != 0 {
		t.Fatalf("legacy %v, empty %v", legacy.routes(), empty.routes())
	}
	// An empty route list matches nothing.
	res := evaluate(testDevice(), testBroker(), testConfig(none), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.Action != "support_approval" || res.RuleID != 0 {
		t.Fatalf("a rule covering no route decided: %+v", res)
	}
}

func TestPilotRules(t *testing.T) {
	r := autoRule(1, "device", 42, digestA, "")
	past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	r.PilotUntil = &past
	if res := evaluate(testDevice(), testBroker(), testConfig(r), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "support_approval" {
		t.Fatalf("expired pilot still applies: %+v", res)
	}
	if r.inForceAt(time.Now()) {
		t.Fatal("inForceAt for an expired pilot")
	}
	r.PilotUntil = &future
	if res := evaluate(testDevice(), testBroker(), testConfig(r), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "auto_approve" {
		t.Fatalf("pilot in its period: %+v", res)
	}
	// The bundle tells the broker when the pilot ends, offline too.
	sel := bundleAutoRules(testDevice(), testBroker(), testConfig(r))
	if len(sel) != 1 || sel[0].until != future.UTC().Format(time.RFC3339) {
		t.Fatalf("bundle until: %+v", sel)
	}
	r.PilotUntil = &past
	if sel := bundleAutoRules(testDevice(), testBroker(), testConfig(r)); len(sel) != 0 {
		t.Fatal("an expired pilot travels in the bundle")
	}
}

// ---------------------------------------------------------------- the native route

func TestNativeRouteNeedsCertification(t *testing.T) {
	args := ""
	req := nativeFileReq(wire.PromptProgram, digestA, &args, true)
	// A contract 1 broker has no native route.
	if res := evaluate(testDevice(), testBroker(), testConfig(), req, time.Now()); res.ReasonCode != "unsupported_route" {
		t.Fatalf("contract 1 broker: %+v", res)
	}
	for _, st := range []wire.RouteState{wire.RouteUnsupported, wire.RouteHandoff, wire.RouteOff} {
		if res := evaluate(testDevice(), v2Broker(t, st), testConfig(), req, time.Now()); res.ReasonCode != "unsupported_route" {
			t.Fatalf("native %s: %+v", st, res)
		}
	}
	b := v2Broker(t, wire.RouteCertified)
	if res := evaluate(testDevice(), b, testConfig(), req, time.Now()); res.Action != "support_approval" || res.Route != "native_uac" {
		t.Fatalf("certified: %+v", res)
	}
	// A route override for the device's build turns it off whatever the device says.
	cfg := testConfig()
	cfg.Settings.RouteOverrides = []wire.RouteOverride{{Route: wire.RouteNativeUAC, MinBuild: strp("10.0.26200.7000"), MaxBuild: strp("10.0.26200")}}
	if res := evaluate(testDevice(), b, cfg, req, time.Now()); res.ReasonCode != "unsupported_route" {
		t.Fatalf("override: %+v", res)
	}
	// One outside its range does not.
	cfg.Settings.RouteOverrides = []wire.RouteOverride{{Route: wire.RouteNativeUAC, MinBuild: strp("10.0.26200.8000")}}
	if res := evaluate(testDevice(), b, cfg, req, time.Now()); res.Action == "deny" {
		t.Fatalf("override out of range: %+v", res)
	}
}

func TestNativeEvidenceClasses(t *testing.T) {
	b := v2Broker(t, wire.RouteCertified)
	args := "/S"
	// unidentified: denied by default; technician review needs an acknowledgement.
	un := nativeEvalReq(wire.EvidenceUnidentified, wire.PromptProgram, nil)
	if res := evaluate(testDevice(), b, testConfig(), un, time.Now()); res.ReasonCode != "program_unidentified" {
		t.Fatalf("unidentified, deny: %+v", res)
	}
	cfg := testConfig()
	cfg.Settings.NativeUnidentified = wire.NativeUnidentifiedTechnician
	res := evaluate(testDevice(), b, cfg, un, time.Now())
	if res.Action != "support_approval" || !res.AcknowledgeRequired || !contains(res.Flags, "native_unidentified") || res.EvidenceClass != "unidentified" {
		t.Fatalf("unidentified, technician: %+v", res)
	}
	// The approver is told how far the approval reaches (contract 8 and 11.6), and acknowledges it.
	if !contains(res.Notices, unidentifiedReuse) || !strings.Contains(ackUnidentified.Sentence, unidentifiedReuse) ||
		!contains(res.Notices, nativeUnknowns) || contains(res.Notices, detailsNotReadReuse) {
		t.Fatalf("unidentified, technician: the reuse sentence or what is unknown is missing: %v", res.Notices)
	}
	// A prompt whose details were not read is unidentified (Fable's assessment ND-H1): reported so by the broker
	// (details_not_read), or reported displayed with no location read (the lab case), decided from the fields. Denied by
	// default; a technician only where the tenant allows it, told what is unknown and that jit.security approves it.
	unread := func(class wire.EvidenceClass) evalRequest {
		r := nativeEvalReq(class, wire.PromptUnknown, nil)
		r.Native.Observation.Path, r.Native.Observation.DetailsOpened, r.Native.Observation.PublisherVerified = nil, false, nil
		if class == wire.EvidenceUnidentified {
			reason := wire.ClassDetailsNotRead
			r.Native.ClassReason = &reason
		}
		return r
	}
	for _, class := range []wire.EvidenceClass{wire.EvidenceUnidentified, wire.EvidenceDisplayed} {
		res := evaluate(testDevice(), b, testConfig(), unread(class), time.Now())
		if res.ReasonCode != "program_unidentified" || (class == wire.EvidenceDisplayed) != traced(res, "evaluated as unidentified (details_not_read)") {
			t.Fatalf("details not read (%s), deny: %+v", class, res)
		}
		res = evaluate(testDevice(), b, cfg, unread(class), time.Now())
		if res.Action != "support_approval" || res.EvidenceClass != "unidentified" || !res.AcknowledgeRequired ||
			!contains(res.Flags, "native_unidentified") || !contains(res.Notices, nativeUnknowns) ||
			!contains(res.Notices, detailsNotReadReuse) || contains(res.Notices, unidentifiedReuse) ||
			!contains(res.Notices, "Approving it needs a technician with admin access security.") {
			t.Fatalf("details not read (%s), technician: %+v", class, res)
		}
	}
	// displayed: a technician at most, told what was not checked; or denied where the tenant requires a checked file.
	disp := nativeEvalReq(wire.EvidenceDisplayed, wire.PromptProgram, &args)
	res = evaluate(testDevice(), b, testConfig(), disp, time.Now())
	if res.Action != "support_approval" || len(res.Notices) == 0 || !strings.Contains(res.Notices[0], "not examined") || res.AcknowledgeRequired {
		t.Fatalf("displayed: %+v", res)
	}
	cfg = testConfig()
	cfg.Settings.NativeDisplayed = wire.NativeDisplayedDeny
	if res := evaluate(testDevice(), b, cfg, disp, time.Now()); res.ReasonCode != "program_unexamined" {
		t.Fatalf("displayed, deny: %+v", res)
	}
	// native_displayed: deny lets location_from_requester through, and only that.
	if res := evaluate(testDevice(), b, cfg, nativeFileReq(wire.PromptProgram, digestA, &args, true), time.Now()); res.Action != "support_approval" ||
		res.EvidenceClass != "displayed" {
		t.Fatalf("location_from_requester, deny: %+v", res)
	}
	// Windows shows no verified publisher: an acknowledgment is needed; so does publisher_inconsistent.
	noPub := nativeEvalReq(wire.EvidenceDisplayed, wire.PromptProgram, &args)
	noPub.Native.Observation.PublisherVerified = nil
	if res := evaluate(testDevice(), b, testConfig(), noPub, time.Now()); !res.AcknowledgeRequired {
		t.Fatalf("no verified publisher: %+v", res)
	}
	incons := nativeEvalReq(wire.EvidenceDisplayed, wire.PromptProgram, &args)
	pi := wire.ClassPublisherInconsistent
	incons.Native.ClassReason = &pi
	if res := evaluate(testDevice(), b, testConfig(), incons, time.Now()); !res.AcknowledgeRequired {
		t.Fatalf("publisher_inconsistent: %+v", res)
	}
	// identified is not a class of the native route: refused, never read as another class.
	for _, c := range []wire.EvidenceClass{wire.EvidenceIdentified, "guessed"} {
		odd := nativeFileReq(wire.PromptProgram, digestA, &args, true)
		odd.Native.EvidenceClass = c
		if res := evaluate(testDevice(), b, testConfig(nativeRule(1, digestA, args, wire.RouteNativeUAC)), odd, time.Now()); res.Action != "deny" ||
			res.ReasonCode != "program_unidentified" {
			t.Fatalf("class %q: %+v", c, res)
		}
	}
	// No prompt report at all.
	none := nativeEvalReq(wire.EvidenceDisplayed, wire.PromptProgram, &args)
	none.Native = nil
	if res := evaluate(testDevice(), b, testConfig(), none, time.Now()); res.ReasonCode != "program_unidentified" {
		t.Fatalf("no report: %+v", res)
	}
}

func TestNativePromptKinds(t *testing.T) {
	b := withAutoRules(v2Broker(t, wire.RouteCertified), true)
	args := "/S"
	rule := nativeRule(1, digestA, args, wire.RouteNativeUAC)
	com := nativeFileReq(wire.PromptComClass, digestA, &args, true)
	if res := evaluate(testDevice(), b, testConfig(rule), com, time.Now()); res.ReasonCode != "unsupported_route" {
		t.Fatalf("com_class: %+v", res)
	}
	for _, k := range []wire.PromptKind{wire.PromptPackagedApp, wire.PromptUnknown} {
		req := nativeFileReq(k, digestA, &args, true)
		res := evaluate(testDevice(), b, testConfig(rule), req, time.Now())
		if res.Action != "support_approval" || !traced(res, "prompt reaches a technician at most") || *req.Native.ClassReason != wire.ClassNotAProgram {
			t.Fatalf("%s: %+v", k, res)
		}
	}
	// An installer package is never location_from_requester (D28, H25).
	msi := nativeFileReq(wire.PromptInstallerPackage, digestA, &args, true)
	if res := evaluate(testDevice(), b, testConfig(rule), msi, time.Now()); res.EvidenceClass != "displayed" || res.Action != "support_approval" ||
		*msi.Native.ClassReason != wire.ClassNotAProgram || !traced(res, "evaluated as not_a_program") {
		t.Fatalf("installer package: %+v", res)
	}
}

// D28, gate review C1 and its rerun ruling: a rule that would approve a native prompt is downgraded with the reason
// native_auto_rules_off, whatever the device reports; the class reason location_from_requester is held to what the
// server can see.
func TestNativeAutomaticConditions(t *testing.T) {
	args := "/S"
	rule := nativeRule(1, digestA, args, wire.RouteNativeUAC)
	good := func() evalRequest {
		return nativeFileReq(wire.PromptProgram, digestA, &args, true)
	}

	t.Run("auto_rules off whatever the device reports", func(t *testing.T) {
		weird := wire.AutoRules("ON")
		odd := v2Broker(t, wire.RouteCertified)
		odd.Report.Routes.NativeUAC.AutoRules = &weird
		for name, b := range map[string]*broker{"not reported": v2Broker(t, wire.RouteCertified),
			"off": withAutoRules(v2Broker(t, wire.RouteCertified), false), "on": withAutoRules(v2Broker(t, wire.RouteCertified), true),
			"not exactly on": odd} {
			for _, action := range []string{"auto_approve", "user_confirm"} {
				r := rule
				r.Action = action
				res := evaluate(testDevice(), b, testConfig(r), good(), time.Now())
				if !nativeDowngraded(res) || len(res.Notices) == 0 || len(res.Rules) != 1 {
					t.Fatalf("%s, %s: %+v", name, action, res)
				}
			}
		}
		// No rule: an ordinary support approval, without the downgrade reason.
		if res := evaluate(testDevice(), v2Broker(t, wire.RouteCertified), testConfig(), good(), time.Now()); contains(res.Flags, nativeAutoRulesOff) {
			t.Fatalf("no rule: %+v", res)
		}
	})
	t.Run("command line", func(t *testing.T) {
		b := v2Broker(t, wire.RouteCertified)
		for name, req := range map[string]func() evalRequest{
			"cut": func() evalRequest {
				r := good()
				r.Native.Observation.Arguments.Truncated = true
				return r
			},
			"redacted": func() evalRequest {
				r := good()
				r.Native.Observation.Arguments.Redacted = 1
				return r
			},
			"long": func() evalRequest {
				long := strings.Repeat("a", maxNativeArgs+1)
				return nativeFileReq(wire.PromptProgram, digestA, &long, true)
			},
		} {
			r := req()
			res := evaluate(testDevice(), b, testConfig(), r, time.Now())
			if res.Action != "support_approval" || *r.Native.ClassReason != wire.ClassCommandLineIncomplete || !traced(res, "command line") {
				t.Fatalf("%s: %+v", name, res)
			}
		}
		// Other arguments are another operation; no command line never equals an empty one.
		other := "/S /extra"
		if res := evaluate(testDevice(), b, testConfig(rule), nativeFileReq(wire.PromptProgram, digestA, &other, true), time.Now()); len(res.Rules) != 0 {
			t.Fatalf("other arguments matched: %+v", res)
		}
		noArgs := nativeFileReq(wire.PromptProgram, digestA, nil, true)
		if res := evaluate(testDevice(), b, testConfig(nativeRule(2, digestA, "", wire.RouteNativeUAC)), noArgs, time.Now()); len(res.Rules) != 0 {
			t.Fatalf("no command line matched an empty one: %+v", res)
		}
	})
	t.Run("location", func(t *testing.T) {
		b := v2Broker(t, wire.RouteCertified)
		yes := true
		for name, mut := range map[string]func(*Evidence){
			"not protected":   func(e *Evidence) { e.Location.Protected = false },
			"owner allowance": func(e *Evidence) { e.Location.OwnerAllowance = &yes },
			"allowance unset": func(e *Evidence) { e.Location.OwnerAllowance = nil },
			"staged":          func(e *Evidence) { e.Location.Staged = true },
		} {
			req := good()
			mut(req.Evidence)
			res := evaluate(testDevice(), b, testConfig(rule), req, time.Now())
			if res.EvidenceClass != "displayed" || res.Action != "support_approval" || *req.Native.ClassReason != wire.ClassLocationUserWritable {
				t.Fatalf("%s: %+v", name, res)
			}
		}
	})
	t.Run("opt in", func(t *testing.T) {
		b := v2Broker(t, wire.RouteCertified)
		// A rule that does not list native_uac does not cover the route (U18), and the reverse.
		managed := nativeRule(1, digestA, args, wire.RouteManagedLaunch)
		res := evaluate(testDevice(), b, testConfig(managed), good(), time.Now())
		if res.RuleID != 0 || len(res.Rules) != 0 || !traced(res, "does not cover the native_uac route") {
			t.Fatalf("managed-only rule on a native prompt: %+v", res)
		}
		legacy := autoRule(1, "device", 42, digestA, args) // routes nil: its kind's route
		if res := evaluate(testDevice(), b, testConfig(legacy), good(), time.Now()); res.RuleID != 0 || len(res.Rules) != 0 {
			t.Fatalf("a rule from before contract 2 covers the native route: %+v", res)
		}
		nativeOnly := nativeRule(1, digestA, args, wire.RouteNativeUAC)
		if res := evaluate(testDevice(), b, testConfig(nativeOnly), appReq(cleanEvidence(digestA, args)), time.Now()); res.RuleID != 0 {
			t.Fatalf("a native-only rule covers managed launches: %+v", res)
		}
	})
	t.Run("hard denies apply to every native request with evidence", func(t *testing.T) {
		b := v2Broker(t, wire.RouteCertified)
		deny := Rule{ID: 9, Revision: 1, Name: "no", ScopeType: "global", Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestA}},
			Routes: []wire.Route{wire.RouteNativeUAC}}
		if res := evaluate(testDevice(), b, testConfig(rule, deny), good(), time.Now()); res.Action != "deny" {
			t.Fatalf("deny rule: %+v", res)
		}
		// Whatever the class reason: the scan and the blocklist still decide.
		disp := good()
		ur := wire.ClassFileUnreadable
		disp.Native.ClassReason = &ur
		disp.Evidence.Scan.Result = "detected"
		if res := evaluate(testDevice(), b, testConfig(), disp, time.Now()); res.ReasonCode != "malware_detected" {
			t.Fatalf("detected, file_unreadable: %+v", res)
		}
		disp = good()
		cfg := testConfig()
		cfg.HardDenies = []hardDeny{{ID: "bd-1", Match: denyMatch{SHA256: []string{digestA}}, Category: "emergency_block"}}
		if res := evaluate(testDevice(), b, cfg, disp, time.Now()); res.Action != "deny" {
			t.Fatalf("blocked digest, location_from_requester: %+v", res)
		}
		// The notices say what was checked and what it does not prove.
		if res := evaluate(testDevice(), b, testConfig(), good(), time.Now()); len(res.Notices) == 0 || !strings.Contains(res.Notices[0], "may start a different file") {
			t.Fatalf("location_from_requester: %+v", res.Notices)
		}
		disp = good()
		disp.Native.ClassReason = &ur
		if res := evaluate(testDevice(), b, testConfig(), disp, time.Now()); len(res.Notices) == 0 || !strings.Contains(res.Notices[0], "opened and checked") ||
			!strings.Contains(res.Notices[0], "file_unreadable") {
			t.Fatalf("displayed with evidence: %+v", res.Notices)
		}
	})
}

func TestChildPolicyObserved(t *testing.T) {
	res := evaluate(testDevice(), testBroker(), testConfig(autoRule(1, "device", 42, digestA, "")), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.ChildPolicyEnforced || res.RequiredEnforcement != "baseline" {
		t.Fatalf("baseline marked enforced: %+v", res)
	}
}

// ---------------------------------------------------------------- capabilities

func TestReadCapabilities(t *testing.T) {
	b := v2Broker(t, wire.RouteCertified)
	if b.ReportV != 2 || !b.ReportOK || b.Report.MatrixRev != "2026.12.2" {
		t.Fatalf("v2 sample: v%d ok %v %q", b.ReportV, b.ReportOK, b.Report.MatrixRev)
	}
	if st, _ := routeState(b, wire.RouteNativeUAC, nil); st != wire.RouteCertified {
		t.Fatalf("native: %s", st)
	}
	// Certified, and said to be not acceptance tested. Older brokers say nothing about it, which is not "tested".
	if at := b.Report.Routes.NativeUAC.AcceptanceTested; at == nil || *at || b.Report.Routes.ManagedLaunch.AcceptanceTested != nil {
		t.Fatalf("acceptance tested: %v", at)
	}
	var older wire.RouteReport
	if err := json.Unmarshal([]byte(`{"state": "certified", "adapter_rev": 1, "identity": "temp_account"}`), &older); err != nil || older.AcceptanceTested != nil {
		t.Fatalf("an older broker's route: %v %v", older.AcceptanceTested, err)
	}
	// Only a v2 report is read: a v2 report the server cannot read, contract 1's flat report, or another version
	// certifies nothing.
	for _, raw := range []string{`{"v": 2, "routes": {"native_uac": {"state": "certifiable"}}}`,
		`{"elevated_app": true, "task": true, "techmode": true, "qr_login": true}`, `{"v": 1}`, `{"v": 3}`} {
		bad := testBroker()
		bad.setCapabilities([]byte(raw))
		if bad.ReportOK || bad.ReportV != 2 {
			t.Errorf("%s: read as v%d ok %v", raw, bad.ReportV, bad.ReportOK)
		}
		for _, rt := range wire.Routes {
			if st, why := routeState(bad, rt, nil); st != wire.RouteUnsupported || why != routeReasonInvalid {
				t.Errorf("%s: %s %s %s", raw, rt, st, why)
			}
		}
		if res := evaluate(testDevice(), bad, testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode != "unsupported_route" {
			t.Fatalf("%s: unreadable report allowed work: %+v", raw, res)
		}
	}
	// No report: every route not_installed.
	none := testBroker()
	none.setCapabilities(nil)
	if st, why := routeState(none, wire.RouteFixedTask, nil); none.ReportV != 0 || !none.ReportOK || st != wire.RouteUnsupported || why != "not_installed" {
		t.Fatalf("no report: v%d ok %v %s %s", none.ReportV, none.ReportOK, st, why)
	}
	// A broker that did not register with proto 2 certifies nothing, whatever it reported (D31).
	old := v2Broker(t, wire.RouteCertified)
	old.Proto = 1
	for _, rt := range wire.Routes {
		if st, why := routeState(old, rt, nil); st != wire.RouteUnsupported || why != routeReasonUpdate {
			t.Errorf("proto 1 %s: %s %s", rt, st, why)
		}
	}
	if res := evaluate(testDevice(), old, testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode != "update_required" {
		t.Fatalf("proto 1 broker: %+v", res)
	}
	// No broker supports nothing.
	if st, _ := routeState(nil, wire.RouteFixedTask, nil); st != wire.RouteUnsupported {
		t.Fatal("nil broker")
	}
	// Stored canonical forms read back the same: anything but a readable v2 report is stored as unreadable.
	for _, in := range []string{`{"v": 3}`, `{"v": 2}`, `{"v": 2, "routes": "x"}`, `{"elevated_app": true, "extra": 1}`, ``, `null`} {
		stored := canonicalCapabilities([]byte(in), brokerOS{})
		if c, v, ok := readCapabilities(stored, brokerOS{}); ok || v != 2 || c.Routes.FixedTask.State != wire.RouteUnsupported ||
			strings.Contains(string(stored), "extra") {
			t.Fatalf("%q stored as %s reads back v%d ok %v", in, stored, v, ok)
		}
	}
}

func TestRouteOverrides(t *testing.T) {
	o := func(min, max *string) []wire.RouteOverride {
		return []wire.RouteOverride{{Route: wire.RouteNativeUAC, MinBuild: min, MaxBuild: max}}
	}
	for _, tc := range []struct {
		build    string
		min, max *string
		hit      bool
	}{
		{"10.0.26200.7840", nil, nil, true},
		{"10.0.26200.7840", strp("10.0.26200.7840"), nil, true},
		{"10.0.26200.7840", strp("10.0.26200.7841"), nil, false},
		{"10.0.26200.7840", nil, strp("10.0.26200"), true}, // a short upper bound covers its builds
		{"10.0.26200.7840", nil, strp("10.0.26100"), false},
		{"10.0.26200.7840", strp("10.0.26200"), strp("10.0.26200.7839"), false},
		{"10.0.26200", strp("10.0.26200.1"), nil, true}, // an unknown update revision matches, as on the broker (F13)
		{"10.0.26200", strp("10.0.26201.1"), nil, false},
		{"10.0.26200", nil, strp("10.0.26199.9"), false},
		{"10.0.26200.7840", strp("10.0.26200"), nil, true},
		{"", strp("10.0.26200.1"), nil, true}, // unknown build: fail closed
		{"garbage", nil, strp("10.0.1"), true},
	} {
		got := matchingOverride(o(tc.min, tc.max), wire.RouteNativeUAC, tc.build) != nil
		if got != tc.hit {
			t.Errorf("build %q in [%v, %v]: %v, want %v", tc.build, derefS(tc.min), derefS(tc.max), got, tc.hit)
		}
	}
	if matchingOverride(o(nil, nil), wire.RouteManagedLaunch, "10.0.1") != nil {
		t.Fatal("an override for another route applied")
	}
	if why := validOverride(wire.RouteOverride{Route: wire.RouteNativeUAC, MinBuild: strp("10.0.2"), MaxBuild: strp("10.0.1")}); why == "" {
		t.Fatal("inverted bounds accepted")
	}
	if why := validOverride(wire.RouteOverride{Route: "teleport"}); why == "" {
		t.Fatal("unknown route accepted")
	}
}

func TestRouteAutomatic(t *testing.T) {
	b := v2Broker(t, wire.RouteCertified)
	check := func(b *broker, rt wire.Route, overrides []wire.RouteOverride, available bool, reason string) {
		t.Helper()
		a := automaticOn(b, rt, overrides)
		if a.Available != available || derefS(a.Reason) != reason {
			t.Errorf("%s: %+v, want %v %q", rt, a, available, reason)
		}
	}
	check(b, wire.RouteManagedLaunch, nil, true, "")
	check(b, wire.RouteFixedTask, nil, true, "")
	check(b, wire.RouteTechnicianLogin, nil, false, "not_applicable")
	check(b, wire.RouteNativeUAC, nil, false, nativeAutoRulesOff)
	// The server reads the native route's auto_rules as off whatever the device reports.
	check(withAutoRules(v2Broker(t, wire.RouteCertified), true), wire.RouteNativeUAC, nil, false, nativeAutoRulesOff)
	check(v2Broker(t, wire.RouteUnsupported), wire.RouteNativeUAC, nil, false, "os_build")
	check(b, wire.RouteManagedLaunch, []wire.RouteOverride{{Route: wire.RouteManagedLaunch}}, false, "override")
	protected := testBroker()
	protected.Report.Routes.ManagedLaunch.State, protected.Report.Routes.ManagedLaunch.Reason = wire.RouteUnsupported, strp("admin_protection")
	check(protected, wire.RouteManagedLaunch, nil, false, "admin_protection")
	old := testBroker()
	old.Proto = 1
	check(old, wire.RouteManagedLaunch, nil, false, routeReasonUpdate)
}

// pilot_until is a field of the rule, never of a revision's body (D29).
func TestPilotUntilNotInBody(t *testing.T) {
	r := autoRule(1, "device", 42, digestA, "")
	tm := time.Now()
	r.PilotUntil = &tm
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "pilot_until") {
		t.Fatalf("body carries pilot_until: %s", raw)
	}
	var back Rule
	_ = json.Unmarshal([]byte(`{"kind": "app", "pilot_until": "2030-01-01T00:00:00Z"}`), &back)
	if back.PilotUntil != nil {
		t.Fatal("a client set pilot_until through the body")
	}
}

func TestDiffRoutes(t *testing.T) {
	a := testBroker().Report
	if ch := diffRoutes(&a, a); len(ch) != 0 {
		t.Fatalf("no change: %+v", ch)
	}
	if ch := diffRoutes(nil, a); len(ch) != len(wire.Routes) {
		t.Fatalf("first report: %+v", ch)
	}
	b := testBroker().Report
	for _, r := range []*wire.RouteReport{&b.Routes.ManagedLaunch, &b.Routes.TechnicianLogin} {
		r.State, r.Reason = wire.RouteUnsupported, strp("admin_protection")
	}
	ch := diffRoutes(&a, b)
	got := []string{}
	for _, c := range ch {
		got = append(got, fmt.Sprintf("%s:%s>%s", c.Route, c.From, c.To))
	}
	sort.Strings(got)
	if !slices.Equal(got, []string{"managed_launch:certified>unsupported", "technician_login:certified>unsupported"}) {
		t.Fatalf("changes %v", got)
	}
}

// ---------------------------------------------------------------- bundle v2 and acknowledgement

// keysOf lists an object's keys, recursing into objects and the first element of lists.
func keysOf(prefix string, v any, out map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			out[prefix+k] = true
			if k != "allowed" { // each catalog adapter has its own shape
				keysOf(prefix+k+".", val, out)
			}
		}
	case []any:
		if len(x) > 0 {
			keysOf(prefix+"[].", x[0], out)
		}
	}
}

func TestBundleV2(t *testing.T) {
	b := withAutoRules(v2Broker(t, wire.RouteCertified), true)
	until := time.Now().Add(30 * time.Minute).UTC().Truncate(time.Second)
	off := autoRule(40, "device", 42, digestA, "/S")
	off.Routes = []wire.Route{wire.RouteManagedLaunch, wire.RouteNativeUAC}
	off.Offline, off.MaxSeconds, off.EffectiveUntil = true, 900, &until
	nativeOnly := nativeRule(41, digestB, "", wire.RouteNativeUAC)
	cfg := testConfig(off, nativeOnly)
	cfg.Catalog[0].Auto = true
	cfg.Settings.RouteOverrides = []wire.RouteOverride{{Route: wire.RouteNativeUAC, MinBuild: strp("10.0.26200.8000")}}
	cfg.HardDenies = []hardDeny{{ID: "bl-12", Revision: 3, Match: denyMatch{OriginalFilename: []string{"mshta.exe"}, SignerSubjectSHA256: []string{digestB}}, Category: "script_host"}}
	p := buildPolicyV2(testDevice(), b, cfg)
	if len(p.AutoRules) != 1 || p.AutoRules[0].ID != "r-40" || !slices.Equal(p.AutoRules[0].Routes, []wire.Route{wire.RouteManagedLaunch}) {
		t.Fatalf("native routes must not travel (C1, H24): %+v", p.AutoRules)
	}
	if p.AutoRules[0].StartBy != nil || p.AutoRules[0].MaxLaunches == nil || *p.AutoRules[0].MaxLaunches != defaultMaxLaunches {
		t.Fatalf("before stamping: %+v", p.AutoRules[0])
	}
	now := time.Now().UTC().Truncate(time.Second)
	sp := stampPolicy(p, 1765130000, now)
	r := sp.AutoRules[0]
	if r.StartBy == nil || *r.StartBy != until.Format(time.RFC3339) {
		t.Fatalf("start_by is the earlier of until and issue time plus policy age: %v", derefS(r.StartBy))
	}
	if r.FinishBy == nil || *r.FinishBy != until.Add(30*time.Minute).Format(time.RFC3339) {
		t.Fatalf("finish_by: %v", derefS(r.FinishBy))
	}
	if p.AutoRules[0].StartBy != nil {
		t.Fatal("stamping changed the unsigned content")
	}
	if sp.Catalog[0].Route == nil || *sp.Catalog[0].Route != wire.RouteFixedTask || len(sp.RouteOverrides) != 1 {
		t.Fatalf("catalog route and overrides: %+v %+v", sp.Catalog, sp.RouteOverrides)
	}
	// Same keys as the contract sample, everywhere.
	raw, _ := json.Marshal(sp)
	var got, want any
	_ = json.Unmarshal(raw, &got)
	_ = json.Unmarshal(readSample(t, "policy.json"), &want)
	gk, wk := map[string]bool{}, map[string]bool{}
	keysOf("", got, gk)
	keysOf("", want, wk)
	for k := range wk {
		if !gk[k] {
			t.Errorf("bundle lacks %s", k)
		}
	}
	for k := range gk {
		if !wk[k] {
			t.Errorf("bundle has %s, which the sample does not", k)
		}
	}
	d2, stmt, _, _, _, _ := policyFor(testDevice(), b, cfg)
	if !strings.HasPrefix(d2, "v2:") {
		t.Fatalf("digest %s", d2)
	}
	s1, _ := stmt(5, now)
	s2, _ := stmt(5, now.Add(time.Hour))
	var v struct {
		V int `json:"v"`
	}
	if json.Unmarshal(s1, &v) != nil || v.V != 2 || string(s1) == string(s2) {
		t.Fatal("v2 statement")
	}
}

// Every bundle is version 2 (decision 79), whatever the capability report says: a broker's report is stored after
// its registration, and one the server cannot read says nothing of its contract (delegation item 95).
func TestBundleIsVersion2(t *testing.T) {
	cfg := testConfig()
	now := time.Now()
	stored := func(raw string) *broker {
		b := testBroker()
		b.setCapabilities([]byte(raw))
		return b
	}
	unreadable := canonicalCapabilities([]byte("not a report"), brokerOS{ProductType: "workstation"})
	for name, b := range map[string]*broker{
		// The first registration stores proto 2 with the column's default report, {}, and the report after it.
		"no report yet":     stored(`{}`),
		"report unreadable": stored(string(unreadable)),
		"report v2":         v2Broker(t, wire.RouteCertified),
		"contract 1 report": stored(`{"elevated_app":true,"task":true}`),
	} {
		digest, stmt, _, _, _, err := policyFor(testDevice(), b, cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := stmt(5, now)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			V int `json:"v"`
		}
		if err := json.Unmarshal(raw, &v); err != nil || v.V != wire.PolicyVersion || !strings.HasPrefix(digest, "v2:") {
			t.Errorf("%s: bundle v%d, digest %s (%v)", name, v.V, digest, err)
		}
		// The fail-safe bundle keeps it.
		b.PolicyStatement = raw
		if _, _, _, _, err := failSafePolicy(b, nil); err != nil {
			t.Errorf("%s: fail-safe: %v", name, err)
		}
	}
}

func TestAckState(t *testing.T) {
	if ok, _ := ackState(10, 10, false); !ok {
		t.Fatal("acknowledged")
	}
	if ok, why := ackState(11, 10, false); ok || !strings.Contains(why, "revision 11") {
		t.Fatalf("behind: %s", why)
	}
	if ok, _ := ackState(10, 10, true); ok {
		t.Fatal("a pending rebuild counts as acknowledged")
	}
	// A device ahead of the server (a restored database) holds rules the server does not have (review W1T3d3-N6).
	if ok, why := ackState(10, 11, false); ok || !strings.Contains(why, "newer than") {
		t.Fatalf("ahead: %v %s", ok, why)
	}
}

// ---------------------------------------------------------------- settings

func TestSettingsV2(t *testing.T) {
	s, err := settingsFrom(
		[]byte(`{"native_wait_s": 500, "native_unidentified": "maybe", "native_displayed": "deny", "native_auto_continue": "yes", "native_other_providers": true,
			"presence_loss_close_techmode_s": 5, "route_overrides": [{"route": "native_uac", "min_build": "10.0.26200.8000", "max_build": null, "reason": null}],
			"conflict_result": "deny"}`),
		[]byte(`{"route_overrides": [{"route": "managed_launch", "min_build": null, "max_build": "10.0.22631", "reason": "x"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.NativeWaitS != wire.NativeWaitMaxS || s.NativeUnidentified != wire.NativeUnidentifiedDeny || s.NativeDisplayed != wire.NativeDisplayedDeny ||
		s.NativeAutoContinue != wire.NativeAutoContinueOff || !s.NativeOtherProviders || s.PresenceLossCloseTechmodeS != 30 || len(s.RouteOverrides) != 2 {
		t.Fatalf("%+v", s)
	}
	d := defaultSettings()
	d.clamp()
	if d.NativeDisplayed != wire.NativeDisplayedTechnician || d.PresenceLossCloseTechmodeS != 120 || d.PresenceLossCloseLoginS != 0 ||
		d.PilotRuleDays != 14 || d.AttemptGrantS != 60 || d.RouteOverrides == nil || d.NativeOtherProviders {
		t.Fatalf("defaults %+v", d)
	}
	for name, mut := range map[string]func(*Settings){
		"native_unidentified":            func(s *Settings) { s.NativeUnidentified = wire.NativeUnidentifiedTechnician },
		"native_displayed":               func(s *Settings) { s.NativeDisplayed = wire.NativeDisplayedTechnician },
		"native_auto_continue":           func(s *Settings) { s.NativeAutoContinue = wire.NativeAutoContinueOn },
		"native_other_providers":         func(s *Settings) { s.NativeOtherProviders = true },
		"presence_loss_close_techmode_s": func(s *Settings) { s.PresenceLossCloseTechmodeS = 0 },
		"native_wait_s":                  func(s *Settings) { s.NativeWaitS = 100 },
		"route_overrides":                func(s *Settings) { s.RouteOverrides = nil },
	} {
		before := d
		before.NativeDisplayed, before.NativeWaitS = wire.NativeDisplayedDeny, 60
		before.RouteOverrides = []wire.RouteOverride{{Route: wire.RouteNativeUAC}}
		after := before
		mut(&after)
		if k := loosened(before, after); k != name {
			t.Errorf("%s: loosened = %q", name, k)
		}
	}
	for k, v := range map[string]string{"native_unidentified": `"sometimes"`, "native_auto_continue": `true`,
		"presence_loss_close_login_s": `10`, "route_overrides": `[{"route": "native_uac", "min_build": "x"}]`} {
		if validSetting(k, json.RawMessage(v)) == "" {
			t.Errorf("%s = %s accepted", k, v)
		}
	}
	if validSetting("presence_loss_close_login_s", json.RawMessage(`0`)) != "" || validSetting("native_displayed", json.RawMessage(`"deny"`)) != "" {
		t.Fatal("valid values refused")
	}
}

// ---------------------------------------------------------------- review findings (jit2-ws2-review.md)

// H1, M2: a request must name a route its kind uses, and a native report travels only with the native route.
func TestRouteMismatchDenied(t *testing.T) {
	b := v2Broker(t, wire.RouteCertified)
	args := "/S"
	legacy := autoRule(1, "device", 42, digestA, args)
	for name, mut := range map[string]func(*evalRequest){
		"native report, no route":      func(r *evalRequest) { r.Route = "" },
		"native report, managed route": func(r *evalRequest) { r.Route = wire.RouteManagedLaunch },
	} {
		req := nativeFileReq(wire.PromptProgram, digestA, &args, true)
		mut(&req)
		if res := evaluate(testDevice(), b, testConfig(legacy), req, time.Now()); res.Action != "deny" || res.ReasonCode != "bad_request" {
			t.Fatalf("%s: %+v", name, res)
		}
	}
	// A com_class report on a device with the native route off, without a route: denied, never support approval.
	com := nativeEvalReq(wire.EvidenceUnidentified, wire.PromptComClass, nil)
	com.Route = ""
	if res := evaluate(testDevice(), v2Broker(t, wire.RouteOff), testConfig(), com, time.Now()); res.Action != "deny" {
		t.Fatalf("com_class without a route: %+v", res)
	}
	// A route the kind does not use.
	for _, tc := range []struct {
		kind  string
		route wire.Route
	}{{"app", wire.RouteFixedTask}, {"app", wire.RouteTechnicianLogin}, {"task", wire.RouteManagedLaunch},
		{"task", wire.RouteNativeUAC}, {"techmode_launch", wire.RouteNativeUAC}, {"techmode", wire.RouteFixedTask}} {
		req := appReq(cleanEvidence(digestA, ""))
		req.Kind, req.Route = tc.kind, tc.route
		if tc.kind == "task" {
			req = evalRequest{Kind: "task", ItemID: "c-3", RequesterSID: userSID, Route: tc.route}
		}
		if res := evaluate(testDevice(), b, testConfig(), req, time.Now()); res.ReasonCode != "bad_request" {
			t.Errorf("%s on %s: %+v", tc.kind, tc.route, res)
		}
	}
	// The kind's own route still works.
	if res := evaluate(testDevice(), b, testConfig(), evalRequest{Kind: "task", ItemID: "c-3", RequesterSID: userSID, Route: wire.RouteFixedTask}, time.Now()); res.Action == "deny" {
		t.Fatalf("task on fixed_task: %+v", res)
	}
}

// A Technician Mode launch of a task item runs on the fixed task route (docs/jit-admin.md, Technician Mode launches):
// evaluation accepts it, a restricting techmode_launch rule covers it whatever its routes list, and an approving one
// only when it lists fixed_task (U18).
func TestTechmodeLaunchTaskRoute(t *testing.T) {
	b := v2Broker(t, wire.RouteCertified)
	var item catalogItem
	for _, c := range testConfig().Catalog {
		if c.ItemID == "c-3" {
			item = c
		}
	}
	if item.Kind != "task" {
		t.Fatalf("the test catalog has no task item c-3: %+v", item)
	}
	req := evalRequest{Kind: "techmode_launch", ItemID: "c-3", RequesterSID: userSID, Route: wire.RouteFixedTask, CollectedAt: time.Now()}
	if res := evaluate(testDevice(), b, testConfig(), req, time.Now()); res.Action == "deny" {
		t.Fatalf("a Technician Mode launch of a task item on fixed_task: %+v", res)
	}
	onNative := req
	onNative.Route = wire.RouteNativeUAC
	if res := evaluate(testDevice(), b, testConfig(), onNative, time.Now()); res.ReasonCode != "bad_request" {
		t.Fatalf("a Technician Mode launch on the native route: %+v", res)
	}
	rule := Rule{ID: 11, Revision: 1, Name: "tm", ScopeType: "device", ScopeID: 42, Kind: "techmode_launch", Action: "support_approval",
		Match: RuleMatch{ItemIDs: []string{"c-3"}}, ItemHashes: map[string]string{"c-3": item.contentHash()}}
	norm := rule
	if err := norm.normalize(); err != nil || !slices.Equal(norm.Routes, []wire.Route{wire.RouteManagedLaunch}) {
		t.Fatalf("techmode_launch rule without routes: %v %v", norm.Routes, err)
	}
	norm.Routes = []wire.Route{wire.RouteFixedTask}
	if err := norm.normalize(); err != nil {
		t.Fatalf("a techmode_launch rule on fixed_task refused: %v", err)
	}
	if res := evaluate(testDevice(), b, testConfig(rule), req, time.Now()); res.RuleID == rule.ID {
		t.Fatalf("a techmode_launch rule without fixed_task decided a task launch: %+v", res)
	}
	opted := rule
	opted.Routes = []wire.Route{wire.RouteFixedTask}
	if res := evaluate(testDevice(), b, testConfig(opted), req, time.Now()); res.RuleID != rule.ID {
		t.Fatalf("a techmode_launch rule listing fixed_task did not decide a task launch: %+v", res)
	}
	deny := rule
	deny.Action = "deny"
	if res := evaluate(testDevice(), b, testConfig(deny), req, time.Now()); res.Action != "deny" || res.RuleID != rule.ID {
		t.Fatalf("a techmode_launch deny on a task launch: %+v", res)
	}
}

// M3: deny and security review apply to every route of the rule's kind, whatever its routes list.
func TestRestrictingRulesCoverEveryRoute(t *testing.T) {
	b := v2Broker(t, wire.RouteCertified)
	args := "/S"
	native := nativeFileReq(wire.PromptProgram, digestA, &args, true)
	for _, routes := range [][]wire.Route{nil, {}, {wire.RouteManagedLaunch}} {
		deny := Rule{ID: 9, Revision: 1, Name: "no", ScopeType: "global", Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestA}}, Routes: routes}
		if res := evaluate(testDevice(), b, testConfig(deny), native, time.Now()); res.Action != "deny" || res.RuleID != 9 {
			t.Fatalf("deny with routes %v on a native prompt: %+v", routes, res)
		}
		review := deny
		review.Action = "security_review"
		res := evaluate(testDevice(), b, testConfig(review), native, time.Now())
		if res.Action != "security_review" || !contains(res.Flags, "security_review") {
			t.Fatalf("security review with routes %v on a native prompt: %+v", routes, res)
		}
	}
	// A deny listing only the native route still denies a managed launch of the same file.
	deny := Rule{ID: 9, Revision: 1, Name: "no", ScopeType: "global", Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestA}},
		Routes: []wire.Route{wire.RouteNativeUAC}}
	if res := evaluate(testDevice(), b, testConfig(deny, autoRule(1, "device", 42, digestA, "")), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "deny" {
		t.Fatalf("native-only deny on a managed launch: %+v", res)
	}
	// Actions that can approve still opt in (U18).
	support := Rule{ID: 10, Revision: 1, Name: "s", ScopeType: "global", Kind: "app", Action: "support_approval", Match: RuleMatch{SHA256: []string{digestA}}}
	if res := evaluate(testDevice(), b, testConfig(support), native, time.Now()); res.RuleID != 0 {
		t.Fatalf("legacy support rule on a native prompt: %+v", res)
	}
}

// M4: an unknown action reads as deny, so it never masks a deny or a review.
func TestUnknownActionDenies(t *testing.T) {
	odd := ruleWithAction(1, "allow", 0, "none", false)
	deny := ruleWithAction(2, "deny", 0, "none", false)
	if res := evaluate(testDevice(), testBroker(), testConfig(odd, deny), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "deny" {
		t.Fatalf("allow before deny: %+v", res)
	}
	empty := ruleWithAction(1, "", 0, "none", false)
	review := ruleWithAction(2, "security_review", 0, "none", false)
	if res := evaluate(testDevice(), testBroker(), testConfig(empty, review), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "deny" {
		t.Fatalf("empty action before review: %+v", res)
	}
	alone := ruleWithAction(3, "allow", 0, "none", false)
	if res := evaluate(testDevice(), testBroker(), testConfig(alone), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "deny" || res.RuleID != 3 {
		t.Fatalf("unknown action alone: %+v", res)
	}
}

// M1, after the rerun ruling: a location_from_requester report whose file the server cannot see passing every check
// keeps the failing step's reason, so native_displayed: deny refuses it.
func TestLocationFromRequesterUnderDisplayedDeny(t *testing.T) {
	b := v2Broker(t, wire.RouteCertified)
	args := "/S"
	cfg := testConfig()
	cfg.Settings.NativeDisplayed = wire.NativeDisplayedDeny
	yes := true
	for name, mut := range map[string]func(*evalRequest){
		"not protected":   func(r *evalRequest) { r.Evidence.Location.Protected = false },
		"owner allowance": func(r *evalRequest) { r.Evidence.Location.OwnerAllowance = &yes },
		"staged":          func(r *evalRequest) { r.Evidence.Location.Staged = true },
		"installer":       func(r *evalRequest) { r.Native.Observation.Kind = wire.PromptInstallerPackage },
		"no evidence":     func(r *evalRequest) { r.Evidence, r.SHA256 = nil, "" },
	} {
		req := nativeFileReq(wire.PromptProgram, digestA, &args, true)
		mut(&req)
		if res := evaluate(testDevice(), b, cfg, req, time.Now()); res.ReasonCode != "program_unexamined" {
			t.Fatalf("%s: %+v", name, res)
		}
	}
	if res := evaluate(testDevice(), b, cfg, nativeFileReq(wire.PromptProgram, digestA, &args, true), time.Now()); res.Action == "deny" {
		t.Fatalf("a location_from_requester prompt was refused: %+v", res)
	}
}

// L1: an override bound needs at least three parts, and a stored bound that cannot be read applies the override.
func TestOverrideBoundsFailClosed(t *testing.T) {
	if why := validOverride(wire.RouteOverride{Route: wire.RouteNativeUAC, MinBuild: strp("26200")}); why == "" {
		t.Fatal("a two-part-less bound was accepted")
	}
	for _, bound := range []string{"26200", "garbage", "10.0"} {
		o := []wire.RouteOverride{{Route: wire.RouteNativeUAC, MinBuild: strp(bound)}}
		if matchingOverride(o, wire.RouteNativeUAC, "10.0.26200.7840") == nil {
			t.Errorf("stored bound %q skipped the override", bound)
		}
	}
}

// ---------------------------------------------------------------- second review pass (N1 to N4)

// N1: a rule with an unknown action reads as deny and cannot be overridden into an approval.
func TestUnknownActionNotOverridden(t *testing.T) {
	odd := ruleWithAction(1, "allow", 0, "none", false)
	odd.ScopeType, odd.ScopeID = "client", 7
	narrow := ruleWithAction(2, "auto_approve", 0, "none", false)
	narrow.OverridesRuleID = &odd.ID
	if res := evaluate(testDevice(), testBroker(), testConfig(odd, narrow), appReq(cleanEvidence(digestA, "")), time.Now()); res.Action != "deny" {
		t.Fatalf("override of an unknown action: %+v", res)
	}
}

// N3: a restricting rule with arguments_exact still matches a native prompt that showed no command line.
func TestRestrictingRuleWithoutCommandLine(t *testing.T) {
	b := v2Broker(t, wire.RouteCertified)
	noArgs := nativeFileReq(wire.PromptProgram, digestA, nil, true)
	for _, action := range []string{"deny", "security_review"} {
		r := Rule{ID: 9, Revision: 1, Name: "r", ScopeType: "global", Kind: "app", Action: action,
			Match: RuleMatch{SHA256: []string{digestA}, ArgumentsExact: strp("/S")}}
		if res := evaluate(testDevice(), b, testConfig(r), noArgs, time.Now()); res.Action != action || res.RuleID != 9 {
			t.Fatalf("%s without a command line: %+v", action, res)
		}
	}
	// A rule that can approve does not match without a command line.
	if res := evaluate(testDevice(), b, testConfig(nativeRule(1, digestA, "/S", wire.RouteNativeUAC)), noArgs, time.Now()); res.RuleID != 0 {
		t.Fatalf("approving rule without a command line: %+v", res)
	}
	// Shown and different: the restricting rule does not match (the arguments are another operation).
	other := "/other"
	deny := Rule{ID: 9, Revision: 1, Name: "r", ScopeType: "global", Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestA}, ArgumentsExact: strp("/S")}}
	if res := evaluate(testDevice(), b, testConfig(deny), nativeFileReq(wire.PromptProgram, digestA, &other, true), time.Now()); res.Action == "deny" {
		t.Fatalf("other arguments: %+v", res)
	}
}

// N4: a request of an unknown kind is denied, never taken for a managed launch.
func TestUnknownKindDenied(t *testing.T) {
	for _, kind := range []string{"", "shell", "App"} {
		req := appReq(cleanEvidence(digestA, ""))
		req.Kind = kind
		if res := evaluate(testDevice(), testBroker(), testConfig(autoRule(1, "device", 42, digestA, "")), req, time.Now()); res.ReasonCode != "bad_request" {
			t.Errorf("kind %q: %+v", kind, res)
		}
	}
}

// ---------------------------------------------------------------- match.path (contract 6653d4b)

func TestRulePathNormalize(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Program Files\Contoso\setup.exe`:     `C:\Program Files\Contoso\setup.exe`,
		`c:/Program Files/Contoso/setup.exe`:     `c:\Program Files\Contoso\setup.exe`,
		`\\?\C:\Program Files\Contoso\setup.exe`: `C:\Program Files\Contoso\setup.exe`,
		`C:\Tools\x.exe\`:                        `C:\Tools\x.exe`,
	} {
		if got, err := normalizeRulePath(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", `setup.exe`, `\\server\share\x.exe`, `\\?\UNC\server\share\x.exe`, `C:`, `C:\`,
		`C:\Tools\..\Windows\cmd.exe`, `C:\Tools\.\x.exe`, `C:\Tools\*.exe`, `C:\Tools\x?.exe`, `C:\Tools\\x.exe`,
		`1:\x.exe`, `C:\Tools\x` + "\x00" + `.exe`, `C:\Tools\a:b.exe`} {
		if got, err := normalizeRulePath(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
	// Restricting rules refuse it; rules that can approve accept and normalize it.
	for _, action := range []string{"deny", "security_review"} {
		r := Rule{Name: "r", ScopeType: "global", Kind: "app", Action: action, Match: RuleMatch{SHA256: []string{digestA}, Path: strp(nativePath)}}
		if err := r.normalize(); err == nil {
			t.Errorf("%s with match.path accepted", action)
		}
	}
	r := autoRule(0, "device", 42, digestA, "")
	r.Match.Path = strp(`c:/program files/contoso/setup.exe`)
	if err := r.normalize(); err != nil || *r.Match.Path != `c:\program files\contoso\setup.exe` {
		t.Fatalf("normalize: %v %v", err, derefS(r.Match.Path))
	}
}

func TestRulePathMatching(t *testing.T) {
	r := autoRule(1, "device", 42, digestA, "")
	r.Match.Path = strp(`c:\program files\contoso\SETUP.exe`) // case is ignored
	e := cleanEvidence(digestA, "")
	e.PathFinal = `\\?\C:\Program Files\Contoso\setup.exe`
	if res := evaluate(testDevice(), testBroker(), testConfig(r), appReq(e), time.Now()); res.Action != "auto_approve" {
		t.Fatalf("same path, other case: %+v", res)
	}
	e.PathFinal = `C:\Users\pat\Downloads\setup.exe`
	if res := evaluate(testDevice(), testBroker(), testConfig(r), appReq(e), time.Now()); res.RuleID != 0 || !traced(res, "path differs") {
		t.Fatalf("other path: %+v", res)
	}
	// It never matches alone: the digest must match too.
	e = cleanEvidence(digestB, "")
	e.PathFinal = `C:\Program Files\Contoso\setup.exe`
	if res := evaluate(testDevice(), testBroker(), testConfig(r), appReq(e), time.Now()); res.RuleID != 0 {
		t.Fatalf("path alone: %+v", res)
	}
	// No file evidence: no path to compare.
	task := Rule{ID: 2, Revision: 1, Name: "t", ScopeType: "global", Kind: "task", Action: "support_approval", Match: RuleMatch{ItemIDs: []string{"c-3"}, Path: strp(nativePath)}}
	if res := evaluate(testDevice(), testBroker(), testConfig(task), evalRequest{Kind: "task", ItemID: "c-3", RequesterSID: userSID}, time.Now()); res.RuleID != 0 {
		t.Fatalf("path without evidence: %+v", res)
	}
}

func TestBundlePath(t *testing.T) {
	b := withAutoRules(v2Broker(t, wire.RouteCertified), true)
	withPath := nativeRule(1, digestA, "/S", wire.RouteManagedLaunch, wire.RouteNativeUAC)
	managed := autoRule(2, "device", 42, digestB, "")
	cfg := testConfig(withPath, managed)
	if buildPolicyV2(testDevice(), b, cfg).Settings.NativeOtherProviders {
		t.Fatal("other sign-in add-ons are allowed by default")
	}
	cfg.Settings.NativeOtherProviders = true
	p := buildPolicyV2(testDevice(), b, cfg)
	if !p.Settings.NativeOtherProviders {
		t.Fatal("the bundle leaves out native_other_providers")
	}
	if len(p.AutoRules) != 2 {
		t.Fatalf("rules %+v", p.AutoRules)
	}
	for _, r := range p.AutoRules {
		// The native route never travels, whatever the device reports (gate review C1 and its rerun ruling).
		if slices.Contains(r.Routes, wire.RouteNativeUAC) {
			t.Fatalf("%s carries the native route: %+v", r.ID, r.Routes)
		}
		switch r.ID {
		case "r-1":
			if r.Match.Path == nil || *r.Match.Path != nativePath {
				t.Fatalf("r-1: %+v", r)
			}
		case "r-2":
			if r.Match.Path != nil {
				t.Fatalf("r-2 path: %+v", r.Match)
			}
		}
	}
	raw, _ := json.Marshal(p.AutoRules[1].Match)
	if !strings.Contains(string(raw), `"path":null`) {
		t.Fatalf("path not written when unused: %s", raw)
	}
	// A rule only for the native route does not travel at all.
	if p := buildPolicyV2(testDevice(), b, testConfig(nativeRule(3, digestA, "/S", wire.RouteNativeUAC))); len(p.AutoRules) != 0 {
		t.Fatalf("native only: %+v", p.AutoRules)
	}
}

// TestRuleWorkingDir: review C19. An application rule that can approve may name a working folder; it is normalized on
// save, compared as the broker compares it, and sent in the bundle (null when the rule names none).
func TestRuleWorkingDir(t *testing.T) {
	// Save: normalized like a path; refused on restricting rules, task rules, and anything not a full folder path.
	r := autoRule(0, "device", 42, digestA, "")
	r.WorkingDir = strp(`c:/Tools/Contoso/`)
	if err := r.normalize(); err != nil || derefS(r.WorkingDir) != `c:\Tools\Contoso` {
		t.Fatalf("normalize: %v %q", err, derefS(r.WorkingDir))
	}
	r.WorkingDir = strp("")
	if err := r.normalize(); err != nil || r.WorkingDir != nil {
		t.Fatalf("an empty working_dir is none: %v %v", err, r.WorkingDir)
	}
	for _, bad := range []string{`Tools`, `C:\`, `C:\Tools\..\Windows`, `C:\Tools\*`, `\server\share`} {
		r := autoRule(0, "device", 42, digestA, "")
		r.WorkingDir = strp(bad)
		if err := r.normalize(); err == nil {
			t.Errorf("working_dir %q accepted", bad)
		}
	}
	for _, action := range []string{"deny", "security_review"} {
		r := Rule{Name: "r", ScopeType: "global", Kind: "app", Action: action, Match: RuleMatch{SHA256: []string{digestA}}, WorkingDir: strp(`C:\Tools`)}
		if err := r.normalize(); err == nil {
			t.Errorf("%s with working_dir accepted", action)
		}
	}
	task := Rule{Name: "t", ScopeType: "global", Kind: "task", Action: "auto_approve", Match: RuleMatch{ItemIDs: []string{"c-3"}}, WorkingDir: strp(`C:\Tools`)}
	if err := task.normalize(); err == nil {
		t.Errorf("a task rule with working_dir accepted")
	}
	// The content hash of a rule without a working folder is what it was before the field existed.
	plain := autoRule(5, "device", 42, digestA, "/S")
	body, _ := json.Marshal(plain)
	if strings.Contains(string(body), "working_dir") {
		t.Fatalf("a rule without a working folder writes the field: %s", body)
	}

	// Matching, as the broker: the rule's folder (ASCII case ignored); a request without one runs in the program's own.
	withDir := autoRule(1, "device", 42, digestA, "")
	withDir.WorkingDir = strp(`C:\Tools\Contoso`)
	e := cleanEvidence(digestA, "")
	for dir, want := range map[string]bool{`c:\tools\CONTOSO`: true, "": true, `C:\Tools\Other`: false, `C:\Tools\Contoso\Sub`: false} {
		e.WorkingDir = dir
		res := evaluate(testDevice(), testBroker(), testConfig(withDir), appReq(e), time.Now())
		if got := res.Action == "auto_approve"; got != want {
			t.Errorf("working folder %q: %+v", dir, res)
		}
		if !want && (res.Action != "support_approval" || res.RuleID != withDir.ID || !traced(res, "does not allow the working folder")) {
			t.Errorf("working folder %q: not a technician's decision under the rule, or no trace of why: %+v", dir, res)
		}
	}
	// Only ASCII case is ignored, as on the broker: a Kelvin sign is not a K.
	kit := autoRule(3, "device", 42, digestA, "")
	kit.WorkingDir = strp(`C:\Tools\Kit`)
	e.WorkingDir = `C:\Tools\` + "\u212A" + `it`
	if res := evaluate(testDevice(), testBroker(), testConfig(kit), appReq(e), time.Now()); res.Action == "auto_approve" {
		t.Fatalf("a Unicode case fold matched the working folder: %+v", res)
	}
	// A rule that can approve and names no working folder allows only the program's own, as on the device (review
	// W1T3a-L3): it approves a request that names none without a technician, and no request that names one, the
	// program's own folder included (the device sends that to the server too, and a technician decides). It still
	// applies to such a request, as support approval with its limits (review W1T3d2-L1). Naming a folder in the rule
	// adds that folder; it never takes access away.
	eo := cleanEvidence(digestA, "/S")
	eo.PathFinal = `C:\Tools\Other\setup.exe`
	confirm := plain
	confirm.ID, confirm.Action = 6, "user_confirm"
	plainDir := plain
	plainDir.WorkingDir = strp(`C:\Tools\Contoso`)
	for _, c := range []struct {
		name string
		rule Rule
		dir  string
		want string
	}{
		{"no folder in the rule, none asked (the program's own)", plain, "", "auto_approve"},
		{"no folder in the rule, another asked", plain, `C:\Tools\Contoso`, ""},
		{"no folder in the rule, the program's own named", plain, `C:\Tools\Other`, ""},
		{"user_confirm, no folder in the rule, another asked", confirm, `C:\Tools\Contoso`, ""},
		{"user_confirm, no folder in the rule, none asked", confirm, "", "user_confirm"},
		{"the folder the rule lists", plainDir, `C:\Tools\Contoso`, "auto_approve"},
		{"a rule with a folder, none asked", plainDir, "", "auto_approve"},
	} {
		eo.WorkingDir = c.dir
		res := evaluate(testDevice(), testBroker(), testConfig(c.rule), appReq(eo), time.Now())
		if c.want != "" && res.Action != c.want {
			t.Errorf("%s: %+v", c.name, res)
		}
		if c.want == "" && (res.Action != "support_approval" || res.RuleID != c.rule.ID || !traced(res, "does not allow the working folder")) {
			t.Errorf("%s: not a technician's decision under the rule, or no trace of why: %+v", c.name, res)
		}
	}
	// A restricting rule is not narrowed: a deny rule without a folder still denies a request that names one.
	deny := Rule{ID: 7, Revision: 1, Name: "d", ScopeType: "device", ScopeID: 42, Kind: "app", Action: "deny", Match: RuleMatch{SHA256: []string{digestA}}}
	eo.WorkingDir = `C:\Tools\Contoso`
	if res := evaluate(testDevice(), testBroker(), testConfig(deny), appReq(eo), time.Now()); res.Action != "deny" {
		t.Fatalf("a deny rule with a working folder asked: %+v", res)
	}

	// The bundle carries it, and null for a rule that names none.
	b := withAutoRules(v2Broker(t, wire.RouteCertified), true)
	p := buildPolicyV2(testDevice(), b, testConfig(withDir, autoRule(2, "device", 42, digestB, "")))
	if len(p.AutoRules) != 2 {
		t.Fatalf("rules %+v", p.AutoRules)
	}
	for _, ar := range p.AutoRules {
		switch ar.ID {
		case "r-1":
			if derefS(ar.WorkingDir) != `C:\Tools\Contoso` {
				t.Fatalf("r-1 working_dir: %v", ar.WorkingDir)
			}
		case "r-2":
			if ar.WorkingDir != nil {
				t.Fatalf("r-2 working_dir: %v", *ar.WorkingDir)
			}
			raw, _ := json.Marshal(ar)
			if !strings.Contains(string(raw), `"working_dir":null`) {
				t.Fatalf("working_dir not written when unused: %s", raw)
			}
		}
	}
}

// TestWidestBundleIsUpperBound: the size check's widest device (everyScope) counts rules as they could become with no
// save it sees (review W1T3-L2): a rule that starts later, a rule another rule holds back, a digest VirusTotal flags,
// and each deny rule's message with the client's denied_text. A real device's bundle leaves all of them out.
func TestWidestBundleIsUpperBound(t *testing.T) {
	digestC, digestD, digestE := strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)
	now := time.Now()
	later := now.Add(24 * time.Hour)
	ended := now.Add(-time.Hour)
	future := autoRule(1, "client", 7, digestA, "")
	future.EffectiveFrom = &later
	over := autoRule(2, "client", 7, digestB, "")
	over.EffectiveUntil = &ended
	held := autoRule(3, "client", 7, digestC, "")
	holder := Rule{ID: 4, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "app", Action: "deny", UserMessage: "Own.",
		Match: RuleMatch{SHA256: []string{digestC}}}
	flagged := autoRule(5, "client", 7, digestD, "")
	cfg := testConfig(future, over, held, holder, flagged)
	cfg.Settings.DeniedText = "Ask IT."
	cfg.VTFlagged = map[string]bool{digestD: true}
	ids := func(p wire.Policy) (rules []string, denyMsg string) {
		for _, r := range p.AutoRules {
			rules = append(rules, r.ID)
		}
		for _, h := range p.HardDenies {
			if h.ID == "r-4" {
				denyMsg = h.UserMessage
			}
		}
		return
	}
	if rules, msg := ids(buildPolicyV2(testDevice(), testBroker(), cfg)); len(rules) != 0 || msg != "Own." {
		t.Fatalf("a device's bundle: rules %v, deny message %q", rules, msg)
	}
	widest := &deviceCtx{ID: 1 << 40, ClientID: 7, ClientName: "Contoso", everyScope: true}
	rules, msg := ids(buildPolicyV2(widest, testBroker(), cfg))
	if !slices.Equal(rules, []string{"r-1", "r-3", "r-5"}) || msg != "Own.Ask IT." {
		t.Fatalf("the widest bundle: rules %v (want r-1, r-3, r-5; an ended rule never counts), deny message %q", rules, msg)
	}
	// A deny rule that starts later counts in the widest bundle only.
	laterDeny := Rule{ID: 6, Revision: 1, ScopeType: "client", ScopeID: 7, Kind: "app", Action: "deny", EffectiveFrom: &later,
		Match: RuleMatch{SHA256: []string{digestE}}}
	has := func(d *deviceCtx) bool {
		return slices.ContainsFunc(buildPolicyV2(d, testBroker(), testConfig(laterDeny)).HardDenies, func(h wire.HardDeny) bool { return h.ID == "r-6" })
	}
	if has(testDevice()) || !has(widest) {
		t.Fatalf("a deny rule that starts later: device %v, widest %v", has(testDevice()), has(widest))
	}
}

// A lab certification build (its report's matrix_rev carries "-lab") is refused unless the server allows lab builds:
// it is treated as a broker that needs an update, every route shows lab_build, and its matrix_rev stays visible
// (review B1).
func TestLabBuildRefused(t *testing.T) {
	t.Cleanup(func() { labBuildsAllowed.Store(false) })
	for rev, lab := range map[string]bool{"2026.12.1": false, "": false, "2026.12.1-lab": true, "2026.12.1-LAB": true, "2027.1.2-lab2": true} {
		if isLabRev(rev) != lab {
			t.Errorf("isLabRev(%q) = %v", rev, !lab)
		}
	}
	// "-lab" past the 64-character cut is still a lab build (review W1B1-N2).
	for _, rev := range []string{strings.Repeat("9", 70) + "-lab", strings.Repeat("9", 61) + "-lab", "2026.12.1-lab"} {
		rep := v2Broker(t, wire.RouteCertified).Report
		rep.MatrixRev = rev
		raw, _ := json.Marshal(rep)
		var c wire.Capabilities
		if err := json.Unmarshal(sanitizeCapsRaw(raw), &c); err != nil || !isLabRev(c.MatrixRev) || len(c.MatrixRev) > 64 {
			t.Errorf("sanitized lab matrix_rev %q: %q %v", rev, c.MatrixRev, err)
		}
	}
	b := v2Broker(t, wire.RouteCertified)
	b.Report.MatrixRev = "2026.12.1-lab"
	labBuildsAllowed.Store(false)
	if !b.labBuild() || !b.labRefused() || !b.updateRequired() || b.moduleRefusal() != routeReasonLab || refusedModuleText(b) == refusedModuleText(testBroker()) {
		t.Fatalf("refused lab build: lab %v refused %v update %v refusal %q", b.labBuild(), b.labRefused(), b.updateRequired(), b.moduleRefusal())
	}
	for _, rt := range wire.Routes {
		if st, why := routeState(b, rt, nil); st != wire.RouteUnsupported || why != routeReasonLab {
			t.Errorf("lab build %s: %s %s", rt, st, why)
		}
	}
	if b.report().MatrixRev != "2026.12.1-lab" {
		t.Fatalf("the refused lab build's matrix_rev is not shown: %q", b.report().MatrixRev)
	}
	if res := evaluate(testDevice(), b, testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode != "update_required" {
		t.Fatalf("lab build: %+v", res)
	}
	bv := brokerV2{Proto: wire.Proto, Caps: b.Report, CapsOK: true, Lab: labRefusedRev(b.Report.MatrixRev)}
	if _, ok := bv.certified(wire.RouteManagedLaunch); ok || !bv.needsUpdate() || !strings.Contains(bv.refusalText(), "lab") {
		t.Fatalf("lab build under the lock: certified %v, needs update %v, %q", ok, bv.needsUpdate(), bv.refusalText())
	}
	// A proto 1 broker stays update_required whatever it reported.
	old := v2Broker(t, wire.RouteCertified)
	old.Proto, old.Report.MatrixRev = 1, "2026.12.1-lab"
	if old.moduleRefusal() != routeReasonUpdate {
		t.Fatalf("proto 1 lab build: %q", old.moduleRefusal())
	}
	// Allowed (the lab server): the lab build is used like a release build.
	labBuildsAllowed.Store(true)
	if !b.labBuild() || b.labRefused() || b.updateRequired() || b.moduleRefusal() != "" {
		t.Fatalf("allowed lab build: refused %v update %v refusal %q", b.labRefused(), b.updateRequired(), b.moduleRefusal())
	}
	if st, _ := routeState(b, wire.RouteManagedLaunch, nil); st != wire.RouteCertified {
		t.Fatalf("allowed lab build: managed_launch %s", st)
	}
	if res := evaluate(testDevice(), b, testConfig(), appReq(cleanEvidence(digestA, "")), time.Now()); res.ReasonCode == "update_required" {
		t.Fatalf("allowed lab build: %+v", res)
	}
	bv.Lab = labRefusedRev(b.Report.MatrixRev)
	if _, ok := bv.certified(wire.RouteManagedLaunch); !ok || bv.needsUpdate() {
		t.Fatal("allowed lab build under the lock")
	}
}

// A working folder the request names never takes a rule out of the evaluation (review W1T3d2-L1): a rule that does not
// allow it loses only its power to approve without a technician, and keeps its rank and its limits. Evaluated over
// whole rule sets, since the folder decided which rules applied before.
func TestRuleWorkingDirCombined(t *testing.T) {
	const folder = `C:\Tools\Contoso`
	// Rule 1: global, automatic, names the folder, one hour.
	autoDir := func() Rule {
		r := autoRule(1, "global", 0, digestA, "")
		r.WorkingDir, r.MaxSeconds = strp(folder), 3600
		return r
	}
	// Rule 2: at the device's client, names no folder.
	clientRule := func(action string, maxS int) Rule {
		r := autoRule(2, "client", 7, digestA, "")
		r.Action, r.MaxSeconds = action, maxS
		return r
	}
	withFolder := func(r Rule, dir string) Rule { r.WorkingDir = strp(dir); return r }
	for _, c := range []struct {
		name  string
		rules []Rule
		dir   string
		want  string
		maxS  int
		ruleN int64
	}{
		// Fable's table, rows 1 to 5.
		{"auto (folder) + support_approval, no folder named", []Rule{autoDir(), clientRule("support_approval", 0)}, "", "support_approval", 0, 2},
		{"auto (folder) + support_approval, the folder named", []Rule{autoDir(), clientRule("support_approval", 0)}, folder, "support_approval", 0, 2},
		// The user_confirm rule allows only the program's own folder, so for this request it sends it to a technician,
		// which is stricter than asking the user; it never approves automatically.
		{"auto (folder) + user_confirm, the folder named", []Rule{autoDir(), clientRule("user_confirm", 0)}, folder, "support_approval", 0, 0},
		{"auto (folder, 3600 s) + auto (300 s), the folder named", []Rule{autoDir(), clientRule("auto_approve", 300)}, folder, "support_approval", 300, 0},
		{"support_approval (300 s) alone, the folder named", []Rule{clientRule("support_approval", 300)}, folder, "support_approval", 300, 2},
		// user_confirm over auto still asks the user when both allow the folder, or when none is named.
		{"auto (folder) + user_confirm (folder), the folder named", []Rule{autoDir(), withFolder(clientRule("user_confirm", 0), folder)}, folder, "user_confirm", 0, 2},
		{"auto (folder) + user_confirm, no folder named", []Rule{autoDir(), clientRule("user_confirm", 0)}, "", "user_confirm", 0, 2},
		// The 300 s cap holds when both rules approve automatically.
		{"auto (folder, 3600 s) + auto (folder, 300 s), the folder named", []Rule{autoDir(), withFolder(clientRule("auto_approve", 300), folder)}, folder, "auto_approve", 300, 0},
		{"auto (folder, 3600 s) + auto (300 s), no folder named", []Rule{autoDir(), clientRule("auto_approve", 300)}, "", "auto_approve", 300, 0},
		// A rule that names the folder still approves automatically when nothing stricter matches (its hour is capped by
		// the settings maximum, 1800 s here).
		{"auto (folder) alone, the folder named", []Rule{autoDir()}, folder, "auto_approve", 1800, 1},
		{"auto (folder) + support_approval for another program, the folder named", []Rule{autoDir(), {ID: 2, Revision: 1, Name: "o", ScopeType: "client",
			ScopeID: 7, Kind: "app", Action: "support_approval", ChildPolicy: "none", Match: RuleMatch{SHA256: []string{digestB}}}}, folder, "auto_approve", 1800, 1},
		// Restrictions are not narrowed by a folder.
		{"auto (folder) + deny, the folder named", []Rule{autoDir(), clientRule("deny", 0)}, folder, "deny", 0, 2},
		{"auto (folder) + security_review, the folder named", []Rule{autoDir(), clientRule("security_review", 0)}, folder, "security_review", 0, 2},
	} {
		e := cleanEvidence(digestA, "")
		e.WorkingDir = c.dir
		res := evaluate(testDevice(), testBroker(), testConfig(c.rules...), appReq(e), time.Now())
		if res.Action != c.want {
			t.Errorf("%s: %s, want %s: %+v", c.name, res.Action, c.want, res.Trace)
			continue
		}
		if c.maxS != 0 && res.MaxSeconds != c.maxS {
			t.Errorf("%s: %d s, want %d", c.name, res.MaxSeconds, c.maxS)
		}
		if c.ruleN != 0 && res.RuleID != c.ruleN {
			t.Errorf("%s: decided by rule %d, want %d", c.name, res.RuleID, c.ruleN)
		}
		if c.want != "deny" && len(res.Rules) != len(c.rules) && !strings.Contains(c.name, "another program") {
			t.Errorf("%s: a rule was left out: %v", c.name, res.Rules)
		}
	}

	// A local approval naming a rule that does not allow the folder does not stand; one naming a rule that does stands.
	now := time.Now()
	e := cleanEvidence(digestA, "")
	e.WorkingDir = folder
	plain := autoRule(5, "device", 42, digestA, "")
	cfg := testConfig(plain, withFolder(autoRule(6, "device", 42, digestA, ""), folder))
	if localRuleCurrent(cfg, json.RawMessage(`"r-5"`), 1, appReq(e), now) {
		t.Fatal("a local approval under a rule that does not allow the folder stands")
	}
	if !localRuleCurrent(cfg, json.RawMessage(`"r-6"`), 1, appReq(e), now) {
		t.Fatal("a local approval under the rule that names the folder does not stand")
	}
	e.WorkingDir = ""
	if !localRuleCurrent(cfg, json.RawMessage(`"r-5"`), 1, appReq(e), now) {
		t.Fatal("a local approval in the program's own folder does not stand")
	}
}
