package jit

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

// certifiedCaps is a capability report v2 with every route certified under its own identity.
func certifiedCaps() wire.Capabilities {
	auto := wire.ContinuationAuto
	rep := func(id wire.Identity) wire.RouteReport {
		return wire.RouteReport{State: wire.RouteCertified, AdapterRev: 1, Identity: id}
	}
	c := wire.Capabilities{V: wire.CapabilitiesVersion}
	c.Routes.FixedTask = rep(wire.IdentityBrokerTask)
	c.Routes.ManagedLaunch = rep(wire.IdentityTempAccount)
	c.Routes.NativeUAC = rep(wire.IdentityTempAccount)
	c.Routes.NativeUAC.Continuation = &auto
	c.Routes.TechnicianLogin = rep(wire.IdentityTempLogin)
	return c
}

func TestCertified(t *testing.T) {
	routes := []wire.Route{wire.RouteFixedTask, wire.RouteManagedLaunch, wire.RouteNativeUAC, wire.RouteTechnicianLogin}
	bv := brokerV2{Proto: wire.Proto, Caps: certifiedCaps(), CapsOK: true}
	for _, r := range routes {
		if _, ok := bv.certified(r); !ok {
			t.Fatalf("%s: not certified", r)
		}
	}
	if _, ok := bv.certified(wire.Route("something_else")); ok {
		t.Fatalf("an unknown route is certified")
	}
	// Nothing is certified for a broker that needs an update (D31) or a report that did not parse.
	for _, b := range []brokerV2{{Proto: 1, Caps: certifiedCaps(), CapsOK: true}, {Proto: wire.Proto, Caps: certifiedCaps()}} {
		for _, r := range routes {
			if _, ok := b.certified(r); ok {
				t.Fatalf("%s certified for proto %d, parsed %v", r, b.Proto, b.CapsOK)
			}
		}
	}
	// A route under another identity, without an adapter revision, or in any state but certified is not certified.
	for name, edit := range map[string]func(*wire.Capabilities){
		"identity":    func(c *wire.Capabilities) { c.Routes.FixedTask.Identity = wire.IdentityTempAccount },
		"adapter_rev": func(c *wire.Capabilities) { c.Routes.FixedTask.AdapterRev = 0 },
		"handoff":     func(c *wire.Capabilities) { c.Routes.FixedTask.State = wire.RouteHandoff },
		"off":         func(c *wire.Capabilities) { c.Routes.FixedTask.State = wire.RouteOff },
	} {
		c := certifiedCaps()
		edit(&c)
		if _, ok := (brokerV2{Proto: wire.Proto, Caps: c, CapsOK: true}).certified(wire.RouteFixedTask); ok {
			t.Fatalf("%s: still certified", name)
		}
	}
	// The native route never enforces a child policy; the others only under strict enforcement.
	c := certifiedCaps()
	c.Providers.Enforcement.Strict = true
	strict := brokerV2{Proto: wire.Proto, Caps: c, CapsOK: true}
	if !strict.childPolicyEnforced(wire.RouteManagedLaunch) || strict.childPolicyEnforced(wire.RouteNativeUAC) || bv.childPolicyEnforced(wire.RouteManagedLaunch) {
		t.Fatalf("child policy enforcement is wrong")
	}
}

func TestSanitizeCapsRaw(t *testing.T) {
	c := certifiedCaps()
	c.MatrixRev = strings.Repeat("m", 200)
	for range 100 {
		c.Surfaces = append(c.Surfaces, wire.SurfaceRow{Surface: strings.Repeat("s", 300)})
	}
	raw, _ := json.Marshal(c)
	out := sanitizeCapsRaw(raw)
	// What the store keeps reads back through the policy code's reader as a readable v2 report.
	stored, v, ok := readCapabilities(out, brokerOS{})
	if !ok || v != 2 || stored.Routes.NativeUAC.State != wire.RouteCertified {
		t.Fatalf("the sanitized report does not read back: v %d ok %v", v, ok)
	}
	if len(stored.MatrixRev) != 64 || len(stored.Surfaces) != 64 || len(stored.Surfaces[0].Surface) != 64 {
		t.Fatalf("text not cut to size: %d, %d surfaces", len(stored.MatrixRev), len(stored.Surfaces))
	}
	if stored.Routes.NativeUAC.Continuation == nil || *stored.Routes.NativeUAC.Continuation != wire.ContinuationAuto {
		t.Fatalf("a v2 field was lost")
	}
	// Anything that is not a readable v2 report passes unchanged, for the store to mark unreadable.
	for name, b := range map[string][]byte{
		"version":   []byte(strings.Replace(string(raw), `"v":`+jsonInt(wire.CapabilitiesVersion), `"v":99`, 1)),
		"oversized": append(append([]byte(`{"v":2,"pad":"`), strings.Repeat("x", 70<<10)...), []byte(`"}`)...),
		"state":     []byte(strings.Replace(string(raw), `"state":"certified"`, `"state":"trusted"`, 1)),
		"flat":      []byte(`{"elevated_app":true,"task":true}`),
		"empty":     nil,
	} {
		if got := sanitizeCapsRaw(b); string(got) != string(b) {
			t.Fatalf("%s: changed", name)
		}
	}
	// An unknown authority value makes the stored report certify nothing (loadBrokerV2 reads it the same way).
	bad := []byte(strings.Replace(string(raw), `"identity":"broker_task"`, `"identity":"system"`, 1))
	if _, _, ok := readCapabilities(bad, brokerOS{}); ok {
		t.Fatalf("an unknown identity was read")
	}
}

func jsonInt(n int) string { b, _ := json.Marshal(n); return string(b) }

// nativeReq is a native prompt of class and kind, with the class reason path_not_shown and a verified publisher.
func nativeReq(class wire.EvidenceClass, kind wire.PromptKind) *wire.NativeRequest {
	return nativeReqR(class, kind, wire.ClassPathNotShown, true)
}

// nativeReqR is a native prompt with the class reason and publisher_verified given, and a location read from its
// details (without one, the server reads a displayed prompt as unidentified: nativeDetailsChecked).
func nativeReqR(class wire.EvidenceClass, kind wire.PromptKind, reason wire.ClassReason, verified bool) *wire.NativeRequest {
	return &wire.NativeRequest{EvidenceClass: class, ClassReason: &reason, Observation: wire.Observation{Kind: kind, PublisherVerified: &verified,
		Path: ptr(`C:\Program Files\Contoso\setup.exe`), DetailsOpened: true}, SentByUser: true}
}

// unreadDisplayed is the lab case (Fable's assessment ND-H1): reported displayed with the class reason path_not_shown,
// though nothing past the prompt's name was read: no location, no command line, kind unknown, details not opened.
func unreadDisplayed() *wire.NativeRequest {
	n := nativeReqR(wire.EvidenceDisplayed, wire.PromptUnknown, wire.ClassPathNotShown, false)
	n.Observation.PublisherVerified, n.Observation.Path, n.Observation.DetailsOpened = nil, nil, false
	return n
}

func TestNativeGuard(t *testing.T) {
	ls := defaultLifeSettings()
	tech := ls
	tech.NativeUnidentified, tech.NativeDisplayed = wire.NativeUnidentifiedTechnician, wire.NativeDisplayedTechnician
	deny := ls
	deny.NativeDisplayed = wire.NativeDisplayedDeny
	cases := []struct {
		name     string
		in       string
		n        *wire.NativeRequest
		ls       lifeSettings
		action   string
		code     string
		autoFlag bool
	}{
		{"com prompt", "support_approval", nativeReq(wire.EvidenceDisplayed, wire.PromptComClass), tech, "deny", "unsupported_route", false},
		{"com prompt auto", "auto_approve", nativeReq(wire.EvidenceDisplayed, wire.PromptComClass), tech, "deny", "unsupported_route", false},
		{"identified", "support_approval", nativeReq(wire.EvidenceIdentified, wire.PromptProgram), tech, "deny", "program_unidentified", false},
		{"no class reason", "support_approval", &wire.NativeRequest{EvidenceClass: wire.EvidenceDisplayed,
			Observation: wire.Observation{Kind: wire.PromptProgram}}, tech, "deny", "program_unidentified", false},
		{"unidentified by default", "support_approval", nativeReq(wire.EvidenceUnidentified, wire.PromptUnknown), ls, "deny", "program_unidentified", false},
		{"unidentified allowed", "support_approval", nativeReq(wire.EvidenceUnidentified, wire.PromptUnknown), tech, "support_approval", "", false},
		{"displayed by default", "support_approval", nativeReq(wire.EvidenceDisplayed, wire.PromptProgram), ls, "support_approval", "", false},
		{"displayed denied", "support_approval", nativeReq(wire.EvidenceDisplayed, wire.PromptProgram), deny, "deny", "program_unexamined", false},
		{"location_from_requester under deny", "support_approval", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram,
			wire.ClassLocationFromRequester, true), deny, "support_approval", "", false},
		{"publisher_inconsistent under deny", "support_approval", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram,
			wire.ClassPublisherInconsistent, true), deny, "deny", "program_unexamined", false},
		{"auto rule", "auto_approve", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, true), ls,
			"support_approval", "", true},
		{"user confirm", "user_confirm", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, true), ls,
			"support_approval", "", true},
		{"security review", "security_review", nativeReq(wire.EvidenceDisplayed, wire.PromptProgram), ls, "security_review", "", false},
		// A prompt whose details were not read is unidentified, whatever the broker reported (Fable's assessment ND-H1).
		{"details_not_read by default", "support_approval", nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassDetailsNotRead, false), ls,
			"deny", "program_unidentified", false},
		{"details_not_read allowed", "support_approval", nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassDetailsNotRead, false), tech,
			"support_approval", "", false},
		{"no location, reported displayed", "support_approval", unreadDisplayed(), ls, "deny", "program_unidentified", false},
		{"no location, reported displayed, allowed", "support_approval", unreadDisplayed(), tech, "support_approval", "", false},
		{"details_not_read, reported displayed", "support_approval", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassDetailsNotRead, true),
			ls, "deny", "program_unidentified", false},
	}
	for _, c := range cases {
		res := nativeGuard(EvalResult{Action: c.in}, c.n, c.ls)
		if res.Action != c.action || res.ReasonCode != c.code || slices.Contains(res.Flags, "auto_blocked") != c.autoFlag {
			t.Fatalf("%s: %s %q flags %v", c.name, res.Action, res.ReasonCode, res.Flags)
		}
		if res.Action == "deny" && res.UserMessage == "" {
			t.Fatalf("%s: a denial without a message", c.name)
		}
	}
	// A denial from the rules keeps its own reason.
	res := nativeGuard(EvalResult{Action: "deny", ReasonCode: "blocked_program"}, nativeReq(wire.EvidenceUnidentified, wire.PromptComClass), ls)
	if res.Action != "deny" || res.ReasonCode != "blocked_program" {
		t.Fatalf("a rule's denial changed: %+v", res)
	}
	// The settings cannot be read: displayed prompts are refused too.
	if s := strictLifeSettings(); s.NativeDisplayed != wire.NativeDisplayedDeny || s.NativeUnidentified != wire.NativeUnidentifiedDeny ||
		s.NativeAutoContinue != wire.NativeAutoContinueOff {
		t.Fatalf("strict settings: %+v", s)
	}
}

func TestNativeContinuation(t *testing.T) {
	on := defaultLifeSettings()
	on.NativeAutoContinue = wire.NativeAutoContinueOn
	bv := brokerV2{Proto: wire.Proto, Caps: certifiedCaps(), CapsOK: true}
	n := nativeReq(wire.EvidenceDisplayed, wire.PromptProgram)
	if got := nativeContinuation(on, bv, n); got != wire.ContinuationAuto {
		t.Fatalf("everything allows auto: %s", got)
	}
	userYes := wire.ContinuationUserYes
	noAuto := certifiedCaps()
	noAuto.Routes.NativeUAC.Continuation = &userYes
	noReport := certifiedCaps()
	noReport.Routes.NativeUAC.Continuation = nil
	uncertified := certifiedCaps()
	uncertified.Routes.NativeUAC.State = wire.RouteHandoff
	early := nativeReq(wire.EvidenceDisplayed, wire.PromptProgram)
	early.SentByUser = false
	for name, c := range map[string]struct {
		ls lifeSettings
		bv brokerV2
		n  *wire.NativeRequest
	}{
		"setting off":     {defaultLifeSettings(), bv, n},
		"device user_yes": {on, brokerV2{Proto: wire.Proto, Caps: noAuto, CapsOK: true}, n},
		"no report":       {on, brokerV2{Proto: wire.Proto, Caps: noReport, CapsOK: true}, n},
		"not certified":   {on, brokerV2{Proto: wire.Proto, Caps: uncertified, CapsOK: true}, n},
		"update required": {on, brokerV2{Proto: 1, Caps: certifiedCaps(), CapsOK: true}, n},
		"sent early":      {on, bv, early},
		"no request":      {on, bv, nil},
	} {
		if got := nativeContinuation(c.ls, c.bv, c.n); got != wire.ContinuationUserYes {
			t.Fatalf("%s: %s", name, got)
		}
	}
}

func TestNativeApprovable(t *testing.T) {
	ls := defaultLifeSettings()
	tech := ls
	tech.NativeUnidentified = wire.NativeUnidentifiedTechnician
	deny := ls
	deny.NativeDisplayed = wire.NativeDisplayedDeny
	status := func(err error) int {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he.Status
		}
		if err != nil {
			return -1
		}
		return 0
	}
	all := decideInput{AcknowledgeUnidentified: true, AcknowledgeNoVerifiedPublisher: true, AcknowledgePublisherInconsistent: true}
	unid := decideInput{AcknowledgeUnidentified: true}
	unidAcks := []string{"acknowledge_unidentified"}
	noPub := decideInput{AcknowledgeNoVerifiedPublisher: true}
	incons := decideInput{AcknowledgePublisherInconsistent: true}
	cases := []struct {
		name   string
		n      *wire.NativeRequest
		ls     lifeSettings
		in     decideInput
		status int
		acks   []string
	}{
		{"identified", nativeReq(wire.EvidenceIdentified, wire.PromptProgram), ls, all, 409, nil},
		{"no class reason", &wire.NativeRequest{EvidenceClass: wire.EvidenceDisplayed, Observation: wire.Observation{Kind: wire.PromptProgram}},
			ls, all, 409, nil},
		{"com prompt", nativeReq(wire.EvidenceDisplayed, wire.PromptComClass), tech, all, 409, nil},
		{"unidentified denied", nativeReq(wire.EvidenceUnidentified, wire.PromptUnknown), ls, all, 409, nil},
		{"unidentified without acknowledgment", nativeReq(wire.EvidenceUnidentified, wire.PromptUnknown), tech, noPub, 400, nil},
		{"unidentified acknowledged", nativeReq(wire.EvidenceUnidentified, wire.PromptUnknown), tech, unid, 0, unidAcks},
		{"unidentified, other acknowledgments only", nativeReq(wire.EvidenceUnidentified, wire.PromptUnknown), tech,
			decideInput{AcknowledgeNoVerifiedPublisher: true, AcknowledgePublisherInconsistent: true}, 400, nil},
		{"details_not_read without acknowledgment", nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassDetailsNotRead, false),
			tech, noPub, 400, nil},
		{"details_not_read denied", nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassDetailsNotRead, false), ls, all, 409, nil},
		{"details_not_read acknowledged", nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassDetailsNotRead, false), tech, unid, 0,
			unidAcks},
		{"no location, reported displayed, denied", unreadDisplayed(), ls, all, 409, nil},
		{"no location, reported displayed, publisher only", unreadDisplayed(), tech, noPub, 400, nil},
		{"no location, reported displayed", unreadDisplayed(), tech, unid, 0, unidAcks},
		{"displayed, verified publisher", nativeReq(wire.EvidenceDisplayed, wire.PromptProgram), ls, decideInput{}, 0, nil},
		{"displayed denied", nativeReq(wire.EvidenceDisplayed, wire.PromptProgram), deny, all, 409, nil},
		{"location_from_requester under deny", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, true),
			deny, decideInput{}, 0, nil},
		{"no verified publisher, missing", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassFileUnreadable, false), ls,
			unid, 400, nil},
		{"no verified publisher, null", &wire.NativeRequest{EvidenceClass: wire.EvidenceDisplayed, ClassReason: ptr(wire.ClassFileUnreadable),
			Observation: wire.Observation{Kind: wire.PromptProgram, Path: ptr(`C:\Tools\setup.exe`)}}, ls, decideInput{}, 400, nil},
		{"no verified publisher", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassFileUnreadable, false), ls, noPub, 0,
			[]string{"acknowledge_no_verified_publisher"}},
		{"publisher_inconsistent, missing", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassPublisherInconsistent, true), ls,
			noPub, 400, nil},
		{"publisher_inconsistent", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassPublisherInconsistent, true), ls, incons, 0,
			[]string{"acknowledge_publisher_inconsistent"}},
		{"both, one missing", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassPublisherInconsistent, false), ls, incons, 400, nil},
		{"both", nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassPublisherInconsistent, false), ls, all, 0,
			[]string{"acknowledge_no_verified_publisher", "acknowledge_publisher_inconsistent"}},
		// An unidentified prompt carries no publisher worth acknowledging: its own acknowledgment covers it.
		{"unidentified, no publisher", nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassLayoutUnknown, false), tech, unid, 0,
			unidAcks},
	}
	for _, c := range cases {
		acks, err := nativeApprovable(c.n, c.ls, c.in)
		if got := status(err); got != c.status {
			t.Fatalf("%s: status %d, want %d (%v)", c.name, got, c.status, err)
		}
		if got := nativeAckNames(acks); c.status == 0 && !slices.Equal(got, append([]string{}, c.acks...)) {
			t.Fatalf("%s: acknowledgments %v, want %v", c.name, got, c.acks)
		}
		if c.status == 400 && !strings.Contains(err.Error(), "acknowledge_") {
			t.Fatalf("%s: the refusal does not name the acknowledgment: %v", c.name, err)
		}
	}
	// One key, with the sentences for the class reason (delegation item 107): the internal note keeps what was
	// acknowledged, and both name what is unknown.
	sentence := func(n *wire.NativeRequest) string {
		acks, err := nativeApprovable(n, tech, unid)
		if err != nil || len(acks) != 1 {
			t.Fatalf("%v: %v %v", n.ClassReason, acks, err)
		}
		return acks[0].Sentence
	}
	if got := sentence(unreadDisplayed()); got != ackDetailsNotRead.Sentence {
		t.Fatalf("details not read: %q", got)
	}
	if got := sentence(nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassLayoutUnknown, false)); got != ackUnidentified.Sentence {
		t.Fatalf("layout_unknown: %q", got)
	}
}

// The rerun ruling's class rules (native_class.go): the classes a native request may carry, a class_reason always,
// and location_from_requester held to what the server can see.
func TestNativeClassRules(t *testing.T) {
	if why := nativeClassValid(nativeReq(wire.EvidenceIdentified, wire.PromptProgram)); why != "native.evidence_class" {
		t.Fatalf("identified: %q", why)
	}
	if why := nativeClassValid(&wire.NativeRequest{EvidenceClass: wire.EvidenceDisplayed}); why != "native.class_reason" {
		t.Fatalf("no class_reason: %q", why)
	}
	for _, c := range []wire.EvidenceClass{wire.EvidenceDisplayed, wire.EvidenceUnidentified} {
		if why := nativeClassValid(nativeReq(c, wire.PromptProgram)); why != "" {
			t.Fatalf("%s: %q", c, why)
		}
	}
	if nativeAttemptClassValid(wire.EvidenceIdentified) || nativeAttemptClassValid("") || !nativeAttemptClassValid(wire.EvidenceDisplayed) {
		t.Fatalf("attempt classes")
	}
	// What location_from_requester needs.
	good := func() (*wire.NativeRequest, *Evidence) {
		n := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, true)
		n.Observation.Arguments = &wire.ArgumentsEvidence{Exact: "/S", Display: "/S", ExactLength: 2}
		e := cleanEvidence(digestA, "")
		no := false
		e.Location.Protected, e.Location.OwnerAllowance = true, &no
		return n, e
	}
	if n, e := good(); nativeReasonChecked(n, e) != "" || *n.ClassReason != wire.ClassLocationFromRequester {
		t.Fatalf("every step passed: %v", *n.ClassReason)
	}
	yes := true
	for name, tc := range map[string]struct {
		mut  func(*wire.NativeRequest, **Evidence)
		want wire.ClassReason
	}{
		"installer":           {func(n *wire.NativeRequest, _ **Evidence) { n.Observation.Kind = wire.PromptInstallerPackage }, wire.ClassNotAProgram},
		"no evidence":         {func(_ *wire.NativeRequest, e **Evidence) { *e = nil }, wire.ClassFileUnreadable},
		"not protected":       {func(_ *wire.NativeRequest, e **Evidence) { (*e).Location.Protected = false }, wire.ClassLocationUserWritable},
		"owner allowance":     {func(_ *wire.NativeRequest, e **Evidence) { (*e).Location.OwnerAllowance = &yes }, wire.ClassLocationUserWritable},
		"allowance absent":    {func(_ *wire.NativeRequest, e **Evidence) { (*e).Location.OwnerAllowance = nil }, wire.ClassLocationUserWritable},
		"staged":              {func(_ *wire.NativeRequest, e **Evidence) { (*e).Location.Staged = true }, wire.ClassLocationUserWritable},
		"cut":                 {func(n *wire.NativeRequest, _ **Evidence) { n.Observation.Arguments.Truncated = true }, wire.ClassCommandLineIncomplete},
		"redacted":            {func(n *wire.NativeRequest, _ **Evidence) { n.Observation.Arguments.Redacted = 1 }, wire.ClassCommandLineIncomplete},
		"cleaned differently": {func(n *wire.NativeRequest, _ **Evidence) { n.Observation.Arguments.Display = "/s" }, wire.ClassCommandLineIncomplete},
		"long": {func(n *wire.NativeRequest, _ **Evidence) {
			long := strings.Repeat("a", maxNativeArgs+1)
			n.Observation.Arguments = &wire.ArgumentsEvidence{Exact: long, Display: long, ExactLength: len(long)}
		}, wire.ClassCommandLineIncomplete},
		"verified, untrusted": {func(_ *wire.NativeRequest, e **Evidence) { (*e).Signature.State = "untrusted_root" }, wire.ClassPublisherInconsistent},
		"no verified publisher, trusted": {func(n *wire.NativeRequest, _ **Evidence) {
			n.Observation.PublisherVerified = new(bool)
		}, wire.ClassPublisherInconsistent},
		"no verified publisher, error": {func(n *wire.NativeRequest, e **Evidence) {
			n.Observation.PublisherVerified = new(bool)
			(*e).Signature.State = "error"
		}, wire.ClassPublisherInconsistent},
		// A marker that was not read is not checked (delegation item 88); a signature the broker could not judge
		// still gives publisher_inconsistent.
		"marker not read, error": {func(n *wire.NativeRequest, e **Evidence) {
			n.Observation.PublisherVerified = nil
			(*e).Signature.State = "error"
		}, wire.ClassPublisherInconsistent},
		"marker not read, state not reported": {func(n *wire.NativeRequest, e **Evidence) {
			n.Observation.PublisherVerified = nil
			(*e).Signature.State = ""
		}, wire.ClassPublisherInconsistent},
	} {
		n, e := good()
		tc.mut(n, &e)
		if why := nativeReasonChecked(n, e); why == "" || *n.ClassReason != tc.want {
			t.Fatalf("%s: %s (%q)", name, *n.ClassReason, why)
		}
	}
	// No verified publisher with an unsigned file is consistent. A marker that was not read never gives
	// publisher_inconsistent on its own: with any signature the broker judged, the broker's reason stands (C2).
	for _, tc := range []struct {
		marker *bool
		state  string
	}{{new(bool), "unsigned"}, {new(bool), "invalid"}, {new(bool), "untrusted_root"}, {nil, "trusted"}, {nil, "unsigned"},
		{nil, "invalid"}, {nil, "untrusted_root"}} {
		n, e := good()
		n.Observation.PublisherVerified, e.Signature.State = tc.marker, tc.state
		if why := nativeReasonChecked(n, e); why != "" || *n.ClassReason != wire.ClassLocationFromRequester {
			t.Fatalf("marker %v, signature %s: %s (%q)", tc.marker != nil, tc.state, *n.ClassReason, why)
		}
	}
	other := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassFileUnreadable, true)
	if why := nativeReasonChecked(other, nil); why != "" || *other.ClassReason != wire.ClassFileUnreadable {
		t.Fatalf("another reason changed: %q", why)
	}
	// The acknowledgment a displayed prompt without a verified publisher needs has its own sentence when the marker
	// was not read (section 8, delegation item 88), under the same field.
	unread := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, false)
	unread.Observation.PublisherVerified = nil
	shownNone := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, false)
	if acks := nativeAcks(unread); len(acks) != 1 || acks[0] != ackPublisherNotChecked || acks[0].Field != "acknowledge_no_verified_publisher" ||
		!strings.HasPrefix(acks[0].Sentence, "Admin Access could not read whether Windows showed a verified publisher") {
		t.Fatalf("marker not read: %v", acks)
	}
	if acks := nativeAcks(shownNone); len(acks) != 1 || acks[0] != ackNoVerifiedPublisher ||
		!strings.HasPrefix(acks[0].Sentence, "Windows shows no verified publisher") {
		t.Fatalf("no verified publisher: %v", acks)
	}
	if nativeJoinKey(unread) == nativeJoinKey(shownNone) {
		t.Fatalf("a prompt whose marker was not read joins one that showed no verified publisher: %s", nativeJoinKey(unread))
	}
	// The join key separates what needs an acknowledgment from what does not.
	a := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, true)
	for _, b := range []*wire.NativeRequest{nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassPublisherInconsistent, true),
		nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, false), unread,
		nativeReqR(wire.EvidenceUnidentified, wire.PromptProgram, wire.ClassLocationFromRequester, true)} {
		if nativeJoinKey(a) == nativeJoinKey(b) {
			t.Fatalf("join keys equal: %s", nativeJoinKey(a))
		}
	}
	if nativeJoinKey(nil) != "" {
		t.Fatalf("a request without a native report has a join key")
	}
}

func TestAccessIncident(t *testing.T) {
	var r leaseReport
	if accessIncident(r) != "major" {
		t.Fatalf("an unverified closure without more is major")
	}
	r.Account = &wire.LeaseAccount{State: "enabled"}
	if accessIncident(r) != "critical" {
		t.Fatalf("an enabled account is critical")
	}
	// C16: an account the broker could not confirm disabled (`unknown`) is stored as sent and is critical too.
	for in, want := range map[string]string{"unknown": "unknown", "delete_failed": "delete_failed", "created": "created", "bogus": "unknown", "": "unknown"} {
		lr := leaseReport{}
		lr.Account = &wire.LeaseAccount{State: in}
		sanitizeLease(&lr)
		if lr.Account.State != want {
			t.Errorf("account state %q stored as %q, want %q", in, lr.Account.State, want)
		}
	}
	r.Account.State = "unknown"
	if accessIncident(r) != "critical" {
		t.Fatalf("an account not known to be disabled is critical")
	}
	r.Account.State = "disabled"
	r.Access.Checks = []wire.AccessCheck{{Check: "account_disabled", Result: "pass"}, {Check: "token_closed", Result: "fail"}}
	if accessIncident(r) != "critical" {
		t.Fatalf("a failed check is critical")
	}
	r.Access.Checks[1].Result = "unknown"
	if accessIncident(r) != "major" {
		t.Fatalf("an unknown check is major")
	}
}

func TestSanitizeNative(t *testing.T) {
	long := strings.Repeat("a", 5000)
	n := wire.NativeRequest{Observation: wire.Observation{ReadAt: long, Reader: long, ProgramName: &long,
		Path: &long, Arguments: &wire.ArgumentsEvidence{Exact: strings.Repeat("b", 40<<10), Display: strings.Repeat("c", 9000)}},
		Host: wire.HostFacts{Image: long, CreatedAt: long, UserSID: long, Integrity: long, Signer: &long}}
	sanitizeNative(&n)
	o, h := n.Observation, n.Host
	switch {
	case len(o.ReadAt) != 40, len(o.Reader) != 16, len(*o.ProgramName) != 512, len(*o.Path) != 512:
		t.Fatalf("observation not cut to size")
	case len(o.Arguments.Exact) != 40<<10 || o.Arguments.Truncated || len(o.Arguments.Display) != 4096:
		t.Fatalf("exact arguments changed or display not cut: %d %v %d", len(o.Arguments.Exact), o.Arguments.Truncated, len(o.Arguments.Display))
	case len(h.Image) != 512, len(h.CreatedAt) != 40, len(h.UserSID) != 100, len(h.Integrity) != 16, len(*h.Signer) != 512:
		t.Fatalf("host not cut to size")
	}
	if long != strings.Repeat("a", 5000) {
		t.Fatalf("the caller's string changed")
	}
}

// TestObservationValid: a prompt's exact command line is refused, never rewritten, when it is over the limit, not
// UTF-8, or has a NUL (review L1). Other text, tabs included, passes as sent.
func TestObservationValid(t *testing.T) {
	obs := func(exact string) *wire.Observation {
		return &wire.Observation{Arguments: &wire.ArgumentsEvidence{Exact: exact}}
	}
	for exact, ok := range map[string]bool{
		`/S /D=C:\Apps`: true,
		"a\tb":          true,
		strings.Repeat("x", nativeCommandLineMax):   true,
		strings.Repeat("x", nativeCommandLineMax+1): false,
		"/S\x00/Q": false,
		"\xff\xfe": false,
	} {
		if got := observationValid(obs(exact)) == ""; got != ok {
			t.Fatalf("observationValid(%q... len %d) = %v, want %v", clip(exact, 20), len(exact), got, ok)
		}
	}
	if observationValid(&wire.Observation{}) != "" {
		t.Fatalf("an observation without arguments refused")
	}
	e := &Evidence{}
	e.Arguments.Exact = "/S\x00"
	if e.exactValid(true) != "evidence.arguments.exact" {
		t.Fatalf("file evidence with a NUL in its exact arguments accepted")
	}
}

func TestIsUUID(t *testing.T) {
	for s, want := range map[string]bool{
		"0b6f1d52-3c1e-4f8a-9a37-2f0c1f7f7a10":  true,
		"0B6F1D52-3C1E-4F8A-9A37-2F0C1F7F7A10":  false, // echoed exactly in grants: only the canonical lowercase form
		"0b6f1d52-3c1e-4f8a-9a37-2f0c1f7f7a1":   false,
		"":                                      false,
		"0b6f1d52-3c1e-4f8a-9a37-2f0c1f7f7a10x": false,
	} {
		if isUUID(s) != want {
			t.Fatalf("isUUID(%q) != %v", s, want)
		}
	}
}

func TestRedeemSeconds(t *testing.T) {
	s := Settings{RedeemS: 300}
	if redeemSeconds(s, nil) != 300 || redeemSeconds(s, &broker{}) != 300 {
		t.Fatalf("without an acknowledged bundle the tenant's value stands")
	}
	if redeemSeconds(s, &broker{AckedSettings: &bundleSettings{RedeemS: 120}}) != 120 {
		t.Fatalf("a smaller acknowledged value wins")
	}
	if attemptGrantSeconds(lifeSettings{AttemptGrantS: 60}, &broker{AckedSettings: &bundleSettings{AttemptGrantS: 30}}) != 30 ||
		attemptGrantSeconds(lifeSettings{AttemptGrantS: 30}, &broker{AckedSettings: &bundleSettings{AttemptGrantS: 60}}) != 30 ||
		attemptGrantSeconds(lifeSettings{AttemptGrantS: 45}, &broker{AckedSettings: &bundleSettings{}}) != 45 ||
		attemptGrantSeconds(lifeSettings{AttemptGrantS: 45}, &broker{}) != 45 || attemptGrantSeconds(lifeSettings{AttemptGrantS: 45}, nil) != 45 {
		t.Fatal("attempt_grant_s is capped to the acknowledged bundle (C14)")
	}
	if redeemSeconds(s, &broker{AckedSettings: &bundleSettings{RedeemS: 900}}) != 300 {
		t.Fatalf("a larger acknowledged value never extends the window")
	}
}

// A task's params must be one JSON object (C1); nothing else is signed as a task's params.
func TestIsJSONObject(t *testing.T) {
	for raw, want := range map[string]bool{`{}`: true, ` {"a":1} `: true, `{"a":{"b":[1]}}`: true, `null`: false, `[]`: false,
		`"x"`: false, `3`: false, ``: false, `{`: false, `{}{}`: false, `{"a":1}x`: false} {
		if got := isJSONObject([]byte(raw)); got != want {
			t.Errorf("isJSONObject(%q) = %v, want %v", raw, got, want)
		}
	}
}

// TestApproveNeedsSecurity: the rule the approve handler, the issuer and request rows share (review W7R-L2).
// Approving needs jit.security when the request was sent to security review, or when its native prompt is
// unidentified (also because its details were not read: Fable's assessment ND-H1), or its command line is cut,
// redacted, displayed differently from the exact text, or not read (ND-M1), or the record cannot be read.
func TestApproveNeedsSecurity(t *testing.T) {
	record := func(n *wire.NativeRequest) []byte {
		raw, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		var back wire.NativeRequest
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatalf("the test's native record does not read back: %v", err)
		}
		return raw
	}
	native := func(a *wire.ArgumentsEvidence) []byte {
		n := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, true)
		n.Observation.Arguments = a
		return record(n)
	}
	shown := &wire.ArgumentsEvidence{Exact: "/S", Display: "/S"}
	withArgs := func(n *wire.NativeRequest) *wire.NativeRequest {
		n.Observation.Arguments = shown
		return n
	}
	cases := []struct {
		what     string
		security bool
		native   []byte
		want     bool
	}{
		{"plain, not native", false, nil, false},
		{"plain, null native", false, []byte("null"), false},
		{"native, command line shown", false, native(shown), false},
		{"native, command line not read", false, native(nil), true},
		{"native, command line empty", false, native(&wire.ArgumentsEvidence{}), false},
		{"unidentified", false, record(withArgs(nativeReqR(wire.EvidenceUnidentified, wire.PromptProgram, wire.ClassLayoutUnknown, true))), true},
		{"unidentified, details_not_read", false, record(nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassDetailsNotRead, false)), true},
		{"no location, reported displayed", false, record(withArgs(unreadDisplayed())), true},
		{"details_not_read, reported displayed", false, record(withArgs(nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram,
			wire.ClassDetailsNotRead, true))), true},
		{"sent to security review", true, nil, true},
		{"sent to security review, command line shown", true, native(shown), true},
		{"native, redacted", false, native(&wire.ArgumentsEvidence{Exact: "/KEY=1", Display: "/KEY=*", Redacted: 1}), true},
		{"native, cut", false, native(&wire.ArgumentsEvidence{Exact: "/S", Display: "/S", Truncated: true}), true},
		{"native, displayed differently", false, native(&wire.ArgumentsEvidence{Exact: "/S /Q", Display: "/S"}), true},
		{"native, unreadable", false, []byte(`{"observation": 1}`), true},
	}
	for _, c := range cases {
		if got := approveNeedsSecurity(c.security, c.native); got != c.want {
			t.Errorf("%s: approveNeedsSecurity = %v, want %v", c.what, got, c.want)
		}
	}
	// The refusal says why (decideRequest's 403, the issuer's outside_technician_scope).
	for _, c := range []struct {
		security bool
		native   []byte
		want     string
	}{
		{true, nil, "this request needs a technician with admin access security"},
		{false, record(withArgs(unreadDisplayed())), "nothing identifies the program this prompt is for; a technician with admin access security"},
		{false, native(nil), "the prompt's command line was not read; a technician"},
		{false, native(&wire.ArgumentsEvidence{Exact: "/S", Display: "/S", Truncated: true}), "the prompt's command line is cut or redacted; a technician"},
		{false, []byte(`{"observation": 1}`), "the stored prompt cannot be read; a technician"},
		{false, native(shown), ""},
	} {
		if got := approveSecurityWhy(c.security, c.native); (c.want == "") != (got == "") || !strings.HasPrefix(got, c.want) {
			t.Errorf("approveSecurityWhy = %q, want %q", got, c.want)
		}
	}
}

// labNoDetailsFrame is the native part of the request the 0.1.29 broker sent in the lab on 2026-12-09 (VM 165, cmd.exe
// started with "Run as administrator"; Fable's assessment ND-H1), field for field as that broker builds it when the
// observer did not open the prompt's details: displayed with path_not_shown, kind unknown, the name and publisher
// Windows showed, the verified-publisher marker not read, no location, command line, or class ID, and details_opened
// false (the request's evidence is null). The ids, times, and host are the samples'.
const labNoDetailsFrame = `{"attempt_id": "c3f1a9d2-4b6e-4f8a-9d21-7e5c0b3a8f45", "prompt_id": "9d6c2b8e-1a4f-4c3d-b7e2-6f9a0d5c1e23",
	"evidence_class": "displayed", "class_reason": "path_not_shown",
	"observation": {"read_at": "2026-12-09T13:49:58Z", "reader": "uia", "kind": "unknown", "program_name": "Windows Command Processor",
		"publisher": "Microsoft Windows", "publisher_verified": null, "origin": null, "path": null, "arguments": null, "clsid": null,
		"details_opened": false},
	"host": {"image": "C:\\Windows\\System32\\consent.exe", "pid": 4242, "created_at": "2026-12-09T13:49:57Z", "session_id": 1,
		"user_sid": "S-1-5-18", "integrity": "system", "signer": "Microsoft Windows", "parent_image": "C:\\Windows\\System32\\svchost.exe",
		"parent_service": "Appinfo", "verified": true},
	"requester_basis": "session_user", "initiator": "unknown", "sent_by_user": true}`

// TestNativeDetailsChecked: a prompt whose details were not read is unidentified with the class reason
// details_not_read, decided from what the server has (delegation item 107, Fable's assessment ND-H1), and every
// unidentified prompt needs one acknowledgment that names what is unknown (ND-H1, ND-M2).
func TestNativeDetailsChecked(t *testing.T) {
	var lab wire.NativeRequest
	if err := json.Unmarshal([]byte(labNoDetailsFrame), &lab); err != nil {
		t.Fatal(err)
	}
	// unread is item 107's inference: no location, no class ID, details not opened, with the class and reason given.
	unread := func(class wire.EvidenceClass, reason wire.ClassReason, kind wire.PromptKind) *wire.NativeRequest {
		n := nativeReqR(class, kind, reason, true)
		n.Observation.Path, n.Observation.DetailsOpened = nil, false
		return n
	}
	blank := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassPathNotShown, true)
	blank.Observation.Path = ptr("  ")
	opened := unreadDisplayed() // the opening worked and the reading after it failed
	opened.Observation.DetailsOpened = true
	said := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassDetailsNotRead, true)
	for name, n := range map[string]*wire.NativeRequest{
		"today's lab frame":                     &lab,
		"no location":                           unreadDisplayed(),
		"blank location":                        blank,
		"no location, details opened":           opened,
		"the broker's reason with displayed":    said,
		"location_from_requester, a program":    unread(wire.EvidenceDisplayed, wire.ClassLocationFromRequester, wire.PromptProgram),
		"unidentified, path_not_shown (0.1.29)": unread(wire.EvidenceUnidentified, wire.ClassPathNotShown, wire.PromptUnknown),
		"unidentified, path_unparsed":           unread(wire.EvidenceUnidentified, wire.ClassPathUnparsed, wire.PromptUnknown),
		"installer kind, no location":           unread(wire.EvidenceDisplayed, wire.ClassNotAProgram, wire.PromptInstallerPackage),
	} {
		class := n.EvidenceClass
		if why := nativeDetailsChecked(n); why == "" || !strings.HasPrefix(why, "reported "+string(class)) ||
			n.EvidenceClass != wire.EvidenceUnidentified || *n.ClassReason != wire.ClassDetailsNotRead {
			t.Fatalf("%s: %s %s (%q)", name, n.EvidenceClass, *n.ClassReason, why)
		}
		if why := nativeDetailsChecked(n); why != "" {
			t.Fatalf("%s: checked twice: %q", name, why)
		}
	}
	if lab.Observation.ProgramName == nil || *lab.Observation.ProgramName != "Windows Command Processor" || lab.Observation.Publisher == nil {
		t.Fatalf("the lab frame's name and publisher must stay as read: %+v", lab.Observation)
	}
	com := unread(wire.EvidenceDisplayed, wire.ClassNotAFile, wire.PromptComClass)
	noReason := unreadDisplayed()
	noReason.ClassReason = nil
	identified := unread(wire.EvidenceIdentified, wire.ClassPathNotShown, wire.PromptProgram)
	clsid := unread(wire.EvidenceUnidentified, wire.ClassPathNotShown, wire.PromptUnknown)
	clsid.Observation.CLSID = ptr("{00000000-0000-0000-0000-000000000000}")
	unidOpened := unread(wire.EvidenceUnidentified, wire.ClassPathUnparsed, wire.PromptUnknown)
	unidOpened.Observation.DetailsOpened = true
	sample := unread(wire.EvidenceUnidentified, wire.ClassDetailsNotRead, wire.PromptUnknown)
	for name, n := range map[string]*wire.NativeRequest{
		"a location":                          nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassPathNotShown, true),
		"com prompt":                          com,      // refused by its kind
		"no reason":                           noReason, // refused by nativeClassValid
		"identified":                          identified,
		"layout_unknown, nothing read":        unread(wire.EvidenceUnidentified, wire.ClassLayoutUnknown, wire.PromptUnknown),
		"unidentified with a class ID":        clsid,
		"unidentified, details opened":        unidOpened,
		"already details_not_read":            sample,
		"location_from_requester, a location": nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, true),
	} {
		class, reason := n.EvidenceClass, n.ClassReason
		if why := nativeDetailsChecked(n); why != "" || n.EvidenceClass != class || n.ClassReason != reason {
			t.Fatalf("%s: changed (%q)", name, why)
		}
	}
	// Details first: location_from_requester without a location or a file is unidentified, not file_unreadable.
	lfr := nativeReqR(wire.EvidenceDisplayed, wire.PromptProgram, wire.ClassLocationFromRequester, true)
	lfr.Observation.Path = nil
	if why := nativeClassChecked(lfr, nil); why == "" || lfr.EvidenceClass != wire.EvidenceUnidentified || *lfr.ClassReason != wire.ClassDetailsNotRead {
		t.Fatalf("location_from_requester without a location: %s %s (%q)", lfr.EvidenceClass, *lfr.ClassReason, why)
	}
	// Every unidentified prompt: one acknowledgment, acknowledge_unidentified, with the sentences for its reason.
	for n, want := range map[*wire.NativeRequest]nativeAck{
		&lab: ackDetailsNotRead,
		nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassLayoutUnknown, true): ackUnidentified,
	} {
		nativeDetailsChecked(n)
		if acks := nativeAcks(n); len(acks) != 1 || acks[0] != want || acks[0].Field != "acknowledge_unidentified" {
			t.Fatalf("unidentified acknowledgments: %v", acks)
		}
	}
	for _, ack := range []nativeAck{ackUnidentified, ackDetailsNotRead} {
		for _, unknown := range []string{"nothing identifies the program", "COM object", "installer", "which file", "command line", "blocklist",
			"scan", "cannot be compared", "can use this approval"} {
			if !strings.Contains(ack.Sentence, unknown) {
				t.Fatalf("the acknowledgment does not name %q: %s", unknown, ack.Sentence)
			}
		}
	}
	if !strings.Contains(ackDetailsNotRead.Sentence, "could not open or read this prompt's details") ||
		!strings.Contains(ackDetailsNotRead.Sentence, "shows this name and publisher") || strings.Contains(ackDetailsNotRead.Sentence, unidentifiedReuse) {
		t.Fatalf("details_not_read's sentences: %s", ackDetailsNotRead.Sentence)
	}
	if !(decideInput{AcknowledgeUnidentified: true}).acknowledged(ackDetailsNotRead.Field) {
		t.Fatalf("the acknowledgment's field: %s", ackDetailsNotRead.Field)
	}
	// A prompt read this way joins only prompts read the same way.
	a, b := unreadDisplayed(), unreadDisplayed()
	nativeDetailsChecked(a)
	nativeDetailsChecked(b)
	layout := nativeReqR(wire.EvidenceUnidentified, wire.PromptUnknown, wire.ClassLayoutUnknown, false)
	if nativeJoinKey(a) != nativeJoinKey(b) || nativeJoinKey(a) == nativeJoinKey(layout) || nativeJoinKey(a) == nativeJoinKey(unreadDisplayed()) {
		t.Fatalf("join keys: %s %s %s", nativeJoinKey(a), nativeJoinKey(b), nativeJoinKey(layout))
	}
	// The broker's warning that nothing is compared becomes the event the lease's nothing_compared reads.
	if "native."+strings.TrimPrefix(nativeNotComparedCategory, "native_") != nativeNotComparedEvent {
		t.Fatalf("%s is recorded as another event than %s", nativeNotComparedCategory, nativeNotComparedEvent)
	}
}
