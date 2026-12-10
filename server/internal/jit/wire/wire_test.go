package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// The shared samples of docs/jit-admin.md section 12; the broker's wire.rs tests round-trip the same files.
const samples = "../../../../docs/jit-samples"

// roundTrip parses a sample into T, writes it back, and requires the same JSON: every field the contract names is
// read, and nothing is added or dropped.
func roundTrip[T any](t *testing.T, name string) T {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(samples, name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var parsed T
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("%s does not parse: %v", name, err)
	}
	written, err := json.Marshal(parsed)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var want, got any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("%s is not JSON: %v", name, err)
	}
	if err := json.Unmarshal(written, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("%s changed in a round trip:\nwant %v\ngot  %v", name, want, got)
	}
	return parsed
}

func TestUpBodiesRoundTrip(t *testing.T) {
	r := roundTrip[Register](t, "up-register.json")
	if r.Proto != Proto || r.Capabilities.Routes.NativeUAC.State != RouteCertified ||
		r.Capabilities.Routes.NativeUAC.AutoRules == nil || *r.Capabilities.Routes.NativeUAC.AutoRules != AutoRulesOff {
		t.Fatalf("register: %+v", r)
	}
	m := roundTrip[Request](t, "up-request-managed.json")
	if m.Route != RouteManagedLaunch || m.Evidence == nil || m.Evidence.Posture.Quarantined != nil {
		t.Fatalf("managed request: %+v", m)
	}
	n := roundTrip[Request](t, "up-request-native.json")
	if n.Evidence != nil || n.Native == nil || n.Native.EvidenceClass != EvidenceDisplayed {
		t.Fatalf("native request: %+v", n)
	}
	// Contract item 107: a prompt whose details were not read.
	u := roundTrip[Request](t, "up-request-native-details-not-read.json")
	if u.Evidence != nil || u.Native == nil || u.Native.EvidenceClass != EvidenceUnidentified ||
		u.Native.ClassReason == nil || *u.Native.ClassReason != ClassDetailsNotRead ||
		u.Native.Observation.Kind != PromptUnknown {
		t.Fatalf("native request, details not read: %+v", u)
	}
	if a := roundTrip[Attempt](t, "up-attempt-managed.json"); a.Native != nil {
		t.Fatalf("managed attempt: %+v", a)
	}
	if a := roundTrip[Attempt](t, "up-attempt-native.json"); a.Native == nil || !a.Native.Host.Verified {
		t.Fatalf("native attempt: %+v", a)
	}
	if u := roundTrip[AttemptUpdate](t, "up-attempt-update.json"); u.State != AttemptReleased {
		t.Fatalf("attempt update: %+v", u)
	}
	g := roundTrip[GrantState](t, "up-grant-state.json")
	if g.State != GrantVoid || g.ReasonCode == nil || *g.ReasonCode != "stale_attempt" {
		t.Fatalf("grant state: %+v", g)
	}
	if a := roundTrip[NativeAttempt](t, "up-native-attempt.json"); a.Preview != TileAskReason {
		t.Fatalf("native attempt: %+v", a)
	}
	if l := roundTrip[Lease](t, "up-lease-managed.json"); l.State != LeaseAccessClosed || l.Disposal.State != DisposalRetrying {
		t.Fatalf("managed lease: %+v", l)
	}
	if l := roundTrip[Lease](t, "up-lease-native.json"); l.Kind != LeaseKindNative || l.Exchange.State != ExchangeStarted {
		t.Fatalf("native lease: %+v", l)
	}
}

func TestDownFramesRoundTrip(t *testing.T) {
	if d := roundTrip[Decision](t, "down-decision.json"); d.State != DecisionRedeemable {
		t.Fatalf("decision: %+v", d)
	}
	roundTrip[LaunchIntent](t, "down-launch-intent.json")
	roundTrip[GrantQuery](t, "down-grant-query.json")
	if s := roundTrip[AttemptStateFrame](t, "down-attempt-state.json"); s.State != AttemptEndStale {
		t.Fatalf("attempt state: %+v", s)
	}
}

func TestGrantAndPolicyV2RoundTrip(t *testing.T) {
	g := roundTrip[Grant](t, "grant-launch.json")
	if g.V != GrantVersion || g.Route == nil || *g.Route != RouteManagedLaunch || g.Native != nil {
		t.Fatalf("launch grant: %+v", g)
	}
	n := roundTrip[Grant](t, "grant-native-release.json")
	if n.Type != GrantTypeNativeRelease || n.Native == nil || n.Native.Consumer.PID != 4242 || n.LeaseID != nil {
		t.Fatalf("native release grant: %+v", n)
	}
	p := roundTrip[Policy](t, "policy.json")
	if p.V != PolicyVersion || !reflect.DeepEqual(p.AutoRules[0].Routes, []Route{RouteManagedLaunch, RouteNativeUAC}) ||
		p.RouteOverrides[0].Route != RouteNativeUAC || p.Settings.NativeUnidentified != NativeUnidentifiedDeny ||
		p.Settings.NativeAutoContinue != NativeAutoContinueOff {
		t.Fatalf("policy: %+v", p)
	}
}

// Manifest v2 (D24): only the broker computes it; the vectors pin the form so the server can check samples and
// tests against it.
func TestManifestV2Vectors(t *testing.T) {
	for _, name := range []string{"manifest-v2-managed.json", "manifest-v2-native.json"} {
		raw, err := os.ReadFile(filepath.Join(samples, name))
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Manifest  map[string]any `json:"manifest"`
			Canonical string         `json:"canonical"`
			Digest    string         `json:"digest"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v.Manifest); err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSuffix(buf.String(), "\n"); got != v.Canonical {
			t.Errorf("%s: canonical form\n got %s\nwant %s", name, got, v.Canonical)
		}
		sum := sha256.Sum256([]byte("itkj-jit-manifest-v2\n" + v.Canonical))
		if got := hex.EncodeToString(sum[:]); got != v.Digest {
			t.Errorf("%s: digest %s, want %s", name, got, v.Digest)
		}
	}
}

func TestUnknownAuthorityValuesAreRefused(t *testing.T) {
	refused := map[string]any{
		"route":          new(Route),
		"evidence class": new(EvidenceClass),
		"attempt state":  new(AttemptState),
		"decision state": new(DecisionState),
		"grant state":    new(GrantFate),
		"lease state":    new(LeaseState),
		"route state":    new(RouteState),
		"identity":       new(Identity),
	}
	for what, v := range refused {
		if err := json.Unmarshal([]byte(`"something_new"`), v); err == nil {
			t.Errorf("an unknown %s was accepted", what)
		}
	}
	var code ReasonCode
	if err := json.Unmarshal([]byte(`"something_new"`), &code); err != nil || code != "internal" {
		t.Errorf("unknown reason code = %q, %v", code, err)
	}
	var phase TilePhase
	if err := json.Unmarshal([]byte(`"something_new"`), &phase); err != nil || phase != TileUnavailable {
		t.Errorf("unknown tile phase = %q, %v", phase, err)
	}
	var unidentified NativeUnidentified
	if err := json.Unmarshal([]byte(`"allow"`), &unidentified); err != nil || unidentified != NativeUnidentifiedDeny {
		t.Errorf("unknown native_unidentified = %q, %v", unidentified, err)
	}
	var end AttemptEnd
	if err := json.Unmarshal([]byte(`"ready"`), &end); err == nil {
		t.Errorf("attempt_state accepted ready")
	}
	var kind PromptKind
	if err := json.Unmarshal([]byte(`"script"`), &kind); err == nil {
		t.Errorf("unknown prompt kind accepted")
	}
	var classReason ClassReason
	if err := json.Unmarshal([]byte(`"looked_fine"`), &classReason); err == nil {
		t.Errorf("unknown class reason accepted")
	}
	if err := json.Unmarshal([]byte(`"location_user_writable"`), &classReason); err != nil ||
		classReason != ClassLocationUserWritable {
		t.Errorf("class reason = %q, %v", classReason, err)
	}
	if err := json.Unmarshal([]byte(`"details_not_read"`), &classReason); err != nil || classReason != ClassDetailsNotRead {
		t.Errorf("class reason details_not_read = %q, %v", classReason, err)
	}
	var displayed NativeDisplayed
	if err := json.Unmarshal([]byte(`"rule"`), &displayed); err != nil || displayed != NativeDisplayedDeny {
		t.Errorf("unknown native_displayed = %q, %v", displayed, err)
	}
	var autoRules AutoRules
	if err := json.Unmarshal([]byte(`"sometimes"`), &autoRules); err != nil || autoRules != AutoRulesOff {
		t.Errorf("unknown auto_rules = %q, %v", autoRules, err)
	}
	var autoContinue NativeAutoContinue
	if err := json.Unmarshal([]byte(`"always"`), &autoContinue); err != nil || autoContinue != NativeAutoContinueOff {
		t.Errorf("unknown native_auto_continue = %q, %v", autoContinue, err)
	}
	// A native release grant cannot name its consumer with an unknown evidence class.
	var gn GrantNative
	if err := json.Unmarshal([]byte(`{"prompt_id":"p","consumer":{"image":"i","pid":1,"created_at":"t","session_id":2},
		"evidence_class":"guessed","auth_s":30,"quiet_s":15}`), &gn); err == nil {
		t.Error("an unknown evidence class in a native grant was accepted")
	}
}

// The reason codes are one list in three places: the broker, the server, and the web.
func TestReasonCodesMatchEverywhere(t *testing.T) {
	want := make([]string, len(ReasonCodes))
	for i, c := range ReasonCodes {
		want[i] = string(c)
	}
	list := regexp.MustCompile(`"([a-z_]+)"`)
	for _, src := range []struct{ path, start, end string }{
		{"../../../../agent/crates/jit-common/src/ui.rs", "pub const REASON_CODES: &[&str] = &[", "];"},
		{"../../../../web/src/pages/jit/contract.ts", "export const REASON_CODES = [", "] as const;"},
	} {
		raw, err := os.ReadFile(src.path)
		if err != nil {
			t.Fatalf("%s: %v", src.path, err)
		}
		text := string(raw)
		block := regexp.MustCompile(regexp.QuoteMeta(src.start) + `(?s)(.*?)` + regexp.QuoteMeta(src.end)).FindStringSubmatch(text)
		if block == nil {
			t.Fatalf("%s: no reason code list", src.path)
		}
		var got []string
		for _, m := range list.FindAllStringSubmatch(block[1], -1) {
			got = append(got, m[1])
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s lists %v, want %v", src.path, got, want)
		}
	}
}
