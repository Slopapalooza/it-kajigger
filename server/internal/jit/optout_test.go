package jit

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"kajigger/internal/jit/wire"
)

func TestAccessFrom(t *testing.T) {
	boom := errors.New("policy unavailable")
	for _, c := range []struct {
		name    string
		hookSet bool
		enabled bool
		err     error
		want    adminAccess
	}{
		{"no bridge", false, false, nil, accessUnknown},
		{"no bridge, enabled ignored", false, true, nil, accessUnknown},
		{"lookup failed", true, false, boom, accessUnknown},
		{"lookup failed, enabled ignored", true, true, boom, accessUnknown},
		{"on", true, true, nil, accessOn},
		{"off", true, false, nil, accessOff},
	} {
		if got := accessFrom(c.hookSet, c.enabled, c.err); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// adminAccessOff is true only for a policy known to turn admin access off: an unknown one counts as on.
func TestAdminAccessOffNeedsAKnownOff(t *testing.T) {
	saved := getHooks()
	t.Cleanup(func() { SetHooks(saved) })
	ctx := context.Background()

	SetHooks(Hooks{})
	if adminAccessOff(ctx, 1) || policyAccess(ctx, 1) != accessUnknown {
		t.Fatalf("without the RMM bridge the policy must be unknown and count as on")
	}
	var enabled bool
	var err error
	SetHooks(Hooks{PolicyJIT: func(context.Context, int64) (JITPolicy, error) { return JITPolicy{Enabled: enabled}, err }})
	enabled, err = false, errors.New("no policy")
	if adminAccessOff(ctx, 1) {
		t.Fatalf("a failed lookup turned admin access off")
	}
	enabled, err = true, nil
	if adminAccessOff(ctx, 1) || policyAccess(ctx, 1) != accessOn {
		t.Fatalf("an enabled policy turned admin access off")
	}
	enabled = false
	if !adminAccessOff(ctx, 1) || policyAccess(ctx, 1) != accessOff {
		t.Fatalf("a disabled policy did not turn admin access off")
	}
}

func TestRetireCheck(t *testing.T) {
	for _, c := range []struct {
		name                string
		state               string
		hasPending, fromPen bool
		reason              string
		verdict             string
	}{
		{"approved broker", "approved", false, false, "uninstall", "accept"},
		{"already retired", "retired", false, false, "uninstall", "ignore"},
		{"from the pending key", "changed_pending", true, true, "uninstall", "refuse"},
		{"key change waiting", "changed_pending", true, false, "uninstall", "refuse"},
		{"approved with a pending key", "approved", true, false, "uninstall", "refuse"},
		{"revoked", "revoked", false, false, "uninstall", "refuse"},
		{"unknown reason", "approved", false, false, "upgrade", "refuse"},
		{"no reason", "approved", false, false, "", "refuse"},
	} {
		verdict, why := retireCheck(c.state, c.hasPending, c.fromPen, c.reason)
		if verdict != c.verdict {
			t.Errorf("%s: verdict %s (%s), want %s", c.name, verdict, why, c.verdict)
		}
		if (verdict == "refuse") != (why != "") {
			t.Errorf("%s: verdict %s with reason %q", c.name, verdict, why)
		}
	}
}

// A retire needs a policy known to turn admin access off; on and unknown both refuse it.
func TestRetirePolicyRefusal(t *testing.T) {
	if why := retirePolicyRefusal(accessOff); why != "" {
		t.Fatalf("off refused: %s", why)
	}
	for _, a := range []adminAccess{accessOn, accessUnknown} {
		if retirePolicyRefusal(a) == "" {
			t.Fatalf("policy %v accepted a retire", a)
		}
	}
}

// A retire is taken only while it is recent: its "at" must be RFC 3339 and within 10 minutes of the server's clock.
func TestRetireRecent(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		at   string
		want bool
	}{
		{"", false},
		{"yesterday", false},
		{"2026-12-07 12:00:00", false},
		{"2026-12-07T12:00:00Z", true},
		{"2026-12-07T11:50:00Z", true},
		{"2026-12-07T11:49:59Z", false},
		{"2026-12-07T12:10:00Z", true},
		{"2026-12-07T12:10:01Z", false},
		{"2026-12-07T13:05:00+01:00", true},
		{"2026-12-06T12:00:00Z", false},
	} {
		if got := retireRecent(c.at, now); got != c.want {
			t.Errorf("retireRecent(%q) = %v, want %v", c.at, got, c.want)
		}
	}
}

// The issuer's admin-access-off refusal is policy_denied for the device and tells the user why.
func TestAdminOffRefusal(t *testing.T) {
	r := &refusal{Code: "policy_denied", Message: adminAccessOffMessage, adminOff: true}
	if r.UserMessage() != "Admin access was turned off for this device." {
		t.Fatalf("user message %q", r.UserMessage())
	}
	if (&refusal{Code: "policy_denied"}).UserMessage() == r.UserMessage() {
		t.Fatalf("an ordinary policy refusal says admin access was turned off")
	}
}

// Only active and retiring server keys can still sign for a broker; retired and unknown pins are stale.
func TestStalePins(t *testing.T) {
	states := map[string]string{"pa": "active", "pr": "retiring", "px": "retired", "ga": "active", "gr": "retiring", "gx": "retired"}
	for _, c := range []struct {
		name          string
		policy, grant string
		want          []string
	}{
		{"both active", "pa", "ga", nil},
		{"retiring keys still sign", "pr", "gr", nil},
		{"no pins", "", "", nil},
		{"one pin only", "pa", "", nil},
		{"retired policy key", "px", "ga", []string{"px"}},
		{"retired grant key", "pa", "gx", []string{"gx"}},
		{"unknown key", "pa", "ffffffffffffffff", []string{"ffffffffffffffff"}},
		{"both stale", "px", "gx", []string{"px", "gx"}},
		{"the same stale key twice", "zz", "zz", []string{"zz"}},
	} {
		got := stalePins(c.policy, c.grant, states)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestEvaluateRetiredBrokerDenies(t *testing.T) {
	b := testBroker()
	b.State = "retired"
	res := evaluate(testDevice(), b, testConfig(autoRule(1, "device", 42, digestA, "")), appReq(cleanEvidence(digestA, "")), time.Now())
	if res.Action != "deny" || res.ReasonCode != "authentication_required" || res.UserMessage != "The admin access module was removed from this device." {
		t.Fatalf("retired broker: %+v", res)
	}
	if first := res.Trace[0]; first.Step != "identity" || first.Result != "deny" {
		t.Fatalf("denied outside the identity step: %+v", first)
	}
}

// TestEveryOffScopeDeclaresAReasonCode (W8C-N2): cancelOffTx stores scope.code as the canceled requests' reason_code
// as given, so every offScope declares one of the wire's reason codes, as a literal where it is declared (which is
// also where crossDecisionReasons collects it). The source walk catches an offScope added later and not listed here.
func TestEveryOffScopeDeclaresAReasonCode(t *testing.T) {
	for _, s := range []offScope{allOff, nativeOff, clientMoved} {
		if !slices.Contains(wire.ReasonCodes, wire.ReasonCode(s.code)) {
			t.Errorf("offScope %+v: %q is not a wire reason code", s, s.code)
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "offScope" {
				return true
			}
			found++
			code := ""
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "code" {
					continue
				}
				if b, ok := kv.Value.(*ast.BasicLit); ok && b.Kind == token.STRING {
					code, _ = strconv.Unquote(b.Value)
				}
			}
			if !slices.Contains(wire.ReasonCodes, wire.ReasonCode(code)) {
				t.Errorf("%s: an offScope without a literal wire reason code (code %q)", fset.Position(lit.Pos()), code)
			}
			return true
		})
	}
	if found < 3 {
		t.Fatalf("found %d offScope declarations, want at least 3 (allOff, nativeOff, clientMoved)", found)
	}
}
