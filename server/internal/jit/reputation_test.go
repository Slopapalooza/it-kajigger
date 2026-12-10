package jit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeVT serves the VirusTotal files endpoint for tests; no test ever calls the real service.
func fakeVT(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	old := vtBase
	vtBase = srv.URL
	t.Cleanup(func() { vtBase = old; srv.Close() })
}

func TestFetchVT(t *testing.T) {
	var gotKey, gotPath atomic.Value
	fakeVT(t, func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("x-apikey"))
		gotPath.Store(r.URL.Path)
		switch {
		case strings.HasSuffix(r.URL.Path, digestA):
			w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":4,"suspicious":1,"harmless":2,"undetected":60,"timeout":1},
				"last_analysis_date":1765000000,"names":["secret.exe"],"other":"ignored"}}}`))
		case strings.HasSuffix(r.URL.Path, digestB):
			http.Error(w, `{"error":{"code":"NotFoundError"}}`, http.StatusNotFound)
		case strings.HasSuffix(r.URL.Path, strings.Repeat("1", 64)):
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasSuffix(r.URL.Path, strings.Repeat("2", 64)):
			w.WriteHeader(http.StatusTooManyRequests)
		case strings.HasSuffix(r.URL.Path, strings.Repeat("3", 64)):
			w.Write([]byte(`{"data":{"attributes":{"names":"` + strings.Repeat("x", vtReadLimit+10) + `"}}}`))
		case strings.HasSuffix(r.URL.Path, strings.Repeat("4", 64)):
			http.Redirect(w, r, "https://elsewhere.invalid/steal", http.StatusFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	ctx := context.Background()
	c := fetchVT(ctx, "k-123", digestA)
	if c.State != "found" || c.Stats.Malicious != 4 || c.Stats.Suspicious != 1 || c.Stats.Undetected != 60 || c.LastAnalysisAt == nil ||
		!c.LastAnalysisAt.Equal(time.Unix(1765000000, 0)) {
		t.Fatalf("found: %+v", c)
	}
	if gotKey.Load() != "k-123" || gotPath.Load() != "/api/v3/files/"+digestA {
		t.Fatalf("request: key %v path %v", gotKey.Load(), gotPath.Load())
	}
	cases := map[string][2]string{
		digestB:                 {"not_found", ""},
		strings.Repeat("1", 64): {"unavailable", "invalid_key"},
		strings.Repeat("2", 64): {"unavailable", "rate_limited"},
		strings.Repeat("3", 64): {"unavailable", "error"}, // more than 1 MiB
		strings.Repeat("4", 64): {"unavailable", "error"}, // a redirect is not followed
		strings.Repeat("5", 64): {"unavailable", "error"},
	}
	for sum, want := range cases {
		c := fetchVT(ctx, "k-123", sum)
		if c.State != want[0] || c.Reason != want[1] {
			t.Errorf("%s: %s/%s, want %s/%s", sum[:4], c.State, c.Reason, want[0], want[1])
		}
		if strings.Contains(c.ErrText, "k-123") {
			t.Errorf("the key leaked into an error: %q", c.ErrText)
		}
	}
	// Anything but a validated digest never leaves the server.
	gotPath.Store("")
	for _, bad := range []string{"../../users/me", strings.ToUpper(digestA), digestA[:63], "C:\\setup.exe"} {
		if c := fetchVT(ctx, "k", bad); c.State != "unavailable" {
			t.Errorf("%q was looked up", bad)
		}
	}
	if gotPath.Load() != "" {
		t.Fatalf("an invalid digest reached the server: %v", gotPath.Load())
	}
}

func TestReputationLevel(t *testing.T) {
	s := defaultVTSettings()
	cases := []struct {
		r    Reputation
		want string
	}{
		{Reputation{State: "found", Malicious: 3}, "deny"},
		{Reputation{State: "found", Malicious: 2}, "review"},
		{Reputation{State: "found", Suspicious: 1}, "review"},
		{Reputation{State: "found"}, ""},
		{Reputation{State: "not_found"}, ""},
		{Reputation{State: "unavailable", Malicious: 50}, ""},
	}
	for _, c := range cases {
		if got := c.r.level(s); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
	if (*Reputation)(nil).level(s) != "" {
		t.Fatal("nil reputation has a level")
	}
	bad := s
	bad.DenyAtMalicious = 0
	if bad.validate() == "" {
		t.Fatal("threshold 0 accepted")
	}
	bad = s
	bad.PerDay = 0
	if bad.validate() == "" {
		t.Fatal("quota 0 accepted")
	}
}

func repReq(rep Reputation) evalRequest {
	req := appReq(cleanEvidence(digestA, ""))
	req.Reputation = &rep
	return req
}

func TestEvaluateReputation(t *testing.T) {
	cfg := testConfig(autoRule(1, "device", 42, digestA, ""))
	cfg.VT, cfg.VTOn = defaultVTSettings(), true
	now := time.Now()

	// At the deny threshold: a hard deny nobody can approve over, whatever the rules say.
	res := evaluate(testDevice(), testBroker(), cfg, repReq(Reputation{State: "found", Malicious: 3}), now)
	if res.Action != "deny" || res.ReasonCode != "malware_detected" || res.UserMessage != reputationDenyMessage {
		t.Fatalf("deny threshold: %+v", res)
	}
	// Only an exception naming the exact digest lifts it; a broad one does not.
	cfg.Exceptions = []exception{{Restriction: "reputation_malicious", SHA256: nil}}
	if res := evaluate(testDevice(), testBroker(), cfg, repReq(Reputation{State: "found", Malicious: 3}), now); res.Action != "deny" {
		t.Fatalf("a broad exception lifted it: %+v", res)
	}
	cfg.Exceptions = []exception{{Restriction: "reputation_malicious", SHA256: []string{digestA}}}
	if res := evaluate(testDevice(), testBroker(), cfg, repReq(Reputation{State: "found", Malicious: 3}), now); res.Action == "deny" {
		t.Fatalf("an exact exception did not lift it: %+v", res)
	}
	cfg.Exceptions = nil

	// Between review and deny: never automatic.
	res = evaluate(testDevice(), testBroker(), cfg, repReq(Reputation{State: "found", Malicious: 1}), now)
	if res.Action != "support_approval" || !contains(res.Flags, "reputation_flagged") {
		t.Fatalf("review threshold: %+v", res)
	}
	// No detections, unknown, pending, unavailable: no effect by default.
	for _, st := range []string{"found", "not_found", "pending", "unavailable", "not_configured"} {
		if res := evaluate(testDevice(), testBroker(), cfg, repReq(Reputation{State: st}), now); res.Action != "auto_approve" {
			t.Errorf("%s: %+v", st, res)
		}
	}
	cfg.VT.DenyOnReputationUnavailable = true
	for _, st := range []string{"pending", "unavailable"} {
		if res := evaluate(testDevice(), testBroker(), cfg, repReq(Reputation{State: st}), now); res.Action != "deny" {
			t.Errorf("%s with deny_on_reputation_unavailable: %+v", st, res)
		}
	}
	// Lookups off: results are ignored.
	cfg = testConfig(autoRule(1, "device", 42, digestA, ""))
	if res := evaluate(testDevice(), testBroker(), cfg, repReq(Reputation{State: "found", Malicious: 30}), now); res.Action != "auto_approve" {
		t.Fatalf("lookups off: %+v", res)
	}
	// A reputation hard deny in the bundle list denies with malware_detected as well.
	cfg.HardDenies = []hardDeny{{ID: "vt-x", Category: "reputation_malicious", Match: denyMatch{SHA256: []string{digestA}}}}
	if res := evaluate(testDevice(), testBroker(), cfg, appReq(cleanEvidence(digestA, "")), now); res.ReasonCode != "malware_detected" {
		t.Fatalf("bundle entry: %+v", res)
	}
}

func TestEndpointReputationIsIgnored(t *testing.T) {
	e := cleanEvidence(digestA, "")
	e.Reputation = &Reputation{State: "found"}
	e.sanitize()
	if e.Reputation != nil {
		t.Fatal("the endpoint's reputation field survived")
	}
}
