package jit

import (
	"encoding/json"
	"testing"
	"time"

	"kajigger/internal/jit/wire"
)

// TestOverRateKinds: what a user of the device can drive is dropped over its rate, the record of granted work is
// resent (review B-29).
func TestOverRateKinds(t *testing.T) {
	for _, k := range []string{"techmode_request", "request_update", "login_challenge", "event", "state", wire.UpNativeAttempt, "made-up"} {
		if overRateResent(k, json.RawMessage(`{}`)) {
			t.Errorf("%s over its rate waits for a resend", k)
		}
	}
	for _, k := range []string{"register", "retire", "lease", "login_state", wire.UpAttempt, wire.UpAttemptUpdate, wire.UpGrantState} {
		if !overRateResent(k, json.RawMessage(`{}`)) {
			t.Errorf("%s over its rate is dropped", k)
		}
	}
	if overRateResent("request", json.RawMessage(`{"local_id":"a","local_decision":null}`)) {
		t.Error("a user's request over the rate waits for a resend")
	}
	if !overRateResent("request", json.RawMessage(`{"local_id":"a","local_decision":{"action":"auto_approve","rule_id":"r","rule_revision":1}}`)) {
		t.Error("a request the broker decided from policy is dropped over the rate")
	}
}

// TestClockBehind: only an online report with a readable clock is judged (review B-32).
func TestClockBehind(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if d, ok := clockBehindBy(true, "2026-12-18T11:00:00Z", now); !ok || d != time.Hour {
		t.Fatalf("an hour behind: %v %v", d, ok)
	}
	if d, ok := clockBehindBy(true, "2026-12-18T12:01:00.5Z", now); !ok || d >= 0 {
		t.Fatalf("ahead: %v %v", d, ok)
	}
	if _, ok := clockBehindBy(false, "2026-12-18T11:00:00Z", now); ok {
		t.Fatal("a report queued offline was judged")
	}
	if _, ok := clockBehindBy(true, "", now); ok {
		t.Fatal("a report without a clock was judged")
	}
	for d, want := range map[time.Duration]string{20 * time.Second: "about 1 minute", 7 * time.Minute: "about 7 minutes",
		3 * time.Hour: "about 3 hours", 50 * time.Hour: "about 2 days", 30 * 24 * time.Hour: "about 30 days"} {
		if got := roughDuration(d); got != want {
			t.Errorf("roughDuration(%v) = %q, want %q", d, got, want)
		}
	}
	al := clockBehindAlert(1, 2*time.Hour, true)
	if al.Key != clockBehindAlertKey || al.Severity != "moderate" || endpointAlert(al.Key) {
		t.Fatalf("clock alert: %+v", al)
	}
}
