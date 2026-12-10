package jit

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"kajigger/internal/jit/wire"
)

// refusalCode is the code of a refusal, "" for nil, and "?" for any other error.
func refusalCode(err error) string {
	if err == nil {
		return ""
	}
	var rf *refusal
	if errors.As(err, &rf) {
		return rf.Code
	}
	return "?"
}

// TestRenewLimit: the limit buildRenewal enforces and the lease views show (renew_max_deadline). For each kind its
// client's maximum, and never more than the original allowed: for elevated work (app, native) the original decision's
// maximum when it set one, for Technician Mode what its Technician Mode lease was given when it started (max_deadline
// minus its start, whole seconds), so a maximum raised since extends nothing and one lowered since still tightens.
// Refused for a kind never renewed, for a maximum of 0, and for an original maximum that cannot be read.
func TestRenewLimit(t *testing.T) {
	s := Settings{AppMaxS: 1800, LoginMaxS: 3000, TechmodeMaxS: 3300}
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { x := t0.Add(d); return &x }
	tm := func(maxS int) Settings { c := s; c.TechmodeMaxS = maxS; return c }
	cases := []struct {
		kind  string
		s     Settings
		eval  string     // the request's eval_result; "" for a lease without a request
		max   *time.Time // the Technician Mode lease's max_deadline; nil for none
		limit int
		code  string
	}{
		{"app", s, "", nil, 1800, ""},
		{"native", s, "", nil, 1800, ""},
		{"app", s, `{}`, nil, 1800, ""},
		{"app", s, `{"max_seconds": 0}`, nil, 1800, ""},
		{"app", s, `{"max_seconds": 600, "action": "auto_approve"}`, nil, 600, ""}, // the decision's cap is lower
		{"native", s, `{"max_seconds": 600}`, nil, 600, ""},
		{"app", s, `{"max_seconds": 9000}`, nil, 1800, ""}, // the client's maximum is lower
		{"native", s, `{"max_seconds": 1800}`, nil, 1800, ""},
		{"app", s, "", at(10 * time.Minute), 1800, ""}, // a Technician Mode maximum is for Technician Mode only
		{"login", s, "", nil, 3000, ""},
		{"login", s, `{"max_seconds": 600}`, nil, 3000, ""}, // a decision's cap is for elevated work only
		{"login", s, "", at(10 * time.Minute), 3000, ""},
		{"techmode", s, "", at(3300 * time.Second), 3300, ""},
		{"techmode", s, `{"max_seconds": 600}`, at(time.Hour), 3300, ""},
		{"techmode", tm(3600), "", at(30 * time.Minute), 1800, ""},               // raised after the start: extends nothing
		{"techmode", tm(1200), "", at(30 * time.Minute), 1200, ""},               // lowered after the start: tightens
		{"techmode", s, "", at(30*time.Minute + 900*time.Millisecond), 1800, ""}, // whole seconds
		{"techmode", s, "", nil, 0, "policy_denied"},                             // no Technician Mode lease behind it
		{"techmode", s, "", at(0), 0, "policy_denied"},                           // nothing left to give
		{"techmode", s, "", at(-time.Minute), 0, "policy_denied"},
		{"task", s, "", nil, 0, "policy_denied"},
		{"", s, "", nil, 0, "policy_denied"},
		{"unlock", s, "", nil, 0, "policy_denied"},
		{"app", Settings{LoginMaxS: 3000}, "", nil, 0, "policy_denied"},
		{"techmode", Settings{AppMaxS: 1800}, "", at(time.Hour), 0, "policy_denied"},
		{"app", s, `{"max_seconds": "ten"}`, nil, 0, "policy_denied"}, // unreadable: refused, never uncapped
		{"native", s, `{"max_seconds": 600.5}`, nil, 0, "policy_denied"},
		{"app", s, `[600]`, nil, 0, "policy_denied"},
	}
	for _, c := range cases {
		var raw []byte
		if c.eval != "" {
			raw = []byte(c.eval)
		}
		limit, err := renewLimit(c.kind, c.s, raw, t0, c.max)
		if limit != c.limit || refusalCode(err) != c.code {
			t.Errorf("renewLimit(%q, %+v, %s, max %v) = %d, %v; want %d, %q", c.kind, c.s, c.eval, c.max, limit, err, c.limit, c.code)
		}
	}
}

// TestRenewBlocked: what no change of policy can lift. Only an active lease of a kind the broker renews, and for a
// native lease only while its work has not ended.
func TestRenewBlocked(t *testing.T) {
	cases := []struct{ kind, state, workload, code string }{
		{"app", "active", "", ""},
		{"native", "active", string(wire.WorkloadRunning), ""},
		{"native", "active", "", ""},
		{"login", "active", "", ""},
		{"techmode", "active", "", ""},
		{"app", "active", string(wire.WorkloadEnded), ""}, // the work's end matters for native leases only
		{"task", "active", "", "policy_denied"},
		{"unlock", "active", "", "policy_denied"},
		{"app", "starting", "", "expired_grant"},
		{"app", "closing", "", "expired_grant"},
		{"login", "access_closed", "", "expired_grant"},
		{"techmode", "closure_unverified", "", "expired_grant"},
		{"task", "closing", "", "expired_grant"},
		{"native", "active", string(wire.WorkloadEnded), "expired_grant"},
		{"native", "active", string(wire.WorkloadTerminated), "expired_grant"},
	}
	for _, c := range cases {
		if got := refusalCode(renewBlocked(c.kind, c.state, c.workload)); got != c.code {
			t.Errorf("renewBlocked(%q, %q, %q) = %q; want %q", c.kind, c.state, c.workload, got, c.code)
		}
	}
}

// TestRenewRoute: a renewal runs on the lease's own route; a lease on another route cannot be renewed.
func TestRenewRoute(t *testing.T) {
	cases := []struct {
		kind, route string
		want        wire.Route
		code        string
	}{
		{"app", "managed_launch", wire.RouteManagedLaunch, ""},
		{"app", "", wire.RouteManagedLaunch, ""},
		{"native", "native_uac", wire.RouteNativeUAC, ""},
		{"login", "technician_login", wire.RouteTechnicianLogin, ""},
		{"techmode", "managed_launch", wire.RouteManagedLaunch, ""},
		{"app", "native_uac", wire.RouteManagedLaunch, "unsupported_route"},
		{"native", "managed_launch", wire.RouteNativeUAC, "unsupported_route"},
		{"login", "managed_launch", wire.RouteTechnicianLogin, "unsupported_route"},
	}
	for _, c := range cases {
		got, err := renewRoute(c.kind, c.route)
		if got != c.want || refusalCode(err) != c.code {
			t.Errorf("renewRoute(%q, %q) = %q, %v; want %q, %q", c.kind, c.route, got, err, c.want, c.code)
		}
	}
}

// TestCapToAcked: the maximums are lowered to what the device acknowledged, never raised, and a setting the
// acknowledged bundle does not carry (0) changes nothing; the closure grace follows the acknowledged one down, to 0.
func TestCapToAcked(t *testing.T) {
	base := Settings{AppMaxS: 1800, LoginMaxS: 3000, LoginDefaultS: 2400, TechmodeMaxS: 3300, RedeemS: 300, QRLogonS: 60,
		ClosureGraceS: 60}
	s := base
	capToAcked(&s, nil)
	if !reflect.DeepEqual(s, base) {
		t.Fatalf("nil changed the settings: %+v", s)
	}
	s = base
	capToAcked(&s, &bundleSettings{AppMaxS: 1200, LoginMaxS: 2000, TechmodeMaxS: 900, RedeemS: 120, QRLogonS: 30})
	want := base
	want.AppMaxS, want.LoginMaxS, want.LoginDefaultS, want.TechmodeMaxS, want.RedeemS, want.QRLogonS, want.ClosureGraceS =
		1200, 2000, 2000, 900, 120, 30, 0
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("lower acknowledged settings: %+v; want %+v", s, want)
	}
	s = base
	capToAcked(&s, &bundleSettings{AppMaxS: 3600, LoginMaxS: 3600, TechmodeMaxS: 3600, RedeemS: 600, QRLogonS: 120, ClosureGraceS: 90})
	if !reflect.DeepEqual(s, base) {
		t.Fatalf("higher acknowledged settings raised the maximums: %+v", s)
	}
	if ackedSettingsOf(nil) != nil || ackedSettingsOf([]byte(`{"app_max_s": "x"}`)) != nil {
		t.Fatal("missing or unreadable acknowledged settings are not nil")
	}
	if a := ackedSettingsOf([]byte(`{"app_max_s": 1200}`)); a == nil || a.AppMaxS != 1200 {
		t.Fatalf("acknowledged settings: %+v", a)
	}
}
