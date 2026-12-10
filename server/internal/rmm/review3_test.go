package rmm

import (
	"testing"
	"unicode/utf8"
)

func TestValidRebootAndPayload(t *testing.T) {
	bad := []map[string]any{
		{"mode": "always"},
		{"mode": 3.0},
		{"delay_minutes": -5.0},
		{"delay_minutes": 2.5},
		{"delay_minutes": "30"},
		{"delay_minutes": 99999.0},
		{"message": 7.0},
	}
	for _, rb := range bad {
		if validReboot(rb) == nil {
			t.Errorf("validReboot(%v) accepted a value the agent cannot read", rb)
		}
	}
	good := []map[string]any{nil, {}, {"mode": "none"}, {"delay_minutes": 30.0}, {"mode": "force", "delay_minutes": 0.0, "message": "Saving soon"}}
	for _, rb := range good {
		if err := validReboot(rb); err != nil {
			t.Errorf("validReboot(%v) = %v, want nil", rb, err)
		}
	}
	// A partial or stored-before-validation setting still gives the agent a complete, readable object.
	p := rebootPayload(map[string]any{"mode": "always", "delay_minutes": -5.0})
	if p["mode"] != "if_required" || p["delay_minutes"] != 15 {
		t.Errorf("rebootPayload(bad) = %v, want the defaults", p)
	}
	p = rebootPayload(map[string]any{"delay_minutes": 30.0})
	if p["mode"] != "if_required" || p["delay_minutes"] != 30 {
		t.Errorf("rebootPayload(partial) = %v, want if_required with 30 minutes", p)
	}
	if p := rebootPayload(nil); p["mode"] != "if_required" {
		t.Errorf("rebootPayload(nil) = %v", p)
	}
}

func TestValidDateAndTimestamp(t *testing.T) {
	str := func(s string) *string { return &s }
	for _, s := range []string{"2024-02-31", "0000-00-00", "2024-13-01", "20240115", ""} {
		if validDate(str(s)) != nil {
			t.Errorf("validDate(%q) kept a date PostgreSQL would refuse", s)
		}
	}
	if validDate(str("2024-02-29")) == nil {
		t.Error("validDate dropped a real date")
	}
	if validTimestamp(str("2026-11-27T18:12:34Z")) == nil || validTimestamp(str("2026-11-27T18:12:34.123+01:00")) == nil {
		t.Error("validTimestamp dropped an RFC 3339 timestamp the agent sends")
	}
	if validTimestamp(str("yesterday")) != nil || validTimestamp(nil) != nil {
		t.Error("validTimestamp kept a value PostgreSQL would refuse")
	}
}

func TestTruncateKeepsUTF8(t *testing.T) {
	s := "Компьютер перезагрузится 🙂"
	for n := 0; n <= len(s); n++ {
		if got := truncate(s, n); !utf8.ValidString(got) || len(got) > n {
			t.Fatalf("truncate(%q, %d) = %q", s, n, got)
		}
	}
}
