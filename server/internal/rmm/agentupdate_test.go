package rmm

import (
	"testing"
	"time"
)

func TestCmpVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.1.6", "0.1.6", 0},
		{"0.1.10", "0.1.9", 1},
		{"0.2.0", "0.10.0", -1},
		{"1.0.0", "0.99.99", 1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0", "1.0.0-rc1", 1},
		{"1.0.0-rc1", "1.0.0-rc2", -1},
		{"1.0.0+build5", "1.0.0", 0},
		// Pre-release identifiers compare the semver way: numbers as numbers, numbers below words, longer above prefix.
		{"1.2.3-rc.10", "1.2.3-rc.9", 1},
		{"1.2.3-rc.9", "1.2.3-rc.10", -1},
		{"1.2.3-beta.2", "1.2.3-rc.1", -1},
		{"1.2.3-1", "1.2.3-alpha", -1},
		{"1.2.3-rc", "1.2.3-rc.1", -1},
		{"1.2.3-rc.1", "1.2.3-rc.1", 0},
		{"garbage", "0.0.1", -1},
		{"", "0.1.0", -1},
	}
	for _, c := range cases {
		if got := cmpVersion(c.a, c.b); got != c.want {
			t.Errorf("cmpVersion(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestUpdateWindow(t *testing.T) {
	at := func(day time.Weekday, hhmm string) time.Time {
		// 2026-11-29 is a Sunday.
		d, _ := time.Parse("2006-01-02 15:04", "2026-11-29 "+hhmm)
		return d.AddDate(0, 0, int(day))
	}
	var p UpdatePolicy
	if !p.inWindow(at(time.Monday, "13:00"), time.UTC) {
		t.Error("no window means any time")
	}
	p.Window.Enabled, p.Window.Start, p.Window.End = true, "01:00", "05:00"
	if p.inWindow(at(time.Monday, "00:59"), time.UTC) || !p.inWindow(at(time.Monday, "01:00"), time.UTC) ||
		!p.inWindow(at(time.Monday, "04:59"), time.UTC) || p.inWindow(at(time.Monday, "05:00"), time.UTC) {
		t.Error("a same-day window includes its start and excludes its end")
	}
	p.Window.Days = []int{6} // Saturday
	if p.inWindow(at(time.Monday, "02:00"), time.UTC) || !p.inWindow(at(time.Saturday, "02:00"), time.UTC) {
		t.Error("days limit the window")
	}
	// Across midnight: Saturday 22:00 to Sunday 04:00 belongs to Saturday.
	p.Window.Start, p.Window.End = "22:00", "04:00"
	if !p.inWindow(at(time.Saturday, "23:30"), time.UTC) || !p.inWindow(at(time.Sunday, "03:00"), time.UTC) ||
		p.inWindow(at(time.Sunday, "23:30"), time.UTC) || p.inWindow(at(time.Saturday, "03:00"), time.UTC) ||
		p.inWindow(at(time.Sunday, "04:00"), time.UTC) {
		t.Error("a window across midnight belongs to the day it starts on")
	}
	// The device's time zone decides.
	ny, err := time.LoadLocation("America/New_York")
	if err == nil {
		p.Window.Days, p.Window.Start, p.Window.End = nil, "01:00", "05:00"
		utc := time.Date(2026, 11, 30, 7, 0, 0, 0, time.UTC) // 02:00 in New York
		if !p.inWindow(utc, ny) || p.inWindow(utc, time.UTC) {
			t.Error("the window is in device local time")
		}
	}
}

func TestUpdateBackoffAndPilot(t *testing.T) {
	if updateBackoff(1) != 15*time.Minute || updateBackoff(2) != time.Hour || updateBackoff(99) != 24*time.Hour || updateBackoff(0) != 15*time.Minute {
		t.Error("unexpected backoff steps")
	}
	// The pilot percentage is stable per device and roughly proportional.
	in := 0
	for id := int64(1); id <= 2000; id++ {
		b := pilotBucket(id, 7)
		if b != pilotBucket(id, 7) || b < 0 || b > 99 {
			t.Fatalf("bucket for %d is not stable or out of range: %d", id, b)
		}
		if b < 10 {
			in++
		}
	}
	if in < 140 || in > 260 {
		t.Errorf("a 10%% pilot of 2000 devices picked %d", in)
	}
	// A different rollout picks a different ring.
	same := 0
	for id := int64(1); id <= 200; id++ {
		if (pilotBucket(id, 7) < 10) == (pilotBucket(id, 8) < 10) && pilotBucket(id, 7) < 10 {
			same++
		}
	}
	if same > 15 {
		t.Errorf("two rollouts share too much of their pilot ring: %d", same)
	}
}

func TestValidUpdatePolicy(t *testing.T) {
	ok := []map[string]any{
		nil,
		{},
		{"auto": false},
		{"pin_version": "0.1.6"},
		{"window": map[string]any{"enabled": true, "days": []any{0.0, 6.0}, "start": "22:00", "end": "04:00"}},
	}
	for _, c := range ok {
		var v any
		if c != nil {
			v = c
		}
		if err := validUpdatePolicy(v); err != nil {
			t.Errorf("%v should be valid: %v", c, err)
		}
	}
	bad := []map[string]any{
		{"pin_version": "latest"},
		{"auto": "yes"},
		{"window": map[string]any{"enabled": true, "start": "1am", "end": "05:00"}},
		{"window": map[string]any{"enabled": true, "start": "01:00", "end": "01:00"}},
		{"window": map[string]any{"days": []any{7.0}}},
	}
	for _, c := range bad {
		if err := validUpdatePolicy(c); err == nil {
			t.Errorf("%v should be rejected", c)
		}
	}
}
