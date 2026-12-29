package rmm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// agentSource reads a file of the agent's source, named from agent/. It looks from this file's own folder, as
// sampleFrame does: the integration tests move the working directory (TestMain in fields_integration_test.go),
// and a path from there would miss the file and skip the test that needs it.
func agentSource(name string) ([]byte, error) {
	_, here, _, _ := runtime.Caller(0)
	return os.ReadFile(filepath.Join(filepath.Dir(here), "../../../agent", name))
}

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

// Failures pause a rollout after two devices unless the settings say otherwise, also in settings saved before there was
// a choice.
func TestFailurePauseSettings(t *testing.T) {
	for _, c := range []struct {
		saved string
		pause bool
		limit int
		words string
	}{
		{`{}`, true, 2, "yes, after 2 failed devices"},
		{`{"auto_rollout":"pilot","keep_builds":5}`, true, 2, "yes, after 2 failed devices"},
		{`{"pause_on_failures":true,"max_failures":1}`, true, 1, "yes, after 1 failed device"},
		{`{"max_failures":25}`, true, 25, "yes, after 25 failed devices"},
		{`{"pause_on_failures":false,"max_failures":25}`, false, 25, "no"},
	} {
		var s agentUpdateSettings
		if err := json.Unmarshal([]byte(c.saved), &s); err != nil {
			t.Fatal(err)
		}
		if s.pauseOnFailures() != c.pause || s.maxFailures() != c.limit || s.describePause() != c.words {
			t.Errorf("%s: pause %v, limit %d, %q", c.saved, s.pauseOnFailures(), s.maxFailures(), s.describePause())
		}
	}
	for n, ok := range map[int]bool{-1: false, 0: false, 1: true, 1000: true, 1001: false} {
		if err := validMaxFailures(n); (err == nil) != ok {
			t.Errorf("limit %d: %v", n, err)
		}
	}
}

// failureReasons are reasons an attempt fails with, and whether they say that the device could not download the build.
var failureReasons = []struct {
	reason string
	never  bool
}{
	{"the download could not be started: error sending request for url (https://itkj.example/agent/v1/download/agent): client error (Connect): " +
		"dns error: No such host is known. (os error 11001)", true},
	{"the download could not be started: error sending request for url (https://itkj.example/x): operation timed out", true},
	{"the download was interrupted: error decoding response body", true},
	{"the download returned 404 Not Found", true},
	{"the tray helper could not be downloaded: the download could not be started: dns error", true},
	{"the tray helper could not be downloaded: the download returned 502 Bad Gateway", true},

	{"the SHA-256 of the download does not match (got 00)", false},
	{"the tray helper could not be downloaded: the SHA-256 of the download does not match (got 00)", false},
	{"the downloaded agent was refused: the file is not signed", false},
	{"the tray helper could not be downloaded: the downloaded tray helper was refused: the file is not signed", false},
	{"the downloaded agent was refused: the build is version 0.1.2, not the 0.1.3 the update named", false},
	{"the download is larger than expected", false},
	{"the download is empty", false},
	{"could not write the download: There is not enough space on the disk. (os error 112)", false},
	{"the update message is not valid", false},
	{"the device was offered the update 36 times and never started it", false},
	{"the device has not come back since it started updating", false},
	{"it failed: the download could not be started", false},
	{"the tray helper could not be downloaded: ", false},
	{"", false},
}

func TestNeverDownloaded(t *testing.T) {
	for _, c := range failureReasons {
		if got := neverDownloaded(c.reason); got != c.never {
			t.Errorf("%q: %v; want %v", c.reason, got, c.never)
		}
	}
}

// The server tells a failed download by the agent's texts, so the agent must keep them, and must report "started" only
// once it has everything.
func TestDownloadFailuresMatchTheAgent(t *testing.T) {
	raw, err := agentSource("crates/agent/src/selfupdate.rs")
	if err != nil {
		t.Skip("the agent's source is not here")
	}
	src, _, _ := strings.Cut(string(raw), "#[cfg(test)]")
	for _, want := range append([]string{strings.TrimSuffix(trayDownloadFailure, ": ") + `"`}, downloadFailures...) {
		if strings.Count(src, `"`+want) != 1 {
			t.Errorf("the agent does not have the text %q once", want)
		}
	}
	agent, tray, started := strings.LastIndex(src, "download_with_retry("), strings.LastIndex(src, "download_tray(core, message, &dir)"), strings.LastIndex(src, `"started", ""`)
	if agent < 0 || tray < 0 || started < agent || started < tray {
		t.Errorf("the agent reports started (%d) before its downloads (%d, %d)", started, agent, tray)
	}
}
