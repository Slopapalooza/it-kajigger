package update

import (
	"strings"
	"testing"
	"time"

	"kajigger/internal/release"
)

func TestBackupProblems(t *testing.T) {
	cfg := release.DefaultBackupConfig() // daily at 02:00 UTC
	now := time.Date(2026, 12, 17, 6, 0, 0, 0, time.UTC)
	due := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	ok := due.Add(10 * time.Minute)
	since := due.Add(-30 * 24 * time.Hour)

	if p := problemFor(cfg, nil, false, "no updater", now); p != nil {
		t.Errorf("without an updater report: %+v", p)
	}
	healthy := &release.BackupStatus{Since: since, LastSuccess: &ok, LastSchedule: &release.ScheduleResult{Due: due, At: &ok, OK: true}}
	if p := problemFor(cfg, healthy, true, "", now); p != nil {
		t.Errorf("healthy: %+v", p)
	}

	at := due.Add(5 * time.Minute)
	yesterday := ok.Add(-24 * time.Hour)
	failed := &release.BackupStatus{Since: since, LastSuccess: &yesterday,
		LastSchedule: &release.ScheduleResult{Due: due, At: &at, OK: false, Error: "not enough free space", Tries: 1}}
	p := problemFor(cfg, failed, true, "", now)
	if p == nil || p.Kind != "failed" || !strings.Contains(p.Message, "not enough free space") {
		t.Fatalf("failed: %+v", p)
	}
	failedKey := p.key
	// The next scheduled backup that succeeds clears it.
	later := due.Add(24*time.Hour + time.Minute)
	failed.LastSuccess = &later
	if p := problemFor(cfg, failed, true, "", now.Add(24*time.Hour)); p != nil && p.Kind == "failed" {
		t.Errorf("a later success still reports the failure: %+v", p)
	}

	// Missed: nothing since yesterday, more than 3 hours after 02:00.
	missed := &release.BackupStatus{Since: since, LastSuccess: &yesterday, Waiting: "Maintenance mode is on."}
	if p := problemFor(cfg, missed, true, "", due.Add(2*time.Hour)); p != nil {
		t.Errorf("missed within the grace time: %+v", p)
	}
	p = problemFor(cfg, missed, true, "", now)
	if p == nil || p.Kind != "missed" || !strings.Contains(p.Message, "Maintenance mode is on") {
		t.Fatalf("missed: %+v", p)
	}
	p = problemFor(cfg, missed, false, "The updater has not reported since Dec 16.", now)
	if p == nil || !strings.Contains(p.Message, "has not reported") {
		t.Fatalf("missed with the updater gone: %+v", p)
	}
	// Not missed when the schedule began after that time, or is off.
	missed.Since = due.Add(time.Hour)
	if p := problemFor(cfg, missed, true, "", now); p != nil {
		t.Errorf("before the schedule began: %+v", p)
	}
	off := cfg
	off.Enabled = false
	missed.Since = since
	if p := problemFor(off, missed, true, "", now); p != nil {
		t.Errorf("schedule off: %+v", p)
	}

	healthy.LastTest = &release.TestResult{At: ok, OK: false, Error: "the dump did not restore"}
	healthy.LastTestOf = "20261217-020000-0.1.19-scheduled"
	p = problemFor(cfg, healthy, true, "", now)
	if p == nil || p.Kind != "test_failed" || !strings.Contains(p.Message, healthy.LastTestOf) {
		t.Fatalf("test failed: %+v", p)
	}
	if p.key == failedKey {
		t.Error("different problems share a notification key")
	}
}
