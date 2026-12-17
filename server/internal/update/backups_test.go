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

func TestOffHostCopyProblems(t *testing.T) {
	cfg := release.DefaultBackupConfig()
	cfg.Offsite = release.Offsite{Kind: release.OffsiteS3, Endpoint: "https://storage.example.com", Bucket: "b"}.Normalize()
	now := time.Date(2026, 12, 17, 6, 0, 0, 0, time.UTC)
	ok := time.Date(2026, 12, 17, 2, 10, 0, 0, time.UTC)
	st := &release.BackupStatus{Since: ok.Add(-30 * 24 * time.Hour), LastSuccess: &ok,
		LastSchedule: &release.ScheduleResult{Due: ok.Add(-10 * time.Minute), At: &ok, OK: true},
		Offsite: &release.OffsiteStatus{Target: "b at storage.example.com",
			LastCopy: &release.CopyResult{Name: "20261217-020000-0.1.20-scheduled", At: ok.Add(time.Minute), OK: false, Error: "the bucket is full", Scheduled: true}}}
	p := problemFor(cfg, st, true, "", now)
	if p == nil || p.Kind != "offsite_failed" || !strings.Contains(p.Message, "the bucket is full") || !strings.Contains(p.Message, "b at storage.example.com") {
		t.Fatalf("failed copy: %+v", p)
	}
	// A later copy that worked clears it; so does turning copies off.
	later := ok.Add(time.Hour)
	st.Offsite.LastSuccess = &later
	if p := problemFor(cfg, st, true, "", now); p != nil {
		t.Errorf("after a successful copy: %+v", p)
	}
	st.Offsite.LastSuccess = nil
	cfg.Offsite = release.Offsite{}
	if p := problemFor(cfg, st, true, "", now); p != nil {
		t.Errorf("with copies turned off: %+v", p)
	}
}

func TestDownloadFileNames(t *testing.T) {
	for name, want := range map[string]bool{
		"0123456789abcdef01234567.itkj-backup":       true,
		"0123456789abcdef01234567.partial":           false,
		"../0123456789abcdef0123456.itkj-backup":     false,
		"0123456789ABCDEF01234567.itkj-backup":       false,
		"0123456789abcdef01234567.itkj-backup/extra": false,
	} {
		if got := downloadFileRe.MatchString(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The heartbeat says a job runs for up to 30 s after it ended; a newer backup report that shows none running wins.
func TestAJobEndedSinceTheHeartbeat(t *testing.T) {
	hb := time.Date(2026, 12, 17, 17, 20, 30, 0, time.UTC)
	ended := &release.BackupStatus{UpdatedAt: hb.Add(10 * time.Second), Jobs: []release.BackupJob{{State: release.JobDone}, {State: release.JobFailed}}}
	if !jobEndedSince(ended, hb) {
		t.Error("a newer report with no job running")
	}
	running := &release.BackupStatus{UpdatedAt: hb.Add(10 * time.Second), Jobs: []release.BackupJob{{State: release.JobRunning}, {State: release.JobDone}}}
	older := &release.BackupStatus{UpdatedAt: hb.Add(-time.Second), Jobs: []release.BackupJob{{State: release.JobDone}}}
	for name, st := range map[string]*release.BackupStatus{"a job running": running, "an older report": older, "no report": nil} {
		if jobEndedSince(st, hb) {
			t.Errorf("%s: taken for ended", name)
		}
	}
}
