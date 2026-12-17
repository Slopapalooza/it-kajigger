package updater

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/release"
)

// fakeClock is a clock the test moves by hand; backup jobs read it from their own goroutines.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// setupSchedule is setup with a clock at start, a schedule kept since a week before it, and backups daily at 02:00
// UTC.
func setupSchedule(t *testing.T, start time.Time) (*Updater, *fakeDocker, *fakeClock) {
	t.Helper()
	u, f, _ := setup(t)
	clk := &fakeClock{now: start}
	u.clock = clk.Now
	u.bmu.Lock()
	u.bs.Since = start.Add(-7 * 24 * time.Hour)
	u.bs.Config = release.DefaultBackupConfig()
	u.bmu.Unlock()
	u.saveBackups()
	return u, f, clk
}

// tick runs one pass of the backup loop and waits for the job it started, if any.
func tick(t *testing.T, u *Updater) {
	t.Helper()
	u.nextScheduleCheck = time.Time{}
	u.backupTick(context.Background())
	waitIdle(t, u)
}

func waitIdle(t *testing.T, u *Updater) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for u.jobRunning.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the backup job did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func backupStatus(t *testing.T, u *Updater) release.BackupStatus {
	t.Helper()
	var st release.BackupStatus
	found, err := release.ReadJSON(u.updateDir, release.BackupStatusFile, &st)
	if err != nil || !found {
		t.Fatalf("no backup status: %v", err)
	}
	return st
}

func backupRequest(t *testing.T, u *Updater, id, action, name, note string) {
	t.Helper()
	must(t, release.WriteJSON(u.updateDir, release.BackupRequestFile, release.BackupRequest{ID: id, Action: action, Name: name, Note: note,
		RequestedBy: "Test Admin", RequestedAt: time.Now()}, 0o600))
}

func TestScheduledBackupRunsOnceWhenDueAndTestsIt(t *testing.T) {
	u, f, clk := setupSchedule(t, time.Date(2026, 12, 16, 23, 30, 0, 0, time.UTC))
	tick(t, u)
	// 23:30, and the schedule began a week ago: the 02:00 backup of the day is due (late: the updater was down).
	list := u.listBackups()
	if len(list) != 1 || list[0].Kind != release.BackupScheduled {
		t.Fatalf("backups after the first tick: %+v", list)
	}
	st := backupStatus(t, u)
	if st.LastSchedule == nil || !st.LastSchedule.OK || st.LastSuccess == nil {
		t.Fatalf("schedule result: %+v", st.LastSchedule)
	}
	if !f.saw("test restore") || !f.saw("scratch dropped") || st.LastTest == nil || !st.LastTest.OK || st.LastTest.Tables != 250 {
		t.Fatalf("the first scheduled backup was not test restored: %+v %v", st.LastTest, f.log)
	}
	if list := u.listBackups(); list[0].Test == nil || !list[0].Test.OK {
		t.Error("the test result is not recorded with the backup")
	}
	if !strings.HasPrefix(list[0].Path, "/srv/it-kajigger/deploy/backups/") || !strings.HasSuffix(list[0].Name, "-1.3.0-scheduled") {
		t.Errorf("backup %s at %s", list[0].Name, list[0].Path)
	}

	// Nothing more until 02:00.
	clk.Set(time.Date(2026, 12, 17, 1, 59, 0, 0, time.UTC))
	tick(t, u)
	if n := len(u.listBackups()); n != 1 {
		t.Fatalf("a second backup before it was due: %d", n)
	}
	clk.Set(time.Date(2026, 12, 17, 2, 0, 30, 0, time.UTC))
	tick(t, u)
	if n := len(u.listBackups()); n != 2 {
		t.Fatalf("today's backup did not run: %d backups", n)
	}
	// A test restore runs once a week, not after every backup.
	tests := 0
	for _, j := range backupStatus(t, u).Jobs {
		if j.Action == release.ActionTestRestore {
			tests++
		}
	}
	if tests != 1 {
		t.Errorf("%d test restores, want 1", tests)
	}
}

func TestScheduledBackupWaitsForMaintenanceAndUpdates(t *testing.T) {
	u, f, _ := setupSchedule(t, time.Date(2026, 12, 17, 2, 5, 0, 0, time.UTC))
	f.maint = "1"
	tick(t, u)
	if n := len(u.listBackups()); n != 0 {
		t.Fatal("a backup ran during maintenance mode")
	}
	if st := backupStatus(t, u); st.Waiting != "Maintenance mode is on." || st.NextAt == nil {
		t.Fatalf("waiting = %q, next %v", st.Waiting, st.NextAt)
	}
	f.maint = "0"
	f.server = "exited"
	tick(t, u)
	if st := backupStatus(t, u); !strings.Contains(st.Waiting, "not running") {
		t.Fatalf("waiting = %q", st.Waiting)
	}
	f.server = ""
	// An update between its preparation and its install: the backup waits, or maintenance mode would wait for it.
	must(t, release.WriteJSON(u.deployDir, runFile, release.Status{RunID: "run-x", State: release.StatePrepared}, 0o600))
	tick(t, u)
	if st := backupStatus(t, u); st.Waiting != "An update is in progress." {
		t.Fatalf("waiting = %q", st.Waiting)
	}
	must(t, release.WriteJSON(u.deployDir, runFile, release.Status{RunID: "run-x", State: release.StateSucceeded}, 0o600))
	tick(t, u)
	if n := len(u.listBackups()); n != 1 {
		t.Fatalf("the backup did not run once nothing stood in the way: %d", n)
	}
	if st := backupStatus(t, u); st.Waiting != "" {
		t.Errorf("still waiting: %q", st.Waiting)
	}
}

func TestFailedScheduledBackupIsTriedAgainHourly(t *testing.T) {
	u, f, clk := setupSchedule(t, time.Date(2026, 12, 17, 2, 1, 0, 0, time.UTC))
	f.failDump = true
	tick(t, u)
	st := backupStatus(t, u)
	if st.LastSchedule == nil || st.LastSchedule.OK || st.LastSchedule.Tries != 1 || !strings.Contains(st.LastSchedule.Error, "pg_dump") {
		t.Fatalf("after a failure: %+v", st.LastSchedule)
	}
	if entries, _ := os.ReadDir(u.backupRoot()); len(entries) != 0 {
		t.Error("a failed backup left its folder behind")
	}
	clk.Add(30 * time.Minute)
	tick(t, u)
	if backupStatus(t, u).LastSchedule.Tries != 1 {
		t.Fatal("tried again within the hour")
	}
	f.failDump = false
	clk.Add(31 * time.Minute)
	tick(t, u)
	st = backupStatus(t, u)
	if !st.LastSchedule.OK || st.LastSchedule.Tries != 2 || len(u.listBackups()) != 1 {
		t.Fatalf("the second try: %+v", st.LastSchedule)
	}
}

func TestScheduleDoesNotMakeUpForTimesBeforeItBegan(t *testing.T) {
	u, f, _ := setupSchedule(t, time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC))
	u.bmu.Lock()
	u.bs.Since = time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC) // first started today, after 02:00
	u.bmu.Unlock()
	u.saveBackups()
	tick(t, u)
	if f.saw("dump") {
		t.Fatal("a backup ran for a time before the schedule began")
	}
	st := backupStatus(t, u)
	if st.NextAt == nil || !st.NextAt.Equal(time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)) {
		t.Errorf("next = %v", st.NextAt)
	}
	// Turned off: nothing is due at all.
	cfg := release.DefaultBackupConfig()
	cfg.Enabled = false
	must(t, release.WriteJSON(u.updateDir, release.BackupConfigFile, cfg, 0o644))
	tick(t, u)
	if st := backupStatus(t, u); st.NextAt != nil || st.Config.Enabled {
		t.Errorf("off: %+v", st)
	}
}

func TestBackupRequestsPinAndDelete(t *testing.T) {
	u, _, clk := setupSchedule(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	u.bmu.Lock()
	u.bs.Config.Enabled = false
	u.bmu.Unlock()
	backupRequest(t, u, "req-1", release.ActionBackup, "", "Before moving\nthe VM")
	tick(t, u)
	list := u.listBackups()
	if len(list) != 1 || list[0].Kind != release.BackupManual || list[0].Note != "Before moving the VM" {
		t.Fatalf("manual backup: %+v", list)
	}
	first := list[0].Name
	if j := backupStatus(t, u).Jobs[0]; j.ID != "req-1" || j.State != release.JobDone || j.Name != first || j.RequestedBy != "Test Admin" {
		t.Fatalf("job: %+v", j)
	}
	// The heartbeat written as the backup ends lists it and no longer names a job as running, or the server would
	// refuse Copy off-host and Test restore until the next one (found in the lab).
	var hb release.Updater
	if found, err := release.ReadJSON(u.updateDir, release.UpdaterFile, &hb); !found || err != nil || hb.Busy != "" || len(hb.Backups) != 1 {
		t.Fatalf("heartbeat after the backup: busy %q, %d backups, %v", hb.Busy, len(hb.Backups), err)
	}
	// The same request again is not run twice.
	backupRequest(t, u, "req-1", release.ActionBackup, "", "")
	tick(t, u)
	if len(u.listBackups()) != 1 {
		t.Fatal("a request was run twice")
	}

	clk.Add(time.Hour)
	backupRequest(t, u, "req-2", release.ActionBackup, "", "")
	tick(t, u)
	backupRequest(t, u, "req-3", release.ActionPin, first, "")
	tick(t, u)
	if b := u.listBackups(); !b[1].Pinned {
		t.Fatal("not pinned")
	}
	backupRequest(t, u, "req-4", release.ActionDelete, first, "")
	tick(t, u)
	if j := backupStatus(t, u).Jobs[0]; j.State != release.JobFailed || !strings.Contains(j.Error, "pinned") {
		t.Fatalf("deleting a pinned backup: %+v", j)
	}
	backupRequest(t, u, "req-5", release.ActionUnpin, first, "")
	tick(t, u)
	newest := u.listBackups()[0].Name
	backupRequest(t, u, "req-6", release.ActionDelete, newest, "")
	tick(t, u)
	if j := backupStatus(t, u).Jobs[0]; j.State != release.JobFailed || !strings.Contains(j.Error, "newest") {
		t.Fatalf("deleting the newest backup: %+v", j)
	}
	backupRequest(t, u, "req-7", release.ActionDelete, "../../.env", "")
	tick(t, u)
	if j := backupStatus(t, u).Jobs[0]; j.State != release.JobFailed {
		t.Fatalf("a path as a backup name: %+v", j)
	}
	if _, err := os.Stat(filepath.Join(u.deployDir, ".env")); err != nil {
		t.Fatal(".env is gone")
	}
	backupRequest(t, u, "req-8", release.ActionDelete, first, "")
	tick(t, u)
	if list := u.listBackups(); len(list) != 1 || list[0].Name != newest {
		t.Fatalf("after deleting: %+v", list)
	}
	backupRequest(t, u, "req-9", release.ActionTestRestore, "", "")
	tick(t, u)
	if st := backupStatus(t, u); st.LastTestOf != newest || st.LastTest == nil || !st.LastTest.OK {
		t.Fatalf("test restore on request: %+v %s", st.LastTest, st.LastTestOf)
	}
	if len(backupStatus(t, u).Jobs) > maxJobs {
		t.Error("too many jobs kept")
	}
}

func TestRetentionKeepsDaysWeeksAndMonths(t *testing.T) {
	cfg := release.DefaultBackupConfig() // 7 daily, 4 weekly, 3 monthly, 5 update
	var list []release.Backup
	start := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	for d := 0; d < 120; d++ { // 120 daily scheduled backups, newest first
		list = append(list, release.Backup{Name: fmt.Sprintf("s%03d", d), Kind: release.BackupScheduled, CreatedAt: start.AddDate(0, 0, -d)})
	}
	for i := 0; i < 8; i++ {
		list = append(list, release.Backup{Name: fmt.Sprintf("u%d", i), Kind: release.BackupUpdate, CreatedAt: start.AddDate(0, 0, -200-i)})
	}
	list = append(list,
		release.Backup{Name: "manual", Kind: release.BackupManual, CreatedAt: start.AddDate(-1, 0, 0)},
		release.Backup{Name: "pinned", Kind: release.BackupScheduled, Pinned: true, CreatedAt: start.AddDate(-1, 0, 0)},
		release.Backup{Name: "future-kind", Kind: "restore", CreatedAt: start.AddDate(-1, 0, 0)})
	keep := keepSet(list, cfg, "")
	scheduled := 0
	for _, b := range list[:120] {
		if keep[b.Name] {
			scheduled++
		}
	}
	// 7 days; the weeks and months add the newest of each that the days do not cover already: about 7 + 3 + 2.
	if scheduled < 10 || scheduled > 14 {
		t.Errorf("kept %d scheduled backups", scheduled)
	}
	for d := 0; d < 7; d++ {
		if !keep[fmt.Sprintf("s%03d", d)] {
			t.Errorf("day %d not kept", d)
		}
	}
	if keep["s100"] {
		t.Error("a backup older than three months was kept")
	}
	updates := 0
	for i := 0; i < 8; i++ {
		if keep[fmt.Sprintf("u%d", i)] {
			updates++
		}
	}
	if updates != 5 || !keep["u0"] || keep["u7"] {
		t.Errorf("update backups kept: %d", updates)
	}
	for _, n := range []string{"manual", "pinned", "future-kind"} {
		if !keep[n] {
			t.Errorf("%s not kept", n)
		}
	}
	// A configuration that asks for nothing still keeps the newest of each.
	keep = keepSet(list, release.BackupConfig{TimeZone: "UTC"}, "")
	if !keep["s000"] || !keep["u0"] {
		t.Error("an empty configuration deleted everything")
	}
}

func TestPruneDeletesWhatRetentionDoesNotKeep(t *testing.T) {
	u, _, clk := setupSchedule(t, time.Date(2026, 12, 1, 2, 30, 0, 0, time.UTC))
	cfg := release.DefaultBackupConfig()
	cfg.KeepDaily, cfg.KeepWeekly, cfg.KeepMonthly = 2, 1, 1
	must(t, release.WriteJSON(u.updateDir, release.BackupConfigFile, cfg, 0o644))
	for d := 0; d < 5; d++ {
		tick(t, u)
		clk.Add(24 * time.Hour)
	}
	if n := len(u.listBackups()); n != 2 {
		t.Fatalf("%d backups kept, want 2", n)
	}
}

func TestOldFormatBackupsAreListedAsUpdateBackups(t *testing.T) {
	u, _, _ := setup(t)
	dir := filepath.Join(u.backupRoot(), "20261201-120000-1.2.0-to-1.3.0")
	must(t, os.MkdirAll(dir, 0o700))
	must(t, os.WriteFile(filepath.Join(dir, dumpFile), []byte("x"), 0o600))
	must(t, release.WriteJSON(dir, backupMeta, backupInfo{Format: backupFormatV1, CreatedAt: time.Now(), From: "1.2.0", To: "1.3.0",
		Files: []fileHash{{Name: dumpFile, Size: 1}}}, 0o600))
	list := u.listBackups()
	if len(list) != 1 || list[0].Kind != release.BackupUpdate || list[0].To != "1.3.0" {
		t.Fatalf("%+v", list)
	}
	must(t, u.setPinned(list[0].Name, true))
	if !u.listBackups()[0].Pinned {
		t.Error("an old backup could not be pinned")
	}
}

func TestArchiveCheckFindsDamage(t *testing.T) {
	src := t.TempDir()
	must(t, os.WriteFile(filepath.Join(src, "a.bin"), []byte(strings.Repeat("data", 50000)), 0o600))
	arch := filepath.Join(t.TempDir(), "a.tar.gz")
	if _, err := tarDir(src, arch, true); err != nil {
		t.Fatal(err)
	}
	must(t, checkArchive(arch))
	raw, _ := os.ReadFile(arch)
	must(t, os.WriteFile(arch, raw[:len(raw)/2], 0o600))
	if checkArchive(arch) == nil {
		t.Error("a truncated archive passed the check")
	}
}

func TestBackupConfigTimes(t *testing.T) {
	c := release.BackupConfig{Enabled: true, Time: "02:00", TimeZone: "America/Chicago"}.Normalize()
	loc, _ := time.LoadLocation("America/Chicago")
	now := time.Date(2026, 12, 17, 1, 0, 0, 0, loc)
	if got := c.LastDue(now); !got.Equal(time.Date(2026, 12, 16, 2, 0, 0, 0, loc)) {
		t.Errorf("last due %v", got)
	}
	if got := c.NextDue(now); !got.Equal(time.Date(2026, 12, 17, 2, 0, 0, 0, loc)) {
		t.Errorf("next due %v", got)
	}
	bad := release.BackupConfig{Time: "25:99", TimeZone: "Nowhere/Land", KeepDaily: 1000}.Normalize()
	if bad.Time != "02:00" || bad.TimeZone != "UTC" || bad.KeepDaily != release.MaxKeepDaily || bad.KeepWeekly != 1 {
		t.Errorf("normalized: %+v", bad)
	}
}
