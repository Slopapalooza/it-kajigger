package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"kajigger/internal/offsite"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

// Scheduled backups and backup jobs (docs/self-update.md, section 6). The server writes the schedule into
// backup-config.json and one job at a time into backup-request.json; the updater keeps its own copy of the schedule
// and what it did in backupStateFile (in the deployment folder, which the server cannot write), runs the schedule
// from that copy even while the server is down, and reports in backup-status.json.

const backupStateFile = ".updater-backups.json"

// backupState is the updater's own record of backups.
type backupState struct {
	Config release.BackupConfig `json:"config"`
	// Since is when the updater started keeping a schedule. A scheduled time before it is not made up for.
	Since        time.Time               `json:"since"`
	LastSchedule *release.ScheduleResult `json:"last_scheduled,omitempty"`
	LastSuccess  *time.Time              `json:"last_success,omitempty"`
	LastTest     *release.TestResult     `json:"last_test,omitempty"`
	LastTestOf   string                  `json:"last_test_of,omitempty"`
	Jobs         []release.BackupJob     `json:"jobs"`
	Offsite      *release.OffsiteStatus  `json:"offsite,omitempty"`
}

const (
	maxJobs    = 10
	maxJobLog  = 150
	testEvery  = 7 * 24 * time.Hour
	retryAfter = time.Hour
	maxTries   = 3
	// How often a due backup that waits (maintenance mode, an update) looks again.
	waitRecheck = time.Minute
)

// loadBackupState reads the updater's record, or starts one with the default schedule.
func (u *Updater) loadBackupState() {
	var bs backupState
	found, err := release.ReadJSON(u.deployDir, backupStateFile, &bs)
	if err != nil {
		slog.Warn("unreadable backup record; starting a new one", "err", err)
	}
	if !found || err != nil {
		bs = backupState{Config: release.DefaultBackupConfig(), Since: u.clock().UTC()}
	}
	bs.Config = bs.Config.Normalize()
	if bs.Since.IsZero() {
		bs.Since = u.clock().UTC()
	}
	if bs.Jobs == nil {
		bs.Jobs = []release.BackupJob{}
	}
	// A job that was running when the updater stopped did not finish.
	for i := range bs.Jobs {
		if bs.Jobs[i].State == release.JobRunning || bs.Jobs[i].State == release.JobWaiting {
			now := u.clock().UTC()
			bs.Jobs[i].State, bs.Jobs[i].FinishedAt, bs.Jobs[i].Error = release.JobFailed, &now, "The updater stopped while this job ran."
		}
	}
	u.bmu.Lock()
	u.bs = bs
	u.offsiteFor(bs.Config.Offsite)
	u.bmu.Unlock()
	u.offsiteCheck.Store(bs.Config.Offsite.Kind != "")
	u.saveBackups()
}

// saveBackups writes the updater's record and the server's copy (backup-status.json).
func (u *Updater) saveBackups() {
	u.bmu.Lock()
	defer u.bmu.Unlock()
	u.saveBackupsLocked()
}

func (u *Updater) saveBackupsLocked() {
	if err := release.WriteJSON(u.deployDir, backupStateFile, u.bs, 0o600); err != nil {
		slog.Error("write backup record", "err", err)
	}
	st := release.BackupStatus{UpdatedAt: u.clock().UTC(), Config: u.bs.Config, Waiting: u.waiting, LastSchedule: u.bs.LastSchedule,
		LastSuccess: u.bs.LastSuccess, LastTest: u.bs.LastTest, LastTestOf: u.bs.LastTestOf, Jobs: u.bs.Jobs, Since: u.bs.Since, Offsite: u.bs.Offsite}
	st.Config.Offsite.Credentials = "" // sealed, but the report has no use for them
	if u.bs.Config.Enabled {
		next := u.bs.Config.NextDue(u.clock())
		if due := u.bs.Config.LastDue(u.clock()); u.pending(due) {
			next = due
		}
		st.NextAt = &next
	}
	if err := release.WriteJSON(u.updateDir, release.BackupStatusFile, st, 0o644); err != nil {
		slog.Error("write backup status", "err", err)
	}
}

// backupLoop takes the server's backup configuration and requests, and runs the schedule.
func (u *Updater) backupLoop(ctx context.Context) {
	t := time.NewTicker(u.pickupEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					slog.Error("backup loop panicked", "panic", rec)
				}
			}()
			u.backupTick(ctx)
		}()
	}
}

func (u *Updater) backupTick(ctx context.Context) {
	u.takeBackupConfig()
	if req := u.takeBackupRequest(); req != nil {
		u.handleBackupRequest(ctx, req)
	}
	u.scheduleTick(ctx)
	u.checkOffsite(ctx)
	u.pruneDownloads()
}

// takeBackupConfig copies a changed configuration from the server. It is normalized first: at least one backup of
// each kind is kept, whatever the file says.
func (u *Updater) takeBackupConfig() {
	var c release.BackupConfig
	found, err := release.ReadJSON(u.updateDir, release.BackupConfigFile, &c)
	if err != nil || !found {
		return
	}
	c = c.Normalize()
	u.bmu.Lock()
	changed := c != u.bs.Config
	if changed {
		if c.Enabled && !u.bs.Config.Enabled {
			// Turned on: the next scheduled time counts, not one that passed while it was off.
			u.bs.Since = u.clock().UTC()
		}
		offsiteChanged := c.Offsite != u.bs.Config.Offsite
		u.bs.Config = c
		u.offsiteFor(c.Offsite)
		u.saveBackupsLocked()
		if offsiteChanged {
			u.offsiteCheck.Store(c.Offsite.Kind != "")
		}
	}
	u.bmu.Unlock()
	if changed {
		slog.Info("backup settings changed", "enabled", c.Enabled, "time", c.Time, "time_zone", c.TimeZone,
			"keep", fmt.Sprintf("%d daily, %d weekly, %d monthly, %d update", c.KeepDaily, c.KeepWeekly, c.KeepMonthly, c.KeepUpdate),
			"off_host", nonEmpty(offsite.Label(c.Offsite), "none"))
	}
}

func (u *Updater) backupConfig() release.BackupConfig {
	u.bmu.Lock()
	defer u.bmu.Unlock()
	return u.bs.Config
}

// takeBackupRequest reads and removes backup-request.json.
func (u *Updater) takeBackupRequest() *release.BackupRequest {
	var req release.BackupRequest
	found, err := release.ReadJSON(u.updateDir, release.BackupRequestFile, &req)
	_ = os.Remove(filepath.Join(u.updateDir, release.BackupRequestFile))
	if err != nil {
		slog.Warn("unreadable backup request", "err", err)
		return nil
	}
	if !found {
		return nil
	}
	return &req
}

// cleanNote keeps a note short and on one line.
func cleanNote(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

func (u *Updater) handleBackupRequest(ctx context.Context, req *release.BackupRequest) {
	req.ID = strings.TrimSpace(req.ID)
	if req.ID == "" || len(req.ID) > 64 {
		slog.Warn("ignoring a backup request without a valid id")
		return
	}
	u.bmu.Lock()
	for _, j := range u.bs.Jobs {
		if j.ID == req.ID {
			u.bmu.Unlock()
			return // already seen
		}
	}
	u.bmu.Unlock()
	job := u.newJob(req.ID, req.Action, cleanNote(req.RequestedBy))
	job.Name, job.Note = req.Name, cleanNote(req.Note)
	switch req.Action {
	case release.ActionPin, release.ActionUnpin:
		u.startJob(job)
		pinned := req.Action == release.ActionPin
		if err := u.setPinned(req.Name, pinned); err != nil {
			u.endJob(job, err)
			return
		}
		u.jobLog(job, "%s %s", map[bool]string{true: "Pinned", false: "Unpinned"}[pinned], req.Name)
		u.endJob(job, nil)
	case release.ActionDelete:
		u.startJob(job)
		if err := u.deleteBackup(req.Name); err != nil {
			u.endJob(job, err)
			return
		}
		u.jobLog(job, "Deleted %s", req.Name)
		u.endJob(job, nil)
	case release.ActionBackup, release.ActionTestRestore, release.ActionCopy, release.ActionDownload:
		if !u.jobRunning.CompareAndSwap(false, true) {
			u.startJob(job)
			u.endJob(job, errors.New("another backup job is running; try again when it has finished"))
			return
		}
		u.startJob(job)
		go func() {
			defer u.jobRunning.Store(false)
			switch req.Action {
			case release.ActionBackup:
				u.runBackup(ctx, job, time.Time{})
			case release.ActionTestRestore:
				u.runTest(ctx, job, req.Name)
			case release.ActionCopy:
				u.runCopy(ctx, job, req.Name)
			case release.ActionDownload:
				u.runDownload(ctx, job, req.Name)
			}
		}()
	default:
		u.startJob(job)
		u.endJob(job, fmt.Errorf("unknown backup action %q", req.Action))
	}
}

// ---------------------------------------------------------------- jobs

func (u *Updater) newJob(id, action, by string) *release.BackupJob {
	return &release.BackupJob{ID: id, Action: action, State: release.JobWaiting, RequestedBy: by, StartedAt: u.clock().UTC(), Log: []release.LogLine{}}
}

// startJob puts the job at the top of the list. The list holds copies; updateJob writes the job back.
func (u *Updater) startJob(job *release.BackupJob) {
	u.bmu.Lock()
	jobs := append([]release.BackupJob{*job}, u.bs.Jobs...)
	if len(jobs) > maxJobs {
		jobs = jobs[:maxJobs]
	}
	u.bs.Jobs = jobs
	u.saveBackupsLocked()
	u.bmu.Unlock()
}

func (u *Updater) updateJob(job *release.BackupJob, change func()) {
	u.bmu.Lock()
	defer u.bmu.Unlock()
	change()
	for i := range u.bs.Jobs {
		if u.bs.Jobs[i].ID == job.ID {
			u.bs.Jobs[i] = *job
			u.bs.Jobs[i].Log = append([]release.LogLine(nil), job.Log...)
		}
	}
	u.saveBackupsLocked()
}

func (u *Updater) jobLog(job *release.BackupJob, format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	slog.Info(line, "backup_job", job.ID)
	u.updateJob(job, func() {
		job.Log = append(job.Log, release.LogLine{At: u.clock().UTC(), Text: line})
		if n := len(job.Log); n > maxJobLog {
			job.Log = job.Log[n-maxJobLog:]
		}
	})
}

func (u *Updater) setJobState(job *release.BackupJob, state string) {
	u.updateJob(job, func() { job.State = state })
}

func (u *Updater) endJob(job *release.BackupJob, err error) {
	if err != nil {
		u.jobLog(job, "Failed: %s", err.Error())
	}
	u.updateJob(job, func() {
		now := u.clock().UTC()
		job.FinishedAt = &now
		job.State = release.JobDone
		if err != nil {
			job.State, job.Error = release.JobFailed, err.Error()
		}
	})
}

// setBusy names the backup job that runs (for the heartbeat; updates wait for it).
func (u *Updater) setBusy(what string) {
	u.mu.Lock()
	u.busy = what
	u.mu.Unlock()
}

// updateUnfinished reports whether an update run has started and not finished: backups wait for it, and none may
// start between its preparation and its install (maintenance mode would wait for the backup).
func (u *Updater) updateUnfinished() bool {
	st, found := u.lastRun()
	return found && st.RunID != "" && !release.Terminal(st.State)
}

// runBackup takes a backup: by request (due is zero) or on the schedule.
func (u *Updater) runBackup(ctx context.Context, job *release.BackupJob, due time.Time) {
	scheduled := !due.IsZero()
	kind := release.BackupManual
	if scheduled {
		kind = release.BackupScheduled
	}
	if u.d == nil {
		u.endJob(job, errors.New(nonEmpty(u.initProblem, "the updater cannot reach Docker")))
		u.recordSchedule(due, "", errors.New("the updater cannot reach Docker"))
		return
	}
	u.work.Lock()
	defer u.work.Unlock()
	if u.updateUnfinished() {
		err := errors.New("an update is in progress; back up again when it has finished")
		u.endJob(job, err)
		if scheduled {
			u.setWaiting("An update is in progress.")
		}
		return
	}
	u.setBusy(kind)
	defer u.setBusy("")
	u.setJobState(job, release.JobRunning)
	logf := func(format string, args ...any) { u.jobLog(job, format, args...) }
	if scheduled {
		logf("Scheduled backup (due %s)", due.Format("2006-01-02 15:04 MST"))
	} else {
		logf("Backup requested by %s", nonEmpty(job.RequestedBy, "an administrator"))
	}
	cfg := u.backupConfig()
	// Backups retention no longer keeps go first, so the space they held counts.
	u.prune(logf, cfg)
	name, err := func() (string, error) {
		if err := u.checkSpace(ctx, logf); err != nil {
			return "", err
		}
		img, err := readEnv(filepath.Join(u.deployDir, ".env"), imageKey)
		if err != nil {
			return "", fmt.Errorf("read .env: %w", err)
		}
		bctx, cancel := context.WithTimeout(ctx, backupTimeout)
		defer cancel()
		name, total, err := u.backup(bctx, logf, backupOpts{Kind: kind, From: nonEmpty(imageVersion(img), version.Version), Image: img,
			Note: job.Note, Live: true})
		if err != nil {
			return "", err
		}
		logf("Backup %s written and verified (%s)", name, size(total))
		return name, nil
	}()
	if err == nil {
		u.updateJob(job, func() { job.Name = name })
		u.prune(logf, cfg)
	}
	u.endJob(job, err)
	if scheduled {
		u.recordSchedule(due, name, err)
		if err == nil && u.testDue() {
			test := u.newJob(fmt.Sprintf("test-%d", u.clock().Unix()), release.ActionTestRestore, "")
			test.Name = name
			u.startJob(test)
			u.runTestLocked(ctx, test, name)
		}
		// Then off-host, so a copy of each scheduled backup leaves the host.
		if err == nil && u.backupConfig().Offsite.Kind != "" {
			cp := u.newJob(fmt.Sprintf("copy-%d", u.clock().Unix()), release.ActionCopy, "")
			cp.Name = name
			u.startJob(cp)
			u.runCopyLocked(ctx, cp, name, true)
		}
	}
	// The heartbeat lists the new backup at once; the job is over, so it no longer names one as running (the
	// server would refuse the next request until the heartbeat after).
	u.setBusy("")
	u.heartbeat(ctx)
}

// testDue reports whether a week has passed since the last test restore.
func (u *Updater) testDue() bool {
	u.bmu.Lock()
	defer u.bmu.Unlock()
	return u.bs.LastTest == nil || u.clock().Sub(u.bs.LastTest.At) >= testEvery-12*time.Hour
}

// runTest restores a backup (the newest when name is "") into a scratch database.
func (u *Updater) runTest(ctx context.Context, job *release.BackupJob, name string) {
	if u.d == nil {
		u.endJob(job, errors.New(nonEmpty(u.initProblem, "the updater cannot reach Docker")))
		return
	}
	u.work.Lock()
	defer u.work.Unlock()
	if u.updateUnfinished() {
		u.endJob(job, errors.New("an update is in progress; test again when it has finished"))
		return
	}
	u.runTestLocked(ctx, job, name)
}

func (u *Updater) runTestLocked(ctx context.Context, job *release.BackupJob, name string) {
	if name == "" {
		if list := u.listBackups(); len(list) > 0 {
			name = list[0].Name
		}
	}
	if name == "" {
		u.endJob(job, errors.New("there is no backup to test"))
		return
	}
	u.setBusy(release.ActionTestRestore)
	defer u.setBusy("")
	u.updateJob(job, func() { job.Name, job.State = name, release.JobRunning })
	u.jobLog(job, "Test restore of %s", name)
	tctx, cancel := context.WithTimeout(ctx, backupTimeout)
	res := u.testRestore(tctx, func(format string, args ...any) { u.jobLog(job, format, args...) }, name)
	cancel()
	u.bmu.Lock()
	u.bs.LastTest, u.bs.LastTestOf = res, name
	u.saveBackupsLocked()
	u.bmu.Unlock()
	if !res.OK {
		u.endJob(job, errors.New(res.Error))
		return
	}
	u.jobLog(job, "The backup restores (%d tables, %d s)", res.Tables, res.Seconds)
	u.endJob(job, nil)
}

// ---------------------------------------------------------------- schedule

// pending reports whether the scheduled backup due at due still has to run (or run again after a failure).
// Called with bmu held.
func (u *Updater) pending(due time.Time) bool {
	if !u.bs.Config.Enabled || due.Before(u.bs.Since) {
		return false
	}
	last := u.bs.LastSchedule
	switch {
	case last == nil || last.Due.Before(due):
		return true
	case last.OK || last.Tries >= maxTries || last.At == nil:
		return false
	}
	return u.clock().Sub(*last.At) >= retryAfter
}

func (u *Updater) setWaiting(why string) {
	u.bmu.Lock()
	changed := u.waiting != why
	u.waiting = why
	if changed {
		u.saveBackupsLocked()
	}
	u.bmu.Unlock()
	if changed && why != "" {
		slog.Info("scheduled backup waits", "reason", why)
	}
}

// scheduleTick starts the scheduled backup when it is due and nothing stands in the way. A backup that waits (an
// update, maintenance mode, the server stopped) starts as soon as that is over.
func (u *Updater) scheduleTick(ctx context.Context) {
	now := u.clock()
	u.bmu.Lock()
	cfg := u.bs.Config
	due := cfg.LastDue(now)
	pending := u.pending(due)
	u.bmu.Unlock()
	if !pending {
		u.setWaiting("")
		return
	}
	if u.jobRunning.Load() || now.Before(u.nextScheduleCheck) {
		return
	}
	u.nextScheduleCheck = now.Add(waitRecheck)
	if why := u.scheduleBlocked(ctx); why != "" {
		u.setWaiting(why)
		return
	}
	if !u.jobRunning.CompareAndSwap(false, true) {
		return
	}
	u.setWaiting("")
	job := u.newJob(fmt.Sprintf("scheduled-%d", now.Unix()), release.ActionScheduled, "")
	u.startJob(job)
	go func() {
		defer u.jobRunning.Store(false)
		u.runBackup(ctx, job, due)
	}()
}

// scheduleBlocked says why a due scheduled backup cannot start now ("" when it can). It waits while someone may be
// working on the database by hand: maintenance mode on, or the server container stopped.
func (u *Updater) scheduleBlocked(ctx context.Context) string {
	if u.d == nil {
		return nonEmpty(u.initProblem, "The updater cannot reach Docker.")
	}
	if u.updateUnfinished() {
		return "An update is in progress."
	}
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if state, _, err := u.d.containerState(cctx, serverService); err != nil {
		return "Docker cannot be reached: " + err.Error()
	} else if state != "running" {
		return "The server is not running (" + state + ")."
	}
	out, err := u.psqlValue(cctx, "select count(*) from settings where key = 'maintenance' and (value->>'ends_at')::timestamptz > now()")
	if err != nil {
		return "The database cannot be reached: " + err.Error()
	}
	if out != "0" {
		return "Maintenance mode is on."
	}
	return ""
}

// recordSchedule notes the outcome of the scheduled backup due at due.
func (u *Updater) recordSchedule(due time.Time, name string, err error) {
	if due.IsZero() {
		return
	}
	u.bmu.Lock()
	defer u.bmu.Unlock()
	now := u.clock().UTC()
	tries := 1
	if last := u.bs.LastSchedule; last != nil && last.Due.Equal(due) {
		tries = last.Tries + 1
	}
	res := &release.ScheduleResult{Due: due.UTC(), At: &now, OK: err == nil, Name: name, Tries: tries}
	if err != nil {
		res.Error = err.Error()
		if tries < maxTries {
			res.Error += fmt.Sprintf(" (tried %d of %d times; trying again in an hour)", tries, maxTries)
		}
	} else {
		u.bs.LastSuccess = &now
	}
	u.bs.LastSchedule = res
	u.saveBackupsLocked()
}
