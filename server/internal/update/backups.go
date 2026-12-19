package update

// Server backups (docs/self-update.md, section 6): the Server backups page's API, the schedule handed to the updater,
// and the alerts for a failed or missed backup and a failed test restore. The updater takes the backups
// (internal/updater/jobs.go); the server only asks and reports.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
	"kajigger/internal/rmm"
	"kajigger/internal/version"
)

const (
	backupConfigKey = "backup.config"
	backupAlertKey  = "backup.alert" // the last problem sent through the alert channels, so each goes out once
	// The finished backup jobs already in the audit log (the updater keeps its last 10).
	backupAuditedKey = "backup.audited"
	// A scheduled backup that has not succeeded this long after it was due is missed.
	backupGrace = 3 * time.Hour
)

// backupSettings is what an administrator sets on the Server backups page. The update backup count stays in
// update.config, where Server updates sets it too.
type backupSettings struct {
	Enabled     bool   `json:"enabled"`
	Time        string `json:"time"`
	KeepDaily   int    `json:"keep_daily"`
	KeepWeekly  int    `json:"keep_weekly"`
	KeepMonthly int    `json:"keep_monthly"`
}

func (m *module) loadBackupSettings(ctx context.Context) (backupSettings, error) {
	d := release.DefaultBackupConfig()
	s := backupSettings{Enabled: d.Enabled, Time: d.Time, KeepDaily: d.KeepDaily, KeepWeekly: d.KeepWeekly, KeepMonthly: d.KeepMonthly}
	if _, err := m.a.GetSetting(ctx, backupConfigKey, &s); err != nil {
		return s, err
	}
	n := release.BackupConfig{Time: s.Time, KeepDaily: s.KeepDaily, KeepWeekly: s.KeepWeekly, KeepMonthly: s.KeepMonthly, KeepUpdate: 1}.Normalize()
	s.Time, s.KeepDaily, s.KeepWeekly, s.KeepMonthly = n.Time, n.KeepDaily, n.KeepWeekly, n.KeepMonthly
	return s, nil
}

// backupConfig is the configuration the updater works with: the settings, the server's time zone, and the update
// backup count.
func (m *module) backupConfig(ctx context.Context) (release.BackupConfig, error) {
	s, err := m.loadBackupSettings(ctx)
	if err != nil {
		return release.BackupConfig{}, err
	}
	uc, err := m.loadConfig(ctx)
	if err != nil {
		return release.BackupConfig{}, err
	}
	tz, err := m.a.TimeZoneSetting(ctx)
	if err != nil {
		return release.BackupConfig{}, err
	}
	off, err := m.offsiteConfig(ctx)
	if err != nil {
		return release.BackupConfig{}, err
	}
	return release.BackupConfig{Enabled: s.Enabled, Time: s.Time, TimeZone: tz, KeepDaily: s.KeepDaily, KeepWeekly: s.KeepWeekly,
		KeepMonthly: s.KeepMonthly, KeepUpdate: uc.KeepBackups, Offsite: off}.Normalize(), nil
}

// syncBackupConfig hands the configuration to the updater when it differs from what the updater was last given.
func (m *module) syncBackupConfig(ctx context.Context) error {
	dir := m.a.Cfg.UpdateDir
	if dir == "" {
		return nil
	}
	cfg, err := m.backupConfig(ctx)
	if err != nil {
		return err
	}
	var cur release.BackupConfig
	if found, err := release.ReadJSON(dir, release.BackupConfigFile, &cur); err == nil && found && cur == cfg {
		return nil
	}
	return release.WriteJSON(dir, release.BackupConfigFile, cfg, 0o644)
}

// backupLoop keeps the updater's copy of the configuration current and sends the backup alerts.
func (m *module) backupLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					slog.Error("backup watcher panicked", "panic", rec)
				}
			}()
			if err := m.syncBackupConfig(ctx); err != nil {
				slog.Warn("hand the backup schedule to the updater", "err", err)
			}
			m.auditJobs(ctx, m.readBackupStatus())
			m.backupAlert(ctx)
			m.expireUploads(ctx)
		}()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// readBackupStatus reads the updater's backup report (nil when there is none).
func (m *module) readBackupStatus() *release.BackupStatus {
	dir := m.a.Cfg.UpdateDir
	if dir == "" {
		return nil
	}
	var st release.BackupStatus
	found, err := release.ReadJSON(dir, release.BackupStatusFile, &st)
	if err != nil || !found {
		return nil
	}
	return &st
}

// backupProblem is what the banner, the page, and the alert channels warn about.
type backupProblem struct {
	Kind    string `json:"kind"` // failed, missed, test_failed
	Title   string `json:"title"`
	Message string `json:"message"`
	key     string // one notification per key
}

// problemFor decides what is wrong with server backups, if anything: a failed scheduled backup, a missed one (none
// succeeded within backupGrace of its time, which also covers an updater that is not running), or a failed test
// restore. Without an updater at all there are no scheduled backups to miss; the page says why instead.
func problemFor(cfg release.BackupConfig, st *release.BackupStatus, updaterOK bool, updaterProblem string, now time.Time) *backupProblem {
	if st == nil {
		return nil
	}
	loc, err := time.LoadLocation(cfg.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	when := func(t time.Time) string { return t.In(loc).Format("Jan 2, 15:04 MST") }
	if ls := st.LastSchedule; ls != nil && !ls.OK && (st.LastSuccess == nil || st.LastSuccess.Before(ls.Due)) {
		return &backupProblem{Kind: "failed", Title: "Server backup failed", key: "failed:" + ls.Due.UTC().Format(time.RFC3339),
			Message: fmt.Sprintf("The scheduled server backup of %s failed: %s", when(ls.Due), ls.Error)}
	}
	if cfg.Enabled {
		due := cfg.LastDue(now)
		if now.Sub(due) > backupGrace && !st.Since.After(due) && (st.LastSuccess == nil || st.LastSuccess.Before(due)) {
			msg := fmt.Sprintf("The scheduled server backup of %s did not run.", when(due))
			switch {
			case !updaterOK:
				msg += " " + updaterProblem
			case st.Waiting != "":
				msg += " It is waiting: " + st.Waiting
			}
			if st.LastSuccess != nil {
				msg += " The last one is from " + when(*st.LastSuccess) + "."
			}
			return &backupProblem{Kind: "missed", Title: "Server backup missed", Message: msg, key: "missed:" + due.UTC().Format(time.RFC3339)}
		}
	}
	if t := st.LastTest; t != nil && !t.OK {
		return &backupProblem{Kind: "test_failed", Title: "Server backup does not restore", key: "test:" + t.At.UTC().Format(time.RFC3339),
			Message: fmt.Sprintf("The test restore of the backup %s failed: %s. Take a new backup and test it on the Server backups page.", st.LastTestOf, t.Error)}
	}
	if o := st.Offsite; cfg.Offsite.Kind != "" && o != nil && o.LastCopy != nil && !o.LastCopy.OK &&
		(o.LastSuccess == nil || o.LastSuccess.Before(o.LastCopy.At)) {
		return &backupProblem{Kind: "offsite_failed", Title: "Off-host backup copy failed", key: "offsite:" + o.LastCopy.At.UTC().Format(time.RFC3339),
			Message: fmt.Sprintf("Copying the server backup %s to %s failed: %s. The backup is still on the host; copy it again from the "+
				"Server backups page once the target works.", o.LastCopy.Name, o.Target, o.LastCopy.Error)}
	}
	return nil
}

// currentProblem works out the backup problem now.
func (m *module) currentProblem(ctx context.Context) (*backupProblem, error) {
	cfg, err := m.backupConfig(ctx)
	if err != nil {
		return nil, err
	}
	_, ok, problem := m.updaterState()
	return problemFor(cfg, m.readBackupStatus(), ok, problem, time.Now()), nil
}

// backupAlert sends each new backup problem through the alert channels once.
func (m *module) backupAlert(ctx context.Context) {
	p, err := m.currentProblem(ctx)
	if err != nil || p == nil {
		return
	}
	var last string
	if _, err := m.a.GetSetting(ctx, backupAlertKey, &last); err != nil || last == p.key {
		return
	}
	if err := m.a.SetSetting(ctx, backupAlertKey, p.key); err != nil {
		return
	}
	slog.Warn("server backup problem", "kind", p.Kind, "message", p.Message)
	rmm.NotifySystem("major", p.Title, p.Message, "/admin/server-backups")
}

// auditJobs writes each finished backup and test restore into the audit log once, in the name of whoever asked
// (System for the schedule). Requests are audited when they are made; this records what became of them.
func (m *module) auditJobs(ctx context.Context, st *release.BackupStatus) {
	if st == nil || len(st.Jobs) == 0 {
		return
	}
	var done []string
	if _, err := m.a.GetSetting(ctx, backupAuditedKey, &done); err != nil {
		return
	}
	seen := map[string]bool{}
	for _, id := range done {
		seen[id] = true
	}
	var now []string
	for i := len(st.Jobs) - 1; i >= 0; i-- { // oldest first
		j := st.Jobs[i]
		if j.State != release.JobDone && j.State != release.JobFailed {
			continue
		}
		now = append(now, j.ID)
		if seen[j.ID] || (j.Action != release.ActionBackup && j.Action != release.ActionScheduled && j.Action != release.ActionTestRestore &&
			j.Action != release.ActionCopy) {
			continue
		}
		what := map[string]string{release.ActionBackup: "Server backup", release.ActionScheduled: "Scheduled server backup",
			release.ActionTestRestore: "Test restore", release.ActionCopy: "Off-host copy of " + j.Name}[j.Action]
		var summary string
		switch {
		case j.State == release.JobFailed:
			summary = what + " failed: " + j.Error
		case j.Action == release.ActionTestRestore:
			summary = "Test restore of the server backup " + j.Name + " passed"
		case j.Action == release.ActionCopy:
			target := ""
			if st.Offsite != nil {
				target = " to " + st.Offsite.Target
			}
			summary = "Copied the server backup " + j.Name + target + " (" + sizeText(j.Size) + ")"
		default:
			summary = what + " " + j.Name + " taken"
		}
		if j.RequestedBy != "" {
			summary += " (asked for by " + j.RequestedBy + ")"
		}
		action := map[bool]string{true: "failed", false: "succeeded"}[j.State == release.JobFailed]
		m.a.AuditAs(ctx, 0, "", action, "server_backup", j.Name, summary)
	}
	if len(now) > 0 && strings.Join(now, ",") != strings.Join(done, ",") {
		_ = m.a.SetSetting(ctx, backupAuditedKey, now)
	}
}

// GET /system/backups: everything the Server backups page shows.
func (m *module) getBackups(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	s, err := m.loadBackupSettings(ctx)
	if err != nil {
		return err
	}
	cfg, err := m.backupConfig(ctx)
	if err != nil {
		return err
	}
	hb, ok, problem := m.updaterState()
	st := m.readBackupStatus()
	upd := map[string]any{"ok": ok, "problem": problem}
	backups := []release.Backup{}
	if hb != nil {
		upd["version"], upd["updated_at"], upd["host_dir"], upd["busy"], upd["backups_free"] = hb.Version, hb.UpdatedAt, hb.HostDir, hb.Busy, hb.BackupsFree
		if hb.Backups != nil {
			backups = hb.Backups
		}
	}
	run, err := m.latestRun(ctx)
	if err != nil {
		return err
	}
	out := map[string]any{
		"settings": s, "keep_update": cfg.KeepUpdate, "time_zone": cfg.TimeZone, "backups": backups, "status": st, "updater": upd,
		"problem":         problemFor(cfg, st, ok, problem, time.Now()),
		"request_waiting": m.requestWaiting(),
		"updating":        run != nil && !release.Terminal(run["state"].(string)),
		"confirm_name":    m.confirmName(),
		"current_version": version.Version,
	}
	// A restore: whether one can start, and the run in progress (shown on this page too).
	blocked, err := m.restoreBlocked(ctx, hb, ok, problem)
	if err != nil {
		return err
	}
	out["restore_blocked"] = blocked
	if run != nil && !release.Terminal(run["state"].(string)) && run["kind"] != release.RunUpdate {
		out["restore_run"] = run
	}
	if cfg.Enabled {
		next := cfg.NextDue(time.Now())
		if st != nil && st.NextAt != nil {
			next = *st.NextAt
		}
		out["next_at"] = next
	}
	if out["offsite"], err = m.offsiteView(ctx, st); err != nil {
		return err
	}
	httpx.OK(w, out)
	return nil
}

// GET /system/backups/problem: the banner's check, the same on every page.
func (m *module) getBackupProblem(w http.ResponseWriter, r *http.Request) error {
	p, err := m.currentProblem(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"problem": p})
	return nil
}

// PUT /system/backups/config {enabled, time, keep_daily, keep_weekly, keep_monthly, keep_update}
func (m *module) putBackupConfig(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Enabled     *bool   `json:"enabled"`
		Time        *string `json:"time"`
		KeepDaily   *int    `json:"keep_daily"`
		KeepWeekly  *int    `json:"keep_weekly"`
		KeepMonthly *int    `json:"keep_monthly"`
		KeepUpdate  *int    `json:"keep_update"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.loadBackupSettings(ctx)
	if err != nil {
		return err
	}
	uc, err := m.loadConfig(ctx)
	if err != nil {
		return err
	}
	var changes []string
	if in.Enabled != nil && *in.Enabled != s.Enabled {
		s.Enabled = *in.Enabled
		changes = append(changes, map[bool]string{true: "turned scheduled backups on", false: "turned scheduled backups off"}[s.Enabled])
	}
	if in.Time != nil {
		t := strings.TrimSpace(*in.Time)
		if _, _, ok := release.ParseClock(t); !ok {
			return httpx.BadRequest("the time must look like 02:00 (24-hour)")
		}
		if t != s.Time {
			s.Time = t
			changes = append(changes, "daily at "+t)
		}
	}
	counts := []struct {
		in       *int
		cur      *int
		max      int
		what     string
		singular string
	}{
		{in.KeepDaily, &s.KeepDaily, release.MaxKeepDaily, "daily", "days"},
		{in.KeepWeekly, &s.KeepWeekly, release.MaxKeepWeekly, "weekly", "weeks"},
		{in.KeepMonthly, &s.KeepMonthly, release.MaxKeepMonthly, "monthly", "months"},
		{in.KeepUpdate, &uc.KeepBackups, release.MaxKeepUpdate, "update", "update backups"},
	}
	for _, c := range counts {
		if c.in == nil {
			continue
		}
		if *c.in < 1 || *c.in > c.max {
			return httpx.BadRequest(fmt.Sprintf("keep between 1 and %d %s", c.max, c.singular))
		}
		if *c.in != *c.cur {
			*c.cur = *c.in
			changes = append(changes, fmt.Sprintf("keep %d %s", *c.cur, c.what))
		}
	}
	if err := m.a.SetSetting(ctx, backupConfigKey, s); err != nil {
		return err
	}
	if in.KeepUpdate != nil {
		if err := m.a.SetSetting(ctx, configKey, uc); err != nil {
			return err
		}
	}
	if len(changes) > 0 {
		m.a.Audit(r, "update", "backup_settings", "", 0, "Server backups: "+strings.Join(changes, ", "))
	}
	if err := m.syncBackupConfig(ctx); err != nil {
		slog.Warn("hand the backup schedule to the updater", "err", err)
	}
	return m.getBackups(w, r)
}

// requestWaiting reports whether the updater has not taken the last backup request yet.
func (m *module) requestWaiting() bool {
	if m.a.Cfg.UpdateDir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(m.a.Cfg.UpdateDir, release.BackupRequestFile))
	return !errors.Is(err, fs.ErrNotExist)
}

var backupNameRe = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[A-Za-z0-9._-]{1,120}$`)

// findBackup returns the backup the updater lists under name.
func findBackup(hb *release.Updater, name string) *release.Backup {
	if hb == nil || !backupNameRe.MatchString(name) {
		return nil
	}
	for i := range hb.Backups {
		if hb.Backups[i].Name == name {
			return &hb.Backups[i]
		}
	}
	return nil
}

// jobEndedSince reports whether the backup report, written as soon as a job starts or ends, is newer than the
// heartbeat (every 30 s) and shows no job running: the job the heartbeat names as busy has ended since. Without it,
// Copy off-host or Test restore right after a backup would be refused for up to 30 seconds.
func jobEndedSince(st *release.BackupStatus, heartbeat time.Time) bool {
	if st == nil || !st.UpdatedAt.After(heartbeat) {
		return false
	}
	for _, j := range st.Jobs {
		if j.State == release.JobRunning || j.State == release.JobWaiting {
			return false
		}
	}
	return true
}

// askUpdater hands a backup job to the updater. Only one request waits at a time.
func (m *module) askUpdater(r *http.Request, action, name, note string) (string, error) {
	ctx := r.Context()
	if m.a.Cfg.UpdateDir == "" {
		return "", httpx.Conflict("This server has no updater (KAJIGGER_UPDATE_DIR is not set), so it cannot take backups. See docs/self-update.md.")
	}
	hb, ok, problem := m.updaterState()
	if !ok {
		return "", httpx.Conflict(problem)
	}
	if action == release.ActionBackup || action == release.ActionTestRestore || action == release.ActionCopy || action == release.ActionDownload {
		if hb.Busy != "" && !jobEndedSince(m.readBackupStatus(), hb.UpdatedAt) {
			return "", httpx.Conflict("A backup job is running. Try again when it has finished.")
		}
		run, err := m.latestRun(ctx)
		if err != nil {
			return "", err
		}
		if run != nil && !release.Terminal(run["state"].(string)) {
			return "", httpx.Conflict("An update is in progress. Try again when it has finished.")
		}
	}
	if m.requestWaiting() {
		return "", httpx.Conflict("The updater has not taken the previous request yet. Try again in a moment.")
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	req := release.BackupRequest{ID: id, Action: action, Name: name, Note: note, RequestedBy: auth.From(ctx).Name, RequestedAt: time.Now()}
	// Created only when no request waits: of two at the same moment, the second is refused instead of replacing the
	// first, which would then never run although both were answered with a job.
	if err := release.CreateJSON(m.a.Cfg.UpdateDir, release.BackupRequestFile, req, 0o600); errors.Is(err, fs.ErrExist) {
		return "", httpx.Conflict("The updater has not taken the previous request yet. Try again in a moment.")
	} else if err != nil {
		return "", err
	}
	return id, nil
}

// POST /system/backups {note}: back up now.
func (m *module) backupNow(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Note string `json:"note"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > 200 {
		return httpx.BadRequest("keep the note to 200 characters")
	}
	id, err := m.askUpdater(r, release.ActionBackup, "", note)
	if err != nil {
		return err
	}
	summary := "Asked for a server backup"
	if note != "" {
		summary += ": " + note
	}
	m.a.Audit(r, "backup", "server_backup", id, 0, summary)
	httpx.JSON(w, http.StatusAccepted, map[string]any{"id": id})
	return nil
}

// POST /system/backups/{name}/pin {pinned}
func (m *module) pinBackup(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Pinned bool `json:"pinned"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	name := chi.URLParam(r, "name")
	hb, ok, problem := m.updaterState()
	if !ok {
		return httpx.Conflict(problem)
	}
	if findBackup(hb, name) == nil {
		return httpx.NotFound("backup")
	}
	action, verb := release.ActionUnpin, "Unpinned"
	if in.Pinned {
		action, verb = release.ActionPin, "Pinned"
	}
	id, err := m.askUpdater(r, action, name, "")
	if err != nil {
		return err
	}
	m.a.Audit(r, action, "server_backup", name, 0, verb+" the server backup "+name)
	httpx.JSON(w, http.StatusAccepted, map[string]any{"id": id})
	return nil
}

// DELETE /system/backups/{name}
func (m *module) deleteBackup(w http.ResponseWriter, r *http.Request) error {
	name := chi.URLParam(r, "name")
	hb, ok, problem := m.updaterState()
	if !ok {
		return httpx.Conflict(problem)
	}
	b := findBackup(hb, name)
	if b == nil {
		return httpx.NotFound("backup")
	}
	if b.Pinned {
		return httpx.Conflict("This backup is pinned. Unpin it first.")
	}
	if len(hb.Backups) > 0 && hb.Backups[0].Name == name {
		return httpx.Conflict("This is the newest backup. It is kept until there is a newer one.")
	}
	id, err := m.askUpdater(r, release.ActionDelete, name, "")
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "server_backup", name, 0, "Deleted the server backup "+name+" ("+b.Kind+", "+b.CreatedAt.UTC().Format("2006-01-02 15:04 UTC")+")")
	httpx.JSON(w, http.StatusAccepted, map[string]any{"id": id})
	return nil
}

// POST /system/backups/test-restore {name}: restore a backup (the newest when name is empty) into a scratch
// database.
func (m *module) testRestoreBackup(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name string `json:"name"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	hb, ok, problem := m.updaterState()
	if !ok {
		return httpx.Conflict(problem)
	}
	if in.Name != "" && findBackup(hb, in.Name) == nil {
		return httpx.NotFound("backup")
	}
	if in.Name == "" && (hb == nil || len(hb.Backups) == 0) {
		return httpx.Conflict("There is no backup to test yet.")
	}
	id, err := m.askUpdater(r, release.ActionTestRestore, in.Name, "")
	if err != nil {
		return err
	}
	m.a.Audit(r, "test", "server_backup", in.Name, 0, "Asked for a test restore of "+nonEmpty(in.Name, "the newest server backup"))
	httpx.JSON(w, http.StatusAccepted, map[string]any{"id": id})
	return nil
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
