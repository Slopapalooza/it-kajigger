package release

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// The server and the updater talk only through files in the shared update folder (/update in both containers).
// The server writes request.json and server.json; the updater writes status.json and updater.json. Each file is
// replaced atomically (written to a temporary file, then renamed), so a reader never sees half a file.
const (
	RequestFile = "request.json"
	StatusFile  = "status.json"
	UpdaterFile = "updater.json"
	ServerFile  = "server.json"
)

// Request phases.
const (
	PhasePrepare = "prepare" // verify, check space, download; the site stays up
	PhaseInstall = "install" // maintenance is on: back up, replace, check, roll back on failure
	PhaseCancel  = "cancel"  // stop a run that has not started installing
)

// Request is what the server asks the updater to do. Apart from the run id and phase, the updater trusts only the
// signed manifest in it, which it verifies with its own key.
type Request struct {
	RunID       string    `json:"run_id"`
	Phase       string    `json:"phase"`
	Manifest    string    `json:"manifest"`  // release.json exactly as signed
	Signature   string    `json:"signature"` // release.json.sig
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	// RegistryToken is a read-only token for pulling from a private registry (GHCR while the repository is
	// private). The updater uses it for that pull only and never stores it.
	RegistryUser  string `json:"registry_user,omitempty"`
	RegistryToken string `json:"registry_token,omitempty"`
	// KeepBackups is how many update backups to keep.
	KeepBackups int `json:"keep_backups,omitempty"`
}

// Run states written by the updater.
const (
	StateReceived       = "received"
	StatePreparing      = "preparing"
	StatePrepared       = "prepared"
	StateInstalling     = "installing"
	StateVerifying      = "verifying"
	StateSucceeded      = "succeeded"
	StateFailed         = "failed" // stopped before anything was changed
	StateRollingBack    = "rolling_back"
	StateRolledBack     = "rolled_back"
	StateRollbackFailed = "rollback_failed"
	StateCanceled       = "canceled"
)

// Terminal reports whether a run in state s is over.
func Terminal(s string) bool {
	switch s {
	case StateSucceeded, StateFailed, StateRolledBack, StateRollbackFailed, StateCanceled:
		return true
	}
	return false
}

// Steps of a run, in order.
const (
	StepVerify   = "verify"
	StepSpace    = "space"
	StepDownload = "download"
	StepBackup   = "backup"
	StepInstall  = "install"
	StepHealth   = "health"
	StepRollback = "rollback"
	StepCleanup  = "cleanup"
)

// StepLog is one step of a run.
type StepLog struct {
	Step       string     `json:"step"`
	State      string     `json:"state"` // running, done, failed, skipped
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Message    string     `json:"message,omitempty"`
}

// LogLine is one line of the run log.
type LogLine struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

// Status is the updater's report on the current (or last) run.
type Status struct {
	RunID     string `json:"run_id"`
	State     string `json:"state"`
	Error     string `json:"error,omitempty"`
	From      string `json:"from"`
	To        string `json:"to"`
	FromImage string `json:"from_image,omitempty"`
	ToImage   string `json:"to_image,omitempty"`
	// BackupDir is where the backup of this run is, as a path on the Docker host.
	BackupDir  string    `json:"backup_dir,omitempty"`
	BackupSize int64     `json:"backup_size,omitempty"`
	Steps      []StepLog `json:"steps"`
	Log        []LogLine `json:"log"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Updater is the updater's heartbeat.
type Updater struct {
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// HostDir is the deployment folder on the Docker host (where .env and backups/ are).
	HostDir string `json:"host_dir"`
	// Image is the server image the deployment runs (KAJIGGER_IMAGE in .env).
	Image string `json:"image"`
	// Problem says why updates cannot run right now ("" when they can).
	Problem string    `json:"problem,omitempty"`
	Backups []Backup  `json:"backups"`
	Now     time.Time `json:"now"`
	// Busy names the backup job running right now ("" when none): updates wait for it.
	Busy string `json:"busy,omitempty"`
	// BackupsFree is the free space where backups are kept, in bytes (0 when unknown).
	BackupsFree int64 `json:"backups_free,omitempty"`
}

// Backup is one backup folder kept by the updater.
type Backup struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"` // on the Docker host
	CreatedAt time.Time `json:"created_at"`
	From      string    `json:"from"` // the version that ran when it was taken
	To        string    `json:"to"`   // the version an update backup was taken for ("" for other kinds)
	Size      int64     `json:"size"`
	// Kind is one of the Backup* kinds. Backups made before scheduled backups existed are all "update".
	Kind       string      `json:"kind"`
	Note       string      `json:"note,omitempty"`
	Pinned     bool        `json:"pinned,omitempty"`
	VerifiedAt *time.Time  `json:"verified_at,omitempty"`
	Warnings   int         `json:"warnings,omitempty"` // data folder files skipped or copied while they changed
	Test       *TestResult `json:"test_restore,omitempty"`
	// Image is the server image that ran when it was taken: what a restore goes back to.
	Image string `json:"image,omitempty"`
}

// Backup kinds.
const (
	BackupUpdate    = "update"    // taken by an update before it changes anything
	BackupScheduled = "scheduled" // taken on the schedule
	BackupManual    = "manual"    // Back up now
)

// The backup files in the update folder (docs/self-update.md, section 6).
const (
	BackupConfigFile  = "backup-config.json"  // written by the server: schedule and retention
	BackupRequestFile = "backup-request.json" // written by the server: one job
	BackupStatusFile  = "backup-status.json"  // written by the updater: jobs and schedule results
)

// BackupConfig is the backup schedule and retention an administrator sets on the Server backups page.
type BackupConfig struct {
	Enabled bool `json:"enabled"` // scheduled backups
	// Time is when the daily backup runs ("02:00"), in TimeZone (an IANA name, the server's time zone).
	Time        string `json:"time"`
	TimeZone    string `json:"time_zone"`
	KeepDaily   int    `json:"keep_daily"`
	KeepWeekly  int    `json:"keep_weekly"`
	KeepMonthly int    `json:"keep_monthly"`
	// KeepUpdate is how many update backups to keep (Server updates > Update backups to keep).
	KeepUpdate int `json:"keep_update"`
}

// DefaultBackupConfig is the schedule a new or updated server starts with.
func DefaultBackupConfig() BackupConfig {
	return BackupConfig{Enabled: true, Time: "02:00", TimeZone: "UTC", KeepDaily: 7, KeepWeekly: 4, KeepMonthly: 3, KeepUpdate: 5}
}

// Limits for the retention counts.
const (
	MaxKeepDaily   = 60
	MaxKeepWeekly  = 52
	MaxKeepMonthly = 36
	MaxKeepUpdate  = 50
)

// Normalize puts every field in range: an unreadable time becomes 02:00, counts are clamped (at least one of
// each is kept, so a bad configuration cannot make retention delete every backup).
func (c BackupConfig) Normalize() BackupConfig {
	if _, _, ok := ParseClock(c.Time); !ok {
		c.Time = "02:00"
	}
	if c.TimeZone == "" {
		c.TimeZone = "UTC"
	}
	if _, err := time.LoadLocation(c.TimeZone); err != nil {
		c.TimeZone = "UTC"
	}
	c.KeepDaily = clamp(c.KeepDaily, 1, MaxKeepDaily)
	c.KeepWeekly = clamp(c.KeepWeekly, 1, MaxKeepWeekly)
	c.KeepMonthly = clamp(c.KeepMonthly, 1, MaxKeepMonthly)
	c.KeepUpdate = clamp(c.KeepUpdate, 1, MaxKeepUpdate)
	return c
}

func clamp(v, lo, hi int) int {
	return min(max(v, lo), hi)
}

// ParseClock reads "HH:MM" (24-hour).
func ParseClock(s string) (hour, minute int, ok bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, 0, false
	}
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, 0, false
	}
	return t.Hour(), t.Minute(), true
}

// LastDue returns the most recent scheduled time at or before now.
func (c BackupConfig) LastDue(now time.Time) time.Time {
	loc, err := time.LoadLocation(c.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	h, m, _ := ParseClock(c.Time)
	n := now.In(loc)
	due := time.Date(n.Year(), n.Month(), n.Day(), h, m, 0, 0, loc)
	if due.After(now) {
		due = time.Date(n.Year(), n.Month(), n.Day()-1, h, m, 0, 0, loc)
	}
	return due
}

// NextDue returns the next scheduled time after now.
func (c BackupConfig) NextDue(now time.Time) time.Time {
	last := c.LastDue(now)
	return time.Date(last.Year(), last.Month(), last.Day()+1, last.Hour(), last.Minute(), 0, 0, last.Location())
}

// Backup job actions.
const (
	ActionBackup      = "backup"       // Back up now
	ActionPin         = "pin"          // keep past retention
	ActionUnpin       = "unpin"        //
	ActionDelete      = "delete"       //
	ActionTestRestore = "test_restore" // restore the newest backup into a scratch database
	ActionScheduled   = "scheduled"    // a scheduled backup (never requested; the updater starts it)
)

// BackupRequest is one job the server asks the updater for.
type BackupRequest struct {
	ID          string    `json:"id"`
	Action      string    `json:"action"`
	Name        string    `json:"name,omitempty"` // the backup folder for pin, unpin, and delete
	Note        string    `json:"note,omitempty"` // for a backup
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
}

// TestResult is the outcome of restoring a backup into a scratch database.
type TestResult struct {
	At      time.Time `json:"at"`
	OK      bool      `json:"ok"`
	Seconds int       `json:"seconds"`
	Error   string    `json:"error,omitempty"`
	Tables  int       `json:"tables,omitempty"`
}

// BackupJob is one backup job, requested or scheduled.
type BackupJob struct {
	ID          string     `json:"id"`
	Action      string     `json:"action"`
	State       string     `json:"state"` // waiting, running, done, failed
	Name        string     `json:"name,omitempty"`
	Note        string     `json:"note,omitempty"`
	RequestedBy string     `json:"requested_by,omitempty"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Error       string     `json:"error,omitempty"`
	Log         []LogLine  `json:"log"`
}

// Backup job states.
const (
	JobWaiting = "waiting"
	JobRunning = "running"
	JobDone    = "done"
	JobFailed  = "failed"
)

// ScheduleResult is what became of the last scheduled backup.
type ScheduleResult struct {
	Due   time.Time  `json:"due"` // the scheduled time it was for
	At    *time.Time `json:"at,omitempty"`
	OK    bool       `json:"ok"`
	Error string     `json:"error,omitempty"`
	Name  string     `json:"name,omitempty"`
	Tries int        `json:"tries,omitempty"` // a failed one is tried again an hour later, three times in all
}

// BackupStatus is the updater's report on backups, for the Server backups page and the backup alerts.
type BackupStatus struct {
	UpdatedAt time.Time    `json:"updated_at"`
	Config    BackupConfig `json:"config"` // the configuration the updater works with
	// Since is when the updater started keeping the schedule; earlier scheduled times are not made up for.
	Since  time.Time  `json:"since"`
	NextAt *time.Time `json:"next_at,omitempty"`
	// Waiting says why a scheduled backup that is due has not started ("" when none waits).
	Waiting      string          `json:"waiting,omitempty"`
	LastSchedule *ScheduleResult `json:"last_scheduled,omitempty"`
	// LastSuccess is when the last scheduled backup succeeded.
	LastSuccess *time.Time  `json:"last_success,omitempty"`
	LastTest    *TestResult `json:"last_test,omitempty"`
	LastTestOf  string      `json:"last_test_of,omitempty"` // the backup the last test restored
	// Jobs are the current job and the ones before it, newest first (at most 10).
	Jobs []BackupJob `json:"jobs"`
}

// Server is what the server reports about itself at startup, so the updater can tell whether the new version came
// up and whether its migrations ran.
type Server struct {
	Version    string    `json:"version"`
	StartedAt  time.Time `json:"started_at"`
	Migrations string    `json:"migrations"` // ok or failed
	Error      string    `json:"error,omitempty"`
	Schema     string    `json:"schema,omitempty"` // newest migration applied
}

// WriteJSON replaces dir/name atomically with v as JSON.
func WriteJSON(dir, name string, v any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

// ReadJSON reads dir/name into v. It returns false (and no error) when the file does not exist.
func ReadJSON(dir, name string, v any) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(raw, v)
}
