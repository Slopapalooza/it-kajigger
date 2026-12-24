package release

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"kajigger/internal/backuparchive"
)

// The server and the updater talk only through files in the shared update folder (/update in both containers).
// The server writes request.json and server.json; the updater writes status.json and updater.json. Each file is
// replaced atomically (written to a temporary file, then renamed), so a reader never sees half a file.
const (
	RequestFile = "request.json"
	StatusFile  = "status.json"
	UpdaterFile = "updater.json"
	ServerFile  = "server.json"
	// RestoredFile is written by the updater while a restore starts the restored server, which reads it at startup
	// (before it serves agents) and moves past what agents may have seen after the backup (docs/self-update.md).
	RestoredFile = "restored.json"
	// SetupCodeFile holds the code a new server's first-run page asks for, and SetupDoneFile says that the server was set
	// up (docs/self-update.md, section 11). They are here because a restore replaces the database and the data folder,
	// but not this folder. The server writes both; the updater writes SetupDoneFile when it restores a backup on the
	// first-run page, and removes it when it puts the empty server back.
	SetupCodeFile = "setup-code.json"
	SetupDoneFile = "setup-done.json"
)

// SetupCode is the one-time code of the first-run page.
type SetupCode struct {
	Code      string    `json:"code"`
	CreatedAt time.Time `json:"created_at"`
}

// How a server was set up (SetupDone.How).
const (
	SetupAccount = "account" // the first administrator was created, or the server had accounts when it started
	SetupRestore = "restore" // a backup was restored on the first-run page
)

// SetupDone says that a server was set up, so that its first-run page stays closed even when its database has no
// accounts. For a restore it names the run, the backup, and the address the page was used from.
type SetupDone struct {
	How    string    `json:"how"`
	At     time.Time `json:"at"`
	RunID  string    `json:"run_id,omitempty"`
	Backup string    `json:"backup,omitempty"`
	From   string    `json:"from,omitempty"`
}

// Restored says the database was just restored from a backup.
type Restored struct {
	RunID         string    `json:"run_id"`
	Backup        string    `json:"backup"`
	BackupTakenAt time.Time `json:"backup_taken_at"`
	RestoredAt    time.Time `json:"restored_at"`
	From          string    `json:"from"` // the version that ran before the restore
	To            string    `json:"to"`   // the version the backup was taken with
}

// Request phases.
const (
	PhasePrepare = "prepare" // verify, check space, download; the site stays up
	PhaseInstall = "install" // maintenance is on: back up, replace, check, roll back on failure
	PhaseCancel  = "cancel"  // stop a run that has not started installing
	// PhaseRestore prepares a restore of one of the updater's backups: check the backup and get its server image; the
	// site stays up. The go-ahead is a PhaseInstall request for the same run, as for an update.
	PhaseRestore = "restore"
)

// Run kinds (Status.Kind, and the kind column of update_runs). An update's status has no kind.
const (
	RunUpdate   = "update"
	RunRestore  = "restore"  // a backup restored from Server backups
	RunRollback = "rollback" // the backup of an update restored from that update in History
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

	// A restore (PhaseRestore): what kind of run it is and the backup to restore, by name. The updater restores only
	// backups in its own folder and starts only the server image recorded in that backup.
	Kind   string `json:"kind,omitempty"`
	Backup string `json:"backup,omitempty"`
	// RequestedByID is the administrator's user id, so the restored server can name them in its history.
	RequestedByID int64 `json:"requested_by_id,omitempty"`
	// Closes is how the server recorded the end of the run the backup was taken during (update and restore backups
	// are taken while a run is installing). The restored database still shows that run in progress; the updater
	// reports this outcome for it when the restore succeeds, so the restored server closes it.
	Closes *Status `json:"closes,omitempty"`

	// A restore on a new server's first-run page (Source SourceFirstRun): the archive to unpack first (Archive), and
	// the master key it was made with, sealed with backuparchive.SealKey under this server's master key. The archive's
	// recorded image is not trusted: the restored database runs on the image the deployment runs now.
	Source    string `json:"source,omitempty"`
	Archive   string `json:"archive,omitempty"`
	SealedKey string `json:"sealed_key,omitempty"`
	// RequestedFrom is the address the first-run page was used from, for the restored server's audit log.
	RequestedFrom string `json:"requested_from,omitempty"`
}

// SourceFirstRun marks a restore started on a new server's first-run page.
const SourceFirstRun = "first_run"

// Where an archive for a first-run restore is (Request.Archive): an upload in the update folder's UploadDir, or a file
// in the deployment folder's backups/incoming, by file name.
const (
	ArchiveUpload   = "upload/"
	ArchiveIncoming = "incoming/"
	// UploadDir holds archives uploaded on the first-run page (<id>.itkj-backup, <id>.partial while it arrives).
	UploadDir = "uploads"
)

// Incoming is an archive in the deployment folder's backups/incoming, as the updater lists it for the first-run page.
type Incoming struct {
	File       string    `json:"file"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
	// Header is the archive's header (readable without the key); Error says why it could not be read.
	Header *backuparchive.Header `json:"header,omitempty"`
	Error  string                `json:"error,omitempty"`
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
	StepUnpack   = "unpack" // a first-run restore: decrypt and check the archive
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
	RunID string `json:"run_id"`
	// Kind is RunRestore or RunRollback for a restore; "" for an update.
	Kind      string `json:"kind,omitempty"`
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

	// A restore: the backup restored and when it was taken, who asked, and when.
	Backup        string     `json:"backup,omitempty"`
	BackupTakenAt *time.Time `json:"backup_taken_at,omitempty"`
	RequestedBy   string     `json:"requested_by,omitempty"`
	RequestedByID int64      `json:"requested_by_id,omitempty"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	// Closes is the run the backup was taken during, as the request gave it (kept in the updater's own record).
	Closes *Status `json:"closes,omitempty"`
	// A restore from the first-run page: its Source, the version the backup was taken with (To is the version that
	// runs it), and the address the page was used from.
	Source        string `json:"source,omitempty"`
	BackupVersion string `json:"backup_version,omitempty"`
	RequestedFrom string `json:"requested_from,omitempty"`
	// Restore is set only in the server's copy (status.json) after a restore whose backup was taken during a run:
	// the copy then reports that run, ended as Closes says, so the restored server closes it even if its version is
	// older than restores; Restore carries the restore run itself, for servers that record it.
	Restore *Status `json:"restore,omitempty"`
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
	// Restores says the updater can restore backups (PhaseRestore); older updaters ignore the request.
	Restores bool `json:"restores,omitempty"`
	// FirstRun says the updater can restore an archive on the first-run page; Incoming lists the archives in the
	// deployment folder's backups/incoming.
	FirstRun bool `json:"first_run,omitempty"`
	// SetupMarker says the updater closes the first-run page for good when it restores a backup there (SetupDoneFile),
	// and puts the empty server back when the backup has no active administrator. The server hands first-run restores
	// only to an updater that does.
	SetupMarker bool       `json:"setup_marker,omitempty"`
	Incoming    []Incoming `json:"incoming,omitempty"`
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
	// RunID is the run the backup was taken during (update and restore backups).
	RunID string `json:"run_id,omitempty"`
	// Schema is the newest database migration in the backup.
	Schema string `json:"schema,omitempty"`
}

// Backup kinds.
const (
	BackupUpdate    = "update"    // taken by an update before it changes anything
	BackupScheduled = "scheduled" // taken on the schedule
	BackupManual    = "manual"    // Back up now
	BackupRestore   = "restore"   // taken by a restore before it replaces anything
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
	// Offsite is where each scheduled backup is copied (Kind "" when nowhere).
	Offsite Offsite `json:"offsite"`
}

// Off-host target kinds.
const (
	OffsiteS3   = "s3"   // S3-compatible object storage
	OffsiteSFTP = "sftp" // an SFTP server
)

// Offsite is the off-host target scheduled backups are copied to, as encrypted archives (internal/backuparchive),
// with retention of its own.
type Offsite struct {
	Kind string `json:"kind,omitempty"`
	// S3-compatible object storage: the endpoint (https://host[:port]), region, and bucket. PathStyle addresses the
	// bucket as https://host/bucket rather than https://bucket.host.
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	PathStyle bool   `json:"path_style,omitempty"`
	// SFTP: the server, the account, and the server's host key (authorized_keys format), pinned when an
	// administrator saved the settings.
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port,omitempty"`
	User    string `json:"user,omitempty"`
	HostKey string `json:"host_key,omitempty"`
	// Folder is the key prefix (S3) or folder (SFTP) the archives go in.
	Folder      string `json:"folder,omitempty"`
	KeepDaily   int    `json:"keep_daily,omitempty"`
	KeepWeekly  int    `json:"keep_weekly,omitempty"`
	KeepMonthly int    `json:"keep_monthly,omitempty"`
	// Credentials are the access key and secret, or the SFTP password or private key, sealed for the updater with
	// backuparchive.SealCredentials (never in plain text in the update volume).
	Credentials string `json:"credentials,omitempty"`
}

// DefaultOffsiteKeep is how many archives an off-host target keeps unless the administrator says otherwise: longer
// than the host does, since storage there is cheap and the host's own copies go with the host.
var DefaultOffsiteKeep = struct{ Daily, Weekly, Monthly int }{7, 4, 12}

// Normalize clears an unknown kind and puts the retention counts in range (at least one of each).
func (o Offsite) Normalize() Offsite {
	if o.Kind != OffsiteS3 && o.Kind != OffsiteSFTP {
		return Offsite{}
	}
	o.KeepDaily = clamp(o.KeepDaily, 1, MaxKeepDaily)
	o.KeepWeekly = clamp(o.KeepWeekly, 1, MaxKeepWeekly)
	o.KeepMonthly = clamp(o.KeepMonthly, 1, MaxKeepMonthly)
	if o.Kind == OffsiteSFTP && o.Port == 0 {
		o.Port = 22
	}
	return o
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
	c.Offsite = c.Offsite.Normalize()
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
	ActionCopy        = "copy"         // copy a backup off-host (after each scheduled backup, or asked for)
	ActionDownload    = "download"     // make a backup's archive for the server to hand out once
)

// DownloadDir is the folder in the update volume where the updater puts an archive to download, as
// <job id>.itkj-backup. The server deletes it once sent; the updater deletes any left after DownloadKeep.
const DownloadDir = "downloads"

// DownloadKeep is how long a prepared download waits to be fetched.
const DownloadKeep = time.Hour

// BackupRequest is one job the server asks the updater for.
type BackupRequest struct {
	ID          string    `json:"id"`
	Action      string    `json:"action"`
	Name        string    `json:"name,omitempty"` // the backup folder for pin, unpin, delete, copy, and download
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
	// File is a finished download's archive in DownloadDir, and Size its size (copies record the size too).
	File string `json:"file,omitempty"`
	Size int64  `json:"size,omitempty"`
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
	// Offsite reports on off-host copies (nil while none are set up).
	Offsite *OffsiteStatus `json:"offsite,omitempty"`
}

// OffsiteStatus is the updater's report on the off-host target.
type OffsiteStatus struct {
	// Target names the target these results are for (offsite.Label): after a change, older results are gone.
	Target string `json:"target"`
	// CheckedAt is when the updater last listed the target, and Error why that failed ("" when it worked).
	CheckedAt *time.Time  `json:"checked_at,omitempty"`
	Error     string      `json:"error,omitempty"`
	LastCopy  *CopyResult `json:"last_copy,omitempty"`
	// LastSuccess is when a copy last succeeded.
	LastSuccess *time.Time       `json:"last_success,omitempty"`
	Archives    []OffsiteArchive `json:"archives"` // newest first
}

// CopyResult is the outcome of copying a backup off-host.
type CopyResult struct {
	Name    string    `json:"name"` // the backup
	At      time.Time `json:"at"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	Size    int64     `json:"size,omitempty"`
	Seconds int       `json:"seconds"`
	// Scheduled is set for the copy that follows a scheduled backup (a failure of one raises an alert).
	Scheduled bool `json:"scheduled,omitempty"`
}

// OffsiteArchive is one archive on the off-host target.
type OffsiteArchive struct {
	Backup   string    `json:"backup"` // the backup it holds
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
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

// WriteJSON replaces dir/name atomically with v as JSON. The file is flushed to disk before it replaces the old one,
// and the folder after, so a power loss leaves the old file or the new one, never an empty one.
func WriteJSON(dir, name string, v any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := writeTemp(dir, name, raw, mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	SyncDir(dir)
	return nil
}

// CreateJSON writes dir/name with v as JSON only when no file of that name exists, atomically: of two callers at the
// same moment, one gets an error that matches fs.ErrExist. A reader never sees half a file.
func CreateJSON(dir, name string, v any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := writeTemp(dir, name, raw, mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	// A hard link fails when the name is taken, where a rename would replace what is there.
	if err := os.Link(tmp, filepath.Join(dir, name)); err != nil {
		if _, serr := os.Lstat(filepath.Join(dir, name)); serr == nil {
			return fmt.Errorf("%s: %w", name, fs.ErrExist)
		}
		return err
	}
	SyncDir(dir)
	return nil
}

// writeTemp writes raw to a new temporary file in dir, flushed to disk, and returns its path.
func writeTemp(dir, name string, raw []byte, mode os.FileMode) (string, error) {
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		return "", err
	}
	if err := tmp.Chmod(mode); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	ok = true
	return tmp.Name(), nil
}

// Exists reports whether dir/name exists. A symbolic link counts as existing, whatever it points to.
func Exists(dir, name string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// SyncDir flushes a folder's entries (a rename or a new file in it) to disk. Best effort: not every system can
// open a folder for that (Windows cannot), and the data itself was flushed before.
func SyncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// ReadJSON reads dir/name into v. It returns false (and no error) when the file does not exist. The name is opened
// inside dir: a symbolic link there that leads out of dir is refused, so a file the other side of the update folder
// replaced with a link cannot make the reader open something of its own.
func ReadJSON(dir, name string, v any) (bool, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()
	raw, err := root.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(raw, v)
}
