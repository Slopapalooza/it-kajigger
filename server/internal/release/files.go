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
}

// Backup is one backup folder kept by the updater.
type Backup struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"` // on the Docker host
	CreatedAt time.Time `json:"created_at"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Size      int64     `json:"size"`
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
