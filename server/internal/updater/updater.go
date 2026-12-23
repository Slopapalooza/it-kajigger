// Package updater is the updater service of a Docker Compose deployment (docs/self-update.md). It is the only
// part of IT-Kajigger with access to Docker. It takes requests from the server through files in the shared update
// folder, trusts nothing in them except a release manifest whose signature it checks with its own key, and then
// downloads, backs up, replaces the server container, checks the new version, and rolls back on failure.
package updater

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"kajigger/internal/offsite"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

// Compose service names and .env keys of the deployment (deploy/docker-compose.yml).
const (
	serverService   = "kajigger"
	dbService       = "postgres"
	updaterService  = "updater"
	imageKey        = "KAJIGGER_IMAGE"
	updaterImageKey = "KAJIGGER_UPDATER_IMAGE"
	serverUID       = 65532 // the distroless nonroot user the server image runs as
)

// Updater runs update requests for one deployment.
type Updater struct {
	run       Runner
	d         *docker
	updateDir string // shared with the server (/update)
	deployDir string // the deployment folder (/deploy): .env, docker-compose.yml, backups/
	dataDir   string // the server's data volume (/data)
	hostDir   string // the deployment folder on the Docker host
	serverURL string // the server inside the Compose network
	pubKey    string

	started     time.Time
	initProblem string // why init failed (fixed for the life of the process)
	problem     string // what stops updates right now (heartbeat); guarded by mu

	mu   sync.Mutex
	cur  *release.Status // the run being worked on, saved to status.json
	busy string          // the backup job running now, for the heartbeat; guarded by mu
	// swapAt is when this updater last started the helper that replaces it with a new image; guarded by mu.
	swapAt time.Time
	// restoreKeys holds a first-run restore's archive key from prepare to install, in memory only; guarded by mu.
	restoreKeys map[string][]byte

	// Backups (jobs.go). work lets one heavy job run at a time: an update's preparation or install, a backup, or a
	// test restore. fsmu guards changes to backup folders (pin, delete, retention); bmu guards bs and waiting.
	work              sync.Mutex
	fsmu              sync.Mutex
	bmu               sync.Mutex
	bs                backupState
	waiting           string      // why a due scheduled backup has not started
	jobRunning        atomic.Bool // a backup or test restore job is running
	nextScheduleCheck time.Time   // backup loop only
	clock             func() time.Time

	// Off-host copies (offsite.go). openTarget connects to the target (offsite.Open; tests replace it).
	openTarget   func(ctx context.Context, cfg release.Offsite, sec offsite.Secret) (offsite.Target, error)
	offsiteCheck atomic.Bool // the target is to be listed again (its settings changed, or the updater started)
	checking     atomic.Bool // a listing runs

	// Timing, shortened in tests.
	pickupEvery   time.Duration
	healthTimeout time.Duration
	stableFor     time.Duration
	prepareWait   time.Duration // how long a prepared run waits for the server's go-ahead
	httpGet       func(ctx context.Context, url string) (int, error)
	free          func(path string) (int64, error)
}

// Main is `kajigger updater`.
func Main(args []string) int {
	if len(args) > 0 && args[0] == "swap-self" {
		return swapSelf(args[1:])
	}
	fs := flag.NewFlagSet("updater", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	u := &Updater{
		run:       execRunner{},
		updateDir: envOr("KAJIGGER_UPDATE_DIR", "/update"),
		deployDir: envOr("KAJIGGER_DEPLOY_DIR", "/deploy"),
		dataDir:   envOr("KAJIGGER_DATA_DIR", "/data"),
		serverURL: strings.TrimRight(envOr("KAJIGGER_SERVER_URL", "http://"+serverService+":8080"), "/"),
		pubKey:    version.PublicKey(),
		started:   time.Now(),

		pickupEvery: 2 * time.Second, healthTimeout: 10 * time.Minute, stableFor: 30 * time.Second, prepareWait: 15 * time.Minute,
		httpGet: httpStatus, free: freeSpace, clock: time.Now, openTarget: offsite.Open,
	}
	slog.Info("IT-Kajigger updater starting", "version", version.Version)
	if err := u.init(ctx); err != nil {
		u.initProblem = err.Error()
		slog.Error("updater cannot run updates", "problem", u.initProblem)
	}
	u.loadBackupState()
	u.loop(ctx)
	return 0
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// init finds out which Compose project and host folder the updater belongs to.
func (u *Updater) init(ctx context.Context) error {
	if err := os.MkdirAll(u.updateDir, 0o755); err != nil {
		return err
	}
	// A registry sign-in left behind by an updater that was killed during a download holds the token.
	if old, _ := filepath.Glob(filepath.Join(os.TempDir(), "docker-config-*")); len(old) > 0 {
		for _, dir := range old {
			_ = os.RemoveAll(dir)
		}
	}
	// The server runs as the image's nonroot user and must be able to write its requests here. A new volume that
	// the updater mounted first belongs to root.
	if os.Geteuid() == 0 {
		_ = os.Chown(u.updateDir, serverUID, serverUID)
		_ = os.Chmod(u.updateDir, 0o755)
		// Deployments made before the image owned /data have a data volume the server cannot write to (uploads
		// and imported agent builds fail). Hand its top folder to the server's user.
		if st, err := os.Stat(u.dataDir); err == nil && st.IsDir() && ownerUID(st) == 0 {
			if err := os.Chown(u.dataDir, serverUID, serverUID); err == nil {
				slog.Info("gave the data volume to the server's user", "path", u.dataDir)
			}
		}
	}
	s, err := inspectSelf(ctx, u.run, u.deployDir)
	if err != nil {
		return err
	}
	if h := os.Getenv("KAJIGGER_HOST_DIR"); h != "" {
		s.HostDir = h
	}
	u.hostDir = s.HostDir
	u.d = &docker{run: u.run, project: s.Project, deployDir: u.deployDir, hostDir: s.HostDir, files: s.Files,
		projectDir: linkHostDir(u.deployDir, s.HostDir), securityOpt: s.SecurityOpt, socket: s.Socket}
	slog.Info("updater ready", "project", s.Project, "host_dir", s.HostDir, "compose_files", s.Files, "project_dir", u.d.projectDir)
	return nil
}

// check returns what stops updates right now ("" when nothing does).
func (u *Updater) check(ctx context.Context) string {
	if u.d == nil {
		return u.initProblem
	}
	if u.pubKey == "" {
		return "The updater has no release signing key, so it cannot verify releases."
	}
	if _, err := os.Stat(filepath.Join(u.deployDir, "docker-compose.yml")); err != nil {
		return "The deployment folder has no docker-compose.yml (is it mounted at " + u.deployDir + "?)."
	}
	img, err := readEnv(filepath.Join(u.deployDir, ".env"), imageKey)
	if err != nil {
		return "The deployment's .env cannot be read: " + err.Error()
	}
	if !version.IsRelease(imageVersion(img)) || !strings.Contains(img, "@sha256:") {
		return "The deployment does not run a release image (" + imageKey + " in .env is " + quoteOr(img, "not set") +
			"). Updates need " + imageKey + "=<registry>/it-kajigger:<version>@sha256:<digest>."
	}
	if st, err := os.Stat(u.dataDir); err != nil || !st.IsDir() {
		return "The server's data volume is not mounted at " + u.dataDir + " in the updater."
	}
	if _, err := u.d.output(ctx, "version", "--format", "{{.Server.Version}}"); err != nil {
		return "Docker cannot be reached from the updater: " + err.Error()
	}
	return u.swapProblem(time.Now())
}

func quoteOr(s, def string) string {
	if s == "" {
		return def
	}
	return `"` + s + `"`
}

func (u *Updater) loop(ctx context.Context) {
	u.heartbeat(ctx)
	// The heartbeat has its own goroutine so a long download or backup does not make the updater look gone.
	go func() {
		beat := time.NewTicker(30 * time.Second)
		defer beat.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-beat.C:
				u.heartbeat(ctx)
			}
		}
	}()
	u.recoverRun(ctx)
	go u.backupLoop(ctx)
	poll := time.NewTicker(u.pickupEvery)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			u.poll(ctx)
		}
	}
}

func (u *Updater) getProblem() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.problem
}

// heartbeat writes updater.json, which the server shows on the Updates page.
func (u *Updater) heartbeat(ctx context.Context) {
	p := u.check(ctx)
	u.mu.Lock()
	changed := p != u.problem
	u.problem = p
	u.mu.Unlock()
	if changed && p != "" {
		slog.Warn("updates cannot run", "problem", p)
	}
	img := ""
	if u.d != nil {
		img, _ = readEnv(filepath.Join(u.deployDir, ".env"), imageKey)
	}
	now := time.Now()
	u.mu.Lock()
	busy := u.busy
	u.mu.Unlock()
	hb := release.Updater{Version: version.Version, StartedAt: u.started, UpdatedAt: now, Now: now, HostDir: u.hostDir,
		Image: img, Problem: p, Backups: u.listBackups(), Busy: busy, Restores: true, FirstRun: true, SetupMarker: true, Incoming: u.listIncoming()}
	if free, err := u.free(u.backupRoot()); err == nil {
		hb.BackupsFree = free
	} else if free, err := u.free(u.deployDir); err == nil {
		hb.BackupsFree = free
	}
	if err := release.WriteJSON(u.updateDir, release.UpdaterFile, hb, 0o644); err != nil {
		slog.Error("write heartbeat", "err", err)
	}
}

// takeRequest reads and removes request.json, so a registry token never stays on disk.
func (u *Updater) takeRequest() (*release.Request, error) {
	var req release.Request
	found, err := release.ReadJSON(u.updateDir, release.RequestFile, &req)
	if err != nil || !found {
		return nil, err
	}
	_ = os.Remove(filepath.Join(u.updateDir, release.RequestFile))
	return &req, nil
}

func (u *Updater) poll(ctx context.Context) {
	req, err := u.takeRequest()
	if err != nil {
		slog.Warn("unreadable request", "err", err)
		_ = os.Remove(filepath.Join(u.updateDir, release.RequestFile))
		return
	}
	st, _ := u.lastRun()
	if req == nil {
		// A prepared run whose go-ahead never came is canceled, so it does not hold the next one up.
		if st.State == release.StatePrepared && time.Since(st.UpdatedAt) > u.prepareWait {
			u.adopt(&st)
			u.finish(&st, release.StateCanceled, "The server did not continue the update within "+u.prepareWait.String()+".")
		}
		return
	}
	switch req.Phase {
	case release.PhasePrepare:
		if st.RunID == req.RunID {
			return // already seen
		}
		if st.RunID != "" && !release.Terminal(st.State) {
			slog.Warn("refusing a new run while another is unfinished", "run", req.RunID, "busy_with", st.RunID)
			return
		}
		u.prepare(ctx, req)
	case release.PhaseRestore:
		if st.RunID == req.RunID {
			return // already seen
		}
		if st.RunID != "" && !release.Terminal(st.State) {
			slog.Warn("refusing a restore while another run is unfinished", "run", req.RunID, "busy_with", st.RunID)
			return
		}
		u.prepareRestore(ctx, req)
	case release.PhaseInstall:
		if st.RunID != req.RunID || st.State != release.StatePrepared {
			slog.Warn("ignoring install request", "run", req.RunID, "status_run", st.RunID, "state", st.State)
			return
		}
		u.adopt(&st)
		if st.Kind != "" {
			u.installRestore(ctx, req, &st)
		} else {
			u.install(ctx, req, &st)
		}
	case release.PhaseCancel:
		if st.RunID == req.RunID && (st.State == release.StateReceived || st.State == release.StatePreparing || st.State == release.StatePrepared) {
			u.adopt(&st)
			u.finish(&st, release.StateCanceled, "Canceled by "+nonEmpty(req.RequestedBy, "the server")+".")
		}
	}
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// ---------------------------------------------------------------- status

// adopt makes st the run being worked on.
func (u *Updater) adopt(st *release.Status) {
	u.mu.Lock()
	u.cur = st
	u.mu.Unlock()
}

// runFile keeps the updater's own record of the current run in the deployment folder, which the server cannot
// write (the update volume is the server's to write requests into, so a status.json read back from there could be
// one the server made up). status.json is the copy for the server to read; decisions use runFile only.
const runFile = ".updater-run.json"

// save writes the current run's status: the updater's own record and the server's copy.
func (u *Updater) save() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.cur == nil {
		return
	}
	u.cur.UpdatedAt = time.Now()
	if err := release.WriteJSON(u.deployDir, runFile, u.cur, 0o600); err != nil {
		slog.Error("write run record", "err", err)
	}
	if err := release.WriteJSON(u.updateDir, release.StatusFile, serverCopy(u.cur), 0o644); err != nil {
		slog.Error("write status", "err", err)
	}
}

// lastRun reads the updater's own record of the last run.
func (u *Updater) lastRun() (release.Status, bool) {
	var st release.Status
	found, err := release.ReadJSON(u.deployDir, runFile, &st)
	if err != nil {
		slog.Warn("unreadable run record", "err", err)
		return release.Status{}, false
	}
	return st, found
}

// keepAlive saves the status every 20 seconds while a long step runs, so the server sees the updater is busy.
func (u *Updater) keepAlive(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				u.save()
			}
		}
	}()
	return cancel
}

func (u *Updater) logf(st *release.Status, format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	slog.Info(line, "run", st.RunID)
	u.mu.Lock()
	st.Log = append(st.Log, release.LogLine{At: time.Now().UTC(), Text: line})
	if n := len(st.Log); n > 300 {
		st.Log = st.Log[n-300:]
	}
	u.mu.Unlock()
	u.save()
}

func (u *Updater) beginStep(st *release.Status, step string) {
	u.mu.Lock()
	st.Steps = append(st.Steps, release.StepLog{Step: step, State: "running", StartedAt: time.Now().UTC()})
	u.mu.Unlock()
	u.save()
}

func (u *Updater) endStep(st *release.Status, state, msg string) {
	u.mu.Lock()
	if n := len(st.Steps); n > 0 && st.Steps[n-1].State == "running" {
		now := time.Now().UTC()
		st.Steps[n-1].State, st.Steps[n-1].FinishedAt, st.Steps[n-1].Message = state, &now, msg
	}
	u.mu.Unlock()
	u.save()
}

func (u *Updater) setState(st *release.Status, state string) {
	u.mu.Lock()
	st.State = state
	u.mu.Unlock()
	u.save()
}

func (u *Updater) finish(st *release.Status, state, reason string) {
	u.mu.Lock()
	for i := range st.Steps {
		if st.Steps[i].State == "running" {
			now := time.Now().UTC()
			st.Steps[i].State, st.Steps[i].FinishedAt = "failed", &now
		}
	}
	st.State = state
	if reason != "" {
		st.Error = reason
	}
	if release.Terminal(state) {
		delete(u.restoreKeys, st.RunID)
	}
	u.mu.Unlock()
	if reason != "" {
		u.logf(st, "%s: %s", state, reason)
	} else {
		u.logf(st, "%s", state)
	}
	u.save()
}

// ---------------------------------------------------------------- prepare

// prepare verifies the release, checks free space, and downloads the images. Nothing changes on the site.
func (u *Updater) prepare(ctx context.Context, req *release.Request) {
	st := &release.Status{RunID: req.RunID, State: release.StateReceived, Steps: []release.StepLog{}, Log: []release.LogLine{}}
	u.adopt(st)
	u.logf(st, "Update requested by %s", nonEmpty(req.RequestedBy, "an administrator"))
	defer u.keepAlive(ctx)()
	if u.jobRunning.Load() {
		u.logf(st, "Waiting for the backup job that is running to finish")
	}
	u.work.Lock()
	defer u.work.Unlock()

	u.setState(st, release.StatePreparing)
	u.beginStep(st, release.StepVerify)
	mf, err := u.verify(req, st)
	if err != nil {
		u.finish(st, release.StateFailed, err.Error())
		return
	}
	u.endStep(st, "done", "Signed release "+mf.Version)
	if u.cancelRequested(st.RunID) {
		u.finish(st, release.StateCanceled, "Canceled.")
		return
	}

	u.beginStep(st, release.StepSpace)
	if err := u.checkSpace(ctx, func(f string, a ...any) { u.logf(st, f, a...) }); err != nil {
		u.finish(st, release.StateFailed, err.Error())
		return
	}
	u.endStep(st, "done", "")
	if u.cancelRequested(st.RunID) {
		u.finish(st, release.StateCanceled, "Canceled.")
		return
	}

	u.beginStep(st, release.StepDownload)
	if err := u.pull(ctx, st, req, mf); err != nil {
		u.finish(st, release.StateFailed, err.Error())
		return
	}
	u.endStep(st, "done", "")
	if u.cancelRequested(st.RunID) {
		u.finish(st, release.StateCanceled, "Canceled.")
		return
	}
	u.setState(st, release.StatePrepared)
	u.logf(st, "Ready to install; waiting for the server to turn maintenance mode on")
}

// verify checks the manifest's signature with the updater's own key and that the release fits this deployment.
func (u *Updater) verify(req *release.Request, st *release.Status) (*release.Manifest, error) {
	if p := u.getProblem(); p != "" {
		return nil, errors.New(p)
	}
	mf, err := release.Verify([]byte(req.Manifest), req.Signature, u.pubKey)
	if err != nil {
		return nil, err
	}
	cur, err := readEnv(filepath.Join(u.deployDir, ".env"), imageKey)
	if err != nil {
		return nil, err
	}
	from := imageVersion(cur)
	u.mu.Lock()
	st.From, st.To, st.FromImage, st.ToImage = from, mf.Version, cur, mf.ImageRef()
	u.mu.Unlock()
	switch {
	case !version.IsRelease(from):
		return nil, fmt.Errorf("the deployment runs %s, which is not a release image", cur)
	case version.Compare(mf.Version, from) <= 0:
		return nil, fmt.Errorf("release %s is not newer than the running %s; the updater never downgrades", mf.Version, from)
	case mf.MinFrom != "" && version.Compare(from, mf.MinFrom) < 0:
		return nil, fmt.Errorf("release %s needs %s or later to update from; this deployment runs %s", mf.Version, mf.MinFrom, from)
	}
	u.logf(st, "Release %s verified (signed, image %s)", mf.Version, mf.ImageRef())
	return mf, nil
}

// cancelRequested consumes a cancel request for the run, if one is waiting.
func (u *Updater) cancelRequested(runID string) bool {
	var req release.Request
	found, err := release.ReadJSON(u.updateDir, release.RequestFile, &req)
	if err != nil || !found || req.RunID != runID || req.Phase != release.PhaseCancel {
		return false
	}
	_ = os.Remove(filepath.Join(u.updateDir, release.RequestFile))
	return true
}

// checkSpace makes sure the backup fits, with a gigabyte to spare.
func (u *Updater) checkSpace(ctx context.Context, logf logFn) error {
	dbSize, err := u.databaseSize(ctx)
	if err != nil {
		return fmt.Errorf("database size: %w", err)
	}
	dataSize, err := dirSize(u.dataDir)
	if err != nil {
		return fmt.Errorf("data folder size: %w", err)
	}
	if err := os.MkdirAll(u.backupRoot(), 0o700); err != nil {
		return err
	}
	free, err := u.free(u.backupRoot())
	if err != nil {
		return fmt.Errorf("free space: %w", err)
	}
	need := dbSize + dataSize + 1<<30
	logf("Database %s, data folder %s; %s free where backups go, %s needed", size(dbSize), size(dataSize), size(free), size(need))
	if free < need {
		return fmt.Errorf("not enough free space for the backup: %s free in %s, %s needed. Free some space (old backups are in %s) and try again",
			size(free), path.Join(u.hostDir, "backups"), size(need), path.Join(u.hostDir, "backups"))
	}
	return nil
}

func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KiB", n>>10)
}

// pull downloads the server and updater images by digest.
func (u *Updater) pull(ctx context.Context, st *release.Status, req *release.Request, mf *release.Manifest) error {
	if req.RegistryToken != "" {
		reg := registryOf(mf.Image)
		if err := u.d.login(ctx, reg, nonEmpty(req.RegistryUser, "it-kajigger"), req.RegistryToken); err != nil {
			return fmt.Errorf("sign in to %s: %w", reg, err)
		}
		defer u.d.logout()
	}
	for _, ref := range []string{mf.ImageRef(), mf.UpdaterRef()} {
		u.logf(st, "Downloading %s", ref)
		pctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		err := u.d.dockerCmd(pctx, nil, "pull", "--quiet", ref)
		cancel()
		if err != nil {
			return fmt.Errorf("download %s: %w", ref, err)
		}
	}
	return nil
}

// ---------------------------------------------------------------- install

// install backs up, replaces the server, and checks the new version. On failure it rolls back.
func (u *Updater) install(ctx context.Context, req *release.Request, st *release.Status) {
	defer u.keepAlive(ctx)()
	u.work.Lock()
	defer u.work.Unlock()
	logf := func(format string, args ...any) { u.logf(st, format, args...) }
	mf, err := release.Verify([]byte(req.Manifest), req.Signature, u.pubKey)
	if err != nil || mf.Version != st.To {
		u.finish(st, release.StateFailed, "The install request does not match the prepared release.")
		return
	}
	// Check again against the deployment as it is now (newer than what runs, min_from), and take the image to roll
	// back to from .env, not from the run record.
	if _, err := u.verify(req, st); err != nil {
		u.finish(st, release.StateFailed, err.Error())
		return
	}
	u.setState(st, release.StateInstalling)
	u.logf(st, "Maintenance mode is on; installing %s", mf.Version)

	u.beginStep(st, release.StepBackup)
	bctx, cancel := context.WithTimeout(ctx, backupTimeout)
	name, total, err := u.backup(bctx, logf, backupOpts{Kind: release.BackupUpdate, RunID: st.RunID, From: st.From, To: st.To, Image: st.FromImage})
	cancel()
	if err != nil {
		u.finish(st, release.StateFailed, "Backup failed, so nothing was changed: "+err.Error())
		return
	}
	u.mu.Lock()
	st.BackupDir, st.BackupSize = path.Join(u.hostDir, "backups", name), total
	u.mu.Unlock()
	u.endStep(st, "done", fmt.Sprintf("%s (%s)", st.BackupDir, size(total)))

	u.beginStep(st, release.StepInstall)
	since := time.Now()
	if err := u.switchTo(ctx, st, mf.ImageRef()); err != nil {
		if u.stopping(ctx, st) {
			return
		}
		u.rollback(ctx, st, "Starting the new version failed: "+err.Error(), name)
		return
	}
	u.endStep(st, "done", "")

	u.setState(st, release.StateVerifying)
	u.beginStep(st, release.StepHealth)
	if err := u.waitHealthy(ctx, st, mf.Version, since); err != nil {
		if u.stopping(ctx, st) {
			return
		}
		u.rollback(ctx, st, err.Error(), name)
		return
	}
	u.endStep(st, "done", "")

	u.beginStep(st, release.StepCleanup)
	cfg := u.backupConfig()
	if req.KeepBackups > 0 {
		cfg.KeepUpdate = req.KeepBackups
	}
	u.prune(logf, cfg)
	u.endStep(st, "done", "")
	u.finish(st, release.StateSucceeded, "")
	u.heartbeat(ctx)
	u.replaceSelf(ctx, st, mf)
}

// switchTo points the deployment at image and recreates the server container.
func (u *Updater) switchTo(ctx context.Context, st *release.Status, image string) error {
	_ = os.Remove(filepath.Join(u.updateDir, release.ServerFile))
	if err := setEnv(filepath.Join(u.deployDir, ".env"), imageKey, image); err != nil {
		return fmt.Errorf("update .env: %w", err)
	}
	u.logf(st, "Starting %s", image)
	cctx, cancel := context.WithTimeout(ctx, composeTimeout)
	defer cancel()
	if st.Source == release.SourceFirstRun {
		// The image stays the same and .env's master key changes: make sure the container is made again with it.
		return u.d.compose(cctx, nil, nil, "up", "-d", "--no-deps", "--force-recreate", serverService)
	}
	return u.d.compose(cctx, nil, nil, "up", "-d", "--no-deps", serverService)
}

// Limits for steps that could otherwise hang a run forever (the keep-alive would make it look busy all along).
const (
	backupTimeout  = 3 * time.Hour
	composeTimeout = 15 * time.Minute
)

// stopping reports whether the updater itself is shutting down (docker stop, a host shutdown). The run is then
// left as it is, unfinished: the rollback runs when the updater starts again (recoverRun), instead of failing at
// once on the canceled context and leaving a "rollback failed" run that nothing picks up.
func (u *Updater) stopping(ctx context.Context, st *release.Status) bool {
	if ctx.Err() == nil {
		return false
	}
	u.logf(st, "The updater is stopping; it finishes this run when it starts again")
	return true
}

// waitHealthy waits for the server to report the expected version with its migrations done, answer /healthz,
// and stay up for a while.
func (u *Updater) waitHealthy(ctx context.Context, st *release.Status, want string, since time.Time) error {
	deadline := time.Now().Add(u.healthTimeout)
	_, baseRestarts, _ := u.d.containerState(ctx, serverService)
	reported := false
	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("version %s did not become healthy within %s (see docker compose logs %s)", want, u.healthTimeout, serverService)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(u.pickupEvery):
		}
		var info release.Server
		found, _ := release.ReadJSON(u.updateDir, release.ServerFile, &info)
		if found && info.Version == want && !info.StartedAt.Before(since.Add(-time.Minute)) {
			if info.Migrations != "ok" {
				return fmt.Errorf("the database migration of version %s failed: %s", want, info.Error)
			}
			if !reported {
				u.logf(st, "Version %s started; database migrations done (schema %s)", want, info.Schema)
				reported = true
			}
			if code, err := u.httpGet(ctx, u.serverURL+"/healthz"); err == nil && code == http.StatusOK {
				break
			}
		}
		state, restarts, err := u.d.containerState(ctx, serverService)
		if err == nil && (state == "exited" || state == "dead" || restarts-baseRestarts >= 3) {
			return fmt.Errorf("version %s keeps stopping (state %s, %d restarts; see docker compose logs %s)", want, state, restarts-baseRestarts, serverService)
		}
	}
	u.logf(st, "Health check passed; watching it for %s", u.stableFor)
	_, restarts, _ := u.d.containerState(ctx, serverService)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(u.stableFor):
	}
	state, again, err := u.d.containerState(ctx, serverService)
	if err != nil {
		return err
	}
	if state != "running" || again != restarts {
		return fmt.Errorf("version %s stopped shortly after starting (see docker compose logs %s)", want, serverService)
	}
	if code, err := u.httpGet(ctx, u.serverURL+"/healthz"); err != nil || code != http.StatusOK {
		return fmt.Errorf("version %s stopped answering its health check", want)
	}
	return nil
}

func httpStatus(ctx context.Context, url string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// rollback stops the new version, restores the backup, and starts the previous image again.
func (u *Updater) rollback(ctx context.Context, st *release.Status, reason, backupName string) {
	u.endStep(st, "failed", reason)
	u.logf(st, "Rolling back: %s", reason)
	u.setState(st, release.StateRollingBack)
	u.beginStep(st, release.StepRollback)
	err := func() error {
		cctx, cancel := context.WithTimeout(ctx, composeTimeout)
		defer cancel()
		if err := u.d.compose(cctx, nil, nil, "stop", serverService); err != nil {
			u.logf(st, "Stopping the new version failed (%v); removing its container", err)
			if err := u.d.compose(cctx, nil, nil, "rm", "-s", "-f", serverService); err != nil {
				return err
			}
		}
		rctx, rcancel := context.WithTimeout(ctx, backupTimeout)
		defer rcancel()
		if err := u.restore(rctx, st, backupName); err != nil {
			return err
		}
		u.clearRestored()
		if st.Source == release.SourceFirstRun {
			if err := u.putBackEnv(st); err != nil {
				return err
			}
			if err := u.reopenFirstRun(st); err != nil {
				return err
			}
		}
		since := time.Now()
		if err := u.switchTo(ctx, st, st.FromImage); err != nil {
			return err
		}
		return u.waitHealthy(ctx, st, st.From, since)
	}()
	if err != nil {
		if u.stopping(ctx, st) {
			return
		}
		u.finish(st, release.StateRollbackFailed, reason+". The rollback failed too: "+err.Error()+
			". Restore by hand from "+st.BackupDir+" (docs/self-update.md, Restore by hand).")
		return
	}
	u.endStep(st, "done", "Back on "+st.From)
	u.finish(st, release.StateRolledBack, reason)
}

// recoverRun deals with a run the updater was in the middle of when it stopped.
func (u *Updater) recoverRun(ctx context.Context) {
	st, found := u.lastRun()
	if !found || st.RunID == "" || release.Terminal(st.State) {
		return
	}
	u.work.Lock()
	defer u.work.Unlock()
	u.adopt(&st)
	if st.State == release.StatePrepared {
		u.logf(&st, "The updater restarted; the prepared update still waits for the server")
		return
	}
	touched, healthy, rollingBack := false, false, false
	for _, s := range st.Steps {
		switch s.Step {
		case release.StepInstall:
			touched = true
		case release.StepRollback:
			touched, rollingBack = true, true
		case release.StepHealth:
			healthy = s.State == "done"
		}
	}
	// Stopped after the new version passed its health check (during clean-up): the update worked; rolling it back
	// would throw away everything written since.
	if healthy && !rollingBack {
		if st.Source == release.SourceFirstRun {
			u.dropSetupCode()
		}
		u.finish(&st, release.StateSucceeded, "")
		return
	}
	if !touched || st.BackupDir == "" {
		u.finish(&st, release.StateFailed, "The updater was restarted during the "+st.State+" step. Nothing was changed.")
		return
	}
	if u.d == nil {
		u.finish(&st, release.StateRollbackFailed, "The updater was restarted while installing and cannot reach Docker to roll back ("+u.initProblem+"). Restore by hand from "+st.BackupDir+".")
		return
	}
	defer u.keepAlive(ctx)()
	u.rollback(ctx, &st, "The updater was restarted while installing", path.Base(st.BackupDir))
}

// ---------------------------------------------------------------- updating the updater

// replaceSelf moves the updater to the release's updater image. Compose cannot recreate the container it runs in
// (stopping it would stop Compose halfway), so a one-off helper container from the new image does it.
func (u *Updater) replaceSelf(ctx context.Context, st *release.Status, mf *release.Manifest) {
	ref := mf.UpdaterRef()
	cur, _ := readEnv(filepath.Join(u.deployDir, ".env"), updaterImageKey)
	if cur == ref {
		return
	}
	if err := setEnv(filepath.Join(u.deployDir, ".env"), updaterImageKey, ref); err != nil {
		slog.Warn("could not record the new updater image", "err", err)
		return
	}
	name := u.d.project + "-updater-swap"
	_ = u.d.dockerCmd(ctx, nil, "rm", "-f", name)
	u.mu.Lock()
	u.swapAt = time.Now()
	u.mu.Unlock()
	err := u.d.dockerCmd(ctx, nil, swapArgs(u.d, name, u.hostDir, ref)...)
	if err != nil {
		slog.Warn("could not start the updater swap; the new updater starts with the next docker compose up -d", "err", err)
		return
	}
	slog.Info("handing over to the new updater", "image", ref)
}

// swapArgs is the docker run command of the helper that replaces the updater. It runs with the updater's own security
// options and Docker socket: on a host where Docker labels containers for SELinux, the updater gets label=disable from
// an override file, and the helper needs it as much to reach the socket and the deployment folder. The helper is not
// removed when it ends, so its log can be read (docker logs <project>-updater-swap); the next swap removes it.
func swapArgs(d *docker, name, hostDir, ref string) []string {
	socket := nonEmpty(d.socket, dockerSocket)
	args := []string{"run", "-d", "--name", name}
	for _, o := range d.securityOpt {
		args = append(args, "--security-opt", o)
	}
	return append(args, "-v", socket+":"+dockerSocket, "-v", hostDir+":/deploy",
		"-e", "KAJIGGER_HOST_DIR="+hostDir, ref, "swap-self", "-project", d.project, "-files", strings.Join(d.files, ","))
}

// swapProblem says that the hand-over to a new updater image did not happen: .env names a release of the updater
// other than this one, and has for a while (the helper had its chance, or this updater was restarted on the old
// image). "" when there is nothing to say.
func (u *Updater) swapProblem(now time.Time) string {
	if !version.IsRelease(version.Version) {
		return ""
	}
	want, _ := readEnv(filepath.Join(u.deployDir, ".env"), updaterImageKey)
	v := imageVersion(want)
	if !version.IsRelease(v) || v == version.Version {
		return ""
	}
	u.mu.Lock()
	since := u.started
	if u.swapAt.After(since) {
		since = u.swapAt
	}
	u.mu.Unlock()
	if now.Sub(since) < swapGrace {
		return ""
	}
	return fmt.Sprintf("The updater runs %s, but .env names the updater %s: the hand-over to the new updater did not finish. Run docker compose up -d in %s (docker logs %s-updater-swap shows why).",
		version.Version, v, nonEmpty(u.hostDir, "the deployment folder"), nonEmpty(u.d.project, "it-kajigger"))
}

// swapGrace is how long the hand-over to a new updater image may take before the heartbeat reports it.
const swapGrace = 10 * time.Minute

// swapSelf runs in the helper container: it recreates the updater service with the image now in .env.
func swapSelf(args []string) int {
	fs := flag.NewFlagSet("swap-self", flag.ContinueOnError)
	project := fs.String("project", "", "Compose project")
	files := fs.String("files", "", "Compose files, comma-separated, relative to the deployment folder")
	if err := fs.Parse(args); err != nil || *project == "" {
		return 2
	}
	time.Sleep(5 * time.Second) // let the old updater finish writing its status
	host := os.Getenv("KAJIGGER_HOST_DIR")
	d := &docker{run: execRunner{}, project: *project, deployDir: "/deploy", hostDir: host, projectDir: linkHostDir("/deploy", host)}
	for _, f := range strings.Split(*files, ",") {
		if f = strings.TrimSpace(f); f != "" {
			d.files = append(d.files, f)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := d.compose(ctx, nil, nil, "up", "-d", "--no-deps", updaterService); err != nil {
		slog.Error("recreate the updater", "err", err)
		return 1
	}
	return 0
}
