package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"kajigger/internal/release"
)

// A restore is a run like an update (docs/self-update.md, section 7). It is prepared while the site keeps working:
// the backup is checked against its checksums, the free space for a fresh backup, and the server image the backup
// was taken with is made sure to be on the host. Once the server has turned maintenance mode on, it is installed: a
// fresh backup of the server as it is, the server stopped, the database and data folder restored, the backup's
// image started and checked. If that fails, the fresh backup is put back and the previous image started again, as
// an update rolls back.
//
// The updater restores only backups in its own folder and starts only the image recorded in the backup's own
// backup.json, which the server cannot write. This is the one case where the deployment goes to an older version.

// prepareRestore checks the backup, the free space, and the backup's image. Nothing changes on the site.
func (u *Updater) prepareRestore(ctx context.Context, req *release.Request) {
	now := u.clock().UTC()
	kind := release.RunRestore
	if req.Kind == release.RunRollback {
		kind = release.RunRollback
	}
	firstRun := req.Source == release.SourceFirstRun
	st := &release.Status{RunID: req.RunID, Kind: kind, Backup: req.Backup, State: release.StateReceived,
		RequestedBy: req.RequestedBy, RequestedByID: req.RequestedByID, StartedAt: &now, Closes: closesFrom(req.Closes),
		Source: req.Source, RequestedFrom: req.RequestedFrom, Steps: []release.StepLog{}, Log: []release.LogLine{}}
	if firstRun {
		st.Kind, st.Closes, st.Backup = release.RunRestore, nil, ""
	}
	u.adopt(st)
	if firstRun {
		from := ""
		if req.RequestedFrom != "" {
			from = " from " + req.RequestedFrom
		}
		u.logf(st, "Restore of %s requested on the first-run page%s", u.archiveLabel(req.Archive), from)
	} else {
		u.logf(st, "Restore of the backup %s requested by %s", req.Backup, nonEmpty(req.RequestedBy, "an administrator"))
	}
	defer u.keepAlive(ctx)()
	if u.jobRunning.Load() {
		u.logf(st, "Waiting for the backup job that is running to finish")
	}
	u.work.Lock()
	defer u.work.Unlock()

	u.setState(st, release.StatePreparing)
	if firstRun {
		u.beginStep(st, release.StepUnpack)
		if err := u.checkEmpty(ctx); err != nil {
			u.finish(st, release.StateFailed, err.Error())
			return
		}
		name, key, err := u.unpackArchive(st, req)
		if err != nil {
			u.finish(st, release.StateFailed, err.Error())
			return
		}
		u.mu.Lock()
		st.Backup = name
		u.mu.Unlock()
		u.keepArchiveKey(st.RunID, key)
		u.endStep(st, "done", "Backup "+name)
	}
	u.beginStep(st, release.StepVerify)
	info, err := u.checkRestore(st, true)
	if err != nil {
		u.finish(st, release.StateFailed, err.Error())
		return
	}
	u.endStep(st, "done", fmt.Sprintf("Version %s, taken %s; checksums match", info.From, info.CreatedAt.UTC().Format("2006-01-02 15:04 UTC")))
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

	// A first-run restore, and that of an imported backup, run on the image the deployment runs, which is on the host.
	if !firstRun && !info.Imported {
		u.beginStep(st, release.StepDownload)
		if err := u.ensureImage(ctx, st, req, st.ToImage); err != nil {
			u.finish(st, release.StateFailed, err.Error())
			return
		}
		u.endStep(st, "done", "")
		if u.cancelRequested(st.RunID) {
			u.finish(st, release.StateCanceled, "Canceled.")
			return
		}
	}
	u.setState(st, release.StatePrepared)
	u.logf(st, "Ready to restore; waiting for the server to turn maintenance mode on")
}

// closesFrom keeps what the restored server needs to close the run a backup was taken during. A run the request
// does not show as finished is reported as failed: it was not finished when the backup was taken either, and an
// unfinished state would leave the restored server waiting for it.
func closesFrom(c *release.Status) *release.Status {
	if c == nil || c.RunID == "" {
		return nil
	}
	out := *c
	out.Closes, out.Restore = nil, nil
	if !release.Terminal(out.State) {
		out.State = release.StateFailed
		out.Error = nonEmpty(out.Error, "The server was restored from a backup taken while this run was in progress.")
	}
	return &out
}

// checkRestore reads the backup to restore and fills in the run's versions and images. full also compares the
// backup's files with their checksums (when preparing; installing follows within minutes).
func (u *Updater) checkRestore(st *release.Status, full bool) (backupInfo, error) {
	if p := u.getProblem(); p != "" {
		return backupInfo{}, errors.New(p)
	}
	dir, info, err := u.readInfo(st.Backup)
	if err != nil {
		return info, err
	}
	cur, err := readEnv(filepath.Join(u.deployDir, ".env"), imageKey)
	if err != nil {
		return info, err
	}
	if st.Source == release.SourceFirstRun || info.Imported {
		if err := u.checkFirstRun(st, info, cur); err != nil {
			return info, err
		}
	} else if err := u.checkImages(st, info, cur); err != nil {
		return info, err
	}
	if full {
		u.logf(st, "Checking the files of %s", st.Backup)
		if err := checkFiles(dir, st.Backup, info); err != nil {
			return info, err
		}
	}
	return info, nil
}

// checkImages fills in a restore's versions and images: it starts the image the backup was taken with, which the
// updater itself ran. That image must come from the repository the deployment's own image comes from, pinned by
// digest: a backup made elsewhere (one unpacked by an older updater, whose backup.json the archive's maker wrote)
// cannot have the updater start an image of someone else's.
func (u *Updater) checkImages(st *release.Status, info backupInfo, cur string) error {
	if info.FromImage == "" {
		return fmt.Errorf("backup %s does not record the server image it was taken with; restore it by hand (docs/self-update.md, Restore by hand)", st.Backup)
	}
	if !strings.Contains(info.FromImage, "@sha256:") || imageRepo(info.FromImage) != imageRepo(cur) {
		return fmt.Errorf("backup %s records the server image %s, which is not one of this deployment's release images (%s); restore it by hand (docs/self-update.md, Restore by hand)",
			st.Backup, info.FromImage, imageRepo(cur))
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if st.FromImage != "" && st.FromImage != cur {
		return fmt.Errorf("the deployment changed since the restore was prepared (it runs %s now)", cur)
	}
	if st.ToImage != "" && st.ToImage != info.FromImage {
		return fmt.Errorf("backup %s changed since the restore was prepared", st.Backup)
	}
	at := info.CreatedAt
	st.From, st.FromImage, st.To, st.ToImage, st.BackupTakenAt = imageVersion(cur), cur, info.From, info.FromImage, &at
	return nil
}

// ensureImage makes sure the image is on the host, downloading it by its recorded reference if not.
func (u *Updater) ensureImage(ctx context.Context, st *release.Status, req *release.Request, ref string) error {
	if err := u.d.dockerCmd(ctx, nil, "image", "inspect", "--format", "{{.Id}}", ref); err == nil {
		u.logf(st, "The server image %s is on this host", ref)
		return nil
	}
	if req.RegistryToken != "" {
		reg := registryOf(ref)
		if err := u.d.login(ctx, reg, nonEmpty(req.RegistryUser, "it-kajigger"), req.RegistryToken); err != nil {
			return fmt.Errorf("sign in to %s: %w", reg, err)
		}
		defer u.d.logout()
	}
	u.logf(st, "Downloading %s", ref)
	pctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	if err := u.d.dockerCmd(pctx, nil, "pull", "--quiet", ref); err != nil {
		return fmt.Errorf("the server image of this backup (%s) is not on this host and could not be downloaded: %w", ref, err)
	}
	return nil
}

// installRestore backs the server up, restores the backup, and starts and checks the backup's server image. On
// failure it puts the fresh backup back.
func (u *Updater) installRestore(ctx context.Context, req *release.Request, st *release.Status) {
	defer u.keepAlive(ctx)()
	u.work.Lock()
	defer u.work.Unlock()
	logf := func(format string, args ...any) { u.logf(st, format, args...) }
	info, err := u.checkRestore(st, false)
	if err != nil {
		u.finish(st, release.StateFailed, err.Error())
		return
	}
	firstRun := st.Source == release.SourceFirstRun
	if firstRun && u.archiveKey(st.RunID) == nil {
		u.finish(st, release.StateFailed, "The updater restarted after the restore was prepared and no longer has the backup's master key, so nothing was changed. Start the restore again.")
		return
	}
	if firstRun {
		if err := u.checkEmpty(ctx); err != nil {
			u.finish(st, release.StateFailed, err.Error())
			return
		}
	}
	u.setState(st, release.StateInstalling)
	u.logf(st, "Maintenance mode is on; restoring %s", st.Backup)

	u.beginStep(st, release.StepBackup)
	bctx, cancel := context.WithTimeout(ctx, backupTimeout)
	note := "Before restoring " + st.Backup
	if firstRun {
		note = "The new server before restoring " + st.Backup
	}
	name, total, err := u.backup(bctx, logf, backupOpts{Kind: release.BackupRestore, RunID: st.RunID, From: st.From,
		Image: st.FromImage, Note: note})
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
	if err := u.replaceWith(ctx, st, info); err != nil {
		if u.stopping(ctx, st) {
			return
		}
		u.rollback(ctx, st, "Restoring the backup failed: "+err.Error(), name)
		return
	}
	u.endStep(st, "done", "")

	u.setState(st, release.StateVerifying)
	u.beginStep(st, release.StepHealth)
	// The backup's version, or the one the deployment runs for a first-run restore and an imported backup.
	if err := u.waitHealthy(ctx, st, st.To, since); err != nil {
		if u.stopping(ctx, st) {
			return
		}
		u.rollback(ctx, st, err.Error(), name)
		return
	}
	// Before the step ends: an updater that restarts after it takes the restore for done.
	if firstRun {
		if err := u.checkAdministrator(ctx); err != nil {
			if u.stopping(ctx, st) {
				return
			}
			u.rollback(ctx, st, err.Error(), name)
			return
		}
	}
	u.endStep(st, "done", "")

	u.beginStep(st, release.StepCleanup)
	cfg := u.backupConfig()
	if req.KeepBackups > 0 {
		cfg.KeepUpdate = req.KeepBackups
	}
	if firstRun {
		u.endFirstRun(st, name)
	}
	u.prune(logf, cfg)
	u.endStep(st, "done", "")
	u.clearRestored()
	u.finish(st, release.StateSucceeded, "")
	u.heartbeat(ctx)
}

// replaceWith stops the server, restores the backup's database and data folder, and starts the backup's image.
func (u *Updater) replaceWith(ctx context.Context, st *release.Status, info backupInfo) error {
	cctx, cancel := context.WithTimeout(ctx, composeTimeout)
	defer cancel()
	if st.Source == release.SourceFirstRun {
		if err := u.closeFirstRun(st); err != nil {
			return err
		}
	}
	u.logf(st, "Stopping the server")
	if err := u.d.compose(cctx, nil, nil, "stop", serverService); err != nil {
		u.logf(st, "Stopping the server failed (%v); removing its container", err)
		if err := u.d.compose(cctx, nil, nil, "rm", "-s", "-f", serverService); err != nil {
			return err
		}
	}
	rctx, rcancel := context.WithTimeout(ctx, backupTimeout)
	defer rcancel()
	if err := u.restore(rctx, st, st.Backup); err != nil {
		return err
	}
	mark := release.Restored{RunID: st.RunID, Backup: st.Backup, BackupTakenAt: info.CreatedAt, RestoredAt: u.clock().UTC(),
		From: st.From, To: info.From}
	if err := release.WriteJSON(u.updateDir, release.RestoredFile, mark, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", release.RestoredFile, err)
	}
	if st.Source == release.SourceFirstRun {
		if err := u.useArchiveKey(st); err != nil {
			return err
		}
	}
	// checkImages or checkFirstRun chose it.
	return u.switchTo(ctx, st, st.ToImage)
}

// clearRestored removes the note for the restored server: it has read it by the time the restore ends, and a
// rollback puts back the database it does not apply to.
func (u *Updater) clearRestored() {
	_ = os.Remove(filepath.Join(u.updateDir, release.RestoredFile))
}

// serverCopy is what status.json says about st. After a restore that succeeded, when the backup was taken during a
// run, the restored database still shows that run in progress: the copy then reports that run, ended as the server
// had recorded it, so the restored server closes it (and ends the maintenance mode it started) even if its version
// is older than restores. The restore itself rides along in Restore for servers that record it.
func serverCopy(st *release.Status) *release.Status {
	if st.Kind == "" || st.State != release.StateSucceeded || st.Closes == nil {
		return st
	}
	c := *st.Closes
	r := *st
	r.Closes = nil
	c.Restore = &r
	c.UpdatedAt = st.UpdatedAt
	return &c
}
