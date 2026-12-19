package updater

// Off-host copies and downloads (docs/self-update.md, "Off-host copies"). Both are archives
// (internal/backuparchive): a backup folder encrypted under a key derived from the master key, which the updater
// reads from the deployment's .env. After each scheduled backup the updater copies it to the off-host target, then
// applies the target's own retention; a copy can also be asked for. A download is the same archive written into the
// update volume, which the server hands out once and deletes.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"kajigger/internal/backuparchive"
	"kajigger/internal/offsite"
	"kajigger/internal/release"
)

const (
	masterKeyName = "KAJIGGER_MASTER_KEY"
	// How long a copy may take: a large backup over a slow uplink.
	copyTimeout = 12 * time.Hour
	// How long listing the target may take.
	checkTimeout = 2 * time.Minute
)

// downloadIDRe matches the ids the server gives download requests (hex, so the file name is safe).
var downloadIDRe = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

// masterKey reads the master key from the deployment's .env (or, when the updater was given it, its environment).
func (u *Updater) masterKey() ([]byte, error) {
	v, err := readEnv(filepath.Join(u.deployDir, ".env"), masterKeyName)
	if err != nil {
		return nil, fmt.Errorf("read .env: %w", err)
	}
	if v == "" {
		v = strings.TrimSpace(os.Getenv(masterKeyName))
	}
	if v == "" {
		return nil, errors.New("the deployment's .env does not set " + masterKeyName + ", which archives are encrypted with")
	}
	key, err := hex.DecodeString(v)
	if err != nil || len(key) != 32 {
		return nil, errors.New(masterKeyName + " in .env is not 64 hex characters")
	}
	return key, nil
}

func (u *Updater) target(ctx context.Context, cfg release.Offsite) (offsite.Target, error) {
	master, err := u.masterKey()
	if err != nil {
		return nil, err
	}
	sec, err := offsite.OpenSecret(master, cfg.Credentials)
	if err != nil {
		return nil, err
	}
	open := u.openTarget
	if open == nil {
		open = offsite.Open
	}
	return open(ctx, cfg, sec)
}

// offsiteFor starts a new report when the target changed (results for another target are dropped). Called with
// bmu held.
func (u *Updater) offsiteFor(cfg release.Offsite) *release.OffsiteStatus {
	if cfg.Kind == "" {
		u.bs.Offsite = nil
		return nil
	}
	label := offsite.Label(cfg)
	if u.bs.Offsite == nil || u.bs.Offsite.Target != label {
		u.bs.Offsite = &release.OffsiteStatus{Target: label, Archives: []release.OffsiteArchive{}}
	}
	return u.bs.Offsite
}

// recordListing keeps what a listing of the target found, newest first.
func (u *Updater) recordListing(cfg release.Offsite, list []offsite.Archive, err error) {
	u.bmu.Lock()
	defer u.bmu.Unlock()
	st := u.offsiteFor(cfg)
	if st == nil {
		return
	}
	now := u.clock().UTC()
	st.CheckedAt = &now
	st.Error = ""
	if err != nil {
		st.Error = err.Error()
	} else {
		st.Archives = archivesNewestFirst(list)
	}
	u.saveBackupsLocked()
}

func archivesNewestFirst(list []offsite.Archive) []release.OffsiteArchive {
	out := make([]release.OffsiteArchive, 0, len(list))
	for _, a := range list {
		out = append(out, release.OffsiteArchive{Backup: a.Backup(), Size: a.Size, Modified: a.Modified})
	}
	// Backup names start with the UTC time they were taken.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Backup > out[j-1].Backup; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// checkOffsite lists the target (after the settings changed, and when the updater starts), so the page shows
// whether the updater reaches it. It runs beside other jobs: listing is quick and changes nothing.
func (u *Updater) checkOffsite(ctx context.Context) {
	if !u.offsiteCheck.Load() || !u.checking.CompareAndSwap(false, true) {
		return
	}
	u.offsiteCheck.Store(false)
	cfg := u.backupConfig().Offsite
	if cfg.Kind == "" {
		u.checking.Store(false)
		return
	}
	go func() {
		defer u.checking.Store(false)
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		defer cancel()
		t, err := u.target(cctx, cfg)
		var list []offsite.Archive
		if err == nil {
			list, err = t.List(cctx)
			t.Close()
		}
		if err != nil {
			slog.Warn("off-host target unreachable", "target", offsite.Label(cfg), "err", err)
		}
		u.recordListing(cfg, list, err)
	}()
}

// runCopy copies a backup off-host on request.
func (u *Updater) runCopy(ctx context.Context, job *release.BackupJob, name string) {
	u.work.Lock()
	defer u.work.Unlock()
	// Taken between an update's preparation and its install, the copy would hold the install (and maintenance mode)
	// for hours.
	if u.updateUnfinished() {
		u.endJob(job, errors.New("an update is in progress; copy again when it has finished"))
		return
	}
	u.runCopyLocked(ctx, job, name, false)
}

// runCopyLocked copies a backup to the off-host target as an archive, checks that it arrived whole, and applies the
// target's retention. Called with work held.
func (u *Updater) runCopyLocked(ctx context.Context, job *release.BackupJob, name string, scheduled bool) {
	u.setBusy(release.ActionCopy)
	defer u.setBusy("")
	u.setJobState(job, release.JobRunning)
	cfg := u.backupConfig()
	off := cfg.Offsite
	started := u.clock()
	written, err := func() (int64, error) {
		if off.Kind == "" {
			return 0, errors.New("off-host copies are not set up")
		}
		dir, info, err := u.readInfo(name)
		if err != nil {
			return 0, err
		}
		// An older backup may have been damaged on disk since it was taken: a copy of it must not count as good (and
		// let retention delete older good copies).
		u.jobLog(job, "Checking the files of %s", name)
		if err := checkFiles(dir, name, info); err != nil {
			return 0, err
		}
		u.jobLog(job, "Copying %s to %s", name, offsite.Label(off))
		cctx, cancel := context.WithTimeout(ctx, copyTimeout)
		defer cancel()
		t, err := u.target(cctx, off)
		if err != nil {
			return 0, err
		}
		defer t.Close()
		master, err := u.masterKey()
		if err != nil {
			return 0, err
		}
		hint := packedSize(dir, info)
		pr, pw := io.Pipe()
		counted := &countWriter{w: pw}
		go func() {
			pw.CloseWithError(backuparchive.Pack(counted, master, dir, archiveHeader(name, info, u.clock())))
		}()
		if err := t.Put(cctx, offsite.ArchiveName(name), hint, pr); err != nil {
			pr.CloseWithError(err)
			return 0, err
		}
		list, err := t.List(cctx)
		if err != nil {
			return counted.n, fmt.Errorf("the copy was written, but the folder cannot be listed to check it: %w", err)
		}
		found := false
		for _, a := range list {
			if a.Name == offsite.ArchiveName(name) {
				found = true
				if a.Size != counted.n {
					return counted.n, fmt.Errorf("the copy on the target has %d bytes, %d were sent", a.Size, counted.n)
				}
			}
		}
		if !found {
			return counted.n, errors.New("the copy does not show in the target's folder")
		}
		u.jobLog(job, "Copied %s (%s in %s)", name, size(counted.n), u.clock().Sub(started).Round(time.Second))
		list = u.pruneOffsite(cctx, job, t, list, cfg, offsite.ArchiveName(name))
		u.recordListing(off, list, nil)
		return counted.n, nil
	}()
	res := &release.CopyResult{Name: name, At: u.clock().UTC(), OK: err == nil, Size: written, Seconds: int(u.clock().Sub(started).Seconds()), Scheduled: scheduled}
	if err != nil {
		res.Error = err.Error()
	}
	u.bmu.Lock()
	if st := u.offsiteFor(off); st != nil {
		st.LastCopy = res
		if res.OK {
			st.LastSuccess = &res.At
		}
		u.saveBackupsLocked()
	}
	u.bmu.Unlock()
	u.updateJob(job, func() { job.Size = written })
	u.endJob(job, err)
}

// pruneOffsite deletes the archives the target's retention no longer keeps: the newest of each of the last
// KeepDaily days, KeepWeekly weeks, and KeepMonthly months are kept, with the newest archive and the one just
// copied, whatever their kind. Only archives (by name) are ever deleted. A deletion that fails is logged; the copy
// still counts. Returns what is left.
func (u *Updater) pruneOffsite(ctx context.Context, job *release.BackupJob, t offsite.Target, list []offsite.Archive, cfg release.BackupConfig, keepName string) []offsite.Archive {
	var dated []release.Backup
	byBackup := map[string]offsite.Archive{}
	for _, a := range list {
		if len(a.Backup()) < 15 {
			continue
		}
		at, err := time.Parse("20060102-150405", a.Backup()[:15])
		if err != nil {
			continue
		}
		dated = append(dated, release.Backup{Name: a.Backup(), CreatedAt: at, Kind: release.BackupScheduled})
		byBackup[a.Backup()] = a
	}
	for i := 1; i < len(dated); i++ { // newest first
		for j := i; j > 0 && dated[j].Name > dated[j-1].Name; j-- {
			dated[j], dated[j-1] = dated[j-1], dated[j]
		}
	}
	keep := keepSet(dated, release.BackupConfig{TimeZone: cfg.TimeZone, KeepDaily: cfg.Offsite.KeepDaily, KeepWeekly: cfg.Offsite.KeepWeekly,
		KeepMonthly: cfg.Offsite.KeepMonthly, KeepUpdate: 1}, strings.TrimSuffix(keepName, backuparchive.Ext))
	var left []offsite.Archive
	for _, b := range dated {
		a := byBackup[b.Name]
		if keep[b.Name] {
			left = append(left, a)
			continue
		}
		if err := t.Delete(ctx, a.Name); err != nil {
			u.jobLog(job, "Could not delete the older copy %s: %s", a.Name, err)
			left = append(left, a)
			continue
		}
		u.jobLog(job, "Deleted the older copy %s (retention)", a.Name)
	}
	// Anything not dated by its name was never ours to judge.
	for _, a := range list {
		if _, ok := byBackup[a.Backup()]; !ok {
			left = append(left, a)
		}
	}
	return left
}

func archiveHeader(name string, info backupInfo, now time.Time) backuparchive.Header {
	return backuparchive.Header{Name: name, CreatedAt: info.CreatedAt, Version: info.From, Kind: info.kind(), Schema: info.Schema, ArchivedAt: now.UTC()}
}

// packedSize is about how big a backup's archive will be.
func packedSize(dir string, info backupInfo) int64 {
	sizes := []int64{64 << 10}
	if st, err := os.Stat(filepath.Join(dir, backupMeta)); err == nil {
		sizes[0] = st.Size()
	}
	for _, f := range info.Files {
		sizes = append(sizes, f.Size)
	}
	return backuparchive.PackedSize(sizes...)
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// runDownload writes a backup's archive into the update volume for the server to hand out.
func (u *Updater) runDownload(ctx context.Context, job *release.BackupJob, name string) {
	u.work.Lock()
	defer u.work.Unlock()
	if u.updateUnfinished() {
		u.endJob(job, errors.New("an update is in progress; download again when it has finished"))
		return
	}
	u.setBusy(release.ActionDownload)
	defer u.setBusy("")
	u.setJobState(job, release.JobRunning)
	file, n, err := func() (string, int64, error) {
		if !downloadIDRe.MatchString(job.ID) {
			return "", 0, errors.New("the request has no valid id")
		}
		dir, info, err := u.readInfo(name)
		if err != nil {
			return "", 0, err
		}
		u.jobLog(job, "Checking the files of %s", name)
		if err := checkFiles(dir, name, info); err != nil {
			return "", 0, err
		}
		master, err := u.masterKey()
		if err != nil {
			return "", 0, err
		}
		out, err := u.volumeDir(release.DownloadDir, true)
		if err != nil {
			return "", 0, fmt.Errorf("the downloads folder in the update volume: %w", err)
		}
		defer out.Close()
		need := packedSize(dir, info) + 256<<20
		if free, err := u.free(filepath.Join(u.updateDir, release.DownloadDir)); err == nil && free < need {
			return "", 0, fmt.Errorf("not enough free space in the update volume for the download: %s free, %s needed", size(free), size(need))
		}
		u.jobLog(job, "Preparing %s for download", name)
		file := job.ID + backuparchive.Ext
		partial := job.ID + ".partial"
		f, err := out.OpenFile(partial, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return "", 0, err
		}
		counted := &countWriter{w: f}
		dctx, cancel := context.WithTimeout(ctx, backupTimeout)
		defer cancel()
		err = backuparchive.Pack(contextWriter{dctx, counted}, master, dir, archiveHeader(name, info, u.clock()))
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			giveToServer(out, partial)
			err = out.Rename(partial, file)
		}
		if err != nil {
			out.Remove(partial)
			return "", 0, err
		}
		return file, counted.n, nil
	}()
	if err == nil {
		u.jobLog(job, "Ready to download (%s); it is deleted once downloaded, or in an hour", size(n))
		u.updateJob(job, func() { job.File, job.Size = file, n })
	}
	u.endJob(job, err)
}

// contextWriter stops a long write when its context ends.
type contextWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c contextWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}

// pruneDownloads deletes downloads not fetched within DownloadKeep, and pieces of ones that never finished.
func (u *Updater) pruneDownloads() {
	dir, err := u.volumeDir(release.DownloadDir, false)
	if err != nil {
		return
	}
	defer dir.Close()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		limit := release.DownloadKeep
		if strings.HasSuffix(e.Name(), ".partial") {
			limit = backupTimeout + time.Hour
		}
		if u.clock().Sub(info.ModTime()) > limit {
			if dir.Remove(e.Name()) == nil {
				slog.Info("deleted a download nobody fetched", "file", e.Name())
			}
		}
	}
}
