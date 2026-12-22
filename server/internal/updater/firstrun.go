package updater

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"kajigger/internal/backuparchive"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

// A restore on a new server's first-run page (docs/self-update.md, "A new server from a backup") is a restore run
// whose backup arrives as an archive: uploaded into the update folder, or copied into the deployment folder's
// backups/incoming. Preparing it unpacks and checks the archive into the backups folder first. Installing it also puts
// the master key the archive was made with into .env, since the restored database's secrets are sealed with it.
//
// An archive is authenticated only by its master key, which whoever reaches the first-run page may have made
// themselves, so the image it records is never started: the restored database runs on the image the deployment runs
// now, whose migrations bring an older backup forward as an update would. A backup from a newer version is refused.

const (
	incomingDir = "incoming"
	// envBeforeRestore is the deployment's .env as it was before a first-run restore changed its master key. It is
	// kept until the run ends, so a rollback, also one after an updater restart, can put it back.
	envBeforeRestore = ".env.before-restore"
	maxIncoming      = 20
)

var (
	uploadIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// incomingRe matches the archive names the first-run page offers from backups/incoming (also those a browser gave
	// a number, as in "name (1).itkj-backup").
	incomingRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ ()-]{0,180}\.itkj-backup$`)
)

// listIncoming lists the archives in backups/incoming, newest first, with their headers.
func (u *Updater) listIncoming() []release.Incoming {
	dir := filepath.Join(u.backupRoot(), incomingDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := []release.Incoming{}
	for _, e := range entries {
		if !incomingRe.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		in := release.Incoming{File: e.Name(), Size: fi.Size(), ModifiedAt: fi.ModTime().UTC()}
		if h, err := readArchiveHeader(filepath.Join(dir, e.Name())); err != nil {
			in.Error = err.Error()
		} else {
			in.Header = &h
		}
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModifiedAt.After(out[j].ModifiedAt) })
	if len(out) > maxIncoming {
		out = out[:maxIncoming]
	}
	return out
}

func readArchiveHeader(p string) (backuparchive.Header, error) {
	f, err := os.Open(p)
	if err != nil {
		return backuparchive.Header{}, err
	}
	defer f.Close()
	h, _, err := backuparchive.ReadHeader(f)
	return h, err
}

// archivePath is where a first-run restore's archive is. Only an upload's own name or a file directly in
// backups/incoming is accepted.
func (u *Updater) archivePath(ref string) (string, error) {
	switch {
	case strings.HasPrefix(ref, release.ArchiveUpload):
		id := strings.TrimPrefix(ref, release.ArchiveUpload)
		if !uploadIDRe.MatchString(id) {
			return "", fmt.Errorf("%q is not an upload", id)
		}
		return filepath.Join(u.updateDir, release.UploadDir, id+backuparchive.Ext), nil
	case strings.HasPrefix(ref, release.ArchiveIncoming):
		name := strings.TrimPrefix(ref, release.ArchiveIncoming)
		if !incomingRe.MatchString(name) {
			return "", fmt.Errorf("%q is not an archive name", name)
		}
		return filepath.Join(u.backupRoot(), incomingDir, name), nil
	}
	return "", errors.New("the request names no archive")
}

// openArchive opens a first-run restore's archive, which must be a regular file. An upload is opened inside the update
// volume's uploads folder, which the server can change (volume.go), and is used once: done deletes it, also when
// opening it failed. done is never nil.
func (u *Updater) openArchive(ref string) (*os.File, os.FileInfo, func(), error) {
	done := func() {}
	p, err := u.archivePath(ref)
	if err != nil {
		return nil, nil, done, err
	}
	var open func(string) (*os.File, error)
	var lstat func(string) (os.FileInfo, error)
	name := p
	if strings.HasPrefix(ref, release.ArchiveUpload) {
		dir, err := u.volumeDir(release.UploadDir, false)
		if err != nil {
			return nil, nil, done, err
		}
		name = filepath.Base(p)
		done = func() {
			_ = dir.Remove(name)
			dir.Close()
		}
		open, lstat = dir.Open, dir.Lstat
	} else {
		open, lstat = os.Open, os.Lstat
	}
	fi, err := lstat(name)
	if err != nil {
		return nil, nil, done, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, done, errors.New("the archive is not a regular file")
	}
	f, err := open(name)
	if err != nil {
		return nil, nil, done, err
	}
	// The file opened must be the one examined, not a link swapped in between.
	if st, err := f.Stat(); err != nil || !os.SameFile(fi, st) {
		f.Close()
		return nil, nil, done, errors.New("the archive changed while it was opened")
	}
	return f, fi, done, nil
}

// archiveLabel names an archive in the run log.
func (u *Updater) archiveLabel(ref string) string {
	if name, ok := strings.CutPrefix(ref, release.ArchiveIncoming); ok {
		return "the archive " + path.Join(u.hostDir, "backups", incomingDir, name)
	}
	return "an uploaded archive"
}

// unpackArchive unpacks and checks a first-run restore's archive into the backups folder, and returns the backup's
// name and the master key it was made with. The archive's own checks (the key, every chunk in order, its end) and
// every file's SHA-256 are verified on the way. An upload is used once: it is deleted whatever happens. A backup that
// is already in the backups folder (an earlier attempt unpacked it) is used as it is; the verify step checks it.
func (u *Updater) unpackArchive(st *release.Status, req *release.Request) (string, []byte, error) {
	f, fi, done, err := u.openArchive(req.Archive)
	defer done()
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, errors.New("the archive is gone; upload it again, or copy it into backups/incoming again")
	}
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	master, err := u.masterKey()
	if err != nil {
		return "", nil, err
	}
	key, err := backuparchive.OpenKey(master, req.SealedKey)
	if err != nil {
		return "", nil, err
	}
	h, _, err := backuparchive.ReadHeader(f)
	if err != nil {
		return "", nil, err
	}
	if !backuparchive.NameRe.MatchString(h.Name) {
		return "", nil, fmt.Errorf("the archive names its backup %q, which is not a backup name", h.Name)
	}
	if !backuparchive.Opens(h, key) {
		return "", nil, errors.New("this archive was made with a different master key")
	}
	if _, _, err := u.readInfo(h.Name); err == nil {
		u.logf(st, "The backup %s is already in the backups folder (an earlier attempt unpacked it); using it", h.Name)
		return h.Name, key, nil
	}
	if err := os.MkdirAll(u.backupRoot(), 0o700); err != nil {
		return "", nil, err
	}
	// Owned like the deployment folder, as backups the updater takes are: on a new server the updater (root) has just
	// made the backups folder, and the administrator who owns the deployment could not read the backup otherwise.
	ref, _ := os.Stat(u.deployDir)
	own := func(p string) {
		if ref != nil {
			chownLike(p, ref)
		}
	}
	own(u.backupRoot())
	// Unpacked, the backup takes about as much room as the archive; the free-space step checks the rest.
	if free, err := u.free(u.backupRoot()); err == nil && free < fi.Size()+1<<30 {
		return "", nil, fmt.Errorf("not enough free space to unpack the archive: %s free in %s, %s needed",
			size(free), path.Join(u.hostDir, "backups"), size(fi.Size()+1<<30))
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", nil, err
	}
	u.logf(st, "Unpacking the backup %s (taken %s, version %s, %s) from the archive", h.Name,
		h.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"), h.Version, size(fi.Size()))
	u.fsmu.Lock()
	h, err = backuparchive.Unpack(f, key, u.backupRoot(), own)
	u.fsmu.Unlock()
	if err != nil {
		return "", nil, err
	}
	// Kept past retention (it is the backup the server was rebuilt from, and it may be months old), and marked as
	// imported, so the image its backup.json names is never started.
	if err := markImported(filepath.Join(u.backupRoot(), h.Name), true); err != nil {
		u.logf(st, "Could not pin the backup %s: %v", h.Name, err)
	}
	return h.Name, key, nil
}

// markImported records in a backup unpacked from an archive that it was imported, and pins it when asked.
func markImported(dir string, pin bool) error {
	var info backupInfo
	found, err := release.ReadJSON(dir, backupMeta, &info)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("the backup has no " + backupMeta)
	}
	info.Imported = true
	info.Pinned = info.Pinned || pin
	if info.Format == backupFormatV1 {
		info.Format, info.Kind = backupFormat, release.BackupUpdate
	}
	return writeInfo(dir, info)
}

// checkEmpty refuses a first-run restore on a server that holds anything: the updater asks the database itself, since
// the server's own check is the server's word. The first-run page replaces the database and the master key, which only
// a new server may have done to it.
func (u *Updater) checkEmpty(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := u.psqlValue(cctx, "select (select count(*) from users) + (select count(*) from clients) + (select count(*) from devices) + (select count(*) from tickets)")
	if err != nil {
		return fmt.Errorf("the updater cannot check that this server is new, so it does not restore from the first-run page: %w", err)
	}
	if out != "0" {
		return errors.New("this server already has users, clients, devices, or tickets, so the first-run page does not replace its database and master key. Restore from Server backups, or by hand (docs/self-update.md, section 6)")
	}
	if done, err := release.Exists(u.updateDir, release.SetupDoneFile); err != nil || done {
		return errors.New("this server was set up before, so its first-run page is closed (docs/self-update.md, section 11)")
	}
	return nil
}

// closeFirstRun closes the first-run page before a first-run restore replaces the database: whatever the backup holds,
// nobody sets the restored server up again without the server's command line (docs/self-update.md, section 11).
func (u *Updater) closeFirstRun(st *release.Status) error {
	done := release.SetupDone{How: release.SetupRestore, At: u.clock().UTC(), RunID: st.RunID, Backup: st.Backup, From: st.RequestedFrom}
	if err := release.WriteJSON(u.updateDir, release.SetupDoneFile, done, 0o644); err != nil {
		return fmt.Errorf("close the first-run page: %w", err)
	}
	u.logf(st, "Closed the first-run page")
	return nil
}

// reopenFirstRun opens the page again for the empty server a rollback puts back. The page was open before the restore
// (checkEmpty). Its setup code is still the same.
func (u *Updater) reopenFirstRun(st *release.Status) error {
	err := os.Remove(filepath.Join(u.updateDir, release.SetupDoneFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open the first-run page again: %w", err)
	}
	u.logf(st, "Opened the first-run page again")
	return nil
}

// activeAdministrators counts the accounts that can sign in and manage the server.
const activeAdministrators = "select count(*) from users u join roles r on r.id = u.role_id where not u.disabled and 'admin' = any(r.permissions)"

// checkAdministrator refuses a first-run restore whose database has no administrator who can sign in: a backup of a
// server in use has one, and without one nobody could manage the restored server. The database has the schema of the
// version that runs by now.
func (u *Updater) checkAdministrator(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := u.psqlValue(cctx, activeAdministrators)
	if err != nil {
		return fmt.Errorf("the updater cannot check that the backup has an administrator: %w", err)
	}
	if out == "0" {
		return errors.New("the backup has no active administrator, so nobody could manage a server restored from it")
	}
	return nil
}

// runningVersion is the version the deployment runs: as the server reported it at its start, or else from its
// image's tag.
func (u *Updater) runningVersion(image string) string {
	var info release.Server
	if found, _ := release.ReadJSON(u.updateDir, release.ServerFile, &info); found && info.Version != "" {
		return info.Version
	}
	return imageVersion(image)
}

// checkFirstRun fills in a first-run restore's versions and images: the restored database runs on the image the
// deployment runs now, never on the one the backup records. A backup from a newer version is refused.
func (u *Updater) checkFirstRun(st *release.Status, info backupInfo, cur string) error {
	running := u.runningVersion(cur)
	if version.IsRelease(running) && version.Compare(info.From, running) > 0 {
		return fmt.Errorf("the backup %s was taken with version %s, which is newer than the %s this server runs. Install %s or later, then restore it",
			st.Backup, info.From, running, info.From)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if st.FromImage != "" && st.FromImage != cur {
		return fmt.Errorf("the deployment changed since the restore was prepared (it runs %s now)", cur)
	}
	at := info.CreatedAt
	st.From, st.FromImage, st.To, st.ToImage, st.BackupVersion, st.BackupTakenAt = running, cur, running, cur, info.From, &at
	return nil
}

func (u *Updater) archiveKey(runID string) []byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.restoreKeys[runID]
}

func (u *Updater) keepArchiveKey(runID string, key []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.restoreKeys == nil {
		u.restoreKeys = map[string][]byte{}
	}
	u.restoreKeys[runID] = key
}

// useArchiveKey puts the master key the archive was made with into .env, keeping the previous .env as
// .env.before-restore until the run ends.
func (u *Updater) useArchiveKey(st *release.Status) error {
	key := u.archiveKey(st.RunID)
	if key == nil {
		return errors.New("the updater no longer has the backup's master key")
	}
	env := filepath.Join(u.deployDir, ".env")
	fi, err := os.Stat(env)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(env)
	if err != nil {
		return err
	}
	keep := filepath.Join(u.deployDir, envBeforeRestore)
	if err := writeFileSync(keep+".tmp", raw, 0o600); err != nil {
		return err
	}
	chownLike(keep+".tmp", fi)
	if err := os.Rename(keep+".tmp", keep); err != nil {
		return err
	}
	release.SyncDir(u.deployDir)
	if err := setEnv(env, masterKeyName, hex.EncodeToString(key)); err != nil {
		return fmt.Errorf("update .env: %w", err)
	}
	u.logf(st, "Put the backup's master key into .env (the previous .env is kept as %s until the restore ends)",
		path.Join(u.hostDir, envBeforeRestore))
	return nil
}

// putBackEnv puts back the .env a first-run restore changed, when it changed it.
func (u *Updater) putBackEnv(st *release.Status) error {
	keep := filepath.Join(u.deployDir, envBeforeRestore)
	if _, err := os.Stat(keep); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := os.Rename(keep, filepath.Join(u.deployDir, ".env")); err != nil {
		return fmt.Errorf("put back .env from %s: %w", envBeforeRestore, err)
	}
	release.SyncDir(u.deployDir)
	u.logf(st, "Put the previous .env back")
	return nil
}

// dropSetupCode deletes the setup code, which a first-run restore that worked has used up.
func (u *Updater) dropSetupCode() {
	_ = os.Remove(filepath.Join(u.updateDir, release.SetupCodeFile))
}

// endFirstRun tidies up after a first-run restore that worked: the setup code, the previous .env (it held the empty
// server's key), and the backup of the empty server, which holds nothing. When the backups folder holds other backups, though, the
// deployment had a past, and they may need the previous master key: then both are kept, the previous .env under a
// name with the time (.env.before-restore-<UTC time>), and the log says where.
func (u *Updater) endFirstRun(st *release.Status, freshBackup string) {
	u.dropSetupCode()
	keep := false
	for _, b := range u.listBackups() {
		if b.Name != st.Backup && b.Name != freshBackup {
			keep = true
		}
	}
	old := filepath.Join(u.deployDir, envBeforeRestore)
	if keep {
		name := envBeforeRestore + "-" + u.clock().UTC().Format("20060102-150405")
		if err := os.Rename(old, filepath.Join(u.deployDir, name)); err == nil {
			release.SyncDir(u.deployDir)
			u.logf(st, "This server had backups before the restore; the previous .env is kept as %s, and the backup of the server before the restore as %s",
				path.Join(u.hostDir, name), path.Join(u.hostDir, "backups", freshBackup))
		} else {
			u.logf(st, "Could not keep the previous .env as %s: %v", name, err)
		}
		return
	}
	_ = os.Remove(old)
	if freshBackup != "" && validName.MatchString(freshBackup) {
		u.fsmu.Lock()
		_ = os.RemoveAll(filepath.Join(u.backupRoot(), freshBackup))
		u.fsmu.Unlock()
	}
	u.mu.Lock()
	st.BackupDir, st.BackupSize = "", 0
	u.mu.Unlock()
	u.logf(st, "Deleted the backup of the empty server, and the previous .env")
}
