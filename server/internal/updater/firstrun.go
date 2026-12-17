package updater

import (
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
	p, err := u.archivePath(req.Archive)
	if err != nil {
		return "", nil, err
	}
	if strings.HasPrefix(req.Archive, release.ArchiveUpload) {
		defer os.Remove(p)
	}
	master, err := u.masterKey()
	if err != nil {
		return "", nil, err
	}
	key, err := backuparchive.OpenKey(master, req.SealedKey)
	if err != nil {
		return "", nil, err
	}
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, errors.New("the archive is gone; upload it again, or copy it into backups/incoming again")
	}
	if err != nil {
		return "", nil, err
	}
	if !fi.Mode().IsRegular() {
		return "", nil, errors.New("the archive is not a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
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
	// Kept past retention: it is the backup the server was rebuilt from, and it may be months old.
	if err := u.setPinned(h.Name, true); err != nil {
		u.logf(st, "Could not pin the backup %s: %v", h.Name, err)
	}
	return h.Name, key, nil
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
	if err := os.WriteFile(keep+".tmp", raw, 0o600); err != nil {
		return err
	}
	chownLike(keep+".tmp", fi)
	if err := os.Rename(keep+".tmp", keep); err != nil {
		return err
	}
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
	u.logf(st, "Put the previous .env back")
	return nil
}

// endFirstRun tidies up after a first-run restore that worked: the previous .env (it held the empty server's key)
// and the backup of the empty server, which holds nothing.
func (u *Updater) endFirstRun(st *release.Status, freshBackup string) {
	_ = os.Remove(filepath.Join(u.deployDir, envBeforeRestore))
	if freshBackup != "" && validName.MatchString(freshBackup) {
		u.fsmu.Lock()
		_ = os.RemoveAll(filepath.Join(u.backupRoot(), freshBackup))
		u.fsmu.Unlock()
	}
	u.mu.Lock()
	st.BackupDir, st.BackupSize = "", 0
	u.mu.Unlock()
}
