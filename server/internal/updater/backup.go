package updater

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/release"
)

// A backup folder holds db.dump (pg_dump custom format), data.tar.gz (the server's data volume), and
// backup.json. The folder is created 0700 and owned like the deployment folder.
const (
	dumpFile   = "db.dump"
	dataFile   = "data.tar.gz"
	backupMeta = "backup.json"
	// Backups made before scheduled backups existed (all of them taken by updates). Still read, never written.
	backupFormatV1 = "it-kajigger-update-backup/1"
	// Every backup since. An older updater does not list these, so it never counts or prunes them.
	backupFormat = "it-kajigger-backup/2"
)

type backupInfo struct {
	Format    string    `json:"format"`
	Kind      string    `json:"kind,omitempty"`
	RunID     string    `json:"run_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	From      string    `json:"from"`
	To        string    `json:"to,omitempty"`
	// FromImage is the image that ran when the backup was taken: what a restore goes back to.
	FromImage string `json:"from_image"`
	// Imported marks a backup unpacked from an archive (the first-run page, kajigger archive unpack). Its backup.json
	// came from whoever made the archive, so the image it records is never started: a restore runs it on the image the
	// deployment runs now, as a first-run restore does.
	Imported   bool       `json:"imported,omitempty"`
	Note       string     `json:"note,omitempty"`
	Pinned     bool       `json:"pinned,omitempty"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	// Schema is the newest migration in the dump, DBSize the database's size when it was taken.
	Schema string `json:"schema,omitempty"`
	DBSize int64  `json:"db_size,omitempty"`
	// Warnings name data folder files that changed or disappeared while a backup taken without maintenance mode
	// archived them.
	Warnings []string            `json:"warnings,omitempty"`
	Test     *release.TestResult `json:"test_restore,omitempty"`
	Files    []fileHash          `json:"files"`
}

func (b backupInfo) kind() string {
	if b.Kind == "" {
		return release.BackupUpdate
	}
	return b.Kind
}

type fileHash struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// logFn writes a line to the log of whatever the backup belongs to (an update run or a backup job).
type logFn func(format string, args ...any)

// backupOpts says what a backup is for.
type backupOpts struct {
	Kind  string
	RunID string // the run it is taken during (update and restore backups)
	From  string // the version that runs
	To    string // the version an update installs
	Image string // the image that runs
	Note  string
	// Live: taken while the server keeps working (no maintenance mode). A data folder file that disappears is
	// skipped, and one that changes while it is copied is noted, instead of failing the backup.
	Live bool
}

// postgres runs a shell command in the database container, with the database and user from its environment
// (POSTGRES_DB, POSTGRES_USER), so the updater needs no database credentials of its own.
func (u *Updater) postgres(ctx context.Context, stdin io.Reader, stdout io.Writer, script string) error {
	return u.d.compose(ctx, stdin, stdout, "exec", "-T", dbService, "sh", "-c", script)
}

// psqlValue runs one query in the server's database and returns its unaligned output.
func (u *Updater) psqlValue(ctx context.Context, query string) (string, error) {
	var b strings.Builder
	if err := u.postgres(ctx, nil, &b, `psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "`+query+`"`); err != nil {
		return "", err
	}
	return strings.TrimSpace(b.String()), nil
}

// databaseSize returns the size of the server's database in bytes.
func (u *Updater) databaseSize(ctx context.Context) (int64, error) {
	var b strings.Builder
	if err := u.postgres(ctx, nil, &b, `psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc 'select pg_database_size(current_database())'`); err != nil {
		return 0, err
	}
	var n int64
	if _, err := fmt.Sscan(strings.TrimSpace(b.String()), &n); err != nil {
		return 0, fmt.Errorf("unexpected database size %q", b.String())
	}
	return n, nil
}

// exportsDir is the folder in the data folder with client exports (internal/clientexport). They are deleted after a few
// days, with the keys that open them, so they stay out of backups, which are kept longer.
const exportsDir = "exports"

// dirSize adds up the regular files under the data folder dir that go into a backup.
func dirSize(dir string) (int64, error) {
	var n int64
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // removed while counting (the server keeps working during a scheduled backup)
			}
			return err
		}
		if e.IsDir() && path == filepath.Join(dir, exportsDir) {
			return fs.SkipDir
		}
		if e.Type().IsRegular() {
			if info, err := e.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n, err
}

// backupName is the folder name of a new backup: the time, the version, and what it is for.
func backupName(at time.Time, o backupOpts) string {
	name := at.UTC().Format("20060102-150405") + "-" + safe(o.From)
	switch o.Kind {
	case release.BackupUpdate:
		name += "-to-" + safe(o.To)
	default:
		name += "-" + o.Kind
	}
	return name
}

// validName matches the folder names the updater makes (and those of earlier updaters).
var validName = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[A-Za-z0-9._-]{1,120}$`)

// backup writes a new backup folder and returns its name and size.
func (u *Updater) backup(ctx context.Context, logf logFn, o backupOpts) (string, int64, error) {
	root := u.backupRoot()
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", 0, err
	}
	if ref, err := os.Stat(u.deployDir); err == nil {
		chownLike(root, ref)
	}
	name := backupName(u.clock(), o)
	dir := filepath.Join(root, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", 0, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(dir)
		}
	}()
	info := backupInfo{Format: backupFormat, Kind: o.Kind, RunID: o.RunID, From: o.From, To: o.To, FromImage: o.Image, Note: o.Note}

	// The newest migration and the size, for the test restore. Not essential: a backup without them still works.
	if out, err := u.psqlValue(ctx, "select pg_database_size(current_database()), max(name) from schema_migrations"); err == nil {
		size, schema, _ := strings.Cut(out, "|")
		info.DBSize, _ = strconv.ParseInt(size, 10, 64)
		info.Schema = schema
	}

	logf("Dumping the database")
	dump, err := os.OpenFile(filepath.Join(dir, dumpFile), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, err
	}
	// pg_dump reads everything in one snapshot, so the dump is consistent while the server keeps writing.
	err = u.postgres(ctx, nil, dump, `pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"`)
	if err == nil {
		err = dump.Sync() // on disk before backup.json says the backup is whole
	}
	if cerr := dump.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, fmt.Errorf("database dump: %w", err)
	}
	// Prove the dump can be read back before relying on it.
	f, err := os.Open(filepath.Join(dir, dumpFile))
	if err != nil {
		return "", 0, err
	}
	err = u.postgres(ctx, f, io.Discard, `pg_restore -l > /dev/null`)
	f.Close()
	if err != nil {
		return "", 0, fmt.Errorf("the database dump cannot be read back: %w", err)
	}

	logf("Archiving the data folder")
	warnings, err := tarDir(u.dataDir, filepath.Join(dir, dataFile), o.Live)
	if err != nil {
		return "", 0, fmt.Errorf("data folder: %w", err)
	}
	for _, w := range warnings {
		logf("Data folder: %s", w)
	}
	if len(warnings) > 20 {
		warnings = append(warnings[:20], fmt.Sprintf("and %d more", len(warnings)-20))
	}
	info.Warnings = warnings
	if err := checkArchive(filepath.Join(dir, dataFile)); err != nil {
		return "", 0, fmt.Errorf("the data folder archive cannot be read back: %w", err)
	}

	info.CreatedAt = u.clock().UTC()
	var total int64
	for _, n := range []string{dumpFile, dataFile} {
		h, size, err := hashFile(filepath.Join(dir, n))
		if err != nil {
			return "", 0, err
		}
		info.Files = append(info.Files, fileHash{Name: n, Size: size, SHA256: h})
		total += size
	}
	verified := u.clock().UTC()
	info.VerifiedAt = &verified
	if err := writeInfo(dir, info); err != nil {
		return "", 0, err
	}
	if ref, err := os.Stat(u.deployDir); err == nil {
		for _, n := range []string{"", dumpFile, dataFile} {
			chownLike(filepath.Join(dir, n), ref)
		}
	}
	release.SyncDir(dir)
	release.SyncDir(root)
	ok = true
	return name, total, nil
}

// writeInfo replaces a backup's backup.json, owned like the deployment folder.
func writeInfo(dir string, info backupInfo) error {
	if err := release.WriteJSON(dir, backupMeta, info, 0o600); err != nil {
		return err
	}
	if ref, err := os.Stat(filepath.Dir(filepath.Dir(dir))); err == nil {
		chownLike(filepath.Join(dir, backupMeta), ref)
	}
	return nil
}

// readInfo reads a backup's backup.json, refusing anything that is not a backup this updater (or an earlier one)
// made.
func (u *Updater) readInfo(name string) (string, backupInfo, error) {
	var info backupInfo
	if !validName.MatchString(name) {
		return "", info, fmt.Errorf("%q is not a backup name", name)
	}
	dir := filepath.Join(u.backupRoot(), name)
	found, err := release.ReadJSON(dir, backupMeta, &info)
	switch {
	case err != nil:
		return "", info, fmt.Errorf("backup %s is unreadable: %w", name, err)
	case !found:
		return "", info, fmt.Errorf("there is no backup %s", name)
	case info.Format != backupFormat && info.Format != backupFormatV1:
		return "", info, fmt.Errorf("backup %s has an unknown format", name)
	}
	return dir, info, nil
}

// checkFiles compares a backup's files with the sizes and SHA-256 recorded when it was taken.
func checkFiles(dir, name string, info backupInfo) error {
	if len(info.Files) == 0 {
		return fmt.Errorf("backup %s lists no files", name)
	}
	for _, f := range info.Files {
		h, size, err := hashFile(filepath.Join(dir, f.Name))
		if err != nil {
			return err
		}
		if h != f.SHA256 || size != f.Size {
			return fmt.Errorf("backup file %s was changed or damaged", f.Name)
		}
	}
	return nil
}

// restore puts a backup back: the database (dropped and created again from the dump) and the data folder.
// The server must be stopped.
func (u *Updater) restore(ctx context.Context, st *release.Status, name string) error {
	dir, info, err := u.readInfo(name)
	if err != nil {
		return err
	}
	if err := checkFiles(dir, name, info); err != nil {
		return err
	}
	u.logf(st, "Restoring the database from %s", name)
	if err := u.postgres(ctx, nil, nil, `psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "drop database if exists \"$POSTGRES_DB\" with (force)"`); err != nil {
		return fmt.Errorf("drop database: %w", err)
	}
	dump, err := os.Open(filepath.Join(dir, dumpFile))
	if err != nil {
		return err
	}
	// --create makes the database exactly as dumped (from template0), so nothing of the failed version remains.
	err = u.postgres(ctx, dump, nil, `pg_restore -U "$POSTGRES_USER" -d postgres --create --exit-on-error`)
	dump.Close()
	if err != nil {
		return fmt.Errorf("restore database: %w", err)
	}
	u.logf(st, "Restoring the data folder")
	if err := clearDir(u.dataDir); err != nil {
		return err
	}
	if err := untar(filepath.Join(dir, dataFile), u.dataDir); err != nil {
		return fmt.Errorf("restore data folder: %w", err)
	}
	return nil
}

func (u *Updater) backupRoot() string { return filepath.Join(u.deployDir, "backups") }

// listBackups returns the backups, newest first.
func (u *Updater) listBackups() []release.Backup {
	entries, err := os.ReadDir(u.backupRoot())
	if err != nil {
		return []release.Backup{}
	}
	out := []release.Backup{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		_, info, err := u.readInfo(e.Name())
		if err != nil {
			continue
		}
		var size int64
		for _, f := range info.Files {
			size += f.Size
		}
		out = append(out, release.Backup{Name: e.Name(), Path: path.Join(u.hostDir, "backups", e.Name()), CreatedAt: info.CreatedAt,
			From: info.From, To: info.To, Size: size, Kind: info.kind(), Note: info.Note, Pinned: info.Pinned,
			VerifiedAt: info.VerifiedAt, Warnings: len(info.Warnings), Test: info.Test, Image: info.FromImage,
			RunID: info.RunID, Schema: info.Schema})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// keepSet decides which backups retention keeps: the newest one; every pinned and manual backup; the newest
// KeepUpdate update backups; and of the scheduled ones, the newest of each of the last KeepDaily days, KeepWeekly
// ISO weeks, and KeepMonthly months that have one (in the schedule's time zone). list is newest first.
func keepSet(list []release.Backup, cfg release.BackupConfig, protect ...string) map[string]bool {
	cfg = cfg.Normalize()
	loc, err := time.LoadLocation(cfg.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	keep := map[string]bool{}
	if len(list) > 0 {
		keep[list[0].Name] = true
	}
	for _, p := range protect {
		if p != "" {
			keep[p] = true
		}
	}
	updates, restores := 0, 0
	periods := []struct {
		n    int
		key  func(time.Time) string
		seen map[string]bool
	}{
		{cfg.KeepDaily, func(t time.Time) string { return t.Format("2006-01-02") }, map[string]bool{}},
		{cfg.KeepWeekly, func(t time.Time) string { y, w := t.ISOWeek(); return fmt.Sprintf("%d-%02d", y, w) }, map[string]bool{}},
		{cfg.KeepMonthly, func(t time.Time) string { return t.Format("2006-01") }, map[string]bool{}},
	}
	for _, b := range list {
		switch {
		case b.Pinned, b.Kind == release.BackupManual:
			keep[b.Name] = true
		case b.Kind == release.BackupScheduled:
			at := b.CreatedAt.In(loc)
			for i := range periods {
				p := &periods[i]
				k := p.key(at)
				if !p.seen[k] && len(p.seen) < p.n {
					p.seen[k] = true
					keep[b.Name] = true
				}
			}
		case b.Kind == release.BackupUpdate:
			if updates < cfg.KeepUpdate {
				keep[b.Name] = true
			}
			updates++
		case b.Kind == release.BackupRestore:
			// Taken before a restore replaced the server: as many as update backups, counted on their own.
			if restores < cfg.KeepUpdate {
				keep[b.Name] = true
			}
			restores++
		default:
			keep[b.Name] = true // a kind this updater does not know: a newer one made it
		}
	}
	return keep
}

// prune deletes the backups retention no longer keeps, and unfinished folders older than a day.
func (u *Updater) prune(logf logFn, cfg release.BackupConfig) {
	u.fsmu.Lock()
	defer u.fsmu.Unlock()
	list := u.listBackups()
	keep := keepSet(list, cfg, u.protectedBackups()...)
	for _, b := range list {
		if keep[b.Name] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(u.backupRoot(), b.Name)); err == nil {
			logf("Deleted old backup %s", b.Name)
		}
	}
	// A backup that never finished (the updater was killed while writing it) has no backup.json, so it is not
	// listed or counted above; remove it once it is a day old (a running backup is limited to a few hours).
	entries, _ := os.ReadDir(u.backupRoot())
	for _, e := range entries {
		dir := filepath.Join(u.backupRoot(), e.Name())
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, backupMeta)); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
			if err := os.RemoveAll(dir); err == nil {
				logf("Deleted unfinished backup %s", e.Name())
			}
		}
	}
}

// protectedBackups are the backups a run that is not finished needs: the backup it took (its rollback restores
// it) and, for a restore, the backup it restores.
func (u *Updater) protectedBackups() []string {
	st, found := u.lastRun()
	if !found || release.Terminal(st.State) {
		return nil
	}
	var out []string
	if st.BackupDir != "" {
		out = append(out, path.Base(st.BackupDir))
	}
	if st.Backup != "" {
		out = append(out, st.Backup)
	}
	return out
}

// setPinned keeps a backup past retention, or lets retention have it again.
func (u *Updater) setPinned(name string, pinned bool) error {
	u.fsmu.Lock()
	defer u.fsmu.Unlock()
	dir, info, err := u.readInfo(name)
	if err != nil {
		return err
	}
	if info.Pinned == pinned {
		return nil
	}
	info.Pinned = pinned
	if info.Format == backupFormatV1 {
		info.Format, info.Kind = backupFormat, release.BackupUpdate
	}
	return writeInfo(dir, info)
}

// deleteBackup deletes a backup on request. The newest backup, a pinned one, and the one an unfinished update needs
// are refused: a request comes from the server, and the server must not be able to leave the site without a backup.
func (u *Updater) deleteBackup(name string) error {
	u.fsmu.Lock()
	defer u.fsmu.Unlock()
	dir, info, err := u.readInfo(name)
	if err != nil {
		return err
	}
	list := u.listBackups()
	switch {
	case info.Pinned:
		return errors.New("this backup is pinned; unpin it first")
	case len(list) > 0 && list[0].Name == name:
		return errors.New("this is the newest backup; it is kept until there is a newer one")
	case slices.Contains(u.protectedBackups(), name):
		return errors.New("an update or restore that is not finished needs this backup")
	}
	return os.RemoveAll(dir)
}

func safe(v string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, v)
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// tarDir writes a gzipped tar of the contents of the data folder dir (regular files, folders, and symbolic links),
// without its client exports. Live (the server keeps working): a file that disappears is skipped, and one whose size
// changes while it is copied is copied as far as its size when it was opened (padded if it shrank); both are returned
// as warnings. Otherwise any change fails it.
func tarDir(dir, dst string, live bool) ([]string, error) {
	// Everything is read through an os.Root of the data folder: the server can still write there while the backup
	// runs, and a directory it swaps for a symlink must not lead the walk out of the folder (into the deployment
	// folder with its secrets, for example).
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	var warnings []string
	gone := func(rel string, err error) bool {
		if live && errors.Is(err, fs.ErrNotExist) {
			warnings = append(warnings, rel+" was removed while the backup ran; not in the backup")
			return true
		}
		return false
	}
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	err = fs.WalkDir(root.FS(), ".", func(rel string, e fs.DirEntry, err error) error {
		if err != nil {
			if gone(rel, err) {
				if e != nil && e.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			return err
		}
		if rel == "." {
			return nil
		}
		if rel == exportsDir && e.IsDir() {
			return fs.SkipDir
		}
		info, err := root.Lstat(rel)
		if err != nil {
			if gone(rel, err) {
				return nil
			}
			return err
		}
		link := ""
		if info.Mode()&fs.ModeSymlink != 0 {
			if link, err = root.Readlink(rel); err != nil {
				if gone(rel, err) {
					return nil
				}
				return err
			}
		} else if !info.Mode().IsRegular() && !info.IsDir() {
			return nil // sockets, devices: not backed up
		}
		if info.Mode().IsRegular() {
			f, err := root.Open(rel)
			if err != nil {
				if gone(rel, err) {
					return nil
				}
				return err
			}
			defer f.Close()
			// The file opened must be the one examined: not a symlink swapped in between, and not resized.
			st, err := f.Stat()
			if err != nil {
				return err
			}
			if !os.SameFile(info, st) {
				if !live || !st.Mode().IsRegular() {
					return fmt.Errorf("backup: %s changed while it was being copied", rel)
				}
				info = st // replaced since the walk saw it: take what was opened
			} else if live {
				info = st // the size when it was opened
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = rel
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			n, err := io.CopyN(tw, f, hdr.Size)
			if errors.Is(err, io.EOF) && live {
				// It shrank while it was copied: pad it, so the archive stays whole, and say so.
				warnings = append(warnings, rel+" changed while the backup copied it; its copy may be damaged")
				_, err = io.CopyN(tw, zeroReader{}, hdr.Size-n)
			}
			return err
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		hdr.Name = rel
		if info.IsDir() {
			hdr.Name += "/"
		}
		return tw.WriteHeader(hdr)
	})
	for _, c := range []io.Closer{tw, gz} {
		if cerr := c.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return warnings, err
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// checkArchive reads a tarDir archive to the end, so a backup is never recorded with a data archive that cannot be
// unpacked.
func checkArchive(src string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		_, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return err
		}
	}
}

// untar extracts a tarDir archive into dir, keeping owners and modes. Every write goes through an os.Root opened on
// dir, so neither a ".." entry nor a symlink in the archive (the data folder is the server's, and the server can
// put symlinks there) can make the updater, which runs as root, write anywhere else.
func untar(src, dir string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(hdr.Name))
		if name == "." {
			continue
		}
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("archive entry %q points outside the data folder", hdr.Name)
		}
		mode := fs.FileMode(hdr.Mode).Perm()
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, mode); err != nil {
				return entryError(hdr.Name, err)
			}
		case tar.TypeReg:
			if parent := filepath.Dir(name); parent != "." {
				if err := root.MkdirAll(parent, 0o750); err != nil {
					return entryError(hdr.Name, err)
				}
			}
			out, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return entryError(hdr.Name, err)
			}
			_, err = io.Copy(out, tr)
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := root.Symlink(hdr.Linkname, name); err != nil {
				return entryError(hdr.Name, err)
			}
		default:
			continue
		}
		_ = root.Lchown(name, hdr.Uid, hdr.Gid)
		if hdr.Typeflag != tar.TypeSymlink {
			_ = root.Chmod(name, mode)
		}
	}
}

func entryError(name string, err error) error {
	return fmt.Errorf("archive entry %q: %w", name, err)
}

// clearDir removes everything inside dir, but not dir itself (it is a volume mount point).
func clearDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- test restore

// testDBSuffix names the scratch database a test restore uses, beside the server's own.
const testDBSuffix = "_restore_test"

// testRestore restores a backup's database dump into a scratch database, checks it, and drops it again. The result
// is recorded in the backup's backup.json.
func (u *Updater) testRestore(ctx context.Context, logf logFn, name string) *release.TestResult {
	start := u.clock()
	res := &release.TestResult{At: start.UTC()}
	err := func() error {
		dir, info, err := u.readInfo(name)
		if err != nil {
			return err
		}
		logf("Checking the files of %s", name)
		if err := checkFiles(dir, name, info); err != nil {
			return err
		}
		// The scratch database lives in the Postgres volume, not where backups are kept.
		need := info.DBSize
		if need == 0 {
			for _, f := range info.Files {
				if f.Name == dumpFile {
					need = 4 * f.Size
				}
			}
		}
		need += 512 << 20
		var b strings.Builder
		if err := u.postgres(ctx, nil, &b, `df -Pk "${PGDATA:-/var/lib/postgresql/data}" | awk 'NR==2 {print $4}'`); err == nil {
			if kib, err := strconv.ParseInt(strings.TrimSpace(b.String()), 10, 64); err == nil {
				logf("%s free in the database volume, %s needed", size(kib<<10), size(need))
				if kib<<10 < need {
					return fmt.Errorf("not enough free space in the database volume for a test restore: %s free, %s needed", size(kib<<10), size(need))
				}
			}
		}
		logf("Restoring the database into a scratch database")
		if err := u.postgres(ctx, nil, nil, `psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "drop database if exists \"${POSTGRES_DB}`+testDBSuffix+`\" with (force)" -c "create database \"${POSTGRES_DB}`+testDBSuffix+`\" template template0"`); err != nil {
			return fmt.Errorf("create the scratch database: %w", err)
		}
		defer func() {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
			defer cancel()
			if err := u.postgres(dctx, nil, nil, `psql -U "$POSTGRES_USER" -d postgres -c "drop database if exists \"${POSTGRES_DB}`+testDBSuffix+`\" with (force)"`); err != nil {
				logf("The scratch database could not be dropped: %v", err)
			}
		}()
		dump, err := os.Open(filepath.Join(dir, dumpFile))
		if err != nil {
			return err
		}
		err = u.postgres(ctx, dump, nil, `pg_restore -U "$POSTGRES_USER" -d "${POSTGRES_DB}`+testDBSuffix+`" --no-owner --exit-on-error`)
		dump.Close()
		if err != nil {
			return fmt.Errorf("the dump did not restore: %w", err)
		}
		b.Reset()
		if err := u.postgres(ctx, nil, &b, `psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "${POSTGRES_DB}`+testDBSuffix+`" -tAc "select (select count(*) from information_schema.tables where table_schema = 'public'), (select max(name) from schema_migrations)"`); err != nil {
			return fmt.Errorf("the restored database cannot be read: %w", err)
		}
		tables, schema, _ := strings.Cut(strings.TrimSpace(b.String()), "|")
		res.Tables, _ = strconv.Atoi(tables)
		if res.Tables == 0 {
			return errors.New("the restored database has no tables")
		}
		if info.Schema != "" && schema != info.Schema {
			return fmt.Errorf("the restored database ends at migration %s, the backup was taken at %s", schema, info.Schema)
		}
		logf("Restored %d tables (schema %s)", res.Tables, nonEmpty(schema, "unknown"))
		return nil
	}()
	res.Seconds = int(u.clock().Sub(start).Seconds())
	res.OK = err == nil
	if err != nil {
		res.Error = err.Error()
	}
	u.fsmu.Lock()
	if dir, info, rerr := u.readInfo(name); rerr == nil {
		info.Test = res
		if info.Format == backupFormatV1 {
			info.Format, info.Kind = backupFormat, release.BackupUpdate
		}
		_ = writeInfo(dir, info)
	}
	u.fsmu.Unlock()
	return res
}
