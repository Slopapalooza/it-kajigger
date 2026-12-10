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
	"sort"
	"strings"
	"time"

	"kajigger/internal/release"
)

// A backup folder holds db.dump (pg_dump custom format), data.tar.gz (the server's data volume), and
// backup.json. The folder is created 0700 and owned like the deployment folder.
const (
	dumpFile     = "db.dump"
	dataFile     = "data.tar.gz"
	backupMeta   = "backup.json"
	backupFormat = "it-kajigger-update-backup/1"
)

type backupInfo struct {
	Format    string    `json:"format"`
	RunID     string    `json:"run_id"`
	CreatedAt time.Time `json:"created_at"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	// FromImage is the image that ran when the backup was taken: what a restore goes back to.
	FromImage string     `json:"from_image"`
	Files     []fileHash `json:"files"`
}

type fileHash struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// postgres runs a shell command in the database container, with the database and user from its environment
// (POSTGRES_DB, POSTGRES_USER), so the updater needs no database credentials of its own.
func (u *Updater) postgres(ctx context.Context, stdin io.Reader, stdout io.Writer, script string) error {
	return u.d.compose(ctx, stdin, stdout, "exec", "-T", dbService, "sh", "-c", script)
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

// dirSize adds up the regular files under dir.
func dirSize(dir string) (int64, error) {
	var n int64
	err := filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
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

// backup writes a new backup folder and returns its name.
func (u *Updater) backup(ctx context.Context, st *release.Status, fromImage string) (string, int64, error) {
	root := u.backupRoot()
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", 0, err
	}
	if ref, err := os.Stat(u.deployDir); err == nil {
		chownLike(root, ref)
	}
	name := time.Now().UTC().Format("20060102-150405") + "-" + safe(st.From) + "-to-" + safe(st.To)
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

	u.logf(st, "Dumping the database")
	dump, err := os.OpenFile(filepath.Join(dir, dumpFile), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, err
	}
	err = u.postgres(ctx, nil, dump, `pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"`)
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

	u.logf(st, "Archiving the data folder")
	if err := tarDir(u.dataDir, filepath.Join(dir, dataFile)); err != nil {
		return "", 0, fmt.Errorf("data folder: %w", err)
	}

	info := backupInfo{Format: backupFormat, RunID: st.RunID, CreatedAt: time.Now().UTC(), From: st.From, To: st.To, FromImage: fromImage}
	var total int64
	for _, n := range []string{dumpFile, dataFile} {
		h, size, err := hashFile(filepath.Join(dir, n))
		if err != nil {
			return "", 0, err
		}
		info.Files = append(info.Files, fileHash{Name: n, Size: size, SHA256: h})
		total += size
	}
	if err := release.WriteJSON(dir, backupMeta, info, 0o600); err != nil {
		return "", 0, err
	}
	if ref, err := os.Stat(u.deployDir); err == nil {
		for _, n := range []string{"", dumpFile, dataFile, backupMeta} {
			chownLike(filepath.Join(dir, n), ref)
		}
	}
	ok = true
	return name, total, nil
}

// restore puts a backup back: the database (dropped and created again from the dump) and the data folder.
// The server must be stopped.
func (u *Updater) restore(ctx context.Context, st *release.Status, name string) error {
	dir := filepath.Join(u.backupRoot(), name)
	var info backupInfo
	if found, err := release.ReadJSON(dir, backupMeta, &info); err != nil || !found {
		return fmt.Errorf("backup %s is incomplete (no %s)", name, backupMeta)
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

// listBackups returns the update backups, newest first.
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
		var info backupInfo
		dir := filepath.Join(u.backupRoot(), e.Name())
		if found, err := release.ReadJSON(dir, backupMeta, &info); err != nil || !found || info.Format != backupFormat {
			continue
		}
		var size int64
		for _, f := range info.Files {
			size += f.Size
		}
		out = append(out, release.Backup{Name: e.Name(), Path: path.Join(u.hostDir, "backups", e.Name()), CreatedAt: info.CreatedAt,
			From: info.From, To: info.To, Size: size})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// prune deletes update backups beyond the newest keep.
func (u *Updater) prune(st *release.Status, keep int) {
	if keep < 1 {
		keep = 5
	}
	list := u.listBackups()
	for i, b := range list {
		if i < keep {
			continue
		}
		if err := os.RemoveAll(filepath.Join(u.backupRoot(), b.Name)); err == nil {
			u.logf(st, "Deleted old backup %s", b.Name)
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
				u.logf(st, "Deleted unfinished backup %s", e.Name())
			}
		}
	}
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

// tarDir writes a gzipped tar of the contents of dir (regular files, folders, and symbolic links).
func tarDir(dir, dst string) error {
	// Everything is read through an os.Root of the data folder: the server can still write there while the backup
	// runs, and a directory it swaps for a symlink must not lead the walk out of the folder (into the deployment
	// folder with its secrets, for example).
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	err = fs.WalkDir(root.FS(), ".", func(rel string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		link := ""
		if info.Mode()&fs.ModeSymlink != 0 {
			if link, err = root.Readlink(rel); err != nil {
				return err
			}
		} else if !info.Mode().IsRegular() && !info.IsDir() {
			return nil // sockets, devices: not backed up
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		hdr.Name = rel
		if info.IsDir() {
			hdr.Name += "/"
		}
		if info.Mode().IsRegular() {
			f, err := root.Open(rel)
			if err != nil {
				return err
			}
			defer f.Close()
			// The file opened must be the one examined: not a symlink swapped in between, and not resized.
			st, err := f.Stat()
			if err != nil {
				return err
			}
			if !os.SameFile(info, st) {
				return fmt.Errorf("backup: %s changed while it was being copied", rel)
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			_, err = io.CopyN(tw, f, hdr.Size)
			return err
		}
		return tw.WriteHeader(hdr)
	})
	for _, c := range []io.Closer{tw, gz, out} {
		if cerr := c.Close(); err == nil {
			err = cerr
		}
	}
	return err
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
