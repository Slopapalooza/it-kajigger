package backuparchive

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// MetaFile is the backup folder's description, packed first. It lists the other files with their SHA-256.
const MetaFile = "backup.json"

// NameRe matches backup folder names (the updater's, and so the server's).
var NameRe = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[A-Za-z0-9._-]{1,120}$`)

var fileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

const maxFiles = 16

// meta is the part of backup.json an archive checks.
type meta struct {
	Files []struct {
		Name   string `json:"name"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

// PackedSize is about how big the archive of a backup folder whose files (backup.json included) have these sizes
// will be: never less.
func PackedSize(sizes ...int64) int64 {
	plain := int64(2 * 512) // the end of the tar
	for _, s := range sizes {
		plain += 3*512 + (s+511)/512*512 // a header, room for a long-format header, the padded contents
	}
	return Size(plain, 4096)
}

// Pack writes the backup folder dir as an archive: backup.json first, then the files it lists. h names the backup;
// the rest of the header is filled in.
func Pack(w io.Writer, master []byte, dir string, h Header) error {
	raw, err := os.ReadFile(filepath.Join(dir, MetaFile))
	if err != nil {
		return err
	}
	var m meta
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%s: %w", MetaFile, err)
	}
	if len(m.Files) == 0 || len(m.Files) >= maxFiles {
		return fmt.Errorf("%s lists %d files", MetaFile, len(m.Files))
	}
	aw, err := NewWriter(w, master, h)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(aw)
	add := func(name string, size int64, r io.Reader) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, ModTime: h.CreatedAt, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		n, err := io.Copy(tw, r)
		if err == nil && n != size {
			err = fmt.Errorf("%s changed while it was archived", name)
		}
		return err
	}
	if err := add(MetaFile, int64(len(raw)), bytes.NewReader(raw)); err != nil {
		return err
	}
	for _, f := range m.Files {
		if !fileRe.MatchString(f.Name) || f.Name == MetaFile {
			return fmt.Errorf("%s lists a file named %q", MetaFile, f.Name)
		}
		if err := func() error {
			file, err := os.Open(filepath.Join(dir, f.Name))
			if err != nil {
				return err
			}
			defer file.Close()
			return add(f.Name, f.Size, io.LimitReader(file, f.Size+1))
		}(); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return aw.Close()
}

// Unpack reads an archive into a new folder named after the backup inside parent, checks every file against the
// SHA-256 that backup.json lists, and returns the header. The folder is made 0700 and its files 0600; own, when
// not nil, is called on each of them (the updater gives them the deployment folder's owner). Nothing is left behind
// when it fails.
func Unpack(r io.Reader, master []byte, parent string, own func(path string)) (Header, error) {
	ar, h, err := NewReader(r, master)
	if err != nil {
		return h, err
	}
	if !NameRe.MatchString(h.Name) {
		return h, fmt.Errorf("the archive names its backup %q, which is not a backup name", h.Name)
	}
	dest := filepath.Join(parent, h.Name)
	if _, err := os.Lstat(dest); err == nil {
		return h, fmt.Errorf("there already is a backup named %s", h.Name)
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	tmp := filepath.Join(parent, ".unpacking-"+hex.EncodeToString(b[:]))
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return h, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	root, err := os.OpenRoot(tmp)
	if err != nil {
		return h, err
	}
	defer root.Close()
	sums := map[string]string{}
	sizes := map[string]int64{}
	tr := tar.NewReader(ar)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return h, damaged(err)
		}
		if hdr.Typeflag != tar.TypeReg || !fileRe.MatchString(hdr.Name) || sums[hdr.Name] != "" || len(sums) >= maxFiles {
			return h, fmt.Errorf("the archive holds an unexpected entry %q", hdr.Name)
		}
		f, err := root.OpenFile(hdr.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return h, err
		}
		sum := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, sum), tr)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return h, damaged(err)
		}
		sums[hdr.Name], sizes[hdr.Name] = hex.EncodeToString(sum.Sum(nil)), n
	}
	// The tar ends before the archive does: read on to the last chunk, which proves nothing was cut off.
	if _, err := io.Copy(io.Discard, ar); err != nil {
		return h, damaged(err)
	}
	raw, err := os.ReadFile(filepath.Join(tmp, MetaFile))
	if err != nil {
		return h, fmt.Errorf("the archive holds no %s", MetaFile)
	}
	var m meta
	if err := json.Unmarshal(raw, &m); err != nil || len(m.Files) == 0 {
		return h, fmt.Errorf("the archive's %s is unreadable", MetaFile)
	}
	for _, f := range m.Files {
		if sums[f.Name] == "" {
			return h, fmt.Errorf("the archive lacks %s", f.Name)
		}
		if sums[f.Name] != f.SHA256 || sizes[f.Name] != f.Size {
			return h, fmt.Errorf("%s in the archive does not match its SHA-256 in %s", f.Name, MetaFile)
		}
	}
	root.Close() // before the rename: an open folder cannot be renamed on Windows
	if own != nil {
		for name := range sums {
			own(filepath.Join(tmp, name))
		}
		own(tmp)
	}
	if err := os.Rename(tmp, dest); err != nil {
		return h, err
	}
	ok = true
	return h, nil
}

func damaged(err error) error {
	if errors.Is(err, ErrDamaged) || errors.Is(err, ErrWrongKey) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrDamaged, err)
}
