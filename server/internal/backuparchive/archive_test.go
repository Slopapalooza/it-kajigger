package backuparchive

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func seal(t *testing.T, master, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := NewWriter(&out, master, Header{Name: "20261217-020000-0.1.20-scheduled"})
	if err != nil {
		t.Fatal(err)
	}
	// Uneven writes, so chunks fill across calls.
	for rest := plain; len(rest) > 0; {
		n := min(len(rest), 300_000)
		if _, err := w.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func open(master, archive []byte) ([]byte, error) {
	r, _, err := NewReader(bytes.NewReader(archive), master)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestArchiveRoundTripsEverySize(t *testing.T) {
	for _, n := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3 * ChunkSize, 3*ChunkSize + 12345} {
		plain := make([]byte, n)
		_, _ = rand.Read(plain)
		archive := seal(t, key(1), plain)
		if got := int64(len(archive)); got > Size(int64(n), 4096) || got < Size(int64(n), 0) {
			t.Errorf("%d bytes: archive of %d bytes, Size says %d (+ header)", n, got, Size(int64(n), 0))
		}
		got, err := open(key(1), archive)
		if err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%d bytes: read back %d bytes, err %v", n, len(got), err)
		}
	}
}

func TestArchiveRefusesTheWrongKeyAndDamage(t *testing.T) {
	plain := make([]byte, 2*ChunkSize+100)
	_, _ = rand.Read(plain)
	archive := seal(t, key(1), plain)
	if _, err := open(key(2), archive); !errors.Is(err, ErrWrongKey) {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := open(key(1), []byte("PK\x03\x04 not an archive at all")); !errors.Is(err, ErrNotArchive) {
		t.Errorf("not an archive: %v", err)
	}
	_, raw, _ := ReadHeader(bytes.NewReader(archive))
	cases := map[string][]byte{
		// The last chunk dropped: every earlier chunk is intact, so only the missing last-chunk flag shows it.
		"cut at a chunk": archive[:len(raw)+2*(4+ChunkSize+tagSize)],
		"cut mid-chunk":  archive[:len(archive)-10],
		"extra bytes":    append(append([]byte{}, archive...), 0),
	}
	flipped := append([]byte{}, archive...)
	flipped[len(raw)+4+100] ^= 1
	cases["a changed byte"] = flipped
	header := append([]byte{}, archive...)
	i := bytes.Index(header, []byte(`"20261217`))
	header[i+2] = '1' // the backup's name in the header
	cases["a changed header"] = header
	for name, a := range cases {
		if _, err := open(key(1), a); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCredentialsSealTheSameWayEachTime(t *testing.T) {
	a, err := SealCredentials(key(1), []byte(`{"secret_key":"s"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := SealCredentials(key(1), []byte(`{"secret_key":"s"}`))
	c, _ := SealCredentials(key(1), []byte(`{"secret_key":"t"}`))
	if a != b || a == c {
		t.Errorf("sealing is not deterministic per plaintext: %v %v", a == b, a == c)
	}
	if plain, err := OpenCredentials(key(1), a); err != nil || string(plain) != `{"secret_key":"s"}` {
		t.Errorf("open: %q %v", plain, err)
	}
	if _, err := OpenCredentials(key(2), a); err == nil {
		t.Error("opened with another master key")
	}
}

// backupFolder writes a backup folder like the updater's.
func backupFolder(t *testing.T, dir string) string {
	t.Helper()
	name := "20261217-020000-0.1.20-scheduled"
	folder := filepath.Join(dir, name)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	type file struct {
		Name   string `json:"name"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	}
	var files []file
	for _, f := range []struct {
		name string
		size int
	}{{"db.dump", ChunkSize + 7}, {"data.tar.gz", 5000}} {
		b := make([]byte, f.size)
		_, _ = rand.Read(b)
		if err := os.WriteFile(filepath.Join(folder, f.name), b, 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		files = append(files, file{f.name, int64(f.size), hex.EncodeToString(sum[:])})
	}
	raw, _ := json.Marshal(map[string]any{"format": "it-kajigger-backup/2", "kind": "scheduled", "files": files})
	if err := os.WriteFile(filepath.Join(folder, MetaFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestPackAndUnpackABackupFolder(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	name := backupFolder(t, src)
	var out bytes.Buffer
	at := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	if err := Pack(&out, key(1), filepath.Join(src, name), Header{Name: name, CreatedAt: at, Version: "0.1.20", Kind: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if est := PackedSize(ChunkSize+7, 5000, 500); int64(out.Len()) > est {
		t.Errorf("PackedSize %d is less than the archive's %d bytes", est, out.Len())
	}
	h, _, err := ReadHeader(bytes.NewReader(out.Bytes()))
	if err != nil || h.Name != name || h.Version != "0.1.20" || !h.CreatedAt.Equal(at) {
		t.Fatalf("header %+v %v", h, err)
	}
	var owned []string
	if _, err := Unpack(bytes.NewReader(out.Bytes()), key(1), dst, func(p string) { owned = append(owned, filepath.Base(p)) }); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"db.dump", "data.tar.gz", MetaFile} {
		a, _ := os.ReadFile(filepath.Join(src, name, f))
		b, err := os.ReadFile(filepath.Join(dst, name, f))
		if err != nil || !bytes.Equal(a, b) {
			t.Errorf("%s did not come back the same: %v", f, err)
		}
	}
	if len(owned) != 4 {
		t.Errorf("owner set on %v", owned)
	}
	// The same backup again is refused, and a damaged archive leaves nothing behind.
	if _, err := Unpack(bytes.NewReader(out.Bytes()), key(1), dst, nil); err == nil {
		t.Error("unpacked over an existing backup")
	}
	other := t.TempDir()
	bad := append([]byte{}, out.Bytes()...)
	bad = bad[:len(bad)-100]
	if _, err := Unpack(bytes.NewReader(bad), key(1), other, nil); !errors.Is(err, ErrDamaged) {
		t.Errorf("cut archive: %v", err)
	}
	if left, _ := os.ReadDir(other); len(left) != 0 {
		t.Errorf("a failed unpack left %v", left)
	}
}

func TestUnpackChecksFilesAgainstBackupJSON(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	name := backupFolder(t, src)
	// The dump changes after backup.json recorded it: packing records what is there, unpacking catches it.
	if err := os.WriteFile(filepath.Join(src, name, "db.dump"), make([]byte, ChunkSize+7), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Pack(&out, key(1), filepath.Join(src, name), Header{Name: name}); err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(bytes.NewReader(out.Bytes()), key(1), dst, nil); err == nil {
		t.Error("unpacked a file that does not match backup.json")
	}
}
