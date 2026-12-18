package update

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/backuparchive"
	"kajigger/internal/config"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

// testArchive is a small archive made with master, of a backup taken with version v.
func testArchive(t *testing.T, master []byte, v string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := backuparchive.NewWriter(&buf, master, backuparchive.Header{Name: "20261217-020000-scheduled", Version: v,
		CreatedAt: time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC), Kind: "scheduled"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(bytes.Repeat([]byte("backup "), 300)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func httpStatus(err error) int {
	var he *httpx.Error
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}

func TestUploadArrivesInPieces(t *testing.T) {
	s := uploadStore{dir: filepath.Join(t.TempDir(), "uploads")}
	archive := testArchive(t, bytes.Repeat([]byte{4}, 32), "1.2.0")
	meta, err := s.start(`C:\Users\someone\Downloads\backup.itkj-backup`, int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	if meta.Name != "backup.itkj-backup" || !uploadIDRe.MatchString(meta.ID) {
		t.Fatalf("meta: %+v", meta)
	}
	half := int64(len(archive) / 2)
	got, err := s.put(meta.ID, 0, bytes.NewReader(archive[:half]))
	if err != nil || got.Received != half || got.Done {
		t.Fatalf("first piece: %+v, %v", got, err)
	}
	// The same piece again (its answer was lost) is not written twice.
	got, err = s.put(meta.ID, 0, bytes.NewReader(archive[:half]))
	if err != nil || got.Received != half {
		t.Fatalf("repeated piece: %+v, %v", got, err)
	}
	// More than the upload said is refused, and nothing of it is kept.
	_, err = s.put(meta.ID, half, bytes.NewReader(append(archive[half:], 'x')))
	if httpStatus(err) != http.StatusBadRequest {
		t.Fatalf("oversized piece: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(s.dir, meta.ID+".partial")); fi.Size() != half {
		t.Fatalf("partial file is %d bytes after a refused piece", fi.Size())
	}
	got, err = s.put(meta.ID, half, bytes.NewReader(archive[half:]))
	if err != nil || !got.Done || got.Header.Name != "20261217-020000-scheduled" || got.Header.Version != "1.2.0" {
		t.Fatalf("last piece: %+v, %v", got, err)
	}
	if h, err := s.header(meta.ID); err != nil || h.Name != got.Header.Name {
		t.Fatalf("header: %+v, %v", h, err)
	}
	fi, err := os.Stat(s.archive(meta.ID))
	if err != nil || fi.Size() != int64(len(archive)) {
		t.Fatalf("archive file: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("archive file mode %v", fi.Mode().Perm())
	}

	// A new upload replaces it.
	next, err := s.start("other.itkj-backup", 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.put(meta.ID, 0, bytes.NewReader(nil)); err != errUploadGone {
		t.Errorf("the replaced upload still takes pieces: %v", err)
	}
	if _, err := s.header(meta.ID); err != errUploadGone {
		t.Errorf("the replaced upload can still be restored: %v", err)
	}
	if !s.any() {
		t.Fatal("the new upload left no files")
	}
	s.remove(next.ID)
	if s.any() {
		t.Error("remove left files behind")
	}
}

func TestUploadRefusals(t *testing.T) {
	s := uploadStore{dir: filepath.Join(t.TempDir(), "uploads")}
	meta, err := s.start("notes.txt", 100)
	if err != nil {
		t.Fatal(err)
	}
	// A whole file that is not an archive is refused and deleted.
	_, err = s.put(meta.ID, 0, bytes.NewReader(bytes.Repeat([]byte("a"), 100)))
	if httpStatus(err) != http.StatusBadRequest || !strings.Contains(err.Error(), "notes.txt is not an IT-Kajigger backup archive.") {
		t.Fatalf("not an archive: %v", err)
	}
	if s.any() {
		t.Error("a file that is not an archive was kept")
	}
	for _, id := range []string{"../../etc/passwd", "ABAB", strings.Repeat("a", 31), ""} {
		if _, err := s.put(id, 0, bytes.NewReader(nil)); err != errUploadGone {
			t.Errorf("put %q: %v", id, err)
		}
		if _, err := s.header(id); err != errUploadGone {
			t.Errorf("header %q: %v", id, err)
		}
	}
}

func TestUploadsExpire(t *testing.T) {
	s := uploadStore{dir: filepath.Join(t.TempDir(), "uploads")}
	meta, err := s.start("a.itkj-backup", 100)
	if err != nil {
		t.Fatal(err)
	}
	s.expire(false, time.Hour)
	if _, err := s.meta(meta.ID); err != nil {
		t.Fatal("a fresh upload expired")
	}
	old := time.Now().Add(-2 * time.Hour)
	for _, ext := range []string{".json", ".partial"} {
		if err := os.Chtimes(filepath.Join(s.dir, meta.ID+ext), old, old); err != nil {
			t.Fatal(err)
		}
	}
	s.expire(false, time.Hour)
	if s.any() {
		t.Error("an old upload was kept")
	}
	meta, _ = s.start("b.itkj-backup", 100)
	s.expire(true, time.Hour)
	if s.any() {
		t.Error("uploads were kept on a server that is set up")
	}
}

func TestPiecesOverTheLimitAreRefused(t *testing.T) {
	s := uploadStore{dir: filepath.Join(t.TempDir(), "uploads")}
	meta, err := s.start("a.itkj-backup", 1000)
	if err != nil {
		t.Fatal(err)
	}
	body := http.MaxBytesReader(httptest.NewRecorder(), readCloser{bytes.NewReader(bytes.Repeat([]byte("a"), 50))}, 10)
	_, err = s.put(meta.ID, 0, body)
	if httpStatus(err) != http.StatusBadRequest || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("piece over the limit: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(s.dir, meta.ID+".partial")); fi.Size() != 0 {
		t.Errorf("%d bytes of a refused piece kept", fi.Size())
	}
}

type readCloser struct{ *bytes.Reader }

func (readCloser) Close() error { return nil }

func TestParseMasterKey(t *testing.T) {
	want := strings.Repeat("0a", 32)
	for _, in := range []string{want, "  " + strings.ToUpper(want) + "\n", "KAJIGGER_MASTER_KEY=" + want, `KAJIGGER_MASTER_KEY="` + want + `"`} {
		k, err := parseMasterKey(in)
		if err != nil || len(k) != 32 || k[0] != 0x0a {
			t.Errorf("%q: %x, %v", in, k, err)
		}
	}
	for _, in := range []string{"", want[:62], want + "00", strings.Repeat("zz", 32), "password123"} {
		if _, err := parseMasterKey(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestArchiveViewSaysWhetherThisServerOpensIt(t *testing.T) {
	own := bytes.Repeat([]byte{4}, 32)
	m := &module{a: &app.App{Cfg: &config.Config{MasterKey: own}}}
	read := func(raw []byte) backuparchive.Header {
		h, _, err := backuparchive.ReadHeader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	v := m.archiveView(read(testArchive(t, own, "0.0.1")))
	if v["opens"] != true || v["newer"] != false || v["version"] != "0.0.1" { // "dev" in tests: nothing is newer
		t.Errorf("own archive: %v", v)
	}
	v = m.archiveView(read(testArchive(t, bytes.Repeat([]byte{5}, 32), "99.0.0")))
	if v["opens"] != false || v["newer"] != version.IsRelease(version.Version) {
		t.Errorf("other server's archive: %v", v)
	}
}

func TestFirstRunSummary(t *testing.T) {
	at := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
	got := firstRunSummary(&release.Status{Backup: "20261209-020000-scheduled", BackupTakenAt: &at, BackupVersion: "0.1.19",
		To: "0.1.21", RequestedFrom: "192.0.2.10", Source: release.SourceFirstRun})
	want := "Restored the server backup 20261209-020000-scheduled (taken 2026-12-09 02:00 UTC, version 0.1.19) on a new server, from its first-run page used from 192.0.2.10; the server runs 0.1.21"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// A size near the largest int64 must not wrap the free-space check around.
func TestUploadSizeIsBounded(t *testing.T) {
	m := &module{a: &app.App{Cfg: &config.Config{UpdateDir: t.TempDir()}}}
	for _, size := range []int64{1<<63 - 1, maxUploadSize + 1} {
		body := strings.NewReader(`{"name":"big.itkj-backup","size":` + strconv.FormatInt(size, 10) + `}`)
		r := httptest.NewRequest(http.MethodPost, "/setup/restore/uploads", body)
		err := m.startUpload(httptest.NewRecorder(), r)
		if httpStatus(err) != http.StatusBadRequest {
			t.Errorf("size %d: %v", size, err)
		}
	}
}

// Each piece checks the free space again, and the upload stops short of the margin.
func TestUploadStopsWhenSpaceRunsOut(t *testing.T) {
	defer func(f func(string) (int64, error)) { diskFree = f }(diskFree)
	free := int64(100 << 30)
	diskFree = func(string) (int64, error) { return free, nil }
	s := uploadStore{dir: filepath.Join(t.TempDir(), "uploads")}
	archive := testArchive(t, bytes.Repeat([]byte{4}, 32), "1.2.0")
	meta, err := s.start("backup.itkj-backup", int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	half := int64(len(archive) / 2)
	if _, err := s.put(meta.ID, 0, bytes.NewReader(archive[:half])); err != nil {
		t.Fatal(err)
	}
	free = spaceMargin // something else filled the disk meanwhile
	if _, err := s.put(meta.ID, half, bytes.NewReader(archive[half:])); httpStatus(err) != http.StatusConflict {
		t.Fatalf("a piece with no room for it: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(s.dir, meta.ID+".partial")); fi.Size() != half {
		t.Fatalf("partial file is %d bytes after a refused piece", fi.Size())
	}
	free = 100 << 30
	if got, err := s.put(meta.ID, half, bytes.NewReader(archive[half:])); err != nil || !got.Done {
		t.Fatalf("after space was freed: %+v, %v", got, err)
	}
}
