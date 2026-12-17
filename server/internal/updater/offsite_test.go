package updater

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/backuparchive"
	"kajigger/internal/offsite"
	"kajigger/internal/release"
)

// memTarget is an off-host target in memory.
type memTarget struct {
	mu      sync.Mutex
	files   map[string][]byte
	putErr  error
	listErr error
	opened  int
	secret  offsite.Secret
}

func (m *memTarget) Put(_ context.Context, name string, _ int64, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.putErr != nil {
		return m.putErr
	}
	m.files[name] = b
	return nil
}

func (m *memTarget) List(context.Context) ([]offsite.Archive, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listErr != nil {
		return nil, m.listErr
	}
	var out []offsite.Archive
	for n, b := range m.files {
		if strings.HasSuffix(n, backuparchive.Ext) {
			out = append(out, offsite.Archive{Name: n, Size: int64(len(b)), Modified: time.Now()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *memTarget) Get(_ context.Context, name string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return io.NopCloser(bytes.NewReader(m.files[name])), nil
}

func (m *memTarget) Delete(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, name)
	return nil
}

func (m *memTarget) Close() error { return nil }

func (m *memTarget) names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for n := range m.files {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

var testMaster = bytes.Repeat([]byte{7}, 32)

// withOffsite gives the deployment a master key and the updater an off-host target in memory.
func withOffsite(t *testing.T, u *Updater) *memTarget {
	t.Helper()
	env, err := os.ReadFile(filepath.Join(u.deployDir, ".env"))
	must(t, err)
	env = append(env, []byte("KAJIGGER_MASTER_KEY=0707070707070707070707070707070707070707070707070707070707070707\n")...)
	must(t, os.WriteFile(filepath.Join(u.deployDir, ".env"), env, 0o600))
	m := &memTarget{files: map[string][]byte{}}
	// The schedule starts now: no earlier scheduled time is made up for on the first tick.
	u.bmu.Lock()
	u.bs.Since = u.clock().UTC()
	u.bmu.Unlock()
	u.openTarget = func(_ context.Context, cfg release.Offsite, sec offsite.Secret) (offsite.Target, error) {
		m.mu.Lock()
		m.opened++
		m.secret = sec
		m.mu.Unlock()
		return m, nil
	}
	sealed, err := offsite.Secret{AccessKey: "AK", SecretKey: "very-secret"}.Seal(testMaster)
	must(t, err)
	cfg := u.backupConfig()
	cfg.Offsite = release.Offsite{Kind: release.OffsiteS3, Endpoint: "https://storage.example.com", Bucket: "itkj", Folder: "one",
		KeepDaily: 2, KeepWeekly: 1, KeepMonthly: 1, Credentials: sealed}
	must(t, release.WriteJSON(u.updateDir, release.BackupConfigFile, cfg, 0o644))
	return m
}

func waitCheck(t *testing.T, u *Updater) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for u.checking.Load() || u.offsiteCheck.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the off-host listing did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestScheduledBackupIsCopiedOffHostAndPruned(t *testing.T) {
	u, _, clk := setupSchedule(t, time.Date(2026, 12, 17, 1, 59, 0, 0, time.UTC))
	m := withOffsite(t, u)
	for _, day := range []string{"10", "11", "12", "13", "14", "15", "16"} {
		m.files["202612"+day+"-020000-1.2.9-scheduled"+backuparchive.Ext] = []byte("older")
	}
	m.files["notes.txt"] = []byte("not ours")
	tick(t, u) // takes the settings; 01:59, nothing due
	waitCheck(t, u)
	if st := backupStatus(t, u); st.Offsite == nil || st.Offsite.CheckedAt == nil || len(st.Offsite.Archives) != 7 || st.Offsite.Target != "itkj/one at storage.example.com" {
		t.Fatalf("after the settings changed, the target was not listed: %+v", st.Offsite)
	}
	if m.secret.SecretKey != "very-secret" {
		t.Errorf("the credentials did not reach the target: %+v", m.secret)
	}

	clk.Set(time.Date(2026, 12, 17, 2, 0, 30, 0, time.UTC))
	tick(t, u)
	list := u.listBackups()
	if len(list) != 1 {
		t.Fatalf("backups: %+v", list)
	}
	name := list[0].Name
	st := backupStatus(t, u)
	if st.Jobs[0].Action != release.ActionCopy || st.Jobs[0].State != release.JobDone || st.Jobs[0].Name != name {
		t.Fatalf("the newest job is not the copy: %+v", st.Jobs[0])
	}
	lc := st.Offsite.LastCopy
	if lc == nil || !lc.OK || !lc.Scheduled || lc.Name != name || st.Offsite.LastSuccess == nil {
		t.Fatalf("last copy %+v", lc)
	}
	// Two days kept (today's copy and yesterday's), and what is not an archive is never touched.
	want := []string{"20261216-020000-1.2.9-scheduled" + backuparchive.Ext, name + backuparchive.Ext, "notes.txt"}
	if got := m.names(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("left on the target: %v", got)
	}
	if len(st.Offsite.Archives) != 2 || st.Offsite.Archives[0].Backup != name {
		t.Errorf("reported archives: %+v", st.Offsite.Archives)
	}
	// The copy unpacks into the backup it was made from.
	dst := t.TempDir()
	if _, err := backuparchive.Unpack(bytes.NewReader(m.files[name+backuparchive.Ext]), testMaster, dst, nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{dumpFile, dataFile, backupMeta} {
		a, _ := os.ReadFile(filepath.Join(u.backupRoot(), name, f))
		b, _ := os.ReadFile(filepath.Join(dst, name, f))
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs in the copy", f)
		}
	}
	// The sealed credentials stay out of the report.
	raw, _ := os.ReadFile(filepath.Join(u.updateDir, release.BackupStatusFile))
	if bytes.Contains(raw, []byte(u.backupConfig().Offsite.Credentials)) {
		t.Error("the backup status holds the credentials")
	}
}

func TestFailedCopyIsReportedAndTheBackupStands(t *testing.T) {
	u, _, clk := setupSchedule(t, time.Date(2026, 12, 17, 1, 59, 0, 0, time.UTC))
	m := withOffsite(t, u)
	tick(t, u)
	waitCheck(t, u)
	m.putErr = errors.New("the bucket is full")
	clk.Set(time.Date(2026, 12, 17, 2, 0, 30, 0, time.UTC))
	tick(t, u)
	st := backupStatus(t, u)
	if st.LastSchedule == nil || !st.LastSchedule.OK {
		t.Fatalf("the scheduled backup itself failed: %+v", st.LastSchedule)
	}
	lc := st.Offsite.LastCopy
	if lc == nil || lc.OK || !strings.Contains(lc.Error, "the bucket is full") || st.Offsite.LastSuccess != nil {
		t.Fatalf("last copy %+v", lc)
	}
	if st.Jobs[0].Action != release.ActionCopy || st.Jobs[0].State != release.JobFailed {
		t.Errorf("copy job %+v", st.Jobs[0])
	}

	// Asked for again once the target works.
	m.putErr = nil
	backupRequest(t, u, "copy-again", release.ActionCopy, st.Jobs[0].Name, "")
	tick(t, u)
	if st := backupStatus(t, u); st.Offsite.LastCopy == nil || !st.Offsite.LastCopy.OK || st.Offsite.LastCopy.Scheduled {
		t.Errorf("copy on request: %+v", st.Offsite.LastCopy)
	}
}

func TestTargetChangesAreListedAndUnreachableTargetsReported(t *testing.T) {
	u, _, _ := setupSchedule(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	m := withOffsite(t, u)
	m.listErr = errors.New("no route to host")
	tick(t, u)
	waitCheck(t, u)
	st := backupStatus(t, u)
	if st.Offsite == nil || !strings.Contains(st.Offsite.Error, "no route to host") {
		t.Fatalf("the failed listing is not reported: %+v", st.Offsite)
	}
	// Turned off: no report.
	cfg := u.backupConfig()
	cfg.Offsite = release.Offsite{}
	must(t, release.WriteJSON(u.updateDir, release.BackupConfigFile, cfg, 0o644))
	tick(t, u)
	if st := backupStatus(t, u); st.Offsite != nil {
		t.Errorf("still reported after turning off: %+v", st.Offsite)
	}
}

func TestDownloadPreparesAnArchiveForTheServer(t *testing.T) {
	u, _, clk := setupSchedule(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	withOffsite(t, u)
	backupRequest(t, u, "b1", release.ActionBackup, "", "before a change")
	tick(t, u)
	name := u.listBackups()[0].Name

	id := "0123456789abcdef01234567"
	backupRequest(t, u, id, release.ActionDownload, name, "")
	tick(t, u)
	job := backupStatus(t, u).Jobs[0]
	if job.State != release.JobDone || job.File != id+backuparchive.Ext || job.Size == 0 {
		t.Fatalf("download job %+v", job)
	}
	f, err := os.Open(filepath.Join(u.updateDir, release.DownloadDir, job.File))
	must(t, err)
	h, err := backuparchive.Unpack(f, testMaster, t.TempDir(), nil)
	f.Close()
	if err != nil || h.Name != name || h.Kind != release.BackupManual {
		t.Fatalf("the download does not unpack: %+v %v", h, err)
	}

	// `kajigger archive unpack` reads it with the master key from the environment, into a backups folder that a new
	// host does not have yet.
	t.Setenv(masterKeyName, hex.EncodeToString(testMaster))
	out := filepath.Join(t.TempDir(), "backups")
	if code := ArchiveCommand([]string{"unpack", filepath.Join(u.updateDir, release.DownloadDir, job.File), out}); code != 0 {
		t.Errorf("archive unpack exited %d", code)
	}
	if _, err := os.Stat(filepath.Join(out, name, backupMeta)); err != nil {
		t.Errorf("archive unpack: %v", err)
	}
	if code := ArchiveCommand([]string{"info", filepath.Join(u.updateDir, release.DownloadDir, job.File)}); code != 0 {
		t.Errorf("archive info exited %d", code)
	}

	// An id that could name another file is refused.
	backupRequest(t, u, "../../etc", release.ActionDownload, name, "")
	tick(t, u)
	if job := backupStatus(t, u).Jobs[0]; job.State != release.JobFailed {
		t.Errorf("a bad id: %+v", job)
	}

	// Not fetched within an hour: deleted.
	path := filepath.Join(u.updateDir, release.DownloadDir, id+backuparchive.Ext)
	must(t, os.Chtimes(path, clk.Now(), clk.Now()))
	clk.Add(release.DownloadKeep + time.Minute)
	tick(t, u)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("an old download was kept: %v", err)
	}
}

func TestCopyNeedsTheMasterKey(t *testing.T) {
	// The updater falls back to the key in its own environment, which a test run may have loaded from server/.env.
	t.Setenv(masterKeyName, "")
	u, _, _ := setupSchedule(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	withOffsite(t, u)
	backupRequest(t, u, "b1", release.ActionBackup, "", "")
	tick(t, u)
	must(t, os.WriteFile(filepath.Join(u.deployDir, ".env"), []byte("KAJIGGER_IMAGE="+oldImage+"\n"), 0o600))
	backupRequest(t, u, "c1", release.ActionCopy, u.listBackups()[0].Name, "")
	tick(t, u)
	if job := backupStatus(t, u).Jobs[0]; job.State != release.JobFailed || !strings.Contains(job.Error, "KAJIGGER_MASTER_KEY") {
		t.Errorf("copy without a master key: %+v", job)
	}
}
