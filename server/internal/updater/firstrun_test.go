package updater

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"kajigger/internal/backuparchive"
	"kajigger/internal/release"
)

// The new server's own master key, and the one the old server's archive was made with.
var (
	newServerKey = bytes.Repeat([]byte{8}, 32)
	oldServerKey = bytes.Repeat([]byte{9}, 32)
)

const foreignImage = "registry.example.com/someone/else:9.9.9"

// newServer makes the test deployment a new server with its own master key, and returns an archive of a backup
// taken by another server (at version from, recording a foreign image), made with that server's key. The backup's
// data folder says "original"; the new server's says "empty server".
func newServer(t *testing.T, u *Updater, from string) (string, []byte) {
	t.Helper()
	ctx := context.Background()
	must(t, setEnv(filepath.Join(u.deployDir, ".env"), masterKeyName, hex.EncodeToString(newServerKey)))
	name, _, err := u.backup(ctx, func(string, ...any) {}, backupOpts{Kind: release.BackupScheduled, From: from, Image: foreignImage, Live: true})
	must(t, err)
	dir, info, err := u.readInfo(name)
	must(t, err)
	var buf bytes.Buffer
	must(t, backuparchive.Pack(&buf, oldServerKey, dir, archiveHeader(name, info, time.Now())))
	must(t, os.RemoveAll(dir))
	must(t, os.WriteFile(filepath.Join(u.dataDir, "note.txt"), []byte("empty server"), 0o600))
	return name, buf.Bytes()
}

func upload(t *testing.T, u *Updater, archive []byte) string {
	t.Helper()
	id := strings.Repeat("ab", 16)
	must(t, os.MkdirAll(filepath.Join(u.updateDir, release.UploadDir), 0o700))
	must(t, os.WriteFile(filepath.Join(u.updateDir, release.UploadDir, id+backuparchive.Ext), archive, 0o600))
	return release.ArchiveUpload + id
}

func firstRunRequest(t *testing.T, u *Updater, runID, phase, archive string, key []byte) {
	t.Helper()
	sealed, err := backuparchive.SealKey(newServerKey, key)
	must(t, err)
	must(t, release.WriteJSON(u.updateDir, release.RequestFile, release.Request{RunID: runID, Phase: phase, Kind: release.RunRestore,
		Source: release.SourceFirstRun, Archive: archive, SealedKey: sealed, RequestedBy: "First-run page",
		RequestedFrom: "192.0.2.10", RequestedAt: time.Now()}, 0o600))
}

func envKey(t *testing.T, u *Updater) string {
	t.Helper()
	k, err := readEnv(filepath.Join(u.deployDir, ".env"), masterKeyName)
	must(t, err)
	return k
}

func TestFirstRunRestoresAnUploadedArchive(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	name, archive := newServer(t, u, "1.2.0")
	ref := upload(t, u, archive)

	firstRunRequest(t, u, "first-1", release.PhaseRestore, ref, oldServerKey)
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StatePrepared || st.Backup != name || st.Source != release.SourceFirstRun || st.Kind != release.RunRestore ||
		st.From != "1.3.0" || st.To != "1.3.0" || st.ToImage != oldImage || st.BackupVersion != "1.2.0" || st.RequestedFrom != "192.0.2.10" {
		t.Fatalf("after prepare: %+v", st)
	}
	if st.Steps[0].Step != release.StepUnpack || st.Steps[0].State != "done" {
		t.Errorf("first step: %+v", st.Steps[0])
	}
	if _, err := os.Stat(filepath.Join(u.updateDir, release.UploadDir, strings.TrimPrefix(ref, release.ArchiveUpload)+backuparchive.Ext)); !os.IsNotExist(err) {
		t.Error("the upload was not deleted once unpacked")
	}
	if f.saw("up ") || f.saw("pull ") || f.saw("stop ") {
		t.Fatalf("preparing must not touch the server or download anything: %v", f.log)
	}
	if envKey(t, u) != hex.EncodeToString(newServerKey) {
		t.Fatal("preparing changed the master key")
	}

	firstRunRequest(t, u, "first-1", release.PhaseInstall, "", nil)
	u.poll(ctx)
	rec := runRecord(t, u)
	if rec.State != release.StateSucceeded {
		t.Fatalf("restore: %s (%s)\n%v", rec.State, rec.Error, rec.Log)
	}
	// The restored database runs on the deployment's own image, recreated with the old server's master key.
	if img, _ := readEnv(filepath.Join(u.deployDir, ".env"), imageKey); img != oldImage {
		t.Errorf(".env image = %s", img)
	}
	if envKey(t, u) != hex.EncodeToString(oldServerKey) {
		t.Error("the backup's master key is not in .env")
	}
	if pw, _ := readEnv(filepath.Join(u.deployDir, ".env"), "POSTGRES_PASSWORD"); pw != "secret" {
		t.Error("other .env lines were not kept")
	}
	if !f.saw("recreated 1.3.0") || !f.saw("started with key 0909") || f.saw("pull ") || strings.Contains(strings.Join(f.log, "\n"), "9.9.9") {
		t.Errorf("the server was not recreated on its own image with the old key: %v", f.log)
	}
	if note, _ := os.ReadFile(filepath.Join(u.dataDir, "note.txt")); string(note) != "original" {
		t.Errorf("data folder not restored: %q", note)
	}
	if _, err := os.Stat(filepath.Join(u.deployDir, envBeforeRestore)); !os.IsNotExist(err) {
		t.Error("the previous .env was left behind")
	}
	list := u.listBackups()
	if len(list) != 1 || list[0].Name != name || !list[0].Pinned {
		t.Errorf("only the restored backup, pinned, should be left (the empty server's is deleted): %+v", list)
	}
	if st := status(t, u); st.RunID != "first-1" || st.Source != release.SourceFirstRun || st.Backup != name || st.BackupDir != "" ||
		st.BackupTakenAt == nil || st.BackupVersion != "1.2.0" {
		t.Errorf("server copy: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(u.updateDir, release.RestoredFile)); !os.IsNotExist(err) {
		t.Error("the note for the restored server was left behind")
	}
	if u.archiveKey("first-1") != nil {
		t.Error("the archive key outlived the run")
	}
}

func TestFailedFirstRunRestorePutsTheEmptyServerBack(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	name, archive := newServer(t, u, "1.3.0")
	inc := filepath.Join(u.backupRoot(), incomingDir)
	must(t, os.MkdirAll(inc, 0o755))
	must(t, os.WriteFile(filepath.Join(inc, "copy (1).itkj-backup"), archive, 0o644))

	firstRunRequest(t, u, "first-2", release.PhaseRestore, release.ArchiveIncoming+"copy (1).itkj-backup", oldServerKey)
	u.poll(ctx)
	if st := status(t, u); st.State != release.StatePrepared {
		t.Fatalf("after prepare: %s (%s)", st.State, st.Error)
	}
	f.mu.Lock()
	f.failNextUp = true // the restored database fails to start
	f.mu.Unlock()
	firstRunRequest(t, u, "first-2", release.PhaseInstall, "", nil)
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StateRolledBack {
		t.Fatalf("state %s (%s)\n%v", st.State, st.Error, st.Log)
	}
	if envKey(t, u) != hex.EncodeToString(newServerKey) {
		t.Error("the new server's master key was not put back")
	}
	if _, err := os.Stat(filepath.Join(u.deployDir, envBeforeRestore)); !os.IsNotExist(err) {
		t.Error("the previous .env was left behind after putting it back")
	}
	if note, _ := os.ReadFile(filepath.Join(u.dataDir, "note.txt")); string(note) != "empty server" {
		t.Errorf("the empty server's data folder was not put back: %q", note)
	}
	if !strings.Contains(strings.Join(f.log, "\n"), "started with key 0808") {
		t.Errorf("the empty server was not started again with its own key: %v", f.log)
	}
	// The administrator's file stays, and the unpacked backup is kept for another try.
	if _, err := os.Stat(filepath.Join(inc, "copy (1).itkj-backup")); err != nil {
		t.Error("the archive in backups/incoming was deleted")
	}
	if _, _, err := u.readInfo(name); err != nil {
		t.Errorf("the unpacked backup is gone: %v", err)
	}

	// Another try uses the unpacked backup.
	firstRunRequest(t, u, "first-3", release.PhaseRestore, release.ArchiveIncoming+"copy (1).itkj-backup", oldServerKey)
	u.poll(ctx)
	if st := status(t, u); st.State != release.StatePrepared || !strings.Contains(joinLog(st), "already in the backups folder") {
		t.Fatalf("second try: %s (%s)\n%v", st.State, st.Error, st.Log)
	}
}

func joinLog(st release.Status) string {
	var b strings.Builder
	for _, l := range st.Log {
		b.WriteString(l.Text + "\n")
	}
	return b.String()
}

func TestFirstRunRestoreRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("newer backup", func(t *testing.T) {
		u, f, _ := setup(t)
		_, archive := newServer(t, u, "1.5.0")
		firstRunRequest(t, u, "first-4", release.PhaseRestore, upload(t, u, archive), oldServerKey)
		u.poll(ctx)
		st := status(t, u)
		if st.State != release.StateFailed || !strings.Contains(st.Error, "newer than the 1.3.0 this server runs. Install 1.5.0 or later") {
			t.Fatalf("%s: %s", st.State, st.Error)
		}
		if f.saw("stop ") || envKey(t, u) != hex.EncodeToString(newServerKey) {
			t.Error("a refused restore changed something")
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		u, _, _ := setup(t)
		_, archive := newServer(t, u, "1.2.0")
		ref := upload(t, u, archive)
		firstRunRequest(t, u, "first-5", release.PhaseRestore, ref, bytes.Repeat([]byte{1}, 32))
		u.poll(ctx)
		if st := status(t, u); st.State != release.StateFailed || !strings.Contains(st.Error, "different master key") {
			t.Fatalf("%s: %s", st.State, st.Error)
		}
		if len(u.listBackups()) != 0 {
			t.Error("an archive was unpacked with the wrong key")
		}
		if _, err := os.Stat(filepath.Join(u.updateDir, release.UploadDir, strings.TrimPrefix(ref, release.ArchiveUpload)+backuparchive.Ext)); !os.IsNotExist(err) {
			t.Error("an upload is used once, also when it fails")
		}
	})
	t.Run("damaged archive", func(t *testing.T) {
		u, _, _ := setup(t)
		_, archive := newServer(t, u, "1.2.0")
		archive[len(archive)/2] ^= 1
		firstRunRequest(t, u, "first-6", release.PhaseRestore, upload(t, u, archive), oldServerKey)
		u.poll(ctx)
		if st := status(t, u); st.State != release.StateFailed || !strings.Contains(st.Error, "damaged") {
			t.Fatalf("%s: %s", st.State, st.Error)
		}
		if len(u.listBackups()) != 0 {
			t.Error("a damaged archive left a backup behind")
		}
	})
	t.Run("updater restarted after prepare", func(t *testing.T) {
		u, f, _ := setup(t)
		_, archive := newServer(t, u, "1.2.0")
		firstRunRequest(t, u, "first-7", release.PhaseRestore, upload(t, u, archive), oldServerKey)
		u.poll(ctx)
		u.mu.Lock()
		u.restoreKeys = nil // what a restart leaves
		u.mu.Unlock()
		firstRunRequest(t, u, "first-7", release.PhaseInstall, "", nil)
		u.poll(ctx)
		if st := runRecord(t, u); st.State != release.StateFailed || !strings.Contains(st.Error, "Start the restore again") {
			t.Fatalf("%s: %s", st.State, st.Error)
		}
		if f.saw("stop ") || envKey(t, u) != hex.EncodeToString(newServerKey) {
			t.Error("nothing may change without the key")
		}
	})
	t.Run("paths", func(t *testing.T) {
		u, _, _ := setup(t)
		for _, ref := range []string{"incoming/../.env", "incoming/.env", "incoming/a/b.itkj-backup", "upload/../../deploy/.env",
			"upload/ABAB", "backup/20261217-020000-scheduled", ""} {
			if p, err := u.archivePath(ref); err == nil {
				t.Errorf("%q accepted as %s", ref, p)
			}
		}
	})
}

func TestHeartbeatListsIncomingArchives(t *testing.T) {
	u, _, _ := setup(t)
	name, archive := newServer(t, u, "1.2.0")
	inc := filepath.Join(u.backupRoot(), incomingDir)
	must(t, os.MkdirAll(inc, 0o755))
	must(t, os.WriteFile(filepath.Join(inc, "good.itkj-backup"), archive, 0o644))
	must(t, os.WriteFile(filepath.Join(inc, "junk.itkj-backup"), []byte("not an archive"), 0o644))
	must(t, os.WriteFile(filepath.Join(inc, "notes.txt"), []byte("hello"), 0o644))
	must(t, os.Mkdir(filepath.Join(inc, "folder.itkj-backup"), 0o755))
	if runtime.GOOS != "windows" {
		must(t, os.Symlink(filepath.Join(inc, "good.itkj-backup"), filepath.Join(inc, "link.itkj-backup")))
	}
	u.heartbeat(context.Background())
	var hb release.Updater
	found, err := release.ReadJSON(u.updateDir, release.UpdaterFile, &hb)
	if err != nil || !found {
		t.Fatal("no heartbeat")
	}
	if !hb.FirstRun || len(hb.Incoming) != 2 {
		t.Fatalf("incoming: %+v", hb.Incoming)
	}
	for _, in := range hb.Incoming {
		switch in.File {
		case "good.itkj-backup":
			if in.Header == nil || in.Header.Name != name || in.Header.Version != "1.2.0" || in.Size != int64(len(archive)) ||
				!backuparchive.Opens(*in.Header, oldServerKey) || backuparchive.Opens(*in.Header, newServerKey) {
				t.Errorf("good: %+v", in)
			}
		case "junk.itkj-backup":
			if in.Header != nil || in.Error == "" {
				t.Errorf("junk: %+v", in)
			}
		default:
			t.Errorf("listed %s", in.File)
		}
	}
	// The backups list does not take the incoming folder for a backup.
	for _, b := range hb.Backups {
		if b.Name == incomingDir {
			t.Error("incoming listed as a backup")
		}
	}
}

// setupFiles reads what decides about the first-run page: its record of a server that was set up (nil when the page is
// open) and its setup code ("" when there is none).
func setupFiles(t *testing.T, u *Updater) (*release.SetupDone, string) {
	t.Helper()
	var code release.SetupCode
	_, err := release.ReadJSON(u.updateDir, release.SetupCodeFile, &code)
	must(t, err)
	var done release.SetupDone
	found, err := release.ReadJSON(u.updateDir, release.SetupDoneFile, &done)
	must(t, err)
	if !found {
		return nil, code.Code
	}
	return &done, code.Code
}

// starts lists how the fake server was started: with the first-run page closed or open.
func (f *fakeDocker) starts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, l := range f.log {
		if s, ok := strings.CutPrefix(l, "started with the first-run page "); ok {
			out = append(out, s)
		}
	}
	return out
}

func startFirstRun(t *testing.T, u *Updater, runID string) {
	t.Helper()
	ctx := context.Background()
	must(t, release.WriteJSON(u.updateDir, release.SetupCodeFile, release.SetupCode{Code: "ABCD-EFGH-JKLM"}, 0o600))
	_, archive := newServer(t, u, "1.2.0")
	firstRunRequest(t, u, runID, release.PhaseRestore, upload(t, u, archive), oldServerKey)
	u.poll(ctx)
	if st := status(t, u); st.State != release.StatePrepared {
		t.Fatalf("prepare: %s (%s)", st.State, st.Error)
	}
	if done, _ := setupFiles(t, u); done != nil {
		t.Fatal("preparing a restore closed the first-run page")
	}
	firstRunRequest(t, u, runID, release.PhaseInstall, "", nil)
}

// A restored server starts with its first-run page closed, whatever accounts the backup holds.
func TestFirstRunRestoreClosesThePage(t *testing.T) {
	u, f, _ := setup(t)
	startFirstRun(t, u, "first-close")
	u.poll(context.Background())
	rec := runRecord(t, u)
	if rec.State != release.StateSucceeded {
		t.Fatalf("restore: %s (%s)\n%v", rec.State, rec.Error, rec.Log)
	}
	done, code := setupFiles(t, u)
	if done == nil || done.How != release.SetupRestore || done.RunID != "first-close" || done.Backup != rec.Backup || done.From != "192.0.2.10" || done.At.IsZero() {
		t.Errorf("record of the restore: %+v", done)
	}
	if code != "" {
		t.Error("the setup code was not used up")
	}
	if got := f.starts(); len(got) != 1 || got[0] != "closed" {
		t.Errorf("the restored server started with the page %v", got)
	}

	// Another restore is refused, also when the database has no accounts. Its backup is a later one: backup folders are
	// named after the second.
	u.clock = func() time.Time { return time.Now().Add(time.Minute) }
	_, archive := newServer(t, u, "1.2.0")
	firstRunRequest(t, u, "first-again", release.PhaseRestore, upload(t, u, archive), oldServerKey)
	u.poll(context.Background())
	if st := status(t, u); st.RunID != "first-again" || st.State != release.StateFailed || !strings.Contains(st.Error, "set up before") {
		t.Errorf("a second first-run restore: %s (%s)", st.State, st.Error)
	}
}

// A backup without an active administrator is refused, and the empty server comes back with its page open and the same
// setup code.
func TestBackupWithoutAnAdministratorIsPutBack(t *testing.T) {
	u, f, _ := setup(t)
	f.admins = "0"
	startFirstRun(t, u, "first-noadmin")
	u.poll(context.Background())
	rec := runRecord(t, u)
	if rec.State != release.StateRolledBack || !strings.Contains(rec.Error, "no active administrator") {
		t.Fatalf("restore: %s (%s)\n%v", rec.State, rec.Error, rec.Log)
	}
	if envKey(t, u) != hex.EncodeToString(newServerKey) {
		t.Error("the new server's master key was not put back")
	}
	if note, _ := os.ReadFile(filepath.Join(u.dataDir, "note.txt")); string(note) != "empty server" {
		t.Errorf("the empty server's data folder was not put back: %q", note)
	}
	done, code := setupFiles(t, u)
	if done != nil || code != "ABCD-EFGH-JKLM" {
		t.Errorf("after the rollback: record %+v, code %q", done, code)
	}
	if got := strings.Join(f.starts(), " "); got != "closed open" {
		t.Errorf("the server started with the page %q; want closed, then open", got)
	}
}

// A restored server that does not start is put back, page and setup code included.
func TestFailedFirstRunRestoreOpensThePageAgain(t *testing.T) {
	u, f, _ := setup(t)
	startFirstRun(t, u, "first-fail")
	f.mu.Lock()
	f.failNextUp = true
	f.mu.Unlock()
	u.poll(context.Background())
	if rec := runRecord(t, u); rec.State != release.StateRolledBack {
		t.Fatalf("restore: %s (%s)", rec.State, rec.Error)
	}
	if done, code := setupFiles(t, u); done != nil || code != "ABCD-EFGH-JKLM" {
		t.Errorf("after the rollback: record %+v, code %q", done, code)
	}
}

// An updater that stopped halfway puts the empty server back, and opens its page again.
func TestInterruptedFirstRunRestoreOpensThePageAgain(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	startFirstRun(t, u, "first-stop")
	stopped, cancel := context.WithCancel(ctx)
	u.httpGet = func(context.Context, string) (int, error) {
		cancel() // the updater is stopped while the restored server starts
		return 0, context.Canceled
	}
	u.poll(stopped)
	if rec := runRecord(t, u); release.Terminal(rec.State) {
		t.Fatalf("the stopped updater finished the run: %s (%s)", rec.State, rec.Error)
	}
	if done, _ := setupFiles(t, u); done == nil {
		t.Fatal("the page was not closed while the restored server started")
	}
	u.httpGet = func(context.Context, string) (int, error) { return 200, nil }
	u.recoverRun(ctx)
	if rec := runRecord(t, u); rec.State != release.StateRolledBack {
		t.Fatalf("after the restart: %s (%s)\n%v", rec.State, rec.Error, rec.Log)
	}
	if done, code := setupFiles(t, u); done != nil || code != "ABCD-EFGH-JKLM" {
		t.Errorf("after the rollback: record %+v, code %q", done, code)
	}
	if got := strings.Join(f.starts(), " "); got != "closed open" {
		t.Errorf("the server started with the page %q; want closed, then open", got)
	}
}

// An updater that stopped during the clean-up, after the restored server passed its checks, takes the restore for done,
// and the setup code is used up all the same.
func TestFirstRunRestoreInterruptedInCleanupUsesTheCodeUp(t *testing.T) {
	u, _, _ := setup(t)
	ctx := context.Background()
	startFirstRun(t, u, "first-clean")
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StateSucceeded {
		t.Fatalf("restore: %s (%s)", st.State, st.Error)
	}
	st.State = release.StateVerifying
	must(t, release.WriteJSON(u.deployDir, runFile, st, 0o600))
	must(t, release.WriteJSON(u.updateDir, release.SetupCodeFile, release.SetupCode{Code: "ABCD-EFGH-JKLM"}, 0o600))
	u.cur = nil
	u.recoverRun(ctx)
	if got := status(t, u); got.State != release.StateSucceeded {
		t.Fatalf("recovery: %s (%s)", got.State, got.Error)
	}
	if done, code := setupFiles(t, u); done == nil || code != "" {
		t.Errorf("after the recovery: record %+v, code %q", done, code)
	}
}

// A restore from Server backups leaves the record alone, and does not look for administrators.
func TestOtherRestoresLeaveTheFirstRunPageAlone(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	must(t, release.WriteJSON(u.updateDir, release.SetupDoneFile, release.SetupDone{How: release.SetupAccount}, 0o644))
	name, _, err := u.backup(ctx, func(string, ...any) {}, backupOpts{Kind: release.BackupManual, From: "1.3.0", Image: oldImage, Live: true})
	must(t, err)
	f.admins = "0"
	restoreRequest(t, u, "restore-x", release.PhaseRestore, name, nil)
	u.poll(ctx)
	restoreRequest(t, u, "restore-x", release.PhaseInstall, name, nil)
	u.poll(ctx)
	if rec := runRecord(t, u); rec.State != release.StateSucceeded {
		t.Fatalf("restore: %s (%s)", rec.State, rec.Error)
	}
	if done, _ := setupFiles(t, u); done == nil || done.How != release.SetupAccount || f.saw("administrators counted") {
		t.Errorf("record %+v", done)
	}
}

func TestHeartbeatSaysThatTheUpdaterClosesThePage(t *testing.T) {
	u, _, _ := setup(t)
	u.heartbeat(context.Background())
	var hb release.Updater
	if found, err := release.ReadJSON(u.updateDir, release.UpdaterFile, &hb); err != nil || !found || !hb.SetupMarker {
		t.Fatalf("heartbeat %+v (%v)", hb, err)
	}
}
