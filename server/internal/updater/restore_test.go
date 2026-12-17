package updater

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kajigger/internal/release"
)

// updated runs an update to 1.4.0, so there is an update backup from 1.3.0 to restore, and changes the data folder
// afterwards. It returns the backup's name.
func updated(t *testing.T, u *Updater, seed string) string {
	t.Helper()
	ctx := context.Background()
	request(t, u, seed, "run-1", release.PhasePrepare, "1.4.0")
	u.poll(ctx)
	request(t, u, seed, "run-1", release.PhaseInstall, "1.4.0")
	u.poll(ctx)
	if st := status(t, u); st.State != release.StateSucceeded {
		t.Fatalf("update: %s (%s)", st.State, st.Error)
	}
	must(t, os.WriteFile(filepath.Join(u.dataDir, "note.txt"), []byte("after the update"), 0o600))
	list := u.listBackups()
	if len(list) != 1 {
		t.Fatalf("backups after the update: %+v", list)
	}
	return list[0].Name
}

func restoreRequest(t *testing.T, u *Updater, runID, phase, backup string, closes *release.Status) {
	t.Helper()
	must(t, release.WriteJSON(u.updateDir, release.RequestFile, release.Request{RunID: runID, Phase: phase, Kind: release.RunRollback,
		Backup: backup, RequestedBy: "Test Admin", RequestedByID: 7, RequestedAt: time.Now(), Closes: closes}, 0o600))
}

func runRecord(t *testing.T, u *Updater) release.Status {
	t.Helper()
	st, found := u.lastRun()
	if !found {
		t.Fatal("no run record")
	}
	return st
}

func TestRestoreRollsAnUpdateBack(t *testing.T) {
	u, f, seed := setup(t)
	ctx := context.Background()
	name := updated(t, u, seed)
	newImage, _ := readEnv(filepath.Join(u.deployDir, ".env"), imageKey)

	closes := &release.Status{RunID: "run-1", State: release.StateSucceeded, From: "1.3.0", To: "1.4.0",
		Log: []release.LogLine{{Text: "the update's own log"}}}
	restoreRequest(t, u, "restore-1", release.PhaseRestore, name, closes)
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StatePrepared || st.Kind != release.RunRollback || st.From != "1.4.0" || st.To != "1.3.0" {
		t.Fatalf("after prepare: %+v", st)
	}
	if strings.Count(strings.Join(f.log, "\n"), "up ") != 1 {
		t.Fatalf("preparing a restore must not touch the server: %v", f.log)
	}

	restoreRequest(t, u, "restore-1", release.PhaseInstall, name, nil)
	u.poll(ctx)
	rec := runRecord(t, u)
	if rec.State != release.StateSucceeded {
		t.Fatalf("restore: %s (%s)\n%v", rec.State, rec.Error, rec.Log)
	}
	if img, _ := readEnv(filepath.Join(u.deployDir, ".env"), imageKey); img != oldImage {
		t.Errorf(".env image after the restore = %s", img)
	}
	if !f.saw("stop "+serverService) || !f.saw("drop database") || !f.saw("restore database") || !f.saw("up 1.3.0") {
		t.Errorf("restore steps missing: %v", f.log)
	}
	if note, _ := os.ReadFile(filepath.Join(u.dataDir, "note.txt")); string(note) != "original" {
		t.Errorf("data folder not restored: %q", note)
	}
	// A fresh backup of the server as it was is kept, so the restore can be undone.
	var fresh *release.Backup
	for _, b := range u.listBackups() {
		if b.Kind == release.BackupRestore {
			fresh = &b
		}
	}
	if fresh == nil || fresh.From != "1.4.0" || fresh.Image != newImage || fresh.RunID != "restore-1" {
		t.Fatalf("no fresh backup before the restore: %+v", u.listBackups())
	}
	// The server's copy closes the update the backup was taken during, and carries the restore along.
	if st := status(t, u); st.RunID != "run-1" || st.State != release.StateSucceeded || st.Restore == nil ||
		st.Restore.RunID != "restore-1" || st.Restore.Kind != release.RunRollback || st.Restore.Backup != name || len(st.Log) != 1 {
		t.Errorf("server copy after the restore: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(u.updateDir, release.RestoredFile)); !os.IsNotExist(err) {
		t.Error("the note for the restored server was left behind")
	}
}

func TestFailedRestorePutsTheServerBack(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	// A manual backup at 1.3.0, then an update by hand to 1.4.0 (a different image in .env).
	name, _, err := u.backup(ctx, func(string, ...any) {}, backupOpts{Kind: release.BackupManual, From: "1.3.0", Image: oldImage, Live: true})
	must(t, err)
	newImage := strings.Replace(oldImage, "1.3.0", "1.4.0", 1)
	must(t, setEnv(filepath.Join(u.deployDir, ".env"), imageKey, newImage))
	must(t, os.WriteFile(filepath.Join(u.dataDir, "note.txt"), []byte("today"), 0o600))
	f.bad["1.3.0"] = true // the restored version fails to start

	restoreRequest(t, u, "restore-2", release.PhaseRestore, name, nil)
	u.poll(ctx)
	restoreRequest(t, u, "restore-2", release.PhaseInstall, name, nil)
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StateRolledBack || st.RunID != "restore-2" || st.Restore != nil {
		t.Fatalf("state %s (%s)\n%v", st.State, st.Error, st.Log)
	}
	if img, _ := readEnv(filepath.Join(u.deployDir, ".env"), imageKey); img != newImage {
		t.Errorf(".env image after putting it back = %s", img)
	}
	if note, _ := os.ReadFile(filepath.Join(u.dataDir, "note.txt")); string(note) != "today" {
		t.Errorf("data folder not put back: %q", note)
	}
	if !f.saw("up 1.4.0") {
		t.Errorf("the previous version was not started again: %v", f.log)
	}
	if _, err := os.Stat(filepath.Join(u.updateDir, release.RestoredFile)); !os.IsNotExist(err) {
		t.Error("the note for the restored server outlived the rollback")
	}
}

func TestRestoreRefusesWhatItCannotTrust(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	for i, name := range []string{"../../etc", "20261201-020000-1.3.0-scheduled"} {
		restoreRequest(t, u, "bad-"+string(rune('a'+i)), release.PhaseRestore, name, nil)
		u.poll(ctx)
		if st := status(t, u); st.State != release.StateFailed {
			t.Errorf("%s: %s (%s)", name, st.State, st.Error)
		}
	}
	// A backup whose files no longer match their checksums.
	name, _, err := u.backup(ctx, func(string, ...any) {}, backupOpts{Kind: release.BackupManual, From: "1.3.0", Image: oldImage, Live: true})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(u.backupRoot(), name, dumpFile), []byte("tampered"), 0o600))
	restoreRequest(t, u, "bad-c", release.PhaseRestore, name, nil)
	u.poll(ctx)
	if st := status(t, u); st.State != release.StateFailed || !strings.Contains(st.Error, "changed or damaged") {
		t.Errorf("damaged backup: %s (%s)", st.State, st.Error)
	}
	if f.saw("stop ") || f.saw("drop database") {
		t.Errorf("a refused restore touched the server: %v", f.log)
	}
}

func TestRestoreDownloadsAMissingImage(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	name, _, err := u.backup(ctx, func(string, ...any) {}, backupOpts{Kind: release.BackupManual, From: "1.3.0", Image: oldImage, Live: true})
	must(t, err)
	f.noImage = true
	restoreRequest(t, u, "restore-3", release.PhaseRestore, name, nil)
	u.poll(ctx)
	if st := status(t, u); st.State != release.StatePrepared {
		t.Fatalf("prepare: %s (%s)", st.State, st.Error)
	}
	if !f.saw("pull " + oldImage) {
		t.Errorf("the backup's image was not downloaded by its reference: %v", f.log)
	}
}

func TestClosesFromReportsAnUnfinishedRunAsFailed(t *testing.T) {
	if c := closesFrom(&release.Status{RunID: "r", State: release.StateInstalling}); c.State != release.StateFailed || c.Error == "" {
		t.Errorf("unfinished run: %+v", c)
	}
	if closesFrom(&release.Status{}) != nil || closesFrom(nil) != nil {
		t.Error("an empty run must not be closed")
	}
}
