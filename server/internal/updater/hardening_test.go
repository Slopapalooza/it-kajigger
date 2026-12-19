package updater

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"kajigger/internal/backuparchive"
	"kajigger/internal/release"
)

// The update volume is the server's: a link it plants in place of the downloads folder must not make the updater
// (root) delete, change the owner of, or write anything outside the volume.
func TestDownloadsFolderLinkLeadsNowhere(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	u, _, clk := setupSchedule(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	withOffsite(t, u)
	backupRequest(t, u, "b1", release.ActionBackup, "", "")
	tick(t, u)
	name := u.listBackups()[0].Name

	// Old files in the deployment folder, which the link points at.
	old := clk.Now().Add(-48 * time.Hour)
	envBefore, err := os.ReadFile(filepath.Join(u.deployDir, ".env"))
	must(t, err)
	for _, f := range []string{".env", "docker-compose.yml"} {
		must(t, os.Chtimes(filepath.Join(u.deployDir, f), old, old))
	}
	must(t, os.RemoveAll(filepath.Join(u.updateDir, release.DownloadDir)))
	must(t, os.Symlink(u.deployDir, filepath.Join(u.updateDir, release.DownloadDir)))

	u.pruneDownloads()
	for _, f := range []string{".env", "docker-compose.yml"} {
		if _, err := os.Stat(filepath.Join(u.deployDir, f)); err != nil {
			t.Fatalf("pruning downloads through a link deleted %s: %v", f, err)
		}
	}

	// A download replaces the link with a real folder, and writes nothing into the deployment folder.
	id := "0123456789abcdef01234567"
	backupRequest(t, u, id, release.ActionDownload, name, "")
	tick(t, u)
	if job := backupStatus(t, u).Jobs[0]; job.State != release.JobDone {
		t.Fatalf("download: %+v", job)
	}
	fi, err := os.Lstat(filepath.Join(u.updateDir, release.DownloadDir))
	if err != nil || !fi.IsDir() {
		t.Fatalf("downloads is not a real folder now: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(u.deployDir, id+backuparchive.Ext)); !os.IsNotExist(err) {
		t.Error("the download was written into the deployment folder")
	}
	if env, _ := os.ReadFile(filepath.Join(u.deployDir, ".env")); !bytes.Equal(env, envBefore) {
		t.Error(".env changed")
	}
}

func TestDownloadsFolderThatIsAFileIsReplaced(t *testing.T) {
	u, _, _ := setupSchedule(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	withOffsite(t, u)
	backupRequest(t, u, "b1", release.ActionBackup, "", "")
	tick(t, u)
	must(t, os.WriteFile(filepath.Join(u.updateDir, release.DownloadDir), []byte("not a folder"), 0o644))
	u.pruneDownloads() // must not fail or delete it
	id := "0123456789abcdef01234568"
	backupRequest(t, u, id, release.ActionDownload, u.listBackups()[0].Name, "")
	tick(t, u)
	if job := backupStatus(t, u).Jobs[0]; job.State != release.JobDone {
		t.Fatalf("download: %+v", job)
	}
	if _, err := os.Stat(filepath.Join(u.updateDir, release.DownloadDir, id+backuparchive.Ext)); err != nil {
		t.Fatalf("no download: %v", err)
	}
}

// An upload swapped for a link out of the uploads folder is not read or deleted.
func TestFirstRunUploadLinkIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	u, f, _ := setup(t)
	_, archive := newServer(t, u, "1.2.0")
	ref := upload(t, u, archive)
	id := strings.TrimPrefix(ref, release.ArchiveUpload)
	outside := filepath.Join(u.deployDir, "keep.itkj-backup")
	must(t, os.WriteFile(outside, archive, 0o600))
	must(t, os.Remove(filepath.Join(u.updateDir, release.UploadDir, id+backuparchive.Ext)))
	must(t, os.Symlink(outside, filepath.Join(u.updateDir, release.UploadDir, id+backuparchive.Ext)))
	firstRunRequest(t, u, "first-link", release.PhaseRestore, ref, oldServerKey)
	u.poll(context.Background())
	if st := status(t, u); st.State != release.StateFailed {
		t.Fatalf("a linked upload: %s (%s)", st.State, st.Error)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Error("the file the link pointed at was deleted")
	}
	if len(u.listBackups()) != 0 || f.saw("stop ") {
		t.Error("a linked upload was used")
	}
}

// The updater checks for itself that a first-run restore is for a new server: the server's word is not enough.
func TestFirstRunRestoreRefusedOnAServerWithData(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	_, archive := newServer(t, u, "1.2.0")
	f.rows = "12"
	firstRunRequest(t, u, "first-data", release.PhaseRestore, upload(t, u, archive), oldServerKey)
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StateFailed || !strings.Contains(st.Error, "already has users, clients, devices, or tickets") {
		t.Fatalf("%s: %s", st.State, st.Error)
	}
	if len(u.listBackups()) != 0 || f.saw("stop ") || envKey(t, u) != hex.EncodeToString(newServerKey) {
		t.Error("a refused first-run restore changed something")
	}

	// Data that appears between prepare and install stops it too.
	f.rows = ""
	firstRunRequest(t, u, "first-data-2", release.PhaseRestore, upload(t, u, archive), oldServerKey)
	u.poll(ctx)
	if st := status(t, u); st.State != release.StatePrepared {
		t.Fatalf("prepare: %s (%s)", st.State, st.Error)
	}
	f.rows = "1"
	firstRunRequest(t, u, "first-data-2", release.PhaseInstall, "", nil)
	u.poll(ctx)
	if st := runRecord(t, u); st.State != release.StateFailed || !strings.Contains(st.Error, "already has users") {
		t.Fatalf("install: %s (%s)", st.State, st.Error)
	}
	if f.saw("stop ") || envKey(t, u) != hex.EncodeToString(newServerKey) {
		t.Error("a refused install changed something")
	}
}

// On a deployment that already had backups, a first-run restore keeps the previous master key and the backup taken
// before it: older backups may need them.
func TestFirstRunRestoreKeepsThePreviousKeyWhenThereWereBackups(t *testing.T) {
	u, _, _ := setup(t)
	ctx := context.Background()
	name, archive := newServer(t, u, "1.2.0")
	earlier, _, err := u.backup(ctx, func(string, ...any) {}, backupOpts{Kind: release.BackupManual, From: "1.3.0", Image: oldImage, Live: true})
	must(t, err)
	firstRunRequest(t, u, "first-keep", release.PhaseRestore, upload(t, u, archive), oldServerKey)
	u.poll(ctx)
	firstRunRequest(t, u, "first-keep", release.PhaseInstall, "", nil)
	u.poll(ctx)
	rec := runRecord(t, u)
	if rec.State != release.StateSucceeded {
		t.Fatalf("restore: %s (%s)", rec.State, rec.Error)
	}
	if _, err := os.Stat(filepath.Join(u.deployDir, envBeforeRestore)); !os.IsNotExist(err) {
		t.Error(".env.before-restore was left under its own name")
	}
	kept, _ := filepath.Glob(filepath.Join(u.deployDir, envBeforeRestore+"-*"))
	if len(kept) != 1 {
		t.Fatalf("the previous .env was not kept: %v", kept)
	}
	if k, _ := readEnv(kept[0], masterKeyName); k != hex.EncodeToString(newServerKey) {
		t.Error("the kept .env does not hold the previous master key")
	}
	var names []string
	for _, b := range u.listBackups() {
		names = append(names, b.Name+"/"+b.Kind)
	}
	if len(names) != 3 || !slices.Contains(names, earlier+"/"+release.BackupManual) || !slices.Contains(names, name+"/"+release.BackupScheduled) {
		t.Errorf("backups after the restore: %v", names)
	}
}

// A backup unpacked from an archive never has its recorded image started: restored from Server backups, it runs on
// the deployment's own image.
func TestImportedBackupRestoresOnTheDeploymentsImage(t *testing.T) {
	t.Setenv(masterKeyName, "") // the key comes from the deployment's .env
	u, f, _ := setup(t)
	ctx := context.Background()
	_, archive := newServer(t, u, "1.2.0") // its backup.json names foreignImage
	must(t, setEnv(filepath.Join(u.deployDir, ".env"), masterKeyName, hex.EncodeToString(oldServerKey)))
	path := filepath.Join(u.deployDir, "copy.itkj-backup")
	must(t, os.WriteFile(path, archive, 0o600))
	if code := ArchiveCommand([]string{"unpack", "--env", filepath.Join(u.deployDir, ".env"), path}); code != 0 {
		t.Fatalf("archive unpack exited %d", code)
	}
	list := u.listBackups()
	if len(list) != 1 {
		t.Fatalf("backups: %+v", list)
	}
	_, info, err := u.readInfo(list[0].Name)
	if err != nil || !info.Imported {
		t.Fatalf("not marked imported: %+v %v", info, err)
	}
	f.noImage = true
	restoreRequest(t, u, "restore-imp", release.PhaseRestore, list[0].Name, nil)
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StatePrepared || st.ToImage != oldImage || st.BackupVersion != "1.2.0" {
		t.Fatalf("prepare: %s (%s) %+v", st.State, st.Error, st)
	}
	restoreRequest(t, u, "restore-imp", release.PhaseInstall, list[0].Name, nil)
	u.poll(ctx)
	if st := runRecord(t, u); st.State != release.StateSucceeded {
		t.Fatalf("restore: %s (%s)\n%v", st.State, st.Error, st.Log)
	}
	if strings.Contains(strings.Join(f.log, "\n"), "9.9.9") || f.saw("pull ") {
		t.Errorf("the archive's image was used: %v", f.log)
	}
	if img, _ := readEnv(filepath.Join(u.deployDir, ".env"), imageKey); img != oldImage {
		t.Errorf(".env image = %s", img)
	}
}

// A backup made before backups were marked as imported (by an older updater) still cannot name an image from another
// repository.
func TestRestoreRefusesAnImageFromAnotherRepository(t *testing.T) {
	u, f, _ := setup(t)
	ctx := context.Background()
	for i, img := range []string{foreignImage, "ghcr.io/someone/it-kajigger:1.3.0@sha256:" + strings.Repeat("3", 64), "ghcr.io/slopapalooza/it-kajigger:1.3.0"} {
		name, _, err := u.backup(ctx, func(string, ...any) {}, backupOpts{Kind: release.BackupManual, From: "1.3.0", Image: img, Live: true})
		must(t, err)
		restoreRequest(t, u, "foreign-"+string(rune('a'+i)), release.PhaseRestore, name, nil)
		u.poll(ctx)
		if st := status(t, u); st.State != release.StateFailed || !strings.Contains(st.Error, "not one of this deployment's release images") {
			t.Errorf("%s: %s (%s)", img, st.State, st.Error)
		}
		must(t, os.RemoveAll(filepath.Join(u.backupRoot(), name)))
	}
	if f.saw("pull ") || f.saw("stop ") {
		t.Errorf("a foreign image was pulled or the server touched: %v", f.log)
	}
}

// Copies and downloads wait for nothing between an update's preparation and its install: they are refused.
func TestCopyAndDownloadRefusedDuringAnUpdate(t *testing.T) {
	u, _, _ := setupSchedule(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	m := withOffsite(t, u)
	backupRequest(t, u, "b1", release.ActionBackup, "", "")
	tick(t, u)
	name := u.listBackups()[0].Name
	must(t, release.WriteJSON(u.deployDir, runFile, release.Status{RunID: "run-x", State: release.StatePrepared}, 0o600))
	backupRequest(t, u, "c1", release.ActionCopy, name, "")
	tick(t, u)
	if job := backupStatus(t, u).Jobs[0]; job.State != release.JobFailed || !strings.Contains(job.Error, "update is in progress") {
		t.Errorf("copy: %+v", job)
	}
	backupRequest(t, u, "0123456789abcdef0123456a", release.ActionDownload, name, "")
	tick(t, u)
	if job := backupStatus(t, u).Jobs[0]; job.State != release.JobFailed || !strings.Contains(job.Error, "update is in progress") {
		t.Errorf("download: %+v", job)
	}
	if len(m.names()) != 0 {
		t.Error("something was copied")
	}
}

// A backup damaged on disk since it was taken is not copied off-host as if it were good.
func TestCopyOfADamagedBackupFails(t *testing.T) {
	u, _, _ := setupSchedule(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	m := withOffsite(t, u)
	backupRequest(t, u, "b1", release.ActionBackup, "", "")
	tick(t, u)
	name := u.listBackups()[0].Name
	p := filepath.Join(u.backupRoot(), name, dataFile)
	raw, err := os.ReadFile(p)
	must(t, err)
	raw[len(raw)/2] ^= 1
	must(t, os.WriteFile(p, raw, 0o600))
	backupRequest(t, u, "c1", release.ActionCopy, name, "")
	tick(t, u)
	if job := backupStatus(t, u).Jobs[0]; job.State != release.JobFailed || !strings.Contains(job.Error, "changed or damaged") {
		t.Errorf("copy of a damaged backup: %+v", job)
	}
	if len(m.names()) != 0 {
		t.Errorf("a damaged backup was copied: %v", m.names())
	}
}

// The helper that replaces the updater gets the updater's own security options and Docker socket.
func TestSwapHelperRunsLikeTheUpdater(t *testing.T) {
	r := inspectRunner{json: `[{"Config":{"Labels":{"com.docker.compose.project":"itkj","com.docker.compose.project.config_files":"/opt/itkj/docker-compose.yml,/opt/itkj/docker-compose.override.yml"},"Image":"x"},
		"Mounts":[{"Source":"/opt/itkj","Destination":"/deploy"},{"Source":"/run/user/1000/docker.sock","Destination":"/var/run/docker.sock"}],
		"HostConfig":{"SecurityOpt":["label=disable"]}}]`}
	s, err := inspectSelf(context.Background(), r, "/deploy")
	must(t, err)
	if s.Socket != "/run/user/1000/docker.sock" || !slices.Equal(s.SecurityOpt, []string{"label=disable"}) || s.HostDir != "/opt/itkj" {
		t.Fatalf("inspected %+v", s)
	}
	d := &docker{project: s.Project, files: s.Files, securityOpt: s.SecurityOpt, socket: s.Socket}
	args := strings.Join(swapArgs(d, "itkj-updater-swap", "/opt/itkj", "ref"), " ")
	for _, want := range []string{"--security-opt label=disable", "-v /run/user/1000/docker.sock:/var/run/docker.sock", "-v /opt/itkj:/deploy",
		"ref swap-self -project itkj -files docker-compose.yml,docker-compose.override.yml"} {
		if !strings.Contains(args, want) {
			t.Errorf("swap command %q lacks %q", args, want)
		}
	}
	if strings.Contains(args, "--rm") {
		t.Error("the helper is removed when it ends, and its log with it")
	}
	// Without either, the defaults.
	args = strings.Join(swapArgs(&docker{project: "p"}, "p-updater-swap", "/opt/p", "ref"), " ")
	if strings.Contains(args, "--security-opt") || !strings.Contains(args, "-v /var/run/docker.sock:/var/run/docker.sock") {
		t.Errorf("default swap command %q", args)
	}
}

type inspectRunner struct{ json string }

func (r inspectRunner) Run(_ context.Context, _ []string, _ io.Reader, stdout io.Writer, _ string, _ ...string) error {
	_, err := io.WriteString(stdout, r.json)
	return err
}
