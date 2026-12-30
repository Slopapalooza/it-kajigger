package updater

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/release"
)

// fakeDocker stands in for the Docker CLI: it records commands and plays the server, which reports its version
// (from .env) in server.json when started, with failed migrations for the versions in bad.
type fakeDocker struct {
	t         *testing.T
	updateDir string
	deployDir string
	dataDir   string
	bad       map[string]bool
	mu        sync.Mutex
	log       []string
	// maint is what the maintenance query answers ("0" off, "1" on); failDump makes pg_dump fail.
	maint    string
	failDump bool
	server   string // the server container's state ("running" unless set)
	// noImage makes docker image inspect fail (the image is not on the host).
	noImage bool
	// failNextUp makes the next server start fail its migrations (once).
	failNextUp bool
	// rows is what the first-run emptiness check counts in users, clients, devices, and tickets ("0" unless set).
	rows string
	// admins is how many active administrators the restored database has ("1" unless set).
	admins string
}

func (f *fakeDocker) record(s string) {
	f.mu.Lock()
	f.log = append(f.log, s)
	f.mu.Unlock()
}

func (f *fakeDocker) saw(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, l := range f.log {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

func (f *fakeDocker) Run(_ context.Context, _ []string, stdin io.Reader, stdout io.Writer, name string, args ...string) error {
	if stdout == nil {
		stdout = io.Discard
	}
	if stdin != nil {
		_, _ = io.Copy(io.Discard, stdin)
	}
	if name != "docker" || len(args) == 0 {
		return fmt.Errorf("unexpected command %s", name)
	}
	if args[0] == "compose" {
		rest := args[7:] // compose -p P --project-directory D -f F
		switch {
		case rest[0] == "exec":
			script := rest[len(rest)-1]
			f.mu.Lock()
			maint, failDump := f.maint, f.failDump
			f.mu.Unlock()
			switch {
			case strings.Contains(script, testDBSuffix):
				switch {
				case strings.Contains(script, "pg_restore"):
					f.record("test restore")
				case strings.Contains(script, "select"):
					fmt.Fprintln(stdout, "250|0190_file_library.sql")
				case strings.Contains(script, "create database"):
					f.record("scratch created")
				case strings.Contains(script, "drop database"):
					f.record("scratch dropped")
				}
			case strings.Contains(script, "key = 'maintenance'"):
				fmt.Fprintln(stdout, nonEmpty(maint, "0"))
			case strings.Contains(script, "from users u join roles r"):
				f.mu.Lock()
				admins := f.admins
				f.mu.Unlock()
				f.record("administrators counted")
				fmt.Fprintln(stdout, nonEmpty(admins, "1"))
			case strings.Contains(script, "from users"):
				f.mu.Lock()
				rows := f.rows
				f.mu.Unlock()
				fmt.Fprintln(stdout, nonEmpty(rows, "0"))
			case strings.Contains(script, "df -Pk"):
				fmt.Fprintln(stdout, "104857600")
			case strings.Contains(script, "schema_migrations"):
				fmt.Fprintln(stdout, "123456|0190_file_library.sql")
			case strings.Contains(script, "pg_database_size"):
				fmt.Fprintln(stdout, "123456")
			case strings.Contains(script, "pg_dump"):
				if failDump {
					return errors.New("pg_dump: connection refused")
				}
				f.record("dump")
				fmt.Fprint(stdout, "PGDMP-fake-dump")
			case strings.Contains(script, "pg_restore -l"):
			case strings.Contains(script, "drop database"):
				f.record("drop database")
			case strings.Contains(script, "pg_restore"):
				f.record("restore database")
			default:
				return fmt.Errorf("unexpected script %q", script)
			}
		case rest[0] == "up":
			img, _ := readEnv(filepath.Join(f.deployDir, ".env"), imageKey)
			v := imageVersion(img)
			f.record("up " + v)
			if slices.Contains(rest, "--force-recreate") {
				f.record("recreated " + v)
			}
			if key, _ := readEnv(filepath.Join(f.deployDir, ".env"), masterKeyName); key != "" {
				f.record("started with key " + key[:4])
			}
			if closed, _ := release.Exists(f.updateDir, release.SetupDoneFile); closed {
				f.record("started with the first-run page closed")
			} else {
				f.record("started with the first-run page open")
			}
			f.mu.Lock()
			failOnce := f.failNextUp
			f.failNextUp = false
			f.mu.Unlock()
			info := release.Server{Version: v, StartedAt: time.Now(), Migrations: "ok"}
			if f.bad[v] || failOnce {
				info.Migrations, info.Error = "failed", "relation already exists"
				// A failed new version also changes files, which the rollback must undo.
				_ = os.WriteFile(filepath.Join(f.dataDir, "note.txt"), []byte("changed by "+v), 0o600)
			}
			return release.WriteJSON(f.updateDir, release.ServerFile, info, 0o644)
		case rest[0] == "stop" || rest[0] == "rm":
			f.record(rest[0] + " " + rest[len(rest)-1])
		case rest[0] == "ps":
			fmt.Fprintln(stdout, "abc123")
		default:
			return fmt.Errorf("unexpected compose %v", rest)
		}
		return nil
	}
	switch args[0] {
	case "inspect":
		f.mu.Lock()
		state := nonEmpty(f.server, "running")
		f.mu.Unlock()
		fmt.Fprintln(stdout, state+" 0")
	case "image":
		f.mu.Lock()
		missing := f.noImage
		f.mu.Unlock()
		if missing {
			return errors.New("No such image")
		}
	case "pull":
		f.record("pull " + args[len(args)-1])
	case "version":
		fmt.Fprintln(stdout, "27.5.1")
	case "login", "rm":
	case "run":
		f.record("run helper")
	default:
		return fmt.Errorf("unexpected docker %v", args)
	}
	return nil
}

const oldImage = "ghcr.io/slopapalooza/it-kajigger:1.3.0@sha256:1111111111111111111111111111111111111111111111111111111111111111"

func setup(t *testing.T) (*Updater, *fakeDocker, string) {
	t.Helper()
	root := t.TempDir()
	dirs := map[string]string{}
	for _, n := range []string{"update", "deploy", "data"} {
		dirs[n] = filepath.Join(root, n)
		if err := os.MkdirAll(dirs[n], 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := "# settings\nPOSTGRES_PASSWORD=secret\nKAJIGGER_IMAGE=" + oldImage + "\nKAJIGGER_UPDATER_IMAGE=ghcr.io/slopapalooza/it-kajigger-updater:1.3.0@sha256:" + strings.Repeat("2", 64) + "\n"
	must(t, os.WriteFile(filepath.Join(dirs["deploy"], ".env"), []byte(env), 0o600))
	must(t, os.WriteFile(filepath.Join(dirs["deploy"], "docker-compose.yml"), []byte("services: {}\n"), 0o644))
	must(t, os.MkdirAll(filepath.Join(dirs["data"], "agents"), 0o750))
	must(t, os.WriteFile(filepath.Join(dirs["data"], "agents", "build.bin"), []byte("binary"), 0o640))
	must(t, os.WriteFile(filepath.Join(dirs["data"], "note.txt"), []byte("original"), 0o600))

	pub, seed, err := release.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDocker{t: t, updateDir: dirs["update"], deployDir: dirs["deploy"], dataDir: dirs["data"], bad: map[string]bool{}}
	u := &Updater{run: f, updateDir: dirs["update"], deployDir: dirs["deploy"], dataDir: dirs["data"], hostDir: "/srv/it-kajigger/deploy",
		pubKey: pub, started: time.Now(), pickupEvery: 5 * time.Millisecond, healthTimeout: 5 * time.Second, stableFor: 5 * time.Millisecond,
		prepareWait: time.Minute, httpGet: func(context.Context, string) (int, error) { return 200, nil },
		free: func(string) (int64, error) { return 100 << 30, nil }, clock: time.Now}
	u.d = &docker{run: f, project: "it-kajigger", deployDir: dirs["deploy"], hostDir: u.hostDir}
	u.loadBackupState()
	return u, f, seed
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func request(t *testing.T, u *Updater, seed, runID, phase, ver string) {
	t.Helper()
	m := release.Manifest{Version: ver, Image: "ghcr.io/slopapalooza/it-kajigger", Digest: "sha256:" + strings.Repeat("a", 64),
		UpdaterImage: "ghcr.io/slopapalooza/it-kajigger-updater", UpdaterDigest: "sha256:" + strings.Repeat("b", 64)}
	raw, _ := json.Marshal(m)
	sig, err := release.Sign(raw, seed)
	must(t, err)
	must(t, release.WriteJSON(u.updateDir, release.RequestFile, release.Request{RunID: runID, Phase: phase, Manifest: string(raw),
		Signature: sig, RequestedBy: "Test Admin", RequestedAt: time.Now(), RegistryToken: "token", KeepBackups: 2}, 0o600))
}

func status(t *testing.T, u *Updater) release.Status {
	t.Helper()
	var st release.Status
	found, err := release.ReadJSON(u.updateDir, release.StatusFile, &st)
	if err != nil || !found {
		t.Fatalf("no status: %v", err)
	}
	return st
}

func TestUpdateSucceeds(t *testing.T) {
	u, f, seed := setup(t)
	ctx := context.Background()
	request(t, u, seed, "run-1", release.PhasePrepare, "1.4.0")
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StatePrepared {
		t.Fatalf("after prepare: %s (%s)", st.State, st.Error)
	}
	if _, err := os.Stat(filepath.Join(u.updateDir, release.RequestFile)); !os.IsNotExist(err) {
		t.Error("the request (with its registry token) was left on disk")
	}
	if !f.saw("pull ghcr.io/slopapalooza/it-kajigger:1.4.0@sha256:") || !f.saw("pull ghcr.io/slopapalooza/it-kajigger-updater:1.4.0@sha256:") {
		t.Errorf("images not pulled by digest: %v", f.log)
	}
	if f.saw("up ") {
		t.Fatal("prepare must not touch the running server")
	}

	request(t, u, seed, "run-1", release.PhaseInstall, "1.4.0")
	u.poll(ctx)
	st = status(t, u)
	if st.State != release.StateSucceeded {
		t.Fatalf("after install: %s (%s)\n%v", st.State, st.Error, st.Log)
	}
	img, _ := readEnv(filepath.Join(u.deployDir, ".env"), imageKey)
	if imageVersion(img) != "1.4.0" {
		t.Errorf(".env image = %s", img)
	}
	if pw, _ := readEnv(filepath.Join(u.deployDir, ".env"), "POSTGRES_PASSWORD"); pw != "secret" {
		t.Error("other .env lines were not kept")
	}
	if !strings.HasPrefix(st.BackupDir, "/srv/it-kajigger/deploy/backups/") {
		t.Errorf("backup dir %q is not a host path", st.BackupDir)
	}
	backups := u.listBackups()
	if len(backups) != 1 || backups[0].From != "1.3.0" || backups[0].To != "1.4.0" || backups[0].Kind != release.BackupUpdate || backups[0].VerifiedAt == nil {
		t.Fatalf("backups = %+v", backups)
	}
	for _, n := range []string{dumpFile, dataFile, backupMeta} {
		if _, err := os.Stat(filepath.Join(u.backupRoot(), backups[0].Name, n)); err != nil {
			t.Errorf("backup lacks %s", n)
		}
	}
	upd, _ := readEnv(filepath.Join(u.deployDir, ".env"), updaterImageKey)
	if imageVersion(upd) != "1.4.0" || !f.saw("run helper") {
		t.Errorf("updater not handed over: %s %v", upd, f.log)
	}
	if f.saw("restore") {
		t.Error("a successful update must not restore anything")
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	u, f, seed := setup(t)
	f.bad["1.4.0"] = true
	ctx := context.Background()
	request(t, u, seed, "run-2", release.PhasePrepare, "1.4.0")
	u.poll(ctx)
	request(t, u, seed, "run-2", release.PhaseInstall, "1.4.0")
	u.poll(ctx)
	st := status(t, u)
	if st.State != release.StateRolledBack {
		t.Fatalf("state %s (%s)\n%v", st.State, st.Error, st.Log)
	}
	if !strings.Contains(st.Error, "migration") {
		t.Errorf("error does not say why: %s", st.Error)
	}
	if !f.saw("drop database") || !f.saw("restore database") || !f.saw("up 1.3.0") {
		t.Errorf("rollback steps missing: %v", f.log)
	}
	img, _ := readEnv(filepath.Join(u.deployDir, ".env"), imageKey)
	if img != oldImage {
		t.Errorf(".env image after rollback = %s", img)
	}
	note, _ := os.ReadFile(filepath.Join(u.dataDir, "note.txt"))
	if string(note) != "original" {
		t.Errorf("data folder not restored: note.txt = %q", note)
	}
	if b, _ := os.ReadFile(filepath.Join(u.dataDir, "agents", "build.bin")); string(b) != "binary" {
		t.Error("data folder not restored: agents/build.bin")
	}
	if f.saw("run helper") {
		t.Error("the updater must not replace itself after a rollback")
	}
}

func TestNoDowngradeAndNoForeignSignature(t *testing.T) {
	u, f, seed := setup(t)
	ctx := context.Background()
	request(t, u, seed, "run-3", release.PhasePrepare, "1.2.0")
	u.poll(ctx)
	if st := status(t, u); st.State != release.StateFailed || !strings.Contains(st.Error, "not newer") {
		t.Fatalf("downgrade: %s (%s)", st.State, st.Error)
	}
	_, otherSeed, _ := release.GenerateKey()
	request(t, u, otherSeed, "run-4", release.PhasePrepare, "9.0.0")
	u.poll(ctx)
	if st := status(t, u); st.State != release.StateFailed || !strings.Contains(st.Error, "signature") {
		t.Fatalf("foreign key: %s (%s)", st.State, st.Error)
	}
	if f.saw("pull") {
		t.Error("nothing may be downloaded for a refused release")
	}
}

func TestCancelAfterPrepare(t *testing.T) {
	u, f, seed := setup(t)
	ctx := context.Background()
	request(t, u, seed, "run-5", release.PhasePrepare, "1.4.0")
	u.poll(ctx)
	request(t, u, seed, "run-5", release.PhaseCancel, "1.4.0")
	u.poll(ctx)
	if st := status(t, u); st.State != release.StateCanceled {
		t.Fatalf("state %s", st.State)
	}
	// An install request for a canceled run is ignored.
	request(t, u, seed, "run-5", release.PhaseInstall, "1.4.0")
	u.poll(ctx)
	if f.saw("up ") {
		t.Error("a canceled run was installed")
	}
}

func TestRecoverAfterRestartWhileInstalling(t *testing.T) {
	u, f, seed := setup(t)
	ctx := context.Background()
	request(t, u, seed, "run-6", release.PhasePrepare, "1.4.0")
	u.poll(ctx)
	request(t, u, seed, "run-6", release.PhaseInstall, "1.4.0")
	f.bad["1.4.0"] = false
	u.poll(ctx)
	// Pretend the updater died right after switching: status back to verifying, .env on the new image.
	st := status(t, u)
	st.State = release.StateVerifying
	st.Steps = st.Steps[:len(st.Steps)-2] // died before the health check finished
	must(t, release.WriteJSON(u.deployDir, runFile, st, 0o600))
	u.cur = nil
	u.recoverRun(ctx)
	if got := status(t, u); got.State != release.StateRolledBack {
		t.Fatalf("recovery: %s (%s)", got.State, got.Error)
	}
	img, _ := readEnv(filepath.Join(u.deployDir, ".env"), imageKey)
	if img != oldImage {
		t.Errorf(".env image after recovery = %s", img)
	}
}

func TestEnvAndRefs(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	must(t, os.WriteFile(p, []byte("A=1\nKAJIGGER_IMAGE=old\n# KAJIGGER_IMAGE=commented\nB='x y'\n"), 0o600))
	must(t, setEnv(p, "KAJIGGER_IMAGE", "new"))
	must(t, setEnv(p, "C", "3"))
	raw, _ := os.ReadFile(p)
	if string(raw) != "A=1\nKAJIGGER_IMAGE=new\n# KAJIGGER_IMAGE=commented\nB='x y'\nC=3\n" {
		t.Errorf(".env = %q", raw)
	}
	if v, _ := readEnv(p, "B"); v != "x y" {
		t.Errorf("B = %q", v)
	}
	for ref, want := range map[string]string{
		"ghcr.io/a/b:1.2.3@sha256:abc": "1.2.3", "localhost:5097/b:2.0.0@sha256:abc": "2.0.0", "localhost:5097/b": "", "b": "",
	} {
		if got := imageVersion(ref); got != want {
			t.Errorf("imageVersion(%s) = %q", ref, got)
		}
	}
	for ref, want := range map[string]string{"ghcr.io/a/b": "ghcr.io", "localhost:5097/b": "localhost:5097", "library/postgres": "docker.io"} {
		if got := registryOf(ref); got != want {
			t.Errorf("registryOf(%s) = %q", ref, got)
		}
	}
}

func TestTarRoundTripAndEscapes(t *testing.T) {
	src := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(src, "sub"), 0o750))
	must(t, os.WriteFile(filepath.Join(src, "sub", "ok.txt"), []byte("ok"), 0o600))
	arch := filepath.Join(t.TempDir(), "a.tar.gz")
	if _, err := tarDir(src, arch, false); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	must(t, untar(arch, dst))
	if b, _ := os.ReadFile(filepath.Join(dst, "sub", "ok.txt")); string(b) != "ok" {
		t.Error("round trip failed")
	}

	evil := filepath.Join(t.TempDir(), "evil.tar.gz")
	out, err := os.Create(evil)
	must(t, err)
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	must(t, tw.WriteHeader(&tar.Header{Name: "../escaped.txt", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg}))
	_, _ = tw.Write([]byte("x"))
	must(t, tw.Close())
	must(t, gz.Close())
	must(t, out.Close())
	target := t.TempDir()
	if err := untar(evil, filepath.Join(target, "data")); err == nil {
		t.Error("an entry outside the data folder was accepted")
	}
	if _, err := os.Stat(filepath.Join(target, "escaped.txt")); err == nil {
		t.Error("a file was written outside the data folder")
	}
}

// Client exports and their keys are deleted after a few days; a copy in a backup would be kept much longer.
func TestBackupsLeaveClientExportsOut(t *testing.T) {
	src := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(src, "exports"), 0o750))
	must(t, os.MkdirAll(filepath.Join(src, "files", "exports"), 0o750))
	must(t, os.WriteFile(filepath.Join(src, "exports", "secret"), []byte("12345"), 0o600))
	must(t, os.WriteFile(filepath.Join(src, "files", "exports", "kept"), []byte("123"), 0o600))
	if n, err := dirSize(src); err != nil || n != 3 {
		t.Errorf("dirSize = %d, %v; want 3", n, err)
	}
	arch := filepath.Join(t.TempDir(), "a.tar.gz")
	if _, err := tarDir(src, arch, false); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	must(t, untar(arch, dst))
	if _, err := os.Stat(filepath.Join(dst, "exports")); err == nil {
		t.Error("the exports are in the backup")
	}
	if _, err := os.Stat(filepath.Join(dst, "files", "exports", "kept")); err != nil {
		t.Error("another folder named exports is missing from the backup")
	}
}

// The server can write the update volume, so a status.json it planted there must not steer the updater.
func TestRecoverIgnoresStatusInTheUpdateVolume(t *testing.T) {
	u, f, _ := setup(t)
	planted := release.Status{RunID: "planted", State: release.StateInstalling, FromImage: "evil.example/x:1.0.0",
		BackupDir: "/srv/it-kajigger/deploy/backups/old", Steps: []release.StepLog{{Step: release.StepInstall, State: "running"}}}
	must(t, release.WriteJSON(u.updateDir, release.StatusFile, planted, 0o644))
	u.recoverRun(context.Background())
	if f.saw("drop database") || f.saw("up ") {
		t.Fatal("a planted status.json made the updater roll back")
	}
}

// docker stop during the health check: the run stays unfinished and is rolled back when the updater starts again,
// instead of ending as "rollback failed" with nothing rolled back.
func TestStopDuringInstallRollsBackOnRestart(t *testing.T) {
	u, f, seed := setup(t)
	request(t, u, seed, "run-7", release.PhasePrepare, "1.4.0")
	u.poll(context.Background())
	request(t, u, seed, "run-7", release.PhaseInstall, "1.4.0")
	ctx, cancel := context.WithCancel(context.Background())
	u.healthTimeout = time.Minute
	u.httpGet = func(context.Context, string) (int, error) { cancel(); return 0, errors.New("stopping") }
	u.poll(ctx)
	if got := status(t, u); release.Terminal(got.State) {
		t.Fatalf("after a stop the run is %s (%s); it must stay unfinished", got.State, got.Error)
	}
	u.cur = nil
	u.httpGet = func(context.Context, string) (int, error) { return 200, nil }
	u.recoverRun(context.Background())
	if got := status(t, u); got.State != release.StateRolledBack {
		t.Fatalf("recovery: %s (%s)", got.State, got.Error)
	}
	if !f.saw("restore database") {
		t.Error("the backup was not restored")
	}
}

func TestRecoverAfterHealthyFinishesAsSucceeded(t *testing.T) {
	u, f, seed := setup(t)
	ctx := context.Background()
	request(t, u, seed, "run-8", release.PhasePrepare, "1.4.0")
	u.poll(ctx)
	request(t, u, seed, "run-8", release.PhaseInstall, "1.4.0")
	u.poll(ctx)
	st := status(t, u)
	st.State = release.StateVerifying // died during clean-up, after the health check passed
	must(t, release.WriteJSON(u.deployDir, runFile, st, 0o600))
	u.cur = nil
	u.recoverRun(ctx)
	if got := status(t, u); got.State != release.StateSucceeded {
		t.Fatalf("recovery: %s (%s)", got.State, got.Error)
	}
	if f.saw("restore database") {
		t.Error("a healthy update was rolled back")
	}
}

func TestUntarRefusesWritingThroughSymlinks(t *testing.T) {
	outside := t.TempDir()
	evil := filepath.Join(t.TempDir(), "link.tar.gz")
	out, err := os.Create(evil)
	must(t, err)
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	must(t, tw.WriteHeader(&tar.Header{Name: "d", Linkname: outside, Typeflag: tar.TypeSymlink}))
	must(t, tw.WriteHeader(&tar.Header{Name: "d/owned.txt", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg}))
	_, _ = tw.Write([]byte("x"))
	must(t, tw.Close())
	must(t, gz.Close())
	must(t, out.Close())
	err = untar(evil, t.TempDir())
	if err != nil && strings.Contains(err.Error(), "privilege") {
		t.Skip("this system does not allow creating symlinks")
	}
	if err == nil {
		t.Error("an entry under a symlink that leaves the data folder was accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "owned.txt")); err == nil {
		t.Error("a file was written through a symlink outside the data folder")
	}
}

func TestSetEnvRefusesLineBreaks(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env")
	must(t, os.WriteFile(p, []byte("A=1\n"), 0o600))
	if err := setEnv(p, "KAJIGGER_IMAGE", "x\nPOSTGRES_PASSWORD=owned"); err == nil {
		t.Error("a value with a line break was written to .env")
	}
}
