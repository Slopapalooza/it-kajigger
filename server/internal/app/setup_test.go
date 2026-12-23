package app

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/config"
	"kajigger/internal/release"
)

func setupApp(t *testing.T) (*App, string) {
	t.Helper()
	dir := t.TempDir()
	return &App{Cfg: &config.Config{UpdateDir: dir, DataDir: t.TempDir()}}, dir
}

func has(t *testing.T, dir, name string) bool {
	t.Helper()
	ok, err := release.Exists(dir, name)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestSetupState(t *testing.T) {
	dir := t.TempDir()
	check := func(accounts bool, want SetupState) {
		t.Helper()
		if got, err := setupState(dir, accounts); err != nil || got != want {
			t.Errorf("accounts %v: %v, %v; want %v", accounts, got, err, want)
		}
	}
	check(false, SetupOpen)
	check(true, SetupComplete)
	if err := release.WriteJSON(dir, release.SetupDoneFile, release.SetupDone{}, 0o644); err != nil {
		t.Fatal(err)
	}
	check(true, SetupComplete)
	check(false, SetupClosed)
	// A record cut short still counts.
	if err := os.WriteFile(filepath.Join(dir, release.SetupDoneFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	check(false, SetupClosed)
	// A folder that is not there holds no record.
	if got, err := setupState(filepath.Join(dir, "none"), false); err != nil || got != SetupOpen {
		t.Errorf("no folder: %v, %v", got, err)
	}
}

func TestSetupCodeStaysTheSame(t *testing.T) {
	a, dir := setupApp(t)
	code, err := a.setupCode()
	if err != nil || !regexp.MustCompile(`^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$`).MatchString(code) {
		t.Fatalf("code %q, %v", code, err)
	}
	// The same after a restart, and for the command line.
	next := &App{Cfg: a.Cfg}
	if again, err := next.setupCode(); err != nil || again != code {
		t.Errorf("after a restart: %q, %v; want %q", again, err, code)
	}
	if shown, err := next.setupCodeForConsole(SetupOpen, false); err != nil || shown != code {
		t.Errorf("on the command line: %q, %v; want %q", shown, err, code)
	}
	for _, typed := range []string{code, strings.ToLower(code), strings.ReplaceAll(code, "-", ""), " " + strings.ReplaceAll(code, "-", " ") + "\n"} {
		if err := a.checkSetupCode(typed); err != nil {
			t.Errorf("%q refused: %v", typed, err)
		}
	}
	other := newSetupCode()
	for typed, want := range map[string]error{"": errSetupCodeMissing, " - ": errSetupCodeMissing, other: errSetupCodeWrong, code[:13]: errSetupCodeWrong, code + "2": errSetupCodeWrong} {
		if err := a.checkSetupCode(typed); !errors.Is(err, want) {
			t.Errorf("%q: %v; want %v", typed, err, want)
		}
	}
	if has(t, a.Cfg.DataDir, release.SetupCodeFile) || !has(t, dir, release.SetupCodeFile) {
		t.Error("the code belongs in the folder a restore leaves alone, not in the data folder")
	}
	// A file that cannot be read is replaced.
	if err := os.WriteFile(filepath.Join(dir, release.SetupCodeFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := a.setupCode()
	if err != nil || fresh == code {
		t.Fatalf("after a damaged file: %q, %v", fresh, err)
	}
	if err := a.checkSetupCode(fresh); err != nil {
		t.Error(err)
	}
	if err := a.checkSetupCode(code); err == nil {
		t.Error("the earlier code still works")
	}
}

// The server and the command line that make the code at the same moment end up with one code.
func TestSetupCodeMadeTwiceAtOnce(t *testing.T) {
	a, _ := setupApp(t)
	codes := make([]string, 16)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			own := &App{Cfg: a.Cfg}
			codes[i], _ = own.setupCode()
		}()
	}
	wg.Wait()
	for _, c := range codes {
		if err := a.checkSetupCode(c); err != nil {
			t.Fatalf("%q does not work: %v (%v)", c, err, codes)
		}
	}
}

// Without a folder to save it in, the code from the log works until the restart, also when the command line made another.
func TestSetupCodeThatCannotBeSaved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	a := &App{Cfg: &config.Config{UpdateDir: dir}}
	code, err := a.setupCode()
	if err == nil || code == "" {
		t.Fatalf("code %q, %v", code, err)
	}
	if err := a.checkSetupCode(code); err != nil {
		t.Fatal(err)
	}
	if _, err := (&App{Cfg: a.Cfg}).setupCodeForConsole(SetupOpen, false); err == nil {
		t.Error("the command line showed a code the server does not know")
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	shown, err := (&App{Cfg: a.Cfg}).setupCodeForConsole(SetupOpen, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{code, shown} {
		if err := a.checkSetupCode(c); err != nil {
			t.Errorf("%q: %v", c, err)
		}
	}
}

func TestReopeningTheFirstRunPage(t *testing.T) {
	a, dir := setupApp(t)
	code, _ := a.setupCode()
	a.CloseSetup("192.0.2.10")
	if has(t, dir, release.SetupCodeFile) {
		t.Error("the setup code was not used up")
	}
	rec, err := a.SetupRecord()
	if err != nil || rec == nil || rec.How != release.SetupAccount || rec.From != "192.0.2.10" || rec.At.IsZero() {
		t.Fatalf("record %+v, %v", rec, err)
	}

	if _, err := a.setupCodeForConsole(SetupClosed, false); !errors.Is(err, ErrSetupClosed) {
		t.Errorf("without --reopen: %v", err)
	}
	if _, err := a.setupCodeForConsole(SetupComplete, true); !errors.Is(err, ErrSetUp) {
		t.Errorf("a server with accounts: %v", err)
	}
	if !has(t, dir, release.SetupDoneFile) {
		t.Fatal("a refused command opened the page")
	}

	// While the updater restores, the page stays as it is. A run that stopped long ago does not hold it up.
	st := release.Status{RunID: "r1", State: release.StateInstalling, UpdatedAt: time.Now()}
	if err := release.WriteJSON(dir, release.StatusFile, st, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := a.setupCodeForConsole(SetupClosed, true); err == nil || !has(t, dir, release.SetupDoneFile) {
		t.Errorf("reopened during a restore (%v)", err)
	}
	st.UpdatedAt = time.Now().Add(-time.Hour)
	if err := release.WriteJSON(dir, release.StatusFile, st, 0o644); err != nil {
		t.Fatal(err)
	}
	next, err := a.setupCodeForConsole(SetupClosed, true)
	if err != nil || next == code {
		t.Fatalf("reopen: %q, %v", next, err)
	}
	if got, _ := setupState(dir, false); got != SetupOpen {
		t.Errorf("state after reopening: %v", got)
	}
	if err := a.checkSetupCode(next); err != nil {
		t.Error(err)
	}
	if err := a.checkSetupCode(code); err == nil {
		t.Error("the used code works again")
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// What each kind of server does when it starts.
func TestStartOfEachServer(t *testing.T) {
	t.Run("new", func(t *testing.T) {
		a, dir := setupApp(t)
		out := captureLog(t)
		a.prepareSetup(SetupOpen)
		if c := readSetupCode(dir); c == "" || !strings.Contains(out.String(), "setup_code="+c) {
			t.Errorf("the log does not show the code %q: %s", c, out)
		}
		if has(t, dir, release.SetupDoneFile) {
			t.Error("a new server counts as set up")
		}
	})
	t.Run("updated from a version without the record", func(t *testing.T) {
		a, dir := setupApp(t)
		a.prepareSetup(SetupComplete)
		if rec, _ := a.SetupRecord(); rec == nil || rec.How != release.SetupAccount {
			t.Errorf("record %+v", rec)
		}
		if has(t, dir, release.SetupCodeFile) {
			t.Error("a server with accounts has a setup code")
		}
	})
	t.Run("restored on the first-run page", func(t *testing.T) {
		a, dir := setupApp(t)
		code, _ := a.setupCode()
		done := release.SetupDone{How: release.SetupRestore, RunID: "r1"}
		if err := release.WriteJSON(dir, release.SetupDoneFile, done, 0o644); err != nil {
			t.Fatal(err)
		}
		a.prepareSetup(SetupComplete)
		if rec, _ := a.SetupRecord(); rec == nil || rec.RunID != "r1" {
			t.Errorf("the updater's record was replaced: %+v", rec)
		}
		if readSetupCode(dir) != code {
			t.Error("the code is gone, and the updater may still put the empty server back")
		}
	})
	t.Run("without accounts after it was set up", func(t *testing.T) {
		a, dir := setupApp(t)
		a.CloseSetup("")
		out := captureLog(t)
		a.prepareSetup(SetupClosed)
		if has(t, dir, release.SetupCodeFile) || strings.Contains(out.String(), "setup_code=") {
			t.Errorf("the page got a code: %s", out)
		}
		if !strings.Contains(out.String(), SetupCommand) {
			t.Errorf("the log does not say how to open the page again: %s", out)
		}
	})
	t.Run("no folder shared with an updater", func(t *testing.T) {
		data := t.TempDir()
		a := &App{Cfg: &config.Config{DataDir: data}}
		a.prepareSetup(SetupOpen)
		if readSetupCode(data) == "" {
			t.Error("no setup code in the data folder")
		}
	})
}
