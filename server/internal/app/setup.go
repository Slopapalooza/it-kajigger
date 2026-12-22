package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"kajigger/internal/config"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
)

// The first-run page (docs/self-update.md, section 11) creates the first administrator or restores a backup, before
// anyone can sign in. Two files next to the database decide who may use it:
//
//   - setup-code.json holds the setup code the page asks for. The server makes it while it has no accounts, writes it to
//     its log, and shows it with "kajigger setup-code", so only someone with access to the server can set it up.
//   - setup-done.json says that the server was set up. The page then stays closed, also when the database has no
//     accounts (it was replaced, restored, or emptied), until someone opens it again on the server's command line.
//
// Both are in the folder shared with the updater, which a restore leaves alone, unlike the database and the data folder.

// SetupHeader carries the setup code in the first-run page's requests.
const SetupHeader = "X-Setup-Code"

// SetupCommand shows the setup code, in the deployment folder on the server.
const SetupCommand = "docker compose exec kajigger /app/kajigger setup-code"

// SetupState says whether the first-run page works.
type SetupState int

const (
	// SetupOpen: the server has no accounts, and the page works with the setup code.
	SetupOpen SetupState = iota
	// SetupComplete: the server has accounts.
	SetupComplete
	// SetupClosed: the server has no accounts, but it was set up before.
	SetupClosed
)

// What the first-run page's requests are told when they are refused.
var (
	ErrSetUp = &httpx.Error{Status: http.StatusConflict, Code: "set_up", Message: "This server is set up already. Sign in."}

	ErrSetupClosed = &httpx.Error{Status: http.StatusConflict, Code: "setup_closed",
		Message: "This server was set up before, but it has no accounts now. To set it up again, run this in the deployment folder on the server: " + SetupCommand}

	errSetupCodeMissing = &httpx.Error{Status: http.StatusForbidden, Code: "setup_code",
		Message: "Enter this server's setup code. It is in the server's log; to see it, run this in the deployment folder on the server: " + SetupCommand}
	errSetupCodeWrong = &httpx.Error{Status: http.StatusForbidden, Code: "setup_code",
		Message: "This is not this server's setup code. To see the code, run this in the deployment folder on the server: " + SetupCommand}
)

// setupGate keeps the setup code in memory while it cannot be saved, so that the code in the log still works.
type setupGate struct {
	mu      sync.Mutex
	unsaved string
}

// setupDir is the folder of the two files: the one shared with the updater, or the data folder where there is none.
func setupDir(cfg *config.Config) string {
	if cfg.UpdateDir != "" {
		return cfg.UpdateDir
	}
	return cfg.DataDir
}

// SetupState reads whether the first-run page works right now.
func (a *App) SetupState(ctx context.Context) (SetupState, error) {
	var accounts bool
	if err := a.DB.QueryRow(ctx, `select exists(select 1 from users)`).Scan(&accounts); err != nil {
		return SetupClosed, err
	}
	return setupState(setupDir(a.Cfg), accounts)
}

func setupState(dir string, accounts bool) (SetupState, error) {
	if accounts {
		return SetupComplete, nil
	}
	done, err := release.Exists(dir, release.SetupDoneFile)
	if err != nil {
		return SetupClosed, fmt.Errorf("read whether this server was set up: %w", err)
	}
	if done {
		return SetupClosed, nil
	}
	return SetupOpen, nil
}

// CheckSetup refuses a first-run page request unless the page is open and the request carries the setup code.
func (a *App) CheckSetup(r *http.Request) error {
	state, err := a.SetupState(r.Context())
	if err != nil {
		return err
	}
	switch state {
	case SetupComplete:
		return ErrSetUp
	case SetupClosed:
		return ErrSetupClosed
	}
	return a.checkSetupCode(r.Header.Get(SetupHeader))
}

func (a *App) checkSetupCode(given string) error {
	given = normalizeSetupCode(given)
	if given == "" {
		return errSetupCodeMissing
	}
	code, _ := a.setupCode()
	a.setup.mu.Lock()
	unsaved := a.setup.unsaved
	a.setup.mu.Unlock()
	for _, want := range []string{code, unsaved} {
		if want != "" && subtle.ConstantTimeCompare([]byte(given), []byte(normalizeSetupCode(want))) == 1 {
			return nil
		}
	}
	return errSetupCodeWrong
}

// setupCode returns the setup code, and makes one when there is none. With an error, the code could not be saved: it
// works until the server restarts, and only the log shows it.
func (a *App) setupCode() (string, error) {
	a.setup.mu.Lock()
	defer a.setup.mu.Unlock()
	dir := setupDir(a.Cfg)
	if c := readSetupCode(dir); c != "" {
		return c, nil
	}
	if a.setup.unsaved == "" {
		a.setup.unsaved = newSetupCode()
	}
	code := release.SetupCode{Code: a.setup.unsaved, CreatedAt: time.Now().UTC()}
	if err := release.CreateJSON(dir, release.SetupCodeFile, code, 0o600); err != nil {
		// The command line may have made one at the same moment: then that is the code.
		if c := readSetupCode(dir); c != "" {
			return c, nil
		}
		// A file that cannot be read, or a file system without hard links.
		if err := release.WriteJSON(dir, release.SetupCodeFile, code, 0o600); err != nil {
			return code.Code, err
		}
	}
	a.setup.unsaved = ""
	return code.Code, nil
}

func readSetupCode(dir string) string {
	var c release.SetupCode
	if found, err := release.ReadJSON(dir, release.SetupCodeFile, &c); err != nil || !found || len(normalizeSetupCode(c.Code)) != setupCodeLen {
		return ""
	}
	return c.Code
}

// setupCodeLetters leaves out 0, O, 1, and I, which look alike in a terminal. Twelve of the 32 are 60 bits: far too
// many to try over the network.
const (
	setupCodeLetters = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	setupCodeLen     = 12
)

// newSetupCode makes a code such as K7QF-9XWM-3TNP.
func newSetupCode() string {
	raw := make([]byte, setupCodeLen)
	_, _ = rand.Read(raw) // never fails (crypto/rand)
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(setupCodeLetters[int(c)%len(setupCodeLetters)])
	}
	return b.String()
}

// normalizeSetupCode takes a code as typed: any case, with or without the dashes.
func normalizeSetupCode(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, strings.ToUpper(s))
}

// CloseSetup records that the server has its first account, which uses the setup code up and closes the first-run page.
// from is the address the page was used from.
func (a *App) CloseSetup(from string) {
	dir := setupDir(a.Cfg)
	done := release.SetupDone{How: release.SetupAccount, At: time.Now().UTC(), From: from}
	if err := release.WriteJSON(dir, release.SetupDoneFile, done, 0o644); err != nil {
		// The accounts keep the page closed; the next start tries again.
		slog.Warn("could not record that this server is set up", "err", err)
	}
	a.dropSetupCode()
}

func (a *App) dropSetupCode() {
	a.setup.mu.Lock()
	defer a.setup.mu.Unlock()
	a.setup.unsaved = ""
	_ = os.Remove(filepath.Join(setupDir(a.Cfg), release.SetupCodeFile))
}

// PrepareSetup runs at startup, before the server serves requests. A server with accounts is recorded as set up (one
// updated from a version without that record, or restored by hand). One without accounts gets a setup code, which goes
// to the log.
func (a *App) PrepareSetup(ctx context.Context) {
	state, err := a.SetupState(ctx)
	if err != nil {
		slog.Error("check whether this server is set up", "err", err)
		return
	}
	a.prepareSetup(state)
}

func (a *App) prepareSetup(state SetupState) {
	switch state {
	case SetupComplete:
		dir := setupDir(a.Cfg)
		done, err := a.SetupRecord()
		if err != nil {
			slog.Warn("read how this server was set up", "err", err)
			return
		}
		if done == nil {
			a.CloseSetup("")
		} else if done.How != release.SetupRestore {
			// After a restore the updater deletes the code: until then it may put the empty server back, whose page asks
			// for the same code.
			if left, _ := release.Exists(dir, release.SetupCodeFile); left {
				a.dropSetupCode()
			}
		}
	case SetupClosed:
		slog.Warn("This server has no accounts, but it was set up before, so its first-run page stays closed. To set it up again, run in the deployment folder: " + SetupCommand)
	case SetupOpen:
		code, err := a.setupCode()
		if err != nil {
			slog.Warn("could not save the setup code; it works until the server restarts", "err", err)
		}
		slog.Info("This server has no accounts yet. Open its address and enter the setup code to create the first administrator or restore a backup.",
			"setup_code", code, "address", a.PublicURL())
	}
}

// SetupRecord returns how the server was set up, or nil when that is not recorded.
func (a *App) SetupRecord() (*release.SetupDone, error) {
	dir := setupDir(a.Cfg)
	exists, err := release.Exists(dir, release.SetupDoneFile)
	if err != nil || !exists {
		return nil, err
	}
	var d release.SetupDone
	if _, err := release.ReadJSON(dir, release.SetupDoneFile, &d); err != nil {
		slog.Warn("the record of how this server was set up cannot be read", "err", err)
		return &release.SetupDone{}, nil // it still counts
	}
	return &d, nil
}

// SetupCodeForConsole returns the setup code for the command line. With reopen, it opens the first-run page of a server
// that was set up before but has no accounts now, with a new code.
func (a *App) SetupCodeForConsole(ctx context.Context, reopen bool) (string, error) {
	state, err := a.SetupState(ctx)
	if err != nil {
		return "", err
	}
	return a.setupCodeForConsole(state, reopen)
}

func (a *App) setupCodeForConsole(state SetupState, reopen bool) (string, error) {
	switch {
	case state == SetupComplete:
		return "", ErrSetUp
	case state == SetupClosed && !reopen:
		return "", ErrSetupClosed
	case state == SetupClosed:
		if a.updaterAtWork() {
			return "", errors.New("the updater is working on this server; try again when it has finished")
		}
		// The new code first, so the page never opens with a code from before.
		a.dropSetupCode()
	}
	code, err := a.setupCode()
	if err != nil {
		return "", fmt.Errorf("save the setup code: %w", err)
	}
	if state == SetupClosed {
		if err := os.Remove(filepath.Join(setupDir(a.Cfg), release.SetupDoneFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	return code, nil
}

// updaterAtWork reports whether an update or restore is running, by the updater's status file. The updater writes it
// every 20 seconds while it works, so an old one is of a run that stopped halfway.
func (a *App) updaterAtWork() bool {
	if a.Cfg.UpdateDir == "" {
		return false
	}
	var st release.Status
	found, err := release.ReadJSON(a.Cfg.UpdateDir, release.StatusFile, &st)
	return err == nil && found && st.RunID != "" && !release.Terminal(st.State) && time.Since(st.UpdatedAt) < 2*time.Minute
}
