package app

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"kajigger/internal/httpx"
)

// Operating modes. MSP mode serves many client companies; single company mode serves one organization's own IT,
// with client switching, billing, and accounting turned off. The company is an ordinary clients row, so switching
// to MSP mode changes nothing in the data: that row becomes the first client.
const (
	ModeMSP    = "msp"
	ModeSingle = "single"
)

// Mode is the "mode" setting. An unset setting is MSP mode, so installs from before the setting keep working.
type Mode struct {
	Mode string `json:"mode"`
	// CompanyClientID is the client that is the company in single company mode (kept when switching to MSP mode,
	// so switching back picks the same one).
	CompanyClientID int64 `json:"company_client_id,omitempty"`
}

// Single reports whether single company mode is on.
func (m Mode) Single() bool { return m.Mode == ModeSingle }

// modeCacheTTL bounds how long another server instance's mode change takes to apply here.
const modeCacheTTL = 15 * time.Second

type modeCache struct {
	mu     sync.Mutex
	mode   Mode
	loaded time.Time
}

// GetMode returns the operating mode, cached for a few seconds (guards call it on every request). Without a
// database (unit tests) it is MSP mode. A failed read keeps the last known mode.
func (a *App) GetMode(ctx context.Context) Mode {
	if a.forcedMode != nil {
		return *a.forcedMode
	}
	a.modeCache.mu.Lock()
	defer a.modeCache.mu.Unlock()
	if a.DB == nil {
		return Mode{Mode: ModeMSP}
	}
	if !a.modeCache.loaded.IsZero() && time.Since(a.modeCache.loaded) < modeCacheTTL {
		return a.modeCache.mode
	}
	m := Mode{Mode: ModeMSP}
	if _, err := a.GetSetting(ctx, "mode", &m); err != nil {
		slog.Warn("read the operating mode", "err", err)
		if !a.modeCache.loaded.IsZero() {
			return a.modeCache.mode
		}
		return Mode{Mode: ModeMSP}
	}
	if m.Mode != ModeSingle {
		m.Mode = ModeMSP
	}
	a.modeCache.mode, a.modeCache.loaded = m, time.Now()
	return m
}

// SingleCompany reports whether single company mode is on.
func (a *App) SingleCompany(ctx context.Context) bool { return a.GetMode(ctx).Single() }

// SaveMode stores the operating mode and refreshes the cache at once.
func (a *App) SaveMode(ctx context.Context, m Mode) error {
	if err := a.SetSetting(ctx, "mode", m); err != nil {
		return err
	}
	a.modeCache.mu.Lock()
	a.modeCache.mode, a.modeCache.loaded = m, time.Now()
	a.modeCache.mu.Unlock()
	return nil
}

// SetModeForTest fixes the mode without a database (unit tests of the guards).
func (a *App) SetModeForTest(m Mode) { a.forcedMode = &m }

// ErrMSPOnly is what a feature that exists only in MSP mode answers in single company mode.
func ErrMSPOnly() *httpx.Error {
	return &httpx.Error{Status: http.StatusNotFound, Message: "this is turned off in single company mode", Code: "msp_only"}
}

// RequireMSP is middleware for routes that exist only in MSP mode (billing, accounting, client management).
// In single company mode they answer 404 with the code "msp_only", as if they were not there.
func (a *App) RequireMSP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.SingleCompany(r.Context()) {
			httpx.Fail(w, r, ErrMSPOnly())
			return
		}
		next.ServeHTTP(w, r)
	})
}
