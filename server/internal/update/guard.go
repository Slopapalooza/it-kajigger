package update

import (
	"log/slog"
	"net/http"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

// Requests that still work in maintenance mode besides reads: signing in and out (an administrator may need to
// sign in to end maintenance) and ending maintenance itself.
var allowedInMaintenance = map[string]bool{
	"POST /api/v1/auth/login":           true,
	"POST /api/v1/auth/logout":          true,
	"POST /api/v1/system/maintenance":   true,
	"DELETE /api/v1/system/maintenance": true,
}

// MaintenanceGuard refuses changes while maintenance mode is on: every write anywhere (technician API, client
// portal, payment and webhook endpoints, agent and remote access reports) and new agent sessions get 503 with
// code "maintenance". Agents treat that as "try again later" and keep final job results until they reconnect. Changes
// it lets through are counted, so an update waits for those still running before it backs up (beginInstall).
func MaintenanceGuard(a *app.App) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if allowed(r) {
				next.ServeHTTP(w, r)
				return
			}
			done, info := a.Maint.Begin()
			if info == nil {
				if r.Method == http.MethodGet {
					done() // an agent session lasts for days; maintenance mode closes it (rmm.MountAgent)
				} else {
					defer done()
				}
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Retry-After", "120")
			httpx.JSON(w, http.StatusServiceUnavailable, &httpx.Error{Code: "maintenance",
				Message: "IT-Kajigger is in maintenance mode (" + info.Reason + "), so nothing can be changed right now. " +
					"It ends by " + info.EndsAt.UTC().Format("15:04 UTC") + " at the latest."})
		})
	}
}

func allowed(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		// A new agent session is a stream of writes: hold agents off.
		return r.URL.Path != "/agent/v1/ws"
	}
	return allowedInMaintenance[r.Method+" "+r.URL.Path]
}

// WriteServerInfo tells the updater how this server started: its version and whether the migrations ran. Without
// an update folder it does nothing.
func WriteServerInfo(dir, schema string, migrationErr error) {
	if dir == "" {
		return
	}
	info := release.Server{Version: version.Version, StartedAt: time.Now(), Migrations: "ok", Schema: schema}
	if migrationErr != nil {
		info.Migrations, info.Error = "failed", migrationErr.Error()
	}
	if err := release.WriteJSON(dir, release.ServerFile, info, 0o644); err != nil {
		slog.Warn("write server info for the updater", "err", err)
	}
}
