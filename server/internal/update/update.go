// Package update is the server side of server self-updates (docs/self-update.md): the daily release check, the
// administrators' API (status, settings, check now, update now, maintenance mode), and the watcher that follows an
// update run through the updater's status file. The updater itself is internal/updater.
package update

import (
	"context"
	"errors"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

const (
	configKey = "update.config"
	tokenKey  = "update.token"
	statusKey = "update.status"

	defaultRepo = "Slopapalooza/it-kajigger"
	// The updater writes its heartbeat every 30 seconds; older than this, it is treated as not running.
	updaterFresh = 2 * time.Minute
)

// Config is what an administrator sets under Administration > Server updates.
type Config struct {
	Enabled     bool   `json:"enabled"`      // daily check for new releases
	Channel     string `json:"channel"`      // stable; beta adds beta and rc pre-releases; alpha adds alpha ones too
	Repo        string `json:"repo"`         // GitHub owner/name
	KeepBackups int    `json:"keep_backups"` // update backups to keep
}

func defaultConfig() Config {
	return Config{Enabled: true, Channel: "stable", Repo: defaultRepo, KeepBackups: 5}
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)

type module struct {
	a *app.App
	// hb remembers when the updater's heartbeat last changed, by this server's clock, so a stale updater is told
	// apart from one whose clock differs from the server's.
	hbMu      sync.Mutex
	hbStamp   time.Time
	hbChanged time.Time
}

// Mount registers the administrators' API under /system. Everything here is administrators only.
func Mount(pub, priv chi.Router, a *app.App) {
	m := &module{a: a}
	mountFirstRun(pub, m) // the first-run page, before anyone can sign in (firstrun.go)
	admin := priv.With(auth.RequireAdmin)
	h := httpx.H
	admin.Get("/system/update", h(m.getStatus))
	admin.Put("/system/update/config", h(m.putConfig))
	admin.Post("/system/update/check", h(m.checkNow))
	admin.Post("/system/update/start", h(m.start))
	admin.Get("/system/update/runs", h(m.listRuns))
	admin.Get("/system/update/runs/{id}", h(m.getRun))
	admin.Post("/system/update/runs/{id}/cancel", h(m.cancel))
	admin.Post("/system/update/runs/{id}/rollback", h(m.rollbackUpdate))
	admin.Post("/system/maintenance", h(m.startMaintenance))
	admin.Delete("/system/maintenance", h(m.endMaintenance))
	admin.Get("/system/backups", h(m.getBackups))
	admin.Get("/system/backups/problem", h(m.getBackupProblem))
	admin.Put("/system/backups/config", h(m.putBackupConfig))
	admin.Post("/system/backups", h(m.backupNow))
	admin.Post("/system/backups/test-restore", h(m.testRestoreBackup))
	admin.Post("/system/backups/{name}/pin", h(m.pinBackup))
	admin.Delete("/system/backups/{name}", h(m.deleteBackup))
	admin.Get("/system/backups/{name}/restore", h(m.restorePreview))
	admin.Post("/system/backups/{name}/restore", h(m.restoreBackup))
	admin.Put("/system/backups/offsite", h(m.putOffsite))
	admin.Delete("/system/backups/offsite", h(m.deleteOffsite))
	admin.Post("/system/backups/offsite/test", h(m.testOffsiteSettings))
	admin.Post("/system/backups/offsite/key", h(m.offsiteKey))
	admin.Post("/system/backups/{name}/copy", h(m.copyBackup))
	admin.Post("/system/backups/{name}/download", h(m.prepareDownload))
	admin.Get("/system/backups/downloads/{file}", h(m.fetchDownload))
}

// StartWorkers runs the daily release check, the update run watcher, and the backup watcher.
func StartWorkers(ctx context.Context, a *app.App) {
	m := &module{a: a}
	go m.checkLoop(ctx)
	go m.watchLoop(ctx)
	go m.backupLoop(ctx)
}

func (m *module) loadConfig(ctx context.Context) (Config, error) {
	c := defaultConfig()
	if _, err := m.a.GetSetting(ctx, configKey, &c); err != nil {
		return c, err
	}
	if !slices.Contains(version.Channels, c.Channel) {
		c.Channel = "stable"
	}
	if !repoRe.MatchString(c.Repo) {
		c.Repo = defaultRepo
	}
	if c.KeepBackups < 1 || c.KeepBackups > 50 {
		c.KeepBackups = 5
	}
	return c, nil
}

// apiBase is the GitHub API address; KAJIGGER_UPDATE_API points it at a test feed.
func apiBase() string {
	if v := strings.TrimRight(strings.TrimSpace(os.Getenv("KAJIGGER_UPDATE_API")), "/"); v != "" {
		return v
	}
	return "https://api.github.com"
}

// updaterState reads the updater's heartbeat. ok is false when there is no updater or it has gone quiet.
func (m *module) updaterState() (hb *release.Updater, ok bool, problem string) {
	dir := m.a.Cfg.UpdateDir
	if dir == "" {
		return nil, false, "This server has no updater (KAJIGGER_UPDATE_DIR is not set). Updates are installed by hand; see docs/self-update.md."
	}
	var u release.Updater
	found, err := release.ReadJSON(dir, release.UpdaterFile, &u)
	switch {
	case err != nil:
		return nil, false, "The updater's status file cannot be read: " + err.Error()
	case !found:
		return nil, false, "The updater service is not running. Add it to the Compose deployment (see docs/self-update.md) and start it with docker compose up -d."
	}
	// Stale means the heartbeat has not changed for a while by this server's clock; its own time stamp is only
	// compared with the previous one, so a clock difference between the containers does not matter.
	m.hbMu.Lock()
	if !u.UpdatedAt.Equal(m.hbStamp) {
		m.hbStamp, m.hbChanged = u.UpdatedAt, time.Now()
		if time.Since(u.UpdatedAt) > updaterFresh {
			// An old heartbeat seen for the first time (after this server started): take its age at face value. If
			// the updater is alive after all, its next heartbeat changes the stamp and clears this.
			m.hbChanged = u.UpdatedAt
		}
	}
	stale := time.Since(m.hbChanged) > updaterFresh
	m.hbMu.Unlock()
	if stale {
		return &u, false, "The updater has not reported since " + u.UpdatedAt.UTC().Format("2006-01-02 15:04 UTC") + ". Check it with docker compose ps and docker compose logs updater."
	}
	if u.Problem != "" {
		return &u, false, u.Problem
	}
	return &u, true, ""
}

// GET /system/update: everything the Updates page and the banner need.
func (m *module) getStatus(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cfg, err := m.loadConfig(ctx)
	if err != nil {
		return err
	}
	tok, err := m.a.GetSecret(ctx, tokenKey)
	if err != nil {
		return err
	}
	var st checkStatus
	if _, err := m.a.GetSetting(ctx, statusKey, &st); err != nil {
		return err
	}
	cur := version.Version
	out := map[string]any{
		"version": cur, "commit": version.Commit, "release_build": version.IsRelease(cur),
		"key_configured": version.PublicKey() != "",
		"config":         cfg, "has_token": tok != "",
		"checked_at": st.CheckedAt, "check_error": st.Error,
		"available": false, "can_update": false, "blocked_reason": "",
	}
	if st.Latest != nil {
		l := st.Latest
		out["latest"] = map[string]any{"version": l.Version, "name": l.Name, "notes_url": l.NotesURL, "notes": l.Notes,
			"published_at": l.PublishedAt, "prerelease": l.Prerelease, "min_from": l.MinFrom, "agent_builds": l.AgentBuilds,
			"schema": l.Schema}
		out["available"] = version.IsRelease(cur) && version.Compare(l.Version, cur) > 0
	}
	hb, ok, problem := m.updaterState()
	upd := map[string]any{"ok": ok, "problem": problem}
	if hb != nil {
		upd["version"], upd["updated_at"], upd["host_dir"], upd["image"], upd["backups"] = hb.Version, hb.UpdatedAt, hb.HostDir, hb.Image, hb.Backups
	}
	out["updater"] = upd
	run, err := m.latestRun(ctx)
	if err != nil {
		return err
	}
	out["run"] = run
	out["maintenance"] = m.a.Maint.Info()
	if reason := m.blockedReason(ctx, &st, ok, problem, run, hb); reason != "" {
		out["blocked_reason"] = reason
	} else {
		out["can_update"] = out["available"]
	}
	httpx.OK(w, out)
	return nil
}

// blockedReason says why "Update now" cannot run, or "".
func (m *module) blockedReason(ctx context.Context, st *checkStatus, updaterOK bool, problem string, run map[string]any, hb *release.Updater) string {
	switch {
	case !version.IsRelease(version.Version):
		return "This is a development build (version " + version.Version + "), which is not updated automatically."
	case version.PublicKey() == "":
		return "This build has no release signing key, so it cannot verify releases."
	case run != nil && !release.Terminal(run["state"].(string)):
		return "An update is already running."
	case m.a.Maint.Active():
		return "Maintenance mode is on. End it before updating."
	case !updaterOK:
		return problem
	case hb != nil && hb.Busy != "":
		return "A server backup is running. Update when it has finished (Administration > Server backups)."
	case st.Latest != nil && st.Latest.MinFrom != "" && version.Compare(version.Version, st.Latest.MinFrom) < 0:
		return "Version " + st.Latest.Version + " cannot be installed straight from " + version.Version + ": update to " + st.Latest.MinFrom + " or later first (see the release notes)."
	}
	return ""
}

// PUT /system/update/config
func (m *module) putConfig(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Enabled     *bool   `json:"enabled"`
		Channel     *string `json:"channel"`
		Repo        *string `json:"repo"`
		KeepBackups *int    `json:"keep_backups"`
		Token       *string `json:"token"` // "" clears it
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	c, err := m.loadConfig(ctx)
	if err != nil {
		return err
	}
	var changes []string
	if in.Enabled != nil && *in.Enabled != c.Enabled {
		c.Enabled = *in.Enabled
		changes = append(changes, map[bool]string{true: "turned the release check on", false: "turned the release check off"}[c.Enabled])
	}
	if in.Channel != nil {
		if !slices.Contains(version.Channels, *in.Channel) {
			return httpx.BadRequest("channel must be stable, beta, or alpha")
		}
		if *in.Channel != c.Channel {
			c.Channel = *in.Channel
			changes = append(changes, "channel "+c.Channel)
		}
	}
	if in.Repo != nil {
		repo := strings.TrimSpace(*in.Repo)
		if !repoRe.MatchString(repo) {
			return httpx.BadRequest("repository must look like owner/name")
		}
		if repo != c.Repo {
			c.Repo = repo
			changes = append(changes, "repository "+repo)
		}
	}
	if in.KeepBackups != nil {
		if *in.KeepBackups < 1 || *in.KeepBackups > 50 {
			return httpx.BadRequest("keep between 1 and 50 backups")
		}
		if *in.KeepBackups != c.KeepBackups {
			c.KeepBackups = *in.KeepBackups
			changes = append(changes, "keep "+itoa(c.KeepBackups)+" backups")
		}
	}
	if err := m.a.SetSetting(ctx, configKey, c); err != nil {
		return err
	}
	if in.Token != nil {
		if err := m.a.SetSecret(ctx, tokenKey, strings.TrimSpace(*in.Token)); err != nil {
			return err
		}
		changes = append(changes, map[bool]string{true: "removed the GitHub token", false: "set the GitHub token"}[strings.TrimSpace(*in.Token) == ""])
	}
	if len(changes) > 0 {
		m.a.Audit(r, "update", "update_settings", "", 0, "Server updates: "+strings.Join(changes, ", "))
	}
	httpx.OK(w, c)
	return nil
}

// POST /system/update/check
func (m *module) checkNow(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	st, err := m.check(ctx)
	if err != nil {
		return err
	}
	m.a.Audit(r, "check", "server_update", "", 0, "Checked for IT-Kajigger releases"+checkSummary(st))
	return m.getStatus(w, r)
}

func checkSummary(st *checkStatus) string {
	switch {
	case st.Error != "":
		return ": " + st.Error
	case st.Latest != nil:
		return ": newest is " + st.Latest.Version
	}
	return ": none found"
}

// POST /system/maintenance {reason, minutes}: maintenance mode by hand.
func (m *module) startMaintenance(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Reason  string `json:"reason"`
		Minutes int    `json:"minutes"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 300 {
		return httpx.BadRequest("say why (up to 300 characters); everyone sees the reason")
	}
	if in.Minutes < 5 || in.Minutes > int(app.MaxMaintenance/time.Minute) {
		return httpx.BadRequest("maintenance lasts between 5 minutes and 8 hours")
	}
	if cur := m.a.Maint.Info(); cur != nil && cur.RunID != "" {
		return httpx.Conflict("An update holds maintenance mode; it ends when the update finishes.")
	}
	u := auth.From(r.Context())
	now := time.Now()
	info := app.MaintenanceInfo{Reason: in.Reason, StartedAt: now, StartedBy: u.Name, StartedByID: u.ID,
		EndsAt: now.Add(time.Duration(in.Minutes) * time.Minute)}
	if err := m.a.Maint.Start(r.Context(), info); err != nil {
		return err
	}
	m.a.Audit(r, "start", "maintenance", "", 0, "Started maintenance mode for "+itoa(in.Minutes)+" minutes: "+in.Reason)
	httpx.OK(w, m.a.Maint.Info())
	return nil
}

// DELETE /system/maintenance: ends maintenance mode. One held by an update that is installing needs force=1.
func (m *module) endMaintenance(w http.ResponseWriter, r *http.Request) error {
	cur := m.a.Maint.Info()
	if cur == nil {
		httpx.OK(w, map[string]any{"ended": false})
		return nil
	}
	if cur.RunID != "" && r.URL.Query().Get("force") != "1" {
		run, err := m.runByID(r.Context(), cur.RunID)
		if err != nil && !errors.Is(err, errNoRun) {
			return err
		}
		if run != nil && !release.Terminal(run.State) {
			return &httpx.Error{Status: http.StatusConflict, Code: "update_running",
				Message: "An update is installing. Maintenance mode ends by itself when it finishes or is rolled back. End it anyway only if the update is stuck."}
		}
	}
	if _, err := m.a.Maint.End(r.Context(), ""); err != nil {
		return err
	}
	summary := "Ended maintenance mode (" + cur.Reason + ")"
	if cur.RunID != "" {
		summary = "Ended maintenance mode held by update run " + cur.RunID + " by hand"
	}
	m.a.Audit(r, "end", "maintenance", "", 0, summary)
	httpx.OK(w, map[string]any{"ended": true})
	return nil
}

func itoa(n int) string { return strconv.Itoa(n) }
