package update

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

const (
	// How long the updater has to pick up a request before the run is given up.
	pickupTimeout = 2 * time.Minute
	// How long the updater may go without reporting before a run that has not changed anything is given up.
	staleTimeout = 10 * time.Minute
	// The longest an update may hold maintenance mode; it ends then whatever happened. It must outlast the
	// updater's own limits (backup up to 3 hours, compose, health check, and a restore on rollback), or writes
	// made after the backup's snapshot would be lost when the update rolls back. Runs end it as soon as they finish.
	updateMaintenance = app.MaxMaintenance
)

var errNoRun = errors.New("no such update run")

type run struct {
	ID              string
	From, To        string
	State           string
	Manifest        string
	Signature       string
	Assets          map[string]asset
	RequestedBy     int64
	RequestedByName string
	StartedAt       time.Time
	InstallAt       *time.Time
	BackupDir       string
}

const runColumns = `id::text, from_version, to_version, state, manifest, signature, assets, coalesce(requested_by, 0),
	requested_by_name, started_at, install_at, backup_dir`

func scanRun(row pgx.Row) (*run, error) {
	var r run
	var assets []byte
	err := row.Scan(&r.ID, &r.From, &r.To, &r.State, &r.Manifest, &r.Signature, &assets, &r.RequestedBy,
		&r.RequestedByName, &r.StartedAt, &r.InstallAt, &r.BackupDir)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoRun
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(assets, &r.Assets)
	return &r, nil
}

func (m *module) runByID(ctx context.Context, id string) (*run, error) {
	return scanRun(m.a.DB.QueryRow(ctx, `select `+runColumns+` from update_runs where id::text = $1`, id))
}

func (m *module) activeRun(ctx context.Context) (*run, error) {
	r, err := scanRun(m.a.DB.QueryRow(ctx, `select `+runColumns+` from update_runs
		where state not in ('succeeded', 'failed', 'rolled_back', 'rollback_failed', 'canceled') order by started_at desc limit 1`))
	if errors.Is(err, errNoRun) {
		return nil, nil
	}
	return r, err
}

const runSummaryColumns = `id::text as id, from_version, to_version, state, notes_url, requested_by_name, started_at,
	install_at, finished_at, error, backup_dir`

// latestRun is the run in progress, or else the most recent one (for the Updates page), or nil.
func (m *module) latestRun(ctx context.Context) (map[string]any, error) {
	rows, err := m.a.QueryMaps(ctx, `select `+runSummaryColumns+`, status, agent_import from update_runs order by
		(state not in ('succeeded', 'failed', 'rolled_back', 'rollback_failed', 'canceled')) desc, started_at desc limit 1`)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// GET /system/update/runs?limit=&offset=: newest first, a page at a time.
func (m *module) listRuns(w http.ResponseWriter, r *http.Request) error {
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), `select count(*) from update_runs`).Scan(&total); err != nil {
		return err
	}
	rows, err := m.a.QueryMaps(r.Context(), `select `+runSummaryColumns+` from update_runs order by started_at desc limit $1 offset $2`,
		httpx.QInt(r, "limit", 50, 1, 200), httpx.QInt(r, "offset", 0, 0, 1<<30))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: rows, Total: total})
	return nil
}

// GET /system/update/runs/{id}: one run with the updater's step log.
func (m *module) getRun(w http.ResponseWriter, r *http.Request) error {
	row, err := m.a.QueryMap(r.Context(), `select `+runSummaryColumns+`, status, agent_import from update_runs where id::text = $1`, chi.URLParam(r, "id"))
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("update run")
	}
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// POST /system/update/start {version}: begins an update to the newest verified release.
func (m *module) start(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Version string `json:"version"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var st checkStatus
	if _, err := m.a.GetSetting(ctx, statusKey, &st); err != nil {
		return err
	}
	if st.Latest == nil || st.Latest.Version != in.Version {
		return httpx.Conflict("That release is not the newest one found. Check for updates again.")
	}
	if version.Compare(st.Latest.Version, version.Version) <= 0 {
		return httpx.Conflict("This server already runs " + version.Version + ".")
	}
	hb, updaterOK, problem := m.updaterState()
	active, err := m.latestRun(ctx)
	if err != nil {
		return err
	}
	if reason := m.blockedReason(ctx, &st, updaterOK, problem, active, hb); reason != "" {
		return httpx.Conflict(reason)
	}
	// Verify again: the stored copy came from the database, which is not where trust comes from.
	mf, err := release.Verify([]byte(st.Latest.Manifest), st.Latest.Signature, version.PublicKey())
	if err != nil {
		return httpx.Conflict(err.Error())
	}
	u := auth.From(ctx)
	assets, _ := json.Marshal(st.Latest.Assets)
	var id string
	err = m.a.DB.QueryRow(ctx, `insert into update_runs(from_version, to_version, manifest, signature, notes_url, assets,
		requested_by, requested_by_name) values($1, $2, $3, $4, $5, $6::text::jsonb, $7, $8) returning id::text`,
		version.Version, mf.Version, st.Latest.Manifest, st.Latest.Signature, st.Latest.NotesURL, string(assets), u.ID, u.Name).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "update_runs_one_active") {
			return httpx.Conflict("An update is already running.")
		}
		return err
	}
	req := release.Request{RunID: id, Phase: release.PhasePrepare, Manifest: st.Latest.Manifest, Signature: st.Latest.Signature,
		RequestedBy: u.Name, RequestedAt: time.Now()}
	if err := m.fillRequest(ctx, &req, mf); err != nil {
		return err
	}
	if err := release.WriteJSON(m.a.Cfg.UpdateDir, release.RequestFile, req, 0o600); err != nil {
		_, _ = m.a.DB.Exec(ctx, `update update_runs set state = 'failed', finished_at = now(), error = $2 where id::text = $1`, id,
			"The request could not be handed to the updater: "+err.Error())
		return err
	}
	m.a.Audit(r, "start", "server_update", id, 0, "Started updating IT-Kajigger from "+version.Version+" to "+mf.Version)
	slog.Info("server update requested", "run", id, "from", version.Version, "to", mf.Version, "by", u.Name)
	row, err := m.a.QueryMap(ctx, `select `+runSummaryColumns+` from update_runs where id::text = $1`, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// fillRequest adds what the updater needs besides the manifest: the registry token for a private GHCR image and
// the backup retention.
func (m *module) fillRequest(ctx context.Context, req *release.Request, mf *release.Manifest) error {
	cfg, err := m.loadConfig(ctx)
	if err != nil {
		return err
	}
	req.KeepBackups = cfg.KeepBackups
	if strings.HasPrefix(mf.Image, "ghcr.io/") && strings.HasPrefix(mf.UpdaterImage, "ghcr.io/") {
		tok, err := m.a.GetSecret(ctx, tokenKey)
		if err != nil {
			return err
		}
		if tok != "" {
			req.RegistryUser, req.RegistryToken = "it-kajigger", tok
		}
	}
	return nil
}

// POST /system/update/runs/{id}/cancel: stops a run that has not started installing.
func (m *module) cancel(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	rn, err := m.runByID(ctx, chi.URLParam(r, "id"))
	if errors.Is(err, errNoRun) {
		return httpx.NotFound("update run")
	}
	if err != nil {
		return err
	}
	if release.Terminal(rn.State) {
		return httpx.Conflict("This update has already finished.")
	}
	if rn.InstallAt != nil {
		return httpx.Conflict("The update is installing and can no longer be canceled. If it fails, it is rolled back by itself.")
	}
	var st release.Status
	found, _ := release.ReadJSON(m.a.Cfg.UpdateDir, release.StatusFile, &st)
	if !found || st.RunID != rn.ID {
		// The updater never picked it up: withdraw the request and finish here.
		_ = os.Remove(filepath.Join(m.a.Cfg.UpdateDir, release.RequestFile))
		m.finish(ctx, rn, release.StateCanceled, "Canceled by "+auth.From(ctx).Name+".", nil)
	} else {
		req := release.Request{RunID: rn.ID, Phase: release.PhaseCancel, Manifest: rn.Manifest, Signature: rn.Signature,
			RequestedBy: auth.From(ctx).Name, RequestedAt: time.Now()}
		if err := release.WriteJSON(m.a.Cfg.UpdateDir, release.RequestFile, req, 0o600); err != nil {
			return err
		}
	}
	m.a.Audit(r, "cancel", "server_update", rn.ID, 0, "Canceled the update to "+rn.To)
	httpx.OK(w, map[string]any{"canceled": true})
	return nil
}

// watchLoop follows the run in progress, if any, every two seconds.
func (m *module) watchLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					slog.Error("update watcher panicked", "panic", rec)
				}
			}()
			m.tick(ctx)
		}()
	}
}

// tick copies the updater's status into the run, moves the run from prepare to install, and finishes it.
func (m *module) tick(ctx context.Context) {
	rn, err := m.activeRun(ctx)
	if err != nil || rn == nil {
		return
	}
	dir := m.a.Cfg.UpdateDir
	if dir == "" {
		m.finish(ctx, rn, release.StateFailed, "This server has no updater folder (KAJIGGER_UPDATE_DIR).", nil)
		return
	}
	var st release.Status
	found, err := release.ReadJSON(dir, release.StatusFile, &st)
	if err != nil {
		slog.Warn("read updater status", "err", err)
		return
	}
	if !found || st.RunID != rn.ID {
		if rn.State == "requested" && time.Since(rn.StartedAt) > pickupTimeout {
			_ = os.Remove(filepath.Join(dir, release.RequestFile))
			m.finish(ctx, rn, release.StateFailed, "The updater did not pick up the request within 2 minutes. Check that the updater service is running (docker compose ps, docker compose logs updater).", nil)
		}
		return
	}
	raw, _ := json.Marshal(st)
	if release.Terminal(st.State) {
		m.finish(ctx, rn, st.State, st.Error, &st)
		return
	}
	if _, err := m.a.DB.Exec(ctx, `update update_runs set state = $2, status = $3::text::jsonb, backup_dir = $4, error = $5
		where id::text = $1 and state not in ('succeeded', 'failed', 'rolled_back', 'rollback_failed', 'canceled')`,
		rn.ID, st.State, string(raw), st.BackupDir, st.Error); err != nil {
		slog.Warn("record update progress", "err", err)
		return
	}
	switch {
	case st.State == release.StatePrepared && rn.InstallAt == nil:
		m.beginInstall(ctx, rn)
	case time.Since(st.UpdatedAt) > staleTimeout && !touchedSystem(&st):
		_ = release.WriteJSON(dir, release.RequestFile, release.Request{RunID: rn.ID, Phase: release.PhaseCancel,
			Manifest: rn.Manifest, Signature: rn.Signature, RequestedBy: "System", RequestedAt: time.Now()}, 0o600)
		m.finish(ctx, rn, release.StateFailed, "The updater stopped reporting before it changed anything. Nothing was changed; check the updater with docker compose logs updater.", &st)
	}
}

// touchedSystem reports whether the run got as far as replacing the server (after that, only the updater can
// finish or roll back, and maintenance mode ends at its end time at the latest).
func touchedSystem(st *release.Status) bool {
	for _, s := range st.Steps {
		if s.Step == release.StepInstall || s.Step == release.StepRollback {
			return true
		}
	}
	return false
}

// beginInstall turns maintenance mode on and tells the updater to install.
func (m *module) beginInstall(ctx context.Context, rn *run) {
	now := time.Now()
	info := app.MaintenanceInfo{Reason: "Updating IT-Kajigger from " + rn.From + " to " + rn.To, StartedAt: now,
		StartedBy: rn.RequestedByName, StartedByID: rn.RequestedBy, EndsAt: now.Add(updateMaintenance), RunID: rn.ID}
	if err := m.a.Maint.Start(ctx, info); err != nil {
		slog.Error("start maintenance for update", "err", err)
		return
	}
	// Give requests in flight and agent sessions a moment to finish before the backup starts.
	time.Sleep(3 * time.Second)
	mf, err := release.Verify([]byte(rn.Manifest), rn.Signature, version.PublicKey())
	if err != nil {
		_, _ = m.a.Maint.End(ctx, rn.ID)
		m.finish(ctx, rn, release.StateFailed, err.Error(), nil)
		return
	}
	req := release.Request{RunID: rn.ID, Phase: release.PhaseInstall, Manifest: rn.Manifest, Signature: rn.Signature,
		RequestedBy: rn.RequestedByName, RequestedAt: time.Now()}
	// A failure here ends the run and maintenance mode: returning with maintenance on would have the next tick
	// start it again (pushing its end time out each time) for as long as the failure lasts.
	if err := m.fillRequest(ctx, &req, mf); err != nil {
		slog.Error("update install request", "err", err)
		_, _ = m.a.Maint.End(ctx, rn.ID)
		m.finish(ctx, rn, release.StateFailed, "The install request could not be prepared: "+err.Error(), nil)
		return
	}
	req.RegistryToken = "" // the images were pulled while preparing; the install step needs no token
	if _, err := m.a.DB.Exec(ctx, `update update_runs set install_at = now(), state = 'installing' where id::text = $1`, rn.ID); err != nil {
		slog.Error("record update install", "err", err)
		_, _ = m.a.Maint.End(ctx, rn.ID)
		m.finish(ctx, rn, release.StateFailed, "The update could not be recorded: "+err.Error(), nil)
		return
	}
	if err := release.WriteJSON(m.a.Cfg.UpdateDir, release.RequestFile, req, 0o600); err != nil {
		_, _ = m.a.Maint.End(ctx, rn.ID)
		m.finish(ctx, rn, release.StateFailed, "The install request could not be handed to the updater: "+err.Error(), nil)
		return
	}
	m.a.AuditAs(ctx, rn.RequestedBy, rn.RequestedByName, "start", "maintenance", rn.ID, "Maintenance mode on while IT-Kajigger is updated to "+rn.To)
}

// finish records the outcome, ends maintenance mode (except after a failed rollback, where an administrator has
// to look first; it still ends at its end time), and imports agent builds after a success.
func (m *module) finish(ctx context.Context, rn *run, state, reason string, st *release.Status) {
	var raw *string
	backup := rn.BackupDir
	if st != nil {
		b, _ := json.Marshal(st)
		s := string(b)
		raw = &s
		if st.BackupDir != "" {
			backup = st.BackupDir
		}
	}
	tag, err := m.a.DB.Exec(ctx, `update update_runs set state = $2, error = $3, status = coalesce($4::text::jsonb, status),
		backup_dir = $5, finished_at = now()
		where id::text = $1 and state not in ('succeeded', 'failed', 'rolled_back', 'rollback_failed', 'canceled')`,
		rn.ID, state, reason, raw, backup)
	if err != nil {
		slog.Error("finish update run", "err", err)
		return
	}
	if tag.RowsAffected() == 0 {
		return // another server finished it
	}
	if state != release.StateRollbackFailed {
		if ended, err := m.a.Maint.End(ctx, rn.ID); err != nil {
			slog.Error("end maintenance after update", "err", err)
		} else if ended {
			m.a.AuditAs(ctx, 0, "", "end", "maintenance", rn.ID, "Maintenance mode off: the update to "+rn.To+" "+outcome(state))
		}
	}
	var summary string
	switch state {
	case release.StateSucceeded:
		summary = "Updated IT-Kajigger from " + rn.From + " to " + rn.To
		if version.Version != rn.To {
			// The database was restored from this update's backup by hand afterwards.
			summary += "; this server now runs " + version.Version + " again (a backup from before the update was restored)"
		}
	case release.StateRolledBack:
		summary = "The update to " + rn.To + " failed and was rolled back to " + rn.From + ": " + reason
	case release.StateRollbackFailed:
		summary = "The update to " + rn.To + " failed and so did the rollback: " + reason + ". Maintenance mode stays on; restore by hand from " + backup + " (docs/self-update.md)."
	case release.StateCanceled:
		summary = "The update to " + rn.To + " was canceled"
	default:
		summary = "The update to " + rn.To + " failed before anything was changed: " + reason
	}
	m.a.AuditAs(ctx, 0, "", state, "server_update", rn.ID, summary)
	slog.Info("server update finished", "run", rn.ID, "state", state, "reason", reason)
	if state == release.StateSucceeded && version.Version == rn.To {
		go m.importAgentBuilds(context.WithoutCancel(ctx), rn)
	}
}

func outcome(state string) string {
	switch state {
	case release.StateSucceeded:
		return "succeeded"
	case release.StateRolledBack:
		return "failed and was rolled back"
	case release.StateCanceled:
		return "was canceled"
	}
	return "failed"
}
