package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

// Restores from Server backups and roll backs from History (docs/self-update.md, section 7). A restore is a run in
// update_runs like an update: the updater prepares it while the site keeps working, the server turns maintenance
// mode on, and the updater takes a fresh backup, restores, starts the backup's server image, and checks it, putting
// the fresh backup back if that fails.
//
// The server that asked does not see a successful restore end: its database is the one replaced. The restored server
// records the restore from the updater's report (recordRestore), and closes the run the backup was taken during
// from the outcome the request carried (release.Request.Closes).

// lostSince is what a restore preview counts: rows created after the backup, which the restore takes away. It has what
// people enter or set up; restore_test.go lists the tables left out, so that a new one is not forgotten. The table and
// column names are constants, never from a request.
var lostSince = []struct{ table, column, label string }{
	{"clients", "created_at", "clients"},
	{"contacts", "created_at", "contacts"},
	{"tickets", "created_at", "tickets"},
	{"ticket_replies", "created_at", "ticket replies"},
	{"time_entries", "created_at", "time entries"},
	{"projects", "created_at", "projects"},
	{"quotes", "created_at", "quotes"},
	{"agreements", "created_at", "agreements"},
	{"invoices", "created_at", "invoices"},
	{"recurring_invoices", "created_at", "recurring invoices"},
	{"payments", "created_at", "payments"},
	{"purchases", "created_at", "purchases"},
	{"products", "created_at", "products"},
	{"vendors", "created_at", "vendors"},
	{"documents", "created_at", "documents"},
	{"files", "created_at", "files"},
	{"credentials", "created_at", "credentials"},
	{"software", "created_at", "software records"},
	{"domains", "created_at", "domains"},
	{"certificates", "created_at", "certificates"},
	{"devices", "created_at", "devices"},
	{"device_groups", "created_at", "device groups"},
	{"policies", "created_at", "policies"},
	{"configurations", "created_at", "configurations"},
	{"scripts", "created_at", "scripts"},
	{"scheduled_tasks", "created_at", "scheduled tasks"},
	{"library_files", "created_at", "library files"},
	{"backup_monitors", "created_at", "backup monitors"},
	{"patch_rules", "created_at", "patch rules"},
	{"jit_rules", "created_at", "admin access rules"},
	{"users", "created_at", "technicians"},
	{"api_keys", "created_at", "API keys"},
	{"audit_log", "ts", "audit log entries"},
}

// confirmName is what an administrator types to confirm a restore: the server's host name.
func (m *module) confirmName() string {
	if u, err := url.Parse(m.a.PublicURL()); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "restore"
}

// restoreBlocked says why a restore cannot start now ("" when it can).
func (m *module) restoreBlocked(ctx context.Context, hb *release.Updater, updaterOK bool, problem string) (string, error) {
	if m.a.Cfg.UpdateDir == "" {
		return "This server has no updater (KAJIGGER_UPDATE_DIR is not set). Restore by hand; see docs/self-update.md.", nil
	}
	if !updaterOK {
		return problem, nil
	}
	if !hb.Restores {
		return "The updater on this server is older than restores from the interface. Update the server first, or restore by hand (docs/self-update.md).", nil
	}
	if hb.Busy != "" {
		return "A backup job is running. Restore when it has finished.", nil
	}
	run, err := m.latestRun(ctx)
	if err != nil {
		return "", err
	}
	if run != nil && !release.Terminal(run["state"].(string)) {
		return "An update or restore is running.", nil
	}
	if m.a.Maint.Active() {
		return "Maintenance mode is on. End it before restoring; the restore turns it on by itself.", nil
	}
	if _, err := os.Stat(filepath.Join(m.a.Cfg.UpdateDir, release.RequestFile)); !errors.Is(err, fs.ErrNotExist) {
		return "The updater has not taken the last request yet. Try again in a moment.", nil
	}
	return "", nil
}

// GET /system/backups/{name}/restore: what restoring the backup would do.
func (m *module) restorePreview(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	hb, ok, problem := m.updaterState()
	b := findBackup(hb, chi.URLParam(r, "name"))
	if b == nil {
		return httpx.NotFound("backup")
	}
	blocked, err := m.restoreBlocked(ctx, hb, ok, problem)
	if err != nil {
		return err
	}
	if b.Image == "" {
		blocked = "This backup does not record the server image it was taken with. Restore it by hand (docs/self-update.md)."
	}
	lost := []map[string]any{}
	for _, t := range lostSince {
		var n int64
		if err := m.a.DB.QueryRow(ctx, `select count(*) from `+t.table+` where `+t.column+` > $1`, b.CreatedAt).Scan(&n); err != nil {
			slog.Warn("restore preview count", "table", t.table, "err", err)
			continue
		}
		if n > 0 {
			lost = append(lost, map[string]any{"label": t.label, "count": n})
		}
	}
	httpx.OK(w, map[string]any{"backup": b, "running": version.Version, "confirm": m.confirmName(), "lost": lost,
		"blocked": blocked, "older": version.Compare(b.From, version.Version) < 0})
	return nil
}

// POST /system/backups/{name}/restore {confirm}: restores a backup.
func (m *module) restoreBackup(w http.ResponseWriter, r *http.Request) error {
	hb, ok, problem := m.updaterState()
	b := findBackup(hb, chi.URLParam(r, "name"))
	if b == nil {
		return httpx.NotFound("backup")
	}
	return m.startRestore(w, r, hb, ok, problem, b, release.RunRestore)
}

// POST /system/update/runs/{id}/rollback {confirm}: restores the backup an update took, while the server still
// runs the version that update installed.
func (m *module) rollbackUpdate(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	rn, err := m.runByID(ctx, chi.URLParam(r, "id"))
	if errors.Is(err, errNoRun) {
		return httpx.NotFound("update run")
	}
	if err != nil {
		return err
	}
	if rn.Kind != release.RunUpdate || rn.State != release.StateSucceeded {
		return httpx.Conflict("Only an update that succeeded can be rolled back.")
	}
	if rn.To != version.Version {
		return httpx.Conflict("This server no longer runs " + rn.To + ". Restore a backup from Server backups instead.")
	}
	hb, ok, problem := m.updaterState()
	var b *release.Backup
	if hb != nil {
		for i := range hb.Backups {
			if hb.Backups[i].RunID == rn.ID {
				b = &hb.Backups[i]
			}
		}
	}
	if b == nil {
		return httpx.Conflict("The backup this update took has been deleted, so it cannot be rolled back. Restore another backup from Server backups.")
	}
	return m.startRestore(w, r, hb, ok, problem, b, release.RunRollback)
}

func (m *module) startRestore(w http.ResponseWriter, r *http.Request, hb *release.Updater, updaterOK bool, problem string, b *release.Backup, kind string) error {
	ctx := r.Context()
	var in struct {
		Confirm string `json:"confirm"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(in.Confirm), m.confirmName()) {
		return httpx.BadRequest("Type " + m.confirmName() + " to confirm the restore.")
	}
	blocked, err := m.restoreBlocked(ctx, hb, updaterOK, problem)
	if err != nil {
		return err
	}
	if blocked != "" {
		return httpx.Conflict(blocked)
	}
	if b.Image == "" {
		return httpx.Conflict("This backup does not record the server image it was taken with. Restore it by hand (docs/self-update.md).")
	}
	closes, err := m.closesFor(ctx, b.RunID)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	var id string
	err = m.a.DB.QueryRow(ctx, `insert into update_runs(kind, backup_name, from_version, to_version, manifest, signature,
		requested_by, requested_by_name) values($1, $2, $3, $4, '', '', $5, $6) returning id::text`,
		kind, b.Name, version.Version, b.From, u.ID, u.Name).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "update_runs_one_active") {
			return httpx.Conflict("An update or restore is already running.")
		}
		return err
	}
	req := release.Request{RunID: id, Phase: release.PhaseRestore, Kind: kind, Backup: b.Name, RequestedBy: u.Name,
		RequestedByID: u.ID, RequestedAt: time.Now(), Closes: closes}
	if err := m.fillRestoreRequest(ctx, &req, b.Image); err != nil {
		return err
	}
	if err := release.WriteJSON(m.a.Cfg.UpdateDir, release.RequestFile, req, 0o600); err != nil {
		_, _ = m.a.DB.Exec(ctx, `update update_runs set state = 'failed', finished_at = now(), error = $2 where id::text = $1`, id,
			"The request could not be handed to the updater: "+err.Error())
		return err
	}
	action, summary := "restore", fmt.Sprintf("Started restoring the server backup %s (taken %s, version %s); everything after it is replaced",
		b.Name, b.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"), b.From)
	if kind == release.RunRollback {
		action, summary = "rollback", "Started rolling IT-Kajigger back from "+version.Version+" to "+b.From+" with the backup "+b.Name+
			" from before the update; everything after it is replaced"
	}
	m.a.Audit(r, action, "server_backup", b.Name, 0, summary)
	slog.Info("server restore requested", "run", id, "backup", b.Name, "kind", kind, "by", u.Name)
	row, err := m.a.QueryMap(ctx, `select `+runSummaryColumns+` from update_runs where id::text = $1`, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// fillRestoreRequest adds the backup retention and, for an image on GHCR, the registry token (the backup's image may
// have to be downloaded again).
func (m *module) fillRestoreRequest(ctx context.Context, req *release.Request, image string) error {
	cfg, err := m.loadConfig(ctx)
	if err != nil {
		return err
	}
	req.KeepBackups = cfg.KeepBackups
	if strings.HasPrefix(image, "ghcr.io/") {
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

// closesFor is how this database recorded the end of the run a backup was taken during, for the restored server
// (whose database still shows it in progress). nil when the backup was not taken during a run this database knows.
func (m *module) closesFor(ctx context.Context, runID string) (*release.Status, error) {
	if runID == "" {
		return nil, nil
	}
	var st release.Status
	var raw []byte
	err := m.a.DB.QueryRow(ctx, `select id::text, kind, state, error, from_version, to_version, backup_dir, status
		from update_runs where id::text = $1`, runID).Scan(&st.RunID, &st.Kind, &st.State, &st.Error, &st.From, &st.To, &st.BackupDir, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec release.Status
	if len(raw) > 0 && json.Unmarshal(raw, &rec) == nil {
		rec.RunID, rec.State, rec.Error, rec.From, rec.To = st.RunID, st.State, st.Error, st.From, st.To
		rec.Closes, rec.Restore = nil, nil
		st = rec
	}
	if st.Kind == release.RunUpdate {
		st.Kind = "" // an update's status has no kind
	}
	if !release.Terminal(st.State) {
		return nil, nil
	}
	return &st, nil
}

// recorded remembers the last restore run recordRestore found in the database, so the status file is not checked
// against it every two seconds.
var recorded struct {
	sync.Mutex
	id string
}

// recordRestore records a restore that replaced this database, from the updater's report: the run (the database
// does not know it, since it was started from the database that was replaced) and its audit entry. A run the
// restored database still shows in progress, other than the one the report closes, is closed as interrupted.
func (m *module) recordRestore(ctx context.Context, st *release.Status) {
	rs := st.Restore
	if rs == nil && st.Kind != "" {
		rs = st
	}
	if rs == nil || rs.RunID == "" || !release.Terminal(rs.State) {
		return
	}
	recorded.Lock()
	seen := recorded.id == rs.RunID
	recorded.Unlock()
	if seen {
		return
	}
	var exists bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from update_runs where id::text = $1)`, rs.RunID).Scan(&exists); err != nil {
		return
	}
	if !exists {
		raw, _ := json.Marshal(rs)
		started := time.Now()
		if rs.StartedAt != nil {
			started = *rs.StartedAt
		}
		kind := rs.Kind
		if kind != release.RunRollback {
			kind = release.RunRestore
		}
		_, err := m.a.DB.Exec(ctx, `insert into update_runs(id, kind, backup_name, from_version, to_version, state, manifest, signature,
			requested_by, requested_by_name, started_at, finished_at, error, backup_dir, status)
			values($1::text::uuid, $2, $3, $4, $5, $6, '', '', (select id from users where id = $7 and name = $8), $8, $9, $10, $11, $12, $13::text::jsonb)
			on conflict (id) do nothing`,
			rs.RunID, kind, rs.Backup, rs.From, rs.To, rs.State, rs.RequestedByID, rs.RequestedBy, started, rs.UpdatedAt, rs.Error, rs.BackupDir, string(raw))
		if err != nil {
			slog.Error("record the restore", "err", err)
			return
		}
		taken := ""
		if rs.BackupTakenAt != nil {
			taken = " (taken " + rs.BackupTakenAt.UTC().Format("2006-01-02 15:04 UTC") + ", version " + rs.To + ")"
		}
		summary := restoreSummary(kind, rs.State, rs.Backup+taken, rs.From, rs.To, rs.Error, rs.BackupDir)
		if rs.Source == release.SourceFirstRun {
			summary = firstRunSummary(rs)
		}
		m.a.AuditAs(ctx, rs.RequestedByID, rs.RequestedBy, rs.State, "server_backup", rs.Backup, summary)
		slog.Info("server restored from a backup", "run", rs.RunID, "backup", rs.Backup, "state", rs.State)
		if rn, err := m.activeRun(ctx); err == nil && rn != nil && rn.ID != st.RunID {
			m.finish(ctx, rn, release.StateFailed, "The server was restored from a backup taken while this "+runNoun(rn.Kind)+" was in progress.", nil)
		}
	}
	recorded.Lock()
	recorded.id = rs.RunID
	recorded.Unlock()
}

// restoreSummary is the audit log's line for the end of a restore or roll back.
func restoreSummary(kind, state, backup, from, to, reason, freshBackup string) string {
	what := "The restore of the server backup " + backup
	if kind == release.RunRollback {
		what = "Rolling IT-Kajigger back from " + from + " to " + to + " (backup " + backup + ")"
	}
	switch state {
	case release.StateSucceeded:
		if kind == release.RunRollback {
			return "Rolled IT-Kajigger back from " + from + " to " + to + " with the backup " + backup + "; changes made after it are gone"
		}
		return "Restored the server backup " + backup + "; changes made after it are gone"
	case release.StateRolledBack:
		return what + " failed, and the server was put back as it was: " + reason
	case release.StateRollbackFailed:
		return what + " failed, and so did putting the server back: " + reason + ". Maintenance mode stays on; restore by hand from " + freshBackup + " (docs/self-update.md)."
	case release.StateCanceled:
		return what + " was canceled"
	}
	return what + " failed before anything was changed: " + reason
}

// firstRunSummary is the audit log's line for a restore from the first-run page, which the restored server writes
// (only one that worked replaces the database).
func firstRunSummary(rs *release.Status) string {
	what := "Restored the server backup " + rs.Backup
	if rs.BackupTakenAt != nil {
		what += " (taken " + rs.BackupTakenAt.UTC().Format("2006-01-02 15:04 UTC") + ", version " + rs.BackupVersion + ")"
	}
	what += " on a new server, from its first-run page"
	if rs.RequestedFrom != "" {
		what += " used from " + rs.RequestedFrom
	}
	if rs.To != "" && rs.To != rs.BackupVersion {
		what += "; the server runs " + rs.To
	}
	return what
}

func runNoun(kind string) string {
	switch kind {
	case release.RunRestore:
		return "restore"
	case release.RunRollback:
		return "roll back"
	}
	return "update"
}

// AfterRestore runs at startup, before the server serves agents. When the updater has just restored this database
// (it leaves restored.json for the restored server), it runs the modules' fix-ups once (app.ApplyRestore).
func AfterRestore(ctx context.Context, a *app.App) {
	if a.Cfg.UpdateDir == "" {
		return
	}
	var mark release.Restored
	found, err := release.ReadJSON(a.Cfg.UpdateDir, release.RestoredFile, &mark)
	if err != nil || !found || mark.RunID == "" {
		return
	}
	// The updater removes the note when the restore ends; one left behind (a restore by hand after an updater
	// crash) is ignored after a day.
	if time.Since(mark.RestoredAt) > 24*time.Hour {
		return
	}
	last, err := a.LastRestore(ctx)
	if err != nil {
		slog.Error("read the last restore", "err", err)
		return
	}
	if last != nil && last.RunID == mark.RunID {
		return
	}
	if err := a.ApplyRestore(ctx, app.Restore{RunID: mark.RunID, Backup: mark.Backup, BackupTakenAt: mark.BackupTakenAt,
		RestoredAt: mark.RestoredAt, From: mark.From, To: mark.To}); err != nil {
		slog.Error("after the restore", "err", err)
		return
	}
	checkRestoredFiles(ctx, a, mark.Backup)
}

// checkRestoredFiles looks for agent builds and file library versions the restored database lists but the restored
// data folder lacks. A backup taken while the server kept working dumps the database first and archives the data
// folder after, so a build replaced or a library version deleted in between is in the dump but not in the archive.
// Agents get "not found" for such a file; the activity feed says which, once per restore, so they can be uploaded
// again or deleted.
func checkRestoredFiles(ctx context.Context, a *app.App, backup string) {
	missing, total := missingFiles(ctx, a.DB, a.Cfg.DataDir)
	if total == 0 {
		return
	}
	slog.Warn("files missing after the restore", "backup", backup, "count", total, "files", missing)
	a.LogActivity(ctx, app.Activity{Kind: "server.restore_files_missing", Severity: "warning",
		Message: fmt.Sprintf("After the restore of %s, %d file(s) the database lists are not in the data folder: %s. They changed while the backup ran. Upload or delete them again.",
			backup, total, strings.Join(missing, ", ")),
		Data: map[string]any{"backup": backup, "missing": missing, "count": total}})
}

// missingFiles lists (the first 10 of) the stored files the database names that are not in dataDir, and how many
// there are. A table this version does not have is skipped.
func missingFiles(ctx context.Context, db queryer, dataDir string) ([]string, int) {
	var out []string
	total := 0
	note := func(label, p string) {
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			total++
			if len(out) < 10 {
				out = append(out, label)
			}
		}
	}
	if rows, err := db.Query(ctx, `select component, version, storage_key from agent_releases order by id`); err == nil {
		for rows.Next() {
			var component, ver, key string
			if rows.Scan(&component, &ver, &key) == nil {
				note(component+" "+ver, filepath.Join(dataDir, "agents", filepath.Base(key)))
			}
		}
		rows.Close()
	}
	if rows, err := db.Query(ctx, `select f.name, v.version, v.sha256 from library_versions v join library_files f on f.id = v.file_id
		order by v.id`); err == nil {
		for rows.Next() {
			var name, sum string
			var ver int
			if rows.Scan(&name, &ver, &sum) == nil && len(sum) == 64 {
				note(fmt.Sprintf("%s version %d", name, ver), filepath.Join(dataDir, "library", sum[:2], sum))
			}
		}
		rows.Close()
	}
	return out, total
}

// queryer is what missingFiles needs of the database.
type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}
