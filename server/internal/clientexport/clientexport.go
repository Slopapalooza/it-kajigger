// Package clientexport makes the hand-off file for a client that moves to another provider: one encrypted ZIP with its
// passwords (a KeePass database), its documentation (Markdown), and its files. The file and the two keys that open it
// are deleted after the number of days the technician chose. See docs/plans/client-export.md.
package clientexport

import (
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/core"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

const (
	maxDays     = 30
	defaultDays = 7
)

type module struct{ a *app.App }

// Mount registers /client-exports (MSP mode only). Who may use it is decided in internal/access.
func Mount(priv chi.Router, a *app.App) {
	m := &module{a}
	priv.Route("/client-exports", func(r chi.Router) {
		r.Use(a.RequireMSP) // one organization's own IT has no clients to hand off
		r.Get("/", httpx.H(m.list))
		r.Post("/", httpx.H(m.create))
		r.Get("/preview", httpx.H(m.preview))
		r.Get("/{id}", httpx.H(m.get))
		r.Post("/{id}/reveal", httpx.H(m.reveal))
		r.Get("/{id}/download", httpx.H(m.download))
		r.Delete("/{id}", httpx.H(m.remove))
	})
}

// An export whose time is up counts as expired at once, also before the sweep has deleted it.
const exportCols = `e.id, e.client_id, e.client_name, case when e.status = 'ready' and e.expires_at <= now() then 'expired' else e.status end as status,
	e.days, e.include_notes, e.created_by_name, e.created_at, e.ready_at, e.expires_at, e.ended_at, e.ended_by_name, e.error, e.warnings, e.contents,
	e.size, e.downloads, e.last_download_at, e.file_name`

// shown replaces the file's name on the server, which is nobody's business, with whether the file is there. It can be
// missing when the server was restored from a backup, which has no exports, or while its volume is away. The keys stay
// until the export expires: they still open a copy that was downloaded.
func (m *module) shown(row map[string]any) map[string]any {
	name, _ := row["file_name"].(string)
	delete(row, "file_name")
	missing := false
	if name != "" && row["status"] == "ready" {
		_, err := os.Stat(filepath.Join(Dir(m.a), name))
		missing = errors.Is(err, os.ErrNotExist)
	}
	row["file_missing"] = missing
	return row
}

// GET /client-exports?client_id=
func (m *module) list(w http.ResponseWriter, r *http.Request) error {
	args := []any{}
	where := access.FilterArgs(r, "e.client_id", &args, false)
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		args = append(args, v)
		where += fmt.Sprintf(" and e.client_id = $%d", len(args))
	}
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), `select count(*) from client_exports e where `+where, args...).Scan(&total); err != nil {
		return err
	}
	args = append(args, httpx.QInt(r, "limit", 50, 1, 200), httpx.QInt(r, "offset", 0, 0, 1<<30))
	items, err := m.a.QueryMaps(r.Context(), `select `+exportCols+` from client_exports e where `+where+
		fmt.Sprintf(` order by e.created_at desc, e.id desc limit $%d offset $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	for _, row := range items {
		m.shown(row)
	}
	httpx.OK(w, map[string]any{"items": items, "total": total})
	return nil
}

func (m *module) get(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	return m.answer(w, r, http.StatusOK, id)
}

func (m *module) answer(w http.ResponseWriter, r *http.Request, status int, id int64) error {
	row, err := m.a.QueryMap(r.Context(), `select `+exportCols+` from client_exports e where e.id = $1`, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("export")
	}
	if err != nil {
		return err
	}
	httpx.JSON(w, status, m.shown(row))
	return nil
}

// GET /client-exports/preview?client_id=: about how much an export would hold, before it is made.
func (m *module) preview(w http.ResponseWriter, r *http.Request) error {
	id, ok := httpx.QInt64(r, "client_id")
	if !ok {
		return httpx.BadRequest("client_id is required")
	}
	row, err := m.a.QueryMap(r.Context(), `select
			(select count(*) from credentials where client_id = c.id and archived_at is null) as credentials,
			(select count(*) from recovery_keys k left join devices d on d.id = k.device_id where coalesce(d.client_id, k.client_id) = c.id) as recovery_keys,
			(select count(*) from admin_passwords p left join devices d on d.id = p.device_id
				where coalesce(d.client_id, p.client_id) = c.id and p.state <> 'replaced') as admin_passwords,
			(select count(*) from software where client_id = c.id and archived_at is null and key_enc is not null) as license_keys,
			(select count(*) from documents where client_id = c.id and archived_at is null) as articles,
			(select count(*) from contacts where client_id = c.id and archived_at is null) as contacts,
			(select count(*) from vendors where client_id = c.id and archived_at is null) as vendors,
			(select count(*) from domains where client_id = c.id and archived_at is null) as domains,
			(select count(*) from certificates where client_id = c.id and archived_at is null) as certificates,
			(select count(*) from software where client_id = c.id and archived_at is null) as licenses,
			(select count(*) from devices where client_id = c.id and approval = 'approved') as devices,
			f.n as files, f.bytes as file_bytes, c.netbox_tenant_id is not null as infrastructure
		from clients c, lateral (select count(*) as n, coalesce(sum(f.size), 0)::bigint as bytes from files f
			left join documents d on f.entity_type = 'document' and d.id = f.entity_id
			left join tickets t on f.entity_type = 'ticket' and t.id = f.entity_id
			where (f.entity_type is null and f.client_id = c.id) or (d.client_id = c.id and d.archived_at is null) or (t.client_id = c.id and not f.internal)) f
		where c.id = $1`, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("client")
	}
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// person refuses API keys: an export opens everything stored for a client, and deleting one makes copies of it
// useless, so a signed-in technician has to ask.
func person(r *http.Request) (*auth.User, error) {
	u := auth.From(r.Context())
	if u == nil || u.ViaAPIKey {
		return nil, httpx.Forbidden("API keys cannot make, open, download, or delete client exports; sign in to the app")
	}
	return u, nil
}

// POST /client-exports {client_id, days?, include_notes?, password}
func (m *module) create(w http.ResponseWriter, r *http.Request) error {
	u, err := person(r)
	if err != nil {
		return err
	}
	in := struct {
		ClientID     int64  `json:"client_id"`
		Days         int    `json:"days"`
		IncludeNotes bool   `json:"include_notes"`
		Password     string `json:"password"`
	}{Days: defaultDays}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Days < 1 || in.Days > maxDays {
		return httpx.BadRequest(fmt.Sprintf("days must be between 1 and %d", maxDays))
	}
	ctx := r.Context()
	if err := access.Allowed(r, &in.ClientID, false); err != nil {
		return err
	}
	var name string
	if err := m.a.DB.QueryRow(ctx, `select name from clients where id = $1`, in.ClientID).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("client")
	} else if err != nil {
		return err
	}
	if err := core.ConfirmIdentity(m.a, r, u, in.Password, "make a client export"); err != nil {
		return err
	}
	if err := checkSpace(m.a.Cfg.DataDir, 0); err != nil {
		return &httpx.Error{Status: http.StatusInsufficientStorage, Code: "insufficient_storage", Message: err.Error()}
	}
	var id int64
	err = m.a.DB.QueryRow(ctx, `insert into client_exports(client_id, client_name, days, include_notes, created_by, created_by_name)
		values($1, $2, $3, $4, $5, $6) returning id`, in.ClientID, name, in.Days, in.IncludeNotes, u.ID, u.Name).Scan(&id)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.ConstraintName == "client_exports_one_running" {
		return httpx.Conflict("an export of this client is already being made")
	}
	if err != nil {
		return err
	}
	notes := ""
	if in.IncludeNotes {
		notes = ", with technicians' notes"
	}
	m.a.Audit(r, "create", "client_export", id, in.ClientID, fmt.Sprintf("Asked for an export of %s, kept for %s%s", name, plural(in.Days, "day"), notes))
	return m.answer(w, r, http.StatusCreated, id)
}

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

var errOver = &httpx.Error{Status: http.StatusGone, Code: "export_gone", Message: "this export has expired or was deleted"}

var errMissing = &httpx.Error{Status: http.StatusNotFound, Code: "file_missing", Message: "the file of this export is not on the server"}

// ready is an export that can still be opened.
type ready struct {
	id, clientID     int64
	client, file     string
	zipEnc, vaultEnc []byte
	at               time.Time
}

func (m *module) ready(r *http.Request) (*ready, error) {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return nil, err
	}
	e := &ready{id: id}
	err = m.a.DB.QueryRow(r.Context(), `select coalesce(client_id, 0), client_name, file_name, zip_key_enc, vault_key_enc, ready_at from client_exports
		where id = $1 and status = 'ready' and expires_at > now()`, id).Scan(&e.clientID, &e.client, &e.file, &e.zipEnc, &e.vaultEnc, &e.at)
	if !errors.Is(err, pgx.ErrNoRows) {
		return e, err
	}
	var status string
	switch err := m.a.DB.QueryRow(r.Context(), `select status from client_exports where id = $1`, id).Scan(&status); {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, httpx.NotFound("export")
	case err != nil:
		return nil, err
	case status == "queued" || status == "building":
		return nil, httpx.Conflict("this export is still being made")
	}
	return nil, errOver
}

// POST /client-exports/{id}/reveal: the key of the ZIP file and the key of the password vault in it.
func (m *module) reveal(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	e, err := m.ready(r)
	if err != nil {
		return err
	}
	zipKey, err := m.a.Vault.Open(e.zipEnc)
	if err != nil {
		return fmt.Errorf("client export %d: open the ZIP key: %w", e.id, err)
	}
	vaultKey, err := m.a.Vault.Open(e.vaultEnc)
	if err != nil {
		return fmt.Errorf("client export %d: open the vault key: %w", e.id, err)
	}
	m.a.Audit(r, "view_secret", "client_export", e.id, e.clientID, "Viewed the keys of the export of "+e.client)
	w.Header().Set("Cache-Control", "no-store")
	httpx.OK(w, map[string]any{"zip_key": zipKey, "vault_key": vaultKey})
	return nil
}

// GET /client-exports/{id}/download. Always the whole file, so that every download is one audit entry.
func (m *module) download(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	// A link on another site would download the export, and record it, in the name of whoever follows it.
	if from := r.Header.Get("Sec-Fetch-Site"); from != "" && from != "same-origin" && from != "none" {
		return httpx.Forbidden("a client export can be downloaded only from its own page")
	}
	e, err := m.ready(r)
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(Dir(m.a), e.file))
	if err != nil {
		slog.Error("client export: file missing", "export_id", e.id, "err", err)
		return errMissing
	}
	defer f.Close()
	if _, err := m.a.DB.Exec(r.Context(), `update client_exports set downloads = downloads + 1, last_download_at = now() where id = $1`, e.id); err != nil {
		return err
	}
	m.a.Audit(r, "download", "client_export", e.id, e.clientID, "Downloaded the export of "+e.client)
	name := safeName(e.client, "Client") + " export " + e.at.In(db.Location()).Format("2006-01-02") + ".zip"
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	for _, k := range []string{"Range", "If-Range", "If-Modified-Since", "If-Unmodified-Since", "If-Match", "If-None-Match"} {
		r.Header.Del(k)
	}
	http.ServeContent(w, r, "", time.Time{}, f)
	return nil
}

// DELETE /client-exports/{id}: deletes the file and the keys now, or stops an export that is being made.
func (m *module) remove(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var clientID int64
	var client, was string
	var file *string
	err = m.a.DB.QueryRow(ctx, `with old as (select id, status, file_name from client_exports where id = $1 and status in ('queued', 'building', 'ready') for update)
		update client_exports e set status = 'deleted', ended_at = now(), ended_by_name = $2, file_name = null, zip_key_enc = null, vault_key_enc = null
		from old where e.id = old.id returning coalesce(e.client_id, 0), e.client_name, old.status, old.file_name`, id, auth.From(ctx).Name).
		Scan(&clientID, &client, &was, &file)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from client_exports where id = $1)`, id).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return httpx.NotFound("export")
		}
		return errOver
	}
	if err != nil {
		return err
	}
	if file != nil {
		m.removeFile(*file)
	}
	if was == "ready" {
		m.a.Audit(r, "delete", "client_export", id, clientID, "Deleted the export of "+client+", its file, and its keys")
	} else {
		m.a.Audit(r, "cancel", "client_export", id, clientID, "Stopped the export of "+client)
	}
	return m.answer(w, r, http.StatusOK, id)
}
