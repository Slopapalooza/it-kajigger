package psa

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/crud"
	"kajigger/internal/httpx"
)

// Software licenses: a crud.Resource plus the sealed license key and seat assignments.

func (m *module) softwareRoutes(r chi.Router) {
	r.Use(withPendingKey)
	m.software.Mount(r, m.a)
	r.Post("/{id}/reveal", httpx.H(m.revealSoftwareKey))
	r.Get("/{id}/assignments", httpx.H(m.listAssignments))
	r.Post("/{id}/assignments", httpx.H(m.createAssignment))
	r.Delete("/{id}/assignments/{assignmentId}", httpx.H(m.deleteAssignment))
}

func (m *module) softwareResource() *crud.Resource {
	return &crud.Resource{
		Table: "software", Label: "software", Client: crud.ClientRequired, SoftDelete: true, Sort: "t.name",
		Search: []string{"t.name", "t.version", "t.description", "t.type", "t.license_type"},
		Fields: []crud.Field{
			{Name: "name", Required: true}, {Name: "version"}, {Name: "description"}, {Name: "type"}, {Name: "license_type"},
			{Name: "seats", Kind: crud.Int}, {Name: "purchase_date", Kind: crud.Date}, {Name: "expires_at", Kind: crud.Date},
			{Name: "vendor_id", Kind: crud.Int}, {Name: "notes"},
		},
		Filters: map[string]string{"vendor_id": "t.vendor_id", "type": "t.type", "license_type": "t.license_type"},
		Extra: clientNameExtra + `,
		(select v.name from vendors v where v.id = t.vendor_id) as vendor_name,
		(select count(*) from software_assignments sa where sa.software_id = t.id) as seats_used`,
		BeforeSave: m.beforeSaveSoftware,
		AfterSave:  m.afterSaveSoftware,
	}
}

// The generic handlers cannot write the sealed key_enc column, so the plaintext "key" field is taken out of the
// body here. On create the row does not exist yet: the key waits in the request context for afterSaveSoftware.
type pendingKey struct {
	present bool
	value   string
}

type pendingKeyCtx struct{}

func withPendingKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), pendingKeyCtx{}, &pendingKey{})))
	})
}

func (m *module) beforeSaveSoftware(r *http.Request, id int64, in map[string]any) error {
	if err := m.checkNewClient(r, id, in); err != nil {
		return err
	}
	if n, ok := in["seats"].(float64); ok && n < 0 {
		return httpx.BadRequest("seats cannot be negative")
	}
	if err := m.checkVendorRefs(r, "software", id, in, "vendor_id"); err != nil {
		return err
	}
	raw, present := in["key"]
	if !present {
		return nil
	}
	delete(in, "key")
	key, ok := raw.(string)
	if raw != nil && !ok {
		return httpx.BadRequest("key must be a string")
	}
	key = strings.TrimSpace(key)
	if id == 0 {
		if p, ok := r.Context().Value(pendingKeyCtx{}).(*pendingKey); ok {
			p.present, p.value = true, key
		}
		return nil
	}
	// On update the key is stored now, so the row the generic handler returns already reflects it. The price: if
	// the generic handler then rejects another field in the same request, the key change has already happened.
	sealed, err := m.a.Vault.Seal(key)
	if err != nil {
		return err
	}
	var name string
	err = m.a.DB.QueryRow(r.Context(), `update software set key_enc = $1, updated_at = now() where id = $2 returning name`, sealed, id).Scan(&name)
	if err != nil {
		return notFound(err, "software")
	}
	// The generic update rejects a body without any of its own columns; when only the key was sent, give it the
	// unchanged name to write.
	for _, f := range m.software.Fields {
		if _, ok := in[f.Name]; ok {
			return nil
		}
	}
	in["name"] = name
	return nil
}

func (m *module) afterSaveSoftware(r *http.Request, id int64, created bool) {
	p, _ := r.Context().Value(pendingKeyCtx{}).(*pendingKey)
	if !created || p == nil || !p.present || p.value == "" {
		return
	}
	sealed, err := m.a.Vault.Seal(p.value)
	if err == nil {
		_, err = m.a.DB.Exec(r.Context(), `update software set key_enc = $1 where id = $2`, sealed, id)
	}
	if err != nil {
		slog.Error("store software license key", "software_id", id, "err", err)
	}
}

func (m *module) revealSoftwareKey(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var name string
	var clientID int64
	var archived *time.Time
	var sealed []byte
	err = m.a.DB.QueryRow(r.Context(), `select name, client_id, archived_at, key_enc from software where id = $1`, id).
		Scan(&name, &clientID, &archived, &sealed)
	if err != nil {
		return notFound(err, "software")
	}
	if archived != nil {
		return httpx.Conflict("this license is archived; restore it to view its key")
	}
	key, err := m.a.Vault.Open(sealed)
	if err != nil {
		return err
	}
	m.a.Audit(r, "view_secret", "software", id, clientID, "Revealed the license key of "+name)
	httpx.OK(w, map[string]any{"id": id, "name": name, "key": key})
	return nil
}

// ---------------------------------------------------------------- seat assignments

const assignmentCols = `select sa.id, sa.software_id, sa.contact_id, sa.device_id, sa.created_at,
	ct.name as contact_name, ct.email::text as contact_email, coalesce(d.display_name, d.hostname) as device_name
	from software_assignments sa
	left join contacts ct on ct.id = sa.contact_id
	left join devices d on d.id = sa.device_id`

// softwareOwner returns the name and client of a license, or a 404.
func (m *module) softwareOwner(ctx context.Context, id int64) (name string, clientID int64, err error) {
	err = m.a.DB.QueryRow(ctx, `select name, client_id from software where id = $1`, id).Scan(&name, &clientID)
	return name, clientID, notFound(err, "software")
}

func (m *module) listAssignments(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if _, _, err := m.softwareOwner(r.Context(), id); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), assignmentCols+` where sa.software_id = $1
		order by coalesce(ct.name, d.display_name, d.hostname), sa.id`, id)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) createAssignment(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	contact, device := in.id("contact_id"), in.id("device_id")
	if in.err != nil {
		return in.err
	}
	if (contact == nil) == (device == nil) {
		return httpx.BadRequest("send exactly one of contact_id or device_id")
	}
	ctx := r.Context()
	name, clientID, err := m.softwareOwner(ctx, id)
	if err != nil {
		return err
	}
	if err := checkOwned(ctx, m.a.DB, "contacts", "contact_id", contact, clientID, false); err != nil {
		return err
	}
	if err := checkOwned(ctx, m.a.DB, "devices", "device_id", device, clientID, false); err != nil {
		return err
	}
	var assignmentID int64
	// One statement, so two identical requests cannot both pass the duplicate check.
	err = m.a.DB.QueryRow(ctx, `insert into software_assignments(software_id, contact_id, device_id)
		select $1, $2, $3 where not exists (select 1 from software_assignments
			where software_id = $1 and contact_id is not distinct from $2 and device_id is not distinct from $3)
		returning id`, id, contact, device).Scan(&assignmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.Conflict("this license is already assigned to that contact or device")
	}
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(ctx, assignmentCols+" where sa.id = $1", assignmentID)
	if err != nil {
		return err
	}
	target, _ := row["contact_name"].(string)
	if device != nil {
		target, _ = row["device_name"].(string)
	}
	m.a.Audit(r, "create", "software_assignment", assignmentID, clientID, "Assigned "+name+" to "+target)
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

func (m *module) deleteAssignment(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	assignmentID, err := httpx.ID(r, "assignmentId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	name, clientID, err := m.softwareOwner(ctx, id)
	if err != nil {
		return err
	}
	tag, err := m.a.DB.Exec(ctx, `delete from software_assignments where id = $1 and software_id = $2`, assignmentID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound("assignment")
	}
	m.a.Audit(r, "delete", "software_assignment", assignmentID, clientID, "Removed an assignment of "+name)
	httpx.OK(w, map[string]any{"ok": true, "action": "delete"})
	return nil
}
