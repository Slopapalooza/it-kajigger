package fields

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Mount registers the definition endpoints under /custom-fields.
func Mount(priv chi.Router, a *app.App) {
	h := &defs{a: a}
	priv.Route("/custom-fields", func(r chi.Router) {
		r.Get("/", httpx.H(h.list))
		r.Post("/", httpx.H(h.create))
		r.Patch("/{id}", httpx.H(h.update))
		r.Delete("/{id}", httpx.H(h.remove))
	})
}

type defs struct{ a *app.App }

const entityError = "entity must be device, client, ticket, or contact"

// GET /custom-fields?entity=device|client|ticket|contact
func (h *defs) list(w http.ResponseWriter, r *http.Request) error {
	entity := r.URL.Query().Get("entity")
	if entity != "" && !ValidEntity(entity) {
		return httpx.BadRequest(entityError)
	}
	list, err := Load(r.Context(), h.a, entity)
	if err != nil {
		return err
	}
	counts := map[int64]int{}
	rows, err := h.a.DB.Query(r.Context(), `select field_id, count(*) from custom_field_values group by field_id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var n int
		if rows.Scan(&id, &n) == nil {
			counts[id] = n
		}
	}
	rows.Close()
	type item struct {
		Field
		EnvName    string `json:"env_name"`
		ValueCount int    `json:"value_count"`
	}
	items := make([]item, 0, len(list))
	for _, f := range list {
		items = append(items, item{Field: f, EnvName: EnvName(f), ValueCount: counts[f.ID]})
	}
	httpx.OK(w, map[string]any{"items": items, "total": len(items)})
	return nil
}

type defInput struct {
	Entity      *string   `json:"entity"`
	Key         *string   `json:"key"`
	Label       *string   `json:"label"`
	Type        *string   `json:"type"`
	Options     *[]string `json:"options"`
	Description *string   `json:"description"`
	Technicians *string   `json:"technicians"`
	Scripts     *string   `json:"scripts"`
	SortOrder   *int      `json:"sort_order"`
	Required    *bool     `json:"required"`
}

func (in *defInput) apply(f *Field) {
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	set(&f.Entity, in.Entity)
	set(&f.Key, in.Key)
	set(&f.Label, in.Label)
	set(&f.Type, in.Type)
	set(&f.Description, in.Description)
	set(&f.Technicians, in.Technicians)
	set(&f.Scripts, in.Scripts)
	if in.Options != nil {
		f.Options = *in.Options
	}
	if in.SortOrder != nil {
		f.SortOrder = *in.SortOrder
	}
	if in.Required != nil {
		f.Required = *in.Required
	}
}

func (f *Field) validate() error {
	if !ValidEntity(f.Entity) {
		return httpx.BadRequest(entityError)
	}
	f.Key = strings.ToLower(f.Key)
	if !keyRe.MatchString(f.Key) {
		return httpx.BadRequest("the key starts with a letter and has only lowercase letters, digits, and underscores (at most 63)")
	}
	if f.Label == "" || utf8.RuneCountInString(f.Label) > 100 {
		return httpx.BadRequest("give the field a label of at most 100 characters")
	}
	if !types[f.Type] {
		return httpx.BadRequest("unknown field type " + f.Type)
	}
	if utf8.RuneCountInString(f.Description) > 500 {
		return httpx.BadRequest("the description is at most 500 characters")
	}
	if f.Technicians != "edit" && f.Technicians != "read" && f.Technicians != "hidden" {
		return httpx.BadRequest("technicians must be edit, read, or hidden")
	}
	if f.Scripts != "none" && f.Scripts != "read" && f.Scripts != "read_write" {
		return httpx.BadRequest("scripts must be none, read, or read_write")
	}
	if !Scriptable(f.Entity) {
		f.Scripts = "none" // scripts never see ticket and contact fields
	}
	if f.Required {
		if Scriptable(f.Entity) {
			return httpx.BadRequest("only ticket and contact fields can be required")
		}
		if f.Technicians != "edit" {
			return httpx.BadRequest("a required field must be one technicians can edit")
		}
	}
	opts, seen := []string{}, map[string]bool{}
	if f.Type == "select" {
		for _, o := range f.Options {
			o = strings.TrimSpace(o)
			if o == "" || seen[strings.ToLower(o)] {
				continue
			}
			if utf8.RuneCountInString(o) > 100 {
				return httpx.BadRequest("each option is at most 100 characters")
			}
			seen[strings.ToLower(o)] = true
			opts = append(opts, o)
		}
		if len(opts) == 0 {
			return httpx.BadRequest("a list field needs at least one option")
		}
		if len(opts) > 200 {
			return httpx.BadRequest("a list field has at most 200 options")
		}
	}
	f.Options = opts
	return nil
}

// mayManage checks the permission for the entity's definitions. The route needs "Edit automation", which is
// enough for device and client fields; ticket and contact fields are service desk settings, for administrators.
func mayManage(r *http.Request, entity string) error {
	if Scriptable(entity) {
		return nil
	}
	if u := auth.From(r.Context()); u == nil || !u.IsAdmin() {
		return httpx.Forbidden("only an administrator can change ticket and contact fields")
	}
	return nil
}

func isUnique(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// POST /custom-fields
func (h *defs) create(w http.ResponseWriter, r *http.Request) error {
	var in defInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	f := Field{Type: "text", Technicians: "edit", Scripts: "read_write"}
	in.apply(&f)
	if in.Scripts == nil && f.Type == "secret" {
		f.Scripts = "none" // a secret reaches scripts only when its creator says so (review A2-33)
	}
	if err := f.validate(); err != nil {
		return err
	}
	if err := mayManage(r, f.Entity); err != nil {
		return err
	}
	err := h.a.DB.QueryRow(r.Context(), `insert into custom_fields(entity, key, label, type, options, description, technicians, scripts, sort_order, required)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) returning id`, f.Entity, f.Key, f.Label, f.Type, f.Options, f.Description, f.Technicians,
		f.Scripts, f.SortOrder, f.Required).Scan(&f.ID)
	if isUnique(err) {
		return httpx.Conflict("a " + f.Entity + " field with the key " + f.Key + " already exists")
	}
	if err != nil {
		return err
	}
	h.a.Audit(r, "create", "custom_field", f.ID, 0, f.Label)
	httpx.JSON(w, http.StatusCreated, f)
	return nil
}

func (h *defs) load(ctx context.Context, id int64) (Field, error) {
	var f Field
	err := h.a.DB.QueryRow(ctx, `select `+fieldCols+` from custom_fields f where f.id = $1`, id).Scan(f.scanArgs()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, httpx.NotFound("custom field")
	}
	return f, err
}

// PATCH /custom-fields/{id}. The entity and key never change (scripts and conditions refer to them), and the type
// changes only while no record has a value. Making a field required does not touch records that have no value;
// they need one the next time the field is saved.
func (h *defs) update(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	f, err := h.load(r.Context(), id)
	if err != nil {
		return err
	}
	if err := mayManage(r, f.Entity); err != nil {
		return err
	}
	var in defInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if (in.Entity != nil && strings.TrimSpace(*in.Entity) != f.Entity) || (in.Key != nil && strings.ToLower(strings.TrimSpace(*in.Key)) != f.Key) {
		return httpx.BadRequest("the entity and key of a field can't change; create a new field instead")
	}
	oldType := f.Type
	in.apply(&f)
	if err := f.validate(); err != nil {
		return err
	}
	if f.Type != oldType {
		var n int
		if err := h.a.DB.QueryRow(r.Context(), `select count(*) from custom_field_values where field_id = $1`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return httpx.BadRequest("the type can't change while records have a value in this field")
		}
	}
	if _, err := h.a.DB.Exec(r.Context(), `update custom_fields set label = $2, type = $3, options = $4, description = $5, technicians = $6,
		scripts = $7, sort_order = $8, required = $9, updated_at = now() where id = $1`, id, f.Label, f.Type, f.Options, f.Description, f.Technicians,
		f.Scripts, f.SortOrder, f.Required); err != nil {
		return err
	}
	h.a.Audit(r, "update", "custom_field", id, 0, f.Label)
	httpx.OK(w, f)
	return nil
}

// DELETE /custom-fields/{id} removes the field and every value in it.
func (h *defs) remove(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	f, err := h.load(r.Context(), id)
	if err != nil {
		return err
	}
	if err := mayManage(r, f.Entity); err != nil {
		return err
	}
	var label string
	err = h.a.DB.QueryRow(r.Context(), `delete from custom_fields where id = $1 returning label`, id).Scan(&label)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("custom field")
	}
	if err != nil {
		return err
	}
	h.a.Audit(r, "delete", "custom_field", id, 0, label)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---------------------------------------------------------------- values on one record

// Owner serves the values of one kind of record: GET and PUT {prefix}/custom-fields and
// POST {prefix}/custom-fields/{key}/reveal, where the prefix has an {id} parameter.
type Owner struct {
	Entity string
	// ClientOf returns the record's client (the record itself for clients), or httpx.NotFound.
	ClientOf func(ctx context.Context, id int64) (int64, error)
	// Writable refuses changes to a record that doesn't accept them (a closed ticket, for example). It runs inside the
	// transaction that saves the values, so it can lock the record against a concurrent change. May be nil.
	Writable func(ctx context.Context, db DB, id int64) error
	// Changed runs after a technician changes values (to check conditions again, for example). May be nil.
	Changed func(ctx context.Context, id int64)
}

// Mount registers the value endpoints on r.
func (o Owner) Mount(r chi.Router, a *app.App, prefix string) {
	h := &values{o: o, a: a}
	r.Get(prefix+"/custom-fields", httpx.H(h.get))
	r.Put(prefix+"/custom-fields", httpx.H(h.put))
	r.Post(prefix+"/custom-fields/{key}/reveal", httpx.H(h.reveal))
}

type values struct {
	o Owner
	a *app.App
}

func (h *values) record(r *http.Request) (id, clientID int64, err error) {
	if id, err = httpx.ID(r, "id"); err != nil {
		return 0, 0, err
	}
	clientID, err = h.o.ClientOf(r.Context(), id)
	return id, clientID, err
}

func (h *values) get(w http.ResponseWriter, r *http.Request) error {
	id, _, err := h.record(r)
	if err != nil {
		return err
	}
	list, err := Values(r.Context(), h.a, h.o.Entity, id, false)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": list, "total": len(list)})
	return nil
}

// PUT {values: {key: value}}. Keys left out are unchanged; null or "" clears a value.
func (h *values) put(w http.ResponseWriter, r *http.Request) error {
	id, clientID, err := h.record(r)
	if err != nil {
		return err
	}
	var in struct {
		Values map[string]any `json:"values"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if len(in.Values) == 0 {
		return httpx.BadRequest("no values to save")
	}
	list, err := Load(r.Context(), h.a, h.o.Entity)
	if err != nil {
		return err
	}
	todo, err := check(list, h.o.Entity, in.Values, false)
	if err != nil {
		return err
	}
	var uid int64
	if u := auth.From(r.Context()); u != nil {
		uid = u.ID
	}
	// All values or none: a failure on the third field must not leave the first two saved.
	var changed []string
	err = pgx.BeginFunc(r.Context(), h.a.DB, func(tx pgx.Tx) error {
		if h.o.Writable != nil {
			if err := h.o.Writable(r.Context(), tx, id); err != nil {
				return err
			}
		}
		var err error
		changed, err = todo.Save(r.Context(), h.a, tx, id, uid)
		return err
	})
	if err != nil {
		return err
	}
	if len(changed) > 0 {
		h.a.Audit(r, "update", h.o.Entity, id, clientID, ChangeSummary(changed))
		if h.o.Changed != nil {
			h.o.Changed(r.Context(), id)
		}
	}
	return h.get(w, r)
}

// POST .../custom-fields/{key}/reveal returns a secret value. Every reveal is audited.
func (h *values) reveal(w http.ResponseWriter, r *http.Request) error {
	id, clientID, err := h.record(r)
	if err != nil {
		return err
	}
	var f Field
	err = h.a.DB.QueryRow(r.Context(), `select `+fieldCols+` from custom_fields f where f.entity = $1 and f.key = $2`,
		h.o.Entity, chi.URLParam(r, "key")).Scan(f.scanArgs()...)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (f.Type != "secret" || f.Technicians == "hidden")) {
		return httpx.NotFound("secret field")
	}
	if err != nil {
		return err
	}
	var enc []byte
	err = h.a.DB.QueryRow(r.Context(), `select value_enc from custom_field_values where field_id = $1 and `+ownerCol(h.o.Entity)+` = $2`,
		f.ID, id).Scan(&enc)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && enc == nil) {
		return httpx.NotFound("value")
	}
	if err != nil {
		return err
	}
	plain, err := h.a.Vault.Open(enc)
	if err != nil {
		return err
	}
	h.a.Audit(r, "reveal", h.o.Entity, id, clientID, "Custom field "+f.Label)
	httpx.OK(w, map[string]any{"value": plain})
	return nil
}
