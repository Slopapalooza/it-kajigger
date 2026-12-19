// Package crud generates list/get/create/update/archive handlers for simple tables, so each PSA record type
// is declared once instead of hand-writing five handlers.
package crud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Kind is the storage type of a writable field.
type Kind int

const (
	Text Kind = iota
	Int
	Bool
	Date
	Time
	Numeric
	JSON
	TextArray
)

// Field is a writable column. The JSON key equals the column name.
type Field struct {
	Name     string
	Kind     Kind
	Required bool
}

// ClientMode says how rows relate to clients.
type ClientMode int

const (
	NoClient       ClientMode = iota
	ClientRequired            // client_id not null
	ClientOptional            // client_id null means global / shared
)

// Resource describes one table exposed over REST. The table is aliased "t" in all generated SQL.
type Resource struct {
	Table      string
	Label      string // singular, used in audit entries and errors
	Fields     []Field
	Search     []string // columns matched by ?q= (ILIKE)
	Client     ClientMode
	SoftDelete bool // table has archived_at
	// AdminPermanentDelete keeps ?permanent=1 to administrators: for records whose delete cascades to much more
	// than the record (a client takes its contacts, credentials, documents, and more with it). Others archive.
	AdminPermanentDelete bool
	NoUpdatedAt          bool              // table has no updated_at column
	Sort                 string            // default ORDER BY, e.g. "t.name"
	Extra                string            // extra select expressions, each starting with a comma
	Filters              map[string]string // query parameter -> SQL expression compared for equality
	// BeforeSave can validate or adjust the decoded body. id is 0 on create.
	BeforeSave func(r *http.Request, id int64, in map[string]any) error
	// AfterSave runs after a successful create or update.
	AfterSave func(r *http.Request, id int64, created bool)
	// SaveTx runs in the transaction of a create or update, right after the row is written, with the decoded body;
	// an error rolls the row back. With SaveTx, an update may carry no column at all (only what SaveTx stores).
	SaveTx func(ctx context.Context, tx pgx.Tx, r *http.Request, id int64, created bool, in map[string]any) error
	// Decorate adds to rows read for a response (list, get, create, update), for example related values.
	Decorate func(ctx context.Context, rows []map[string]any) error
	// AccessColumn is the expression holding a row's client for client access ("t.client_id" by default for
	// tables with a client; "t.id" for the clients table itself). Empty with NoClient: no client restriction.
	AccessColumn string
}

// access returns the client-access condition for rows of this resource.
func (res *Resource) access(r *http.Request, arg func(any) string) string {
	col := res.AccessColumn
	if col == "" && res.Client != NoClient {
		col = "t.client_id"
	}
	if col == "" {
		return "true"
	}
	return access.Filter(r, col, arg, res.Client == ClientOptional)
}

// Mount registers the handlers on r (typically inside r.Route("/contacts", ...)).
func (res *Resource) Mount(r chi.Router, a *app.App) {
	h := &handler{res: res, a: a}
	r.Get("/", httpx.H(h.list))
	r.Post("/", httpx.H(h.create))
	r.Get("/{id}", httpx.H(h.get))
	r.Patch("/{id}", httpx.H(h.update))
	r.Delete("/{id}", httpx.H(h.delete))
	if res.SoftDelete {
		r.Post("/{id}/restore", httpx.H(h.restore))
	}
}

type handler struct {
	res *Resource
	a   *app.App
}

func (h *handler) selectSQL() string {
	return "select t.*" + h.res.Extra + " from " + h.res.Table + " t"
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) error {
	res, q := h.res, r.URL.Query()
	where := []string{"true"}
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if res.SoftDelete {
		switch q.Get("archived") {
		case "1", "true":
			where = append(where, "t.archived_at is not null")
		case "all":
		default:
			where = append(where, "t.archived_at is null")
		}
	}
	if res.Client != NoClient {
		if cid, ok := httpx.QInt64(r, "client_id"); ok {
			if res.Client == ClientOptional && q.Get("include_global") == "1" {
				where = append(where, "(t.client_id = "+arg(cid)+" or t.client_id is null)")
			} else {
				where = append(where, "t.client_id = "+arg(cid))
			}
		} else if res.Client == ClientOptional && q.Get("global") == "1" {
			where = append(where, "t.client_id is null")
		} else if res.Client == ClientOptional && q.Get("client_only") == "1" {
			where = append(where, "t.client_id is not null")
		}
	}
	for param, expr := range res.Filters {
		if v := q.Get(param); v != "" {
			where = append(where, expr+"::text = "+arg(v))
		}
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" && len(res.Search) > 0 {
		p := arg(s)
		var ors []string
		for _, col := range res.Search {
			ors = append(ors, col+"::text ilike '%' || "+p+" || '%'")
		}
		where = append(where, "("+strings.Join(ors, " or ")+")")
	}
	where = append(where, res.access(r, arg))
	cond := strings.Join(where, " and ")

	var total int64
	if err := h.a.DB.QueryRow(r.Context(), "select count(*) from "+res.Table+" t where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	limit := httpx.QInt(r, "limit", 100, 1, 1000)
	offset := httpx.QInt(r, "offset", 0, 0, 1<<30)
	sql := fmt.Sprintf("%s where %s order by %s limit %d offset %d", h.selectSQL(), cond, h.orderBy(q.Get("sort")), limit, offset)
	items, err := h.a.QueryMaps(r.Context(), sql, args...)
	if err != nil {
		return err
	}
	scrub(items...)
	if res.Decorate != nil {
		if err := res.Decorate(r.Context(), items); err != nil {
			return err
		}
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

func (h *handler) orderBy(sort string) string {
	def := h.res.Sort
	if def == "" {
		def = "t.id desc"
	}
	if sort == "" {
		return def
	}
	dir := "asc"
	if strings.HasPrefix(sort, "-") {
		dir, sort = "desc", sort[1:]
	}
	allowed := sort == "id" || sort == "created_at" || (sort == "updated_at" && !h.res.NoUpdatedAt)
	for _, f := range h.res.Fields {
		if f.Name == sort {
			allowed = true
		}
	}
	if !allowed {
		return def
	}
	return "t." + sort + " " + dir + " nulls last, t.id"
}

func (h *handler) fetch(r *http.Request, id int64) (map[string]any, error) {
	args := []any{id}
	cond := h.res.access(r, func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) })
	row, err := h.a.QueryMap(r.Context(), h.selectSQL()+" where t.id = $1 and "+cond, args...)
	if err != nil {
		return nil, err
	}
	scrub(row)
	if h.res.Decorate != nil {
		if err := h.res.Decorate(r.Context(), []map[string]any{row}); err != nil {
			return nil, err
		}
	}
	return row, nil
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := h.fetch(r, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) error {
	res := h.res
	var in map[string]any
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if res.BeforeSave != nil {
		if err := res.BeforeSave(r, 0, in); err != nil {
			return err
		}
	}
	var cols, vals []string
	var args []any
	add := func(col, cast string, v any) {
		args = append(args, v)
		cols = append(cols, col)
		vals = append(vals, "$"+strconv.Itoa(len(args))+cast)
	}
	var clientID int64
	if res.Client != NoClient {
		v, err := coerce(Field{Name: "client_id", Kind: Int}, in["client_id"])
		if err != nil {
			return err
		}
		if v == nil {
			if res.Client == ClientRequired {
				return httpx.BadRequest("client_id is required")
			}
		} else {
			clientID = v.(int64)
			add("client_id", "", clientID)
		}
		// The access middleware checks a numeric client_id in the body; this also covers one sent as a string. A row
		// without a client (a shared vendor, a global folder) belongs to every client: technicians limited to some
		// clients may read those but not create them.
		if err := access.Allowed(r, &clientID, false); err != nil {
			return err
		}
	}
	for _, f := range res.Fields {
		raw, present := in[f.Name]
		v, err := coerce(f, raw)
		if err != nil {
			return err
		}
		if v == nil {
			if f.Required {
				return httpx.BadRequest(f.Name + " is required")
			}
			if !present {
				continue // keep the column default
			}
		}
		add(f.Name, cast(f.Kind), v)
	}
	if len(cols) == 0 {
		return httpx.BadRequest("no fields provided")
	}
	var id int64
	sql := fmt.Sprintf("insert into %s (%s) values (%s) returning id", res.Table, strings.Join(cols, ", "), strings.Join(vals, ", "))
	err := pgx.BeginFunc(r.Context(), h.a.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), sql, args...).Scan(&id); err != nil {
			return err
		}
		if res.SaveTx != nil {
			return res.SaveTx(r.Context(), tx, r, id, true, in)
		}
		return nil
	})
	if err != nil {
		return err
	}
	h.a.Audit(r, "create", res.Label, id, clientID, summarize(in))
	if res.AfterSave != nil {
		res.AfterSave(r, id, true)
	}
	row, err := h.fetch(r, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

func (h *handler) update(w http.ResponseWriter, r *http.Request) error {
	res := h.res
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in map[string]any
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	// Only rows the technician may see can change (fetch applies client access), whatever routed the request here.
	if _, err := h.fetch(r, id); err != nil {
		return err
	}
	if res.BeforeSave != nil {
		if err := res.BeforeSave(r, id, in); err != nil {
			return err
		}
	}
	var sets []string
	var args []any
	for _, f := range res.Fields {
		raw, present := in[f.Name]
		if !present {
			continue
		}
		v, err := coerce(f, raw)
		if err != nil {
			return err
		}
		if v == nil && f.Required {
			return httpx.BadRequest(f.Name + " cannot be empty")
		}
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s = $%d%s", f.Name, len(args), cast(f.Kind)))
	}
	if len(sets) == 0 && (res.SaveTx == nil || len(in) == 0) {
		return httpx.BadRequest("no fields provided")
	}
	if !res.NoUpdatedAt {
		sets = append(sets, "updated_at = now()")
	} else if len(sets) == 0 {
		sets = append(sets, "id = id") // still finds out whether the row exists
	}
	args = append(args, id)
	err = pgx.BeginFunc(r.Context(), h.a.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), fmt.Sprintf("update %s set %s where id = $%d", res.Table, strings.Join(sets, ", "), len(args)), args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.NotFound(res.Label)
		}
		if res.SaveTx != nil {
			return res.SaveTx(r.Context(), tx, r, id, false, in)
		}
		return nil
	})
	if err != nil {
		return err
	}
	row, err := h.fetch(r, id)
	if err != nil {
		return err
	}
	h.a.Audit(r, "update", res.Label, id, rowClient(row), summarize(row))
	if res.AfterSave != nil {
		res.AfterSave(r, id, false)
	}
	httpx.OK(w, row)
	return nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) error {
	res := h.res
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	permanent := !res.SoftDelete || r.URL.Query().Get("permanent") == "1"
	if permanent && res.SoftDelete && res.AdminPermanentDelete {
		if u := auth.From(r.Context()); u == nil || !u.IsAdmin() {
			return httpx.Forbidden("only an administrator can delete a " + res.Label + " permanently; archive it instead")
		}
	}
	row, err := h.fetch(r, id)
	if err != nil {
		return err
	}
	action := "delete"
	if !permanent {
		action = "archive"
		_, err = h.a.DB.Exec(r.Context(), "update "+res.Table+" set archived_at = now() where id = $1", id)
	} else {
		_, err = h.a.DB.Exec(r.Context(), "delete from "+res.Table+" where id = $1", id)
	}
	if err != nil {
		return err
	}
	h.a.Audit(r, action, res.Label, id, rowClient(row), summarize(row))
	httpx.OK(w, map[string]any{"ok": true, "action": action})
	return nil
}

func (h *handler) restore(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if _, err := h.fetch(r, id); err != nil {
		return err
	}
	tag, err := h.a.DB.Exec(r.Context(), "update "+h.res.Table+" set archived_at = null where id = $1", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound(h.res.Label)
	}
	row, err := h.fetch(r, id)
	if err != nil {
		return err
	}
	h.a.Audit(r, "restore", h.res.Label, id, rowClient(row), summarize(row))
	httpx.OK(w, row)
	return nil
}

// scrub removes sealed columns (anything ending in _enc or _hash) and payment processor identifiers, and flags
// which secrets are set.
func scrub(rows ...map[string]any) {
	for _, row := range rows {
		for k, v := range row {
			if strings.HasSuffix(k, "_enc") {
				row["has_"+strings.TrimSuffix(k, "_enc")] = v != nil
				delete(row, k)
			} else if strings.HasSuffix(k, "_hash") || k == "stripe_customer_id" {
				delete(row, k)
			} else if k == "autopay_method_id" {
				// The payment processor's identifier stays on the server.
				row["has_autopay"] = v != nil
				delete(row, k)
			}
		}
	}
}

// Scrub is exported for modules that query rows themselves.
func Scrub(rows ...map[string]any) { scrub(rows...) }

func rowClient(row map[string]any) int64 {
	if v, ok := row["client_id"].(int64); ok {
		return v
	}
	return 0
}

func summarize(m map[string]any) string {
	for _, k := range []string{"name", "title", "subject", "hostname"} {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func cast(k Kind) string {
	switch k {
	case Date:
		return "::text::date"
	case Time:
		return "::text::timestamptz"
	case Numeric:
		return "::text::numeric"
	case JSON:
		return "::text::jsonb"
	case TextArray:
		return "::text[]"
	}
	return ""
}

// coerce converts a decoded JSON value to the Go value sent to PostgreSQL. nil means SQL NULL.
func coerce(f Field, v any) (any, error) {
	bad := func(want string) (any, error) {
		return nil, httpx.BadRequest(fmt.Sprintf("%s must be %s", f.Name, want))
	}
	if v == nil {
		return nil, nil
	}
	switch f.Kind {
	case Text:
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) == "" {
				return nil, nil
			}
			return x, nil
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64), nil
		}
		return bad("a string")
	case Int:
		switch x := v.(type) {
		case float64:
			if x != float64(int64(x)) {
				return bad("a whole number")
			}
			return int64(x), nil
		case string:
			if strings.TrimSpace(x) == "" {
				return nil, nil
			}
			n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
			if err != nil {
				return bad("a whole number")
			}
			return n, nil
		}
		return bad("a whole number")
	case Bool:
		if b, ok := v.(bool); ok {
			return b, nil
		}
		return bad("true or false")
	case Date, Time, Numeric:
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) == "" {
				return nil, nil
			}
			return strings.TrimSpace(x), nil
		case float64:
			if f.Kind == Numeric {
				return strconv.FormatFloat(x, 'f', -1, 64), nil
			}
		}
		return bad("a valid value")
	case JSON:
		b, err := json.Marshal(v)
		if err != nil {
			return bad("valid JSON")
		}
		return string(b), nil
	case TextArray:
		arr, ok := v.([]any)
		if !ok {
			return bad("a list of strings")
		}
		out := make([]string, 0, len(arr))
		for _, e := range arr {
			s, ok := e.(string)
			if !ok {
				return bad("a list of strings")
			}
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out, nil
	}
	return nil, nil
}
