package psa

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/access"
	"kajigger/internal/crud"
	"kajigger/internal/httpx"
)

// dbtx is satisfied by both the connection pool and a transaction.
type dbtx interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ---------------------------------------------------------------- request bodies

// fields reads typed values from a decoded JSON object. The first validation error sticks in err, so a handler
// can read every field and check once.
type fields struct {
	m   map[string]any
	err error
}

func decodeFields(r *http.Request) (*fields, error) {
	var v any
	if err := httpx.Decode(r, &v); err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, httpx.BadRequest("request body must be a JSON object")
	}
	return &fields{m: m}, nil
}

func (f *fields) fail(msg string) {
	if f.err == nil {
		f.err = httpx.BadRequest(msg)
	}
}

// has reports whether the key was sent at all (even as null), which is how PATCH tells "clear" from "keep".
func (f *fields) has(k string) bool {
	_, ok := f.m[k]
	return ok
}

// str returns the string at k unchanged; null and absent read as "".
func (f *fields) str(k string) string {
	switch v := f.m[k].(type) {
	case nil:
		return ""
	case string:
		return v
	}
	f.fail(k + " must be a string")
	return ""
}

// text returns the trimmed string at k, or nil when it is null, absent, or blank.
func (f *fields) text(k string) *string {
	if s := strings.TrimSpace(f.str(k)); s != "" {
		return &s
	}
	return nil
}

// integer returns the whole number at k (a JSON number or a numeric string), or nil when null, absent, or blank.
func (f *fields) integer(k string) *int64 {
	switch v := f.m[k].(type) {
	case nil:
		return nil
	case float64:
		if v == float64(int64(v)) {
			n := int64(v)
			return &n
		}
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			return &n
		}
	}
	f.fail(k + " must be a whole number")
	return nil
}

// id returns a record id; null, blank, and 0 all mean "none".
func (f *fields) id(k string) *int64 {
	n := f.integer(k)
	if n == nil || *n == 0 {
		return nil
	}
	if *n < 0 {
		f.fail(k + " must be a positive whole number")
		return nil
	}
	return n
}

func (f *fields) flag(k string) bool {
	switch v := f.m[k].(type) {
	case nil:
		return false
	case bool:
		return v
	}
	f.fail(k + " must be true or false")
	return false
}

// enum returns the string at k when it is one of allowed.
func (f *fields) enum(k string, allowed []string) string {
	s, _ := f.m[k].(string)
	if !slices.Contains(allowed, s) {
		f.fail(k + " must be one of: " + strings.Join(allowed, ", "))
		return ""
	}
	return s
}

var timestampLayouts = []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02"}

// timestamp returns an ISO 8601 date or timestamp as text (for a $n::text::timestamptz cast), or nil.
func (f *fields) timestamp(k string) *string {
	s := f.text(k)
	if s == nil {
		return nil
	}
	for _, layout := range timestampLayouts {
		if _, err := time.Parse(layout, *s); err == nil {
			return s
		}
	}
	f.fail(k + " must be an ISO 8601 date or timestamp")
	return nil
}

// email returns a plain email address at k, or nil.
func (f *fields) email(k string) *string {
	s := f.text(k)
	if s != nil && !validEmail(*s) {
		f.fail(k + " must be a valid email address")
		return nil
	}
	return s
}

func validEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s
}

// ---------------------------------------------------------------- query strings

// qID reads an optional record id from the query string.
func qID(r *http.Request, name string) (int64, bool, error) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, false, httpx.BadRequest(name + " must be a positive whole number")
	}
	return v, true, nil
}

// qBool reads an optional boolean (1, true, 0, false) from the query string.
func qBool(r *http.Request, name string) (val, ok bool, err error) {
	switch r.URL.Query().Get(name) {
	case "":
		return false, false, nil
	case "1", "true":
		return true, true, nil
	case "0", "false":
		return false, true, nil
	}
	return false, false, httpx.BadRequest(name + " must be 1 or 0")
}

// ---------------------------------------------------------------- list queries

// filter collects WHERE conditions and their positional arguments. Conditions are fixed SQL fragments; only
// argument values come from the request.
type filter struct {
	where []string
	args  []any
}

func (f *filter) arg(v any) string {
	f.args = append(f.args, v)
	return "$" + strconv.Itoa(len(f.args))
}

// add appends a condition, replacing each "?" with one placeholder bound to v.
func (f *filter) add(expr string, v any) {
	f.where = append(f.where, strings.ReplaceAll(expr, "?", f.arg(v)))
}

func (f *filter) raw(expr string) { f.where = append(f.where, expr) }

// access limits col to the clients the technician may see (no-op for technicians with every client). nullOK keeps
// rows without a client (global records).
func (f *filter) access(r *http.Request, col string, nullOK bool) {
	if c := access.Filter(r, col, f.arg, nullOK); c != "true" {
		f.raw(c)
	}
}

func (f *filter) sql() string {
	if len(f.where) == 0 {
		return "true"
	}
	return strings.Join(f.where, " and ")
}

// ids adds an equality condition for each (query parameter, column) pair that is present.
func (f *filter) ids(r *http.Request, pairs ...string) error {
	for i := 0; i+1 < len(pairs); i += 2 {
		v, ok, err := qID(r, pairs[i])
		if err != nil {
			return err
		}
		if ok {
			f.add(pairs[i+1]+" = ?", v)
		}
	}
	return nil
}

// search adds a case-insensitive substring match of ?q= over cols.
func (f *filter) search(r *http.Request, cols ...string) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		return
	}
	p := f.arg(q)
	ors := make([]string, len(cols))
	for i, col := range cols {
		ors[i] = col + "::text ilike '%' || " + p + " || '%'"
	}
	f.raw("(" + strings.Join(ors, " or ") + ")")
}

// archived applies the standard ?archived= convention: default active rows, 1 archived rows, all both.
func (f *filter) archived(r *http.Request) {
	switch r.URL.Query().Get("archived") {
	case "1", "true":
		f.raw("t.archived_at is not null")
	case "all":
	default:
		f.raw("t.archived_at is null")
	}
}

// clientScope applies ?client_id= (with include_global=1 to add shared rows) and ?global=1 for tables where a
// null client means "shared across all clients".
func (f *filter) clientScope(r *http.Request) error {
	cid, ok, err := qID(r, "client_id")
	if err != nil {
		return err
	}
	switch {
	case ok && r.URL.Query().Get("include_global") == "1":
		f.add("(t.client_id = ? or t.client_id is null)", cid)
	case ok:
		f.add("t.client_id = ?", cid)
	case r.URL.Query().Get("global") == "1":
		f.raw("t.client_id is null")
	}
	return nil
}

// orderBy maps ?sort= ("-field" for descending) through a whitelist of SQL expressions.
func orderBy(r *http.Request, allowed map[string]string, def string) string {
	sort := r.URL.Query().Get("sort")
	dir := "asc"
	if strings.HasPrefix(sort, "-") {
		dir, sort = "desc", sort[1:]
	}
	expr, ok := allowed[sort]
	if !ok {
		return def
	}
	return expr + " " + dir + " nulls last, t.id"
}

// page runs the count and the limited select for a list endpoint. from starts with " from".
func (m *module) page(r *http.Request, cols, from string, f *filter, order string) (httpx.List, error) {
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*)"+from+" where "+f.sql(), f.args...).Scan(&total); err != nil {
		return httpx.List{}, err
	}
	sql := fmt.Sprintf("%s%s where %s order by %s limit %d offset %d", cols, from, f.sql(), order,
		httpx.QInt(r, "limit", 100, 1, 1000), httpx.QInt(r, "offset", 0, 0, 1<<30))
	items, err := m.a.QueryMaps(r.Context(), sql, f.args...)
	if err != nil {
		return httpx.List{}, err
	}
	return httpx.List{Items: items, Total: total}, nil
}

// ---------------------------------------------------------------- updates

// setter collects "column = value" assignments for an UPDATE statement.
type setter struct {
	sets []string
	args []any
}

// set assigns a bound value; cast is appended to the placeholder (for example "::text::timestamptz").
func (s *setter) set(col string, v any, cast ...string) {
	s.args = append(s.args, v)
	s.sets = append(s.sets, col+" = $"+strconv.Itoa(len(s.args))+strings.Join(cast, ""))
}

// raw assigns a fixed SQL expression such as "resolved_at = now()".
func (s *setter) raw(assignment string) { s.sets = append(s.sets, assignment) }

func (s *setter) empty() bool { return len(s.sets) == 0 }

// exec runs "update <table> set ... where id = <id>".
func (s *setter) exec(ctx context.Context, db dbtx, table string, id int64) error {
	args := append(s.args[:len(s.args):len(s.args)], id)
	_, err := db.Exec(ctx, "update "+table+" set "+strings.Join(s.sets, ", ")+" where id = $"+strconv.Itoa(len(args)), args...)
	return err
}

// insert runs "insert into <table> (...) values (...) returning id" with the same assignments, so one setter can
// serve both a create and an update handler.
func (s *setter) insert(ctx context.Context, db dbtx, table string) (int64, error) {
	cols, vals := make([]string, len(s.sets)), make([]string, len(s.sets))
	for i, a := range s.sets {
		cols[i], vals[i], _ = strings.Cut(a, " = ")
	}
	var id int64
	err := db.QueryRow(ctx, "insert into "+table+" ("+strings.Join(cols, ", ")+") values ("+strings.Join(vals, ", ")+") returning id", s.args...).Scan(&id)
	return id, err
}

// ---------------------------------------------------------------- shared lookups

// notFound turns pgx.ErrNoRows into a 404 that names the record.
func notFound(err error, what string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound(what)
	}
	return err
}

// clientOf returns the client that owns a row. table is always a constant from this package.
func clientOf(ctx context.Context, db dbtx, table string, id int64) (clientID *int64, found bool, err error) {
	err = db.QueryRow(ctx, "select client_id from "+table+" where id = $1", id).Scan(&clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	return clientID, err == nil, err
}

// checkOwned verifies that a referenced row (contact, device, vendor, folder, ...) exists and belongs to the
// given client. With allowGlobal, a row without a client (an MSP-wide vendor) is accepted too.
func checkOwned(ctx context.Context, db dbtx, table, field string, id *int64, clientID int64, allowGlobal bool) error {
	if id == nil {
		return nil
	}
	owner, found, err := clientOf(ctx, db, table, *id)
	if err != nil {
		return err
	}
	if !found {
		return httpx.BadRequest(field + " does not exist")
	}
	if owner == nil && allowGlobal {
		return nil
	}
	if owner == nil || *owner != clientID {
		return httpx.BadRequest(field + " belongs to a different client")
	}
	return nil
}

func clientExists(ctx context.Context, db dbtx, id int64) error {
	var ok bool
	if err := db.QueryRow(ctx, `select exists(select 1 from clients where id = $1)`, id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return httpx.BadRequest("client_id does not exist")
	}
	return nil
}

// fetchResource returns one row of a crud.Resource in the same shape its generated GET handler returns.
func (m *module) fetchResource(ctx context.Context, res *crud.Resource, id int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, "select t.*"+res.Extra+" from "+res.Table+" t where t.id = $1", id)
	if err != nil {
		return nil, notFound(err, res.Label)
	}
	crud.Scrub(row)
	return row, nil
}

// anyID reads a record id from a loosely typed JSON value (number or numeric string). ok is false for "none".
func anyID(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), x > 0 && x == float64(int64(x))
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil && n > 0
	}
	return 0, false
}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func sameID(a, b *int64) bool { return deref(a) == deref(b) }
