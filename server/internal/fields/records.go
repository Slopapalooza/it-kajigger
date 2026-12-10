package fields

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// Values sent with a record's own create and update requests (tickets and contacts): {"custom_fields": {key: value}}.

// Pending is a checked set of values for one record, ready to store with Save.
type Pending struct {
	entity string
	items  []pending
}

type pending struct {
	f Field
	v string
}

// Empty reports whether there is nothing to store.
func (p *Pending) Empty() bool { return p == nil || len(p.items) == 0 }

// Check validates the custom_fields object of a request. raw is the decoded JSON value (nil when the request had
// none). Keys left out are unchanged and null or "" clears a value. When creating, every required field needs a
// value; otherwise a required field can't be cleared. Only fields technicians can edit are accepted.
func Check(ctx context.Context, db DB, entity string, raw any, creating bool) (*Pending, error) {
	var in map[string]any
	switch x := raw.(type) {
	case nil:
	case map[string]any:
		in = x
	default:
		return nil, httpx.BadRequest("custom_fields must be an object of field keys and values")
	}
	if len(in) == 0 && !creating {
		return &Pending{entity: entity}, nil
	}
	list, err := load(ctx, db, entity)
	if err != nil {
		return nil, err
	}
	return check(list, entity, in, creating)
}

// check is Check after the definitions are loaded.
func check(list []Field, entity string, in map[string]any, creating bool) (*Pending, error) {
	defs := byKey(list)
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	p := &Pending{entity: entity}
	set := map[string]bool{}
	for _, k := range keys {
		f, ok := defs[k]
		if !ok {
			return nil, httpx.BadRequest("no " + entity + " field has the key " + k)
		}
		if f.Technicians != "edit" {
			return nil, httpx.BadRequest(f.Label + " can't be edited here")
		}
		v, err := f.Normalize(in[k])
		if err != nil {
			return nil, httpx.BadRequest(err.Error())
		}
		if v == "" && f.Required {
			return nil, httpx.BadRequest(f.Label + " is required")
		}
		set[k] = v != ""
		p.items = append(p.items, pending{f, v})
	}
	if creating {
		var missing []string
		for _, f := range list {
			if f.Required && !set[f.Key] {
				missing = append(missing, f.Label)
			}
		}
		switch len(missing) {
		case 0:
		case 1:
			return nil, httpx.BadRequest(missing[0] + " is required")
		default:
			return nil, httpx.BadRequest("these fields are required: " + strings.Join(missing, ", "))
		}
	}
	return p, nil
}

// Save stores the values on record id (inside the caller's transaction when db is one) and returns the labels of
// the fields whose value changed.
func (p *Pending) Save(ctx context.Context, a *app.App, db DB, id, userID int64) ([]string, error) {
	if p.Empty() {
		return nil, nil
	}
	var changed []string
	for _, it := range p.items {
		ok, err := store(ctx, a, db, it.f, id, it.v, "technician", userID, 0)
		if err != nil {
			return nil, err
		}
		if ok {
			changed = append(changed, it.f.Label)
		}
	}
	return changed, nil
}

// ChangeSummary is the audit text for changed custom fields.
func ChangeSummary(labels []string) string { return "Custom fields: " + strings.Join(labels, ", ") }

// Attach adds "custom_fields": {key: value} to each row (rows have an int64 "id"): the values technicians can
// see, typed like Value.Value. Secrets are left out; empty fields are absent.
func Attach(ctx context.Context, db DB, entity string, rows ...map[string]any) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(rows))
	byID := make(map[int64]map[string]any, len(rows))
	for _, r := range rows {
		cf := map[string]any{}
		r["custom_fields"] = cf
		if id, ok := r["id"].(int64); ok {
			ids = append(ids, id)
			byID[id] = cf
		}
	}
	col := ownerCol(entity)
	res, err := db.Query(ctx, `select v.`+col+`, `+fieldCols+`, v.value
		from custom_field_values v join custom_fields f on f.id = v.field_id
		where v.`+col+` = any($1) and f.entity = $2 and f.technicians <> 'hidden' and f.type <> 'secret' and v.value is not null`, ids, entity)
	if err != nil {
		return fmt.Errorf("custom field values: %w", err)
	}
	defer res.Close()
	for res.Next() {
		var id int64
		var f Field
		var v string
		if err := res.Scan(append(append([]any{&id}, f.scanArgs()...), &v)...); err != nil {
			return err
		}
		if cf := byID[id]; cf != nil && v != "" {
			cf[f.Key] = f.Typed(v)
		}
	}
	return res.Err()
}
