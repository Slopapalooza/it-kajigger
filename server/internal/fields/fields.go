// Package fields implements custom fields: typed values on devices, clients, tickets, and contacts. Technicians
// edit them on the record's page. Device and client fields are also for automation: scripts read them as
// environment variables and set them by printing KJ-FIELD lines, and device policies can alert on them. Ticket
// and contact fields can be required. See docs/api/rmm.md, "Custom fields".
package fields

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/app"
)

// Entities that carry custom fields.
const (
	Device  = "device"
	Client  = "client"
	Ticket  = "ticket"
	Contact = "contact"
)

// ValidEntity reports whether entity carries custom fields.
func ValidEntity(entity string) bool {
	return entity == Device || entity == Client || entity == Ticket || entity == Contact
}

// Scriptable reports whether scripts can read and set the entity's fields (devices and clients). The other
// entities' fields can be required instead.
func Scriptable(entity string) bool { return entity == Device || entity == Client }

// DB is satisfied by both the connection pool and a transaction.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const (
	maxText = 1000  // text, url, select
	maxLong = 10000 // multiline, secret
)

var (
	keyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	types = map[string]bool{"text": true, "multiline": true, "number": true, "checkbox": true, "date": true, "select": true, "url": true, "secret": true}
)

// Field is a custom field definition.
type Field struct {
	ID          int64    `json:"id"`
	Entity      string   `json:"entity"`
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Type        string   `json:"type"`
	Options     []string `json:"options"`
	Description string   `json:"description"`
	Technicians string   `json:"technicians"` // edit | read | hidden
	Scripts     string   `json:"scripts"`     // none | read | read_write
	SortOrder   int      `json:"sort_order"`
	Required    bool     `json:"required"` // tickets and contacts: a value is needed on create and can't be cleared
}

const fieldCols = `f.id, f.entity, f.key, f.label, f.type, f.options, f.description, f.technicians, f.scripts, f.sort_order, f.required`

func (f *Field) scanArgs() []any {
	return []any{&f.ID, &f.Entity, &f.Key, &f.Label, &f.Type, &f.Options, &f.Description, &f.Technicians, &f.Scripts, &f.SortOrder, &f.Required}
}

// Load returns the definitions for an entity ("" for all) in display order.
func Load(ctx context.Context, a *app.App, entity string) ([]Field, error) {
	return load(ctx, a.DB, entity)
}

func load(ctx context.Context, db DB, entity string) ([]Field, error) {
	rows, err := db.Query(ctx, `select `+fieldCols+` from custom_fields f where $1 = '' or f.entity = $1
		order by f.entity, f.sort_order, f.label`, entity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Field{}
	for rows.Next() {
		var f Field
		if err := rows.Scan(f.scanArgs()...); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func byKey(list []Field) map[string]Field {
	m := make(map[string]Field, len(list))
	for _, f := range list {
		m[f.Key] = f
	}
	return m
}

// Normalize checks a value against the field's type and returns its stored form; "" means no value.
func (f Field) Normalize(v any) (string, error) {
	var s string
	switch x := v.(type) {
	case nil:
		return "", nil
	case string:
		s = x
	case bool:
		s = strconv.FormatBool(x)
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		s = x.String()
	default:
		return "", fmt.Errorf("%s: unsupported value", f.Label)
	}
	if f.Type == "multiline" || f.Type == "secret" {
		s = strings.TrimRight(s, "\r\n")
		if strings.TrimSpace(s) == "" {
			s = ""
		}
	} else {
		s = strings.TrimSpace(s)
	}
	if s == "" {
		return "", nil
	}
	if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return "", fmt.Errorf("%s: the value is not valid text", f.Label)
	}
	limit := maxText
	if f.Type == "multiline" || f.Type == "secret" {
		limit = maxLong
	}
	if utf8.RuneCountInString(s) > limit {
		return "", fmt.Errorf("%s: at most %d characters", f.Label, limit)
	}
	switch f.Type {
	case "text":
		s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
	case "number":
		n, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsInf(n, 0) || math.IsNaN(n) {
			return "", fmt.Errorf("%s: enter a number", f.Label)
		}
		s = strconv.FormatFloat(n, 'f', -1, 64)
	case "checkbox":
		switch strings.ToLower(s) {
		case "true", "yes", "y", "1", "on":
			s = "true"
		case "false", "no", "n", "0", "off":
			s = "false"
		default:
			return "", fmt.Errorf("%s: use true or false", f.Label)
		}
	case "date":
		t, ok := ParseDate(s)
		if !ok {
			return "", fmt.Errorf("%s: use a date like 2027-03-31", f.Label)
		}
		s = t.Format("2006-01-02")
	case "select":
		match := ""
		for _, o := range f.Options {
			if strings.EqualFold(o, s) {
				match = o
				break
			}
		}
		if match == "" {
			return "", fmt.Errorf("%s: choose one of %s", f.Label, strings.Join(f.Options, ", "))
		}
		s = match
	case "url":
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", fmt.Errorf("%s: enter a web address that starts with https://", f.Label)
		}
	}
	return s, nil
}

// ParseDate reads the date formats scripts commonly print: 2027-03-31, RFC 3339, and US month/day/year.
func ParseDate(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02", time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05",
		"1/2/2006", "1/2/2006 3:04:05 PM", "1/2/2006 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Typed converts a stored value to its JSON form: numbers and checkboxes become numbers and booleans.
func (f Field) Typed(s string) any {
	switch f.Type {
	case "number":
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			return n
		}
	case "checkbox":
		return s == "true"
	}
	return s
}

// EnvName is the environment variable a script reads the field from ("" for fields scripts never see).
func EnvName(f Field) string {
	switch f.Entity {
	case Client:
		return "KJ_CLIENT_FIELD_" + strings.ToUpper(f.Key)
	case Device:
		return "KJ_FIELD_" + strings.ToUpper(f.Key)
	}
	return ""
}

// ownerCol is the custom_field_values column that holds the record. Only valid entities reach it.
func ownerCol(entity string) string {
	switch entity {
	case Device:
		return "device_id"
	case Ticket:
		return "ticket_id"
	case Contact:
		return "contact_id"
	}
	return "client_id"
}

// store writes one value ("" removes it) and reports whether it changed.
func store(ctx context.Context, a *app.App, db DB, f Field, id int64, s, source string, userID, jobID int64) (bool, error) {
	col := ownerCol(f.Entity)
	var cur *string
	var curEnc []byte
	exists := true
	err := db.QueryRow(ctx, `select value, value_enc from custom_field_values where field_id = $1 and `+col+` = $2`,
		f.ID, id).Scan(&cur, &curEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		exists = false
	} else if err != nil {
		return false, err
	}
	old := ""
	switch {
	case cur != nil:
		old = *cur
	case curEnc != nil:
		if old, err = a.Vault.Open(curEnc); err != nil {
			old = "\x00" // unreadable: rewrite it
		}
	}
	if (exists && old == s) || (!exists && s == "") {
		return false, nil
	}
	if s == "" {
		_, err = db.Exec(ctx, `delete from custom_field_values where field_id = $1 and `+col+` = $2`, f.ID, id)
		return err == nil, err
	}
	var val *string
	var enc []byte
	if f.Type == "secret" {
		if enc, err = a.Vault.Seal(s); err != nil {
			return false, err
		}
	} else {
		val = &s
	}
	_, err = db.Exec(ctx, `insert into custom_field_values(field_id, `+col+`, value, value_enc, source, updated_by, job_id, updated_at)
		values($1, $2, $3, $4, $5, nullif($6, 0), nullif($7, 0), now())
		on conflict (field_id, `+col+`) where `+col+` is not null do update set value = excluded.value, value_enc = excluded.value_enc,
			source = excluded.source, updated_by = excluded.updated_by, job_id = excluded.job_id, updated_at = now()`,
		f.ID, id, val, enc, source, userID, jobID)
	return err == nil, err
}

// Value is a field with its value on one record.
type Value struct {
	Field
	Value     any        `json:"value"`     // nil for secrets and empty fields
	HasValue  bool       `json:"has_value"` // a value is stored (secrets too)
	Source    *string    `json:"source"`    // technician | script | api
	UpdatedAt *time.Time `json:"updated_at"`
	UpdatedBy *string    `json:"updated_by_name"`
}

// Values returns the fields of one record with their values. Hidden fields are left out unless
// withHidden. Secret values are never included; has_value says whether one is stored.
func Values(ctx context.Context, a *app.App, entity string, id int64, withHidden bool) ([]Value, error) {
	rows, err := a.DB.Query(ctx, `select `+fieldCols+`, v.value, v.value_enc is not null, v.source, v.updated_at,
			(select u.name from users u where u.id = v.updated_by)
		from custom_fields f left join custom_field_values v on v.field_id = f.id and v.`+ownerCol(entity)+` = $2
		where f.entity = $1 and ($3 or f.technicians <> 'hidden')
		order by f.sort_order, f.label`, entity, id, withHidden)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Value{}
	for rows.Next() {
		var v Value
		var val *string
		var hasEnc bool
		if err := rows.Scan(append(v.Field.scanArgs(), &val, &hasEnc, &v.Source, &v.UpdatedAt, &v.UpdatedBy)...); err != nil {
			return nil, err
		}
		v.HasValue = hasEnc || (val != nil && *val != "")
		if val != nil && *val != "" && v.Type != "secret" {
			v.Value = v.Typed(*val)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ScriptValues are the custom field values a script on a device can read, by environment variable.
type ScriptValues struct {
	Env map[string]string
	// Secret names the variables of secret fields that have a value: true when Env holds it, false when the stored
	// value does not open (it was sealed with another master key).
	Secret map[string]bool
}

// ScriptEnv returns the values a script on the device can read, as environment variables: KJ_FIELD_<KEY> for
// the device's fields and KJ_CLIENT_FIELD_<KEY> for its client's. Secrets are opened when withSecrets, and left out
// otherwise (ad hoc code from a technician who may not reveal secrets).
func ScriptEnv(ctx context.Context, a *app.App, deviceID int64, withSecrets bool) (ScriptValues, error) {
	out := ScriptValues{Env: map[string]string{}, Secret: map[string]bool{}}
	rows, err := a.DB.Query(ctx, `select `+fieldCols+`, v.value, v.value_enc
		from custom_field_values v join custom_fields f on f.id = v.field_id
		where f.scripts <> 'none' and (v.device_id = $1 or v.client_id = (select client_id from devices where id = $1))`, deviceID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var f Field
		var val *string
		var enc []byte
		if err := rows.Scan(append(f.scanArgs(), &val, &enc)...); err != nil {
			return out, err
		}
		switch {
		case val != nil:
			out.Env[EnvName(f)] = *val
		case enc != nil && withSecrets:
			s, err := a.Vault.Open(enc)
			if err == nil {
				out.Env[EnvName(f)] = s
			}
			out.Secret[EnvName(f)] = err == nil
		}
	}
	return out, rows.Err()
}

// minMaskedSecret is the shortest secret value MaskSecrets replaces: shorter ones would garble ordinary output.
const minMaskedSecret = 4

// MaskSecrets replaces, in a script's output, the values of the device's and its client's secret fields that
// scripts can read, so a script that prints one does not show it to everyone who can view the job (review A2-33).
// It reports whether anything was replaced.
func MaskSecrets(ctx context.Context, a *app.App, deviceID int64, output string) (string, bool, error) {
	if output == "" {
		return output, false, nil
	}
	rows, err := a.DB.Query(ctx, `select v.value_enc from custom_field_values v join custom_fields f on f.id = v.field_id
		where f.type = 'secret' and f.scripts <> 'none' and v.value_enc is not null
			and (v.device_id = $1 or v.client_id = (select client_id from devices where id = $1))`, deviceID)
	if err != nil {
		return output, false, err
	}
	var secrets []string
	for rows.Next() {
		var enc []byte
		if rows.Scan(&enc) != nil {
			continue
		}
		if s, err := a.Vault.Open(enc); err == nil && len(s) >= minMaskedSecret {
			secrets = append(secrets, s)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return output, false, err
	}
	// Longest first, so a secret that contains another is replaced whole.
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	masked := output
	for _, s := range secrets {
		masked = strings.ReplaceAll(masked, s, "********")
	}
	return masked, masked != output, nil
}

// ---------------------------------------------------------------- values set by scripts

// Set is a value a script printed: "KJ-FIELD key=value" sets a device field and "KJ-CLIENT-FIELD key=value" a
// field of the device's client. A value that starts with a double quote is read as a JSON string (for line
// breaks); "KJ-FIELD key=" clears the field.
type Set struct {
	Entity     string
	Key        string
	Value      string
	start, end int // where the value is in the output
}

var setLine = regexp.MustCompile(`(?mi)^[ \t]*KJ-(CLIENT-)?FIELD[ \t]+([A-Za-z][A-Za-z0-9_]{0,62})[ \t]*=([^\n]*)$`)

const maxSets = 200

// ParseOutput finds the KJ-FIELD lines in a script's output, at most 200.
func ParseOutput(output string) []Set {
	var out []Set
	for _, m := range setLine.FindAllStringSubmatchIndex(output, maxSets) {
		st := Set{Entity: Device, Key: strings.ToLower(output[m[4]:m[5]]), start: m[6], end: m[7]}
		if m[2] >= 0 {
			st.Entity = Client
		}
		raw := strings.TrimRight(output[m[6]:m[7]], "\r")
		st.end = m[6] + len(raw)
		raw = strings.TrimSpace(raw)
		if strings.HasPrefix(raw, `"`) {
			var s string
			if json.Unmarshal([]byte(raw), &s) == nil {
				raw = s
			}
		}
		st.Value = raw
		out = append(out, st)
	}
	return out
}

// Result is what ApplyOutput did.
type Result struct {
	Output        string   // the output with secret values masked
	Masked        bool     // Output differs from the input
	Changed       []string // labels of the fields that changed
	DeviceChanged bool     // a device field changed (its conditions may need checking)
	Problems      []string // lines that were not applied, and why
}

// ApplyOutput stores the values a script set on a device and its client and masks secret values in the output.
func ApplyOutput(ctx context.Context, a *app.App, deviceID, clientID, jobID int64, output string) (Result, error) {
	res := Result{Output: output}
	sets := ParseOutput(output)
	if len(sets) == 0 {
		return res, nil
	}
	all, err := Load(ctx, a, "")
	if err != nil {
		return res, err
	}
	defs := map[string]map[string]Field{Device: {}, Client: {}}
	for _, f := range all {
		if Scriptable(f.Entity) {
			defs[f.Entity][f.Key] = f
		}
	}
	var mask [][2]int
	seen := map[string]bool{}
	for _, st := range sets {
		f, ok := defs[st.Entity][st.Key]
		if !ok {
			res.Problems = append(res.Problems, fmt.Sprintf("no %s field has the key %s", st.Entity, st.Key))
			continue
		}
		if f.Type == "secret" && st.end > st.start {
			mask = append(mask, [2]int{st.start, st.end})
		}
		if f.Scripts != "read_write" {
			res.Problems = append(res.Problems, f.Label+": scripts can't set this field")
			continue
		}
		v, err := f.Normalize(st.Value)
		if err != nil {
			res.Problems = append(res.Problems, err.Error())
			continue
		}
		owner := deviceID
		if f.Entity == Client {
			owner = clientID
		}
		changed, err := store(ctx, a, a.DB, f, owner, v, "script", 0, jobID)
		if err != nil {
			return res, err
		}
		if changed && !seen[st.Entity+":"+f.Key] {
			seen[st.Entity+":"+f.Key] = true
			res.Changed = append(res.Changed, f.Label)
			res.DeviceChanged = res.DeviceChanged || f.Entity == Device
		}
	}
	if len(mask) > 0 {
		var b strings.Builder
		last := 0
		for _, r := range mask {
			b.WriteString(output[last:r[0]])
			b.WriteString("********")
			last = r[1]
		}
		b.WriteString(output[last:])
		res.Output, res.Masked = b.String(), true
	}
	return res, nil
}

// ---------------------------------------------------------------- conditions

// Current is a field and its stored value on a device, for conditions.
type Current struct {
	Field
	Value string
}

// CurrentValues returns the values a device's conditions can test, keyed by the field key for device fields and
// "client.<key>" for its client's. Fields without a value are included with "". Secrets are left out.
func CurrentValues(ctx context.Context, a *app.App, deviceID int64) (map[string]Current, error) {
	rows, err := a.DB.Query(ctx, `select `+fieldCols+`, coalesce(v.value, '')
		from custom_fields f left join custom_field_values v on v.field_id = f.id and (
			(f.entity = 'device' and v.device_id = $1) or (f.entity = 'client' and v.client_id = (select client_id from devices where id = $1)))
		where f.entity in ('device', 'client') and f.type <> 'secret'`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Current{}
	for rows.Next() {
		var c Current
		if err := rows.Scan(append(c.Field.scanArgs(), &c.Value)...); err != nil {
			return nil, err
		}
		k := c.Key
		if c.Entity == Client {
			k = "client." + k
		}
		out[k] = c
	}
	return out, rows.Err()
}

// Operators for custom field conditions.
var Operators = map[string]bool{"is_empty": true, "is_not_empty": true, "equals": true, "not_equals": true, "contains": true,
	"not_contains": true, "greater_than": true, "less_than": true, "within_days": true}

// Test evaluates a custom field condition. A value that can't be compared (an empty date, for example) does not
// meet it. applicable is false only when the field no longer exists; then the alert is left as it is.
func Test(cur map[string]Current, key, op, want string, days float64, now time.Time) (met bool, msg string, applicable bool) {
	c, ok := cur[key]
	if !ok {
		return false, "", false
	}
	v := c.Value
	shown := v
	if shown == "" {
		shown = "empty"
	}
	msg = fmt.Sprintf("%s is %s", c.Label, shown)
	num := func(s string) (float64, bool) {
		n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		return n, err == nil
	}
	switch op {
	case "is_empty":
		return v == "", msg, true
	case "is_not_empty":
		return v != "", msg, true
	case "equals", "not_equals":
		eq := strings.EqualFold(v, strings.TrimSpace(want))
		if norm, err := c.Normalize(want); err == nil && norm != "" {
			if c.Type == "number" {
				a, okA := num(v)
				b, okB := num(norm)
				eq = okA && okB && a == b
			} else {
				eq = strings.EqualFold(v, norm)
			}
		}
		return eq == (op == "equals"), msg, true
	case "contains", "not_contains":
		has := want != "" && strings.Contains(strings.ToLower(v), strings.ToLower(want))
		return has == (op == "contains"), msg, true
	case "greater_than", "less_than":
		a, okA := num(v)
		b, okB := num(want)
		if !okA || !okB {
			return false, msg, true
		}
		if op == "greater_than" {
			return a > b, msg, true
		}
		return a < b, msg, true
	case "within_days":
		t, ok := ParseDate(v)
		if !ok {
			return false, msg, true
		}
		today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		left := int(math.Round(t.Sub(today).Hours() / 24))
		switch {
		case left < 0:
			msg = fmt.Sprintf("%s was %s (%d days ago)", c.Label, v, -left)
		case left == 0:
			msg = fmt.Sprintf("%s is today", c.Label)
		default:
			msg = fmt.Sprintf("%s is %s (in %d days)", c.Label, v, left)
		}
		return float64(left) <= days, msg, true
	}
	return false, "", false
}
