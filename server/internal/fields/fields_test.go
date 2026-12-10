package fields

import (
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	sel := Field{Label: "BitLocker", Type: "select", Options: []string{"On", "Off", "Suspended"}}
	cases := []struct {
		f       Field
		in      any
		want    string
		wantErr bool
	}{
		{Field{Type: "text"}, "  Dell \n Latitude ", "Dell   Latitude", false},
		{Field{Type: "text"}, nil, "", false},
		{Field{Type: "text"}, "   ", "", false},
		{Field{Type: "multiline"}, "line 1\nline 2\n", "line 1\nline 2", false},
		{Field{Type: "number"}, "42.50", "42.5", false},
		{Field{Type: "number"}, 7.0, "7", false},
		{Field{Type: "number"}, "lots", "", true},
		{Field{Type: "checkbox"}, "Yes", "true", false},
		{Field{Type: "checkbox"}, false, "false", false},
		{Field{Type: "checkbox"}, "maybe", "", true},
		{Field{Type: "date"}, "2027-03-31", "2027-03-31", false},
		{Field{Type: "date"}, "3/31/2027 12:00:00 AM", "2027-03-31", false},
		{Field{Type: "date"}, "2027-03-31T10:00:00Z", "2027-03-31", false},
		{Field{Type: "date"}, "31.03.2027", "", true},
		{sel, "on", "On", false},
		{sel, "Encrypted", "", true},
		{Field{Type: "url"}, "https://example.com/a", "https://example.com/a", false},
		{Field{Type: "url"}, "javascript:alert(1)", "", true},
		{Field{Type: "secret"}, "  p@ss word \r\n", "  p@ss word ", false},
	}
	for _, c := range cases {
		got, err := c.f.Normalize(c.in)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s %q: got %q, %v; want %q (error %v)", c.f.Type, c.in, got, err, c.want, c.wantErr)
		}
	}
}

func TestParseOutput(t *testing.T) {
	out := "Checking...\r\nKJ-FIELD asset_tag=AT-1001\r\n  kj-client-field Site_Code = HQ \nKJ-FIELD notes=\"two\\nlines\"\nKJ-FIELD cleared=\nnot KJ-FIELD x=1\nDone\n"
	sets := ParseOutput(out)
	want := []Set{
		{Entity: Device, Key: "asset_tag", Value: "AT-1001"},
		{Entity: Client, Key: "site_code", Value: "HQ"},
		{Entity: Device, Key: "notes", Value: "two\nlines"},
		{Entity: Device, Key: "cleared", Value: ""},
	}
	if len(sets) != len(want) {
		t.Fatalf("got %d sets: %+v", len(sets), sets)
	}
	for i, w := range want {
		if sets[i].Entity != w.Entity || sets[i].Key != w.Key || sets[i].Value != w.Value {
			t.Errorf("set %d: got %+v, want %+v", i, sets[i], w)
		}
	}
	// The recorded range covers the raw value, without the carriage return, so it can be masked.
	if got := out[sets[0].start:sets[0].end]; got != "AT-1001" {
		t.Errorf("range: %q", got)
	}
}

func TestConditionTest(t *testing.T) {
	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	cur := map[string]Current{
		"warranty_end":     {Field: Field{Label: "Warranty end", Type: "date"}, Value: "2026-12-15"},
		"expired":          {Field: Field{Label: "Expired", Type: "date"}, Value: "2026-11-28"},
		"free_licenses":    {Field: Field{Label: "Free licenses", Type: "number"}, Value: "2"},
		"backup_ok":        {Field: Field{Label: "Backup OK", Type: "checkbox"}, Value: "false"},
		"asset_tag":        {Field: Field{Label: "Asset tag", Type: "text"}, Value: ""},
		"client.site_code": {Field: Field{Label: "Site code", Type: "text", Entity: Client}, Value: "HQ-East"},
	}
	cases := []struct {
		key, op, want string
		days          float64
		met, applies  bool
	}{
		{"warranty_end", "within_days", "", 30, true, true},
		{"warranty_end", "within_days", "", 7, false, true},
		{"expired", "within_days", "", 0, true, true},
		{"free_licenses", "less_than", "3", 0, true, true},
		{"free_licenses", "greater_than", "3", 0, false, true},
		{"free_licenses", "equals", "2.0", 0, true, true},
		{"backup_ok", "equals", "no", 0, true, true},
		{"backup_ok", "not_equals", "false", 0, false, true},
		{"asset_tag", "is_empty", "", 0, true, true},
		{"asset_tag", "greater_than", "1", 0, false, true},
		{"client.site_code", "contains", "east", 0, true, true},
		{"client.site_code", "not_contains", "east", 0, false, true},
		{"missing", "is_empty", "", 0, false, false},
	}
	for _, c := range cases {
		met, msg, applies := Test(cur, c.key, c.op, c.want, c.days, now)
		if met != c.met || applies != c.applies {
			t.Errorf("%s %s %q: met %v applies %v (%s)", c.key, c.op, c.want, met, applies, msg)
		}
	}
	if _, msg, _ := Test(cur, "warranty_end", "within_days", "", 30, now); msg != "Warranty end is 2026-12-15 (in 14 days)" {
		t.Errorf("message: %q", msg)
	}
}

func TestCheckRecordValues(t *testing.T) {
	list := []Field{
		{Key: "po", Label: "PO number", Type: "text", Technicians: "edit", Required: true},
		{Key: "impact", Label: "Impact", Type: "select", Options: []string{"Low", "High"}, Technicians: "edit"},
		{Key: "vip", Label: "VIP", Type: "checkbox", Technicians: "edit"},
		{Key: "synced", Label: "Synced", Type: "text", Technicians: "read"},
	}
	cases := []struct {
		name     string
		in       map[string]any
		creating bool
		wantErr  string
		wantN    int
	}{
		{"create with the required field", map[string]any{"po": " 4711 ", "impact": "high"}, true, "", 2},
		{"create without it", map[string]any{"impact": "Low"}, true, "PO number is required", 0},
		{"create with it empty", map[string]any{"po": "  "}, true, "PO number is required", 0},
		{"update leaves it out", map[string]any{"vip": true}, false, "", 1},
		{"update clears it", map[string]any{"po": nil}, false, "PO number is required", 0},
		{"unknown key", map[string]any{"po": "1", "nope": "x"}, false, "no ticket field has the key nope", 0},
		{"read-only field", map[string]any{"synced": "x"}, false, "Synced can't be edited here", 0},
		{"bad value", map[string]any{"impact": "Medium"}, false, "Impact: choose one of Low, High", 0},
	}
	for _, c := range cases {
		p, err := check(list, Ticket, c.in, c.creating)
		switch {
		case c.wantErr != "" && (err == nil || err.Error() != c.wantErr):
			t.Errorf("%s: error %v, want %q", c.name, err, c.wantErr)
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.wantErr == "" && len(p.items) != c.wantN:
			t.Errorf("%s: %d values, want %d", c.name, len(p.items), c.wantN)
		}
	}
	two := append(list, Field{Key: "dept", Label: "Department", Type: "text", Technicians: "edit", Required: true})
	if _, err := check(two, Ticket, nil, true); err == nil || err.Error() != "these fields are required: PO number, Department" {
		t.Errorf("two missing: %v", err)
	}
	p, err := check(list, Ticket, map[string]any{"po": "1", "impact": "high"}, true)
	if err != nil || p.items[0].f.Key != "impact" || p.items[0].v != "High" {
		t.Errorf("values are sorted by key and normalized: %+v %v", p, err)
	}
}

func TestValidateDefinitions(t *testing.T) {
	base := func(entity string) Field {
		return Field{Entity: entity, Key: "po_number", Label: "PO number", Type: "text", Technicians: "edit", Scripts: "read_write"}
	}
	f := base(Ticket)
	if err := f.validate(); err != nil || f.Scripts != "none" {
		t.Errorf("ticket field: %v, scripts %q (want none)", err, f.Scripts)
	}
	if EnvName(f) != "" || EnvName(base(Device)) != "KJ_FIELD_PO_NUMBER" || EnvName(base(Client)) != "KJ_CLIENT_FIELD_PO_NUMBER" {
		t.Error("only device and client fields have environment variables")
	}
	f = base(Contact)
	f.Required = true
	if err := f.validate(); err != nil {
		t.Errorf("required contact field: %v", err)
	}
	f.Technicians = "read"
	if err := f.validate(); err == nil {
		t.Error("a required field technicians can't edit was accepted")
	}
	f = base(Device)
	f.Required = true
	if err := f.validate(); err == nil {
		t.Error("a required device field was accepted")
	}
	f = base("invoice")
	if err := f.validate(); err == nil {
		t.Error("an unknown entity was accepted")
	}
}
