package netbox

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestExportTable(t *testing.T) {
	decode := func(s string) map[string]any {
		o, err := decodeObject([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	objs := []map[string]any{
		decode(`{"id":1,"name":"Core","status":{"value":"active","label":"Active"},"site":{"id":3,"name":"Main office"},"rack_count":4,
			"comments":"do not tell","custom_fields":{"warranty_end":"2027-01-01","tags":["a","b"],"unused":null}}`),
		decode(`{"id":2,"name":"Edge","status":{"value":"planned","label":"Planned"},"site":null,"custom_fields":{"managed":true}}`),
	}
	got := exportTable(byEndpoint["dcim/locations"], objs, false)
	want := ExportTable{Label: "Locations", Headings: []string{"Name", "Site", "Status", "Managed", "Tags", "Warranty end"},
		Rows: [][]string{{"Core", "Main office", "Active", "", "a, b", "2027-01-01"}, {"Edge", "", "Planned", "Yes", "", ""}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := exportTable(byEndpoint["dcim/locations"], objs, true); got.Headings[len(got.Headings)-1] != "Comments" || got.Rows[0][len(got.Rows[0])-1] != "do not tell" {
		t.Errorf("with comments: %+v", got)
	}
}

func TestExportText(t *testing.T) {
	for in, want := range map[string]string{
		`null`: "", `"  x "`: "x", `false`: "No", `12.50`: "12.50", `[[1,99],[200,300]]`: "1-99, 200-300", `[1,2]`: "1, 2",
		`{"value":"a","label":"A"}`: "A", `{"id":4,"display":"Rack 4","name":"4"}`: "Rack 4", `{"id":4}`: "",
	} {
		dec := json.NewDecoder(strings.NewReader(in))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		if got := exportText(v); got != want {
			t.Errorf("exportText(%s) = %q, want %q", in, got, want)
		}
	}
}

// Every type with a tenant can be read for one tenant, and nothing of another tenant or of nobody comes along.
func TestExportRecordsStayInTheTenant(t *testing.T) {
	fake, c := newListNetBox(t)
	mine, theirs := map[string]any{"id": 9, "name": "Mine"}, map[string]any{"id": 8, "name": "Theirs"}
	fake.records["wireless/wireless-lans"] = []map[string]any{
		{"id": 1, "ssid": "Office", "tenant": mine, "auth_psk": "office-key", "auth_type": map[string]any{"value": "wpa-personal", "label": "WPA Personal"}},
		{"id": 2, "ssid": "Neighbor", "tenant": theirs, "auth_psk": "their-key"},
		{"id": 3, "ssid": "Nobody", "tenant": nil, "auth_psk": "no-key"},
	}
	s := &scope{c: c, clientID: 1, tenant: 9}
	objs, more, err := s.exportRecords(context.Background(), byEndpoint["wireless/wireless-lans"], false)
	if err != nil || more {
		t.Fatal(err, more)
	}
	if len(objs) != 1 || str(objs[0], "auth_psk") != "office-key" {
		t.Errorf("records: %v", objs)
	}
	last := fake.sent[len(fake.sent)-1]
	if last.Get("tenant_id") != "9" || strings.Contains(last.Get("fields"), "comments") || !strings.Contains(last.Get("fields"), "auth_psk") {
		t.Errorf("asked for %v", last)
	}
	// NetBox that ignores the tenant filter: an error, not another client's records.
	fake.deaf = true
	if objs, _, err := s.exportRecords(context.Background(), byEndpoint["wireless/wireless-lans"], false); err == nil {
		t.Errorf("records of another tenant were accepted: %v", objs)
	}
}
