package netbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeNetBox answers the few calls the write guard makes: field metadata for devices, object custom fields,
// ownership of devices (11 is the tenant's), and contact assignments (contact 21 is assigned to tenant 7).
func fakeNetBox(t *testing.T) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		count := func(ok bool) {
			n := 0
			if ok {
				n = 1
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"count": n, "results": []any{}})
		}
		switch {
		case r.Method == http.MethodOptions && r.URL.Path == "/api/dcim/devices/":
			_, _ = w.Write([]byte(`{"actions":{"POST":{
				"name":{"type":"string"},
				"config_template":{"type":"nested object"},
				"local_context_data":{"type":"field"},
				"pk_thing":{"type":"field"},
				"ports":{"type":"list","child":{"type":"integer"}},
				"vid_ranges":{"type":"list","child":{"type":"nested object"}},
				"mappings":{"type":"list","child":{"type":"nested object","children":{"position":{"type":"integer"},"device":{"type":"nested object"}}}},
				"scope_type":{"type":"field"},
				"scope_id":{"type":"integer"},
				"custom_fields":{"type":"field"}}}}`))
		case r.URL.Path == "/api/extras/custom-fields/":
			_, _ = w.Write([]byte(`{"count":2,"results":[
				{"name":"main_device","type":{"value":"object"},"related_object_type":"dcim.device"},
				{"name":"note","type":{"value":"text"},"related_object_type":null}]}`))
		case r.URL.Path == "/api/dcim/devices/" && q.Get("id") == "11" && q.Get("tenant_id") == "7":
			_, _ = w.Write([]byte(`{"count":1,"results":[{"id":11,"tenant":{"id":7}}]}`))
		case r.URL.Path == "/api/dcim/devices/":
			count(false)
		case r.URL.Path == "/api/tenancy/contact-assignments/":
			count(q.Get("contact_id") == "21" && q.Get("object_id") == "7" && q.Get("object_type") == tenantContentType)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return newClient(Config{URL: srv.URL}, "test")
}

// A technician limited to selected clients may reference only the tenant's records, the shared catalog, and contacts
// already assigned to the tenant (A2-20); fields the relation map does not name are judged from NetBox's metadata,
// and refused when they look like references (A2-21).
func TestLimitedTechnicianWriteGuard(t *testing.T) {
	c := fakeNetBox(t)
	ctx := context.Background()
	limited := &scope{c: c, clientID: 5, tenant: 7, limited: true}
	everyone := &scope{c: c, clientID: 5, tenant: 7}
	devices := byEndpoint["dcim/devices"]
	assignments := byEndpoint["tenancy/contact-assignments"]

	ok := func(s *scope, ty *ObjectType, body string) {
		t.Helper()
		var m map[string]any
		dec := json.NewDecoder(strings.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		if err := s.guardRelations(ctx, ty, m); err != nil {
			t.Errorf("%s refused: %v", body, err)
		}
	}
	refused := func(s *scope, ty *ObjectType, body string) {
		t.Helper()
		var m map[string]any
		dec := json.NewDecoder(strings.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		if err := s.guardRelations(ctx, ty, m); err == nil {
			t.Errorf("%s accepted", body)
		}
	}

	// A2-20: catalog references.
	ok(limited, devices, `{"platform": 3, "tags": [1, 2]}`)
	refused(limited, assignments, `{"contact": 99, "role": 1}`)
	refused(limited, assignments, `{"contact": 21, "role": 1}`) // contact roles are not in the shared catalog
	ok(limited, assignments, `{"contact": 21}`)
	refused(limited, devices, `{"platform": {"name": "x"}}`)
	ok(everyone, assignments, `{"contact": 99, "role": 1}`)

	// A2-21: fields the map does not name.
	ok(limited, devices, `{"name": "sw1", "ports": [22, 443], "vid_ranges": [[1, 100]], "local_context_data": {"a": 1}}`)
	refused(limited, devices, `{"config_template": 4}`)
	refused(limited, devices, `{"pk_thing": 4}`)
	refused(limited, devices, `{"pk_thing": [4, 5]}`)
	refused(limited, devices, `{"vid_ranges": [4]}`)
	ok(limited, devices, `{"mappings": [{"device": 11, "position": 2}]}`)
	refused(limited, devices, `{"mappings": [{"device": 12, "position": 2}]}`)
	refused(limited, devices, `{"scope_id": 12}`)
	ok(limited, devices, `{"custom_fields": {"main_device": 11, "note": "x"}}`)
	ok(limited, devices, `{"custom_fields": {"main_device": {"id": 11}}}`)
	refused(limited, devices, `{"custom_fields": {"main_device": 12}}`)
	refused(limited, devices, `{"custom_fields": {"main_device": "router"}}`)
	ok(limited, devices, `{"undocumented": 5}`) // NetBox ignores fields it does not take
	ok(everyone, devices, `{"config_template": 4, "pk_thing": 4}`)
}

// The stored NetBox token goes only to the address it was saved for (A2-22).
func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"https://netbox.example.com", "https://NetBox.example.com:443", true},
		{"http://netbox.example.com", "http://netbox.example.com:80", true},
		{"https://netbox.example.com", "https://netbox.example.com/sub", true},
		{"https://netbox.example.com", "http://netbox.example.com", false},
		{"https://netbox.example.com", "https://netbox.example.com:8443", false},
		{"https://netbox.example.com", "https://attacker.example", false},
		{"https://netbox.example.com", "", false},
	} {
		if got := sameOrigin(c.a, c.b); got != c.want {
			t.Errorf("sameOrigin(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
