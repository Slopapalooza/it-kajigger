//go:build integration

// A client's NetBox list through the route's handler, with the client's tenant read from the database. Needs a migrated
// test database (kajigger_features or a kajigger_cr_* copy); it puts the NetBox settings back afterward.
package netbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestClientListRoute(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	n, c := newListNetBox(t)
	for _, key := range []string{settingKey, secretKey} {
		var value, sealed []byte
		found := a.DB.QueryRow(ctx, `select value, value_enc from settings where key = $1`, key).Scan(&value, &sealed) == nil
		t.Cleanup(func() {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = $1`, key)
			if found {
				_, _ = a.DB.Exec(ctx, `insert into settings(key, value, value_enc) values($1, $2, $3)`, key, value, sealed)
			}
		})
	}
	if err := a.SetSetting(ctx, settingKey, Config{URL: c.base, VerifyTLS: true}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetSecret(ctx, secretKey, "list-test-token"); err != nil {
		t.Fatal(err)
	}
	const tenant = 990000007 // a tenant id no other client is linked to
	for _, d := range n.records["dcim/devices"] {
		if refText(d, "tenant") == "7" {
			d["tenant"] = map[string]any{"id": tenant}
		}
	}
	var clientID int64
	if err := a.DB.QueryRow(ctx, `insert into clients(name, netbox_tenant_id) values('NetBox list test', $1) returning id`, tenant).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID) })

	m := &module{a: a}
	limited := &auth.User{ID: 1, Perms: map[string]bool{"netbox.view": true}, ClientIDs: []int64{clientID}}
	list := func(query string) (total int, he *httpx.Error) {
		rc := chi.NewRouteContext()
		rc.URLParams.Add("app", "dcim")
		rc.URLParams.Add("model", "devices")
		rc.URLParams.Add("id", strconv.FormatInt(clientID, 10))
		req := httptest.NewRequest(http.MethodGet, "/?"+query, nil)
		req = req.WithContext(context.WithValue(auth.WithUser(req.Context(), limited), chi.RouteCtxKey, rc))
		rec := httptest.NewRecorder()
		if err := m.listObjects(true)(rec, req); err != nil {
			if !errors.As(err, &he) {
				t.Fatalf("%s: %v", query, err)
			}
			return 0, he
		}
		var out listResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Items) != int(out.Total) {
			t.Fatalf("%s: %v, %s", query, err, rec.Body)
		}
		return int(out.Total), nil
	}
	for _, query := range []string{"", "filter_id=1", "filter=acme", "tenant_id=9", "brief=true&sort=-name&limit=30"} {
		if total, he := list(query); he != nil || total != 2 {
			t.Errorf("%q: %d devices, %v; want the client's 2", query, total, he)
		}
	}
	if _, he := list("export=all"); he == nil || he.Status != http.StatusBadRequest {
		t.Errorf("an export template: %v, want 400", he)
	}
	n.deaf = true
	if _, he := list(""); he == nil || he.Code != "netbox_other_tenant" {
		t.Errorf("a record of another tenant: %v, want netbox_other_tenant", he)
	}

	// The summary counts only what NetBox can limit to the tenant.
	devices := n.records["dcim/devices"]
	n.records["dcim/devices"] = devices[:2] // devices are limited in every version
	n.records["ipam/vlan-groups"] = []map[string]any{{"id": 18, "name": "Floor 1"}, {"id": 98, "name": "Lab"}}
	n.records["tenancy/tenants"] = []map[string]any{{"id": tenant, "name": "NetBox list test"}}
	counts := func(version string) map[string]any {
		n.version = version
		shared, err := NewClient(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		shared.cache.invalidate("status")
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", strconv.FormatInt(clientID, 10))
		req := httptest.NewRequest(http.MethodGet, "/?refresh=1", nil)
		req = req.WithContext(context.WithValue(auth.WithUser(req.Context(), limited), chi.RouteCtxKey, rc))
		rec := httptest.NewRecorder()
		if err := m.summary(rec, req); err != nil {
			t.Fatal(err)
		}
		var out struct{ Counts map[string]any }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Counts
	}
	if got := counts("4.2.9"); got["dcim.devices"] != 2.0 || got["dcim.interfaces"] != nil || got["ipam.vlan-groups"] != nil {
		t.Errorf("counts of an old NetBox: devices %v, interfaces %v, VLAN groups %v; want 2 and none", got["dcim.devices"], got["dcim.interfaces"],
			got["ipam.vlan-groups"])
	}
	n.deaf = false
	n.records["dcim/devices"] = devices
	n.records["ipam/vlan-groups"] = []map[string]any{{"id": 18, "tenant": map[string]any{"id": tenant}}, {"id": 98, "tenant": map[string]any{"id": 9}}}
	if got := counts("4.5.10"); got["dcim.devices"] != 2.0 || got["dcim.interfaces"] != 1.0 || got["ipam.vlan-groups"] != 1.0 {
		t.Errorf("counts: devices %v, interfaces %v, VLAN groups %v; want 2, 1, and 1", got["dcim.devices"], got["dcim.interfaces"], got["ipam.vlan-groups"])
	}
}
