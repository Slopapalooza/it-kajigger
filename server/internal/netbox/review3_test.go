package netbox

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
)

// objectRequest is the chi route context of a client-scoped object route.
func objectRequest(endpoint string, _ *auth.User) *chi.Context {
	rc := chi.NewRouteContext()
	app, model, _ := strings.Cut(endpoint, "/")
	rc.URLParams.Add("app", app)
	rc.URLParams.Add("model", model)
	rc.URLParams.Add("id", "5")
	return rc
}

// Catalog types outside the shared catalog (contacts, IKE policies with their keys, FHRP groups) are closed to a
// technician limited to some clients on the client-scoped routes too, and catalog records are changed only by
// technicians with every client.
func TestCatalogTypesForLimitedTechnicians(t *testing.T) {
	limited := &auth.User{ID: 1, Perms: map[string]bool{"netbox.view": true, "netbox.edit": true}, ClientIDs: []int64{5}}
	everyone := &auth.User{ID: 2, Perms: map[string]bool{"netbox.view": true, "netbox.edit": true}, AllClients: true}
	m := &module{}
	for _, ep := range []string{"vpn/ike-policies", "ipam/fhrp-groups", "tenancy/contacts", "circuits/provider-accounts"} {
		req := httptest.NewRequest("GET", "/clients/5/netbox/o/"+ep, nil)
		req = req.WithContext(context.WithValue(auth.WithUser(req.Context(), limited), chi.RouteCtxKey, objectRequest(ep, limited)))
		if _, _, err := m.resolve(req, true); !errors.Is(err, errSelectedClients) {
			t.Errorf("%s on a client route for a limited technician: %v", ep, err)
		}
	}
	tags := byEndpoint["extras/tags"]
	req := httptest.NewRequest("POST", "/netbox/o/extras/tags", nil)
	if err := checkWritable(req.WithContext(auth.WithUser(req.Context(), limited)), tags, false); err != errCatalogWrite {
		t.Errorf("a limited technician changing a tag: %v", err)
	}
	if err := checkWritable(req.WithContext(auth.WithUser(req.Context(), everyone)), tags, false); err != nil {
		t.Errorf("an all-clients technician changing a tag: %v", err)
	}
}

// Relation fields on client-scoped writes take numeric ids only (NetBox resolves lookups by name across tenants);
// these refusals need no NetBox round trip.
func TestRelationFieldsNeedIDs(t *testing.T) {
	s := &scope{clientID: 5, tenant: 7}
	ctx := context.Background()
	devices := byEndpoint["dcim/devices"]
	if err := s.guardRelations(ctx, devices, map[string]any{"rack": map[string]any{"name": "B-R01"}}); err == nil || !strings.Contains(err.Error(), "request is not valid") {
		t.Errorf("rack by name: %v", err)
	}
	cables := byEndpoint["dcim/cables"]
	if err := s.guardRelations(ctx, cables, map[string]any{"a_terminations": []any{map[string]any{"object_type": "dcim.interface"}}}); err == nil {
		t.Error("a cable termination without an id was accepted")
	}
	ips := byEndpoint["ipam/ip-addresses"]
	if err := s.guardRelations(ctx, ips, map[string]any{"assigned_object_type": "dcim.interface", "assigned_object_id": "12"}); err == nil {
		t.Error("an assigned object id given as a string was accepted")
	}
	// Shared catalog references and cleared fields need no check.
	if err := s.guardRelations(ctx, devices, map[string]any{"platform": 3, "tags": []any{1, 2}, "rack": nil}); err != nil {
		t.Errorf("catalog references: %v", err)
	}
	// The client's own tenant as a generic target, and another tenant.
	if err := s.guardRef(ctx, "x", tenantContentType, 7); err != nil {
		t.Errorf("own tenant: %v", err)
	}
	if err := s.guardRef(ctx, "x", tenantContentType, 8); err == nil {
		t.Error("another tenant was accepted")
	}
}
