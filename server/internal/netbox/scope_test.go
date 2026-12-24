package netbox

import (
	"net/url"
	"testing"
)

func TestListQueryForcesTenant(t *testing.T) {
	devices := byEndpoint["dcim/devices"]
	in := url.Values{"tenant_id": {"9"}, "tenant": {"other"}, "tenant_id__n": {"1"}, "tenant_group_id": {"3"}, "q": {"sw"}, "sort": {"-name"}}
	q, err := listQuery(in, devices, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"tenant_id", "tenant", "tenant_id__n", "tenant_group_id"} {
		if q.Has(k) {
			t.Errorf("client-scoped query kept %s", k)
		}
	}
	if q.Get("q") != "sw" || q.Get("ordering") != "-name" || q.Get("limit") != "50" {
		t.Errorf("query not carried over: %v", q)
	}
	if g, err := listQuery(in, devices, false); err != nil || g.Get("tenant_id") != "9" {
		t.Error("the global route should keep the caller's tenant filter")
	}
}

// The access layer's list of global types open to technicians limited to some clients must hold only shared catalog
// types; a tenant-owned type there would show every tenant's records.
func TestSharedCatalogTypesAreGlobal(t *testing.T) {
	for _, ep := range []string{"dcim/manufacturers", "dcim/device-types", "dcim/module-types", "dcim/device-roles", "dcim/platforms",
		"dcim/rack-roles", "dcim/regions", "dcim/site-groups", "ipam/roles", "ipam/rirs", "circuits/providers", "circuits/circuit-types",
		"virtualization/cluster-types", "virtualization/cluster-groups", "tenancy/tenant-groups", "extras/tags", "wireless/wireless-lan-groups"} {
		if tp := byEndpoint[ep]; tp == nil || tp.Scope != ScopeGlobal {
			t.Errorf("%s is not a global type", ep)
		}
	}
	if byEndpoint["ipam/vlan-groups"].Scope == ScopeGlobal {
		t.Error("vlan-groups is tenant-owned in the registry")
	}
}
