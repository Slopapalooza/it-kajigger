package netbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kajigger/internal/httpx"
)

func TestLimitsComponents(t *testing.T) {
	for version, want := range map[string]bool{
		"4.4.8": true, "4.4.10": true, "4.5.0": true, "4.5.10": true, "v4.6.0-beta1": true, "4.7.6-Docker-3.4.1": true, "5.0": true,
		"4.4.7": false, "4.4": false, "4.3.12": false, "3.7.8": false, "4": false, "unknown": false, "": false,
	} {
		if got := limitsComponents(version); got != want {
			t.Errorf("limitsComponents(%q) = %v", version, got)
		}
		warning := versionWarning(version)
		if (warning == "") != want || !want && !strings.Contains(warning, "4.5 or later") {
			t.Errorf("versionWarning(%q) = %q", version, warning)
		}
	}
}

// oldNetBox behaves like a NetBox before 4.3: the tenant filter does nothing for device components and VLAN groups,
// and VLAN groups have no tenant field.
func oldNetBox(t *testing.T, version string) (*listNetBox, *Client) {
	t.Helper()
	n, c := newListNetBox(t)
	n.version = version
	n.deaf = true
	n.records["dcim/devices"] = n.records["dcim/devices"][:2] // devices are limited in every version
	n.records["ipam/vlan-groups"] = []map[string]any{{"id": 18, "display": "Floor 1", "name": "Floor 1"}, {"id": 98, "display": "Lab", "name": "Lab"}}
	return n, c
}

func wantTooOld(t *testing.T, what, version string, err error) {
	t.Helper()
	var he *httpx.Error
	if !errors.As(err, &he) || he.Status != http.StatusBadGateway || he.Code != "netbox_too_old" {
		t.Errorf("%s: %v, want netbox_too_old", what, err)
	} else if !strings.Contains(he.Message, version) || !strings.Contains(he.Message, "4.5 or later") {
		t.Errorf("%s: the message does not name both versions: %s", what, he.Message)
	}
}

// A NetBox that cannot limit a type to a tenant answers for every tenant. Lists, records by id, and references of
// such a type fail in client scope; the other types go on working.
func TestOldNetBoxFailsWhatItCannotLimit(t *testing.T) {
	ctx := context.Background()
	const version = "4.2.9"
	n, c := oldNetBox(t, version)
	s := &scope{c: c, clientID: 5, tenant: 7}
	for _, tc := range []struct {
		endpoint, contentType string
		id                    int64
	}{
		{"dcim/interfaces", "dcim.interface", 13},
		{"dcim/interfaces", "dcim.interface", 93},
		{"ipam/vlan-groups", "ipam.vlangroup", 18},
		{"ipam/vlan-groups", "ipam.vlangroup", 98},
	} {
		for _, query := range []string{"", "brief=true", "fields=id"} {
			_, err := clientList(c, tc.endpoint, query)
			wantTooOld(t, tc.endpoint+"?"+query, version, err)
		}
		// Opening, changing, and deleting a record all start with fetchOwned.
		_, _, err := s.fetchOwned(ctx, byEndpoint[tc.endpoint], tc.id)
		wantTooOld(t, tc.endpoint+" by id", version, err)
		wantTooOld(t, tc.endpoint+" as a reference", version, s.guardRef(ctx, "field", tc.contentType, tc.id))
	}
	if ids, err := clientList(c, "dcim/devices", ""); err != nil || strings.Join(ids, " ") != "11 12" {
		t.Errorf("devices: %v, %v", ids, err)
	}
	if _, _, err := s.fetchOwned(ctx, byEndpoint["dcim/devices"], 11); err != nil {
		t.Errorf("a device by id: %v", err)
	}
	if err := s.guardRef(ctx, "device", "dcim.device", 11); err != nil {
		t.Errorf("a device as a reference: %v", err)
	}

	// Without a version nothing says that components can be limited.
	n.version = ""
	c.cache.invalidate("status")
	if ids, err := clientList(c, "dcim/interfaces", ""); err == nil {
		t.Errorf("interfaces of a NetBox with no version: %v", ids)
	}
}

// In a NetBox that is new enough the same requests work, and other tenants' records stay hidden.
func TestRecordsByIDInNewNetBox(t *testing.T) {
	ctx := context.Background()
	n, c := newListNetBox(t)
	n.records["ipam/vlan-groups"] = []map[string]any{
		{"id": 18, "tenant": map[string]any{"id": 7}}, {"id": 19, "tenant": nil}, {"id": 98, "tenant": map[string]any{"id": 9}}}
	s := &scope{c: c, clientID: 5, tenant: 7}
	for _, tc := range []struct {
		endpoint, contentType string
		id                    int64
		own, reference        bool
	}{
		{"dcim/interfaces", "dcim.interface", 13, true, true},
		{"dcim/interfaces", "dcim.interface", 93, false, false},
		{"ipam/vlan-groups", "ipam.vlangroup", 18, true, true},
		{"ipam/vlan-groups", "ipam.vlangroup", 19, false, true}, // shared: no tenant
		{"ipam/vlan-groups", "ipam.vlangroup", 98, false, false},
	} {
		_, _, err := s.fetchOwned(ctx, byEndpoint[tc.endpoint], tc.id)
		var he *httpx.Error
		if tc.own != (err == nil) || err != nil && (!errors.As(err, &he) || he.Status != http.StatusNotFound) {
			t.Errorf("%s %d: %v", tc.endpoint, tc.id, err)
		}
		err = s.guardRef(ctx, "field", tc.contentType, tc.id)
		if tc.reference != (err == nil) || err != nil && (!errors.As(err, &he) || he.Status != http.StatusBadRequest) {
			t.Errorf("reference to %s %d: %v", tc.endpoint, tc.id, err)
		}
	}
}

// Saving the settings never fails because of the version, and says what it found.
func TestSavedWarning(t *testing.T) {
	ctx := context.Background()
	n, c := newListNetBox(t)
	if w := c.savedWarning(ctx); w != "" {
		t.Errorf("a new NetBox: %q", w)
	}
	n.version = "4.4.7"
	if w := c.savedWarning(ctx); !strings.Contains(w, "4.4.7") || !strings.Contains(w, "too old") {
		t.Errorf("an old NetBox: %q", w)
	}
	n.version = ""
	if w := c.savedWarning(ctx); !strings.Contains(w, "could not be checked") {
		t.Errorf("a NetBox that fails: %q", w)
	}
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hang }))
	defer srv.Close()
	defer close(hang)
	start := time.Now()
	if w := newClient(Config{URL: srv.URL}, "test").savedWarning(ctx); !strings.Contains(w, "could not be checked") || time.Since(start) > 20*time.Second {
		t.Errorf("a NetBox that does not answer: %q after %s", w, time.Since(start))
	}
}
