//go:build integration

// Who reads which audit entries (review A2-09). Needs a migrated test database (kajigger_features or a kajigger_cr_*
// copy); it removes the entries it adds.
package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
)

func TestAuditEntriesFollowViewPermissions(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	marker := fmt.Sprintf("audit-filter-test %d", time.Now().UnixNano())
	types := []string{"client", "ticket", "credential", "invoice", "user", "setting", "netbox.dcim.device", "jit_rule", "device"}
	for _, ty := range types {
		if _, err := a.DB.Exec(ctx, `insert into audit_log(user_name, action, entity_type, summary, ip) values('test', 'update', $1, $2, '192.0.2.7')`,
			ty, marker); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from audit_log where summary = $1`, marker) })

	read := func(u *auth.User) (got []string, ips bool) {
		req := httptest.NewRequest("GET", "/audit?limit=500&q="+strings.ReplaceAll(marker, " ", "+"), nil)
		req = req.WithContext(auth.WithUser(req.Context(), u))
		rec := httptest.NewRecorder()
		if err := m.listAudit(rec, req); err != nil {
			t.Fatal(err)
		}
		var out struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, it := range out.Items {
			got = append(got, it["entity_type"].(string))
			if _, ok := it["ip"]; ok {
				ips = true
			}
		}
		sort.Strings(got)
		return got, ips
	}
	admin := &auth.User{ID: 1, Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	if got, ips := read(admin); len(got) != len(types) || !ips {
		t.Errorf("administrator: %v (ip shown: %v)", got, ips)
	}
	desk := &auth.User{ID: 2, Role: "technician", Perms: map[string]bool{"tickets.view": true, "netbox.view": true}, AllClients: true}
	if got, ips := read(desk); strings.Join(got, ",") != "client,netbox.dcim.device,ticket" || ips {
		t.Errorf("service desk role: %v (ip shown: %v)", got, ips)
	}
	none := &auth.User{ID: 3, Role: "readonly", Perms: map[string]bool{}, AllClients: true}
	if got, _ := read(none); strings.Join(got, ",") != "client" {
		t.Errorf("role with no permissions: %v", got)
	}
	jit := &auth.User{ID: 4, Role: "technician", Perms: map[string]bool{"jit.view": true, "devices.view": true, "billing.view": true}, AllClients: true}
	if got, _ := read(jit); strings.Join(got, ",") != "client,device,invoice,jit_rule" {
		t.Errorf("admin access role: %v", got)
	}
}
