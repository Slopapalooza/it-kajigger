//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"kajigger/internal/auth"
)

// The Antivirus page shows Defender's settings only for devices whose policy manages Defender (or where Defender is
// the working antivirus, which the page decides from the status). The list says which devices are managed, following
// the device's policy and a device override of the manage switch.
func TestReviewAntivirusListDefenderManaged(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	policy := func(name, cfg string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into policies(name, device_class, config) values($1||$2, 'windows_workstation', $3::text::jsonb) returning id`,
			name, stamp, cfg).Scan(&id))
		return id
	}
	managed := policy("Review AV managed ", `{"antivirus":{"manage":true}}`)
	unmanaged := policy("Review AV unmanaged ", `{"antivirus":{"manage":false}}`)
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `delete from policies where id = any($1)`, []int64{managed, unmanaged})
	})

	host := "REVIEW-AV-" + stamp
	folders := map[int64]int64{
		managed:   testFolder(t, ctx, m, clientID, "Review AV managed "+stamp, true, managed),
		unmanaged: testFolder(t, ctx, m, clientID, "Review AV unmanaged "+stamp, true, unmanaged),
	}
	device := func(suffix string, policyID int64, overrides string) int64 {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, folder_id, policy_overrides)
			values($1, 'review-av-'||$2||$3, 'x', $4||$3, 'approved', $5, $6::text::jsonb) returning id`,
			clientID, stamp, suffix, host, folders[policyID], overrides).Scan(&id))
		t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from devices where id = $1`, id) })
		return id
	}
	want := map[int64]bool{
		device("-a", managed, `{}`):                              true,
		device("-b", unmanaged, `{}`):                            false,
		device("-c", unmanaged, `{"antivirus":{"manage":true}}`): true,
		device("-d", managed, `{"antivirus":{"asr_rules":{}}}`):  true,
		device("-e", managed, `{"antivirus":{"manage":false}}`):  false,
	}

	u := &auth.User{ID: 1, Name: "Review", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := httptest.NewRequest("GET", "/api/v1/rmm/antivirus?limit=1000&q="+host, nil)
	r = r.WithContext(auth.WithUser(r.Context(), u))
	w := httptest.NewRecorder()
	mustDo(t, m.listAntivirus(w, r))
	var out struct {
		Items []map[string]any `json:"items"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
	seen := 0
	for _, it := range out.Items {
		id := int64(it["id"].(float64))
		exp, ok := want[id]
		if !ok {
			continue
		}
		seen++
		if it["defender_managed"] != exp {
			t.Errorf("device %d (%v): defender_managed = %v, want %v", id, it["device_name"], it["defender_managed"], exp)
		}
		if _, leaked := it["manage_override"]; leaked {
			t.Errorf("device %d: manage_override is in the response", id)
		}
	}
	if seen != len(want) {
		t.Fatalf("listed %d of %d test devices: %s", seen, len(want), w.Body.String())
	}
}
