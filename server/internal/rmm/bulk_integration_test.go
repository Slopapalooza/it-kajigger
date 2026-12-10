//go:build integration

// Bulk device actions against a real database (kajigger_features only; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run BulkSetPolicy -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/db"
)

// Bulk move_folder reports a device that does not exist as failed, like every other bulk action, instead of counting
// it as done because the update matched no rows; a folder of another client fails per device.
func TestBulkMoveFolderUnknownDevices(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a throwaway database (kajigger_features or kajigger_cr_*)")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	userName := "Bulk move_folder test " + stamp

	var clientID, userID, deviceID, unknownID int64
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	must(a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'bulk-test-'||$2, 'x', 'BULK-TEST-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where user_name = $1`, userName)
	})
	must(a.DB.QueryRow(ctx, `select coalesce(max(id), 0) + 1000000 from devices`).Scan(&unknownID))

	u := &auth.User{ID: userID, Name: userName, Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	u.Role = auth.Level(u.Perms)
	type result struct {
		Done   int `json:"done"`
		Failed []struct {
			DeviceID int64  `json:"device_id"`
			Error    string `json:"error"`
		} `json:"failed"`
	}
	call := func(ids []int64, folderID int64) result {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"device_ids": ids, "action": "move_folder", "params": map[string]any{"folder_id": folderID}})
		w := httptest.NewRecorder()
		must(m.bulkDevices(w, bulkRequest(u, string(body))))
		var out result
		must(json.Unmarshal(w.Body.Bytes(), &out))
		return out
	}
	var root, otherRoot int64
	must(a.DB.QueryRow(ctx, `select id from device_folders where client_id = $1 and kind = 'client'`, clientID).Scan(&root))
	must(a.DB.QueryRow(ctx, `select id from device_folders where kind = 'client' and client_id <> $1 order by id limit 1`, clientID).Scan(&otherRoot))

	// The real device is done, the unknown one fails.
	got := call([]int64{deviceID, unknownID}, root)
	if got.Done != 1 || len(got.Failed) != 1 || got.Failed[0].DeviceID != unknownID || got.Failed[0].Error != "device not found" {
		t.Errorf("move a real and an unknown device: %+v, want done 1 and the unknown device failed as not found", got)
	}

	// Another client's folder: refused for the device.
	got = call([]int64{deviceID}, otherRoot)
	if got.Done != 0 || len(got.Failed) != 1 {
		t.Errorf("move into another client's folder: %+v, want it failed", got)
	}
}
