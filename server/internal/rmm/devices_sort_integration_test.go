//go:build integration

// Sorting the device list by its meters and Updates column, against a real database (a throwaway copy; TestMain is
// in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'DeviceListSorts' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// TestDeviceListSorts: CPU, memory, disk, and updates sort as the list shows them, both ways. A device without a
// value sorts last either way, and a volume taken out of monitoring does not count toward disk.
func TestDeviceListSorts(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	prefix := "SORT-" + stamp + "-"
	devices := []struct{ name, metrics, patches string }{
		// A: CPU 80%, memory 25%, disk 50%, 1 update.
		{"A", `{"cpu_percent": 80, "mem_total": 8, "mem_used": 2, "volumes": [{"name": "C:", "total": 100, "free": 50}]}`,
			`{"pending": 1, "failed": 0}`},
		// B: CPU 20%, memory 75%, disk 10% (E: at 95% is not monitored), 5 updates.
		{"B", `{"cpu_percent": 20, "mem_total": 8, "mem_used": 6, "volumes": [{"name": "C:", "total": 100, "free": 90},
			{"name": "E:\\", "total": 100, "free": 5}]}`, `{"pending": 3, "failed": 2}`},
		// C: no metrics yet, no updates.
		{"C", `{"volumes": null}`, `{}`},
	}
	ids := map[string]int64{}
	for _, d := range devices {
		var id int64
		mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, metrics, patch_summary)
			values($1, 'sort-'||$2||$3, 'x', $4, 'approved', $5::text::jsonb, $6::text::jsonb) returning id`,
			clientID, stamp, d.name, prefix+d.name, d.metrics, d.patches).Scan(&id))
		ids[d.name] = id
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = a.DB.Exec(context.Background(), `delete from devices where id = $1`, id)
		}
	})
	mustExec(t, ctx, a.DB, `insert into device_volume_exclusions(device_id, volume, reason) values($1, 'E:', 'USB backup disk')`, ids["B"])

	user := &auth.User{ID: userID, Name: "Sort test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/devices", httpx.H(m.listDevices))
	order := func(sort string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest("GET", "/devices?q="+prefix+"&sort="+sort, nil))
		if rec.Code != 200 {
			t.Fatalf("sort %s: %d %s", sort, rec.Code, rec.Body.String())
		}
		var out struct {
			Items []struct {
				Hostname string `json:"hostname"`
			} `json:"items"`
		}
		mustDo(t, json.Unmarshal(rec.Body.Bytes(), &out))
		var names []string
		for _, it := range out.Items {
			names = append(names, strings.TrimPrefix(it.Hostname, prefix))
		}
		return strings.Join(names, "")
	}
	for sort, want := range map[string]string{
		"cpu": "BAC", "-cpu": "ABC",
		"mem": "ABC", "-mem": "BAC",
		"disk": "BAC", "-disk": "ABC",
		"patches": "CAB", "-patches": "BAC",
	} {
		if got := order(sort); got != want {
			t.Errorf("sort=%s: got %s, want %s", sort, got, want)
		}
	}
}
