//go:build integration

// Volumes taken out of monitoring, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'VolumeExclusions' -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// TestVolumeExclusions: a disk space alert names its volume; taking that volume out of monitoring resolves it (and
// an older alert that names the volume only in its message) even without auto reset, the volume is then skipped
// while another volume still alerts, and putting it back makes it alert again.
func TestVolumeExclusions(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, userID, deviceID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	const gb = int64(1) << 30
	metricsDoc := func(cFree, eFree int64) *metrics {
		return &metrics{Volumes: []volume{
			{Name: "C:", Label: "Windows", FS: "NTFS", Total: 500 * gb, Free: cFree * gb},
			{Name: "E:", Label: "Backup", FS: "NTFS", Total: 4000 * gb, Free: eFree * gb},
		}}
	}
	raw, _ := json.Marshal(metricsDoc(250, 40))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, metrics)
		values($1, 'vol-'||$2, 'x', 'VOL-'||$2, 'approved', $3::text::jsonb) returning id`, clientID, stamp, string(raw)).Scan(&deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from audit_log where entity_type = 'device' and entity_id = $1::bigint::text`, deviceID)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, deviceID) // its alerts and exclusions go with it
	})
	off := false
	m.policies.m[deviceID] = cachedPolicy{at: time.Now().Add(time.Hour), ep: &effectivePolicy{Cfg: PolicyConfig{Conditions: []Condition{
		{ID: "disk-low", Name: "Low disk space", Type: "disk_free", Params: map[string]any{"threshold_percent": float64(10)},
			Severity: "major", AutoReset: &off, Notify: &off},
	}}}}

	user := &auth.User{ID: userID, Name: "Volume test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	r.Get("/devices/{id}/volume-exclusions", httpx.H(m.listVolumeExclusions))
	r.Post("/devices/{id}/volume-exclusions", httpx.H(m.excludeVolume))
	r.Delete("/devices/{id}/volume-exclusions", httpx.H(m.includeVolume))
	r.Get("/devices", httpx.H(m.listDevices))
	r.Get("/devices/{id}", httpx.H(m.getDevice))
	base := "/devices/" + itoa64(deviceID) + "/volume-exclusions"
	call := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	// open lists the open disk space alerts as key=volume, by id.
	open := func() string {
		t.Helper()
		var s string
		mustDo(t, a.DB.QueryRow(ctx, `select coalesce(string_agg(condition_key || '=' || coalesce(data ->> 'volume', '?'), ' ' order by id), '')
			from alerts where device_id = $1 and kind = 'disk_free' and status <> 'resolved'`, deviceID).Scan(&s))
		return s
	}

	// E: at 1% free raises the alert, naming E:.
	m.evalConditions(ctx, deviceID, metricsDoc(250, 40))
	if got := open(); got != "cond:disk-low=E:" {
		t.Fatalf("open alerts after the first heartbeat: %q", got)
	}
	// An alert from before alerts named their volume: only its message says which.
	mustDo(t, execErr(a.DB.Exec(ctx, `insert into alerts(device_id, client_id, condition_key, kind, severity, title, message)
		values($1, $2, 'cond:old-disk', 'disk_free', 'major', 'Low disk space', 'Volume E: has 38.0 GB free (1%) for 10m')`, deviceID, clientID)))

	// Input checks.
	if st, _ := call("POST", base, `{"volume":"E:","reason":"  "}`); st != 400 {
		t.Errorf("no reason: %d", st)
	}
	if st, _ := call("POST", base, `{"volume":"","reason":"x"}`); st != 400 {
		t.Errorf("no volume: %d", st)
	}
	if st, _ := call("POST", "/devices/999999999999/volume-exclusions", `{"volume":"E:","reason":"x"}`); st != 404 {
		t.Errorf("unknown device: %d", st)
	}

	// Taking E: out (named the way a technician might type it) resolves both, though the condition does not auto reset.
	st, out := call("POST", base, `{"volume":"e:\\","reason":"USB backup disk; the backup job prunes it"}`)
	if st != 200 || out["resolved_alerts"] != float64(2) || out["volume"] != "E:" {
		t.Fatalf("exclude: %d %v", st, out)
	}
	if got := open(); got != "" {
		t.Errorf("open alerts after excluding E: %q", got)
	}
	var label, reason string
	var by *int64
	mustDo(t, a.DB.QueryRow(ctx, `select coalesce(label, ''), reason, excluded_by from device_volume_exclusions where device_id = $1`, deviceID).Scan(&label, &reason, &by))
	if label != "Backup" || reason != "USB backup disk; the backup job prunes it" || by == nil || *by != userID {
		t.Errorf("stored exclusion: label %q reason %q by %v", label, reason, by)
	}
	var audits, resets int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'device' and entity_id = $1::bigint::text and action = 'stop_monitoring'`, deviceID).Scan(&audits))
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from activities where device_id = $1 and kind = 'alert.reset'`, deviceID).Scan(&resets))
	if audits != 1 || resets != 2 {
		t.Errorf("audit entries %d, alert resets %d", audits, resets)
	}

	// E: stays full and is skipped; C: running low still alerts, naming C:.
	m.evalConditions(ctx, deviceID, metricsDoc(250, 40))
	if got := open(); got != "" {
		t.Errorf("E: alerted while not monitored: %q", got)
	}
	m.evalConditions(ctx, deviceID, metricsDoc(20, 40))
	if got := open(); got != "cond:disk-low=C:" {
		t.Errorf("C: low with E: out of monitoring: %q", got)
	}

	// Again with a new reason: the reason changes, and the C: alert stays.
	if st, out := call("POST", base, `{"volume":"E:","reason":"Archive volume, full by design"}`); st != 200 || out["resolved_alerts"] != float64(0) {
		t.Errorf("change reason: %d %v", st, out)
	}
	if got := open(); got != "cond:disk-low=C:" {
		t.Errorf("open alerts after changing the reason: %q", got)
	}
	st, out = call("GET", base, "")
	items, _ := out["items"].([]any)
	if st != 200 || len(items) != 1 {
		t.Fatalf("list: %d %v", st, out)
	}
	item := items[0].(map[string]any)
	if item["volume"] != "E:" || item["label"] != "Backup" || item["reason"] != "Archive volume, full by design" || item["excluded_by_name"] == nil {
		t.Errorf("listed exclusion: %v", item)
	}
	// The device detail lists them; the device list names them.
	st, out = call("GET", "/devices/"+itoa64(deviceID), "")
	if ex, _ := out["volume_exclusions"].([]any); st != 200 || len(ex) != 1 || ex[0].(map[string]any)["reason"] != "Archive volume, full by design" {
		t.Errorf("device detail: %d %v", st, out["volume_exclusions"])
	}
	st, out = call("GET", "/devices?q=VOL-"+stamp, "")
	items, _ = out["items"].([]any)
	if st != 200 || len(items) != 1 {
		t.Fatalf("device list: %d %v", st, out)
	}
	if names, _ := items[0].(map[string]any)["unmonitored_volumes"].([]any); len(names) != 1 || names[0] != "E:" {
		t.Errorf("device list unmonitored_volumes: %v", items[0].(map[string]any)["unmonitored_volumes"])
	}

	// Putting it back: E: alerts again once the C: alert is gone. A second removal finds nothing.
	if st, out := call("DELETE", base+"?volume=E:", ""); st != 200 || out["volume"] != "E:" {
		t.Fatalf("include: %d %v", st, out)
	}
	if st, _ := call("DELETE", base+"?volume=E:", ""); st != 404 {
		t.Errorf("include twice: %d", st)
	}
	mustDo(t, execErr(a.DB.Exec(ctx, `update alerts set status = 'resolved', resolved_at = now() where device_id = $1 and status <> 'resolved'`, deviceID)))
	m.evalConditions(ctx, deviceID, metricsDoc(250, 40))
	if got := open(); got != "cond:disk-low=E:" {
		t.Errorf("open alerts after monitoring E: again: %q", got)
	}
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'device' and entity_id = $1::bigint::text and action = 'resume_monitoring'`, deviceID).Scan(&audits))
	if audits != 1 {
		t.Errorf("resume audit entries: %d", audits)
	}
}

func execErr(_ any, err error) error { return err }
