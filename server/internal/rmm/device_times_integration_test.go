//go:build integration

package rmm

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestIntegrationDeviceTimes: whatever times a device reports, none reaches a table that is not one in UTC and near now,
// and the rest of the report is stored.
func TestIntegrationDeviceTimes(t *testing.T) {
	r := newAvReportRig(t, "times", `{}`)
	inventory := func(section string, data map[string]any) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"type": "inventory", "section": section, "data": data})
		mustDo(t, r.m.onInventory(r.ctx, r.conn, b))
	}
	mustExec(t, r.ctx, r.m.a.DB, `update devices set last_boot_at = null where id = $1`, r.id)
	for i, at := range append([]string{"2026-01-02T03:04:05+02:00"}, neverStored...) {
		date, key := at, fmt.Sprintf("KB%d", i)
		if i == 0 {
			date = "2026-01-02"
		} else if strings.HasPrefix(at, "9999-12-31T23:59:59-") {
			date = "9999-12-31"
		} else if at == "2026-12-26" {
			date = "0001-01-01"
		}
		inventory("system", map[string]any{"hostname": r.host, "last_boot_at": at})
		inventory("software", map[string]any{"items": []any{map[string]any{"name": key, "version": "1", "install_date": date}}})
		inventory("threats", map[string]any{"items": []any{map[string]any{"threat_key": key, "name": "Test", "status": "removed", "detected_at": at}}})
		inventory("patches", map[string]any{"scanned_at": at,
			"missing":            []any{map[string]any{"update_id": key, "title": key, "released_at": at}},
			"recently_installed": []any{map[string]any{"update_id": "i" + key, "title": key, "installed_at": at}}})
		var boot, installed, released, detected, done, scanned *string
		mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select last_boot_at::text, patch_summary->>'last_scan_at',
				(select install_date::text from device_software where device_id = d.id and name = $2),
				(select detected_at::text from device_threats where device_id = d.id and threat_key = $2),
				(select released_at::text from device_patches where device_id = d.id and update_id = $2),
				(select installed_at::text from device_patches where device_id = d.id and update_id = 'i' || $2)
			from devices d where id = $1`, r.id, key).Scan(&boot, &scanned, &installed, &detected, &released, &done))
		if i == 0 {
			var right bool
			mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select last_boot_at = $2 and (patch_summary->>'last_scan_at')::timestamptz = $2
					and exists(select 1 from device_software where device_id = d.id and install_date = '2026-01-02')
					and exists(select 1 from device_threats where device_id = d.id and detected_at = $2)
					and exists(select 1 from device_patches where device_id = d.id and released_at = $2)
					and exists(select 1 from device_patches where device_id = d.id and installed_at = $2)
				from devices d where id = $1`, r.id, time.Date(2026, 1, 2, 1, 4, 5, 0, time.UTC)).Scan(&right))
			if !right {
				t.Errorf("an ordinary time: boot %v, scan %v, install %v, threat %v, release %v, installed %v", deref(boot), deref(scanned), deref(installed),
					deref(detected), deref(released), deref(done))
			}
			continue
		}
		// Where a report must say when, the server's own time stands in.
		var near bool
		mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select coalesce(bool_and(x between now() - interval '10 minutes' and now()) and count(x) = 3, false)
			from unnest($1::text[]::timestamptz[]) x`, []*string{scanned, detected, done}).Scan(&near))
		if !near || installed != nil || released != nil || boot == nil {
			t.Errorf("%q: scan %v, threat %v, installed %v, software %v, released %v, boot %v", at, deref(scanned), deref(detected), deref(done),
				deref(installed), deref(released), deref(boot))
		}
	}
	// The start of a device that says it has run since before PCs is not known; the heartbeat still counts.
	mustExec(t, r.ctx, r.m.a.DB, `update devices set last_boot_at = null, last_seen_at = null where id = $1`, r.id)
	for uptime, known := range map[string]bool{"9223372036854775807": false, "99999999999": false, "3600": true} {
		mustDo(t, r.m.onHeartbeat(r.ctx, r.conn, []byte(`{"type":"heartbeat","metrics":{"cpu_percent":1,"uptime_seconds":`+uptime+`}}`)))
		var boot, seen bool
		mustDo(t, r.m.a.DB.QueryRow(r.ctx, `update devices set last_boot_at = null, last_seen_at = null from devices o
			where devices.id = $1 and o.id = devices.id returning o.last_boot_at is not null, o.last_seen_at is not null`, r.id).Scan(&boot, &seen))
		if boot != known || !seen {
			t.Errorf("up for %s seconds: start known %v, seen %v", uptime, boot, seen)
		}
	}
}
