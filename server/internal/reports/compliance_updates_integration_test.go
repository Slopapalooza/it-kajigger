//go:build integration

package reports

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/compliance"
	"kajigger/internal/db"
)

// TestComplianceAndDeviceReportAgreeOnUpdates: the compliance check and "Patch compliance" of the device report give the
// same answer about the same device, for unrated updates, blocked ones, and searches that are too old, whatever number
// of days the requirements allow a device to be offline.
func TestComplianceAndDeviceReportAgreeOnUpdates(t *testing.T) {
	if u := testApp.Cfg.DatabaseURL; !strings.Contains(u, "kajigger_features") && !strings.Contains(u, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a throwaway database")
	}
	ctx, a := context.Background(), testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	q := func(sql string, args ...any) {
		t.Helper()
		if _, err := a.DB.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, deviceID int64
	if err := a.DB.QueryRow(ctx, `insert into clients(name) values('Updates agree '||$1) returning id`, stamp).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family, online, last_seen_at)
		values($1, 'agree-'||$2, 'x', 'AGREE-'||$2, 'approved', 'windows', true, now()) returning id`, clientID, stamp).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	before, err := compliance.LoadSettings(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = a.SetSetting(ctx, compliance.SettingKey, before)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	run := func(key string) map[string]any {
		t.Helper()
		r := chi.NewRouter()
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), &auth.User{ID: 1, Perms: map[string]bool{auth.Admin: true}, AllClients: true})))
			})
		})
		Mount(r, a)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest("GET", fmt.Sprintf("/reports/%s?client_id=%d", key, clientID), nil))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%s: %d %s", key, rec.Code, rec.Body.String())
		}
		return out
	}
	for _, offlineDays := range []int{7, 30, 365} {
		s := compliance.Defaults()
		s.StaleDays = offlineDays
		if err := a.SetSetting(ctx, compliance.SettingKey, s); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name             string
			searched         int // days ago; -1 never
			severity         string
			category, status string // of an update the device has lacked for 60 days; none without a status
			want             string
		}{
			{"nothing is missing", 1, "", "", "", "Yes"},
			{"a search 20 days ago", 20, "", "", "", "Yes"},
			{"a search 40 days ago", 40, "", "", "", "Not known"},
			{"never searched", -1, "", "", "", "Not known"},
			{"an unrated security update", 1, "unspecified", "security", "failed", "No"},
			{"an unrated critical update", 1, "unspecified", "critical", "pending", "No"},
			{"a driver", 1, "unspecified", "drivers", "pending", "Yes"},
			{"an update rated low", 1, "low", "security", "approved", "Yes"},
			{"a blocked update", 1, "critical", "security", "rejected", "Yes"},
			{"a blocked update and an old search", 40, "critical", "security", "rejected", "Not known"},
			{"a missing update and an old search", 40, "critical", "security", "pending", "No"},
		} {
			q(`delete from device_patches where device_id = $1`, deviceID)
			q(`update devices set patch_summary = case when $2 < 0 then '{}'::jsonb else jsonb_build_object('last_scan_at', now() - make_interval(days => $2)) end where id = $1`,
				deviceID, c.searched)
			if c.status != "" {
				q(`insert into device_patches(device_id, update_id, kind, title, severity, category, status, detected_at, missing_since)
					values($1, 'u', 'os', 'An update', $2, $3, $4, now() - interval '60 days', now() - interval '60 days')`, deviceID, c.severity, c.category, c.status)
			}
			health := run("devices")
			tot := health["totals"].(map[string]any)
			device := map[bool]string{true: "Yes", false: "No"}[tot["patch_compliance_pct"] == 100.0]
			if tot["patch_unknown"] == 1.0 {
				device = "Not known"
			}
			report := run("compliance")
			got := report["rows"].([]any)[0].(map[string]any)["updates"]
			if got != c.want || device != c.want {
				t.Errorf("%s, %d days offline allowed: compliance says %v, the device report %s, want %s", c.name, offlineDays, got, device, c.want)
			}
			blockedNow := map[bool]int{true: 1}[c.status == "rejected"]
			if notes := fmt.Sprint(health["notes"]); !strings.Contains(notes, fmt.Sprintf("Blocked updates do not count (blocked now: %d).", blockedNow)) {
				t.Errorf("%s: the notes of the device report say %s", c.name, notes)
			}
			notes := fmt.Sprint(report["notes"])
			if says := strings.Contains(notes, "Blocked updates do not count (blocked now: 1 on 1 of the devices)."); says != (c.status == "rejected") {
				t.Errorf("%s: the notes say %s", c.name, notes)
			}
		}
	}

	// Failures of configurations that were excused one by one are listed with their reasons.
	of := compliance.ConfigurationsOf
	t.Cleanup(func() { compliance.ConfigurationsOf = of })
	compliance.ConfigurationsOf = func(context.Context, *app.App, []int64) (map[int64]compliance.Configurations, error) {
		return map[int64]compliance.Configurations{deviceID: {Count: 1, Excused: []compliance.ExcusedFailure{
			{Configuration: "Workstations", Part: "Background activity", Detail: "Access is denied", Reason: "Windows refuses the change"}}}}, nil
	}
	row := run("compliance")["rows"].([]any)[0].(map[string]any)
	if why := fmt.Sprint(row["why"]); row["configurations"] != "Exception" || !strings.Contains(why, "Workstations (Background activity) excepted: Windows refuses the change") {
		t.Errorf("an excused failure: %v, %s", row["configurations"], why)
	}
}
