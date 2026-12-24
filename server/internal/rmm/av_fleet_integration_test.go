//go:build integration

package rmm

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/compliance"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
	"kajigger/internal/reports"
)

// avFleetCase is one device of testdata/av_fleet.json and what every page says about its antivirus. The UI's test
// (web/src/lib/antivirusFleet.test.mjs) reads the same file for the Antivirus page.
type avFleetCase struct {
	Name   string
	Device struct {
		Agent, OS string
		Connected *float64 // minutes; null: offline
		Reported  *float64 // minutes ago; null: never, or before the server noted the time
		Due       float64  // minutes from now
		Seen      float64  // minutes since its last contact
		Counted   *float64 // minutes since its last contact before it came back, at which the report counted
		Back      *float64 // minutes since it came back from that, without the time it was away again
		AV        json.RawMessage
		Software  *string // the antivirus product in its software list
		// SoftwareSeen is how many minutes ago that list came.
		SoftwareSeen float64 `json:"software_seen"`
	}
	State      string
	Known      *string
	Page       string
	Compliance string
	Health     string
	Detail     string
	Fix        string
	// LastOnline is how many minutes ago the device was last online, when the answer is the one from then.
	LastOnline *float64 `json:"last_online"`
}

//go:embed testdata/av_fleet.json
var avFleet []byte

// TestAntivirusSaysTheSameEverywhere: the compliance page, the device page, the Antivirus page, the health badge, and the
// report give the same answer about every device of a made-up fleet. Only a report that counts passes: a current one, or
// that of a device that is away, with the date it was last online.
func TestAntivirusSaysTheSameEverywhere(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	var fleet []avFleetCase
	mustDo(t, json.Unmarshal(avFleet, &fleet))
	before, err := compliance.LoadSettings(ctx, m.a)
	mustDo(t, err)
	var clientID int64
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into clients(name) values('AV fleet '||$1) returning id`, stamp).Scan(&clientID))
	t.Cleanup(func() {
		_ = m.a.SetSetting(ctx, compliance.SettingKey, before)
		_, _ = m.a.DB.Exec(ctx, `delete from devices where client_id = $1`, clientID)
		_, _ = m.a.DB.Exec(ctx, `delete from device_folders where client_id = $1`, clientID)
		_, _ = m.a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	only := compliance.Defaults()
	for id := range only.Checks {
		only.Checks[id] = id == "antivirus"
	}
	only.StaleDays = 365 // the limit for the antivirus answer is its own
	mustDo(t, m.a.SetSetting(ctx, compliance.SettingKey, only))

	zone := db.TimeZoneName()
	db.SetTimeZone("America/Chicago")
	t.Cleanup(func() { db.SetTimeZone(zone) })

	ids := map[string]int64{}
	for i, c := range fleet {
		av := string(c.Device.AV)
		if av == "null" {
			av = "{}"
		}
		var id int64
		mustDo(t, m.a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, os_family, os_name, agent_version, online,
				av, av_reported_at, av_report_due_at, last_seen_at, av_counted_at, av_back_at, av_installed, av_installed_at)
			values($1, $2, 'x', $2, 'approved', 'windows', $3, $4, $5, $6::text::jsonb, now() - make_interval(secs => $7), now() + make_interval(secs => $8),
				now() - make_interval(secs => $9), now() - make_interval(secs => $10), now() - make_interval(secs => $11), $12, now() - make_interval(secs => $13))
			returning id`, clientID, fmt.Sprintf("AV-%02d-%s", i, stamp), c.Device.OS, c.Device.Agent, c.Device.Connected != nil, av, seconds(c.Device.Reported),
			c.Device.Due*60, c.Device.Seen*60, seconds(c.Device.Counted), seconds(c.Device.Back), c.Device.Software, c.Device.SoftwareSeen*60).Scan(&id))
		if c.Device.Connected != nil {
			m.hub.add(&agentConn{deviceID: id, clientID: clientID, approved: true, caps: map[string]bool{}, send: make(chan []byte, 256), done: make(chan struct{}),
				connected: time.Now().Add(-time.Duration(*c.Device.Connected * float64(time.Minute)))})
		}
		m.recomputeHealth(ctx, id)
		ids[c.Name] = id
	}

	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), &auth.User{ID: 1, Perms: map[string]bool{auth.Admin: true}, AllClients: true})))
		})
	})
	r.Get("/antivirus", httpx.H(m.listAntivirus))
	r.Get("/devices/{id}", httpx.H(m.getDevice))
	r.Get("/devices/{id}/compliance", httpx.H(m.deviceCompliance))
	r.Get("/compliance/devices", httpx.H(m.complianceDevices))
	r.Get("/compliance/summary", httpx.H(m.complianceSummary))
	reports.Mount(r, m.a)
	get := func(path string, args ...any) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest("GET", fmt.Sprintf(path, args...), nil))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
		return out
	}
	byID := func(res map[string]any, list, key string) map[any]map[string]any {
		out := map[any]map[string]any{}
		for _, x := range res[list].([]any) {
			row := x.(map[string]any)
			out[row[key]] = row
		}
		return out
	}
	pages := byID(get("/antivirus?client_id=%d&limit=1000", clientID), "items", "id")
	checked := byID(get("/compliance/devices?client_id=%d&limit=1000", clientID), "items", "device_id")
	report := byID(get("/reports/compliance?client_id=%d", clientID), "rows", "name")
	want := map[string]float64{}
	for i, c := range fleet {
		id := ids[c.Name]
		want[c.Compliance]++
		page, device := pages[float64(id)], get("/devices/%d", id)
		for _, k := range []string{"av_report_state", "av_known_product", "av_known_product_at", "av_report_overdue", "av_reported_at", "av_last_online_at", "health"} {
			if !reflect.DeepEqual(page[k], device[k]) {
				t.Errorf("%s: the Antivirus page has %s %v, the device page %v", c.Name, k, page[k], device[k])
			}
		}
		known, _ := page["av_known_product"].(string)
		if page["av_report_state"] != c.State || known != deref(c.Known) || page["health"] != c.Health {
			t.Errorf("%s: state %v, product %v, health %v; want %s, %s, %s", c.Name, page["av_report_state"], known, page["health"], c.State, deref(c.Known), c.Health)
		}
		var onDevice map[string]any
		for _, x := range get("/devices/%d/compliance", id)["checks"].([]any) {
			if row := x.(map[string]any); row["id"] == "antivirus" {
				onDevice = row
			}
		}
		onPage := checked[float64(id)]["checks"].(map[string]any)["antivirus"].(map[string]any)
		detail, _ := onPage["detail"].(string)
		fix, _ := onPage["fix"].(string)
		if onPage["state"] != c.Compliance || !strings.Contains(detail, c.Detail) || !strings.Contains(fix, c.Fix) || (fix == "") != (c.Compliance == "pass") {
			t.Errorf("%s: compliance says %v (%s; %s); want %s (%s; %s)", c.Name, onPage["state"], detail, fix, c.Compliance, c.Detail, c.Fix)
		}
		// The answer of a device that is away carries the date it was last online, and apart from it what was wrong then:
		// a page writes the date in the time zone of its browser.
		wantLast := ""
		if c.LastOnline != nil {
			at, err := time.Parse(time.RFC3339, fmt.Sprint(page["av_last_online_at"]))
			if err != nil || !near(time.Since(at), time.Duration(*c.LastOnline*float64(time.Minute))) {
				t.Errorf("%s: last online at %v, want %v minutes ago", c.Name, page["av_last_online_at"], *c.LastOnline)
			}
			wantLast = at.In(db.Location()).Format("Jan 2, 3:04 PM")
		}
		dated := wantLast == "" && !strings.Contains(detail, "last online") || c.Compliance == "unknown" ||
			c.Compliance == "pass" && detail == "Protected when last online, "+wantLast || c.Compliance == "fail" && strings.HasPrefix(detail, "When last online, "+wantLast+": ")
		kept := wantLast != "" && c.Compliance != "unknown"
		if !dated || (page["av_last_online_at"] != nil) != (wantLast != "") || (onPage["as_of"] != nil) != kept {
			t.Errorf("%s: last online %v, compliance says %q as of %v; want %q", c.Name, page["av_last_online_at"], detail, onPage["as_of"], wantLast)
		}
		then, _ := onPage["then"].(string)
		if kept && c.Compliance == "fail" && detail != "When last online, "+wantLast+": "+then || !(kept && c.Compliance == "fail") && then != "" {
			t.Errorf("%s: compliance says %q, and %q for then", c.Name, detail, then)
		}
		if onDevice["state"] != onPage["state"] || onDevice["detail"] != detail || onDevice["fix"] != fix {
			t.Errorf("%s: the device page says %v, the compliance page %v", c.Name, onDevice, onPage)
		}
		row := report[fmt.Sprintf("AV-%02d-%s", i, stamp)]
		word := map[string]string{"pass": "Yes", "fail": "No", "unknown": "Not known"}[c.Compliance]
		why, _ := row["why"].(string)
		says := strings.Contains(why, detail)
		if c.Compliance == "pass" && wantLast == "" {
			says = why == ""
		}
		if c.Compliance == "unknown" {
			says = says && strings.Contains(why, c.Fix)
		}
		if row["antivirus"] != word || row["state"] != word || !says {
			t.Errorf("%s: the report says %v, %v (%s); want %s", c.Name, row["antivirus"], row["state"], why, word)
		}
	}
	devices := get("/compliance/summary?client_id=%d", clientID)["devices"].(map[string]any)
	for state, n := range want {
		if devices[state] != n {
			t.Errorf("the summary counts %v as %s, want %v", devices[state], state, n)
		}
	}
}

// seconds turns minutes into seconds and keeps null.
func seconds(minutes *float64) *float64 {
	if minutes == nil {
		return nil
	}
	s := *minutes * 60
	return &s
}
