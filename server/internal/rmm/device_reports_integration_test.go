//go:build integration

package rmm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/netbox"
	"kajigger/internal/reports"
)

// hostileRig is a device that reports what no agent would, beside a neighbor with an ordinary report.
type hostileRig struct {
	*avReportRig
	client, neighbor int64
	pages            http.Handler
}

const (
	goodAV = `{"product":"Microsoft Defender","status":{"antivirus_enabled":true,"realtime_enabled":true,"signature_age_days":1,"running_mode":"Normal",
		"signature_updated_at":null},"preferences":{"cloud_protection":"advanced","pua_protection":null,"scan_email":true},"asr_rules":[{"id":"a","action":"block"}],
		"asr_exclusions":[{"id":"a","paths":["C:\\x"]}],"other_products":[{"name":"Northwall","enabled":false,"up_to_date":true},{"name":"Old agent's"}],
		"policy_locks":[{"feature":"cloud_protection","source":"mdm","setting":"x"}],"later":{"field":[1,null]}}`
	goodMetrics = `{"cpu_percent":12.5,"mem_total":17179869184,"mem_used":4294967296,"uptime_seconds":3600,"volumes":[{"name":"C:","label":"Windows",
		"fs":"NTFS","total":512000000000,"free":128000000000}],"net_rx_bps":1000,"net_tx_bps":0,"logged_in_users":["EXAMPLE\\pat"],"last_user":null,"reboot_pending":false}`
)

func newHostileRig(t *testing.T, name string) *hostileRig {
	r := &hostileRig{avReportRig: newAvReportRig(t, name, `{}`)}
	r.set(`os_family = 'windows', health = 'unknown'`)
	mustDo(t, r.m.a.DB.QueryRow(r.ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, folder_id, online, last_seen_at, agent_version, os_name, os_family)
		select client_id, machine_id || '-N', 'x', hostname || '-N', approval, folder_id, true, now(), agent_version, os_name, os_family from devices where id = $1
		returning id, client_id`, r.id).Scan(&r.neighbor, &r.client))
	t.Cleanup(func() { mustExec(t, r.ctx, r.m.a.DB, `delete from devices where id = $1`, r.neighbor) })
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), &auth.User{ID: 1, Perms: map[string]bool{auth.Admin: true}, AllClients: true})))
		})
	})
	router.Get("/devices", httpx.H(r.m.listDevices))
	router.Get("/devices/{id}", httpx.H(r.m.getDevice))
	router.Get("/devices/{id}/metrics", httpx.H(r.m.deviceMetrics))
	router.Get("/devices/{id}/compliance", httpx.H(r.m.deviceCompliance))
	router.Get("/antivirus", httpx.H(r.m.listAntivirus))
	router.Get("/compliance/devices", httpx.H(r.m.complianceDevices))
	router.Get("/compliance/summary", httpx.H(r.m.complianceSummary))
	router.Get("/jobs/{id}", httpx.H(r.m.getJob))
	reports.Mount(router, r.m.a)
	r.pages = router
	r.frame(r.neighbor, "heartbeat", `"metrics":`+goodMetrics)
	r.frame(r.neighbor, "inventory", `"section":"antivirus","data":`+goodAV)
	return r
}

// frame sends a message the way a device's connection brings it.
func (r *hostileRig) frame(device int64, kind, rest string) {
	c := &agentConn{deviceID: device, approved: true, caps: map[string]bool{}, send: make(chan []byte, 256), done: make(chan struct{}), connected: r.conn.connected}
	r.m.handleFrame(r.ctx, c, []byte(`{"type":"`+kind+`",`+rest+`}`))
}

func (r *hostileRig) get(path string) map[string]any {
	r.t.Helper()
	rec := httptest.NewRecorder()
	r.pages.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
		r.t.Errorf("%s: %d %.300s", path, rec.Code, rec.Body.String())
	}
	if rec.Body.Len() > 1<<20 {
		r.t.Errorf("%s: %d bytes", path, rec.Body.Len())
	}
	return out
}

// everyPage opens every page that shows the two devices, in every order, and returns the hostile device's row in the
// device list and on the Antivirus page.
func (r *hostileRig) everyPage() (device, av map[string]any) {
	r.t.Helper()
	both := func(path string) map[int64]map[string]any {
		r.t.Helper()
		out := map[int64]map[string]any{}
		items, _ := r.get(path)["items"].([]any)
		for _, x := range items {
			row := x.(map[string]any)
			id, _ := row["id"].(float64)
			out[int64(id)] = row
		}
		if len(out) != 2 {
			r.t.Errorf("%s: %d devices", path, len(out))
		}
		return out
	}
	for sort := range deviceSorts {
		list := both("/devices?q=" + r.host + "&sort=" + sort)
		if device = list[r.id]; !reflect.DeepEqual(list[r.neighbor]["metrics"], decoded(goodMetrics)) || list[r.neighbor]["av_realtime"] != true {
			r.t.Errorf("the neighbor in the device list: %v", list[r.neighbor])
		}
	}
	list, want := both("/antivirus?q="+r.host), decoded(goodAV).(map[string]any)
	if av = list[r.id]; !reflect.DeepEqual(list[r.neighbor]["status"], want["status"]) || !reflect.DeepEqual(list[r.neighbor]["other_products"], want["other_products"]) ||
		!reflect.DeepEqual(list[r.neighbor]["policy_locks"], want["policy_locks"]) {
		r.t.Errorf("the neighbor on the Antivirus page: %v", list[r.neighbor])
	}
	if page := r.get(fmt.Sprintf("/devices/%d", r.neighbor)); !reflect.DeepEqual(page["av"], want) || !reflect.DeepEqual(page["metrics"], decoded(goodMetrics)) {
		r.t.Errorf("the neighbor's page: %v, %v", page["av"], page["metrics"])
	}
	page := r.get(fmt.Sprintf("/devices/%d", r.id))
	if own, _ := page["av"].(map[string]any); !reflect.DeepEqual(own["status"], av["status"]) || !reflect.DeepEqual(own["other_products"], av["other_products"]) ||
		!reflect.DeepEqual(page["metrics"], device["metrics"]) {
		r.t.Errorf("the device's page differs from the lists: %.300v, %.300v", own, page["metrics"])
	}
	r.get(fmt.Sprintf("/devices/%d/metrics", r.id))
	r.get(fmt.Sprintf("/devices/%d/compliance", r.id))
	r.get(fmt.Sprintf("/compliance/devices?client_id=%d", r.client))
	r.get(fmt.Sprintf("/compliance/summary?client_id=%d", r.client))
	r.get(fmt.Sprintf("/reports/compliance?client_id=%d", r.client))
	return device, av
}

func decoded(s string) (v any) {
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		panic(err)
	}
	return v
}

// TestIntegrationHealthFailureIsLogged: a health badge that could not be worked out shows in the server's log.
func TestIntegrationHealthFailureIsLogged(t *testing.T) {
	ctx, m, _ := reviewDB(t)
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	var out bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(before)
	m.recomputeHealth(ctx, 4242)
	if !strings.Contains(out.String(), "device=4242") {
		t.Errorf("logged %q", out.String())
	}
}

func (r *hostileRig) health() (h string) {
	mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select health from devices where id = $1`, r.id).Scan(&h))
	return h
}

// TestIntegrationHostileAntivirus: whatever one device reports as its antivirus, or reported before the server checked it,
// every page answers, the other devices are as they were, and the good values in the report count.
func TestIntegrationHostileAntivirus(t *testing.T) {
	r := newHostileRig(t, "hostile-av")
	for _, stored := range []bool{false, true} {
		send := func(data string) {
			t.Helper()
			r.set(`health = 'unknown'`)
			if stored {
				_, err := r.m.a.DB.Exec(r.ctx, `update devices set av = $2::text::jsonb, av_reported_at = now(), av_report_due_at = now() + interval '1 hour' where id = $1`, r.id, data)
				mustDo(t, err)
				r.m.recomputeHealth(r.ctx, r.id)
			} else {
				r.frame(r.id, "inventory", `"section":"antivirus","data":`+data)
			}
		}
		for _, value := range []string{`5`, `1`, `1e400`, `"maybe"`, `""`, `"true"`, `{}`, `[true]`, `null`} {
			send(`{"status":{"realtime_enabled":` + value + `,"antivirus_enabled":true,"running_mode":"Normal","signature_age_days":2},
				"other_products":[{"name":"Northwall","enabled":false}]}`)
			device, av := r.everyPage()
			status, _ := av["status"].(map[string]any)
			if device["av_realtime"] != nil || status["realtime_enabled"] != nil || status["signature_age_days"] != 2.0 || r.health() != "healthy" {
				t.Errorf("stored %v, real-time protection %s: list %v, page %v, health %s", stored, value, device["av_realtime"], status, r.health())
			}
			send(`{"status":{"realtime_enabled":false},"other_products":[{"name":"Northwall","enabled":` + value + `}]}`)
			device, av = r.everyPage()
			if device["av_realtime"] != false || r.health() != "healthy" {
				t.Errorf("stored %v, another product on %s: %v, health %s", stored, value, device["av_realtime"], r.health())
			}
			if o, _ := av["other_products"].([]any); len(o) != 1 || o[0].(map[string]any)["enabled"] != nil || o[0].(map[string]any)["name"] != "Northwall" {
				t.Errorf("stored %v, another product on %s: %v", stored, value, av["other_products"])
			}
		}
		send(`{"status":{"realtime_enabled":false},"other_products":[{"name":"Northwall","enabled":false}]}`)
		if r.health() != "attention" {
			t.Errorf("stored %v, protection off: health %s", stored, r.health())
		}
		// Lists and texts in another shape would stop the page in the browser.
		for in, want := range map[string]string{
			`{"other_products":"x","policy_locks":{"a":1},"status":[1],"preferences":5,"product":7}`:                         `[null,null,null]`,
			`{"other_products":[null,5,"x",[],{"enabled":true},{"name":4},{"name":"A","up_to_date":"x"}]}`:                   `[[{"name":"A"}],null,null]`,
			`{"policy_locks":[{"feature":"a","source":"mdm"},{"feature":"b","source":"mdm","setting":"s"}],"status":null}`:   `[null,[{"feature":"b","source":"mdm","setting":"s"}],null]`,
			`{"status":{"running_mode":5,"signature_age_days":"old","quick_scan_at":{},"realtime_enabled":true,"more":[1]}}`: `[null,null,{"realtime_enabled":true,"more":[1]}]`,
		} {
			send(in)
			_, av := r.everyPage()
			if got := []any{av["other_products"], av["policy_locks"], av["status"]}; !reflect.DeepEqual(got, decoded(want)) {
				t.Errorf("stored %v, %s: %v", stored, in, got)
			}
		}
	}
	// Compliance and the alert read the report as stored: an entry that names no product is none that is on.
	r.frame(r.id, "inventory", `"section":"antivirus","data":{"status":{"antivirus_enabled":false,"realtime_enabled":false},"other_products":[5,{"enabled":true}]}`)
	devices, _ := r.get(fmt.Sprintf("/compliance/devices?client_id=%d&limit=1000", r.client))["items"].([]any)
	for _, x := range devices {
		if row := x.(map[string]any); row["device_id"] == float64(r.id) {
			if b, _ := json.Marshal(row); !strings.Contains(string(b), "Microsoft Defender is off, and no other antivirus is on") {
				t.Errorf("compliance: %s", b)
			}
		}
	}
	if r.health() != "attention" {
		t.Errorf("no antivirus: health %s", r.health())
	}
	// A report that is no object, or far larger than a real one, is not stored.
	r.frame(r.id, "inventory", `"section":"antivirus","data":`+goodAV)
	for _, data := range []string{`5`, `"x"`, `[]`, `null`, `{"a":"` + strings.Repeat("x", maxAntivirusReport) + `"}`} {
		r.frame(r.id, "inventory", `"section":"antivirus","data":`+data)
	}
	if page := r.get(fmt.Sprintf("/devices/%d", r.id)); !reflect.DeepEqual(page["av"], decoded(goodAV)) {
		t.Errorf("the last good report became %.300v", page["av"])
	}
}

// TestIntegrationHostileMetrics is the same for the heartbeat, and for the disks that go to NetBox.
func TestIntegrationHostileMetrics(t *testing.T) {
	r := newHostileRig(t, "hostile-hb")
	for _, stored := range []bool{false, true} {
		for in, want := range map[string]string{
			`{"cpu_percent":1e-400,"mem_total":1e-400,"mem_used":-1e400,"volumes":[{"name":"C:","total":1e-400,"free":1e400}]}`:            ``,
			`{"cpu_percent":1e308,"mem_total":1e-308,"mem_used":1e308,"volumes":[{"name":"C:","total":1e-308,"free":-1e308}]}`:             ``,
			`{"cpu_percent":7,"volumes":[null,5,{"name":"C:"},{"name":"D:","total":10,"free":5}],"logged_in_users":[null,"pat"]}`:          `{"cpu_percent":7,"volumes":[{"name":"D:","total":10,"free":5}],"logged_in_users":["pat"]}`,
			`{"cpu_percent":"x","mem_total":16,"mem_used":4.5,"volumes":"C:","logged_in_users":{},"last_user":[],"reboot_pending":"soon"}`: `{"mem_total":16,"mem_used":4.5}`,
			`5`:    `null`,
			`null`: `null`,
		} {
			r.set(`last_seen_at = now() - interval '1 hour'`)
			if stored {
				_, err := r.m.a.DB.Exec(r.ctx, `update devices set metrics = $2::text::jsonb where id = $1`, r.id, in)
				mustDo(t, err)
			} else {
				r.frame(r.id, "heartbeat", `"policy_version":"x","metrics":`+in)
				var seen bool
				mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select last_seen_at > now() - interval '1 minute' from devices where id = $1`, r.id).Scan(&seen))
				if !seen {
					t.Errorf("%s: the heartbeat was lost", in)
				}
				if want == `null` {
					want = `{}`
				}
			}
			device, _ := r.everyPage()
			if want != "" && !reflect.DeepEqual(device["metrics"], decoded(want)) {
				t.Errorf("stored %v, %s: %v", stored, in, device["metrics"])
			}
		}
	}
	for _, disks := range []string{`[{"size":"x"},{"size":1.5},{"size":1e400},{"size":-1e29},null]`, `{"size":5}`, `5`, `null`, `[{"size":5}]`} {
		mustExec(t, r.ctx, r.m.a.DB, `update devices set inventory = jsonb_build_object('system', jsonb_build_object('disks', $2::text::jsonb)) where id = $1`, r.id, disks)
		if err := r.m.syncNetBoxNow(r.ctx, r.id); !errors.Is(err, netbox.ErrNotConfigured) && !errors.Is(err, netbox.ErrNoTenant) {
			t.Errorf("disks %s: %v", disks, err)
		}
	}
}

// TestIntegrationHugeNumbers: a number that PostgreSQL would store with 131,072 digits is not stored from any kind of
// message, the rest of the message counts, and a page with rows from before stays small.
func TestIntegrationHugeNumbers(t *testing.T) {
	r := newHostileRig(t, "hostile-numbers")
	list := `[` + strings.Repeat(`1e131071,1e-16383,`, 1500) + `1]`
	var job int64
	mustDo(t, r.m.a.DB.QueryRow(r.ctx, `insert into jobs(device_id, kind, name, source, status) values($1, 'inventory', $2, 'manual', 'running') returning id`,
		r.id, r.host).Scan(&job))
	r.frame(r.id, "heartbeat", `"metrics":{"cpu_percent":7,"numbers":`+list+`}`)
	r.frame(r.id, "inventory", `"section":"antivirus","data":{"status":{"realtime_enabled":true,"signature_age_days":1e131071},"numbers":`+list+`}`)
	r.frame(r.id, "inventory", `"section":"system","data":{"hostname":"`+r.host+`","manufacturer":"Example","numbers":`+list+`}`)
	r.frame(r.id, "event", `"kind":"test_numbers","message":"kept","data":{"a":1e131071,"b":5}`)
	r.frame(r.id, "job_update", fmt.Sprintf(`"job_id":%d,"status":"success","final":true,"exit_code":0,"result":{"good":5,"numbers":%s}`, job, list))

	var largest int
	var maker, event, status string
	var good *string
	mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select greatest(length(d.av::text), length(d.metrics::text), length(d.inventory::text), length(j.result::text)), d.manufacturer, j.status,
			j.result ->> 'good', coalesce((select data::text from activities where device_id = d.id and kind = 'agent.test_numbers'), '')
		from devices d join jobs j on j.id = $2 where d.id = $1`, r.id, job).Scan(&largest, &maker, &status, &good, &event))
	if largest > 64<<10 || maker != "Example" || status != "success" || deref(good) != "5" || decoded(event).(map[string]any)["b"] != 5.0 {
		t.Errorf("up to %d characters stored, maker %q, job %s with %v, event %.200s", largest, maker, status, deref(good), event)
	}
	device, av := r.everyPage()
	if device["av_realtime"] != true || device["metrics"].(map[string]any)["cpu_percent"] != 7.0 || av["status"].(map[string]any)["signature_age_days"] != nil {
		t.Errorf("the good values: %.300v, %.300v", device["metrics"], av["status"])
	}
	r.get(fmt.Sprintf("/jobs/%d", job))

	mustExec(t, r.ctx, r.m.a.DB, `update devices set metrics = $2::text::jsonb, av = $2::text::jsonb, inventory = $2::text::jsonb where id = $1`, r.id,
		`{"status":{"realtime_enabled":true,"signature_age_days":1e131071},"cpu_percent":1e131071,"numbers":[`+strings.Repeat(`1e131071,`, 10)+`1]}`)
	mustExec(t, r.ctx, r.m.a.DB, `update jobs set result = $2::text::jsonb where id = $1`, job, `[1e131071]`)
	device, av = r.everyPage()
	if device["av_realtime"] != true || device["metrics"].(map[string]any)["cpu_percent"] != nil || av["status"].(map[string]any)["signature_age_days"] != nil {
		t.Errorf("a row from before: %.300v, %.300v", device["metrics"], av["status"])
	}
	if res := r.get(fmt.Sprintf("/jobs/%d", job))["result"]; !reflect.DeepEqual(res, []any{"1e+131071"}) {
		t.Errorf("a job result from before: %.100v", res)
	}
}
