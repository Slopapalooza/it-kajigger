//go:build integration

// Integration test for the reports against a client with known data. Opt-in, against kajigger_features only:
//
//	go test -tags integration ./internal/reports
package reports

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/vault"
)

var testApp *app.App

func TestMain(m *testing.M) {
	if err := os.Chdir("../.."); err != nil {
		panic(err)
	}
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		panic(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		panic(err)
	}
	testApp = &app.App{Cfg: cfg, DB: pool, Vault: v}
	code := m.Run()
	pool.Close()
	os.Exit(code)
}

func TestReports(t *testing.T) {
	if u := testApp.Cfg.DatabaseURL; !strings.Contains(u, "kajigger_features") && !strings.Contains(u, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_ review copy")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, otherClient, userID, ticketID, invoiceID, deviceID int64
	q := func(sql string, args ...any) {
		t.Helper()
		if _, err := a.DB.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql[:40], err)
		}
	}
	row := func(dst *int64, sql string, args ...any) {
		t.Helper()
		if err := a.DB.QueryRow(ctx, sql, args...).Scan(dst); err != nil {
			t.Fatalf("%s: %v", sql[:40], err)
		}
	}
	row(&clientID, `insert into clients(name) values('Reports Test '||$1) returning id`, stamp)
	row(&otherClient, `select id from clients where id <> $1 and archived_at is null order by id limit 1`, clientID)
	row(&userID, `select id from users order by id limit 1`)
	t.Cleanup(func() {
		ctx := context.Background()
		for _, s := range []string{
			`delete from payments where client_id = $1`, `delete from invoices where client_id = $1`, `delete from agreements where client_id = $1`,
			`delete from alerts where client_id = $1`, `delete from devices where client_id = $1`, `delete from tickets where client_id = $1`,
			`delete from clients where id = $1`,
		} {
			if _, err := a.DB.Exec(ctx, s, clientID); err != nil {
				t.Logf("cleanup %s: %v", s, err)
			}
		}
	})

	// One ticket: first response after 1 hour, resolved after 3 hours, both SLA targets met.
	now := time.Now().UTC()
	opened := now.Add(-4 * time.Hour)
	row(&ticketID, `insert into tickets(client_id, subject, priority, status, assigned_to, created_at, first_response_at, resolved_at,
			response_due_at, resolve_due_at)
		values($1, 'Report test', 'high', 'resolved', $2, $3::text::timestamptz, $3::text::timestamptz + interval '1 hour',
			$3::text::timestamptz + interval '3 hours', $3::text::timestamptz + interval '2 hours', $3::text::timestamptz + interval '8 hours') returning id`,
		clientID, userID, opened.Format(time.RFC3339))
	// A second, still open, high priority ticket that missed its response target.
	q(`insert into tickets(client_id, subject, priority, status, created_at, response_due_at, sla_response_breached)
		values($1, 'Report test 2', 'low', 'open', now() - interval '1 hour', now() - interval '10 minutes', true)`, clientID)
	// 90 billable minutes and 30 not billable.
	q(`insert into time_entries(user_id, ticket_id, minutes, billable, started_at) values($1, $2, 90, true, now() - interval '2 hours')`, userID, ticketID)
	q(`insert into time_entries(user_id, ticket_id, minutes, billable, started_at) values($1, $2, 30, false, now() - interval '1 hours')`, userID, ticketID)
	// An invoice of 100 issued today, due 40 days ago, with 40 paid.
	row(&invoiceID, `insert into invoices(client_id, status, total, subtotal, amount_paid, public_key, issue_date, due_date)
		values($1, 'partial', 100, 100, 40, 'rt-'||$2, current_date, current_date - 40) returning id`, clientID, stamp)
	q(`insert into payments(invoice_id, client_id, amount, method, paid_at) values($1, $2, 40, 'check', now())`, invoiceID, clientID)
	// A quarterly agreement of 300: 100 a month. Plus 10 per device, monthly, with one device.
	var agreementID int64
	row(&agreementID, `insert into agreements(client_id, name, frequency) values($1, 'Managed', 'quarterly') returning id`, clientID)
	q(`insert into agreement_items(agreement_id, description, quantity, unit_price) values($1, 'Base', 1, 300)`, agreementID)
	row(&agreementID, `insert into agreements(client_id, name) values($1, 'Per device') returning id`, clientID)
	q(`insert into agreement_items(agreement_id, kind, description, unit_price) values($1, 'per_device', 'Device', 10)`, agreementID)
	row(&deviceID, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, reboot_pending)
		values($1, 'rt-'||$2, 'x', 'RT-'||$2, 'approved', true) returning id`, clientID, stamp)
	q(`insert into alerts(device_id, client_id, condition_key, kind, severity, title) values($1, $2, 'rt', 'test', 'major', 'Test alert')`, deviceID, clientID)

	admin := &auth.User{ID: userID, Name: "Reports test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	limited := &auth.User{ID: userID, Name: "Limited", Perms: map[string]bool{"reports.view": true, "tickets.view": true},
		AllClients: false, ClientIDs: []int64{otherClient}}
	get := func(u *auth.User, path string) (int, map[string]any, string) {
		r := chi.NewRouter()
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), u)))
			})
		})
		Mount(r, a)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out, rec.Body.String()
	}
	c := "&client_id=" + itoa(clientID)
	totals := func(path string) map[string]any {
		t.Helper()
		st, out, body := get(admin, path)
		if st != 200 {
			t.Fatalf("%s: %d %s", path, st, body)
		}
		return out["totals"].(map[string]any)
	}

	// Every report and grouping runs over all clients, and its totals add up.
	for _, d := range catalog {
		groups := d.Groups
		if len(groups) == 0 {
			groups = []Option{{"", ""}}
		}
		for _, g := range groups {
			path := "/reports/" + d.Key + "?from=2024-01-01&group=" + g.Value
			if d.NeedsClient {
				path += c
			}
			st, out, body := get(admin, path)
			if st != 200 {
				t.Errorf("%s: %d %s", path, st, body)
				continue
			}
			if tot, ok := out["totals"].(map[string]any); ok && len(out["rows"].([]any)) > 0 {
				for _, col := range out["columns"].([]any) {
					k, kind := col.(map[string]any)["key"].(string), col.(map[string]any)["kind"]
					if kind != "money" && kind != "number" {
						continue
					}
					sum := 0.0
					for _, r := range out["rows"].([]any) {
						if v, ok := r.(map[string]any)[k].(float64); ok {
							sum += v
						}
					}
					if diff := sum - tot[k].(float64); diff > 0.05 || diff < -0.05 {
						t.Errorf("%s: column %s adds up to %v, total %v", path, k, sum, tot[k])
					}
				}
			}
		}
	}

	tm := totals("/reports/time?group=technician" + c)
	if tm["hours"] != 2.0 || tm["billable_hours"] != 1.5 || tm["non_billable_hours"] != 0.5 || tm["billable_pct"] != 75.0 {
		t.Errorf("time totals: %v", tm)
	}
	tk := totals("/reports/tickets?group=priority" + c)
	if tk["opened"] != 2.0 || tk["resolved"] != 1.0 || tk["open_now"] != 1.0 || tk["avg_response_hours"] != 1.0 ||
		tk["avg_resolution_hours"] != 3.0 || tk["sla_response_pct"] != 50.0 || tk["sla_resolve_pct"] != 100.0 {
		t.Errorf("ticket totals: %v", tk)
	}
	rv := totals("/reports/revenue?group=client" + c)
	if rv["invoiced"] != 100.0 || rv["collected"] != 40.0 || rv["outstanding"] != 60.0 {
		t.Errorf("revenue totals: %v", rv)
	}
	ag := totals("/reports/aging?x=1" + c)
	if ag["days_31_60"] != 60.0 || ag["total"] != 60.0 || ag["current"] != 0.0 {
		t.Errorf("aging totals: %v", ag)
	}
	rc := totals("/reports/recurring?x=1" + c)
	if rc["monthly"] != 110.0 || rc["annual"] != 1320.0 || rc["agreements"] != 2.0 {
		t.Errorf("recurring totals: %v", rc)
	}
	dv := totals("/reports/devices?group=client" + c)
	if dv["devices"] != 1.0 || dv["reboot_pending"] != 1.0 || dv["open_alerts"] != 1.0 {
		t.Errorf("device totals: %v", dv)
	}
	// Patch compliance counts what is known: a device that never searched for updates, or not for a month, is not
	// patched, and an unrated security update is an important one.
	patched := func(when string, pct any, unknown float64) {
		t.Helper()
		for _, group := range []string{"client", "os", "role"} {
			dv := totals("/reports/devices?group=" + group + c)
			if dv["patch_compliance_pct"] != pct || dv["patch_unknown"] != unknown {
				t.Errorf("%s, by %s: compliance %v and %v not known, want %v and %v", when, group, dv["patch_compliance_pct"], dv["patch_unknown"], pct, unknown)
			}
		}
	}
	searched := func(id int64, days int) {
		t.Helper()
		q(`update devices set patch_summary = jsonb_build_object('last_scan_at', now() - make_interval(days => $2)) where id = $1`, id, days)
	}
	patched("before the first search", nil, 1)
	searched(deviceID, 1)
	patched("after a search that found nothing", 100.0, 0)
	searched(deviceID, 40)
	patched("40 days after the last search", nil, 1)
	searched(deviceID, 1)
	var second int64
	row(&second, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval) values($1, 'rt2-'||$2, 'x', 'RT2-'||$2, 'approved') returning id`, clientID, stamp)
	patched("with a second device that never searched", 50.0, 1)
	q(`insert into device_patches(device_id, update_id, kind, title, severity, category, status) values($1, 'rt-monthly', 'os', 'Monthly update', 'unspecified', 'security', 'pending')`, deviceID)
	patched("without the monthly security update", 0.0, 1)
	q(`delete from device_patches where device_id = $1`, deviceID)
	q(`insert into device_patches(device_id, update_id, kind, title, severity, category, status) values($1, 'rt-driver', 'os', 'A driver', 'unspecified', 'driver', 'pending')`, deviceID)
	patched("without a driver", 50.0, 1)
	q(`delete from devices where id = $1`, second)
	st, sum, body := get(admin, "/reports/summary?x=1"+c)
	if st != 200 || len(sum["sections"].([]any)) != 4 {
		t.Fatalf("summary: %d %s", st, body)
	}
	if st, _, _ := get(admin, "/reports/summary"); st != 400 {
		t.Errorf("summary without a client: %d", st)
	}

	// CSV export, with the totals row.
	st, _, csvBody := get(admin, "/reports/time?format=csv&group=work_type"+c)
	if st != 200 || !strings.HasPrefix(csvBody, "Work type,Hours,Billable") || !strings.Contains(csvBody, "Total,2.00,1.50") {
		t.Errorf("csv: %d %q", st, csvBody)
	}

	// A technician limited to another client sees none of this client's data and can't ask for it.
	if st, _, _ := get(limited, "/reports/time?x=1"+c); st != 403 {
		t.Errorf("limited technician asking for another client: %d", st)
	}
	_, lim, _ := get(limited, "/reports/tickets?group=client")
	for _, r := range lim["rows"].([]any) {
		if r.(map[string]any)["key"] == float64(clientID) {
			t.Error("limited technician sees the test client's tickets")
		}
	}
	// Tickets without a client are closed to a limited technician, so the reports leave them and their time out.
	limitedTotals := func(path string) map[string]any {
		t.Helper()
		st, out, body := get(limited, path)
		if st != 200 {
			t.Fatalf("%s: %d %s", path, st, body)
		}
		return out["totals"].(map[string]any)
	}
	ticketsBefore, timeBefore := limitedTotals("/reports/tickets?group=priority"), limitedTotals("/reports/time?group=technician")
	var clientless int64
	row(&clientless, `insert into tickets(subject, priority, status) values('Report test without a client '||$1, 'high', 'open') returning id`, stamp)
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from tickets where id = $1`, clientless) })
	q(`insert into time_entries(user_id, ticket_id, minutes, started_at) values($1, $2, 77, now() - interval '1 hour')`, userID, clientless)
	ticketsAfter, timeAfter := limitedTotals("/reports/tickets?group=priority"), limitedTotals("/reports/time?group=technician")
	if ticketsAfter["opened"] != ticketsBefore["opened"] || ticketsAfter["open_now"] != ticketsBefore["open_now"] {
		t.Errorf("limited ticket report counts a ticket without a client: %v, then %v", ticketsBefore, ticketsAfter)
	}
	if timeAfter["hours"] != timeBefore["hours"] {
		t.Errorf("limited time report counts time on a ticket without a client: %v, then %v", timeBefore["hours"], timeAfter["hours"])
	}
	if st, _, _ := get(limited, "/reports/revenue"); st != 403 {
		t.Errorf("revenue without billing access: %d", st)
	}
	_, cat, _ := get(limited, "/reports")
	for _, it := range cat["items"].([]any) {
		if k := it.(map[string]any)["key"]; k == "revenue" || k == "devices" {
			t.Errorf("catalog offers %v without its permission", k)
		}
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
