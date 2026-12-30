//go:build integration

// What each dashboard card counts, and for whom. Needs a migrated test database (kajigger_features or a kajigger_cr_*
// copy); it removes the clients, tickets, and technician it adds.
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

func TestDashboardCards(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	mark := fmt.Sprintf("cards-%d", time.Now().UnixNano())
	id := func(sql string, args ...any) (n int64) {
		t.Helper()
		if err := a.DB.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
		return n
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := a.DB.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	tech := id(`insert into users(email, name, role_id) select $1 || '@example.test', $1, min(id) from roles returning id`, mark)
	var clients []int64
	t.Cleanup(func() {
		for _, q := range []string{`delete from tickets where client_id = any($1)`, `delete from devices where client_id = any($1)`, `delete from clients where id = any($1)`} {
			if _, err := a.DB.Exec(context.Background(), q, clients); err != nil {
				t.Error(err)
			}
		}
		_, _ = a.DB.Exec(context.Background(), `delete from users where id = $1`, tech)
	})
	// Two clients with the same trouble: everything below exists once for each.
	for i := range 2 {
		c := id(`insert into clients(name) values($1) returning id`, fmt.Sprintf("%s %d", mark, i))
		clients = append(clients, c)
		device := func(name, extra string, args ...any) int64 {
			return id(`insert into devices(client_id, machine_id, agent_key_hash, hostname, role, approval, online, last_seen_at, reboot_pending, metrics, isolation_actual)
				values($1, $2, $2, $2, `+extra+`) returning id`, append([]any{c, fmt.Sprintf("%s-%d-%s", mark, i, name)}, args...)...)
		}
		// C: is full; D: is full but not monitored; E: has room; the last ones are not volumes at all.
		pc := device("pc", `'workstation', 'approved', true, now(), true, $3::text::jsonb, false`,
			`{"volumes":[{"name":"C:\\","total":100,"free":4},{"name":"D:\\","total":100,"free":1},{"name":"E:","total":100,"free":50},{"name":"F:","total":0,"free":0},{"name":"G:","total":"x"},7]}`)
		exec(`insert into device_volume_exclusions(device_id, volume, reason) values($1, 'd:', 'test')`, pc)
		device("srv", `'server', 'approved', false, now() - interval '1 hour', false, '{}', true`)
		device("old", `'workstation', 'approved', false, now() - interval '40 days', false, '{"volumes": 3}', false`)
		device("new", `'workstation', 'pending', true, now(), false, '{}', false`)
		exec(`insert into device_patches(device_id, update_id, title, status, failure_code) values($1, $2, 'Broken update', 'failed', '0x80070643'), ($1, 'b', 'Waiting', 'pending', null)`, pc, mark)
		exec(`insert into device_threats(device_id, threat_key, name) values($1, 'k', 'EICAR')`, pc)
		exec(`insert into alerts(device_id, client_id, condition_key, kind, title) values($1, $2, 'x', 'x', 'Open'), ($1, $2, 'y', 'y', 'Also open')`, pc, c)
		exec(`insert into backup_monitors(client_id, name, source, email_code, health) values($1, 'Bad', 'generic', $2 || 'a', 'failed'), ($1, 'Good', 'generic', $2 || 'b', 'ok'), ($1, 'Relay offline', 'generic', $2 || 'c', 'blocked')`, c, fmt.Sprintf("%s%d", mark, i))
		exec(`insert into remote_sessions(device_id, client_id, mode, status, ttl_seconds, connected_at) values($1, $2, 'unattended', 'connected', 60, now()), ($1, $2, 'unattended', 'ended', 60, now())`, pc, c)
		exec(`insert into domains(client_id, name, expires_at) values($1, 'soon.test', current_date + 5), ($1, 'later.test', current_date + 90), ($1, 'never.test', null)`, c)
		exec(`insert into contacts(client_id, name) values($1, 'Ana')`, c)
		// Mine and late; nobody's and paused by its SLA; on hold; resolved today.
		mine := id(`insert into tickets(client_id, subject, assigned_to, due_at, billable) values($1, 'mine', $2, now() - interval '1 hour', true) returning id`, c, tech)
		exec(`insert into tickets(client_id, subject, resolve_due_at, sla_paused_at, first_response_at) values($1, 'free', now() - interval '1 hour', now(), now())`, c)
		exec(`insert into tickets(client_id, subject, status, assigned_to) values($1, 'held', 'on_hold', $2)`, c, tech)
		exec(`insert into tickets(client_id, subject, status, assigned_to, resolved_at, due_at) values($1, 'done', 'resolved', $2, now(), now() - interval '1 day')`, c, tech)
		exec(`insert into time_entries(user_id, ticket_id, minutes, billable) values($1, $2, 30, true), ($1, $2, 15, false)`, tech, mine)
	}

	all := make([]string, 0, len(dashCards))
	for name := range dashCards {
		all = append(all, name)
	}
	sort.Strings(all)
	get := func(u *auth.User, query string) map[string]map[string]any {
		t.Helper()
		req := httptest.NewRequest("GET", "/dashboard/cards?"+query, nil)
		rec := httptest.NewRecorder()
		if err := m.dashboardCards(rec, req.WithContext(auth.WithUser(req.Context(), u))); err != nil {
			t.Fatal(err)
		}
		var out struct{ Cards map[string]map[string]any }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for name, c := range out.Cards {
			if c["error"] != nil {
				t.Errorf("%s failed; its error is in the log above", name)
			}
		}
		return out.Cards
	}
	every := "cards=" + strings.Join(all, ",")
	admin := &auth.User{ID: tech, Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	if got := get(admin, every+",no_such_card,,alerts"); len(got) != len(all) {
		t.Errorf("an administrator got %d of %d cards", len(got), len(all))
	}

	perms := map[string]bool{"tickets.view": true, "devices.view": true, "docs.view": true, "billing.view": true, "jit.view": true}
	limited := &auth.User{ID: tech, Role: "technician", Perms: perms, ClientIDs: clients[:1]}
	// A technician limited to the first client, and an administrator who opened it, see the same single client's rows.
	for who, cards := range map[string]map[string]map[string]any{
		"limited technician": get(limited, every),
		"one client":         get(admin, every+fmt.Sprintf("&client_id=%d", clients[0])),
	} {
		for name, want := range map[string]float64{
			"my_tickets": 2, "unassigned_tickets": 1, "late_tickets": 1, "waiting_tickets": 1, "unbilled_time": 1, "alerts": 2, "servers_offline": 1,
			"stale_devices": 1, "full_disks": 1, "restarts": 1, "new_devices": 1, "failed_updates": 1, "most_updates": 1, "threats": 1,
			"remote_sessions": 1, "backup_problems": 2, "configuration_failures": 0, "admin_requests": 0, "renewals": 1, "contacts": 1,
		} {
			if got := cards[name]["total"]; got != want {
				t.Errorf("%s: %s has %v rows, not %v", who, name, got, want)
			}
			for _, it := range cards[name]["items"].([]any) {
				if c, ok := it.(map[string]any)["client_id"]; ok && c != float64(clients[0]) {
					t.Errorf("%s: %s shows a row of client %v", who, name, c)
				}
			}
		}
		disk := cards["full_disks"]["items"].([]any)[0].(map[string]any)
		if disk["volume"] != `C:\` || disk["used_percent"] != float64(96) {
			t.Errorf("%s: the full disk is %v", who, disk)
		}
		if got := cards["threats"]["locked"].(map[string]any)["total"]; got != float64(1) {
			t.Errorf("%s: %v devices in lockdown", who, got)
		}
		if got := cards["unbilled_time"]["minutes"]; got != float64(30) {
			t.Errorf("%s: %v unbilled minutes", who, got)
		}
		if got := cards["backup_problems"]["monitors"]; got != float64(3) {
			t.Errorf("%s: %v backup monitors", who, got)
		}
		days := cards["ticket_trend"]["days"].([]any)
		if today := days[len(days)-1].(map[string]any); len(days) != 30 || today["opened"] != float64(4) || today["closed"] != float64(1) {
			t.Errorf("%s: %d days, today %v", who, len(days), today)
		}
	}
	// Own time counts for every client, also ones the technician no longer works with.
	if got := get(limited, "cards=my_time")["my_time"]["today"]; got != float64(90) {
		t.Errorf("own time today: %v", got)
	}
	// An update that failed on two devices is one row, without the name of either.
	for _, it := range get(admin, "cards=failed_updates")["failed_updates"]["items"].([]any) {
		if u := it.(map[string]any); u["update_id"] == mark && (u["devices"] != float64(2) || u["device_id"] != nil) {
			t.Errorf("the update that failed twice: %v", u)
		}
	}

	// Cards follow the role, and a client the technician does not work with is refused.
	desk := &auth.User{ID: tech, Role: "technician", Perms: map[string]bool{"tickets.view": true}, AllClients: true}
	for name := range get(desk, every) {
		if dashCards[name].perm != "tickets.view" {
			t.Errorf("the service desk role got the card %s", name)
		}
	}
	req := httptest.NewRequest("GET", fmt.Sprintf("/dashboard/cards?cards=alerts&client_id=%d", clients[1]), nil)
	if err := m.dashboardCards(httptest.NewRecorder(), req.WithContext(auth.WithUser(req.Context(), limited))); err == nil {
		t.Error("a limited technician read another client's cards")
	}
}
