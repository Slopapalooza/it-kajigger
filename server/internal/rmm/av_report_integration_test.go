//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
)

// avReportRig is a Windows device with an av_health condition in its policy, connected for a while.
type avReportRig struct {
	t        *testing.T
	ctx      context.Context
	m        *module
	id       int64
	host     string
	policyID int64
	conn     *agentConn
}

func newAvReportRig(t *testing.T, name, policyConfig string) *avReportRig {
	ctx, m, stamp := reviewDB(t)
	r := &avReportRig{t: t, ctx: ctx, m: m, host: "AV-REPORT-" + name + "-" + stamp}
	var clientID int64
	mustDo(t, m.a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID))
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into policies(name, device_class, config) values($1, 'windows_workstation', $2::text::jsonb) returning id`,
		r.host, policyConfig).Scan(&r.policyID))
	t.Cleanup(func() { _, _ = m.a.DB.Exec(context.Background(), `delete from policies where id = $1`, r.policyID) })
	folder := testFolder(t, ctx, m, clientID, r.host, true, r.policyID)
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, folder_id, online, last_seen_at, agent_version, os_name)
		values($1, $2, 'x', $2, 'approved', $3, true, now(), '0.1.44', 'Windows 11 Pro') returning id`, clientID, r.host, folder).Scan(&r.id))
	t.Cleanup(func() { _, _ = m.a.DB.Exec(context.Background(), `delete from devices where id = $1`, r.id) })
	r.connect(3 * time.Hour)
	return r
}

// connect replaces the device's connection by one that has been up for ago.
func (r *avReportRig) connect(ago time.Duration) {
	r.conn = &agentConn{deviceID: r.id, approved: true, caps: map[string]bool{}, send: make(chan []byte, 256), done: make(chan struct{}),
		connected: time.Now().Add(-ago)}
	r.m.hub.add(r.conn)
}

// report sends an antivirus inventory section; other sends one that says nothing about the antivirus.
func (r *avReportRig) report(data string) {
	r.t.Helper()
	mustDo(r.t, r.m.onInventory(r.ctx, r.conn, []byte(`{"type":"inventory","section":"antivirus","data":`+data+`}`)))
}

func (r *avReportRig) other() {
	r.t.Helper()
	mustDo(r.t, r.m.onInventory(r.ctx, r.conn, []byte(`{"type":"inventory","section":"threats","data":{"items":[]}}`)))
}

func (r *avReportRig) heartbeat() {
	r.t.Helper()
	mustDo(r.t, r.m.onHeartbeat(r.ctx, r.conn, []byte(`{"type":"heartbeat","metrics":{"cpu_percent":1}}`)))
}

// age moves the device's antivirus report back in time.
func (r *avReportRig) age(d time.Duration) {
	r.t.Helper()
	mustExec(r.t, r.ctx, r.m.a.DB, `update devices set av_reported_at = av_reported_at - make_interval(secs => $2),
		av_report_due_at = av_report_due_at - make_interval(secs => $2) where id = $1`, r.id, d.Seconds())
}

// set changes columns of the device.
func (r *avReportRig) set(assignments string) {
	r.t.Helper()
	mustExec(r.t, r.ctx, r.m.a.DB, `update devices set `+assignments+` where id = $1`, r.id)
}

// software sends the device's software list.
func (r *avReportRig) software(names ...string) {
	r.t.Helper()
	items := []map[string]string{}
	for _, n := range names {
		items = append(items, map[string]string{"name": n, "version": "1.0"})
	}
	data, _ := json.Marshal(map[string]any{"items": items})
	mustDo(r.t, r.m.onInventory(r.ctx, r.conn, []byte(`{"type":"inventory","section":"software","data":`+string(data)+`}`)))
}

// quiet fails unless the device has no alert, a healthy badge, and the given state and product on the Antivirus page.
func (r *avReportRig) quiet(when, state, product string) {
	r.t.Helper()
	r.heartbeat()
	row := r.row()
	known, _ := row["av_known_product"].(string)
	if r.alert() != "" || r.health() != "healthy" || row["av_report_state"] != state || known != product || (known == "" && row["av_known_product_at"] != nil) {
		r.t.Fatalf("%s: alert %q, health %s, state %v, product %v (%v); want no alert, state %s, product %q",
			when, r.alert(), r.health(), row["av_report_state"], row["av_known_product"], row["av_known_product_at"], state, product)
	}
}

// alerted fails unless the device has an av_health alert that begins with msg, and names no other product.
func (r *avReportRig) alerted(when, msg string) {
	r.t.Helper()
	r.heartbeat()
	if row := r.row(); !strings.HasPrefix(r.alert(), msg) || r.health() != "unhealthy" || row["av_known_product"] != nil {
		r.t.Fatalf("%s: alert %q, health %s, product %v; want alert %q", when, r.alert(), r.health(), row["av_known_product"], msg)
	}
}

// interval changes how often the policy asks for an inventory.
func (r *avReportRig) interval(minutes int) {
	r.t.Helper()
	mustExec(r.t, r.ctx, r.m.a.DB, `update policies set config = config || jsonb_build_object('agent', jsonb_build_object('inventory_minutes', $2::int)) where id = $1`, r.policyID, minutes)
	r.m.policies.clear()
}

// beforeUpdate makes the device's report one that was stored before the server noted the time of reports, some hours after
// the update (migration 0325).
func (r *avReportRig) beforeUpdate() {
	r.t.Helper()
	r.set(`av_reported_at = null, av_report_due_at = now() - interval '1 minute'`)
}

// alert is the message of the open av_health alert ("" for none).
func (r *avReportRig) alert() string {
	r.t.Helper()
	var msg string
	mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select coalesce((select message from alerts where device_id = $1 and condition_key = 'cond:av'
		and status <> 'resolved'), '')`, r.id).Scan(&msg))
	return msg
}

func (r *avReportRig) health() string {
	r.t.Helper()
	var h string
	mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select health from devices where id = $1`, r.id).Scan(&h))
	return h
}

// row is the device on the Antivirus page.
func (r *avReportRig) row() map[string]any {
	r.t.Helper()
	req := httptest.NewRequest("GET", "/api/v1/rmm/antivirus?q="+r.host, nil)
	u := &auth.User{ID: 1, Name: "Test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	w := httptest.NewRecorder()
	mustDo(r.t, r.m.listAntivirus(w, req.WithContext(auth.WithUser(req.Context(), u))))
	var out struct {
		Items []map[string]any `json:"items"`
	}
	mustDo(r.t, json.Unmarshal(w.Body.Bytes(), &out))
	if len(out.Items) != 1 {
		r.t.Fatalf("listed %d devices: %s", len(out.Items), w.Body.String())
	}
	return out.Items[0]
}

func (r *avReportRig) dueIn() time.Duration {
	r.t.Helper()
	var due time.Time
	mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select av_report_due_at from devices where id = $1`, r.id).Scan(&due))
	return time.Until(due)
}

const (
	avConditionOnly = `{"conditions":[{"id":"av","name":"Antivirus","type":"av_health","severity":"major","notify":false,"params":{"max_signature_age_days":7}}]%s}`
	avGood          = `{"product":"Microsoft Defender","status":{"antivirus_enabled":true,"realtime_enabled":true,"signature_age_days":0,"running_mode":"Normal"},"other_products":[]}`
	avSilent        = `{"product":"unknown","status":null,"status_error":"0x800106ba","other_products":[]}`
)

func near(got, want time.Duration) bool { return (got - want).Abs() < 2*time.Minute }

// An antivirus report counts for two inventory intervals and two hours. After that the state is not known: the device
// needs attention and the av_health condition raises an alert, until the next report.
func TestAntivirusReportOverdue(t *testing.T) {
	r := newAvReportRig(t, "a", fmt.Sprintf(avConditionOnly, ""))
	r.report(avGood)
	r.heartbeat()
	if r.alert() != "" || r.health() != "healthy" {
		t.Fatalf("after a good report: alert %q, health %s", r.alert(), r.health())
	}
	if row := r.row(); row["av_report_overdue"] != false || row["av_reported_at"] == nil {
		t.Fatalf("after a good report: %v", row)
	}
	if !near(r.dueIn(), 4*time.Hour) {
		t.Fatalf("the next report is due in %v", r.dueIn())
	}

	// One missed round changes nothing.
	r.age(3 * time.Hour)
	r.other()
	r.heartbeat()
	if r.alert() != "" || r.health() != "healthy" || r.row()["av_report_overdue"] != false {
		t.Fatalf("after one missed round: alert %q, health %s", r.alert(), r.health())
	}

	// The device stays online and sends other sections, but no antivirus report.
	r.age(2 * time.Hour)
	r.other()
	r.heartbeat()
	if !strings.HasPrefix(r.alert(), "No antivirus report since ") || r.health() != "unhealthy" {
		t.Fatalf("without a report for five hours: alert %q, health %s", r.alert(), r.health())
	}
	if r.row()["av_report_overdue"] != true {
		t.Fatalf("the page is not told that the report is too old: %v", r.row())
	}
	var realtime *bool
	mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select `+avRealtimeSQL+` from devices d where d.id = $1`, r.id).Scan(&realtime))
	if realtime != nil {
		t.Fatalf("real-time protection reads %v from a report that is too old", *realtime)
	}

	// The next report settles it.
	r.report(avGood)
	r.heartbeat()
	if r.alert() != "" || r.health() != "healthy" || r.row()["av_report_overdue"] != false {
		t.Fatalf("after the next report: alert %q, health %s", r.alert(), r.health())
	}
}

// A device that comes back online has time to send its report before the old one raises an alert.
func TestAntivirusReportAfterReconnect(t *testing.T) {
	r := newAvReportRig(t, "b", fmt.Sprintf(avConditionOnly, ""))
	r.report(avGood)
	r.age(72 * time.Hour)
	r.connect(5 * time.Minute)
	r.heartbeat()
	if r.alert() != "" || r.health() != "healthy" {
		t.Fatalf("five minutes after it connected: alert %q, health %s", r.alert(), r.health())
	}
	if r.row()["av_report_overdue"] != true {
		t.Fatal("the page shows the three days old report as current")
	}
	r.connect(121 * time.Minute)
	r.heartbeat()
	if !strings.HasPrefix(r.alert(), "No antivirus report since ") {
		t.Fatalf("two hours after it connected: alert %q", r.alert())
	}
	// An open alert stays open while the device connects again.
	r.connect(time.Minute)
	r.heartbeat()
	if r.alert() == "" {
		t.Fatal("the alert was reset by a new connection")
	}
}

// A report that says Defender does not answer raises an alert, and keeps an open one open.
func TestAntivirusDefenderDoesNotAnswer(t *testing.T) {
	r := newAvReportRig(t, "c", fmt.Sprintf(avConditionOnly, ""))
	r.report(avSilent)
	r.heartbeat()
	if r.alert() != "Microsoft Defender does not answer, and no other antivirus is active" || r.health() != "unhealthy" {
		t.Fatalf("alert %q, health %s", r.alert(), r.health())
	}
	if r.row()["status_error"] != "0x800106ba" {
		t.Fatalf("the page is not told why there is no status: %v", r.row())
	}

	// Without the condition the device still needs attention.
	mustExec(t, r.ctx, r.m.a.DB, `delete from alerts where device_id = $1`, r.id)
	mustExec(t, r.ctx, r.m.a.DB, `update policies set config = '{}' where id = $1`, r.policyID)
	r.m.policies.clear()
	r.heartbeat()
	if r.health() != "attention" {
		t.Fatalf("health %s", r.health())
	}
	r.report(`{"product":"SentinelOne","status":null,"status_error":"0x800106ba","other_products":[{"name":"SentinelOne","enabled":true}]}`)
	r.heartbeat()
	if r.health() != "healthy" {
		t.Fatalf("with another product on: health %s", r.health())
	}
}

// Defender may not answer yet when a device starts. The agent holds that report back and asks again 20 to 25 minutes later:
// there is no alert in between, and none at all when Defender answers then, also with a daily inventory. When it still does
// not answer, the alert comes with that second answer.
func TestAntivirusFirstReportHeldBack(t *testing.T) {
	for i, answer := range []string{avGood, avSilent} {
		r := newAvReportRig(t, fmt.Sprintf("b2-%d", i), fmt.Sprintf(avConditionOnly, `,"agent":{"inventory_minutes":1440}`))
		r.report(avGood)
		r.age(64 * time.Hour)
		// The first inventory reaches the antivirus after half an hour of searching for updates.
		for _, up := range []time.Duration{time.Minute, 31 * time.Minute, 55 * time.Minute} {
			r.connect(up)
			r.other()
			r.quiet(fmt.Sprintf("%v after the start", up), "waiting", "")
		}
		r.connect(56 * time.Minute)
		r.report(answer)
		if answer == avSilent {
			if r.alert() != "Microsoft Defender does not answer, and no other antivirus is active" {
				t.Fatalf("at the second answer: alert %q", r.alert())
			}
			continue
		}
		r.connect(20 * time.Hour)
		r.quiet("reported 25 minutes after the first question", "current", "")
	}
}

// The limit follows the policy's inventory interval, also when that changes after the report. A shorter interval leaves
// the device the time to report under it.
func TestAntivirusReportFollowsInventoryInterval(t *testing.T) {
	r := newAvReportRig(t, "d", fmt.Sprintf(avConditionOnly, `,"agent":{"inventory_minutes":1440}`))
	r.report(avGood)
	if !near(r.dueIn(), 50*time.Hour) {
		t.Fatalf("with daily inventory the next report is due in %v", r.dueIn())
	}
	r.age(30 * time.Hour)
	r.heartbeat()
	if r.alert() != "" {
		t.Fatalf("alert %q for a report within the daily interval", r.alert())
	}
	mustExec(t, r.ctx, r.m.a.DB, `update policies set config = config || '{"agent":{"inventory_minutes":60}}' where id = $1`, r.policyID)
	r.m.policies.clear()
	r.quiet("just after the change to hourly inventory", "current", "")
	if !near(r.dueIn(), 4*time.Hour) {
		t.Fatalf("after the change to hourly inventory the report is due in %v", r.dueIn())
	}
	r.set(`av_report_due_at = av_report_due_at - interval '3 hours'`) // three hours of heartbeats
	r.quiet("three hours after the change", "current", "")
	if !near(r.dueIn(), time.Hour) {
		t.Fatalf("a heartbeat moved the due time: %v", r.dueIn())
	}
	r.set(`av_report_due_at = av_report_due_at - interval '2 hours'`)
	r.heartbeat()
	if !strings.HasPrefix(r.alert(), "No antivirus report since ") {
		t.Fatalf("five hours after the change to hourly inventory: alert %q", r.alert())
	}
	if d := r.dueIn(); d > 0 {
		t.Fatalf("an overdue report got more time: %v", d)
	}

	// What was left of the longer limit is less than the new one: nothing is added to it.
	r.report(avGood)
	r.set(`av_reported_at = now() - interval '49 hours', av_report_due_at = now() + interval '1 hour'`)
	r.heartbeat()
	if !near(r.dueIn(), time.Hour) {
		t.Fatalf("the shorter interval moved the due time out: %v", r.dueIn())
	}

	// A longer interval moves it out.
	r.report(avGood)
	mustExec(t, r.ctx, r.m.a.DB, `update policies set config = config || '{"agent":{"inventory_minutes":1440}}' where id = $1`, r.policyID)
	r.m.policies.clear()
	r.heartbeat()
	if !near(r.dueIn(), 50*time.Hour) {
		t.Fatalf("with daily inventory again the report is due in %v", r.dueIn())
	}
}

// A longer interval does not make an overdue report current again. The next report does, and is good for the new limit.
func TestAntivirusOverdueReportWithLongerInterval(t *testing.T) {
	for i, c := range []struct {
		from, to int
		silent   time.Duration
	}{{60, 1440, 10 * time.Hour}, {5, 10080, 3 * time.Hour}} {
		r := newAvReportRig(t, fmt.Sprintf("l%d", i), fmt.Sprintf(avConditionOnly, fmt.Sprintf(`,"agent":{"inventory_minutes":%d}`, c.from)))
		r.report(avGood)
		r.age(c.silent)
		r.alerted("silent", avNoAnswer)
		r.interval(c.to)
		r.alerted(fmt.Sprintf("the interval is now %d minutes", c.to), avNoAnswer)
		if row := r.row(); row["av_report_state"] != "overdue" || r.dueIn() > 0 {
			t.Fatalf("interval %d to %d: state %v, due in %v", c.from, c.to, row["av_report_state"], r.dueIn())
		}
		r.report(avGood)
		r.quiet("reported again", "current", "")
		if want := 2*time.Duration(c.to)*time.Minute + 2*time.Hour; !near(r.dueIn(), want) {
			t.Fatalf("the next report is due in %v, want %v", r.dueIn(), want)
		}
	}
}

// A device that never reported has the new limit too when the interval becomes shorter, or what was left of the old one.
func TestAntivirusNeverReportedShorterInterval(t *testing.T) {
	r := newAvReportRig(t, "n", fmt.Sprintf(avConditionOnly, `,"agent":{"inventory_minutes":1440}`))
	r.quiet("on the first heartbeat", "current", "")
	if !near(r.dueIn(), 50*time.Hour) {
		t.Fatalf("with daily inventory the first report is due in %v", r.dueIn())
	}
	r.interval(60)
	r.quiet("just after the change to hourly inventory", "current", "")
	if !near(r.dueIn(), 4*time.Hour) {
		t.Fatalf("after the change to hourly inventory the first report is due in %v", r.dueIn())
	}
	r.set(`av_report_due_at = now() + interval '1 hour'`) // three hours of heartbeats
	r.quiet("three hours after the change", "current", "")
	r.interval(1440)
	r.quiet("daily inventory again", "current", "")
	if !near(r.dueIn(), time.Hour) {
		t.Fatalf("the due time moved out without a report: %v", r.dueIn())
	}
	r.set(`av_report_due_at = now() - interval '1 minute'`)
	r.alerted("never reported", "There is no current antivirus report from the device")
}

// A device that never reports is given the same time from its first heartbeat, and only Windows devices have reports.
func TestAntivirusNeverReported(t *testing.T) {
	r := newAvReportRig(t, "e", fmt.Sprintf(avConditionOnly, ""))
	r.heartbeat()
	if r.alert() != "" || !near(r.dueIn(), 4*time.Hour) {
		t.Fatalf("on the first heartbeat: alert %q, due in %v", r.alert(), r.dueIn())
	}
	mustExec(t, r.ctx, r.m.a.DB, `update devices set av_report_due_at = now() - interval '1 minute' where id = $1`, r.id)
	r.heartbeat()
	if r.alert() != "There is no current antivirus report from the device, so it is not known whether it is protected" {
		t.Fatalf("alert %q", r.alert())
	}

	linux := newAvReportRig(t, "f", `{}`)
	mustExec(t, linux.ctx, linux.m.a.DB, `update devices set os_family = 'linux' where id = $1`, linux.id)
	linux.heartbeat()
	var due *time.Time
	mustDo(t, linux.m.a.DB.QueryRow(linux.ctx, `select av_report_due_at from devices where id = $1`, linux.id).Scan(&due))
	if due != nil || linux.health() != "healthy" {
		t.Fatalf("a Linux device waits for a report: %v, health %s", due, linux.health())
	}
}

// A policy that turns Defender alerts off is not alerted about missing reports either.
func TestAntivirusReportOverdueAlertsOff(t *testing.T) {
	r := newAvReportRig(t, "g", fmt.Sprintf(avConditionOnly, `,"antivirus":{"defender_alerts":false}`))
	r.report(avGood)
	r.age(10 * time.Hour)
	r.heartbeat()
	if r.alert() != "" || r.health() != "healthy" {
		t.Fatalf("alert %q, health %s", r.alert(), r.health())
	}
	if r.row()["av_report_overdue"] != true {
		t.Fatal("the page shows the old report as current")
	}
}
