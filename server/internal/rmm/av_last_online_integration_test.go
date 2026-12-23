//go:build integration

package rmm

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"kajigger/internal/antivirus"
	"kajigger/internal/auth"
	"kajigger/internal/compliance"
)

// session connects the device over the agent's own endpoint and returns how to end the connection.
func (r *avReportRig) session() (hangUp func()) {
	r.t.Helper()
	key := fmt.Sprintf("kjd_%d_test", r.id)
	mustExec(r.t, r.ctx, r.m.a.DB, `update devices set agent_key_hash = $2 where id = $1`, r.id, auth.HashToken(key))
	if old := r.m.hub.get(r.id); old != nil { // the rig's own connection
		r.m.hub.remove(old)
	}
	srv := httptest.NewServer(http.HandlerFunc(r.m.agentSocket))
	ws, _, err := websocket.Dial(r.ctx, srv.URL, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + key}}})
	mustDo(r.t, err)
	mustDo(r.t, ws.Write(r.ctx, websocket.MessageText, []byte(`{"type":"hello","agent_version":"0.1.44","hostname":"`+r.host+`"}`)))
	_, _, err = ws.Read(r.ctx) // welcome: the connection is noted
	mustDo(r.t, err)
	r.conn = r.m.hub.get(r.id)
	return func() {
		r.t.Helper()
		_ = ws.CloseNow()
		online := true
		for until := time.Now().Add(10 * time.Second); online && time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
			mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select online from devices where id = $1`, r.id).Scan(&online))
		}
		srv.Close()
		if online {
			r.t.Fatal("the device still counts as online after its connection ended")
		}
	}
}

// later lets time pass: everything the server noted about the device moves back.
func (r *avReportRig) later(d time.Duration) {
	r.t.Helper()
	mustExec(r.t, r.ctx, r.m.a.DB, `update devices set last_seen_at = last_seen_at - x.d, av_reported_at = av_reported_at - x.d, av_report_due_at = av_report_due_at - x.d,
		av_counted_at = av_counted_at - x.d, av_back_at = av_back_at - x.d from (select make_interval(secs => $2) as d) x where id = $1`, r.id, d.Seconds())
}

// says fails unless compliance has this state and text, and the Antivirus page this state of the report. The text's LAST is
// the time of the contact that was ago.
func (r *avReportRig) says(when, state, detail, report string, ago time.Duration) {
	r.t.Helper()
	s := compliance.Defaults()
	s.StaleDays = 365
	list, err := compliance.Load(r.ctx, r.m.a, s, "d.id = $1", []any{r.id})
	mustDo(r.t, err)
	got, row := list[0].Results["antivirus"], r.row()
	if strings.Contains(detail, "LAST") {
		if got.AsOf == nil || !near(time.Since(*got.AsOf), ago) {
			r.t.Fatalf("%s: %s (%s) as of %v; want the contact %v ago", when, got.State, got.Detail, got.AsOf, ago)
		}
		detail = strings.ReplaceAll(detail, "LAST", antivirus.LastOnline(*got.AsOf))
	}
	if got.State != state || !strings.HasPrefix(got.Detail, detail) || row["av_report_state"] != report {
		r.t.Fatalf("%s: %s (%s), report %v; want %s (%s), %s", when, got.State, got.Detail, row["av_report_state"], state, detail, report)
	}
}

// A device that is switched off keeps the answer of a report that still counted at its last contact, until its first report
// after it comes back is due. The times are the ones the server notes when a device connects and sends a heartbeat.
func TestAntivirusAnswerWhileOffline(t *testing.T) {
	r := newAvReportRig(t, "away", fmt.Sprintf(avConditionOnly, ""))
	const was = "Protected when last online, LAST"
	const none = "There is no current antivirus report"
	hangUp := r.session()
	r.report(avGood)
	r.heartbeat()
	r.says("online", "pass", "Microsoft Defender is on", "current", 0)
	hangUp()
	r.says("just switched off", "pass", was, "current", 0)
	r.later(15 * time.Hour)
	r.says("the next morning", "pass", was, "kept", 15*time.Hour)

	// It comes back: the answer and its date stay until the first report is due, also when the connection drops.
	hangUp = r.session()
	r.heartbeat()
	r.says("back", "pass", was, "kept", 15*time.Hour)
	if r.alert() != "" || r.health() != "healthy" {
		t.Fatalf("back: alert %q, health %s", r.alert(), r.health())
	}
	r.later(30 * time.Minute)
	hangUp()
	r.says("switched off again without a report", "unknown", none, "waiting", 0)
	hangUp = r.session()
	r.heartbeat()
	r.says("back again within the two hours", "pass", was, "kept", 15*time.Hour+30*time.Minute)
	r.later(91 * time.Minute)
	r.says("two hours after it first came back", "unknown", none, "waiting", 0)
	hangUp()
	r.later(time.Hour)
	r.says("switched off after that", "unknown", none, "waiting", 0)
	hangUp = r.session()
	r.heartbeat()
	r.says("one more connection without a report", "unknown", none, "waiting", 0)

	// The next report settles it.
	r.report(avGood)
	r.says("after a report", "pass", "Microsoft Defender is on", "current", 0)

	// A report that is overdue while the device is online is not known, and stays so when the device is switched off.
	r.later(5 * time.Hour)
	r.conn.connected = time.Now().Add(-5 * time.Hour)
	r.heartbeat()
	r.says("online without a report", "unknown", none, "overdue", 0)
	alert := r.alert()
	if alert == "" {
		t.Fatal("no alert for a report that is overdue on a connected device")
	}
	hangUp()
	r.says("switched off with an overdue report", "unknown", none, "waiting", 0)
	r.later(time.Hour)
	hangUp = r.session()
	r.says("back with a report that was overdue before", "unknown", none, "waiting", 0)
	if r.alert() != alert {
		t.Fatalf("the alert changed from %q to %q", alert, r.alert())
	}

	// A bad answer stays bad.
	r.report(strings.Replace(avGood, `"realtime_enabled":true`, `"realtime_enabled":false`, 1))
	r.heartbeat()
	hangUp()
	r.later(15 * time.Hour)
	r.says("switched off without real-time protection", "fail", "When last online, LAST: Real-time protection is off", "kept", 15*time.Hour)
	r.later(29 * 24 * time.Hour)
	r.says("29 days later", "fail", "When last online, LAST: Real-time protection is off", "kept", 29*24*time.Hour+15*time.Hour)
	r.later(10 * time.Hour)
	r.says("30 days later", "unknown", none, "waiting", 0)
}
