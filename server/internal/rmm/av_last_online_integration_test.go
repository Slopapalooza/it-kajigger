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

// session connects the device over the agent's own endpoint and returns how to end the connection. A connection that is
// still open is replaced, as when an agent connects again before the server notices that the line broke.
func (r *avReportRig) session() (hangUp func()) {
	r.t.Helper()
	key := fmt.Sprintf("kjd_%d_test", r.id)
	mustExec(r.t, r.ctx, r.m.a.DB, `update devices set agent_key_hash = $2 where id = $1`, r.id, auth.HashToken(key))
	srv := httptest.NewServer(http.HandlerFunc(r.m.agentSocket))
	ws, _, err := websocket.Dial(r.ctx, srv.URL, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + key}}})
	mustDo(r.t, err)
	mustDo(r.t, ws.Write(r.ctx, websocket.MessageText, []byte(`{"type":"hello","agent_version":"0.1.44","hostname":"`+r.host+`"}`)))
	_, _, err = ws.Read(r.ctx) // welcome: the connection is noted
	mustDo(r.t, err)
	r.conn = r.m.hub.get(r.id)
	r.t.Cleanup(func() { _ = ws.CloseNow(); srv.Close() })
	return func() {
		r.t.Helper()
		_ = ws.CloseNow()
		online := true
		for until := time.Now().Add(10 * time.Second); online && time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
			mustDo(r.t, r.m.a.DB.QueryRow(r.ctx, `select online from devices where id = $1`, r.id).Scan(&online))
		}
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

const (
	was  = "Protected when last online, LAST"
	none = "There is no current antivirus report"
	good = "Microsoft Defender is on"
)

// A device that is switched off keeps the answer of a report that still counted at its last contact, until its first report
// after it comes back is due. The times are the ones the server notes when a device connects and sends a heartbeat.
func TestAntivirusAnswerWhileOffline(t *testing.T) {
	r := newAvReportRig(t, "away", fmt.Sprintf(avConditionOnly, ""))
	hangUp := r.session()
	r.report(avGood)
	r.heartbeat()
	r.says("online", "pass", good, "current", 0)
	hangUp()
	r.says("just switched off", "pass", was, "current", 0)
	r.later(15 * time.Hour)
	r.says("the next morning", "pass", was, "kept", 15*time.Hour)

	// It comes back: the answer and its date stay until the first report is due, also when it goes away again before that.
	hangUp = r.session()
	r.heartbeat()
	r.says("back", "pass", was, "kept", 15*time.Hour)
	if r.alert() != "" || r.health() != "healthy" {
		t.Fatalf("back: alert %q, health %s", r.alert(), r.health())
	}
	r.later(30 * time.Minute)
	hangUp()
	r.says("switched off again without a report", "pass", was, "kept", 15*time.Hour+30*time.Minute)
	r.later(8 * time.Hour)
	hangUp = r.session()
	r.heartbeat()
	r.says("back again", "pass", was, "kept", 23*time.Hour+30*time.Minute)
	r.later(89 * time.Minute)
	r.says("connected for almost two hours in all", "pass", was, "kept", 24*time.Hour+59*time.Minute)
	r.later(2 * time.Minute)
	r.says("connected for two hours in all", "unknown", none, "waiting", 0)
	hangUp()
	r.later(time.Hour)
	r.says("switched off after that", "unknown", none, "waiting", 0)
	hangUp = r.session()
	r.heartbeat()
	r.says("one more connection without a report", "unknown", none, "waiting", 0)

	// The next report settles it.
	r.report(avGood)
	r.says("after a report", "pass", good, "current", 0)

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

// wake connects the device for d, with a heartbeat at the start, and ends the connection without a report.
func (r *avReportRig) wake(d time.Duration) {
	r.t.Helper()
	hangUp := r.session()
	r.heartbeat()
	r.later(d)
	hangUp()
}

// A laptop that wakes for a minute now and then during the night is still protected in the morning, as of the evening.
func TestAntivirusAnswerWhileComputerWakes(t *testing.T) {
	r := newAvReportRig(t, "wakes", fmt.Sprintf(avConditionOnly, ""))
	hangUp := r.session()
	r.report(avGood)
	r.heartbeat()
	hangUp()
	r.later(5 * time.Hour)
	away := 5 * time.Hour
	for i := range 6 {
		r.wake(time.Minute)
		away += time.Minute
		r.says(fmt.Sprintf("after wake-up %d", i+1), "pass", was, "kept", away)
		r.later(90 * time.Minute)
		away += 90 * time.Minute
	}
	r.says("in the morning", "pass", was, "kept", away)
	hangUp = r.session()
	r.heartbeat()
	r.says("switched on", "pass", was, "kept", away)
	if r.alert() != "" || r.health() != "healthy" {
		t.Fatalf("switched on: alert %q, health %s", r.alert(), r.health())
	}
	r.report(avGood)
	r.says("after its report", "pass", good, "current", 0)
	hangUp()

	// A report that arrives while it is awake for a moment is the new answer, with the date of that moment.
	r.later(5 * time.Hour)
	hangUp = r.session()
	r.report(strings.Replace(avGood, `"realtime_enabled":true`, `"realtime_enabled":false`, 1))
	r.later(time.Minute)
	hangUp()
	r.later(5 * time.Hour)
	r.wake(time.Minute)
	r.says("a report came during a wake-up", "fail", "When last online, LAST: Real-time protection is off", "kept", 5*time.Hour+2*time.Minute)

	// The wake-ups do not move the 30 days either.
	r.later(29 * 24 * time.Hour)
	r.wake(time.Minute)
	r.says("29 days later", "fail", "When last online, LAST: Real-time protection is off", "kept", 29*24*time.Hour+5*time.Hour+3*time.Minute)
	r.later(19 * time.Hour)
	r.wake(time.Minute)
	r.says("30 days later", "unknown", none, "waiting", 0)
}

// The two hours for the first report are connected time, added up: many connections without a report use them up.
func TestAntivirusAnswerEndsWithConnectedTime(t *testing.T) {
	r := newAvReportRig(t, "sessions", fmt.Sprintf(avConditionOnly, ""))
	evening := func() {
		t.Helper()
		hangUp := r.session()
		r.report(avGood)
		r.heartbeat()
		hangUp()
		r.later(15 * time.Hour)
	}
	evening()
	r.wake(50 * time.Minute)
	r.says("after the first 50 minutes", "pass", was, "kept", 15*time.Hour+50*time.Minute)
	r.later(time.Hour)
	r.wake(50 * time.Minute)
	r.says("after the second 50 minutes", "pass", was, "kept", 17*time.Hour+40*time.Minute)
	r.later(time.Hour)
	hangUp := r.session()
	r.heartbeat()
	r.says("the third session begins", "pass", was, "kept", 18*time.Hour+40*time.Minute)
	r.later(50 * time.Minute)
	r.heartbeat()
	r.says("in the third session", "unknown", none, "waiting", 0)
	hangUp()
	r.says("after the third session", "unknown", none, "waiting", 0)
	r.later(10 * time.Hour)
	r.wake(time.Minute)
	r.says("after a wake-up", "unknown", none, "waiting", 0)
	hangUp = r.session()
	r.says("back once more", "unknown", none, "waiting", 0)
	r.report(avGood)
	r.says("after a report", "pass", good, "current", 0)
	hangUp()

	// Connections that end before a heartbeat count too: a policy can set the heartbeat to once an hour.
	evening()
	for i := range 13 {
		hangUp := r.session()
		r.later(10 * time.Minute)
		hangUp()
		if i == 10 {
			r.says("connected for 110 minutes without a heartbeat", "pass", was, "kept", 16*time.Hour+50*time.Minute)
		}
	}
	r.says("connected for 130 minutes without a heartbeat", "unknown", none, "waiting", 0)

	// A restart of the server ends every connection without a word, and all devices connect again.
	evening()
	hangUp = r.session()
	for i := range 3 {
		r.later(50 * time.Minute)
		r.heartbeat()
		r.set(`online = false`)
		hangUp = r.session()
		state, detail, report, ago := "pass", was, "kept", 15*time.Hour+time.Duration(i+1)*50*time.Minute
		if i == 2 {
			state, detail, report = "unknown", none, "waiting"
		}
		r.says(fmt.Sprintf("restart %d", i+1), state, detail, report, ago)
	}
	hangUp()
}

// What was noted before does not carry over to where it does not belong.
func TestAntivirusAnswerStartsAnew(t *testing.T) {
	r := newAvReportRig(t, "anew", fmt.Sprintf(avConditionOnly, ""))

	// A new device has no answer to keep.
	r.set(`last_seen_at = null, online = false`)
	r.wake(time.Minute)
	r.later(5 * time.Hour)
	r.says("a new device", "unknown", none, "waiting", 0)
	r.wake(time.Minute)
	r.says("a new device, back", "unknown", none, "waiting", 0)

	// Back from an absence, it reports and then stops: the absence before that report no longer counts.
	hangUp := r.session()
	r.report(avGood)
	r.heartbeat()
	hangUp()
	r.later(15 * time.Hour)
	hangUp = r.session()
	r.heartbeat()
	r.later(10 * time.Minute)
	r.report(avGood)
	r.later(4*time.Hour + time.Minute)
	r.heartbeat()
	r.says("reported after it was back, and then no more", "unknown", none, "waiting", 0)
	hangUp()
	r.says("switched off after that", "unknown", none, "waiting", 0)
	hangUp = r.session()
	r.says("back after that", "unknown", none, "waiting", 0)

	// Another computer is accepted as this device: it does not get the answer of the one before it.
	r.report(avGood)
	r.heartbeat()
	hangUp()
	r.later(15 * time.Hour)
	r.wake(time.Minute)
	r.says("before the other computer", "pass", was, "kept", 15*time.Hour+time.Minute)
	r.set(`av = '{}', av_reported_at = null, av_report_due_at = now()`)
	r.says("accepted", "unknown", none, "waiting", 0)
	r.later(time.Minute)
	hangUp = r.session()
	r.heartbeat()
	r.says("the other computer is connected", "unknown", none, "waiting", 0)
	hangUp()
	r.says("the other computer is away", "unknown", none, "waiting", 0)

	// A last contact noted before the return does not add time.
	hangUp = r.session()
	r.report(avGood)
	r.heartbeat()
	hangUp()
	r.later(15 * time.Hour)
	r.wake(time.Minute)
	r.set(`last_seen_at = av_back_at - interval '30 minutes'`)
	r.says("away", "pass", was, "kept", 15*time.Hour+time.Minute)
	hangUp = r.session()
	r.later(121 * time.Minute)
	r.says("two hours after that", "unknown", none, "waiting", 0)
	hangUp()
}

// A report that became overdue while the device was connected does not count again when the connection ends, also when that
// is before the next heartbeat. The last contact is the last thing the server heard, not the last heartbeat.
func TestAntivirusAnswerOverdueBeforeConnectionEnds(t *testing.T) {
	r := newAvReportRig(t, "gap", fmt.Sprintf(avConditionOnly, ""))
	for _, c := range []struct {
		name          string
		before, after time.Duration // the last heartbeat before the report is due, and the end of the connection after it
	}{
		{"a heartbeat every minute", 30 * time.Second, 20 * time.Second},
		{"a heartbeat every hour", 40 * time.Minute, 15 * time.Minute},
	} {
		hangUp := r.session()
		r.report(avGood)
		r.later(4*time.Hour - c.before)
		r.heartbeat()
		r.says(c.name+": before the next report is due", "pass", good, "current", 0)
		r.later(c.before + c.after)
		r.says(c.name+": connected", "unknown", none, "waiting", 0)
		hangUp()
		r.says(c.name+": the connection ended", "unknown", none, "waiting", 0)
		var seen time.Time
		mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select last_seen_at from devices where id = $1`, r.id).Scan(&seen))
		if !near(time.Since(seen), 0) {
			t.Fatalf("%s: last seen %v ago, but the connection has only just ended", c.name, time.Since(seen))
		}
		r.later(29 * 24 * time.Hour)
		r.says(c.name+": 29 days later", "unknown", none, "waiting", 0)
		hangUp = r.session()
		r.says(c.name+": back", "unknown", none, "waiting", 0)
		r.heartbeat()
		r.says(c.name+": back, after a heartbeat", "unknown", none, "waiting", 0)
		r.report(avGood)
		r.says(c.name+": after a report", "pass", good, "current", 0)
		hangUp()
	}
}

// Connections that a new one replaces before they end count as well, although nothing notes when they ended.
func TestAntivirusAnswerWhileConnectionsAreReplaced(t *testing.T) {
	r := newAvReportRig(t, "replaced", fmt.Sprintf(avConditionOnly, ""))
	hangUp := r.session()
	r.report(avGood)
	r.heartbeat()
	hangUp()
	r.later(15 * time.Hour)
	const each = 50 * time.Second
	connected := time.Duration(0)
	for connected < 125*time.Minute {
		hangUp = r.session()
		r.later(each)
		connected += each
		if connected == 115*time.Minute {
			r.says("connected for 115 minutes", "pass", was, "kept", 15*time.Hour+connected)
		}
	}
	r.says("connected for 125 minutes", "unknown", none, "waiting", 0)
	hangUp()
	r.says("away", "unknown", none, "waiting", 0)
	hangUp = r.session()
	r.says("back", "unknown", none, "waiting", 0)
	hangUp()
}
