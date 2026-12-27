//go:build integration

package rmm

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestIntegrationReleaseDates: whatever a device sends as an update's release date, the update waits out the policy's
// deferral, from its release or, when that is not known, from the day the device first listed it.
func TestIntegrationReleaseDates(t *testing.T) {
	r := newAvReportRig(t, "release", `{"patching":{"enabled":true,"defer_days":14,"approvals":{"security_critical":"approve","critical":"approve"}}}`)
	const day = 24 * time.Hour
	now := time.Now().UTC().Truncate(time.Second)
	yesterday, long := now.Add(-day), now.Add(-20*day)
	thai := func(at time.Time) string { return at.AddDate(543, 0, 0).Format(time.RFC3339) }
	dots := func(at time.Time) string { return at.Format("2006-01-02T15.04.05Z") }
	report := func(id string, released any) {
		t.Helper()
		// An incomplete search leaves the updates of the earlier reports alone.
		b, _ := json.Marshal(map[string]any{"type": "inventory", "section": "patches", "data": map[string]any{"scanned_at": now,
			"scans": map[string]any{"os": map[string]any{"state": "incomplete"}}, "missing": []any{map[string]any{"update_id": id, "title": id, "kind": "os", "severity": "critical", "category": "security", "released_at": released}}}})
		mustDo(t, r.m.onInventory(r.ctx, r.conn, b))
	}
	// check compares the update's release date and until when it waits, both to a minute; nil is none.
	check := func(name, id string, released, until *time.Time) {
		t.Helper()
		var status string
		var gotReleased, gotUntil *time.Time
		mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select status, released_at, auto_approve_at from device_patches where device_id = $1 and update_id = $2`, r.id, id).
			Scan(&status, &gotReleased, &gotUntil))
		near := func(a, b *time.Time) bool {
			return a == nil && b == nil || a != nil && b != nil && a.Sub(*b).Abs() < time.Minute
		}
		if want := map[bool]string{true: "approved", false: "pending"}[until == nil]; status != want || !near(gotReleased, released) || !near(gotUntil, until) {
			t.Errorf("%s: %s, released %v, waits until %v; want %s, %v, %v", name, status, gotReleased, gotUntil, want, released, until)
		}
	}
	at := func(t time.Time) *time.Time { return &t }

	for name, format := range map[string]func(time.Time) string{"plain": func(at time.Time) string { return at.Format(time.RFC3339) }, "Finnish": dots, "Thai": thai} {
		report(name+"-new", format(yesterday))
		check(name+", released yesterday", name+"-new", &yesterday, at(yesterday.Add(14*day)))
		report(name+"-old", format(long))
		check(name+", released 20 days ago", name+"-old", &long, nil)
	}
	for name, sent := range map[string]any{"none": nil, "empty": "", "Arabic": "1448-06-28T10:20:30Z", "Persian": "1405-09-17T10:20:30Z", "text": "yesterday",
		"ahead": now.Add(3 * day).Format(time.RFC3339), "far-ahead": "9999-12-31T23:59:59Z"} {
		report(name, sent)
		check(name, name, nil, at(now.Add(14*day)))
		// The wait counts from the first report, not from the latest.
		mustExec(t, r.ctx, r.m.a.DB, `update device_patches set detected_at = now() - interval '5 days' where device_id = $1 and update_id = $2`, r.id, name)
		report(name, sent)
		check(name+", five days later", name, nil, at(now.Add(9*day)))
		mustExec(t, r.ctx, r.m.a.DB, `update device_patches set detected_at = now() - interval '15 days' where device_id = $1 and update_id = $2`, r.id, name)
		// The end of the wait and a changed rule decide from the stored row.
		found, err := loadStoredPatches(r.ctx, r.m.a.DB, `p.device_id = $1 and p.update_id = $2`, `p.id`, r.id, name)
		mustDo(t, err)
		if status, _, until, err := r.m.newPatchDecider().decide(r.ctx, &found[0], time.Now()); status != "approved" || until != nil || err != nil {
			t.Errorf("%s, after its wait: %s until %v, %v", name, status, until, err)
		}
		report(name, sent)
		check(name+", after its wait", name, nil, nil)
	}

	// The stored date counts while a report has none, and a date that an earlier server stored as it came is replaced.
	report("plain-new", nil)
	check("a report without the date", "plain-new", &yesterday, at(yesterday.Add(14*day)))
	for name, stored := range map[string]string{"Thai": thai(yesterday), "Arabic": "1448-06-28T10:20:30Z"} {
		mustExec(t, r.ctx, r.m.a.DB, `update device_patches set released_at = $2::text::timestamptz, status = 'pending', auto_approve_at = $2::text::timestamptz + interval '14 days',
			detected_at = now() - interval '2 days' where device_id = $1 and update_id = 'Thai-new'`, r.id, stored)
		found, err := loadStoredPatches(r.ctx, r.m.a.DB, `p.device_id = $1 and p.update_id = 'Thai-new'`, `p.id`, r.id)
		mustDo(t, err)
		if status, _, until, err := r.m.newPatchDecider().decide(r.ctx, &found[0], now); err != nil || status != "pending" || until == nil ||
			until.Sub(now.Add(12*day)).Abs() > time.Minute {
			t.Errorf("%s date stored earlier: %s until %v, %v", name, status, until, err)
		}
		report("Thai-new", thai(yesterday))
		check(name+" date stored earlier, reported again", "Thai-new", &yesterday, at(yesterday.Add(14*day)))
	}
}

// TestIntegrationManyExclusions: a device with thousands of Defender exclusions still says that its protection is off.
func TestIntegrationManyExclusions(t *testing.T) {
	r := newAvReportRig(t, "exclusions", `{}`)
	paths := make([]string, 4200)
	for i := range paths {
		paths[i] = `D:\Data\` + strings.Repeat("x", 56)
	}
	list, _ := json.Marshal(paths)
	read := func() (version, preferences, asr string) {
		t.Helper()
		mustDo(t, r.m.a.DB.QueryRow(r.ctx, `select av->'status'->>'product_version', (av->'preferences')::text, coalesce(av->>'asr_exclusions', '') from devices where id = $1`,
			r.id).Scan(&version, &preferences, &asr))
		return
	}
	report := func(version string, exclusions, asr string) {
		r.report(`{"status":{"realtime_enabled":false,"product_version":"` + version + `"},"preferences":{"cloud_protection":"high","exclusions":{"paths":` + exclusions +
			`}},"asr_exclusions":[{"id":"a","paths":` + asr + `}]}`)
	}
	report("1", `["C:\\x"]`, `["C:\\y"]`)
	if v, p, asr := read(); v != "1" || !strings.Contains(p, "exclusions") || asr == "" {
		t.Errorf("a short list: %s, %s, %s", v, p, asr)
	}
	report("2", string(list), `["C:\\y"]`)
	if v, p, asr := read(); v != "2" || p != `{"cloud_protection": "high"}` || asr == "" {
		t.Errorf("a long list: %s, %.200s, %s", v, p, asr)
	}
	report("3", `["C:\\x"]`, string(list))
	if v, p, asr := read(); v != "3" || p != `{"cloud_protection": "high"}` || asr != "" {
		t.Errorf("a long list for one rule: %s, %.200s, %.200s", v, p, asr)
	}
}
