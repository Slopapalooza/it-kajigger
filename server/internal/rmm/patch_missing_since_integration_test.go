//go:build integration

// How long a device has lacked an update, against a real database (a throwaway copy; TestMain is in
// fields_integration_test.go, patchTestDevice in patch_severity_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run MissingSince -v
package rmm

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kajigger/internal/compliance"
)

// TestMissingSinceAcrossReplacedUpdates: Windows Update lists only the newest monthly update, under a new id. A device
// that installs none of them has lacked updates since the first, and compliance says so. One that installs each in time,
// or that has an update blocked, does not get an older date.
func TestMissingSinceAcrossReplacedUpdates(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	deviceID := patchTestDevice(t, ctx, m, stamp)
	mustExec(t, ctx, a.DB, `update devices set online = true, last_seen_at = now() where id = $1`, deviceID)

	type update struct{ id, title, severity, category string }
	monthly := func(id, month string) update {
		return update{id, month + " Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB50" + id[len(id)-1:] + "0001) (26100.700" + id[len(id)-1:] + ")", "unspecified", "security"}
	}
	net := func(id, month string) update {
		return update{id, month + " Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11 (KB505000" + id[len(id)-1:] + ")", "important", "security"}
	}
	report := func(state string, installed []update, missing ...update) {
		t.Helper()
		list, done := []map[string]any{}, []map[string]any{}
		for _, u := range missing {
			list = append(list, map[string]any{"update_id": u.id, "kind": "os", "title": u.title, "severity": u.severity, "category": u.category})
		}
		for _, u := range installed {
			done = append(done, map[string]any{"update_id": u.id, "kind": "os", "title": u.title, "installed_at": time.Now().UTC().Format(time.RFC3339)})
		}
		b, _ := json.Marshal(map[string]any{"scanned_at": time.Now().UTC().Format(time.RFC3339), "missing": list, "recently_installed": done,
			"scans": map[string]any{"os": map[string]any{"state": state}, "software": map[string]any{"state": "absent"}}})
		mustDo(t, m.ingestPatches(ctx, deviceID, b))
	}
	// Time passes for what the server stored; an hour more, since the database's clock can be ahead.
	later := func(days int) {
		t.Helper()
		mustExec(t, ctx, a.DB, `update device_patches set detected_at = detected_at - make_interval(days => $2, hours => 1),
			missing_since = missing_since - make_interval(days => $2, hours => 1) where device_id = $1`, deviceID, days)
	}
	expect := func(when, state, detail string) {
		t.Helper()
		list, err := compliance.Load(ctx, a, compliance.Defaults(), "d.id = $1", []any{deviceID})
		mustDo(t, err)
		if len(list) != 1 {
			t.Fatalf("%d devices", len(list))
		}
		if r := list[0].Results["updates"]; r.State != state || !strings.Contains(r.Detail, detail) {
			t.Errorf("%s: %s (%s), want %s (%s)", when, r.State, r.Detail, state, detail)
		}
	}
	// An optional preview of the next month's update, as Windows Update lists it: without a rating.
	preview := func(id, month string) update {
		return update{id, month + " Cumulative Update Preview for Windows 11 Version 24H2 for x64-based Systems (KB507000" + id[len(id)-1:] + ") (26100.710" + id[len(id)-1:] + ")", "unspecified", "updates"}
	}
	status := func(status string) {
		t.Helper()
		mustExec(t, ctx, a.DB, `update device_patches set status = $2 where device_id = $1 and status <> 'installed'`, deviceID, status)
	}
	oct, nov, dec := monthly("month-1", "2026-10"), monthly("month-2", "2026-11"), monthly("month-3", "2026-12")
	for _, c := range []struct {
		name string
		run  func()
	}{
		{"none is ever installed", func() {
			report("complete", nil, oct)
			later(10)
			expect("after 10 days", compliance.Pass, "No critical or important update")
			report("complete", nil, nov)
			later(10)
			expect("after 20 days", compliance.Fail, "1 critical or important update has been missing for 20 days")
			mustExec(t, ctx, a.DB, `update device_patches set status = 'failed' where device_id = $1`, deviceID)
			report("complete", nil, dec)
			expect("the third month", compliance.Fail, "missing for 20 days")
			report("complete", []update{dec})
			expect("installed at last", compliance.Pass, "")
		}},
		{"each is installed in time", func() {
			report("complete", nil, oct)
			later(10)
			report("complete", []update{oct}, nov)
			later(10)
			expect("after 20 days", compliance.Pass, "")
		}},
		{"only the update that was replaced passes its date on", func() {
			report("complete", nil, oct, net("net-1", "2026-10"))
			later(10)
			report("complete", []update{net("net-1", "2026-10")}, nov, net("net-2", "2026-11"))
			later(10)
			expect("after 20 days", compliance.Fail, "1 critical or important update has been missing for 20 days")
		}},
		{"the new one has another name", func() {
			report("complete", nil, oct)
			later(10)
			report("complete", nil, update{"renamed", "2026-11 Security Update (KB5060000) (26100.7100)", "unspecified", "security"},
				update{"driver", "A driver", "unspecified", "drivers"})
			later(10)
			expect("after 20 days", compliance.Fail, "1 critical or important update has been missing for 20 days")
		}},
		{"the new one was listed before the old one went", func() {
			report("complete", nil, oct)
			later(10)
			report("complete", nil, oct, nov)
			later(3)
			report("complete", nil, nov)
			later(3)
			expect("after 16 days", compliance.Fail, "1 critical or important update has been missing for 16 days")
		}},
		{"a preview is listed between the monthly updates", func() {
			report("complete", nil, oct)
			later(10)
			report("complete", nil, preview("preview-1", "2026-10"))
			expect("nothing that counts is listed", compliance.Pass, "")
			later(10)
			status("rejected") // as a policy that blocks optional updates does
			report("complete", nil, nov)
			expect("after 20 days", compliance.Fail, "1 critical or important update has been missing for 20 days")
			later(10)
			report("complete", nil, preview("preview-2", "2026-11"))
			later(10)
			report("complete", nil, dec)
			expect("after 40 days", compliance.Fail, "missing for 40 days")
		}},
		{"a preview that was installed", func() {
			report("complete", nil, oct)
			later(10)
			report("complete", nil, preview("preview-3", "2026-10"))
			later(5)
			report("complete", []update{preview("preview-3", "2026-10")}, nov)
			later(10)
			expect("after 25 days", compliance.Pass, "")
		}},
		{"a preview that replaced nothing", func() {
			report("complete", nil, preview("preview-4", "2026-10"))
			later(20)
			report("complete", nil, nov)
			later(10)
			expect("after 30 days", compliance.Pass, "")
		}},
		{"a search that is not complete", func() {
			report("complete", nil, oct)
			later(10)
			report("incomplete", nil, net("net-3", "2026-11"))
			later(3)
			expect("after 13 days", compliance.Pass, "")
			later(2)
			expect("after 15 days", compliance.Fail, "1 critical or important update has been missing for 15 days")
		}},
		{"a blocked update", func() {
			report("complete", nil, oct)
			mustExec(t, ctx, a.DB, `update device_patches set status = 'rejected' where device_id = $1`, deviceID)
			later(20)
			expect("blocked", compliance.Pass, "(1 blocked update does not count)")
			report("complete", nil, nov)
			later(10)
			expect("its successor counts from its own day", compliance.Pass, "more than 14 days")
			later(5)
			expect("and fails 15 days after it", compliance.Fail, "missing for 15 days")
		}},
	} {
		mustExec(t, ctx, a.DB, `delete from device_patches where device_id = $1`, deviceID)
		t.Logf("--- %s", c.name)
		c.run()
	}
}
