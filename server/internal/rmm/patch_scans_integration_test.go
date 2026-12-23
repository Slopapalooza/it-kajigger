//go:build integration

// Patch reports from devices that could not ask every source, against a real database (a throwaway copy; TestMain is
// in fields_integration_test.go, patchTestDevice in patch_severity_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run PatchScan -v
package rmm

import (
	"context"
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestPatchScansThatDidNotFinish: only a search that asked every source may close the updates it does not list. When
// a package source or Windows Update did not answer, approvals, rejections, and failed tries stay, the device keeps
// the time of its last full search, and its summary says what went wrong. The software inventory closes an update that
// is installed anyway, and the update of a package that is gone. Agents that do not say how far they looked are
// treated the same for third-party updates, and as before for Windows updates.
func TestPatchScansThatDidNotFinish(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	deviceID := patchTestDevice(t, ctx, m, stamp)
	inventory := func(packages map[string]string) {
		t.Helper()
		mustExec(t, ctx, a.DB, `delete from device_software where device_id = $1`, deviceID)
		for id, version := range packages {
			mustExec(t, ctx, a.DB, `insert into device_software(device_id, name, version, source, package_id) values($1, $2, $3, 'choco', $2)`, deviceID, id, version)
		}
	}
	os := func(ids ...string) (out []map[string]any) {
		for _, id := range ids {
			out = append(out, map[string]any{"update_id": id, "kind": "os", "title": id, "severity": "unspecified", "category": "drivers"})
		}
		return out
	}
	packages := func(ids ...string) (out []map[string]any) {
		for _, id := range ids {
			out = append(out, map[string]any{"update_id": id, "kind": "software", "title": id, "severity": "unspecified", "category": "software",
				"current_version": "1.0", "new_version": "2.0"})
		}
		return out
	}
	complete := map[string]any{"state": "complete", "error": nil}
	noAnswer := func(reason string) map[string]any { return map[string]any{"state": "incomplete", "error": reason} }
	report := func(at string, scans map[string]any, missing ...[]map[string]any) {
		t.Helper()
		all := []map[string]any{}
		for _, l := range missing {
			all = append(all, l...)
		}
		doc := map[string]any{"scanned_at": at, "missing": all, "recently_installed": []any{}}
		if scans != nil {
			doc["scans"] = scans
		}
		b, _ := json.Marshal(doc)
		mustDo(t, m.ingestPatches(ctx, deviceID, b))
	}
	expect := func(when string, want map[string]string) {
		t.Helper()
		got := map[string]string{}
		rows, err := a.DB.Query(ctx, `select update_id, status || ' ' || failed_tries from device_patches where device_id = $1`, deviceID)
		mustDo(t, err)
		for rows.Next() {
			var id, state string
			mustDo(t, rows.Scan(&id, &state))
			got[id] = state
		}
		mustDo(t, rows.Err())
		if !maps.Equal(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", when, got, want)
		}
	}
	type summary struct {
		LastScanAt     string                `json:"last_scan_at"`
		SoftwareScanAt string                `json:"software_scan_at"`
		Scans          map[string]*patchScan `json:"scans"`
	}
	summaryNow := func() (s summary) {
		t.Helper()
		var raw []byte
		mustDo(t, a.DB.QueryRow(ctx, `select patch_summary from devices where id = $1`, deviceID).Scan(&raw))
		mustDo(t, json.Unmarshal(raw, &s))
		return s
	}
	sameTime := func(what, got, want string) {
		t.Helper()
		g, err1 := time.Parse(time.RFC3339, got)
		w, err2 := time.Parse(time.RFC3339, want)
		if err1 != nil || err2 != nil || !g.Equal(w) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	now := time.Now()
	day := func(n int) string {
		return now.Add(time.Duration(n) * 24 * time.Hour).UTC().Format(time.RFC3339)
	}

	// A device with updates in every state.
	old := map[string]string{"chocolatey": "2.6.0", "git": "1.0", "zoom": "1.0", "7zip": "1.0", "vlc": "1.0"}
	inventory(old)
	report(day(-3), map[string]any{"os": complete, "software": complete}, os("os-a", "os-b"), packages("git", "zoom", "7zip", "vlc"))
	mustExec(t, ctx, a.DB, `update device_patches set status = 'approved' where device_id = $1 and update_id in ('git', 'os-a')`, deviceID)
	mustExec(t, ctx, a.DB, `update device_patches set status = 'rejected' where device_id = $1 and update_id in ('zoom', 'os-b')`, deviceID)
	mustExec(t, ctx, a.DB, `update device_patches set status = 'failed', failed_tries = 2 where device_id = $1 and update_id = '7zip'`, deviceID)
	start := map[string]string{"git": "approved 0", "zoom": "rejected 0", "7zip": "failed 2", "vlc": "pending 0", "os-a": "approved 0", "os-b": "rejected 0"}
	expect("at the start", start)

	// The package source does not answer: no third-party update changes. A Windows update that is no longer listed
	// was installed, as always.
	report(day(-2), map[string]any{"os": complete, "software": noAnswer("Chocolatey could not reach the package source\u0000 packages.example.com")}, os("os-b"))
	want := maps.Clone(start)
	want["os-a"] = "installed 0"
	expect("without an answer from the package source", want)
	s := summaryNow()
	sameTime("last_scan_at", s.LastScanAt, day(-2))
	sameTime("software_scan_at", s.SoftwareScanAt, day(-3))
	if sw := s.Scans["software"]; sw == nil || sw.State != "incomplete" || sw.Error != "Chocolatey could not reach the package source  packages.example.com" {
		t.Errorf("the software search in the summary: %+v", sw)
	}
	if o := s.Scans["os"]; o == nil || o.State != "complete" || o.Error != "" {
		t.Errorf("the Windows search in the summary: %+v", o)
	}

	// Windows Update does not answer: what it knew before is listed and stored, and nothing is closed. The time of
	// the last full search stays, so the list shows its age.
	report(day(-1), map[string]any{"os": noAnswer("Windows Update could not be reached"), "software": noAnswer("x")}, os("os-c"))
	want["os-c"] = "pending 0"
	expect("without an answer from Windows Update", want)
	sameTime("last_scan_at", summaryNow().LastScanAt, day(-2))

	// A state a later agent may send: not a full search either.
	report(day(0), map[string]any{"os": complete, "software": map[string]any{"state": "something new"}}, os("os-b", "os-c"))
	expect("a software search in a new state", want)
	if got := summaryNow().Scans["software"].State; got != "incomplete" {
		t.Errorf("an unknown state is stored as %q", got)
	}
	report(day(0), map[string]any{"os": complete}, os("os-b", "os-c"))
	expect("without a word about software", want)

	// An agent that does not say how far it looked sends the same empty list when nothing answered.
	report(day(0), nil, os("os-b", "os-c"))
	expect("an older agent without third-party updates", want)
	if s := summaryNow(); s.Scans != nil {
		t.Errorf("an older agent's report keeps the search states: %+v", s.Scans)
	}
	// So it does when only some packages were looked up.
	report(day(0), nil, os("os-b", "os-c"), packages("git"))
	expect("an older agent with some third-party updates", want)

	// What the device itself shows as installed is installed, whoever answered. A removed package has no update left,
	// or the next install window would put it back.
	inventory(map[string]string{"chocolatey": "2.6.0", "git": "2.0", "zoom": "1.0", "7zip": "2.0.1"})
	report(day(0), map[string]any{"os": complete, "software": noAnswer("x")}, os("os-b", "os-c"))
	want["git"], want["7zip"] = "installed 0", "installed 0"
	delete(want, "vlc")
	expect("after the packages changed", want)

	// An inventory without any package is one that could not read Chocolatey's list.
	inventory(nil)
	report(day(0), nil, os("os-b", "os-c"))
	expect("without an inventory", want)

	// A full search that lists nothing closes everything.
	report(day(0), map[string]any{"os": complete, "software": complete})
	delete(want, "zoom")
	delete(want, "os-b")
	delete(want, "os-c")
	expect("after a full search", want)
	sameTime("software_scan_at", summaryNow().SoftwareScanAt, day(0))
}

// TestPatchScanWithPackagesNoSourceHas: a search that went well for some packages says nothing about those no source
// has. Theirs stay with their decisions until the software inventory shows that they are done; the others follow the
// search.
func TestPatchScanWithPackagesNoSourceHas(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	deviceID := patchTestDevice(t, ctx, m, stamp)
	for id, version := range map[string]string{"chocolatey": "2.6.0", "git": "1.0", "zoom": "1.0", "7zip": "1.0", "vlc": "1.0", "ourapp": "1.0"} {
		mustExec(t, ctx, m.a.DB, `insert into device_software(device_id, name, version, source, package_id) values($1, $2, $3, 'choco', $2)`, deviceID, id, version)
	}
	report := func(notFound []string, packages ...string) {
		t.Helper()
		missing := []map[string]any{}
		for _, id := range packages {
			missing = append(missing, map[string]any{"update_id": id, "kind": "software", "title": id, "severity": "unspecified", "category": "software", "current_version": "1.0", "new_version": "2.0"})
		}
		b, _ := json.Marshal(map[string]any{"missing": missing, "recently_installed": []any{}, "scans": map[string]any{
			"os": map[string]any{"state": "complete"}, "software": map[string]any{"state": "complete", "error": nil, "not_found": notFound}}})
		mustDo(t, m.ingestPatches(ctx, deviceID, b))
	}
	expect := func(when string, want map[string]string) {
		t.Helper()
		if got := patchStates(t, ctx, m, deviceID); !maps.Equal(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", when, got, want)
		}
	}
	report(nil, "Git", "zoom", "7zip", "vlc")
	for id, status := range map[string]string{"Git": "approved", "zoom": "rejected", "7zip": "failed"} {
		mustExec(t, ctx, m.a.DB, `update device_patches set status = $3 where device_id = $1 and update_id = $2`, deviceID, id, status)
	}
	// Only the source of ourapp answered as a package source. vlc is neither listed nor among the packages without an
	// answer, so it is up to date.
	report([]string{"git", "zoom", "7zip"}, "ourapp")
	expect("after a search that found one package", map[string]string{"Git": "approved", "zoom": "rejected", "7zip": "failed", "ourapp": "pending"})
	// What the device shows as installed is done all the same.
	mustExec(t, ctx, m.a.DB, `update device_software set version = '2.0' where device_id = $1 and package_id = '7zip'`, deviceID)
	report([]string{"git", "zoom", "7zip"}, "ourapp")
	expect("after 7zip was updated", map[string]string{"Git": "approved", "zoom": "rejected", "7zip": "installed", "ourapp": "pending"})
	// The names serve the report only.
	var stored string
	mustDo(t, m.a.DB.QueryRow(ctx, `select patch_summary->'scans'->>'software' from devices where id = $1`, deviceID).Scan(&stored))
	if stored != `{"state": "complete"}` {
		t.Errorf("the stored search: %s", stored)
	}
	// Every package was found again: the search decides alone.
	report([]string{}, "ourapp")
	expect("after a search that found every package", map[string]string{"Git": "installed", "7zip": "installed", "ourapp": "pending"})
}

// TestPatchScanWithoutChocolatey: a device that says it has no Chocolatey has no third-party update to install, so
// none is left to fail in the install windows. Rejections stay, Windows updates are not touched, and a Chocolatey that
// is there but not used changes nothing.
func TestPatchScanWithoutChocolatey(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	deviceID := patchTestDevice(t, ctx, m, stamp)
	report := func(software map[string]any, packages ...string) {
		t.Helper()
		missing := []map[string]any{{"update_id": "os-a", "kind": "os", "title": "os-a", "severity": "unspecified", "category": "drivers"}}
		for _, id := range packages {
			missing = append(missing, map[string]any{"update_id": id, "kind": "software", "title": id, "severity": "unspecified", "category": "software", "current_version": "1.0", "new_version": "2.0"})
		}
		b, _ := json.Marshal(map[string]any{"missing": missing, "recently_installed": []any{},
			"scans": map[string]any{"os": map[string]any{"state": "complete"}, "software": software}})
		mustDo(t, m.ingestPatches(ctx, deviceID, b))
	}
	report(map[string]any{"state": "complete"}, "git", "zoom", "7zip", "vlc", "putty")
	mustExec(t, ctx, m.a.DB, `update device_patches set status = 'approved' where device_id = $1 and update_id in ('git', 'os-a')`, deviceID)
	mustExec(t, ctx, m.a.DB, `update device_patches set status = 'rejected' where device_id = $1 and update_id = 'zoom'`, deviceID)
	mustExec(t, ctx, m.a.DB, `update device_patches set status = 'failed', failed_tries = 4, last_failed_at = now() where device_id = $1 and update_id = '7zip'`, deviceID)
	mustExec(t, ctx, m.a.DB, `update device_patches set status = 'installed', installed_at = now() where device_id = $1 and update_id = 'putty'`, deviceID)
	before := map[string]string{"os-a": "approved", "git": "approved", "zoom": "rejected", "7zip": "failed", "vlc": "pending", "putty": "installed"}

	// Chocolatey is there and not used (someone who is not an administrator can change its folder): an administrator
	// repairs that, and the updates go on.
	report(map[string]any{"state": "incomplete", "error": "Chocolatey is not used"})
	if got := patchStates(t, ctx, m, deviceID); !maps.Equal(got, before) {
		t.Errorf("with a Chocolatey that is not used:\n got %v\nwant %v", got, before)
	}

	report(map[string]any{"state": "absent", "error": "Chocolatey is not installed on this device"})
	want := map[string]string{"os-a": "approved", "zoom": "rejected", "putty": "installed"}
	if got := patchStates(t, ctx, m, deviceID); !maps.Equal(got, want) {
		t.Errorf("without Chocolatey:\n got %v\nwant %v", got, want)
	}
	var failed, state string
	mustDo(t, m.a.DB.QueryRow(ctx, `select coalesce(patch_summary->>'failed', '0'), patch_summary->'scans'->'software'->>'state' from devices where id = $1`, deviceID).Scan(&failed, &state))
	if failed != "0" || state != "absent" {
		t.Errorf("the summary: %s failed, software search %q", failed, state)
	}
}

// patchStates is the status of each update the device has, by update id.
func patchStates(t *testing.T, ctx context.Context, m *module, deviceID int64) map[string]string {
	t.Helper()
	out := map[string]string{}
	rows, err := m.a.DB.Query(ctx, `select update_id, status from device_patches where device_id = $1`, deviceID)
	mustDo(t, err)
	var id, status string
	_, err = pgx.ForEachRow(rows, []any{&id, &status}, func() error {
		out[id] = status
		return nil
	})
	mustDo(t, err)
	return out
}
