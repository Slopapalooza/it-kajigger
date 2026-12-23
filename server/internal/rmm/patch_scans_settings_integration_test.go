//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"testing"
	"time"

	"kajigger/internal/vault"
)

// How patch reports and third-party installs behave together while the server cannot read a Chocolatey setting: from
// agents that say how far they looked, from agents up to 0.1.43, and after the setting was entered again.

// chocoSettingTest is a device with third-party updates in every state, and a package source with a password.
type chocoSettingTest struct {
	*jobTest
	enc   []byte // a password that does not open
	start time.Time
}

func newChocoSettingTest(t *testing.T) *chocoSettingTest {
	c := &chocoSettingTest{jobTest: newJobTest(t), start: time.Now()}
	a := c.m.a
	clear := func() {
		_, _ = a.DB.Exec(context.Background(), `delete from settings where key = $1 or key like 'choco_business.%'`, chocoBizKey)
	}
	clear()
	t.Cleanup(clear)
	other, err := vault.New([]byte("another key another key another!"))
	mustDo(t, err)
	c.enc, err = other.Seal("x")
	mustDo(t, err)
	off := false
	mustDo(t, a.SetSetting(c.ctx, chocoBizKey, chocoBusiness{Sources: []chocoSource{{Name: "corp", URL: "https://choco.example.test/v2", HasPassword: true}}, Community: &off}))
	c.enterPassword()
	c.inventory(map[string]string{"chocolatey": "2.6.0", "git": "1.0", "zoom": "1.0", "7zip": "1.0", "vlc": "1.0"})
	c.report(c.day(-3), "complete", "", "git", "zoom", "7zip", "vlc")
	for id, status := range map[string]string{"git": "approved", "zoom": "rejected"} {
		mustExec(t, c.ctx, a.DB, `update device_patches set status = $3 where device_id = $1 and update_id = $2`, c.deviceID, id, status)
	}
	mustExec(t, c.ctx, a.DB, `update device_patches set status = 'failed', failed_tries = 2, error = 'Exit code 1603' where device_id = $1 and update_id = '7zip'`, c.deviceID)
	return c
}

func (c *chocoSettingTest) enterPassword() {
	c.t.Helper()
	mustDo(c.t, c.m.a.SetSecret(c.ctx, chocoBizPasswordKey("corp"), "pw"))
}

func (c *chocoSettingTest) losePassword() {
	c.t.Helper()
	mustExec(c.t, c.ctx, c.m.a.DB, `update settings set value_enc = $2 where key = $1`, chocoBizPasswordKey("corp"), c.enc)
	if c.m.chocoProblem(c.ctx) == "" {
		c.t.Fatal("the password can still be read")
	}
}

func (c *chocoSettingTest) day(n int) string {
	return c.start.Add(time.Duration(n) * 24 * time.Hour).UTC().Format(time.RFC3339)
}

func (c *chocoSettingTest) inventory(packages map[string]string) {
	c.t.Helper()
	mustExec(c.t, c.ctx, c.m.a.DB, `delete from device_software where device_id = $1`, c.deviceID)
	for id, version := range packages {
		mustExec(c.t, c.ctx, c.m.a.DB, `insert into device_software(device_id, name, version, source, package_id) values($1, $2, $3, 'choco', $2)`, c.deviceID, id, version)
	}
}

// report takes in a report with a complete search for Windows updates and the third-party updates in packages, to
// version 2.0. software is how that search went; "" is an agent up to 0.1.43, which does not say.
func (c *chocoSettingTest) report(at, software, reason string, packages ...string) {
	c.t.Helper()
	missing := []map[string]any{}
	for _, id := range packages {
		missing = append(missing, map[string]any{"update_id": id, "kind": "software", "title": id, "current_version": "1.0", "new_version": "2.0"})
	}
	doc := map[string]any{"scanned_at": at, "missing": missing, "recently_installed": []any{}}
	if software != "" {
		doc["scans"] = map[string]any{"os": map[string]any{"state": "complete", "error": nil},
			"software": map[string]any{"state": software, "error": nz(reason), "not_found": []string{}}}
	}
	b, err := json.Marshal(doc)
	mustDo(c.t, err)
	mustDo(c.t, c.m.ingestPatches(c.ctx, c.deviceID, b))
}

// expect compares the third-party updates: status, failed tries, and the version offered.
func (c *chocoSettingTest) expect(when string, want map[string]string) {
	c.t.Helper()
	got := map[string]string{}
	rows, err := c.m.a.DB.Query(c.ctx, `select update_id, concat_ws(' ', status, failed_tries, new_version) from device_patches where device_id = $1 and kind = 'software'`, c.deviceID)
	mustDo(c.t, err)
	defer rows.Close()
	for rows.Next() {
		var id, state string
		mustDo(c.t, rows.Scan(&id, &state))
		got[id] = state
	}
	mustDo(c.t, rows.Err())
	if !maps.Equal(got, want) {
		c.t.Errorf("%s:\n got %v\nwant %v", when, got, want)
	}
}

// search compares what the device's page is told about its searches: the day of the last complete one of each kind, and
// the state and reason of the latest one for third-party updates.
func (c *chocoSettingTest) search(when, osAt, softwareAt, state, reason string) {
	c.t.Helper()
	var sameOS, sameSoftware bool
	var gotState, gotReason string
	mustDo(c.t, c.m.a.DB.QueryRow(c.ctx, `select (patch_summary->>'last_scan_at')::timestamptz = $2::text::timestamptz, (patch_summary->>'software_scan_at')::timestamptz = $3::text::timestamptz,
		coalesce(patch_summary->'scans'->'software'->>'state', ''), coalesce(patch_summary->'scans'->'software'->>'error', '') from devices where id = $1`,
		c.deviceID, osAt, softwareAt).Scan(&sameOS, &sameSoftware, &gotState, &gotReason))
	if !sameOS || !sameSoftware || gotState != state || gotReason != reason {
		c.t.Errorf("%s: last Windows search as expected: %v, last third-party search as expected: %v, state %q, reason %q", when, sameOS, sameSoftware, gotState, gotReason)
	}
}

const (
	leftOut = "The scan looked for Windows updates only, because the server could not send the Chocolatey settings"
	notUsed = "The server could not read its Chocolatey settings, so the answer about third-party updates was not used"
)

func TestPatchScansWhileAChocolateySettingCannotBeRead(t *testing.T) {
	c := newChocoSettingTest(t)
	start := map[string]string{"git": "approved 0 2.0", "zoom": "rejected 0 2.0", "7zip": "failed 2 2.0", "vlc": "pending 0 2.0"}
	c.expect("at the start", start)
	first := c.day(-3)
	c.search("at the start", first, first, "complete", "")
	c.losePassword()

	// The scan the server asks for leaves Chocolatey alone, and says so.
	c.report(c.day(-2), "incomplete", leftOut)
	c.expect("after a scan for Windows updates only", start)
	c.search("after a scan for Windows updates only", c.day(-2), first, "incomplete", leftOut)

	// The hourly inventory of the same agent asks the sources the device has. They may all answer, and still are not the
	// ones it should ask: nothing it lists or leaves out counts.
	for _, packages := range [][]string{nil, {"git", "putty"}} {
		c.report(c.day(-1), "complete", "", packages...)
		c.expect("after a complete search in the device's own sources", start)
		c.search("after a complete search in the device's own sources", c.day(-1), first, "incomplete", notUsed)
	}
	// A reason of the device's own is kept.
	c.report(c.day(-1), "incomplete", "Chocolatey is not used", "putty")
	c.expect("after an incomplete search", start)
	c.search("after an incomplete search", c.day(-1), first, "incomplete", "Chocolatey is not used")
	// An older agent does not say how far it looked.
	for _, packages := range [][]string{nil, {"git", "putty"}} {
		c.report(c.day(-1), "", "", packages...)
		c.expect("after a report of an older agent", start)
		c.search("after a report of an older agent", c.day(-1), first, "", "")
	}
	// What the device itself shows as installed is installed, whatever the server can read.
	c.inventory(map[string]string{"chocolatey": "2.6.0", "git": "1.0", "zoom": "1.0", "7zip": "2.0", "vlc": "1.0"})
	c.report(c.day(-1), "complete", "")
	want := maps.Clone(start)
	want["7zip"] = "installed 0 2.0"
	c.expect("after 7zip was updated on the device", want)

	// Entered again. A scan that had left them out, and an older agent's empty list, still close nothing.
	c.enterPassword()
	c.report(c.day(0), "incomplete", leftOut)
	c.expect("entered again, after a late scan for Windows updates only", want)
	c.report(c.day(0), "", "")
	c.expect("entered again, after an older agent's empty list", want)
	// An older agent's list counts again, and so does a complete search of a later one: decisions stay, and what it does
	// not list is done.
	c.report(c.day(0), "", "", "git", "putty")
	want["putty"] = "pending 0 2.0"
	c.expect("entered again, after an older agent's list", want)
	now := c.day(0)
	c.report(now, "complete", "", "git", "zoom", "putty")
	delete(want, "vlc")
	c.expect("entered again, after a complete search", want)
	c.search("entered again, after a complete search", now, now, "complete", "")
}

// Install windows and patch reports take turns while a source's password cannot be read. The installs are refused and count
// no failed try, and no report closes an update, so the first window after the password was entered installs them all.
func TestRefusedUpdatesOutlastPatchReports(t *testing.T) {
	c := newChocoSettingTest(t)
	window := func(jobs int) []map[string]any {
		t.Helper()
		if n, err := c.m.installApproved(c.ctx, c.deviceID, nil, "policy", 0, true, true, []int64{}); err != nil || n != jobs {
			t.Fatalf("install window: %d jobs, %v, want %d", n, err, jobs)
		}
		mustExec(t, c.ctx, c.m.a.DB, `update jobs set not_before = null where device_id = $1`, c.deviceID)
		return c.connect(c.ctx)
	}
	c.losePassword()
	start := map[string]string{"git": "approved 0 2.0", "zoom": "rejected 0 2.0", "7zip": "failed 2 2.0", "vlc": "pending 0 2.0"}
	for _, software := range []string{"complete", "", "incomplete", "complete", ""} {
		if frames := window(1); len(frames) != 0 {
			t.Fatalf("sent without the source's password: %v", frames)
		}
		c.report(c.day(0), software, "")
		c.expect("after a refused install and a report ("+software+")", start)
	}
	c.enterPassword()
	c.report(c.day(0), "complete", "", "git", "zoom", "7zip", "vlc")
	c.expect("after the password was entered", start)
	frames := window(1)
	if len(frames) != 1 {
		t.Fatalf("the first window after the password was entered sent %d jobs", len(frames))
	}
	if got := frames[0]["payload"].(map[string]any)["packages"]; !reflect.DeepEqual(got, []any{"7zip", "git"}) && !reflect.DeepEqual(got, []any{"git", "7zip"}) {
		t.Errorf("the first window after the password was entered installs %v", got)
	}
}

// That a device has no Chocolatey is true whatever the server can read: its updates go, so no window refuses an install
// that could never run. The rejection is kept for the day Chocolatey is back.
func TestChocolateyGoneWhileItsSettingsCannotBeRead(t *testing.T) {
	c := newChocoSettingTest(t)
	c.losePassword()
	c.inventory(nil)
	const gone = "Chocolatey is not installed on this device"
	c.report(c.day(-2), "absent", gone)
	left := map[string]string{"zoom": "rejected 0 2.0"}
	c.expect("without Chocolatey", left)
	c.search("without Chocolatey", c.day(-2), c.day(-3), "absent", gone)
	if n, err := c.m.installApproved(c.ctx, c.deviceID, nil, "policy", 0, true, true, []int64{}); err != nil || n != 0 {
		t.Errorf("an install window made %d jobs, %v", n, err)
	}
	// The next scan does not look for Chocolatey. It brings nothing back.
	c.report(c.day(-1), "incomplete", leftOut)
	c.expect("after a scan for Windows updates only", left)

	// Chocolatey is back before the password is: its list does not count yet.
	c.inventory(map[string]string{"chocolatey": "2.6.0", "git": "1.0", "zoom": "1.0"})
	c.report(c.day(-1), "complete", "", "git", "zoom")
	c.expect("with Chocolatey, without the password", left)
	c.enterPassword()
	c.report(c.day(0), "complete", "", "git", "zoom")
	c.expect("with both", map[string]string{"git": "pending 0 2.0", "zoom": "rejected 0 2.0"})
}
