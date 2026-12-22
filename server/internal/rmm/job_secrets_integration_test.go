//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
	"kajigger/internal/vault"
)

// jobTest is a device whose agent is a connection the test reads.
type jobTest struct {
	t                  *testing.T
	ctx                context.Context
	m                  *module
	stamp              string
	clientID, deviceID int64
}

func newJobTest(t *testing.T) *jobTest {
	ctx, m, stamp := reviewDB(t)
	j := &jobTest{t: t, ctx: ctx, m: m, stamp: stamp}
	a := m.a
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Job secrets '||$1) returning id`, stamp).Scan(&j.clientID))
	mustDo(t, a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'jobs-'||$2, 'x', 'JOBS-'||$2, 'approved') returning id`, j.clientID, stamp).Scan(&j.deviceID))
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = a.DB.Exec(bg, `delete from alerts where device_id = $1`, j.deviceID)
		_, _ = a.DB.Exec(bg, `delete from activities where device_id = $1`, j.deviceID)
		_, _ = a.DB.Exec(bg, `delete from jobs where device_id = $1`, j.deviceID)
		_, _ = a.DB.Exec(bg, `delete from custom_fields where key like '%'||$1`, stamp)
		_, _ = a.DB.Exec(bg, `delete from scripts where name like '%'||$1`, stamp)
		_, _ = a.DB.Exec(bg, `delete from devices where id = $1`, j.deviceID)
		_, _ = a.DB.Exec(bg, `delete from clients where id = $1`, j.clientID)
	})
	return j
}

// field stores a value for the device (or its client) and returns the variable scripts read it from.
func (j *jobTest) field(entity, key, typ, value string, enc []byte) string {
	j.t.Helper()
	col, id, name := "device_id", j.deviceID, "KJ_FIELD_"
	if entity == "client" {
		col, id, name = "client_id", j.clientID, "KJ_CLIENT_FIELD_"
	}
	var fieldID int64
	mustDo(j.t, j.m.a.DB.QueryRow(j.ctx, `insert into custom_fields(entity, key, label, type, scripts) values($1, $2, $2, $3, 'read_write') returning id`,
		entity, key+"_"+j.stamp, typ).Scan(&fieldID))
	var val *string
	if enc == nil {
		val = &value
	}
	mustExec(j.t, j.ctx, j.m.a.DB, `insert into custom_field_values(field_id, `+col+`, value, value_enc) values($1, $2, $3, $4)`, fieldID, id, val, enc)
	return name + strings.ToUpper(key+"_"+j.stamp)
}

func (j *jobTest) script(name, content, variables string) *scriptRow {
	j.t.Helper()
	var id int64
	mustDo(j.t, j.m.a.DB.QueryRow(j.ctx, `insert into scripts(name, language, os, content, variables) values($1||' '||$2, 'powershell', 'windows', $3, $4::text::jsonb) returning id`,
		name, j.stamp, content, variables).Scan(&id))
	s, err := j.m.loadScript(j.ctx, id)
	mustDo(j.t, err)
	return s
}

// run queues a run of a saved script.
func (j *jobTest) run(s *scriptRow, values map[string]string) int64 {
	j.t.Helper()
	spec, err := j.m.scriptJob(j.ctx, s, j.deviceID, values, "", false)
	mustDo(j.t, err)
	return j.queue(spec)
}

func (j *jobTest) queue(spec jobSpec) int64 {
	j.t.Helper()
	spec.DeviceID = j.deviceID
	id, err := j.m.createJob(j.ctx, spec)
	mustDo(j.t, err)
	return id
}

// connect dispatches the queued jobs to an agent with these capabilities and returns the frames it was sent.
func (j *jobTest) connect(ctx context.Context, caps ...string) []map[string]any {
	j.t.Helper()
	c := &agentConn{deviceID: j.deviceID, approved: true, caps: map[string]bool{}, send: make(chan []byte, 64), done: make(chan struct{})}
	for _, name := range caps {
		c.caps[name] = true
	}
	j.m.hub.add(c)
	defer j.m.hub.remove(c)
	j.m.dispatch(ctx, j.deviceID)
	var out []map[string]any
	for {
		select {
		case b := <-c.send:
			var f map[string]any
			mustDo(j.t, json.Unmarshal(b, &f))
			out = append(out, f)
		default:
			return out
		}
	}
}

func (j *jobTest) finish(id int64, frame string) {
	j.t.Helper()
	mustDo(j.t, j.m.onJobUpdate(j.ctx, &agentConn{deviceID: j.deviceID, approved: true}, []byte(`{"job_id":`+itoa64(id)+`,`+frame+`,"final":true}`)))
}

// job reads a job as its page does.
func (j *jobTest) job(id int64) (status, jobError, note string) {
	j.t.Helper()
	r := chi.NewRouter()
	r.Get("/jobs/{id}", httpx.H(j.m.getJob))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, adminRequest("GET", "/jobs/"+itoa64(id), ""))
	var row struct {
		Status string  `json:"status"`
		Error  *string `json:"error"`
		Note   *string `json:"note"`
	}
	mustDo(j.t, json.Unmarshal(rec.Body.Bytes(), &row))
	return row.Status, deref(row.Error), deref(row.Note)
}

// Scripts on a device with custom fields: the values go to the agent beside the script's own variables, never among
// them. An agent that does not pass them on still runs the script, and the job says what it did without.
func TestScriptsOnDevicesWithCustomFields(t *testing.T) {
	j := newJobTest(t)
	tag, site := j.field("device", "asset_tag", "text", "A-1042", nil), j.field("client", "site_code", "text", "HQ & East", nil)
	reader := j.script("Read the tag", "Write-Output $env:"+tag, `[{"name":"MODE","type":"string"}]`)
	plain := j.script("Get the date", "Get-Date", `[]`)

	id := j.run(reader, map[string]string{"MODE": "quiet"})
	frames := j.connect(j.ctx, scriptFieldsCap)
	if len(frames) != 1 {
		t.Fatalf("frames sent: %v", frames)
	}
	// The same shape as the sample the agent's test runs.
	sample := sampleScriptFrame(t)
	payload := frames[0]["payload"].(map[string]any)
	if !reflect.DeepEqual(payload["variables"], sample["payload"].(map[string]any)["variables"]) ||
		!reflect.DeepEqual(payload["fields"], map[string]any{tag: "A-1042", site: "HQ & East"}) {
		t.Errorf("payload: %v", payload)
	}
	for k := range sample {
		if _, ok := frames[0][k]; !ok {
			t.Errorf("the frame has no %s: %v", k, frames[0])
		}
	}
	// The agent names a field it could not pass on; anything else in that list is ignored.
	j.finish(id, `"status":"success","exit_code":0,"output":"A-1042\n","result":{"skipped_fields":[
		{"name":"`+site+`","reason":"its value is longer than 32 KB"},{"name":"<b>x</b>","reason":"y"}]}`)
	if status, _, note := j.job(id); status != "success" || !strings.Contains(note, site+" (its value is longer than 32 KB).") || strings.Contains(note, "<b>") {
		t.Errorf("after a skipped field: %s, note %q", status, note)
	}

	// An agent from before `fields`: no KJ_ name among the variables (it refuses the job for one).
	first, second := j.run(reader, map[string]string{"MODE": "quiet"}), j.run(plain, nil)
	for _, f := range j.connect(j.ctx, "script") {
		p, _ := json.Marshal(f["payload"])
		if strings.Contains(string(p), "A-1042") || strings.Contains(string(p), `"KJ_`) {
			t.Errorf("sent to an older agent: %s", p)
		}
	}
	if status, _, note := j.job(first); status != "sent" || !strings.Contains(note, "too old") {
		t.Errorf("a script that reads a field on an older agent: %s, note %q", status, note)
	}
	if status, _, note := j.job(second); status != "sent" || note != "" {
		t.Errorf("a script without fields on an older agent: %s, note %q", status, note)
	}
	// The connection dropped before it started, and the agent was updated meanwhile: it gets the values, and the note goes.
	mustExec(t, j.ctx, j.m.a.DB, `update jobs set status = 'queued' where id = $1`, first)
	if frames := j.connect(j.ctx, scriptFieldsCap); len(frames) != 1 || frames[0]["payload"].(map[string]any)["fields"] == nil {
		t.Errorf("sent again: %v", frames)
	}
	if _, _, note := j.job(first); note != "" {
		t.Errorf("note after sending again: %q", note)
	}
}

// A check script on a device whose agent does not pass custom fields on is judged, and its alert says what was missing.
func TestScriptCheckWithoutItsCustomFields(t *testing.T) {
	j := newJobTest(t)
	tag := j.field("device", "warranty_end", "text", "2020-01-01", nil)
	check := j.script("Check the warranty", "if (-not $env:"+tag+") { exit 1 }", `[]`)
	cond := Condition{ID: "c1", Name: "Warranty", Type: "script", Severity: "minor", Params: map[string]any{"script_id": float64(check.ID)}}
	ep := &effectivePolicy{}
	ep.Cfg.Conditions = []Condition{cond}
	j.m.policies.m[j.deviceID] = cachedPolicy{ep: ep, at: time.Now().Add(time.Hour)}

	spec, err := j.m.scriptJob(j.ctx, check, j.deviceID, nil, "", false)
	mustDo(t, err)
	spec.Source, spec.SourceRef = "condition", "cond:c1"
	id := j.queue(spec)
	if frames := j.connect(j.ctx); len(frames) != 1 {
		t.Fatalf("frames sent: %v", frames)
	}
	j.finish(id, `"status":"failed","exit_code":1,"output":"No warranty date\n","error":"exit code 1"`)
	var title, message string
	mustDo(t, j.m.a.DB.QueryRow(j.ctx, `select title, message from alerts where device_id = $1 and condition_key = 'cond:c1'`, j.deviceID).Scan(&title, &message))
	if title != "Warranty" || !strings.HasPrefix(message, "No warranty date (exit code 1). ") || !strings.Contains(message, "without the custom fields") {
		t.Errorf("alert %q: %q", title, message)
	}
}

// A script whose secret does not open is not run without it: the job fails and says which value it is. Jobs after it
// are still sent.
func TestScriptsWithoutTheirSecretsAreNotSent(t *testing.T) {
	j := newJobTest(t)
	other, err := vault.New([]byte("another key another key another!"))
	mustDo(t, err)
	foreign := &module{a: &app.App{Vault: other}}
	sealedElsewhere, err := foreign.sealValue("hunter2")
	mustDo(t, err)
	encElsewhere, err := other.Seal("Tr0ub4dor")
	mustDo(t, err)
	encHere, err := j.m.a.Vault.Seal("Tr0ub4dor")
	mustDo(t, err)
	lost, pw := j.field("device", "lost_pw", "secret", "", encElsewhere), j.field("device", "admin_pw", "secret", "", encHere)

	setsPassword := j.script("Set a password", "net user kiosk $env:PASSWORD", `[{"name":"PASSWORD","type":"secret","required":true}]`)
	renamed := j.script("Register", "register $env:KEY", `[{"name":"KEY","type":"secret"}]`)
	readsLost, readsPW := j.script("Lost", "net user kiosk $env:"+lost, `[]`), j.script("Field", "net user kiosk $env:"+pw, `[]`)
	fine := j.script("Fine", "Get-Date", `[]`)

	type want struct {
		id    int64
		error string
	}
	check := func(when string, frames []map[string]any, sent int64, failed []want) {
		t.Helper()
		if len(frames) != 1 || int64(frames[0]["job_id"].(float64)) != sent {
			t.Errorf("%s: frames %v, want only job %d", when, frames, sent)
		}
		for _, w := range failed {
			if status, jobError, _ := j.job(w.id); status != "failed" || !strings.Contains(jobError, w.error) {
				t.Errorf("%s: job %d is %s with error %q, want failed: %s", when, w.id, status, jobError, w.error)
			}
			var logged int
			mustDo(t, j.m.a.DB.QueryRow(j.ctx, `select count(*) from activities where device_id = $1 and kind = 'job.failed' and data->>'job_id' = $2`,
				j.deviceID, itoa64(w.id)).Scan(&logged))
			if logged != 1 {
				t.Errorf("%s: job %d has %d entries in the activity", when, w.id, logged)
			}
		}
	}

	unreadable := j.run(setsPassword, map[string]string{"PASSWORD": sealedElsewhere})
	waiting := j.run(renamed, map[string]string{"KEY": "ABC-123"})
	mustExec(t, j.ctx, j.m.a.DB, `update scripts set variables = '[{"name":"LICENSE_KEY","type":"secret"}]' where id = $1`, renamed.ID)
	lostField, last := j.run(readsLost, nil), j.run(fine, nil)
	check("new agent", j.connect(j.ctx, scriptFieldsCap), last, []want{
		{unreadable, "the value of PASSWORD could not be read"},
		{waiting, "the value of KEY could not be read"},
		{lostField, "the value of the custom field " + lost + " could not be read"},
	})
	// An older agent would run the script with nothing in place of the password.
	oldAgent, last := j.run(readsPW, nil), j.run(fine, nil)
	check("older agent", j.connect(j.ctx, "script"), last, []want{{oldAgent, pw + ", and the device's agent is too old"}})

	// More failing jobs than one round takes: the ones after them still go out.
	for range 30 {
		j.run(setsPassword, map[string]string{"PASSWORD": sealedElsewhere})
	}
	last = j.run(fine, nil)
	check("many", j.connect(j.ctx, scriptFieldsCap), last, nil)
	// The browser that queued a job going away does not change what is sent.
	last = j.run(readsPW, nil)
	gone, cancel := context.WithCancel(j.ctx)
	cancel()
	frames := j.connect(gone, scriptFieldsCap)
	check("closed browser", frames, last, nil)
	if len(frames) == 1 && frames[0]["payload"].(map[string]any)["fields"].(map[string]any)[pw] != "Tr0ub4dor" {
		t.Errorf("closed browser: %v", frames)
	}
}

// Chocolatey jobs are not sent without the license and package sources they should use: a stored secret that does not
// open fails them, and settings that cannot be looked up keep them in the queue.
func TestChocolateyJobsWithoutTheirSettingsAreNotSent(t *testing.T) {
	j := newJobTest(t)
	a := j.m.a
	clear := func() {
		_, _ = a.DB.Exec(context.Background(), `delete from settings where key = $1 or key like 'choco_business.%'`, chocoBizKey)
	}
	clear()
	t.Cleanup(clear)
	other, err := vault.New([]byte("another key another key another!"))
	mustDo(t, err)
	enc, err := other.Seal("x")
	mustDo(t, err)
	off := false
	mustDo(t, a.SetSetting(j.ctx, chocoBizKey, chocoBusiness{Sources: []chocoSource{{Name: "corp", URL: "https://choco.example.test/v2", HasPassword: true}}, Community: &off}))
	install := func() int64 {
		id := j.queue(jobSpec{Kind: "software_install", Name: "Install 7zip", Payload: map[string]any{"package": "7zip"}})
		mustExec(t, j.ctx, a.DB, `update jobs set not_before = null where id = $1`, id) // not its turn in the repository's queue
		return id
	}
	unreadable := func(key string) {
		mustExec(t, j.ctx, a.DB, `insert into settings(key, value_enc) values($1, $2) on conflict (key) do update set value_enc = excluded.value_enc`, key, enc)
	}

	unreadable(chocoBizPasswordKey("corp"))
	id := install()
	if frames := j.connect(j.ctx, "choco_business"); len(frames) != 0 {
		t.Errorf("sent without the source's password: %v", frames)
	}
	if status, jobError, _ := j.job(id); status != "failed" || !strings.HasPrefix(jobError, "the password of the package source corp could not be read") {
		t.Errorf("unreadable password: %s, %q", status, jobError)
	}

	mustDo(t, a.SetSecret(j.ctx, chocoBizPasswordKey("corp"), "pw"))
	unreadable(chocoBizLicenseKey)
	id = install()
	if frames := j.connect(j.ctx, "choco_business"); len(frames) != 0 {
		t.Errorf("sent without the license: %v", frames)
	}
	if status, jobError, _ := j.job(id); status != "failed" || !strings.HasPrefix(jobError, "the Chocolatey license could not be read") {
		t.Errorf("unreadable license: %s, %q", status, jobError)
	}
	// The page still opens, so the license can be uploaded again.
	r := chi.NewRouter()
	r.Get("/b", httpx.H(j.m.getChocoBusiness))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, adminRequest("GET", "/b", ""))
	if body := rec.Body.String(); rec.Code != 200 || !strings.Contains(body, `"license_unreadable":true`) || !strings.Contains(body, `"license":null`) {
		t.Errorf("settings with an unreadable license: %d %s", rec.Code, body)
	}

	// A lookup that fails says nothing about the settings: the job waits a minute and is tried again.
	mustExec(t, j.ctx, a.DB, `update settings set value = '"damaged"' where key = $1`, chocoBizKey)
	id = install()
	if frames := j.connect(j.ctx, "choco_business"); len(frames) != 0 {
		t.Errorf("sent without the settings: %v", frames)
	}
	var again bool
	mustDo(t, a.DB.QueryRow(j.ctx, `select status = 'queued' and sent_at is null and not_before between now() and now() + interval '1 minute' from jobs where id = $1`, id).Scan(&again))
	if !again {
		status, jobError, _ := j.job(id)
		t.Errorf("after a failed lookup: %s, %q", status, jobError)
	}
	clear()
	mustExec(t, j.ctx, a.DB, `update jobs set not_before = now() where id = $1`, id)
	if frames := j.connect(j.ctx, "choco_business"); len(frames) != 1 {
		t.Errorf("not sent again: %v", frames)
	}
}

// Windows updates do not wait for a Chocolatey license or password that cannot be read: scans and installs are sent for
// Windows updates only, whatever a device reports about third-party updates meanwhile changes nothing, and the pages say
// what to enter again.
func TestWindowsUpdatesGoOnWithoutTheChocolateySettings(t *testing.T) {
	j := newJobTest(t)
	a := j.m.a
	clear := func() {
		_, _ = a.DB.Exec(context.Background(), `delete from settings where key = $1 or key like 'choco_business.%'`, chocoBizKey)
	}
	clear()
	t.Cleanup(clear)
	other, err := vault.New([]byte("another key another key another!"))
	mustDo(t, err)
	enc, err := other.Seal("x")
	mustDo(t, err)
	unreadable := func(key string) {
		mustExec(t, j.ctx, a.DB, `insert into settings(key, value_enc) values($1, $2) on conflict (key) do update set value_enc = excluded.value_enc`, key, enc)
	}
	off := false
	mustDo(t, a.SetSetting(j.ctx, chocoBizKey, chocoBusiness{Sources: []chocoSource{{Name: "corp", URL: "https://choco.example.test/v2", HasPassword: true}}, Community: &off}))
	const osID, newOS = "0f8fad5b-d9cb-469f-a165-70867728950e", "1f8fad5b-d9cb-469f-a165-70867728950e"
	for _, p := range [][3]string{{"os", osID, "approved"}, {"software", "git", "approved"}, {"software", "zoom", "rejected"}, {"software", "7zip", "failed"}} {
		mustExec(t, j.ctx, a.DB, `insert into device_patches(device_id, kind, update_id, title, status) values($1, $2, $3, $3, $4)`, j.deviceID, p[0], p[1], p[2])
	}
	software := func() string {
		t.Helper()
		var out string
		mustDo(t, a.DB.QueryRow(j.ctx, `select coalesce(string_agg(update_id || ' ' || status, ', ' order by update_id), '') from device_patches
			where device_id = $1 and kind = 'software'`, j.deviceID).Scan(&out))
		return out
	}
	problem := func() string {
		t.Helper()
		r := chi.NewRouter()
		r.Get("/b", httpx.H(j.m.getChocoBusiness))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, adminRequest("GET", "/b", ""))
		var b struct {
			Problem *string `json:"problem"`
		}
		mustDo(t, json.Unmarshal(rec.Body.Bytes(), &b))
		return deref(b.Problem)
	}
	send := func() (scan, install, upgrade int64, frames map[float64]map[string]any) {
		t.Helper()
		scan = j.queue(jobSpec{Kind: "patch_scan", Name: "Scan for updates"})
		install = j.queue(jobSpec{Kind: "patch_install", Name: "Install 1 Windows update", Payload: map[string]any{"update_ids": []string{osID}}})
		upgrade = j.queue(jobSpec{Kind: "software_upgrade", Name: "Install 1 third-party update", Payload: map[string]any{"packages": []string{"none"}, "all": false}})
		mustExec(t, j.ctx, a.DB, `update jobs set not_before = null where device_id = $1`, j.deviceID)
		frames = map[float64]map[string]any{}
		for _, f := range j.connect(j.ctx) {
			frames[f["job_id"].(float64)] = f["payload"].(map[string]any)
		}
		return
	}
	report := func(missing, more string) {
		t.Helper()
		mustDo(t, j.m.ingestPatches(j.ctx, j.deviceID, json.RawMessage(`{"scanned_at":"2026-12-01T10:00:00Z","missing":[`+missing+`],"recently_installed":[]`+more+`}`)))
	}
	const windows = `{"update_id":"` + newOS + `","kind":"os","title":"Cumulative Update","severity":"critical"}`
	const before = "7zip failed, git approved, zoom rejected"

	for _, c := range []struct{ key, reason string }{
		{chocoBizPasswordKey("corp"), "the password of the package source corp could not be read; an administrator can enter it again under Administration > Chocolatey packages"},
		{chocoBizLicenseKey, "the Chocolatey license could not be read; an administrator can upload it again under Administration > Chocolatey packages"},
	} {
		mustDo(t, a.SetSecret(j.ctx, chocoBizPasswordKey("corp"), "pw"))
		unreadable(c.key)
		scan, install, upgrade, frames := send()
		if want := sampleFrame(t, "patch-scan-windows-only.json")["payload"]; !reflect.DeepEqual(any(frames[float64(scan)]), want) {
			t.Errorf("%s: scan sent with %v, want %v", c.key, frames[float64(scan)], want)
		}
		if want := map[string]any{"update_ids": []any{osID}, "windows_only": true}; !reflect.DeepEqual(frames[float64(install)], want) {
			t.Errorf("%s: install sent with %v, want %v", c.key, frames[float64(install)], want)
		}
		if _, sent := frames[float64(upgrade)]; sent {
			t.Errorf("%s: the third-party install was sent", c.key)
		}
		if status, jobError, _ := j.job(upgrade); status != "failed" || jobError != c.reason {
			t.Errorf("%s: third-party install: %s, %q", c.key, status, jobError)
		}
		if status, _, note := j.job(scan); status != "sent" || note != "Third-party updates were left out of this scan: "+c.reason+"." {
			t.Errorf("%s: scan: %s, note %q", c.key, status, note)
		}
		if got := problem(); got != c.reason {
			t.Errorf("%s: the pages say %q", c.key, got)
		}
		// Older agents ask the sources the device has: an empty list when none answers, or another source's versions.
		report(windows, "")
		if got := software(); got != before {
			t.Errorf("%s: after an empty list: %s", c.key, got)
		}
		report(windows+`,{"update_id":"vlc","kind":"software","title":"vlc","new_version":"3"},{"update_id":"zoom","kind":"software","title":"zoom","new_version":"9"}`, "")
		if got := software(); got != before {
			t.Errorf("%s: after a list from the device's own sources: %s", c.key, got)
		}
		mustDo(t, a.SetSecret(j.ctx, c.key, ""))
	}
	// The Windows part of those reports counted.
	var windowsPart bool
	mustDo(t, a.DB.QueryRow(j.ctx, `select (select status from device_patches where device_id = d.id and update_id = $2) = 'installed'
		and exists(select 1 from device_patches where device_id = d.id and update_id = $3 and severity = 'critical')
		and patch_summary->>'last_scan_at' is not null from devices d where id = $1`, j.deviceID, osID, newOS).Scan(&windowsPart))
	if !windowsPart {
		t.Error("the Windows updates of the reports were not recorded")
	}

	// Readable again: nothing to report, scans carry the settings, and a scan that had left them out still changes nothing.
	mustDo(t, a.SetSecret(j.ctx, chocoBizPasswordKey("corp"), "pw"))
	if got := problem(); got != "" {
		t.Errorf("readable: the pages say %q", got)
	}
	scan, install, upgrade, frames := send()
	for _, id := range []int64{scan, upgrade} {
		if p := frames[float64(id)]; p["chocolatey"] == nil || p["windows_only"] != nil {
			t.Errorf("readable: job %d sent with %v", id, p)
		}
	}
	if p := frames[float64(install)]; p == nil || p["windows_only"] != nil {
		t.Errorf("readable: install sent with %v", p)
	}
	report(windows, `,"scans":{"software":{"state":"incomplete","error":"left out"}}`)
	if got := software(); got != before {
		t.Errorf("after a scan for Windows updates only: %s", got)
	}
	report(windows, "")
	if got := software(); got != "7zip installed, git installed" {
		t.Errorf("after a full scan: %s", got)
	}
}
