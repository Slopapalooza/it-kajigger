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
	// The library's folders are variables of every script, not custom fields.
	tool := j.run(j.script("Run a tool", `& "$env:ITKJ_LIBRARY\tool.exe" $env:ITKJ_IT_FOLDER`, `[]`), nil)
	if frames := j.connect(j.ctx, "script"); len(frames) != 1 {
		t.Errorf("frames sent: %v", frames)
	}
	j.finish(tool, `"status":"success","exit_code":0,"output":"","result":{"skipped_fields":[{"name":"`+site+`","reason":"its value is longer than 32 KB"}]}`)
	if status, _, note := j.job(tool); status != "success" || note != "" {
		t.Errorf("a script that uses the file library: %s, note %q", status, note)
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

// check gives the device a policy with one script condition and returns a function that queues a run of its check, as the
// schedules do.
func (j *jobTest) check(c Condition, script *scriptRow) func() int64 {
	c.Type, c.Params = "script", map[string]any{"script_id": float64(script.ID)}
	ep := &effectivePolicy{}
	ep.Cfg.Conditions = []Condition{c}
	j.m.policies.m[j.deviceID] = cachedPolicy{ep: ep, at: time.Now().Add(time.Hour)}
	return func() int64 {
		j.t.Helper()
		spec, err := j.m.scriptJob(j.ctx, script, j.deviceID, nil, "", false)
		mustDo(j.t, err)
		spec.Source, spec.SourceRef = "condition", "cond:"+c.ID
		return j.queue(spec)
	}
}

// alerts lists the device's open alerts, by key, as "severity title: message".
func (j *jobTest) alerts() map[string]string {
	j.t.Helper()
	rows, err := j.m.a.DB.Query(j.ctx, `select condition_key, severity || ' ' || title || ': ' || message from alerts
		where device_id = $1 and status <> 'resolved'`, j.deviceID)
	mustDo(j.t, err)
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var key, text string
		mustDo(j.t, rows.Scan(&key, &text))
		out[key] = text
	}
	mustDo(j.t, rows.Err())
	return out
}

func (j *jobTest) count(query string, args ...any) (n int) {
	j.t.Helper()
	mustDo(j.t, j.m.a.DB.QueryRow(j.ctx, query, args...).Scan(&n))
	return n
}

// A check that ran without the custom fields it reads, because the device's agent does not pass them on, says nothing
// about the device: its condition neither alerts nor resolves, and one alert says that the agent needs an update. The
// first check with its values closes that one.
func TestScriptCheckWithoutItsCustomFields(t *testing.T) {
	j := newJobTest(t)
	notified := make(chan notification, 8)
	alertNotify = func(_ *module, n notification) { notified <- n }
	t.Cleanup(func() { alertNotify = (*module).notify })
	tag := j.field("device", "warranty_end", "text", "2020-01-01", nil)
	repair := j.script("Repair", "Restart-Computer", `[]`)
	run := j.check(Condition{ID: "c1", Name: "Warranty", Severity: "critical", CreateTicket: true, RunScriptID: repair.ID},
		j.script("Check the warranty", "if (-not $env:"+tag+") { exit 1 }", `[]`))
	result := func(code int, caps ...string) {
		t.Helper()
		id := run()
		if frames := j.connect(j.ctx, caps...); len(frames) != 1 {
			t.Fatalf("frames sent: %v", frames)
		}
		j.finish(id, `"status":"failed","exit_code":`+itoa64(int64(code))+`,"output":"No warranty date\n"`)
	}
	followed := func() [3]int { // tickets, fix-it runs, notifications
		time.Sleep(50 * time.Millisecond) // a notification starts beside the alert
		return [3]int{j.count(`select count(*) from tickets where client_id = $1`, j.clientID),
			j.count(`select count(*) from jobs where device_id = $1 and script_id = $2`, j.deviceID, repair.ID), len(notified)}
	}
	t.Cleanup(func() {
		_, _ = j.m.a.DB.Exec(context.Background(), `delete from tickets where client_id = $1`, j.clientID)
	})
	const missed = "minor Check has no result: Warranty: The check's result does not count. " + noteOldAgent

	result(1)
	result(1)
	if got := j.alerts(); !reflect.DeepEqual(got, map[string]string{"no-result:cond:c1": missed}) {
		t.Errorf("checked on an older agent: %v", got)
	}
	if n := j.count(`select count(*) from activities where device_id = $1 and kind = 'alert.triggered'`, j.deviceID); n != 1 {
		t.Errorf("two checks on an older agent: %d entries in the activity", n)
	}
	if got := followed(); got != [3]int{} {
		t.Errorf("a check on an older agent led to %d tickets, %d fix-it runs, %d notifications", got[0], got[1], got[2])
	}

	// The agent was updated, and the check still fails: now it counts, and nothing says that the agent is too old.
	result(1, scriptFieldsCap)
	const failed = "critical Warranty: No warranty date (exit code 1)"
	if got := j.alerts(); !reflect.DeepEqual(got, map[string]string{"cond:c1": failed}) {
		t.Errorf("checked on an updated agent: %v", got)
	}
	if got := followed(); got != [3]int{1, 1, 1} {
		t.Errorf("a check on an updated agent led to %d tickets, %d fix-it runs, %d notifications", got[0], got[1], got[2])
	}
	mustExec(t, j.ctx, j.m.a.DB, `delete from jobs where device_id = $1 and script_id = $2`, j.deviceID, repair.ID)

	// A check that passes without its value does not close the condition's alert.
	result(0)
	if got := j.alerts(); !reflect.DeepEqual(got, map[string]string{"cond:c1": failed, "no-result:cond:c1": missed}) {
		t.Errorf("passed on an older agent: %v", got)
	}
	result(0, scriptFieldsCap)
	if got := j.alerts(); len(got) != 0 {
		t.Errorf("passed on an updated agent: %v", got)
	}
}

// A check that is not sent opens one alert with the reason, which follows the reason of the last run and closes with the
// next result.
func TestScriptChecksThatAreNotSent(t *testing.T) {
	j := newJobTest(t)
	other, err := vault.New([]byte("another key another key another!"))
	mustDo(t, err)
	enc, err := other.Seal("x")
	mustDo(t, err)
	pw := j.field("device", "admin_pw", "secret", "", enc)
	run := j.check(Condition{ID: "c1", Name: "Local administrator", Severity: "major", CreateTicket: true},
		j.script("Try the password", "Test-Password $env:"+pw, `[]`))
	refused := func(when, reason string, caps ...string) {
		t.Helper()
		if frames := j.connect(j.ctx, caps...); len(frames) != 0 {
			t.Errorf("%s: sent %v", when, frames)
		}
		if got, want := j.alerts(), "minor Check has no result: Local administrator: The check was not run: "+reason+"."; len(got) != 1 || got["no-result:cond:c1"] != want {
			t.Errorf("%s: %v, want %s", when, got, want)
		}
		if n := j.count(`select count(*) from activities where device_id = $1 and kind = 'alert.triggered'`, j.deviceID); n != 1 {
			t.Errorf("%s: %d entries in the activity", when, n)
		}
	}
	unreadable := "the value of the custom field " + pw + " could not be read; enter it again on the device or client"
	run()
	refused("unreadable", unreadable, scriptFieldsCap)
	run()
	refused("unreadable again", unreadable, scriptFieldsCap)
	enc, err = j.m.a.Vault.Seal("Tr0ub4dor")
	mustDo(t, err)
	mustExec(t, j.ctx, j.m.a.DB, `update custom_field_values set value_enc = $2 where device_id = $1`, j.deviceID, enc)
	run()
	refused("older agent", "the script reads the secret custom field "+pw+", and the device's agent is too old to pass it on; update the agent")
	id := run()
	if frames := j.connect(j.ctx, scriptFieldsCap); len(frames) != 1 {
		t.Errorf("readable: sent %v", frames)
	}
	j.finish(id, `"status":"success","exit_code":0,"output":""`)
	if got := j.alerts(); len(got) != 0 {
		t.Errorf("after a result: %v", got)
	}

	// The same for a check that needs a library file the device cannot get.
	run = j.check(Condition{ID: "c2", Name: "Tool", Severity: "major"}, j.script("Run the tool", "& $env:TOOL", `[{"name":"TOOL","type":"file","default":"1"}]`))
	run()
	if got := j.alerts(); len(got) != 1 || !strings.HasPrefix(got["no-result:cond:c2"], "minor Check has no result: Tool: The check was not run: this device's agent") {
		t.Errorf("without its library file: %v", got)
	}
}

// Third-party updates whose install is refused, because a package source's password cannot be read, were not tried: they
// stay approved with no failed try, and the next install takes them once the password is entered again.
func TestRefusedThirdPartyInstallsAreNoFailedTries(t *testing.T) {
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
	mustExec(t, j.ctx, a.DB, `insert into settings(key, value_enc) values($1, $2)`, chocoBizPasswordKey("corp"), enc)
	mustExec(t, j.ctx, a.DB, `insert into device_patches(device_id, kind, update_id, title, status, failed_tries, error) values($1, 'software', 'git', 'git', 'approved', 0, null),
		($1, 'software', 'zoom', 'zoom', 'failed', 1, 'Exit code 1603')`, j.deviceID)
	window := func() []map[string]any {
		t.Helper()
		if n, err := j.m.installApproved(j.ctx, j.deviceID, nil, "policy", 0, true, true, []int64{}); err != nil || n != 1 {
			t.Fatalf("install window: %d jobs, %v", n, err)
		}
		mustExec(t, j.ctx, a.DB, `update jobs set not_before = null where device_id = $1`, j.deviceID)
		return j.connect(j.ctx)
	}
	for range 5 {
		if frames := window(); len(frames) != 0 {
			t.Fatalf("sent without the source's password: %v", frames)
		}
	}
	var got string
	mustDo(t, a.DB.QueryRow(j.ctx, `select string_agg(concat_ws(' ', update_id, status, failed_tries, retry_after, error), ', ' order by update_id)
		from device_patches where device_id = $1`, j.deviceID).Scan(&got))
	if got != "git approved 0, zoom failed 1 Exit code 1603" {
		t.Errorf("after five refused installs: %s", got)
	}
	// The refusals are in the device's activity all the same.
	if n := j.count(`select count(*) from activities where device_id = $1 and kind = 'job.failed' and message like '%password of the package source corp%'`, j.deviceID); n != 5 {
		t.Errorf("%d entries in the activity", n)
	}
	mustDo(t, a.SetSecret(j.ctx, chocoBizPasswordKey("corp"), "pw"))
	frames := window()
	if len(frames) != 1 || !reflect.DeepEqual(frames[0]["payload"].(map[string]any)["packages"], []any{"git", "zoom"}) {
		t.Errorf("after the password was entered: %v", frames)
	}
}

// A job that was taken from the queue and could neither be sent nor put back, because the database went away, is put back
// by housekeeping. It does not stay sent until it times out.
func TestJobsThatCouldNotBePutBack(t *testing.T) {
	j := newJobTest(t)
	a := j.m.a
	other, err := vault.New([]byte("another key another key another!"))
	mustDo(t, err)
	sealedElsewhere, err := (&module{a: &app.App{Vault: other}}).sealValue("hunter2")
	mustDo(t, err)
	clear := func() { _, _ = a.DB.Exec(context.Background(), `delete from settings where key = $1`, chocoBizKey) }
	clear()
	t.Cleanup(clear)
	// away makes every update of a job of this device that was sent fail.
	name := "job_test_away_" + j.stamp
	restore := func() {
		_, _ = a.DB.Exec(context.Background(), `drop trigger if exists `+name+` on jobs`)
		_, _ = a.DB.Exec(context.Background(), `drop function if exists `+name+`()`)
	}
	t.Cleanup(restore)
	mustExec(t, j.ctx, a.DB, `create function `+name+`() returns trigger language plpgsql as $$ begin raise exception 'the database is away'; end $$`)
	away := func() {
		mustExec(t, j.ctx, a.DB, `create trigger `+name+` before update on jobs for each row
			when (old.status = 'sent' and old.device_id = `+itoa64(j.deviceID)+`) execute function `+name+`()`)
	}
	lookup := j.queue(jobSpec{Kind: "software_uninstall", Name: "Uninstall 7zip", Payload: map[string]any{"package": "7zip"}})
	refused := j.run(j.script("Set a password", "net user kiosk $env:PASSWORD", `[{"name":"PASSWORD","type":"secret"}]`), map[string]string{"PASSWORD": sealedElsewhere})
	enc, err := a.Vault.Seal("Tr0ub4dor")
	mustDo(t, err)
	j.field("device", "admin_pw", "secret", "", enc)
	noted := j.run(j.script("List the fields", "Get-ChildItem Env:KJ_FIELD_*", `[]`), nil)
	mustExec(t, j.ctx, a.DB, `insert into settings(key, value) values($1, '"damaged"')`, chocoBizKey) // the lookup fails
	away()
	if frames := j.connect(j.ctx, scriptFieldsCap); len(frames) != 0 {
		t.Fatalf("sent: %v", frames)
	}
	status := func(want string) {
		t.Helper()
		first, _, _ := j.job(lookup)
		second, _, _ := j.job(refused)
		third, _, _ := j.job(noted)
		if got := first + " " + second + " " + third; got != want {
			t.Errorf("the jobs are %s, want %s", got, want)
		}
	}
	status("sent sent sent")
	j.m.putBackUnsent(j.ctx) // still away
	status("sent sent sent")
	restore()
	clear()
	j.m.housekeeping(j.ctx)
	status("queued queued queued")
	if frames := j.connect(j.ctx, scriptFieldsCap); len(frames) != 2 || int64(frames[0]["job_id"].(float64)) != lookup || int64(frames[1]["job_id"].(float64)) != noted {
		t.Errorf("sent afterward: %v", frames)
	}
	if _, _, note := j.job(noted); !strings.Contains(note, "secret: only a script with this name") {
		t.Errorf("note after sending: %q", note)
	}
	status("sent failed sent")
	// What the agent has now is not put back again, also when an earlier sending was not.
	j.m.unsent.add(outJob{id: lookup, taken: time.Now().Add(-time.Hour)})
	j.m.housekeeping(j.ctx)
	status("sent failed sent")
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
	// An older agent's empty list does not say whether a source answered. A complete search does.
	report(windows, "")
	if got := software(); got != before {
		t.Errorf("after an older agent's empty list: %s", got)
	}
	report(windows, `,"scans":{"os":{"state":"complete"},"software":{"state":"complete"}}`)
	if got := software(); got != "7zip installed, git installed" {
		t.Errorf("after a full scan: %s", got)
	}
}
