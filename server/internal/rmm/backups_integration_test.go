//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gosnmp/gosnmp"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

func TestBackupMonitors(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_ review copy")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")

	var clientID, otherClientID, userID, deviceID, otherDeviceID int64
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null and id <> $1 order by id limit 1`, clientID).Scan(&otherClientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	newDevice := func(client int64, name string) int64 {
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
			values($1, 'bk-'||$2, 'x', $2, 'approved') returning id`, client, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	deviceID = newDevice(clientID, "BK-VBR-"+stamp)
	otherDeviceID = newDevice(otherClientID, "BK-OTHER-"+stamp)
	var savedSettings []byte
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'backups'`).Scan(&savedSettings)
	if err := a.SetSetting(ctx, "backups", backupSettings{EmailAddress: "backups@msp.test"}); err != nil {
		t.Fatal(err)
	}
	var monitorIDs []int64
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from tickets where alert_id in (select id from alerts where client_id = any($1) and condition_key = any($2))`,
			[]int64{clientID, otherClientID}, keys(monitorIDs))
		_, _ = a.DB.Exec(ctx, `delete from alerts where client_id = any($1) and condition_key = any($2)`, []int64{clientID, otherClientID}, keys(monitorIDs))
		_, _ = a.DB.Exec(ctx, `delete from activities where (data->>'backup_monitor_id')::bigint = any($1) or device_id = any($2)`, monitorIDs, []int64{deviceID, otherDeviceID})
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'backup_monitor' and summary like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from backup_monitors where id = any($1)`, monitorIDs)
		_, _ = a.DB.Exec(ctx, `delete from backup_unmatched where sender like '%'||$1||'%' or job like '%'||$1||'%' or summary like '%'||$1||'%'`, stamp)
		_, _ = a.DB.Exec(ctx, `delete from jobs where device_id = any($1)`, []int64{deviceID, otherDeviceID})
		_, _ = a.DB.Exec(ctx, `delete from devices where id = any($1)`, []int64{deviceID, otherDeviceID})
		if savedSettings != nil {
			_, _ = a.DB.Exec(ctx, `update settings set value = $1::text::jsonb where key = 'backups'`, string(savedSettings))
		} else {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = 'backups'`)
		}
	})

	if err := m.seedDefaults(ctx); err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var c int
		if err := a.DB.QueryRow(ctx, q, args...).Scan(&c); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return c
	}
	var n int
	n = count(`select count(*) from scripts where builtin and name like 'Report backup status: %' and archived_at is null`)
	if n != 4 {
		t.Errorf("built-in backup scripts: %d", n)
	}

	// The API, signed in as an administrator.
	user := &auth.User{ID: userID, Name: "Backup test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	m.mountBackups(r, r)
	call := func(method, path string, body any) (int, map[string]any) {
		var s string
		switch b := body.(type) {
		case nil:
		case string:
			s = b
		default:
			raw, _ := json.Marshal(b)
			s = string(raw)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(s))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		httpx.GuardBodies(r).ServeHTTP(rec, req) // as the server does
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res
	}
	id := func(v any) int64 { return int64(v.(float64)) }

	// Validation.
	base := map[string]any{"client_id": clientID, "name": "Veeam daily " + stamp, "source": "veeam_br", "job_match": "Daily Backup",
		"email_enabled": true, "webhook_enabled": true, "snmp_enabled": true, "snmp_source": "127.0.0.1", "snmp_community": "itkj-trap-test",
		"agent_enabled": true, "agent_device_id": deviceID, "device_ids": []int64{deviceID}, "timezone": "America/Chicago", "create_ticket": true, "notify": false}
	with := func(changes map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range changes {
			out[k] = v
		}
		return out
	}
	for _, bad := range []map[string]any{
		with(map[string]any{"source": "tape-in-a-drawer"}),
		with(map[string]any{"agent_device_id": otherDeviceID}),
		with(map[string]any{"device_ids": []int64{otherDeviceID}}),
		with(map[string]any{"schedule": map[string]any{"type": "days", "days": []int{1}, "due": "25:00"}}),
		with(map[string]any{"source": "acronis"}), // Acronis reports by email only
		with(map[string]any{"snmp_source": "not-an-address"}),
		// The server's own receiver needs a named source and a community.
		with(map[string]any{"snmp_source": ""}),
		with(map[string]any{"snmp_community": ""}),
		with(map[string]any{"rules": map[string]any{"email": map[string]any{"failure": []map[string]string{{"field": "subject", "op": "matches", "value": "("}}}}}),
	} {
		if st, res := call("POST", "/backups", bad); st != 400 {
			t.Errorf("accepted bad monitor %v: %d %v", bad, st, res)
		}
	}
	st, mon1 := call("POST", "/backups", base)
	if st != 201 {
		t.Fatalf("create: %d %v", st, mon1)
	}
	mon1ID := id(mon1["id"])
	monitorIDs = append(monitorIDs, mon1ID)
	if mon1["health"] != "pending" || mon1["email_address"] == "" || mon1["email_code"] != nil || mon1["webhook_token_enc"] != nil {
		t.Errorf("created monitor: %v", mon1)
	}
	if s := mon1["schedule"].(map[string]any); s["type"] != "interval" || s["hours"].(float64) != 26 {
		t.Errorf("default schedule: %v", s)
	}
	address := mon1["email_address"].(string)
	if !strings.HasPrefix(address, "backups+bk-") || !strings.HasSuffix(address, "@msp.test") {
		t.Errorf("address: %s", address)
	}

	// Setup: the URL is masked until revealed.
	st, setup := call("GET", fmt.Sprintf("/backups/%d/setup", mon1ID), nil)
	if st != 200 || strings.Contains(setup["webhook"].(map[string]any)["url"].(string), "kjb_") {
		t.Fatalf("setup: %d %v", st, setup["webhook"])
	}
	st, setup = call("POST", fmt.Sprintf("/backups/%d/setup/reveal", mon1ID), nil)
	hookURL := setup["webhook"].(map[string]any)["url"].(string)
	token := hookURL[strings.LastIndex(hookURL, "/")+1:]
	if st != 200 || !strings.HasPrefix(token, "kjb_") {
		t.Fatalf("reveal: %d %v", st, hookURL)
	}
	steps := setup["webhook"].(map[string]any)["steps"].([]any)
	script := steps[0].(map[string]any)["code"].(string)
	if !strings.Contains(script, token) || !strings.Contains(script, "$JobName = 'Daily Backup'") {
		t.Errorf("script is not filled in:\n%s", script)
	}
	n = count(`select count(*) from audit_log where entity_type = 'backup_monitor' and action = 'reveal' and entity_id = $1`, fmt.Sprint(mon1ID))
	if n != 1 {
		t.Errorf("reveal audit rows: %d", n)
	}

	health := func(id int64) (string, string) {
		var h, reason string
		_ = a.DB.QueryRow(ctx, `select health, health_reason from backup_monitors where id = $1`, id).Scan(&h, &reason)
		return h, reason
	}
	openAlert := func(id int64) (int64, *int64) {
		var aid int64
		var ticket *int64
		_ = a.DB.QueryRow(ctx, `select id, ticket_id from alerts where client_id = $1 and device_id is null and condition_key = $2 and status <> 'resolved'`,
			clientID, fmt.Sprintf("backup:%d", id)).Scan(&aid, &ticket)
		return aid, ticket
	}

	// Webhook: a failure alerts (with a ticket); the same result again is a duplicate; a success resolves it.
	finished := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	st, res := call("POST", "/public/backup-hooks/"+token, map[string]any{"status": "failed", "job": "Daily Backup", "finished_at": finished, "message": "Repository offline " + stamp})
	if st != 202 || res["status"] != "failed" || res["duplicate"] != false {
		t.Fatalf("webhook: %d %v", st, res)
	}
	if h, reason := health(mon1ID); h != "failed" || !strings.Contains(reason, "Repository offline") {
		t.Errorf("after failure: %s %s", h, reason)
	}
	alertID, ticketID := openAlert(mon1ID)
	if alertID == 0 || ticketID == nil {
		t.Errorf("alert %d, ticket %v", alertID, ticketID)
	}
	st, res = call("POST", "/public/backup-hooks/"+token, map[string]any{"status": "failed", "job": "Daily Backup", "finished_at": finished})
	if st != 202 || res["duplicate"] != true {
		t.Errorf("duplicate: %d %v", st, res)
	}
	st, res = call("POST", "/public/backup-hooks/"+token, "status=success&job=Daily+Backup&size_bytes=1048576&log="+strings.Repeat("x", 300<<10)) // read up to 256 KiB
	if st != 202 || res["status"] != "success" {
		t.Errorf("form webhook: %d %v", st, res)
	}
	if h, _ := health(mon1ID); h != "ok" {
		t.Errorf("after success: %s", h)
	}
	if id, _ := openAlert(mon1ID); id != 0 {
		t.Error("alert still open after success")
	}
	var replies int
	_ = a.DB.QueryRow(ctx, `select count(*) from ticket_replies where ticket_id = $1 and body like '%healthy again%'`, *ticketID).Scan(&replies)
	if replies != 1 {
		t.Errorf("ticket replies on recovery: %d", replies)
	}
	// Another job sent to this monitor's URL goes to Unmatched; a wrong token is not found.
	st, res = call("POST", "/public/backup-hooks/"+token, map[string]any{"status": "success", "job": "Other " + stamp})
	if st != 200 || res["ignored"] != true {
		t.Errorf("other job: %d %v", st, res)
	}
	if st, _ := call("POST", "/public/backup-hooks/kjb_nope", map[string]any{"status": "success"}); st != 404 {
		t.Errorf("bad token: %d", st)
	}

	// Email to the monitor's address.
	handled, note, err := m.backupFromEmail(ctx, &mail.Inbound{MessageID: "<bk1-" + stamp + "@veeam>", From: "veeam@client.test", To: []string{address},
		Subject: "[Warning] Daily Backup (2 machines) 1 issue", Text: "Processing VM1 warning", Date: time.Now().Add(time.Second)})
	if err != nil || !handled || !strings.Contains(note, "warning") {
		t.Errorf("tagged email: %v %v %q", handled, err, note)
	}
	if h, _ := health(mon1ID); h != "warning" {
		t.Errorf("after warning email: %s", h)
	}
	if id, _ := openAlert(mon1ID); id != 0 {
		t.Error("a warning alerted with warning alerts off")
	}

	// A second monitor that watches a sender, without its own address.
	st, mon2 := call("POST", "/backups", with(map[string]any{"name": "Veeam weekly " + stamp, "job_match": "Weekly*", "email_from": "veeam@client.test",
		"webhook_enabled": false, "snmp_enabled": false, "agent_enabled": false, "agent_device_id": nil, "create_ticket": false,
		"schedule": map[string]any{"type": "days", "days": []int{0}, "due": "09:00"}}))
	if st != 201 {
		t.Fatalf("create 2: %d %v", st, mon2)
	}
	mon2ID := id(mon2["id"])
	monitorIDs = append(monitorIDs, mon2ID)
	handled, _, err = m.backupFromEmail(ctx, &mail.Inbound{MessageID: "<bk2-" + stamp + "@veeam>", From: "veeam@client.test", To: []string{"help@msp.test"},
		Subject: "[Success] Weekly Full (4 machines)"})
	if err != nil || !handled {
		t.Errorf("sender email not handled: %v", err)
	}
	n = count(`select count(*) from backup_runs where monitor_id = $1 and channel = 'email' and job = 'Weekly Full'`, mon2ID)
	if n != 1 {
		t.Errorf("sender email runs: %d", n)
	}
	// The same sender's other jobs, and ordinary mail, still become tickets; to the shared address they go to Unmatched.
	if handled, _, _ := m.backupFromEmail(ctx, &mail.Inbound{From: "veeam@client.test", To: []string{"help@msp.test"}, Subject: "[Success] Nightly (1 machines)"}); handled {
		t.Error("another job's email was taken")
	}
	if handled, _, _ := m.backupFromEmail(ctx, &mail.Inbound{From: "bob@client.test", To: []string{"help@msp.test"}, Subject: "Printer is jammed"}); handled {
		t.Error("ordinary email was taken")
	}
	handled, _, _ = m.backupFromEmail(ctx, &mail.Inbound{From: "sql-" + stamp + "@client.test", To: []string{"backups@msp.test"},
		Subject: "SQL Server Job System: 'Nightly " + stamp + "' completed on \\\\SQL01", Text: "STATUS: Failed"})
	if !handled {
		t.Error("shared-address email not handled")
	}
	var unmatchedSQL int64
	var source, ustatus string
	_ = a.DB.QueryRow(ctx, `select id, source, status from backup_unmatched where sender = $1`, "sql-"+stamp+"@client.test").Scan(&unmatchedSQL, &source, &ustatus)
	if unmatchedSQL == 0 || source != "sql_server" || ustatus != "failed" {
		t.Errorf("unmatched SQL email: %d %s %s", unmatchedSQL, source, ustatus)
	}

	// The agent: the collecting device's report lines go to the monitor; the same run again is not repeated; a job no
	// monitor watches goes to Unmatched with the client and device.
	recent := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	out := `KJ-BACKUP {"product":"Veeam Backup & Replication","job":"Daily Backup","status":"success","finished_at":"` + recent + `"}` + "\n" +
		`KJ-BACKUP {"product":"Veeam Backup & Replication","job":"Archive ` + stamp + `","status":"failed","finished_at":"` + recent + `"}` + "\n"
	if stored, problems := m.applyBackupLines(ctx, deviceID, out); stored != 2 || len(problems) != 0 {
		t.Errorf("agent lines: %d %v", stored, problems)
	}
	m.applyBackupLines(ctx, deviceID, out)
	n = count(`select count(*) from backup_runs where monitor_id = $1 and channel = 'agent'`, mon1ID)
	if n != 1 {
		t.Errorf("agent runs: %d", n)
	}
	var unmatchedAgent int64
	var uClient, uDevice *int64
	_ = a.DB.QueryRow(ctx, `select id, client_id, device_id from backup_unmatched where job = $1`, "Archive "+stamp).Scan(&unmatchedAgent, &uClient, &uDevice)
	if unmatchedAgent == 0 || uClient == nil || *uClient != clientID || uDevice == nil || *uDevice != deviceID {
		t.Errorf("unmatched agent: %d %v %v", unmatchedAgent, uClient, uDevice)
	}
	// Collect now queues the built-in script on the device.
	if st, res := call("POST", fmt.Sprintf("/backups/%d/collect", mon1ID), nil); st != 200 {
		t.Errorf("collect: %d %v", st, res)
	}
	n = count(`select count(*) from jobs where device_id = $1 and source = 'system' and source_ref = 'backup:veeam_br'`, deviceID)
	if n != 1 {
		t.Errorf("collection jobs: %d", n)
	}
	// A collection that stores nothing leaves what it printed on the monitor; one that stores a result clears it.
	var collectJob int64
	if err := a.DB.QueryRow(ctx, `select id from jobs where device_id = $1 and source_ref = 'backup:veeam_br'`, deviceID).Scan(&collectJob); err != nil {
		t.Fatal(err)
	}
	finish := func(output string) map[string]any {
		t.Helper()
		if _, err := a.DB.Exec(ctx, `update jobs set output = $2, status = 'success' where id = $1`, collectJob, output); err != nil {
			t.Fatal(err)
		}
		ref, zero := "backup:veeam_br", 0
		m.afterScript(ctx, deviceID, collectJob, "system", &ref, "success", &zero)
		_, mon := call("GET", fmt.Sprintf("/backups/%d", mon1ID), nil)
		return mon
	}
	denied := `.: cannot read backup history (The SELECT permission was denied). The agent needs SELECT on msdb.dbo.backupset.`
	if mon := finish("\r\n" + denied + "\r\n"); mon["agent_problem"] != denied {
		t.Errorf("collection problem: %q", mon["agent_problem"])
	}
	later := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if mon := finish("Daily Backup: success\n" + `KJ-BACKUP {"product":"Veeam Backup & Replication","job":"Daily Backup","status":"success","finished_at":"` + later + `"}`); mon["agent_problem"] != "" {
		t.Errorf("collection problem after a result: %q", mon["agent_problem"])
	}
	// Changing the collecting device clears it too.
	sqlDevice := newDevice(clientID, "BK-SQL-"+stamp)
	t.Cleanup(func() { _, _ = a.DB.Exec(context.Background(), `delete from devices where id = $1`, sqlDevice) })
	if _, err := a.DB.Exec(ctx, `update backup_monitors set agent_problem = 'x' where id = $1`, mon1ID); err != nil {
		t.Fatal(err)
	}
	if st, res := call("PUT", fmt.Sprintf("/backups/%d", mon1ID), with(map[string]any{"agent_device_id": sqlDevice})); st != 200 {
		t.Errorf("move collection: %d %v", st, res)
	} else if res["agent_problem"] != "" {
		t.Errorf("collection problem after moving: %q", res["agent_problem"])
	}
	if st, res := call("PUT", fmt.Sprintf("/backups/%d", mon1ID), base); st != 200 {
		t.Errorf("move collection back: %d %v", st, res)
	}

	// The device's job list: kept from a collection run, asked for with a list run whose results are set aside.
	jobsPath := fmt.Sprintf("/devices/%d/backup-jobs", deviceID)
	jobNames := func(res map[string]any) []string {
		var names []string
		list, _ := res["jobs"].([]any)
		for _, j := range list {
			names = append(names, j.(map[string]any)["name"].(string))
		}
		return names
	}
	if st, res := call("GET", jobsPath+"?source=veeam_br", nil); st != 200 || len(jobNames(res)) != 0 || res["collected_at"] != nil || res["pending"] != false {
		t.Errorf("no job list yet: %d %v", st, res)
	}
	if st, _ := call("GET", jobsPath+"?source=generic", nil); st != 400 {
		t.Errorf("a source without a job list: %d", st)
	}
	finish(`KJ-BACKUP-JOBS {"product":"Veeam Backup & Replication","jobs":[{"name":"Daily Backup","type":"Hyper-V Backup","scheduled":true},{"name":"Copy","type":"Backup Copy"}]}`)
	if st, res := call("GET", jobsPath+"?source=veeam_br", nil); st != 200 || strings.Join(jobNames(res), ",") != "Copy,Daily Backup" || res["collected_at"] == nil {
		t.Errorf("job list from a collection: %d %v", st, res)
	}
	runsBefore := count(`select count(*) from backup_runs where monitor_id = $1`, mon1ID)
	st, asked := call("POST", jobsPath, map[string]any{"source": "veeam_br"})
	if st != 200 || asked["pending"] != true {
		t.Fatalf("ask for jobs: %d %v", st, asked)
	}
	call("POST", jobsPath, map[string]any{"source": "veeam_br"})
	if n := count(`select count(*) from jobs where device_id = $1 and source_ref = 'backup-list:veeam_br'`, deviceID); n != 1 {
		t.Errorf("list runs: %d", n)
	}
	finishList := func(output, status string) map[string]any {
		t.Helper()
		var listJob int64
		if err := a.DB.QueryRow(ctx, `update jobs set output = $2, status = $3, finished_at = now()
			where id = (select max(id) from jobs where device_id = $1 and source_ref = 'backup-list:veeam_br') returning id`,
			deviceID, output, status).Scan(&listJob); err != nil {
			t.Fatal(err)
		}
		ref, zero := "backup-list:veeam_br", 0
		m.afterScript(ctx, deviceID, listJob, "system", &ref, status, &zero)
		_, res := call("GET", jobsPath+"?source=veeam_br", nil)
		return res
	}
	fresh := time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339)
	res = finishList(`KJ-BACKUP {"product":"Veeam Backup & Replication","job":"Daily Backup","status":"failed","finished_at":"`+fresh+`"}`+"\n"+
		`KJ-BACKUP-JOBS {"product":"Veeam Backup & Replication","jobs":[{"name":"Daily Backup"},{"name":"Copy"},{"name":"Replica"}]}`, "success")
	if res["pending"] != false || len(jobNames(res)) != 3 || res["problem"] != "" {
		t.Errorf("job list from a list run: %v", res)
	}
	if n := count(`select count(*) from backup_runs where monitor_id = $1`, mon1ID); n != runsBefore {
		t.Errorf("a list run stored results: %d, was %d", n, runsBefore)
	}
	// A list run that brings no list says why; the list from before stays.
	call("POST", jobsPath, map[string]any{"source": "veeam_br"})
	res = finishList("The Veeam Backup & Replication PowerShell module is not installed on this device.", "success")
	if res["problem"] != "The Veeam Backup & Replication PowerShell module is not installed on this device." || len(jobNames(res)) != 3 {
		t.Errorf("failed list run: %v", res)
	}

	// Create a monitor from the unmatched agent result: the result becomes its first.
	st, mon3 := call("POST", fmt.Sprintf("/backup-unmatched/%d/monitor", unmatchedAgent), map[string]any{"client_id": clientID, "name": "Archive " + stamp,
		"source": "veeam_br", "job_match": "Archive " + stamp, "agent_enabled": true, "agent_device_id": deviceID, "notify": false})
	if st != 201 {
		t.Fatalf("monitor from unmatched: %d %v", st, mon3)
	}
	mon3ID := id(mon3["id"])
	monitorIDs = append(monitorIDs, mon3ID)
	if mon3["health"] != "failed" || mon3["last_status"] != "failed" {
		t.Errorf("monitor from unmatched: %v %v", mon3["health"], mon3["last_status"])
	}
	n = count(`select count(*) from backup_unmatched where id = $1`, unmatchedAgent)
	if n != 0 {
		t.Error("unmatched row kept")
	}

	// SNMP: a real trap to the receiver.
	tctx, stop := context.WithCancel(ctx)
	defer stop()
	go m.runTrapReceiver(tctx, "127.0.0.1:0")
	deadline := time.Now().Add(5 * time.Second)
	for snmpListening() == "" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	_, port, _ := splitHostPort(snmpListening())
	var p uint16
	_, _ = fmt.Sscan(port, &p)
	client := &gosnmp.GoSNMP{Target: "127.0.0.1", Port: p, Community: "itkj-trap-test", Version: gosnmp.Version2c, Timeout: 2 * time.Second}
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	_, err = client.SendTrap(gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.31023.1.1.1.0.1"},
		{Name: ".1.3.6.1.4.1.31023.1.1.102", Type: gosnmp.OctetString, Value: "Daily Backup"},
		{Name: ".1.3.6.1.4.1.31023.1.1.103", Type: gosnmp.OctetString, Value: "Success"},
		{Name: ".1.3.6.1.4.1.31023.1.1.104", Type: gosnmp.OctetString, Value: "trap " + stamp},
	}})
	_ = client.Conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	for n = 0; n == 0 && time.Now().Before(deadline.Add(5*time.Second)); {
		time.Sleep(50 * time.Millisecond)
		n = count(`select count(*) from backup_runs where monitor_id = $1 and channel = 'snmp' and message = $2`, mon1ID, "trap "+stamp)
	}
	if n != 1 {
		t.Errorf("SNMP runs: %d", n)
	}

	// Missed: monitor 2's Sunday 09:00 result never came. Pausing resolves the alert.
	_, _ = a.DB.Exec(ctx, `update backup_monitors set created_at = now() - interval '30 days', alert_missed = true where id = $1`, mon2ID)
	_, _ = a.DB.Exec(ctx, `update backup_runs set finished_at = now() - interval '20 days', received_at = now() - interval '20 days' where monitor_id = $1`, mon2ID)
	_, _ = a.DB.Exec(ctx, `update backup_monitors set last_result_at = now() - interval '20 days' where id = $1`, mon2ID)
	m.backupTick(ctx)
	if h, reason := health(mon2ID); h != "missed" || !strings.Contains(reason, "due by Sun") {
		t.Errorf("missed: %s %s", h, reason)
	}
	if id, _ := openAlert(mon2ID); id == 0 {
		t.Error("no alert for a missed backup")
	}
	put := with(map[string]any{"name": "Veeam weekly " + stamp, "job_match": "Weekly*", "email_from": "veeam@client.test", "webhook_enabled": false,
		"snmp_enabled": false, "agent_enabled": false, "agent_device_id": nil, "enabled": false, "create_ticket": false,
		"schedule": map[string]any{"type": "days", "days": []int{0}, "due": "09:00"}, "client_id": nil})
	delete(put, "client_id")
	if st, res := call("PUT", fmt.Sprintf("/backups/%d", mon2ID), put); st != 200 || res["health"] != "paused" {
		t.Errorf("pause: %d %v", st, res["health"])
	}
	if id, _ := openAlert(mon2ID); id != 0 {
		t.Error("alert still open after pausing")
	}
	if st, _ := call("PUT", fmt.Sprintf("/backups/%d", mon2ID), with(map[string]any{"client_id": otherClientID})); st != 400 {
		t.Errorf("moved to another client: %d", st)
	}

	// The list: problems first, each with 14 days; the device filter finds linked and collecting monitors.
	st, list := call("GET", fmt.Sprintf("/backups?client_id=%d&q=%s", clientID, stamp), nil)
	if st != 200 || list["total"].(float64) != 3 {
		t.Fatalf("list: %d %v", st, list)
	}
	items := list["items"].([]any)
	if first := items[0].(map[string]any); first["health"] != "failed" || len(first["days"].([]any)) != 14 {
		t.Errorf("first item: %v %v", first["health"], first["days"])
	}
	if list["unmatched"].(float64) < 1 {
		t.Errorf("unmatched count: %v", list["unmatched"])
	}
	st, list = call("GET", fmt.Sprintf("/backups?device_id=%d", deviceID), nil)
	if st != 200 || list["total"].(float64) != 3 {
		t.Errorf("device list: %d %v", st, list["total"])
	}

	// The rule tester on a stored email result, and with edited rules.
	var emailRun int64
	_ = a.DB.QueryRow(ctx, `select id from backup_runs where monitor_id = $1 and channel = 'email'`, mon1ID).Scan(&emailRun)
	st, test := call("POST", fmt.Sprintf("/backups/%d/test", mon1ID), map[string]any{"run_id": emailRun})
	if st != 200 || test["outcome"].(map[string]any)["status"] != "warning" || test["outcome"].(map[string]any)["job"] != "Daily Backup" {
		t.Errorf("test stored run: %d %v", st, test)
	}
	st, test = call("POST", "/backup-rules/test", map[string]any{"source": "generic", "channel": "webhook", "text": `{"outcome":"ERROR","name":"x"}`,
		"rules": map[string]any{"failure": []map[string]string{{"field": "outcome", "op": "equals", "value": "error"}}, "otherwise": "ignore", "job_field": "name"}})
	if st != 200 || test["outcome"].(map[string]any)["status"] != "failed" || test["outcome"].(map[string]any)["job"] != "x" {
		t.Errorf("test rules: %d %v", st, test)
	}

	// Rotating the webhook retires the old URL.
	if st, _ := call("POST", fmt.Sprintf("/backups/%d/webhook/rotate", mon1ID), nil); st != 200 {
		t.Errorf("rotate: %d", st)
	}
	if st, _ := call("POST", "/public/backup-hooks/"+token, map[string]any{"status": "success"}); st != 404 {
		t.Errorf("old token after rotate: %d", st)
	}

	// Deleting a monitor resolves its alert and removes its history.
	if id, _ := openAlert(mon3ID); id == 0 {
		t.Error("no alert for the failed archive monitor")
	}
	if st, _ := call("DELETE", fmt.Sprintf("/backups/%d", mon3ID), nil); st != 204 {
		t.Errorf("delete: %d", st)
	}
	if id, _ := openAlert(mon3ID); id != 0 {
		t.Error("alert open after delete")
	}
	n = count(`select count(*) from backup_runs where monitor_id = $1`, mon3ID)
	if n != 0 {
		t.Errorf("runs after delete: %d", n)
	}
}

func keys(ids []int64) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, fmt.Sprintf("backup:%d", id))
	}
	return out
}
