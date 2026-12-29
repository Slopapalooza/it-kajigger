//go:build integration

// Integration tests for custom fields on devices: the value endpoints, secrets, the variables scripts read, the
// KJ-FIELD lines scripts print, and the custom field and script conditions. They need a migrated database and
// are opt-in, against the kajigger_features database only:
//
//	go test -tags integration ./internal/rmm
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/fields"
	"kajigger/internal/vault"
)

var testApp *app.App

func TestMain(m *testing.M) {
	if err := os.Chdir("../.."); err != nil {
		panic(err)
	}
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		panic(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		panic(err)
	}
	testApp = &app.App{Cfg: cfg, DB: pool, Vault: v}
	code := m.Run()
	pool.Close()
	os.Exit(code)
}

func TestCustomFields(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_* copy")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := time.Now().Format("150405.000")
	stamp = strings.ReplaceAll(stamp, ".", "")

	var clientID, userID, deviceID int64
	if err := a.DB.QueryRow(ctx, `select id from clients where archived_at is null order by id limit 1`).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval)
		values($1, 'cf-test-'||$2, 'x', 'CF-TEST-'||$2, 'approved') returning id`, clientID, stamp).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	var fieldIDs []int64
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from alerts where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from activities where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from jobs where device_id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from devices where id = $1`, deviceID)
		_, _ = a.DB.Exec(ctx, `delete from custom_fields where id = any($1)`, fieldIDs)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where (entity_type = 'device' and entity_id = $1::text)
			or (entity_type = 'custom_field' and entity_id = any($2::bigint[]::text[]))
			or (entity_type = 'client' and summary like '%Site code%' and ts > now() - interval '1 hour')`, deviceID, fieldIDs)
	})

	// A router with the definition and device value endpoints, signed in as an administrator.
	user := &auth.User{ID: userID, Name: "Custom field test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), user)))
		})
	})
	fields.Mount(r, a)
	fields.Owner{Entity: fields.Device, ClientOf: m.deviceClient, Changed: m.fieldsChanged}.Mount(r, a, "/devices/{id}")
	fields.Owner{Entity: fields.Client, ClientOf: func(ctx context.Context, id int64) (int64, error) { return id, nil }}.Mount(r, a, "/clients/{id}")
	call := func(method, path, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	key := func(k string) string { return k + "_" + stamp }
	create := func(body string) {
		t.Helper()
		st, out := call("POST", "/custom-fields", body)
		if st != 201 {
			t.Fatalf("create field %s: %d %v", body, st, out)
		}
		fieldIDs = append(fieldIDs, int64(out["id"].(float64)))
	}
	create(`{"entity":"device","key":"` + key("asset_tag") + `","label":"Asset tag ` + stamp + `"}`)
	create(`{"entity":"device","key":"` + key("warranty_end") + `","label":"Warranty end","type":"date"}`)
	// A secret field reaches scripts only when its creator says so (review A2-33).
	create(`{"entity":"device","key":"` + key("admin_pw") + `","label":"Local admin password","type":"secret","scripts":"read_write"}`)
	create(`{"entity":"device","key":"` + key("pin") + `","label":"Kiosk PIN","type":"secret"}`)
	var pinScripts string
	_ = a.DB.QueryRow(ctx, `select scripts from custom_fields where key = $1`, key("pin")).Scan(&pinScripts)
	if pinScripts != "none" {
		t.Errorf("a new secret field's scripts setting: %q, want none", pinScripts)
	}
	create(`{"entity":"device","key":"` + key("model") + `","label":"Model","scripts":"read"}`)
	create(`{"entity":"device","key":"` + key("bitlocker") + `","label":"BitLocker","type":"select","options":["On","Off"," on "]}`)
	create(`{"entity":"client","key":"` + key("site_code") + `","label":"Site code"}`)

	// Validation: duplicate keys, bad keys, a list without options, and a type change after values exist.
	if st, _ := call("POST", "/custom-fields", `{"entity":"device","key":"`+key("asset_tag")+`","label":"Again"}`); st != 409 {
		t.Errorf("duplicate key: %d", st)
	}
	if st, _ := call("POST", "/custom-fields", `{"entity":"device","key":"Bad Key","label":"x"}`); st != 400 {
		t.Errorf("bad key: %d", st)
	}
	if st, _ := call("POST", "/custom-fields", `{"entity":"device","key":"`+key("empty_list")+`","label":"x","type":"select"}`); st != 400 {
		t.Errorf("list without options: %d", st)
	}
	st, list := call("GET", "/custom-fields?entity=device", "")
	if st != 200 {
		t.Fatalf("list: %d", st)
	}
	for _, it := range list["items"].([]any) {
		f := it.(map[string]any)
		if f["key"] == key("bitlocker") && len(f["options"].([]any)) != 2 {
			t.Errorf("duplicate options were kept: %v", f["options"])
		}
		if f["key"] == key("asset_tag") && f["env_name"] != "KJ_FIELD_"+strings.ToUpper(key("asset_tag")) {
			t.Errorf("env name: %v", f["env_name"])
		}
	}

	// Technicians set values; secrets come back only through the audited reveal.
	dev := "/devices/" + itoa64(deviceID) + "/custom-fields"
	st, out := call("PUT", dev, `{"values":{"`+key("asset_tag")+`":"AT-1001","`+key("admin_pw")+`":"S3cret!","`+key("bitlocker")+`":"off"}}`)
	if st != 200 {
		t.Fatalf("put values: %d %v", st, out)
	}
	vals := map[string]map[string]any{}
	for _, it := range out["items"].([]any) {
		v := it.(map[string]any)
		vals[v["key"].(string)] = v
	}
	if vals[key("asset_tag")]["value"] != "AT-1001" || vals[key("bitlocker")]["value"] != "Off" {
		t.Errorf("values: %v %v", vals[key("asset_tag")], vals[key("bitlocker")])
	}
	if pw := vals[key("admin_pw")]; pw["value"] != nil || pw["has_value"] != true {
		t.Errorf("secret in the list: %v", pw)
	}
	if st, _ := call("PUT", dev, `{"values":{"`+key("warranty_end")+`":"someday"}}`); st != 400 {
		t.Errorf("invalid date: %d", st)
	}
	if st, _ := call("PUT", dev, `{"values":{"nope_`+stamp+`":"x"}}`); st != 400 {
		t.Errorf("unknown key: %d", st)
	}
	st, out = call("POST", dev+"/"+key("admin_pw")+"/reveal", "")
	if st != 200 || out["value"] != "S3cret!" {
		t.Errorf("reveal: %d %v", st, out)
	}
	var reveals int
	_ = a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'reveal' and entity_type = 'device' and entity_id = $1`, itoa64(deviceID)).Scan(&reveals)
	if reveals != 1 {
		t.Errorf("reveal audit entries: %d", reveals)
	}
	var stored []byte
	_ = a.DB.QueryRow(ctx, `select v.value_enc from custom_field_values v join custom_fields f on f.id = v.field_id where f.key = $1 and v.device_id = $2`,
		key("admin_pw"), deviceID).Scan(&stored)
	if len(stored) == 0 || strings.Contains(string(stored), "S3cret!") {
		t.Error("the secret is not sealed")
	}
	if st, _ := call("PATCH", "/custom-fields/"+itoa64(fieldIDs[0]), `{"type":"number"}`); st != 400 {
		t.Errorf("type change with values: %d", st)
	}
	if st, _ := call("PUT", "/clients/"+itoa64(clientID)+"/custom-fields", `{"values":{"`+key("site_code")+`":"HQ-East"}}`); st != 200 {
		t.Errorf("client value: %d", st)
	}

	// Scripts read the values as environment variables, secrets included.
	values, err := fields.ScriptEnv(ctx, a, deviceID, true)
	if err != nil {
		t.Fatal(err)
	}
	env := values.Env
	up := strings.ToUpper
	if env["KJ_FIELD_"+up(key("asset_tag"))] != "AT-1001" || env["KJ_FIELD_"+up(key("admin_pw"))] != "S3cret!" ||
		env["KJ_CLIENT_FIELD_"+up(key("site_code"))] != "HQ-East" {
		t.Errorf("script environment: %v", env)
	}

	// A script sets values with KJ-FIELD lines; secrets are masked in the stored output.
	output := "Collecting\nKJ-FIELD " + key("warranty_end") + "=3/31/2027\nKJ-FIELD " + key("admin_pw") + "=N3wPass\n" +
		"KJ-FIELD " + key("model") + "=Latitude\nKJ-FIELD " + key("bitlocker") + "=Encrypted\nKJ-CLIENT-FIELD " + key("site_code") + "=HQ-West\n" +
		"KJ-FIELD nope_" + stamp + "=1\nDone\n"
	var jobID int64
	if err := a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, payload, source, status, output, exit_code, finished_at)
		values($1, 'script', 'Inventory fields', '{}', 'manual', 'success', $2, 0, now()) returning id`, deviceID, output).Scan(&jobID); err != nil {
		t.Fatal(err)
	}
	m.afterScript(ctx, deviceID, jobID, "manual", nil, "success", new(int))
	values, _ = fields.ScriptEnv(ctx, a, deviceID, true)
	env = values.Env
	if env["KJ_FIELD_"+up(key("warranty_end"))] != "2027-03-31" || env["KJ_FIELD_"+up(key("admin_pw"))] != "N3wPass" ||
		env["KJ_CLIENT_FIELD_"+up(key("site_code"))] != "HQ-West" {
		t.Errorf("values after the script: %v", env)
	}
	if env["KJ_FIELD_"+up(key("model"))] != "" || env["KJ_FIELD_"+up(key("bitlocker"))] != "Off" {
		t.Errorf("a read-only field or an invalid value was applied: %v", env)
	}
	var saved string
	_ = a.DB.QueryRow(ctx, `select output from jobs where id = $1`, jobID).Scan(&saved)
	if strings.Contains(saved, "N3wPass") || !strings.Contains(saved, key("admin_pw")+"=********") {
		t.Errorf("the secret was not masked: %q", saved)
	}
	var problems string
	_ = a.DB.QueryRow(ctx, `select message from activities where device_id = $1 and kind = 'fields.updated' order by id desc limit 1`, deviceID).Scan(&problems)
	if !strings.Contains(problems, "scripts can't set this field") || !strings.Contains(problems, "BitLocker: choose one of") || !strings.Contains(problems, "no device field") {
		t.Errorf("activity: %q", problems)
	}

	// A custom field condition: warranty within 30 days.
	alertOpen := func(condKey string) bool {
		var n int
		_ = a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and condition_key = $2 and status <> 'resolved'`, deviceID, condKey).Scan(&n)
		return n == 1
	}
	setPolicy := func(conds ...Condition) {
		m.policies.mu.Lock()
		m.policies.m[deviceID] = cachedPolicy{ep: &effectivePolicy{Cfg: PolicyConfig{Conditions: conds}}, at: time.Now()}
		m.policies.mu.Unlock()
	}
	no := false
	warranty := Condition{ID: "cf1", Name: "Warranty ending", Type: "custom_field", Severity: "minor", Notify: &no,
		Params: map[string]any{"field": key("warranty_end"), "operator": "within_days", "days": 30.0}}
	backup := Condition{ID: "sc1", Name: "Backup check", Type: "script", Severity: "major", Notify: &no,
		Params: map[string]any{"script_id": 1.0, "when": "exit_nonzero"}}
	setPolicy(warranty, backup)
	m.evalConditions(ctx, deviceID, nil)
	if alertOpen("cond:cf1") {
		t.Error("warranty alert raised for a date months away")
	}
	soon := time.Now().AddDate(0, 0, 10).Format("2006-01-02")
	if st, _ := call("PUT", dev, `{"values":{"`+key("warranty_end")+`":"`+soon+`"}}`); st != 200 {
		t.Fatal("set warranty")
	}
	if !alertOpen("cond:cf1") {
		t.Error("warranty alert not raised when the value changed")
	}
	var msg string
	_ = a.DB.QueryRow(ctx, `select message from alerts where device_id = $1 and condition_key = 'cond:cf1'`, deviceID).Scan(&msg)
	if !strings.Contains(msg, "(in 10 days)") {
		t.Errorf("warranty message: %q", msg)
	}
	if st, _ := call("PUT", dev, `{"values":{"`+key("warranty_end")+`":null}}`); st != 200 {
		t.Fatal("clear warranty")
	}
	if alertOpen("cond:cf1") {
		t.Error("warranty alert not resolved once the field was cleared")
	}

	// A script condition: a failing check raises the alert with the script's last line; a passing one resolves it.
	one, zero := 1, 0
	m.onScriptCondition(ctx, deviceID, "cond:sc1", "failed", &one, "Last backup is 3 days old\n", "")
	if !alertOpen("cond:sc1") {
		t.Fatal("script condition alert not raised")
	}
	_ = a.DB.QueryRow(ctx, `select message from alerts where device_id = $1 and condition_key = 'cond:sc1'`, deviceID).Scan(&msg)
	if msg != "Last backup is 3 days old (exit code 1)" {
		t.Errorf("script alert message: %q", msg)
	}
	m.onScriptCondition(ctx, deviceID, "cond:sc1", "timeout", nil, "", "")
	if !alertOpen("cond:sc1") {
		t.Error("a timed-out check resolved the alert")
	}
	m.onScriptCondition(ctx, deviceID, "cond:sc1", "success", &zero, "Backup OK\n", "")
	if alertOpen("cond:sc1") {
		t.Error("a passing check did not resolve the alert")
	}

	// Deleting a field removes its values.
	if st, _ := call("DELETE", "/custom-fields/"+itoa64(fieldIDs[0]), ""); st != 204 {
		t.Errorf("delete field: %d", st)
	}
	var left int
	_ = a.DB.QueryRow(ctx, `select count(*) from custom_field_values where field_id = $1`, fieldIDs[0]).Scan(&left)
	if left != 0 {
		t.Errorf("values left after delete: %d", left)
	}
}
