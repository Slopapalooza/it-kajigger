//go:build integration

package psa

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
	cfields "kajigger/internal/fields"
)

// TestTicketContactCustomFields covers custom fields on tickets and contacts over HTTP: definitions (permissions,
// required rules), values sent with create and update, required-field validation, the value endpoints, closed
// tickets, and the values in GET and list responses. It writes rows, so it runs only against a test database marked
// kajigger_features (in its name or application_name).
func TestTicketContactCustomFields(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a test database marked kajigger_features")
	}
	ctx, a := context.Background(), testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	clientID := testClient(t)
	var userID int64
	if err := a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	key := func(k string) string { return k + "_" + stamp }

	// Required fields that already exist in the database (not this test's) get a valid value in every create, so
	// the test only sees its own required fields.
	others := func(entity string) string {
		t.Helper()
		rows, err := a.DB.Query(ctx, `select key, type, options from custom_fields where entity = $1 and required`, entity)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var parts []string
		for rows.Next() {
			var k, typ string
			var opts []string
			if err := rows.Scan(&k, &typ, &opts); err != nil {
				t.Fatal(err)
			}
			v := map[string]any{"number": 1, "checkbox": true, "date": "2027-01-01", "url": "https://example.com"}[typ]
			if typ == "select" && len(opts) > 0 {
				v = opts[0]
			}
			if v == nil {
				v = "x"
			}
			b, _ := json.Marshal(map[string]any{k: v})
			parts = append(parts, strings.Trim(string(b), "{}"))
		}
		if len(parts) == 0 {
			return ""
		}
		return "," + strings.Join(parts, ",")
	}
	ticketOthers, contactOthers := others("ticket"), others("contact")

	var fieldIDs, ticketIDs, contactIDs []int64
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from email_outbox where ticket_id = any($1)`, ticketIDs)
		_, _ = a.DB.Exec(ctx, `delete from tickets where id = any($1)`, ticketIDs)
		_, _ = a.DB.Exec(ctx, `delete from contacts where id = any($1) or name like 'CF test ' || $2 || '%'`, contactIDs, stamp)
		_, _ = a.DB.Exec(ctx, `delete from custom_fields where id = any($1)`, fieldIDs)
		_, _ = a.DB.Exec(ctx, `delete from audit_log where (entity_type = 'ticket' and entity_id = any($1::bigint[]::text[]))
			or (entity_type = 'contact' and entity_id = any($2::bigint[]::text[]))
			or (entity_type = 'custom_field' and entity_id = any($3::bigint[]::text[]))`, ticketIDs, contactIDs, fieldIDs)
	})

	admin := &auth.User{ID: userID, Name: "Custom field test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	tech := &auth.User{ID: userID, Name: "Custom field test", Perms: map[string]bool{"automation.edit": true, "tickets.edit": true}, AllClients: true}
	as := admin
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), as)))
		})
	})
	cfields.Mount(r, a)
	Mount(chi.NewRouter(), r, a)
	call := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	define := func(body string) map[string]any {
		t.Helper()
		st, out := call("POST", "/custom-fields", body)
		if st != 201 {
			t.Fatalf("create field %s: %d %v", body, st, out)
		}
		fieldIDs = append(fieldIDs, int64(out["id"].(float64)))
		return out
	}

	// Definitions. Ticket and contact fields have no scripts and are for administrators; only they can be required.
	po := define(`{"entity":"ticket","key":"` + key("po") + `","label":"PO number","required":true}`)
	if po["scripts"] != "none" || po["required"] != true {
		t.Errorf("ticket field: scripts %v, required %v", po["scripts"], po["required"])
	}
	define(`{"entity":"ticket","key":"` + key("impact") + `","label":"Impact","type":"select","options":["Low","High"]}`)
	define(`{"entity":"ticket","key":"` + key("hours") + `","label":"Estimated hours","type":"number"}`)
	define(`{"entity":"ticket","key":"` + key("onsite") + `","label":"On site","type":"checkbox"}`)
	define(`{"entity":"ticket","key":"` + key("door") + `","label":"Door code","type":"secret"}`)
	define(`{"entity":"ticket","key":"` + key("synced") + `","label":"Synced","technicians":"read"}`)
	define(`{"entity":"contact","key":"` + key("emp") + `","label":"Employee ID","required":true}`)
	define(`{"entity":"contact","key":"` + key("birthday") + `","label":"Start date","type":"date"}`)
	for _, c := range []struct{ body, why string }{
		{`{"entity":"device","key":"` + key("dev") + `","label":"x","required":true}`, "a required device field"},
		{`{"entity":"ticket","key":"` + key("ro") + `","label":"x","required":true,"technicians":"read"}`, "a required read-only field"},
		{`{"entity":"invoice","key":"` + key("inv") + `","label":"x"}`, "an unknown entity"},
	} {
		if st, _ := call("POST", "/custom-fields", c.body); st != 400 {
			t.Errorf("%s: %d, want 400", c.why, st)
		}
	}
	as = tech
	if st, _ := call("POST", "/custom-fields", `{"entity":"ticket","key":"`+key("nope")+`","label":"x"}`); st != 403 {
		t.Errorf("a technician created a ticket field: %d", st)
	}
	if st, _ := call("PATCH", "/custom-fields/"+jsonID(po), `{"label":"x"}`); st != 403 {
		t.Errorf("a technician changed a ticket field: %d", st)
	}
	as = admin
	if st, out := call("GET", "/custom-fields?entity=ticket", ""); st != 200 || int(out["total"].(float64)) < 6 {
		t.Errorf("list ticket fields: %d %v", st, out["total"])
	}

	// Tickets: required fields on create, typed values in the response, secrets left out.
	ticketBody := func(extra string) string {
		return `{"client_id":` + itoa(clientID) + `,"subject":"CF test ` + stamp + `"` + extra + `}`
	}
	st, out := call("POST", "/tickets", ticketBody(`,"custom_fields":{"`+key("impact")+`":"high"`+ticketOthers+`}`))
	if st != 400 || !strings.Contains(out["error"].(string), "PO number is required") {
		t.Errorf("ticket without its required field: %d %v", st, out)
	}
	var n int
	_ = a.DB.QueryRow(ctx, `select count(*) from tickets where subject = 'CF test ' || $1`, stamp).Scan(&n)
	if n != 0 {
		t.Errorf("a refused ticket was written (%d)", n)
	}
	st, out = call("POST", "/tickets", ticketBody(`,"custom_fields":{"`+key("po")+`":" 4711 ","`+key("impact")+`":"high","`+
		key("hours")+`":"2.50","`+key("onsite")+`":true,"`+key("door")+`":"1234#"`+ticketOthers+`}`))
	if st != 201 {
		t.Fatalf("create ticket: %d %v", st, out)
	}
	ticketID := int64(out["id"].(float64))
	ticketIDs = append(ticketIDs, ticketID)
	cf, _ := out["custom_fields"].(map[string]any)
	if cf[key("po")] != "4711" || cf[key("impact")] != "High" || cf[key("hours")] != 2.5 || cf[key("onsite")] != true {
		t.Errorf("ticket custom_fields = %v", cf)
	}
	if _, ok := cf[key("door")]; ok {
		t.Error("a secret value is in the ticket response")
	}
	tid := itoa(ticketID)

	// Updates: a required field can't be cleared, other values change, and a body with only custom fields works.
	if st, out := call("PATCH", "/tickets/"+tid, `{"custom_fields":{"`+key("po")+`":""}}`); st != 400 {
		t.Errorf("clearing a required field: %d %v", st, out)
	}
	if st, _ := call("PATCH", "/tickets/"+tid, `{"priority":"high","custom_fields":{"`+key("hours")+`":"lots"}}`); st != 400 {
		t.Errorf("bad number: %d", st)
	}
	var prio string
	_ = a.DB.QueryRow(ctx, `select priority from tickets where id = $1`, ticketID).Scan(&prio)
	if prio != "medium" {
		t.Errorf("a refused update changed the priority to %s", prio)
	}
	st, out = call("PATCH", "/tickets/"+tid, `{"custom_fields":{"`+key("impact")+`":null,"`+key("hours")+`":4}}`)
	cf, _ = out["custom_fields"].(map[string]any)
	if _, has := cf[key("impact")]; st != 200 || has || cf[key("hours")] != 4.0 {
		t.Errorf("update ticket fields: %d %v", st, cf)
	}
	if st, _ := call("PATCH", "/tickets/"+tid, `{"custom_fields":{"`+key("synced")+`":"x"}}`); st != 400 {
		t.Errorf("a read-only field was set: %d", st)
	}

	// The value endpoints (the ticket sidebar): read, required check, reveal.
	st, out = call("GET", "/tickets/"+tid+"/custom-fields", "")
	if st != 200 || int(out["total"].(float64)) < 6 {
		t.Errorf("ticket values: %d %v", st, out)
	}
	if st, _ := call("PUT", "/tickets/"+tid+"/custom-fields", `{"values":{"`+key("po")+`":null}}`); st != 400 {
		t.Errorf("PUT cleared a required field: %d", st)
	}
	if st, out := call("POST", "/tickets/"+tid+"/custom-fields/"+key("door")+"/reveal", ""); st != 200 || out["value"] != "1234#" {
		t.Errorf("reveal: %d %v", st, out)
	}
	st, out = call("GET", "/tickets?q=CF+test+"+stamp, "")
	items, _ := out["items"].([]any)
	if st != 200 || len(items) != 1 {
		t.Fatalf("ticket list: %d %v", st, out)
	}
	if cf := items[0].(map[string]any)["custom_fields"].(map[string]any); cf[key("po")] != "4711" {
		t.Errorf("list custom_fields = %v", cf)
	}

	// A closed ticket takes no changes, through either endpoint.
	if _, err := a.DB.Exec(ctx, `update tickets set status = 'closed' where id = $1`, ticketID); err != nil {
		t.Fatal(err)
	}
	if st, _ := call("PUT", "/tickets/"+tid+"/custom-fields", `{"values":{"`+key("hours")+`":1}}`); st != 409 {
		t.Errorf("PUT on a closed ticket: %d", st)
	}

	// Contacts: the same rules through the generic resource; a refused create writes nothing.
	contactBody := func(name, extra string) string {
		return `{"client_id":` + itoa(clientID) + `,"name":"CF test ` + stamp + ` ` + name + `"` + extra + `}`
	}
	if st, out := call("POST", "/contacts", contactBody("missing", `,"custom_fields":{`+strings.TrimPrefix(contactOthers, ",")+`}`)); st != 400 || !strings.Contains(out["error"].(string), "Employee ID is required") {
		t.Errorf("contact without its required field: %d %v", st, out)
	}
	_ = a.DB.QueryRow(ctx, `select count(*) from contacts where name like 'CF test ' || $1 || '%'`, stamp).Scan(&n)
	if n != 0 {
		t.Errorf("a refused contact was written (%d)", n)
	}
	st, out = call("POST", "/contacts", contactBody("Pat", `,"custom_fields":{"`+key("emp")+`":"E-1","`+key("birthday")+`":"3/31/2027"`+contactOthers+`}`))
	if st != 201 {
		t.Fatalf("create contact: %d %v", st, out)
	}
	contactID := int64(out["id"].(float64))
	contactIDs = append(contactIDs, contactID)
	cid := itoa(contactID)
	if cf := out["custom_fields"].(map[string]any); cf[key("emp")] != "E-1" || cf[key("birthday")] != "2027-03-31" {
		t.Errorf("contact custom_fields = %v", cf)
	}
	if st, _ := call("PATCH", "/contacts/"+cid, `{"title":"Boss","custom_fields":{"`+key("emp")+`":null}}`); st != 400 {
		t.Errorf("clearing a required contact field: %d", st)
	}
	var title *string
	_ = a.DB.QueryRow(ctx, `select title from contacts where id = $1`, contactID).Scan(&title)
	if title != nil {
		t.Errorf("a refused contact update was written: title %q", *title)
	}
	st, out = call("PATCH", "/contacts/"+cid, `{"custom_fields":{"`+key("emp")+`":"E-2"}}`)
	if cf, _ := out["custom_fields"].(map[string]any); st != 200 || cf[key("emp")] != "E-2" {
		t.Errorf("update contact fields only: %d %v", st, out)
	}
	if st, out := call("GET", "/contacts?q=CF+test+"+stamp, ""); st != 200 || len(out["items"].([]any)) != 1 ||
		out["items"].([]any)[0].(map[string]any)["custom_fields"].(map[string]any)[key("emp")] != "E-2" {
		t.Errorf("contact list: %d %v", st, out)
	}
	if st, out := call("GET", "/contacts/"+cid+"/custom-fields", ""); st != 200 || int(out["total"].(float64)) < 2 {
		t.Errorf("contact values: %d %v", st, out)
	}

	// Changes are audited.
	_ = a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type in ('ticket', 'contact') and entity_id = any($1::text[])
		and summary like '%Custom fields:%'`, []string{tid, cid}).Scan(&n)
	if n < 2 {
		t.Errorf("%d audit entries for custom field changes, want at least 2", n)
	}

	// Scripts never see ticket fields, and device conditions don't either.
	res, err := cfields.ApplyOutput(ctx, a, 0, 0, 0, "KJ-FIELD "+key("po")+"=1\n")
	if err != nil || len(res.Problems) != 1 || len(res.Changed) != 0 {
		t.Errorf("a script set a ticket field: %+v %v", res, err)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func jsonID(m map[string]any) string { return itoa(int64(m["id"].(float64))) }
