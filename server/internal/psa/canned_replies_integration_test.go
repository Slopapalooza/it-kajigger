//go:build integration

package psa

import (
	"bytes"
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
)

// TestCannedReplies drives the canned reply endpoints as two technicians: one who only works on tickets and a
// service desk lead with canned_replies.manage.
func TestCannedReplies(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a kajigger_features database (or add application_name=kajigger_features)")
	}
	ctx, a := context.Background(), testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	clientID := testClient(t)
	var otherClient int64
	if err := a.DB.QueryRow(ctx, `select id from clients where id <> $1 order by id limit 1`, clientID).Scan(&otherClient); err != nil {
		t.Skipf("needs two clients: %v", err)
	}

	stamp := time.Now().Format("150405.000000")
	newUser := func(name string) *auth.User {
		u := &auth.User{Name: name, Email: "canned-" + name + "-" + stamp + "@example.test", AllClients: true, Perms: map[string]bool{"tickets.view": true, "tickets.edit": true}}
		if err := a.DB.QueryRow(ctx, `insert into users (email, name, password_hash, role_id)
			values ($1, $2, 'x', (select id from roles where builtin = 'technician')) returning id`, u.Email, u.Name).Scan(&u.ID); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.DB.Exec(ctx, `delete from users where id = $1`, u.ID) })
		return u
	}
	tech := newUser("Taylor Tech")
	lead := newUser("Lee Lead")
	lead.Perms[PermManageCanned] = true

	var contactID int64
	if err := a.DB.QueryRow(ctx, `insert into contacts (client_id, name, email) values ($1, 'Pat Q Contact', $2) returning id`,
		clientID, "pat-"+stamp+"@example.test").Scan(&contactID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.DB.Exec(ctx, `delete from contacts where id = $1`, contactID) })
	ticketID, number, err := CreateTicket(ctx, a, TicketInput{ClientID: clientID, ContactID: contactID, Subject: "Canned reply test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.DB.Exec(ctx, `delete from tickets where id = $1`, ticketID) })

	m := newModule(a)
	router := chi.NewRouter()
	router.Route("/canned-replies", m.cannedRoutes)
	call := func(u *auth.User, method, path string, body any) (int, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf).WithContext(auth.WithUser(ctx, u))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	idOf := func(row map[string]any) int64 { return int64(row["id"].(float64)) }
	var created []int64
	t.Cleanup(func() {
		for _, id := range created {
			a.DB.Exec(ctx, `delete from canned_replies where id = $1`, id)
		}
	})
	create := func(u *auth.User, body map[string]any, want int) map[string]any {
		t.Helper()
		code, row := call(u, "POST", "/canned-replies", body)
		if code != want {
			t.Fatalf("create %v as %s: status %d (%v), want %d", body["name"], u.Name, code, row, want)
		}
		if code == http.StatusCreated {
			created = append(created, idOf(row))
		}
		return row
	}

	// Personal and shared replies, and who may create them.
	personal := create(tech, map[string]any{"name": "Itest personal " + stamp, "body": "Hi {{contact.first_name}},\n\nLooking at {{ticket.number}} now.\n\n{{technician.first_name}}  \n"}, http.StatusCreated)
	if personal["shared"] != false || personal["can_edit"] != true || personal["owner_name"] != tech.Name {
		t.Errorf("personal reply: %v", personal)
	}
	if personal["body"] != "Hi {{contact.first_name}},\n\nLooking at {{ticket.number}} now.\n\n{{technician.first_name}}" {
		t.Errorf("trailing space not trimmed from the body: %q", personal["body"])
	}
	create(tech, map[string]any{"name": "Itest shared by tech", "body": "x", "shared": true}, http.StatusForbidden)
	create(lead, map[string]any{"name": "Itest typo", "body": "Hi {{contact.firstname}}", "shared": true}, http.StatusBadRequest)
	create(lead, map[string]any{"name": " ", "body": "x"}, http.StatusBadRequest)
	create(lead, map[string]any{"name": "Itest no body", "body": "  "}, http.StatusBadRequest)
	shared := create(lead, map[string]any{"name": "Itest shared " + stamp, "category": "Itest", "body": "{{client.name}} / {{ticket.subject}} / {{ticket.category}}", "shared": true}, http.StatusCreated)
	other := create(lead, map[string]any{"name": "Itest other client " + stamp, "body": "x", "shared": true, "client_id": otherClient}, http.StatusCreated)
	if other["client_name"] == nil {
		t.Errorf("client-scoped reply has no client_name: %v", other)
	}

	// Visibility: shared replies and your own personal ones.
	names := func(u *auth.User, query string) map[string]bool {
		code, out := call(u, "GET", "/canned-replies?limit=1000&q=Itest&"+query, nil)
		if code != http.StatusOK {
			t.Fatalf("list as %s: %d %v", u.Name, code, out)
		}
		got := map[string]bool{}
		for _, it := range out["items"].([]any) {
			got[it.(map[string]any)["name"].(string)] = true
		}
		return got
	}
	if got := names(tech, ""); !got[personal["name"].(string)] || !got[shared["name"].(string)] {
		t.Errorf("technician's list misses their own or the shared reply: %v", got)
	}
	if got := names(lead, ""); got[personal["name"].(string)] {
		t.Error("another technician's personal reply is listed")
	}
	if got := names(tech, "scope=personal"); got[shared["name"].(string)] || !got[personal["name"].(string)] {
		t.Errorf("scope=personal: %v", got)
	}
	if got := names(tech, "client_id="+itoa64(clientID)+"&include_global=1"); got[other["name"].(string)] || !got[shared["name"].(string)] {
		t.Errorf("picker list for the ticket's client: %v", got)
	}

	// Changes: only the owner edits a personal reply; shared ones need the permission.
	if code, _ := call(lead, "PATCH", "/canned-replies/"+itoa64(idOf(personal)), map[string]any{"name": "taken"}); code != http.StatusNotFound {
		t.Errorf("editing another technician's personal reply: %d, want 404", code)
	}
	if code, _ := call(tech, "PATCH", "/canned-replies/"+itoa64(idOf(shared)), map[string]any{"name": "taken"}); code != http.StatusForbidden {
		t.Errorf("editing a shared reply without the permission: %d, want 403", code)
	}
	code, row := call(tech, "GET", "/canned-replies/"+itoa64(idOf(shared)), nil)
	if code != http.StatusOK || row["can_edit"] != false {
		t.Errorf("shared reply as technician: %d can_edit=%v", code, row["can_edit"])
	}
	if code, row := call(tech, "PATCH", "/canned-replies/"+itoa64(idOf(personal)), map[string]any{"shared": true}); code != http.StatusForbidden {
		t.Errorf("sharing a personal reply without the permission: %d %v", code, row)
	}
	if code, row := call(lead, "PATCH", "/canned-replies/"+itoa64(idOf(shared)), map[string]any{"category": nil}); code != http.StatusOK || row["category"] != nil {
		t.Errorf("clearing the category: %d %v", code, row)
	}

	// Rendering fills the placeholders from the ticket and counts the use.
	code, out := call(tech, "POST", "/canned-replies/"+itoa64(idOf(personal))+"/render", map[string]any{"ticket_id": ticketID})
	if want := "Hi Pat,\n\nLooking at #" + itoa64(number) + " now.\n\nTaylor"; code != http.StatusOK || out["body"] != want {
		t.Errorf("render: %d %q, want %q", code, out["body"], want)
	}
	code, out = call(tech, "POST", "/canned-replies/"+itoa64(idOf(shared))+"/render", map[string]any{"ticket_id": ticketID})
	if code != http.StatusOK || len(out["missing"].([]any)) != 1 || out["missing"].([]any)[0] != "ticket.category" {
		t.Errorf("render with an empty value: %d %v", code, out)
	}
	var uses int
	_ = a.DB.QueryRow(ctx, `select use_count from canned_replies where id = $1`, idOf(personal)).Scan(&uses)
	if uses != 1 {
		t.Errorf("use_count = %d, want 1", uses)
	}
	if code, _ := call(tech, "POST", "/canned-replies/"+itoa64(idOf(other))+"/render", map[string]any{"ticket_id": ticketID}); code != http.StatusBadRequest {
		t.Errorf("rendering another client's reply on this ticket: %d, want 400", code)
	}
	if code, _ := call(tech, "POST", "/canned-replies/"+itoa64(idOf(personal))+"/render", map[string]any{}); code != http.StatusBadRequest {
		t.Errorf("render without a ticket: %d, want 400", code)
	}

	// Archive and restore, with audit entries.
	if code, out := call(tech, "DELETE", "/canned-replies/"+itoa64(idOf(personal)), nil); code != http.StatusOK || out["action"] != "archive" {
		t.Fatalf("archive: %d %v", code, out)
	}
	if got := names(tech, ""); got[personal["name"].(string)] {
		t.Error("an archived reply is still listed")
	}
	if got := names(tech, "archived=1"); !got[personal["name"].(string)] {
		t.Error("archived=1 does not list the archived reply")
	}
	if code, _ := call(tech, "POST", "/canned-replies/"+itoa64(idOf(personal))+"/render", map[string]any{"ticket_id": ticketID}); code != http.StatusBadRequest {
		t.Errorf("rendering an archived reply: %d, want 400", code)
	}
	if code, out := call(tech, "POST", "/canned-replies/"+itoa64(idOf(personal))+"/restore", nil); code != http.StatusOK || out["archived_at"] != nil {
		t.Errorf("restore: %d %v", code, out)
	}
	var audits int
	_ = a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'canned reply' and entity_id = $1`, itoa64(idOf(personal))).Scan(&audits)
	if audits != 3 {
		t.Errorf("%d audit entries for create, archive, restore; want 3", audits)
	}
	t.Cleanup(func() {
		a.DB.Exec(ctx, `delete from audit_log where entity_type = 'canned reply' and user_id in ($1, $2)`, tech.ID, lead.ID)
	})
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }
