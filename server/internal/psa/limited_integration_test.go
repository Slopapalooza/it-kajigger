//go:build integration

package psa

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/mail"
)

// apiHarness serves the PSA routes behind the access middleware, as the server does, signed in as user.
type apiHarness struct {
	t      *testing.T
	router chi.Router
	user   *auth.User
}

func newAPIHarness(t *testing.T) *apiHarness {
	t.Helper()
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database")
	}
	if err := db.Migrate(context.Background(), testApp.DB); err != nil {
		t.Fatal(err)
	}
	h := &apiHarness{t: t, router: chi.NewRouter()}
	h.router.Route("/api/v1", func(api chi.Router) {
		pub := chi.NewRouter()
		api.Group(func(priv chi.Router) {
			priv.Use(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), h.user)))
				})
			})
			priv.Use(access.Middleware(testApp.DB))
			Mount(pub, priv, testApp)
		})
	})
	return h
}

// do sends a JSON request (body "" for none) and returns the status and the decoded answer.
func (h *apiHarness) do(u *auth.User, method, path, body string) (int, map[string]any) {
	h.t.Helper()
	h.user = u
	req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// upload posts a file to /files with the given form fields.
func (h *apiHarness) upload(u *auth.User, fields map[string]string) (int, map[string]any) {
	h.t.Helper()
	h.user = u
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", "note.txt")
	_, _ = fw.Write([]byte("hello " + time.Now().String()))
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/v1/files", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// A technician limited to selected clients reads global articles, shared vendors, global folders, and general files,
// but may not create, change, or delete them: they belong to every client.
func TestLimitedTechnicianGlobalRecords(t *testing.T) {
	h := newAPIHarness(t)
	ctx := context.Background()
	a := testApp
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, vendorID, folderID, docID, techID int64
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Limited "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `insert into vendors (name) values ($1) returning id`, "Shared vendor "+stamp).Scan(&vendorID))
	must(a.DB.QueryRow(ctx, `insert into folders (name, kind) values ($1, 'file') returning id`, "Global folder "+stamp).Scan(&folderID))
	must(a.DB.QueryRow(ctx, `insert into documents (title, content, portal_visible) values ($1, 'Steps', true) returning id`, "Global article "+stamp).Scan(&docID))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&techID))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from files where client_id = $1 or folder_id = $2 or (entity_type = 'document' and entity_id = $3)`, clientID, folderID, docID)
		_, _ = a.DB.Exec(ctx, `delete from vendors where id = $1 or client_id = $2 or name like $3`, vendorID, clientID, "%"+stamp)
		_, _ = a.DB.Exec(ctx, `delete from folders where id = $1 or client_id = $2 or name like $3`, folderID, clientID, "%"+stamp)
		_, _ = a.DB.Exec(ctx, `delete from documents where id = $1 or client_id = $2 or title like $3`, docID, clientID, "%"+stamp)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	perms := map[string]bool{"docs.view": true, "docs.edit": true, "tickets.view": true, "tickets.edit": true}
	limited := &auth.User{ID: techID, Name: "Limited", Role: "technician", Perms: perms, ClientIDs: []int64{clientID}}
	everyone := &auth.User{ID: techID, Name: "All clients", Role: "technician", Perms: perms, AllClients: true}

	// Reads stay open.
	for _, path := range []string{fmt.Sprintf("/vendors/%d", vendorID), fmt.Sprintf("/folders/%d", folderID), fmt.Sprintf("/documents/%d", docID)} {
		if st, _ := h.do(limited, "GET", path, ""); st != 200 {
			t.Errorf("limited GET %s: %d", path, st)
		}
	}
	// Writes to the global records are refused.
	for _, c := range []struct{ method, path, body string }{
		{"PATCH", fmt.Sprintf("/vendors/%d", vendorID), `{"notes":"changed"}`},
		{"DELETE", fmt.Sprintf("/vendors/%d", vendorID), ""},
		{"PATCH", fmt.Sprintf("/folders/%d", folderID), `{"name":"renamed"}`},
		{"DELETE", fmt.Sprintf("/folders/%d", folderID), ""},
		{"PATCH", fmt.Sprintf("/documents/%d", docID), `{"content":"phishing link"}`},
		{"DELETE", fmt.Sprintf("/documents/%d?permanent=1", docID), ""},
		{"POST", "/vendors", `{"name":"New shared ` + stamp + `"}`},
		{"POST", "/folders", `{"name":"New global ` + stamp + `","kind":"file"}`},
		{"POST", "/documents", `{"title":"New global ` + stamp + `","portal_visible":true}`},
	} {
		if st, out := h.do(limited, c.method, c.path, c.body); st != 403 {
			t.Errorf("limited %s %s: %d %v, want 403", c.method, c.path, st, out)
		}
	}
	if st, _ := h.upload(limited, map[string]string{"folder_id": fmt.Sprint(folderID)}); st != 403 {
		t.Errorf("limited upload into a global folder: %d", st)
	}
	if st, _ := h.upload(limited, map[string]string{"entity_type": "document", "entity_id": fmt.Sprint(docID)}); st != 403 {
		t.Errorf("limited upload onto a global article: %d", st)
	}
	if st, _ := h.upload(limited, map[string]string{}); st != 403 {
		t.Errorf("limited upload of a general file: %d", st)
	}
	// Their own client's records work as before.
	if st, out := h.do(limited, "POST", "/vendors", fmt.Sprintf(`{"name":"Client vendor %s","client_id":%d}`, stamp, clientID)); st != 201 {
		t.Errorf("limited create a client vendor: %d %v", st, out)
	}
	if st, out := h.upload(limited, map[string]string{"client_id": fmt.Sprint(clientID)}); st != 201 {
		t.Errorf("limited upload to their client: %d %v", st, out)
	}
	// A technician with every client still manages global records.
	if st, out := h.do(everyone, "PATCH", fmt.Sprintf("/vendors/%d", vendorID), `{"notes":"changed"}`); st != 200 {
		t.Errorf("all-clients PATCH vendor: %d %v", st, out)
	}
	if st, out := h.do(everyone, "POST", "/vendors", `{"name":"Shared again `+stamp+`"}`); st != 201 {
		t.Errorf("all-clients create a shared vendor: %d %v", st, out)
	}
}

// Files follow the permission of what they belong to: ticket attachments need tickets, every other file documentation.
func TestFilePermissionsByKind(t *testing.T) {
	h := newAPIHarness(t)
	ctx := context.Background()
	a := testApp
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, ticketID, techID int64
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "File perms "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `insert into tickets (client_id, subject) values ($1, 'Attachment test') returning id`, clientID).Scan(&ticketID))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&techID))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from files where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from tickets where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	docFile, err := SaveFile(ctx, a, FileInput{ClientID: clientID, Name: "network-diagram.txt", Content: strings.NewReader("doc " + stamp)})
	must(err)
	ticketFile, err := SaveFile(ctx, a, FileInput{ClientID: clientID, EntityType: "ticket", EntityID: ticketID, Name: "screenshot.txt", Content: strings.NewReader("ticket " + stamp)})
	must(err)
	tickets := &auth.User{ID: techID, Name: "Tickets only", Role: "technician", AllClients: true, Perms: map[string]bool{"tickets.view": true, "tickets.edit": true}}
	docs := &auth.User{ID: techID, Name: "Docs only", Role: "technician", AllClients: true, Perms: map[string]bool{"docs.view": true, "docs.edit": true}}

	list := func(u *auth.User) string {
		t.Helper()
		st, out := h.do(u, "GET", fmt.Sprintf("/files?client_id=%d", clientID), "")
		if st != 200 {
			t.Fatalf("list: %d", st)
		}
		return fmt.Sprint(out["items"])
	}
	if l := list(tickets); strings.Contains(l, "network-diagram") || !strings.Contains(l, "screenshot") {
		t.Errorf("tickets-only list: %s", l)
	}
	if l := list(docs); !strings.Contains(l, "network-diagram") || strings.Contains(l, "screenshot") {
		t.Errorf("docs-only list: %s", l)
	}
	for _, c := range []struct {
		u    *auth.User
		file int64
		want int
	}{{tickets, docFile, 403}, {tickets, ticketFile, 200}, {docs, ticketFile, 403}, {docs, docFile, 200}} {
		if st, _ := h.do(c.u, "GET", fmt.Sprintf("/files/%d/download", c.file), ""); st != c.want {
			t.Errorf("%s download file %d: %d, want %d", c.u.Name, c.file, st, c.want)
		}
	}
	if st, _ := h.do(tickets, "PATCH", fmt.Sprintf("/files/%d", docFile), `{"name":"renamed.txt"}`); st != 403 {
		t.Errorf("tickets-only rename of a documentation file: %d", st)
	}
	if st, _ := h.do(docs, "DELETE", fmt.Sprintf("/files/%d", ticketFile), ""); st != 403 {
		t.Errorf("docs-only delete of a ticket attachment: %d", st)
	}
	if st, _ := h.upload(docs, map[string]string{"entity_type": "ticket", "entity_id": fmt.Sprint(ticketID)}); st != 403 {
		t.Errorf("docs-only upload to a ticket: %d", st)
	}
	if st, _ := h.upload(tickets, map[string]string{"client_id": fmt.Sprint(clientID)}); st != 403 {
		t.Errorf("tickets-only upload of a documentation file: %d", st)
	}
	if st, out := h.upload(tickets, map[string]string{"entity_type": "ticket", "entity_id": fmt.Sprint(ticketID), "internal": "true"}); st != 201 || out["internal"] != true {
		t.Errorf("tickets-only internal attachment: %d %v", st, out)
	}
}

// A ticket without a client is closed to a technician limited to some clients, on the time routes too; their own
// internal time (no ticket, no client) keeps working.
func TestLimitedTechnicianTimeOnClientlessTickets(t *testing.T) {
	h := newAPIHarness(t)
	ctx := context.Background()
	a := testApp
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, ticketID, techID, otherEntry int64
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Time limited "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `insert into tickets (subject) values ($1) returning id`, "Unknown sender "+stamp).Scan(&ticketID))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&techID))
	must(a.DB.QueryRow(ctx, `insert into time_entries (user_id, ticket_id, minutes, notes) values ($1, $2, 5, $3) returning id`, techID, ticketID, "clientless "+stamp).Scan(&otherEntry))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from time_entries where ticket_id = $1 or notes like $2`, ticketID, "%"+stamp)
		_, _ = a.DB.Exec(ctx, `delete from timers where user_id = $1`, techID)
		_, _ = a.DB.Exec(ctx, `delete from tickets where id = $1`, ticketID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	limited := &auth.User{ID: techID, Name: "Limited", Role: "technician", ClientIDs: []int64{clientID},
		Perms: map[string]bool{"tickets.view": true, "tickets.edit": true}}

	if st, out := h.do(limited, "POST", "/time", fmt.Sprintf(`{"ticket_id":%d,"minutes":1}`, ticketID)); st != 403 {
		t.Errorf("log time on a ticket without a client: %d %v", st, out)
	}
	if st, out := h.do(limited, "POST", "/time/timer/start", fmt.Sprintf(`{"ticket_id":%d}`, ticketID)); st != 403 {
		t.Errorf("start a timer on a ticket without a client: %d %v", st, out)
	}
	st, out := h.do(limited, "GET", "/time?q="+stamp+"&limit=200", "")
	if st != 200 || strings.Contains(fmt.Sprint(out["items"]), "clientless") {
		t.Errorf("time list shows time on a ticket without a client: %d %v", st, out["items"])
	}
	if st, out := h.do(limited, "POST", "/time", `{"minutes":15,"notes":"internal `+stamp+`"}`); st != 201 {
		t.Errorf("internal time: %d %v", st, out)
	}
	if st, out := h.do(limited, "POST", "/time", fmt.Sprintf(`{"client_id":%d,"minutes":15,"notes":"client %s"}`, clientID, stamp)); st != 201 {
		t.Errorf("time for their client: %d %v", st, out)
	}
}

// A technician limited to some clients cannot copy another client's contact address into a client they use: new
// email and portal sign-in from that address would land there.
func TestLimitedTechnicianContactEmailElsewhere(t *testing.T) {
	h := newAPIHarness(t)
	ctx := context.Background()
	a := testApp
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var mine, theirs, techID, own int64
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Mine "+stamp).Scan(&mine))
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Theirs "+stamp).Scan(&theirs))
	jane := "jane" + stamp + "@client-b.test"
	_, err := a.DB.Exec(ctx, `insert into contacts (client_id, name, email) values ($1, 'Jane', $2)`, theirs, jane)
	must(err)
	must(a.DB.QueryRow(ctx, `insert into contacts (client_id, name) values ($1, 'Own') returning id`, mine).Scan(&own))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&techID))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from contacts where client_id in ($1, $2)`, mine, theirs)
		_, _ = a.DB.Exec(ctx, `delete from clients where id in ($1, $2)`, mine, theirs)
	})
	perms := map[string]bool{"docs.view": true, "docs.edit": true}
	limited := &auth.User{ID: techID, Name: "Limited", Role: "technician", ClientIDs: []int64{mine}, Perms: perms}
	everyone := &auth.User{ID: techID, Name: "All clients", Role: "technician", AllClients: true, Perms: perms}

	if st, out := h.do(limited, "POST", "/contacts", fmt.Sprintf(`{"client_id":%d,"name":"Jane copy","email":%q,"is_primary":true}`, mine, strings.ToUpper(jane))); st != 409 {
		t.Errorf("limited copy of another client's address: %d %v", st, out)
	}
	if st, out := h.do(limited, "PATCH", fmt.Sprintf("/contacts/%d", own), fmt.Sprintf(`{"email":%q}`, jane)); st != 409 {
		t.Errorf("limited change to another client's address: %d %v", st, out)
	}
	if st, out := h.do(limited, "PATCH", fmt.Sprintf("/contacts/%d", own), `{"email":"own`+stamp+`@client-a.test"}`); st != 200 {
		t.Errorf("limited ordinary address: %d %v", st, out)
	}
	if st, out := h.do(everyone, "POST", "/contacts", fmt.Sprintf(`{"client_id":%d,"name":"Jane at both","email":%q}`, mine, jane)); st != 201 {
		t.Errorf("all-clients contact of two clients: %d %v", st, out)
	}
	// Now that the address is a contact of two clients, new email from it picks neither.
	m := newModule(a)
	clientID, contactID, err := m.matchClient(ctx, &mail.Inbound{From: jane}, defaultEmailSettings())
	must(err)
	if clientID != nil || contactID != nil {
		t.Errorf("an address in two clients matched client %v contact %v", clientID, contactID)
	}
	clientID, _, err = m.matchClient(ctx, &mail.Inbound{From: "own" + stamp + "@client-a.test"}, defaultEmailSettings())
	must(err)
	if clientID == nil || *clientID != mine {
		t.Errorf("an address in one client matched %v, want %d", clientID, mine)
	}
}

// Project audit entries carry the project's client and name, so the client's audit view shows them.
func TestProjectAuditClient(t *testing.T) {
	h := newAPIHarness(t)
	ctx := context.Background()
	a := testApp
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	var clientID, techID int64
	if err := a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Project audit "+stamp).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	_ = a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&techID)
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from projects where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	admin := &auth.User{ID: techID, Name: "Admin", Role: "admin", AllClients: true, Perms: map[string]bool{auth.Admin: true}}
	st, out := h.do(admin, "POST", "/projects", fmt.Sprintf(`{"client_id":%d,"name":"Migration %s"}`, clientID, stamp))
	if st != 201 && st != 200 {
		t.Fatalf("create project: %d %v", st, out)
	}
	id := int64(out["id"].(float64))
	if st, out := h.do(admin, "DELETE", fmt.Sprintf("/projects/%d", id), ""); st != 200 {
		t.Fatalf("delete project: %d %v", st, out)
	}
	rows, err := a.DB.Query(ctx, `select action, coalesce(client_id, 0), summary from audit_log where entity_type = 'project' and entity_id = $1 order by id`, fmt.Sprint(id))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var action, summary string
		var cid int64
		_ = rows.Scan(&action, &cid, &summary)
		n++
		if cid != clientID || !strings.Contains(summary, "Migration "+stamp) {
			t.Errorf("%s entry: client %d, summary %q", action, cid, summary)
		}
	}
	if n != 2 {
		t.Errorf("%d project audit entries, want 2", n)
	}
}
