//go:build integration

// Audit entries for technician changes, against a real database (kajigger_features or a kajigger_cr_* copy). The
// test removes the account, client, and audit rows it creates.
package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestUserAuditNamesChanges(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	admin := &auth.User{ID: 0, Name: "Test Admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true, Role: "admin"}

	var clientID int64
	if err := a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Audit Client "+stamp).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	email := "audit." + stamp + "@example.test"
	var id int64
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'user' and entity_id = $1`, strconv.FormatInt(id, 10))
		_, _ = a.DB.Exec(ctx, `delete from users where id = $1`, id)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	call := func(method, path, body string, h func(w http.ResponseWriter, r *http.Request) error, idParam string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		rc := chi.NewRouteContext()
		if idParam != "" {
			rc.URLParams.Add("id", idParam)
		}
		r = r.WithContext(context.WithValue(auth.WithUser(r.Context(), admin), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		httpx.H(h)(w, r)
		return w.Code
	}
	if st := call("POST", "/api/v1/users", `{"name":"Audit Person","email":"`+email+`","password":"a long enough password","role":"technician","client_access":"selected","client_ids":[`+strconv.FormatInt(clientID, 10)+`]}`, m.createUser, ""); st != 201 {
		t.Fatalf("create: %d", st)
	}
	if err := a.DB.QueryRow(ctx, `select id from users where email = $1`, email).Scan(&id); err != nil {
		t.Fatal(err)
	}
	newEmail := "moved." + stamp + "@example.test"
	if st := call("PATCH", "/api/v1/users/x", `{"email":"`+newEmail+`","client_access":"all"}`, m.updateUser, strconv.FormatInt(id, 10)); st != 200 {
		t.Fatalf("update: %d", st)
	}
	rows, err := a.DB.Query(ctx, `select summary from audit_log where entity_type = 'user' and entity_id = $1 order by id`, strconv.FormatInt(id, 10))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		got = append(got, s)
	}
	want := []string{
		"Audit Person (" + email + "): role Technician, clients " + strconv.FormatInt(clientID, 10),
		"Updated user: email " + email + " → " + newEmail + ", client access selected → all",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
