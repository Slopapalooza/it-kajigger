//go:build integration

// Creating API keys and changing passwords against a real database (kajigger_features or a kajigger_cr_* copy). The
// test removes the accounts it creates (their keys, sessions, and audit rows go with them).
package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestAPIKeyNeedsIdentity(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)

	newUser := func(email, password string) *auth.User {
		var hash *string
		if password != "" {
			h, err := auth.HashPassword(password)
			if err != nil {
				t.Fatal(err)
			}
			hash = &h
		}
		u := &auth.User{Email: email, Name: "Key Person", Perms: map[string]bool{}, AllClients: true, Role: "technician"}
		if err := a.DB.QueryRow(ctx, `insert into users (email, name, password_hash, role_id)
			values ($1, 'Key Person', $2, (select id from roles where builtin = 'technician')) returning id`, email, hash).Scan(&u.ID); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = a.DB.Exec(ctx, `delete from audit_log where user_id = $1`, u.ID)
			_, _ = a.DB.Exec(ctx, `delete from users where id = $1`, u.ID)
		})
		return u
	}
	session := func(u *auth.User, age time.Duration) string {
		token, hash := auth.NewToken("kjs_")
		if _, err := a.DB.Exec(ctx, `insert into sessions (id, user_id, created_at, expires_at) values ($1, $2, now() - $3::text::interval, now() + interval '1 hour')`,
			hash, u.ID, strconv.Itoa(int(age.Seconds()))+" seconds"); err != nil {
			t.Fatal(err)
		}
		return token
	}
	call := func(h func(http.ResponseWriter, *http.Request) error, u *auth.User, cookie, body string) (int, map[string]any) {
		r := httptest.NewRequest("POST", "/api/v1/x", strings.NewReader(body))
		r = r.WithContext(auth.WithUser(r.Context(), u))
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: auth.CookieName, Value: cookie})
		}
		w := httptest.NewRecorder()
		httpx.H(h)(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	keys := func(u *auth.User) int {
		var n int
		_ = a.DB.QueryRow(ctx, `select count(*) from api_keys where user_id = $1`, u.ID).Scan(&n)
		return n
	}

	pw := newUser("keys.pw."+stamp+"@example.test", "the right password")
	cookie := session(pw, time.Minute)
	if st, out := call(m.createAPIKey, pw, cookie, `{"name":"script"}`); st != 403 || out["code"] != "password_required" {
		t.Fatalf("without a password: %d %v", st, out)
	}
	if st, _ := call(m.createAPIKey, pw, cookie, `{"name":"script","password":"a wrong password"}`); st != 403 {
		t.Fatalf("wrong password: %d", st)
	}
	if st, _ := call(m.createAPIKey, pw, cookie, `{"name":"script","password":"the right password"}`); st != 201 {
		t.Fatalf("right password: %d", st)
	}

	sso := newUser("keys.sso."+stamp+"@example.test", "")
	if st, out := call(m.createAPIKey, sso, session(sso, time.Hour), `{"name":"script"}`); st != 403 || out["code"] != "reauth_required" {
		t.Fatalf("single sign-on an hour ago: %d %v", st, out)
	}
	if st, _ := call(m.createAPIKey, sso, session(sso, time.Minute), `{"name":"script"}`); st != 201 {
		t.Fatalf("single sign-on a minute ago: %d", st)
	}

	// Changing the password revokes the account's keys unless asked to keep them.
	if st, out := call(m.changePassword, pw, cookie, `{"current":"the right password","new":"another good password","keep_api_keys":true}`); st != 200 || keys(pw) != 1 {
		t.Fatalf("keep: %d %v, %d keys", st, out, keys(pw))
	}
	if st, out := call(m.changePassword, pw, cookie, `{"current":"another good password","new":"a third good password"}`); st != 200 || out["api_keys_revoked"] != float64(1) || keys(pw) != 0 {
		t.Fatalf("revoke: %d %v, %d keys", st, out, keys(pw))
	}
}
