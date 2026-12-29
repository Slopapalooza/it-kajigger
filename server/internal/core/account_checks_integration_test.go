//go:build integration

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

// A session does not allow unlimited guesses at the account's password, wherever it is asked for, and another
// account's guesses do not count.
func TestPasswordGuessesInsideASession(t *testing.T) {
	saved := confirmLimiter
	confirmLimiter = &loginLimiter{fails: map[string][]time.Time{}}
	t.Cleanup(func() { confirmLimiter = saved })
	a := testApp(t)
	m := &module{a: a}
	f := newIdentityFixture(t, a)
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	pw, other := f.newUser("guess.pw."+stamp+"@example.test", "the right password"), f.newUser("guess.other."+stamp+"@example.test", "the right password")

	// Right passwords are not counted.
	for range limitPerIP + 1 {
		if st, out := f.call(m.totpDisable, pw, "", `{"password":"the right password"}`); st != 200 {
			t.Fatalf("right password: %d %v", st, out)
		}
	}
	wrong := []func() int{
		func() int {
			st, _ := f.call(m.changePassword, pw, "", `{"current":"wrong","new":"another good password"}`)
			return st
		},
		func() int { st, _ := f.call(m.createAPIKey, pw, "", `{"name":"x","password":"wrong"}`); return st },
		func() int { st, _ := f.call(m.totpSetup, pw, "", `{"password":"wrong"}`); return st },
		func() int { st, _ := f.call(m.totpDisable, pw, "", `{"password":"wrong"}`); return st },
	}
	for i := range limitPerIP {
		if st := wrong[i%len(wrong)](); st == http.StatusTooManyRequests || st < 400 {
			t.Fatalf("wrong password %d: %d", i+1, st)
		}
	}
	for i, try := range wrong {
		if st := try(); st != http.StatusTooManyRequests {
			t.Fatalf("place %d after %d wrong passwords: %d", i, limitPerIP, st)
		}
	}
	if st, _ := f.call(m.changePassword, pw, "", `{"current":"the right password","new":"another good password"}`); st != http.StatusTooManyRequests {
		t.Fatalf("the right password after too many wrong ones: %d", st)
	}
	if st, out := f.call(m.totpDisable, other, "", `{"password":"the right password"}`); st != 200 {
		t.Fatalf("another account: %d %v", st, out)
	}
}

// An API key cannot change the email an account signs in with; the rest of the account's record it can.
func TestAPIKeyCannotChangeAnEmail(t *testing.T) {
	a := testApp(t)
	m := &module{a: a}
	f := newIdentityFixture(t, a)
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	email := "mail." + stamp + "@example.test"
	target := f.newUser(email, "the right password")
	admin := auth.User{Name: "Test Admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true, Role: "admin"}
	patch := func(viaKey bool, body string) int {
		u := admin
		u.ViaAPIKey = viaKey
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", strconv.FormatInt(target.ID, 10))
		r := httptest.NewRequest("PATCH", "/api/v1/users/x", strings.NewReader(body))
		r = r.WithContext(context.WithValue(auth.WithUser(r.Context(), &u), chi.RouteCtxKey, rc))
		w := httptest.NewRecorder()
		httpx.H(m.updateUser)(w, r)
		return w.Code
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `delete from audit_log where entity_type = 'user' and entity_id = $1`, strconv.FormatInt(target.ID, 10))
	})
	stored := func() (name, mail string) {
		if err := a.DB.QueryRow(context.Background(), `select name, email::text from users where id = $1`, target.ID).Scan(&name, &mail); err != nil {
			t.Fatal(err)
		}
		return
	}
	if st := patch(true, `{"name":"Renamed","email":"taken.`+email+`"}`); st != http.StatusForbidden {
		t.Fatalf("an API key changed an email: %d", st)
	}
	if name, mail := stored(); name != "Key Person" || mail != email {
		t.Fatalf("a refused change was stored: %s, %s", name, mail)
	}
	if st := patch(true, `{"name":"Renamed","email":"`+strings.ToUpper(email)+`"}`); st != 200 {
		t.Fatalf("an API key could not rename an account: %d", st)
	}
	if st := patch(false, `{"email":"moved.`+email+`"}`); st != 200 {
		t.Fatalf("a signed-in administrator could not change an email: %d", st)
	}
	if name, mail := stored(); name != "Renamed" || mail != "moved."+email {
		t.Fatalf("stored: %s, %s", name, mail)
	}
}
