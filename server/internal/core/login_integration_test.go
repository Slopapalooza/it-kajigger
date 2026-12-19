//go:build integration

// Password sign-in limits against a real database (kajigger_features or a kajigger_cr_* copy). The test removes the
// account and audit rows it creates.
package core

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestLoginHoldKeepsKnownAddresses(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	saved := limiter
	limiter = &loginLimiter{fails: map[string][]time.Time{}}
	t.Cleanup(func() { limiter = saved })

	email := "hold." + strconv.FormatInt(time.Now().UnixNano(), 36) + "@example.test"
	hash, err := auth.HashPassword("the right password")
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := a.DB.QueryRow(ctx, `insert into users (email, name, password_hash, role_id)
		values ($1, 'Held Person', $2, (select id from roles where builtin = 'technician')) returning id`, email, hash).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from audit_log where entity_type = 'user' and entity_id = $1`, strconv.FormatInt(id, 10))
		_, _ = a.DB.Exec(ctx, `delete from sessions where user_id = $1`, id)
		_, _ = a.DB.Exec(ctx, `delete from users where id = $1`, id)
	})
	// The technician signed in from 198.51.100.7 last week.
	if _, err := a.DB.Exec(ctx, `insert into audit_log (ts, user_id, user_name, action, entity_type, entity_id, summary, ip)
		values (now() - interval '7 days', $1, 'Held Person', 'login', 'user', $2, 'Signed in', '198.51.100.7')`, id, strconv.FormatInt(id, 10)); err != nil {
		t.Fatal(err)
	}

	try := func(ip, password string) int {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"email":"`+email+`","password":"`+password+`"}`))
		r.RemoteAddr = ip + ":40000"
		w := httptest.NewRecorder()
		httpx.H(m.login)(w, r)
		return w.Code
	}
	for i := range limitPerEmail {
		if code := try("203.0.113."+strconv.Itoa(i+1), "a wrong password"); code != 401 {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if code := try("203.0.113.200", "the right password"); code != 429 {
		t.Fatalf("a new address signed in to a held account: %d", code)
	}
	if code := try("198.51.100.7", "the right password"); code != 200 {
		t.Fatalf("the technician's usual address was locked out: %d", code)
	}
	var holds int
	if err := a.DB.QueryRow(ctx, `select count(*) from audit_log where action = 'login_held' and entity_id = $1`, strconv.FormatInt(id, 10)).Scan(&holds); err != nil || holds != 1 {
		t.Fatalf("%d hold entries in the audit log, want 1 (%v)", holds, err)
	}
	// An address longer than any real one is refused without being kept.
	long := strings.Repeat("x", 300) + "@example.test"
	r := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"email":"`+long+`","password":"x"}`))
	w := httptest.NewRecorder()
	httpx.H(m.login)(w, r)
	if w.Code != 401 {
		t.Fatalf("long address: %d", w.Code)
	}
	for k := range limiter.fails {
		if strings.Contains(k, long) {
			t.Fatal("the long address was kept in the limiter")
		}
	}
}
