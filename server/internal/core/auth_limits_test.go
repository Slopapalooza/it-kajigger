package core

import (
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Attempts from ever-new addresses (made-up X-Forwarded-For values, or many real ones) must not lift the
// per-account limit.
func TestLoginLimiterIgnoresMadeUpAddresses(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}}
	for i := range limitPerEmail {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
		r.RemoteAddr = "10.0.0." + strconv.Itoa(i+1) + ":40000" // a new address each time
		ip, email := loginKeys(r, " Admin@Example.com ")
		if l.blocked(ip, email) {
			t.Fatalf("blocked after %d failures", i)
		}
		l.fail(ip, email)
	}
	r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	r.RemoteAddr = "192.0.2.99:40000"
	if ip, email := loginKeys(r, "admin@example.com"); !l.blocked(ip, email) {
		t.Fatal("the per-account limit did not hold across addresses")
	}
	if ip, email := loginKeys(r, "other@example.com"); l.blocked(ip, email) {
		t.Fatal("another account was blocked")
	}
}

func TestLoginLimiterPerAddress(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}}
	r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	ip, email := loginKeys(r, "a@example.com")
	for range limitPerIP {
		l.fail(ip, email)
	}
	if !l.blocked(ip, email) {
		t.Fatal("five failures from one address did not block it")
	}
}

func TestTwoFactorCodeOnlyOnce(t *testing.T) {
	c := &codeCache{seen: map[string]time.Time{}}
	if !c.first(7, "123456") {
		t.Fatal("first use refused")
	}
	if c.first(7, "123456") {
		t.Fatal("a code was accepted twice")
	}
	if !c.first(8, "123456") {
		t.Fatal("the same digits for another user were refused")
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/tickets/4":          "/tickets/4",
		"/c/2/devices?x=1":    "/c/2/devices?x=1",
		"//evil.example":      "/",
		"/\\evil.example":     "/",
		"/\t/evil.example":    "/",
		"/\n/evil.example":    "/",
		"/x\\..\\..":          "/",
		"https://evil":        "/",
		"/api/v1/auth/logout": "/",
		"":                    "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// One address trying one password against many accounts is stopped by the per-address limit.
func TestLoginLimiterPerAddressAcrossEmails(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}}
	r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	for i := range limitPerAddress {
		ip, email := loginKeys(r, "user"+strconv.Itoa(i)+"@example.com")
		if l.blocked(ip, email) {
			t.Fatalf("blocked after %d failures on different accounts", i)
		}
		l.fail(ip, email)
	}
	if ip, email := loginKeys(r, "fresh@example.com"); !l.blocked(ip, email) {
		t.Fatal("the address was not blocked after trying many accounts")
	}
}

// Parallel attempts are counted when they start, so a burst gets no more tries than the limit.
func TestLoginLimiterCountsParallelAttempts(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}}
	r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	ip, email := loginKeys(r, "burst@example.com")
	var passed atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, hit := l.take(ip, email, false); hit == hitNone {
				passed.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := passed.Load(); n != limitPerIP {
		t.Fatalf("%d attempts passed, want %d", n, limitPerIP)
	}
}

// An attempt that was not a failure (a successful sign-in, a missing two-factor code) is taken back.
func TestLoginLimiterForgives(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}}
	r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	ip, email := loginKeys(r, "ok@example.com")
	for range 3 * limitPerAddress {
		at, hit := l.take(ip, email, false)
		if hit != hitNone {
			t.Fatal("refused although every attempt was forgiven")
		}
		l.forgive(at, ip, email)
	}
	if len(l.fails) != 0 {
		t.Fatalf("counts left after forgiving: %v", l.fails)
	}
}

// A held account refuses attempts from new addresses but not from one it signed in from (skipAccount), and the
// hold is reported once per window.
func TestLoginLimiterHeldAccount(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}}
	for i := range limitPerEmail {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
		r.RemoteAddr = "203.0.113." + strconv.Itoa(i+1) + ":40000"
		ip, email := loginKeys(r, "held@example.com")
		if _, hit := l.take(ip, email, false); hit != hitNone {
			t.Fatalf("refused after %d attempts", i)
		}
	}
	r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	r.RemoteAddr = "198.51.100.7:40000"
	ip, email := loginKeys(r, "held@example.com")
	if _, hit := l.take(ip, email, false); hit != hitAccount {
		t.Fatalf("hit = %v, want the account limit", hit)
	}
	if _, hit := l.take(ip, email, true); hit != hitNone {
		t.Fatalf("a known address was refused: %v", hit)
	}
	if !l.newHold(email) || l.newHold(email) {
		t.Fatal("the hold was not reported exactly once")
	}
}
