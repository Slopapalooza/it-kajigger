package core

import (
	"net/http/httptest"
	"strconv"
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
