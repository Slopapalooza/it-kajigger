package rmm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

func TestRemoteReportCredential(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	cred := remoteReportCredential(key, 34)
	if !strings.HasPrefix(cred, "34.") || len(cred) != len("34.")+24 {
		t.Fatalf("credential = %q", cred)
	}
	if id, ok := checkRemoteReportCredential(key, cred); !ok || id != 34 {
		t.Fatalf("check = %d %v", id, ok)
	}
	// Another device's number with this MAC, another key, a changed MAC, and malformed values.
	mac := strings.TrimPrefix(cred, "34.")
	for _, bad := range []string{"35." + mac, "034." + mac, "34." + mac[:23] + "A", "34", "34.", "." + mac, "-34." + mac, "x." + mac,
		"34." + strings.Repeat("A", 100)} {
		if _, ok := checkRemoteReportCredential(key, bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, ok := checkRemoteReportCredential([]byte("another key, just as long......."), cred); ok {
		t.Error("a credential made with another key was accepted")
	}
	// The credential is a valid part of the module's api option: no comma or quote.
	if strings.ContainsAny(cred, ",\" /") {
		t.Errorf("credential %q has characters the module's configuration cannot carry", cred)
	}
}

func TestMinuteCounter(t *testing.T) {
	var c minuteCounter
	now := time.Date(2026, 11, 28, 12, 0, 10, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if !c.allow("a", 3, now) {
			t.Fatalf("event %d refused", i)
		}
	}
	if c.allow("a", 3, now) {
		t.Error("the fourth event in a minute was allowed")
	}
	if !c.allow("b", 3, now) {
		t.Error("another key shares the count")
	}
	if !c.allow("a", 3, now.Add(time.Minute)) {
		t.Error("the next minute starts over")
	}
}

// Reports to the address without a credential, or with a wrong one, are refused before anything is read
// from the database.
func TestRemoteReportsNeedTheirCredential(t *testing.T) {
	m := &module{}
	m.reportAuth.key = []byte("0123456789abcdef0123456789abcdef")
	rec := httptest.NewRecorder()
	m.remoteReportWithoutCredential(rec, httptest.NewRequest(http.MethodPost, "/remote/v1/api/audit/conn", strings.NewReader(`{"id":"1","action":"close"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no credential: %d", rec.Code)
	}
	called := false
	h := m.withRemoteReportCredential(func(w http.ResponseWriter, r *http.Request) error { called = true; return nil }, remoteReportStored)
	req := httptest.NewRequest(http.MethodPost, "/remote/v1/d/34.AAAAAAAAAAAAAAAAAAAAAAAA/api/audit/conn", strings.NewReader(`{"id":"1"}`))
	req = withURLParam(req, "credential", "34.AAAAAAAAAAAAAAAAAAAAAAAA")
	rec = httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusUnauthorized || called {
		t.Errorf("wrong credential: %d, handler called %v", rec.Code, called)
	}
	// A device that posts too much is told to wait.
	cred := remoteReportCredential(m.reportAuth.key, 34)
	now := time.Now()
	for i := 0; i < remoteReportsPerMinute; i++ {
		m.reportAuth.devices.allow("34", remoteReportsPerMinute, now)
	}
	req = withURLParam(httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{}`)), "credential", cred)
	rec = httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusTooManyRequests || called {
		t.Errorf("over the limit: %d, handler called %v", rec.Code, called)
	}
}

func withURLParam(r *http.Request, name, value string) *http.Request {
	rc := chi.NewRouteContext()
	rc.URLParams.Add(name, value)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
}

// A report is acted on only for the device whose report address it came to. Without that device (a handler
// reached some other way) a report that names a module ID is answered and ignored, without a database read:
// m has no database, so a query would panic.
func TestRemoteReportsWithoutADeviceAreIgnored(t *testing.T) {
	m := &module{}
	bodies := map[string]string{
		"conn":      `{"id":"123456789","conn_id":3,"action":"close"}`,
		"peer":      `{"id":"123456789","conn_id":3,"peer":["987654321","TECH-PC"]}`,
		"file":      `{"id":"123456789","conn_id":3,"type":0,"path":"C:\x"}`,
		"chat":      `{"id":"123456789","conn_id":3,"from":"user","text":"hello"}`,
		"heartbeat": `{"id":"123456789","conns":[]}`,
	}
	handlers := map[string]func(http.ResponseWriter, *http.Request) error{
		"conn": m.remoteAuditConn, "peer": m.remoteAuditConn, "file": m.remoteAuditFile, "chat": m.remoteAuditChat, "heartbeat": m.remoteHeartbeat,
	}
	for name, handler := range handlers {
		rec := httptest.NewRecorder()
		if err := handler(rec, httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(bodies[name]))); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d", name, rec.Code)
		}
	}
	if _, ok := reportFrom(httptest.NewRequest(http.MethodPost, "/x", nil), "123456789"); ok {
		t.Error("a report without a device counts as having a source")
	}
	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	r = r.WithContext(context.WithValue(r.Context(), reportDeviceKey{}, int64(34)))
	if src, ok := reportFrom(r, "123456789"); !ok || src.deviceID != 34 || src.moduleID != "123456789" {
		t.Errorf("reportFrom = %+v %v", src, ok)
	}
	if _, ok := reportFrom(r, ""); ok {
		t.Error("a report without a module ID counts as having a source")
	}
}

// Every session a report may touch belongs to the reporting device: the module ID alone is what a device's
// agent claims, so it never decides on its own.
func TestRemoteModuleMatchNeedsTheDevice(t *testing.T) {
	cond := remoteModuleMatch("$1", "$2")
	if !strings.HasPrefix(cond, "(s.device_id = $2::bigint and (") {
		t.Errorf("the match does not start with the device: %s", cond)
	}
	if strings.Contains(cond, "d2.") || strings.Contains(cond, " or s.device_id") {
		t.Errorf("the match reaches other devices: %s", cond)
	}
}
