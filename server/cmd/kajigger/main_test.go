package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kajigger/internal/rmm"
)

// The Remote control dialog opens ITKJ Remote Viewer by pointing a hidden frame at the launch link. A browser
// drops that navigation without any message unless frame-src allows the viewer's scheme, so the policy is
// pinned here.
func TestSecurityHeadersAllowTheViewerSchemeInFrames(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/devices/1", nil))
	var frameSrc string
	for _, directive := range strings.Split(rec.Header().Get("Content-Security-Policy"), ";") {
		if d := strings.TrimSpace(directive); strings.HasPrefix(d, "frame-src ") {
			frameSrc = d
		}
	}
	if frameSrc == "" {
		t.Fatalf("no frame-src directive in %q", rec.Header().Get("Content-Security-Policy"))
	}
	want := rmm.RemoteViewerScheme + ":"
	for _, source := range strings.Fields(frameSrc)[1:] {
		if source == want {
			return
		}
	}
	t.Fatalf("frame-src does not allow %s: %q", want, frameSrc)
}

// The app's policy is on every response, API paths included, and unrouted paths under the API prefixes answer 404
// instead of the app (which would open without its policy under a path a link can choose).
func TestPolicyEverywhereAndNoAppUnderAPIPaths(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, p := range []string{"/api/x", "/agent/x", "/remote/x", "/devices"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
			t.Errorf("%s: no policy (%q)", p, rec.Header().Get("Content-Security-Policy"))
		}
	}
	nf := notFoundOrUI(testUI())
	for _, p := range []string{"/api/x", "/api", "/agent/x#y", "/agent/v2/ws", "/remote/x"} {
		if rec := get(nf, p); rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "<html") {
			t.Errorf("%s: code %d, body %q", p, rec.Code, rec.Body.String())
		}
	}
	for _, p := range []string{"/remote-sessions", "/agents", "/c/1/devices"} {
		if rec := get(nf, p); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<html") {
			t.Errorf("%s: code %d", p, rec.Code)
		}
	}
}
