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
