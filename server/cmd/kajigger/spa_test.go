package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func testUI() *webUI {
	root := fstest.MapFS{
		"index.html":        {Data: []byte(`<!doctype html><html><head><title>IT-Kajigger</title></head><body></body></html>`)},
		"assets/index-1.js": {Data: []byte(`console.log(1)`)},
		"favicon.svg":       {Data: []byte(`<svg/>`)},
	}
	return &webUI{root: root, files: http.FileServerFS(root)}
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

// The page must be checked with the server on every load, so an upgrade shows without a hard refresh.
func TestSPAPageIsNeverCachedAndCarriesItsBuild(t *testing.T) {
	u := testUI()
	_, build := u.index()
	if len(build) != 16 {
		t.Fatalf("build = %q", build)
	}
	for _, p := range []string{"/", "/index.html", "/devices", "/c/abc/tickets"} {
		rec := get(u, p)
		if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: code %d, Cache-Control %q", p, rec.Code, rec.Header().Get("Cache-Control"))
		}
		if !strings.Contains(rec.Body.String(), `<meta name="kajigger-build" content="`+build+`" />`) {
			t.Errorf("%s: page has no build tag: %s", p, rec.Body.String())
		}
	}
	if rec := get(u, "/assets/index-1.js"); rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("bundle: code %d, Cache-Control %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	if rec := get(u, "/favicon.svg"); rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("favicon: code %d, Cache-Control %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	// A bundle from an older build is gone: say so instead of answering with the page.
	if rec := get(u, "/assets/index-0.js"); rec.Code != 404 {
		t.Errorf("missing bundle: code %d", rec.Code)
	}
}

func TestAPIResponsesNameTheBuild(t *testing.T) {
	u := testUI()
	_, build := u.index()
	h := u.stampBuild(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	if got := get(h, "/api/v1/auth/status").Header().Get(buildHeader); got != build {
		t.Errorf("API header = %q, want %q", got, build)
	}
	if got := get(h, "/agent/v1/ws").Header().Get(buildHeader); got != "" {
		t.Errorf("agent response carries the build header: %q", got)
	}
}
