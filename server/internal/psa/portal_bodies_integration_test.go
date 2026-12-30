//go:build integration

package psa

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// lateBody is a request body that does not arrive before its deadline.
type lateBody struct{ reads *int }

func (b lateBody) Read([]byte) (int, error) { *b.reads++; return 0, os.ErrDeadlineExceeded }

// Signing in to the portal counts against the caller's address before the server waits for the body, and a portal that
// is not open does not wait for one at all.
func TestPortalSignInCountsBeforeTheBody(t *testing.T) {
	requireTestDB(t)
	resetPortalLimiter(t)
	ctx, a := context.Background(), testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	before := loadPortalSettings(ctx, &module{a: a})
	t.Cleanup(func() { _ = a.SetSetting(ctx, "portal", before) })
	r := chi.NewRouter()
	(&module{a: a}).mountPortal(r)
	reads := 0
	post := func(ip, path string, body io.Reader) int {
		req := httptest.NewRequest("POST", "/portal/auth/"+path, body)
		req.Header.Set("X-Requested-With", "kajigger")
		req.RemoteAddr = ip + ":40000"
		w := httptest.NewRecorder()
		httpx.GuardBodies(r).ServeHTTP(w, req)
		return w.Code
	}
	for _, open := range []bool{true, false} {
		if err := a.SetSetting(ctx, "portal", portalSettings{Enabled: open}); err != nil {
			t.Fatal(err)
		}
		for path, limit := range map[string]int{"request": 10, "password": 60} {
			if !open {
				reads = 0
				if code := post("192.0.2.9", path, lateBody{&reads}); code != http.StatusForbidden || reads != 0 {
					t.Errorf("%s while the portal is closed: %d after %d reads", path, code, reads)
				}
				continue
			}
			for i := range limit {
				if code := post("192.0.2.1", path, lateBody{&reads}); code != http.StatusRequestTimeout {
					t.Fatalf("%s, attempt %d: %d, want 408", path, i+1, code)
				}
			}
			reads = 0
			if code := post("192.0.2.1", path, lateBody{&reads}); code != http.StatusTooManyRequests || reads != 0 {
				t.Errorf("%s, one more: %d after %d reads, want 429 and none", path, code, reads)
			}
			if code := post("192.0.2.2", path, lateBody{&reads}); code != http.StatusRequestTimeout {
				t.Errorf("%s from another address: %d, want 408", path, code)
			}
		}
	}
}
