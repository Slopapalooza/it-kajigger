package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"kajigger/internal/app"
)

func TestAllowedInMaintenance(t *testing.T) {
	cases := []struct {
		method, path string
		want         bool
	}{
		{"GET", "/api/v1/tickets", true},
		{"HEAD", "/", true},
		{"GET", "/agent/v1/download/agent", true},
		{"GET", "/agent/v1/ws", false}, // agents are held off
		{"POST", "/api/v1/tickets", false},
		{"PATCH", "/api/v1/clients/3", false},
		{"DELETE", "/api/v1/rmm/devices/9", false},
		{"POST", "/api/v1/stripe/webhook", false},
		{"POST", "/agent/v1/enroll", false},
		{"POST", "/remote/v1/api/heartbeat", false},
		{"POST", "/api/v1/auth/login", true},
		{"POST", "/api/v1/auth/logout", true},
		{"DELETE", "/api/v1/system/maintenance", true},
		{"POST", "/api/v1/system/update/start", false},
	}
	for _, c := range cases {
		if got := allowed(httptest.NewRequest(c.method, c.path, nil)); got != c.want {
			t.Errorf("%s %s: allowed = %v, want %v", c.method, c.path, got, c.want)
		}
	}
}

func TestTokenHost(t *testing.T) {
	t.Setenv("KAJIGGER_UPDATE_API", "")
	for raw, want := range map[string]bool{
		"https://api.github.com/repos/a/b/releases/assets/1": true,
		"https://github.com/a/b/releases/download/v1/x":      true,
		"https://objects.githubusercontent.com/x":            false,
		"https://evil.example/x":                             false,
		"http://api.github.com/repos/a/b":                    false,
	} {
		u, _ := url.Parse(raw)
		if got := tokenHost(u); got != want {
			t.Errorf("tokenHost(%s) = %v", raw, got)
		}
	}
}

// An update waits for the changes the guard let through (an upload, "Sign again"), but not for reads or agent sessions,
// which can last for hours.
func TestGuardCountsChanges(t *testing.T) {
	for _, c := range []struct {
		method, path string
		counted      bool
	}{
		{"POST", "/api/v1/rmm/agent-releases/3/sign", true},
		{"DELETE", "/api/v1/files/3", true},
		{"GET", "/api/v1/files/3/download", false},
		{"GET", "/agent/v1/ws", false},
		{"POST", "/api/v1/system/maintenance", false},
	} {
		a := &app.App{Maint: &app.Maintenance{}}
		settled := func() bool {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			return a.Maint.Settle(ctx) == nil
		}
		served := false
		h := MaintenanceGuard(a)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			served = true
			if got := !settled(); got != c.counted {
				t.Errorf("%s %s: waited for = %v, want %v", c.method, c.path, got, c.counted)
			}
			panic(http.ErrAbortHandler) // a request that ends badly has ended, too
		}))
		func() {
			defer func() { _ = recover() }()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(c.method, c.path, nil))
		}()
		if !served {
			t.Errorf("%s %s was not served", c.method, c.path)
		}
		if !settled() {
			t.Errorf("%s %s: still counted after it ended", c.method, c.path)
		}
	}
}
