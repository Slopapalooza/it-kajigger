package update

import (
	"net/http/httptest"
	"net/url"
	"testing"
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
