package tlscert

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/config"
)

func TestAddressHint(t *testing.T) {
	hint := func(publicURL, tlsListen string, published int) map[string]any {
		return AddressHint(&app.App{Cfg: &config.Config{PublicURL: publicURL, TLSListen: tlsListen, PublishedHTTPSPort: published}})
	}
	if h := hint("http://10.0.0.5:8080", ":8443", 443); h != nil {
		t.Errorf("plain http address: %v", h)
	}
	h := hint("https://rmm.example.com", ":8443", 443)
	if h["server_url"] != "https://rmm.example.com" || !reflect.DeepEqual(h["https_ports"], []int{443, 8443}) {
		t.Errorf("https address: %v", h)
	}
	if h := hint("https://rmm.example.com", "0.0.0.0:8443", 8443); !reflect.DeepEqual(h["https_ports"], []int{8443}) {
		t.Errorf("same port twice: %v", h)
	}
	if h := hint("https://rmm.example.com", "", 0); h["https_ports"] != nil {
		t.Errorf("no https listener: %v", h)
	}
}

func TestTokenKeyFetchesAndTheRefusal(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("served")) })
	s := New(&app.App{Cfg: &config.Config{PublicURL: "https://rmm.example.com", TLSListen: ":8443", PublishedHTTPSPort: 443}})
	s.cfg.Store(&Config{Redirect: true, HTTPSOnly: true})
	get := func(ua string, tlsOn bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", TokenKeyPath, nil)
		r.RemoteAddr = "172.18.0.4:40000"
		r.Header.Set("User-Agent", ua)
		if tlsOn {
			r.TLS = &tls.ConnectionState{}
		}
		w := httptest.NewRecorder()
		s.Middleware(ok).ServeHTTP(w, r)
		return w
	}

	// Refused over plain http, with the address to move to.
	w := get("itkj-hbbs/1.1.17\x07", false)
	var body struct {
		Code       string `json:"code"`
		ServerURL  string `json:"server_url"`
		HTTPSPorts []int  `json:"https_ports"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusForbidden {
		t.Fatalf("refusal: %d %s", w.Code, w.Body.String())
	}
	if body.Code != "https_only" || body.ServerURL != "https://rmm.example.com" || !reflect.DeepEqual(body.HTTPSPorts, []int{443, 8443}) {
		t.Errorf("refusal body: %+v", body)
	}
	f := s.keyFetches.HTTP
	if f == nil || !f.Refused || f.Client != "itkj-hbbs/1.1.17" || f.From != "172.18.0.4" {
		t.Fatalf("refused fetch noted as %+v", f)
	}
	cfg := s.Config()
	if st := s.remoteKeyState(cfg, time.Now()); st.State != "stuck" || !st.Refused || !st.Recent {
		t.Errorf("after the refusal: %+v", st)
	}
	if p := s.remoteKeyProblem(cfg, time.Now()); p == nil || p.Severity != "warning" || !strings.Contains(p.Message, "docker compose logs hbbs") {
		t.Errorf("banner after the refusal: %+v", p)
	}
	// Asking again at once is what an hbbs without a key does: then remote sessions fail now.
	get("itkj-hbbs/1.1.17", false)
	if st := s.remoteKeyState(cfg, time.Now()); !st.NoKey {
		t.Errorf("a second refusal at once: %+v", st)
	}
	if p := s.remoteKeyProblem(cfg, time.Now()); p == nil || p.Severity != "error" {
		t.Errorf("banner without a key: %+v", p)
	}

	// The move: the same hbbs over https.
	if w := get("itkj-hbbs/1.1.17", true); w.Body.String() != "served" {
		t.Fatalf("over https: %d", w.Code)
	}
	if st := s.remoteKeyState(cfg, time.Now()); st.State != "https" {
		t.Errorf("after the move: %+v", st)
	}
	if p := s.remoteKeyProblem(cfg, time.Now()); p != nil {
		t.Errorf("banner after the move: %+v", p)
	}

	// Other paths are not noted.
	before := *s.keyFetches.HTTPS
	r := httptest.NewRequest("GET", "/remote/v1/other", nil)
	r.TLS = &tls.ConnectionState{}
	s.Middleware(ok).ServeHTTP(httptest.NewRecorder(), r)
	if *s.keyFetches.HTTPS != before {
		t.Errorf("another path was noted as a key fetch")
	}
}

func TestRemoteKeyState(t *testing.T) {
	now := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	switched := now.Add(-time.Hour)
	cfg := Config{Redirect: true, SwitchedAt: &switched}
	s := testService("https://rmm.example.com", cfg)
	fetch := func(ago time.Duration, client string, refused bool) *keyFetch {
		return &keyFetch{At: now.Add(-ago), From: "172.18.0.4", Client: client, Refused: refused, Interval: 5 * time.Minute}
	}
	for _, c := range []struct {
		name    string
		f       keyFetches
		cfg     Config
		state   string
		problem bool
	}{
		{"nothing fetched", keyFetches{}, cfg, "", false},
		{"too long ago", keyFetches{HTTP: fetch(25*time.Hour, "", false)}, cfg, "", false},
		{"before the switch", keyFetches{HTTP: fetch(2*time.Hour, "itkj-hbbs/1.1.17", false)}, cfg, "moving", false},
		{"after the switch", keyFetches{HTTP: fetch(time.Minute, "itkj-hbbs/1.1.17", false)}, cfg, "stuck", false},
		{"cannot move", keyFetches{HTTP: fetch(time.Minute, "", false)}, cfg, "old", false},
		{"refused, cannot move", keyFetches{HTTP: fetch(time.Minute, "", true)}, Config{Redirect: true, HTTPSOnly: true, SwitchedAt: &switched}, "old", true},
		{"refused an hour ago", keyFetches{HTTP: fetch(time.Hour, "", true)}, Config{Redirect: true, HTTPSOnly: true, SwitchedAt: &switched}, "old", false},
		{"moved", keyFetches{HTTP: fetch(6*time.Minute, "itkj-hbbs/1.1.17", false), HTTPS: fetch(time.Minute, "itkj-hbbs/1.1.17", false)}, cfg, "https", false},
		{"back on http", keyFetches{HTTP: fetch(time.Minute, "", false), HTTPS: fetch(2*time.Hour, "itkj-hbbs/1.1.17", false)}, cfg, "old", false},
	} {
		s.keyFetches = c.f
		if st := s.remoteKeyState(c.cfg, now); st.State != c.state {
			t.Errorf("%s: state %q, want %q", c.name, st.State, c.state)
		}
		p := s.remoteKeyProblem(c.cfg, now)
		if (p != nil) != c.problem {
			t.Errorf("%s: problem %+v", c.name, p)
		}
		if p != nil && !strings.Contains(p.Message, "ITKJ_SERVER_URL to https://rmm.example.com") {
			t.Errorf("%s: the banner does not say how to fix it: %s", c.name, p.Message)
		}
	}

	// Before the address is https there is nothing to move to.
	s = testService("http://10.0.0.5:8080", Config{})
	s.keyFetches = keyFetches{HTTP: fetch(time.Minute, "itkj-hbbs/1.1.17", false)}
	if st := s.remoteKeyState(Config{}, now); st.State != "moving" {
		t.Errorf("plain http address: %+v", st)
	}
}

func TestClientName(t *testing.T) {
	if got := clientName("  itkj-hbbs/1.1.17\r\n"); got != "itkj-hbbs/1.1.17" {
		t.Errorf("trimmed: %q", got)
	}
	if got := clientName(strings.Repeat("x", 200)); len(got) != 80 {
		t.Errorf("long: %d", len(got))
	}
}
