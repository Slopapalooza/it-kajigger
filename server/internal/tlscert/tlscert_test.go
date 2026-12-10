package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"kajigger/internal/app"
	"kajigger/internal/config"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"rmm.example.com", "*.example.com", "a-b.c.example", "xn--bcher-kva.example"} {
		if err := validName(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "localhost", "RMM.example.com", "192.168.1.10", "::1", "-a.example.com", "a..example.com",
		"rmm.example.com.", "rmm_1.example.com", "*.*.example.com", "a.*.example.com", strings.Repeat("a", 64) + ".com"} {
		if validName(bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestConfigValidate(t *testing.T) {
	c := Config{Names: []string{"rmm.example.com", "*.example.com"}, Challenge: ChallengeHTTP, CA: "letsencrypt"}
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("a wildcard with http-01: %v", err)
	}
	c.Challenge = ChallengeDNS
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.Names = []string{"*.example.com"}
	if err := c.validate(); err == nil {
		t.Fatal("a wildcard as the first name was accepted")
	}
	c = Config{Names: []string{"rmm.example.com"}, Challenge: ChallengeHTTP, CA: "custom", Directory: "http://ca.example/dir"}
	if c.validate() == nil {
		t.Fatal("a plain-http directory was accepted")
	}
	c.Directory = "https://ca.example/dir"
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.Email = "not an email"
	if c.validate() == nil {
		t.Fatal("a bad email was accepted")
	}
	if got := (Config{Names: []string{"a.example"}}).readyToOrder(false, false); !strings.Contains(got, "terms") {
		t.Fatalf("readyToOrder without terms = %q", got)
	}
	if got := (Config{Names: []string{"a.example"}, TOSAgreed: true, Challenge: ChallengeDNS}).readyToOrder(false, false); !strings.Contains(got, "Cloudflare") {
		t.Fatalf("readyToOrder for dns-01 without a token = %q", got)
	}
}

func TestNormalizeServerURL(t *testing.T) {
	cases := map[string]string{
		"https://RMM.Example.com/":     "https://rmm.example.com",
		"https://rmm.example.com:443":  "https://rmm.example.com",
		"https://rmm.example.com:8443": "https://rmm.example.com:8443",
		"http://10.0.0.5:8080":         "http://10.0.0.5:8080",
		"http://[::1]:8080":            "http://[::1]:8080",
	}
	for in, want := range cases {
		got, err := app.NormalizeServerURL(in)
		if err != nil || got != want {
			t.Errorf("%s = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"rmm.example.com", "ftp://x.example", "https://user@x.example", "https://x.example/path", "https://x.example/?q=1", "https://"} {
		if _, err := app.NormalizeServerURL(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func testService(publicURL string, cfg Config) *Service {
	s := New(&app.App{Cfg: &config.Config{PublicURL: publicURL}})
	s.cfg.Store(&cfg)
	return s
}

func TestMiddleware(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("served")) })
	do := func(s *Service, method, target string, tlsOn bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, nil)
		r.RemoteAddr = "203.0.113.9:5000" // not a trusted proxy
		r.Host = "evil.example"           // redirects must not use it
		if tlsOn {
			r.TLS = &tls.ConnectionState{}
		}
		w := httptest.NewRecorder()
		s.Middleware(ok).ServeHTTP(w, r)
		return w
	}

	// Before the switch nothing changes.
	before := testService("http://10.0.0.5:8080", Config{})
	if w := do(before, "GET", "/dashboard", false); w.Body.String() != "served" {
		t.Fatalf("before the switch: %d %s", w.Code, w.Header().Get("Location"))
	}

	after := testService("https://rmm.example.com", Config{Redirect: true, HSTS: true})
	if w := do(after, "GET", "/c/4/devices?x=1", false); w.Code != http.StatusFound || w.Header().Get("Location") != "https://rmm.example.com/c/4/devices?x=1" {
		t.Fatalf("page redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
	for _, p := range []string{"/agent/v1/ws", "/api/v1/public/backup-hooks/x", "/remote/v1/x", "/.well-known/acme-challenge/abc", "/healthz"} {
		if w := do(after, "GET", p, false); w.Body.String() != "served" {
			t.Errorf("%s on http after the switch: %d", p, w.Code)
		}
	}
	if w := do(after, "POST", "/api/v1/stripe/webhook", false); w.Body.String() != "served" {
		t.Errorf("a webhook POST on http: %d", w.Code)
	}
	if w := do(after, "GET", "/dashboard", true); w.Body.String() != "served" || w.Header().Get("Strict-Transport-Security") == "" {
		t.Errorf("https: %d, HSTS %q", w.Code, w.Header().Get("Strict-Transport-Security"))
	}

	only := testService("https://rmm.example.com", Config{Redirect: true, HTTPSOnly: true})
	if w := do(only, "GET", "/agent/v1/ws", false); w.Code != http.StatusForbidden {
		t.Errorf("agents on http with HTTPS only: %d", w.Code)
	}
	if w := do(only, "GET", "/.well-known/acme-challenge/abc", false); w.Body.String() != "served" {
		t.Errorf("the challenge path with HTTPS only: %d", w.Code)
	}
	if w := do(only, "GET", "/agent/v1/ws", true); w.Body.String() != "served" {
		t.Errorf("agents on https with HTTPS only: %d", w.Code)
	}

	// With HSTS off, this server's own https listener tells browsers to forget an earlier HSTS setting.
	if w := do(before, "GET", "/dashboard", true); w.Header().Get("Strict-Transport-Security") != "max-age=0" {
		t.Errorf("HSTS off on the https listener: %q", w.Header().Get("Strict-Transport-Security"))
	}

	// A trusted proxy that took the request over https counts as https.
	r := httptest.NewRequest("GET", "/dashboard", nil)
	r.RemoteAddr = "10.0.0.2:4000"
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	after.Middleware(ok).ServeHTTP(w, r)
	if w.Body.String() != "served" {
		t.Errorf("behind a proxy: %d", w.Code)
	}
	// Behind a proxy, HSTS is the proxy's business unless turned on here.
	w = httptest.NewRecorder()
	before.Middleware(ok).ServeHTTP(w, r)
	if h := w.Header().Get("Strict-Transport-Security"); h != "" {
		t.Errorf("HSTS off behind a proxy: %q", h)
	}
}

func TestNamesCover(t *testing.T) {
	names := []string{"rmm.example.com", "*.lab.example.com"}
	for host, want := range map[string]bool{
		"rmm.example.com":      true,
		"a.lab.example.com":    true,
		"lab.example.com":      false,
		"a.b.lab.example.com":  false,
		"other.example.com":    false,
		"rmm.example.com.evil": false,
	} {
		if got := namesCover(names, host); got != want {
			t.Errorf("namesCover(%s) = %v, want %v", host, got, want)
		}
	}
}

func TestTrustProblem(t *testing.T) {
	leaf, inter, _, _ := testChain(t, "rmm.example.com")
	// The test root is in no trust store: a private CA.
	if p := trustProblem([]*x509.Certificate{leaf, inter}); !strings.Contains(p, "does not lead to a root") {
		t.Errorf("private CA: %q", p)
	}
	if p := trustProblem(nil); p == "" {
		t.Error("no certificate: no problem reported")
	}
}

func TestRenewAt(t *testing.T) {
	nb := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	c := &certRow{NotBefore: nb, NotAfter: nb.Add(90 * 24 * time.Hour)}
	if got := c.renewAt(); !got.Equal(nb.Add(60 * 24 * time.Hour)) {
		t.Fatalf("without ARI: %s", got)
	}
	start, end, sel := nb.Add(50*24*time.Hour), nb.Add(52*24*time.Hour), nb.Add(51*24*time.Hour)
	c.ARIStart, c.ARIEnd, c.ARISel = &start, &end, &sel
	if got := c.renewAt(); !got.Equal(sel) {
		t.Fatalf("with ARI: %s", got)
	}
	short := &certRow{NotBefore: nb, NotAfter: nb.Add(6 * 24 * time.Hour)}
	if got := short.renewAt(); !got.Equal(nb.Add(4 * 24 * time.Hour)) {
		t.Fatalf("a six-day certificate: %s", got)
	}
}

// testChain makes a root, an intermediate, and a leaf for names.
func testChain(t *testing.T, names ...string) (leaf, inter, root *x509.Certificate, leafKey *ecdsa.PrivateKey) {
	t.Helper()
	mk := func(tpl, parent *x509.Certificate, pub, priv any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	now := time.Now()
	rk, ik, lk := key(), key(), key()
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour * 24 * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root = mk(rt, rt, rk.Public(), rk)
	it := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour * 24 * 300),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	inter = mk(it, root, ik.Public(), rk)
	lt := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour * 24 * 90), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf = mk(lt, inter, lk.Public(), ik)
	return leaf, inter, root, lk
}

func pemOf(certs ...*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.String()
}

func TestParseUpload(t *testing.T) {
	leaf, inter, root, key := testChain(t, "rmm.example.com", "*.example.com")
	keyPEM, _ := keyToPEM(key)

	// The chain pasted issuer first, with the root, and the key in the same box: the result is leaf, intermediate.
	chain, _, ac, err := parseUpload(uploadInput{Certificate: pemOf(root, inter, leaf) + keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	if got := pemCerts([]byte(chain)); len(got) != 2 || !got[0].Equal(leaf) || !got[1].Equal(inter) {
		t.Fatalf("chain order: %d certificates", len(got))
	}
	if uncovered(ac.Leaf, []string{"rmm.example.com", "*.example.com", "other.example.com"}) != "" {
		t.Fatal("names not covered")
	}

	_, _, _, err = parseUpload(uploadInput{Certificate: pemOf(leaf)})
	if err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("without a key: %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherPEM, _ := keyToPEM(other)
	if _, _, _, err := parseUpload(uploadInput{Certificate: pemOf(leaf), PrivateKey: otherPEM}); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("a mismatched key: %v", err)
	}
	if _, _, _, err := parseUpload(uploadInput{Certificate: pemOf(inter), PrivateKey: keyPEM}); err == nil {
		t.Fatal("a CA certificate was accepted")
	}

	pfx, err := pkcs12.Modern.Encode(key, leaf, []*x509.Certificate{inter}, "secret")
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(pfx)
	if _, _, _, err := parseUpload(uploadInput{PFX: b64, Password: "wrong"}); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("a wrong password: %v", err)
	}
	if _, _, ac, err := parseUpload(uploadInput{PFX: b64, Password: "secret"}); err != nil || !ac.Leaf.Equal(leaf) {
		t.Fatalf("PFX: %v", err)
	}
}

func TestExplain(t *testing.T) {
	err := acme.Problem{Type: acme.ProblemTypeConnection, Detail: "Timeout during connect"}
	if got := explain(err, ChallengeHTTP, "Let's Encrypt"); !strings.Contains(got, "port 80") || !strings.Contains(got, "Timeout during connect") {
		t.Errorf("connection: %s", got)
	}
	if got := explain(acme.Problem{Type: acme.ProblemTypeCAA}, ChallengeDNS, "Let's Encrypt"); !strings.Contains(got, "CAA") {
		t.Errorf("caa: %s", got)
	}
	if got := explain(errors.New("boom"), ChallengeHTTP, "x"); got != "Boom" {
		t.Errorf("plain error: %s", got)
	}
}
