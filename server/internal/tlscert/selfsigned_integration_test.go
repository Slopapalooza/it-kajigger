//go:build integration

// Run against a throwaway database (see acme_integration_test.go):
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_cr_https go test -tags integration ./internal/tlscert -run SelfSigned
package tlscert

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestSelfSignedIntegration(t *testing.T) {
	a := testApp(t)
	s := New(a)
	ctx := context.Background()
	if err := s.Load(ctx); err != nil {
		t.Fatal(err)
	}
	admin := &auth.User{ID: 0, Email: "admin@msp.test", Name: "HTTPS Test Admin", Role: "admin"}
	call := func(method, path string, h func(http.ResponseWriter, *http.Request) error, body any, params ...string) (*httptest.ResponseRecorder, *httpx.Error) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		rctx := chi.NewRouteContext()
		for i := 0; i+1 < len(params); i += 2 {
			rctx.URLParams.Add(params[i], params[i+1])
		}
		r := httptest.NewRequest(method, path, rd)
		r = r.WithContext(context.WithValue(auth.WithUser(ctx, admin), chi.RouteCtxKey, rctx))
		w := httptest.NewRecorder()
		if err := h(w, r); err != nil {
			var he *httpx.Error
			if errors.As(err, &he) {
				return w, he
			}
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return w, nil
	}

	// No names yet: refused.
	if _, he := call("POST", "/system/https/self-signed", s.postSelfSigned, map[string]any{"allow_untrusted": true}); he == nil || he.Status != 400 {
		t.Fatalf("without names: %+v", he)
	}
	if _, he := call("PUT", "/system/https/config", s.putConfig, map[string]any{"names": []string{"rmm.example.com", "alt.example.com"}}); he != nil {
		t.Fatalf("config: %+v", he)
	}
	// Without the confirmation: 409 untrusted_certificate, and nothing is stored.
	if _, he := call("POST", "/system/https/self-signed", s.postSelfSigned, nil); he == nil || he.Code != "untrusted_certificate" {
		t.Fatalf("without confirmation: %+v", he)
	}
	if s.Active() != nil {
		t.Fatal("a certificate was stored without the confirmation")
	}
	w, he := call("POST", "/system/https/self-signed", s.postSelfSigned, map[string]any{"allow_untrusted": true})
	if he != nil {
		t.Fatalf("create: %+v", he)
	}
	var st struct {
		Certificate *certOut `json:"certificate"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || st.Certificate == nil {
		t.Fatalf("status: %v %s", err, w.Body.String())
	}
	c := st.Certificate
	if c.Source != "self_signed" || !c.Active || strings.Join(c.Names, ",") != "rmm.example.com,alt.example.com" {
		t.Fatalf("certificate: %+v", c)
	}
	// The TLS listener serves it.
	got, err := s.getCertificate(&tls.ClientHelloInfo{ServerName: "rmm.example.com"})
	if err != nil || got.Leaf == nil || got.Leaf.Subject.CommonName != "rmm.example.com" {
		t.Fatalf("served: %v", err)
	}
	// The download holds the certificate and nothing else.
	w, he = call("GET", "/download", s.downloadCert, nil, "id", strconv.FormatInt(c.ID, 10))
	if he != nil {
		t.Fatalf("download: %+v", he)
	}
	body := w.Body.String()
	if !strings.HasPrefix(body, "-----BEGIN CERTIFICATE-----") || strings.Contains(body, "PRIVATE KEY") || strings.Count(body, "BEGIN") != 1 {
		t.Fatalf("download body: %q", body)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename=rmm.example.com.crt`) {
		t.Fatalf("Content-Disposition: %q", cd)
	}
	// Close to expiry, the warning names it as self-signed.
	if _, err := a.DB.Exec(ctx, `update tls_certificates set not_after = now() + interval '3 days' where id = $1`, c.ID); err != nil {
		t.Fatal(err)
	}
	row, err := s.activeRow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p := s.certProblem(ctx, s.Config(), row); p == nil || !strings.Contains(p.Message, "self-signed") {
		t.Fatalf("expiry problem: %+v", p)
	}
	// With HSTS on, refused.
	cfg := s.Config()
	cfg.HSTS = true
	if err := a.SetSetting(ctx, configKey, cfg); err != nil {
		t.Fatal(err)
	}
	if _, he := call("POST", "/system/https/self-signed", s.postSelfSigned, map[string]any{"allow_untrusted": true}); he == nil || !strings.Contains(he.Message, "HSTS") {
		t.Fatalf("with HSTS: %+v", he)
	}
}
