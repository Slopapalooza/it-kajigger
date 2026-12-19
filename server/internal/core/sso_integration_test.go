//go:build integration

// Single sign-on against a fake OpenID Connect provider that signs real ID tokens. Needs a migrated database:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_features go test -tags integration ./internal/core -run SSO
//
// Every test removes the rows it creates and restores the sso setting.
package core

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	jose "github.com/go-jose/go-jose/v4"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/vault"
	"kajigger/internal/version"
)

type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any // what the next ID token says (besides iss, aud, exp, iat, nonce)
	nonce  string
}

func newFakeIdP(t *testing.T, clientID string) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	iss := f.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
			http.Error(w, "PKCE required", http.StatusBadRequest)
			return
		}
		f.nonce = q.Get("nonce")
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=good-code&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code") != "good-code" || r.Form.Get("code_verifier") == "" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims := map[string]any{"iss": iss, "aud": clientID, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": f.nonce}
		for k, v := range f.claims {
			claims[k] = v
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
		if err != nil {
			t.Error(err)
			return
		}
		payload, _ := json.Marshal(claims)
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Error(err)
			return
		}
		idt, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": idt})
	})
	t.Cleanup(f.srv.Close)
	return f
}

func testApp(t *testing.T) *app.App {
	t.Helper()
	if err := os.Chdir("../.."); err == nil {
		t.Cleanup(func() { _ = os.Chdir("internal/core") })
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.DatabaseURL, "kajigger_features") && !strings.Contains(cfg.DatabaseURL, "/kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to a test database (kajigger_features or a kajigger_cr_* copy); refusing to use another")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	return &app.App{Cfg: cfg, DB: pool, Vault: v, Auth: &auth.Service{DB: pool}}
}

func TestSSO(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	idp := newFakeIdP(t, "kj-client")

	// The server under test: only the SSO routes and a "who am I" route behind the session middleware.
	m := &module{a: a}
	r := chi.NewRouter()
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(a.Auth.Middleware)
		api.Get("/auth/sso/start", m.ssoStart)
		api.Get("/auth/sso/callback", m.ssoCallback)
		api.Get("/whoami", func(w http.ResponseWriter, r *http.Request) {
			if u := auth.From(r.Context()); u != nil {
				_, _ = w.Write([]byte(u.Email + " " + u.Role))
				return
			}
			http.Error(w, "nobody", http.StatusUnauthorized)
		})
	})
	r.Get("/*", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("page " + r.URL.String())) })
	kj := httptest.NewServer(r)
	defer kj.Close()
	a.Cfg.PublicURL = kj.URL

	// Settings for this test, restored afterwards.
	var before json.RawMessage
	_ = a.DB.QueryRow(ctx, `select value from settings where key = 'sso'`).Scan(&before)
	t.Cleanup(func() {
		if before == nil {
			_, _ = a.DB.Exec(ctx, `delete from settings where key in ('sso', 'sso.client_secret')`)
		} else {
			_, _ = a.DB.Exec(ctx, `update settings set value = $1 where key = 'sso'`, string(before))
		}
	})
	var readonlyRole int64
	if err := a.DB.QueryRow(ctx, `select id from roles where builtin = 'readonly'`).Scan(&readonlyRole); err != nil {
		t.Fatal(err)
	}
	set := func(s ssoSettings) {
		if err := a.SetSetting(ctx, ssoSettingKey, s); err != nil {
			t.Fatal(err)
		}
		if err := a.SetSecret(ctx, ssoSecretKey, "secret"); err != nil {
			t.Fatal(err)
		}
		providers.Delete(s.Issuer)
	}
	base := ssoSettings{Enabled: true, Issuer: idp.srv.URL, ClientID: "kj-client", Label: "Fake IdP", DefaultRoleID: readonlyRole}

	login := func(t *testing.T) (final string, who string) {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		resp, err := c.Get(kj.URL + "/api/v1/auth/sso/start?next=/tickets")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		final = resp.Request.URL.Path + "?" + resp.Request.URL.RawQuery
		resp, err = c.Get(kj.URL + "/api/v1/whoami")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		buf := new(strings.Builder)
		_, _ = io_copy(buf, resp)
		return final, buf.String()
	}
	cleanupUser := func(email string) {
		_, _ = a.DB.Exec(ctx, `delete from audit_log where user_id in (select id from users where email = $1)`, email)
		_, _ = a.DB.Exec(ctx, `delete from users where email = $1`, email)
	}

	t.Run("unknown account is refused without auto-create", func(t *testing.T) {
		set(base)
		idp.claims = map[string]any{"sub": "sub-1", "email": "new.person@example.test", "email_verified": true, "name": "New Person"}
		final, who := login(t)
		if final != "/login?sso_error=no_account" {
			t.Fatalf("landed on %s", final)
		}
		if !strings.Contains(who, "nobody") {
			t.Fatalf("signed in as %q", who)
		}
	})

	t.Run("auto-create in an allowed domain", func(t *testing.T) {
		email := "auto.person@example.test"
		t.Cleanup(func() { cleanupUser(email) })
		s := base
		s.AutoCreate, s.AllowedDomains = true, []string{"example.test"}
		set(s)
		idp.claims = map[string]any{"sub": "sub-auto", "email": email, "name": "Auto Person"}
		final, who := login(t)
		if final != "/tickets?" {
			t.Fatalf("landed on %s", final)
		}
		if who != email+" readonly" {
			t.Fatalf("signed in as %q", who)
		}
		var subject string
		if err := a.DB.QueryRow(ctx, `select sso_subject from users where email = $1`, email).Scan(&subject); err != nil || subject != "sub-auto" {
			t.Fatalf("subject %q, %v", subject, err)
		}
		// A new account has seen What's new up to the running version.
		var seen string
		if err := a.DB.QueryRow(ctx, `select preferences ->> 'whats_new_seen' from users where email = $1`, email).Scan(&seen); err != nil || seen != version.Version {
			t.Fatalf("whats_new_seen %q, %v", seen, err)
		}
	})

	t.Run("existing technician is linked only with a verified email", func(t *testing.T) {
		email := "linked.person@example.test"
		cleanupUser(email)
		t.Cleanup(func() { cleanupUser(email) })
		var techRole int64
		_ = a.DB.QueryRow(ctx, `select id from roles where builtin = 'technician'`).Scan(&techRole)
		if _, err := a.DB.Exec(ctx, `insert into users (email, name, role_id) values ($1, 'Linked Person', $2)`, email, techRole); err != nil {
			t.Fatal(err)
		}
		set(base) // no allowed domains
		idp.claims = map[string]any{"sub": "sub-link", "email": email}
		if final, _ := login(t); final != "/login?sso_error=unconfirmed_email" {
			t.Fatalf("an email the provider did not vouch for was accepted: %s", final)
		}
		idp.claims = map[string]any{"sub": "sub-link", "email": email, "email_verified": false}
		if final, _ := login(t); final != "/login?sso_error=unverified_email" {
			t.Fatalf("unverified email was accepted: %s", final)
		}
		idp.claims = map[string]any{"sub": "sub-link", "email": email, "email_verified": true}
		if _, who := login(t); who != email+" technician" {
			t.Fatalf("signed in as %q", who)
		}
		// Later sign-ins match on the subject even if the email claim changes.
		idp.claims = map[string]any{"sub": "sub-link", "email": "renamed@example.test", "email_verified": true}
		if _, who := login(t); who != email+" technician" {
			t.Fatalf("after rename signed in as %q", who)
		}
	})

	t.Run("a link is never taken over, and every new link is audited", func(t *testing.T) {
		email := "owner.person@example.test"
		cleanupUser(email)
		t.Cleanup(func() { cleanupUser(email) })
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into users (email, name, role_id) values ($1, 'Owner Person', (select id from roles where builtin = 'admin')) returning id`, email).Scan(&id); err != nil {
			t.Fatal(err)
		}
		set(base)
		idp.claims = map[string]any{"sub": "sub-owner", "email": email, "email_verified": true}
		if _, who := login(t); who != email+" admin" {
			t.Fatalf("first sign-in: %q", who)
		}
		var links int
		_ = a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'user' and entity_id = $1 and summary like 'Linked to single sign-on identity sub-owner%'`, strconv.FormatInt(id, 10)).Scan(&links)
		if links != 1 {
			t.Fatalf("%d link entries in the audit log, want 1", links)
		}
		// Another identity at the same provider that shows the same (verified) email is refused.
		idp.claims = map[string]any{"sub": "sub-intruder", "email": email, "email_verified": true}
		if final, who := login(t); final != "/login?sso_error=linked_elsewhere" || !strings.Contains(who, "nobody") {
			t.Fatalf("relinked: %s %q", final, who)
		}
		var subject string
		_ = a.DB.QueryRow(ctx, `select sso_subject from users where id = $1`, id).Scan(&subject)
		if subject != "sub-owner" {
			t.Fatalf("the link moved to %q", subject)
		}
		// After an administrator unlinks the account, the new identity links.
		if _, err := a.DB.Exec(ctx, `update users set sso_issuer = null, sso_subject = null where id = $1`, id); err != nil {
			t.Fatal(err)
		}
		if _, who := login(t); who != email+" admin" {
			t.Fatalf("after unlinking: %q", who)
		}
	})

	t.Run("user names match only when allowed, and only in an allowed domain", func(t *testing.T) {
		email := "named.person@example.test"
		cleanupUser(email)
		t.Cleanup(func() { cleanupUser(email) })
		if _, err := a.DB.Exec(ctx, `insert into users (email, name, role_id) values ($1, 'Named Person', (select id from roles where builtin = 'technician'))`, email); err != nil {
			t.Fatal(err)
		}
		s := base
		s.AllowedDomains = []string{"example.test"}
		set(s) // not Entra ID, and username_as_email unset: off
		idp.claims = map[string]any{"sub": "sub-named", "preferred_username": email, "email_verified": true}
		if final, _ := login(t); final != "/login?sso_error=no_email" {
			t.Fatalf("a user name was used without the setting: %s", final)
		}
		on := true
		s.UsernameAsEmail = &on
		s.AllowedDomains = nil
		set(s)
		// email_verified says nothing about a user name: without an allowed domain it is not trusted.
		if final, _ := login(t); final != "/login?sso_error=unconfirmed_email" {
			t.Fatalf("a user name was trusted on email_verified: %s", final)
		}
		s.AllowedDomains = []string{"example.test"}
		set(s)
		if _, who := login(t); who != email+" technician" {
			t.Fatalf("signed in as %q", who)
		}
	})

	t.Run("an email marked not verified is refused even in an allowed domain", func(t *testing.T) {
		email := "unverified.auto@example.test"
		t.Cleanup(func() { cleanupUser(email) })
		s := base
		s.AutoCreate, s.AllowedDomains = true, []string{"example.test"}
		set(s)
		idp.claims = map[string]any{"sub": "sub-unverified", "email": email, "email_verified": false}
		if final, _ := login(t); final != "/login?sso_error=unverified_email" {
			t.Fatalf("landed on %s", final)
		}
		var n int
		_ = a.DB.QueryRow(ctx, `select count(*) from users where email = $1`, email).Scan(&n)
		if n != 0 {
			t.Fatal("an account was created for an unverified email")
		}
	})

	t.Run("a forged state is refused", func(t *testing.T) {
		set(base)
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(kj.URL + "/api/v1/auth/sso/start")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		resp, err = c.Get(kj.URL + "/api/v1/auth/sso/callback?code=good-code&state=forged")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if loc := resp.Header.Get("Location"); loc != "/login?sso_error=bad_state" {
			t.Fatalf("forged state went to %q", loc)
		}
	})
}

func io_copy(dst *strings.Builder, resp *http.Response) (int64, error) {
	b := make([]byte, 4096)
	var n int64
	for {
		k, err := resp.Body.Read(b)
		dst.Write(b[:k])
		n += int64(k)
		if err != nil {
			return n, nil
		}
	}
}
