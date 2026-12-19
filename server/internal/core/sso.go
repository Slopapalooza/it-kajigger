package core

// Single sign-on with OpenID Connect (Microsoft Entra ID, Google Workspace, Okta, Authentik, Keycloak, ...).
//
// The browser goes to /api/v1/auth/sso/start, which sends it to the identity provider with a state, a nonce, and a
// PKCE challenge kept in a sealed, short-lived cookie. The provider returns it to /api/v1/auth/sso/callback, which
// checks the ID token and signs the technician in:
//   - a technician already linked to this provider's subject signs in;
//   - otherwise an existing technician with the same email is linked, but only when the provider says the email
//     is verified, or does not say and its domain is one of the allowed domains (so a look-alike account at a shared
//     provider cannot take over a technician). A technician already linked to another subject at the same provider
//     is never relinked: an administrator unlinks first;
//   - otherwise, when automatic creation is on and the domain is allowed, a technician is created with the
//     default role and no password.
//
// The email is the email claim. The user name claims (upn, preferred_username) stand in for a missing email only
// when the username_as_email setting is on (by default for Microsoft Entra ID only, where administrators set user
// names); they are trusted only for an allowed domain, never on the strength of email_verified.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

const (
	ssoSettingKey = "sso"
	ssoSecretKey  = "sso.client_secret"
	ssoCookie     = "kj_sso"
	ssoCookieTTL  = 10 * time.Minute
)

type ssoSettings struct {
	Enabled        bool     `json:"enabled"`
	Issuer         string   `json:"issuer"`
	ClientID       string   `json:"client_id"`
	Label          string   `json:"label"`
	AllowedDomains []string `json:"allowed_domains"`
	AutoCreate     bool     `json:"auto_create"`
	DefaultRoleID  int64    `json:"default_role_id"`
	// PasswordLogin is "all" (anyone with a password may also use it) or "admins" (only administrators, as a way
	// in when the identity provider is down).
	PasswordLogin string `json:"password_login"`
	// MFAACRValues are acr values this identity provider uses only for multifactor sign-ins (exact match). A sign-in
	// with one of them counts as a second factor.
	MFAACRValues []string `json:"mfa_acr_values"`
	// UsernameAsEmail lets upn or preferred_username stand in for a missing email claim. Unset (settings saved before
	// 0.1.24), it is on for Microsoft Entra ID and off for other providers.
	UsernameAsEmail *bool `json:"username_as_email"`
}

// usernameAsEmail reports whether a user name claim may stand in for a missing email claim.
func (s ssoSettings) usernameAsEmail() bool {
	if s.UsernameAsEmail != nil {
		return *s.UsernameAsEmail
	}
	return entraIssuer(s.Issuer)
}

// entraIssuer reports whether the issuer is Microsoft Entra ID, whose user names (UPNs) are set by the tenant's
// administrators and whose accounts without a mailbox send no email claim.
func entraIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "login.microsoftonline.com" || h == "sts.windows.net"
}

func (s ssoSettings) label() string {
	if strings.TrimSpace(s.Label) != "" {
		return strings.TrimSpace(s.Label)
	}
	return "single sign-on"
}

func (s ssoSettings) passwordLogin() string {
	if s.PasswordLogin == "admins" {
		return "admins"
	}
	return "all"
}

func (s ssoSettings) domainAllowed(email string) bool {
	_, domain, ok := strings.Cut(strings.ToLower(email), "@")
	if !ok {
		return false
	}
	for _, d := range s.AllowedDomains {
		if strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(d), "@"), domain) {
			return true
		}
	}
	return false
}

// ssoAuditSummary names the changes that decide who signs in and what counts as a second factor: the issuer and the
// multifactor acr values, old and new.
func ssoAuditSummary(old, s ssoSettings) string {
	out := "Updated single sign-on settings"
	if old.Issuer != s.Issuer {
		out += fmt.Sprintf("; issuer %q → %q", old.Issuer, s.Issuer)
	}
	if !slices.Equal(old.MFAACRValues, s.MFAACRValues) {
		list := func(v []string) string {
			b, _ := json.Marshal(v)
			if len(b) > 1500 {
				return strings.ToValidUTF8(string(b[:1500]), "") + "…"
			}
			return string(b)
		}
		if old.MFAACRValues == nil {
			old.MFAACRValues = []string{}
		}
		out += fmt.Sprintf("; multifactor acr values %s → %s", list(old.MFAACRValues), list(s.MFAACRValues))
	}
	if o, n := old.usernameAsEmail(), s.usernameAsEmail(); o != n {
		out += fmt.Sprintf("; user names as email %s → %s", onOff(o), onOff(n))
	}
	return out
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func (m *module) ssoConfig(ctx context.Context) (ssoSettings, error) {
	var s ssoSettings
	_, err := m.a.GetSetting(ctx, ssoSettingKey, &s)
	return s, err
}

func (m *module) callbackURL() string { return m.a.PublicURL() + "/api/v1/auth/sso/callback" }

// Providers are discovered once per issuer and kept; discovery is a network round trip.
var providers sync.Map // issuer -> *oidc.Provider

func provider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	if p, ok := providers.Load(issuer); ok {
		return p.(*oidc.Provider), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	providers.Store(issuer, p)
	return p, nil
}

func (m *module) oauthConfig(ctx context.Context, s ssoSettings) (*oauth2.Config, *oidc.Provider, error) {
	p, err := provider(ctx, s.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("could not reach the identity provider: %w", err)
	}
	secret, err := m.a.GetSecret(ctx, ssoSecretKey)
	if err != nil {
		return nil, nil, err
	}
	return &oauth2.Config{
		ClientID: s.ClientID, ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: m.callbackURL(),
		Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
	}, p, nil
}

// ssoState is what the start step remembers for the callback, sealed in a cookie.
type ssoState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"x"`
	Expires  int64  `json:"e"`
}

func safeNext(next string) string {
	// Browsers drop tabs and line breaks from URLs and treat a backslash as a slash, so "/\t/evil.example" would
	// become "//evil.example"; refuse any of those anywhere in the path.
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "/api/") || strings.ContainsAny(next, "\\\t\r\n") {
		return "/"
	}
	if t := strings.TrimLeft(next, "/"); len(next)-len(t) > 1 {
		return "/"
	}
	return next
}

// ssoFail sends the browser back to the sign-in page with a short error code, which the page turns into a fixed
// sentence (web/src/pages/Auth.tsx). The address never carries free text: anyone can send a technician a link to the
// real sign-in page, and it must not show a message of their choosing.
func ssoFail(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?sso_error="+url.QueryEscape(code), http.StatusFound)
}

// ssoRefusalCode is the sign-in page's code for a refusal message from ssoUser.
func ssoRefusalCode(msg string) string {
	switch {
	case strings.Contains(msg, "account is disabled"):
		return "disabled"
	case strings.Contains(msg, "did not send an email address"):
		return "no_email"
	case strings.Contains(msg, "could not be confirmed"):
		return "unconfirmed_email"
	case strings.Contains(msg, "no IT-Kajigger account"):
		return "no_account"
	case strings.Contains(msg, "already linked"):
		return "linked_elsewhere"
	case strings.Contains(msg, "not verified"):
		return "unverified_email"
	}
	return "refused"
}

// GET /auth/sso/start?next=/path
func (m *module) ssoStart(w http.ResponseWriter, r *http.Request) {
	s, err := m.ssoConfig(r.Context())
	if err != nil || !s.Enabled {
		ssoFail(w, r, "not_configured")
		return
	}
	cfg, _, err := m.oauthConfig(r.Context(), s)
	if err != nil {
		slog.Warn("sso start", "err", err)
		ssoFail(w, r, "unreachable")
		return
	}
	state, _ := auth.NewToken("")
	nonce, _ := auth.NewToken("")
	st := ssoState{State: state, Nonce: nonce, Verifier: oauth2.GenerateVerifier(), Next: safeNext(r.URL.Query().Get("next")),
		Expires: time.Now().Add(ssoCookieTTL).Unix()}
	raw, _ := json.Marshal(st)
	sealed, err := m.a.Vault.Seal(string(raw))
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: base64.RawURLEncoding.EncodeToString(sealed), Path: "/api/v1/auth/sso",
		HttpOnly: true, Secure: m.a.Auth.CookieSecure(r), SameSite: http.SameSiteLaxMode, MaxAge: int(ssoCookieTTL.Seconds())})
	http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusFound)
}

type ssoClaims struct {
	Subject           string `json:"sub"`
	Email             string `json:"email"`
	EmailVerified     *bool  `json:"email_verified"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	UPN               string `json:"upn"`
	// How the identity provider authenticated the user (RFC 8176 amr values, and acr). A sign-in counts as having
	// used a second factor only when these say so.
	AMR []string `json:"amr"`
	ACR string   `json:"acr"`
}

// amrClass is the kind of factor each RFC 8176 amr method is: something known, something held, or something the user
// is. Values that say nothing about the factor (user, rba, mca, wia) are left out.
var amrClass = map[string]string{
	"pwd": "knowledge", "pin": "knowledge", "kba": "knowledge",
	"otp": "possession", "hwk": "possession", "swk": "possession", "sms": "possession", "tel": "possession",
	"sc": "possession", "pop": "possession", "fido": "possession",
	"fpt": "inherence", "face": "inherence", "iris": "inherence", "retina": "inherence", "vbm": "inherence", "bio": "inherence",
}

// papeMultiFactor are the standard acr values (OpenID PAPE) that mean a multifactor sign-in.
var papeMultiFactor = []string{
	"http://schemas.openid.net/pape/policies/2007/06/multi-factor",
	"http://schemas.openid.net/pape/policies/2007/06/multi-factor-physical",
}

// multifactor reports whether the identity provider says the sign-in used more than one factor: amr "mfa", methods of
// two different kinds (a single method such as otp or a security key is one factor), or an acr value that means
// multifactor (the standard PAPE ones, or one configured for this identity provider).
func (c ssoClaims) multifactor(s ssoSettings) bool {
	classes := map[string]bool{}
	for _, m := range c.AMR {
		m = strings.ToLower(m)
		if m == "mfa" {
			return true
		}
		if k, ok := amrClass[m]; ok {
			classes[k] = true
		}
	}
	if len(classes) >= 2 {
		return true
	}
	if c.ACR == "" {
		return false
	}
	return slices.Contains(papeMultiFactor, c.ACR) || slices.Contains(s.MFAACRValues, c.ACR)
}

// email returns the address to match the technician by, and whether it came from the email claim (rather than a user
// name claim, which only usernameAsEmail allows).
func (c ssoClaims) email(s ssoSettings) (string, bool) {
	if v := strings.TrimSpace(c.Email); strings.Contains(v, "@") {
		return strings.ToLower(v), true
	}
	if s.usernameAsEmail() {
		for _, v := range []string{c.UPN, c.PreferredUsername} {
			if v = strings.TrimSpace(v); strings.Contains(v, "@") {
				return strings.ToLower(v), false
			}
		}
	}
	return "", false
}

// GET /auth/sso/callback?code=...&state=...
func (m *module) ssoCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clear := &http.Cookie{Name: ssoCookie, Value: "", Path: "/api/v1/auth/sso", HttpOnly: true, Secure: m.a.Auth.CookieSecure(r), SameSite: http.SameSiteLaxMode, MaxAge: -1}
	c, err := r.Cookie(ssoCookie)
	if err != nil {
		ssoFail(w, r, "expired")
		return
	}
	http.SetCookie(w, clear)
	var st ssoState
	sealed, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err == nil {
		var raw string
		if raw, err = m.a.Vault.Open(sealed); err == nil {
			err = json.Unmarshal([]byte(raw), &st)
		}
	}
	if err != nil || st.State == "" || time.Now().Unix() > st.Expires || r.URL.Query().Get("state") != st.State {
		ssoFail(w, r, "bad_state")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		// The identity provider's own words go to the server log, not into the address.
		slog.Info("sso refused by the identity provider", "error", truncate(e, 100), "description", truncate(r.URL.Query().Get("error_description"), 200))
		ssoFail(w, r, "idp_refused")
		return
	}
	s, err := m.ssoConfig(ctx)
	if err != nil || !s.Enabled {
		ssoFail(w, r, "not_configured")
		return
	}
	cfg, p, err := m.oauthConfig(ctx, s)
	if err != nil {
		slog.Warn("sso callback", "err", err)
		ssoFail(w, r, "unreachable")
		return
	}
	xctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tok, err := cfg.Exchange(xctx, r.URL.Query().Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		slog.Warn("sso code exchange", "err", err)
		ssoFail(w, r, "bad_client")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: s.ClientID}).Verify(xctx, rawID)
	if err != nil || idt.Nonce != st.Nonce {
		slog.Warn("sso id token", "err", err)
		ssoFail(w, r, "bad_token")
		return
	}
	var cl ssoClaims
	if err := idt.Claims(&cl); err != nil || cl.Subject == "" {
		ssoFail(w, r, "no_subject")
		return
	}
	id, msg, err := m.ssoUser(ctx, s, idt.Issuer, cl)
	if err != nil {
		slog.Error("sso user", "err", err)
		ssoFail(w, r, "failed")
		return
	}
	if msg != "" {
		slog.Info("sso sign-in refused", "reason", msg)
		ssoFail(w, r, ssoRefusalCode(msg))
		return
	}
	// Single sign-on counts as a second factor (needed for some admin access actions) only when the identity provider's
	// amr or acr claim says the sign-in was multifactor.
	factor := ""
	if cl.multifactor(s) {
		factor = "sso"
	}
	if err := m.a.Auth.StartSessionWith(w, r, id, factor); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_, _ = m.a.DB.Exec(ctx, `insert into audit_log(user_id, user_name, action, entity_type, entity_id, summary, ip)
		select id, name, 'login', 'user', id::text, 'Signed in with single sign-on', $2 from users where id = $1`, id, httpx.ClientIP(r))
	http.Redirect(w, r, safeNext(st.Next), http.StatusFound)
}

// Refusals ssoUser shows the person (ssoRefusalCode maps them to the sign-in page's codes).
const (
	ssoMsgDisabled   = "Your IT-Kajigger account is disabled."
	ssoMsgNoEmail    = "The identity provider did not send an email address, so the account cannot be matched."
	ssoMsgUnconfirm  = "Your email address could not be confirmed with the identity provider. Ask an administrator to add your email domain to the single sign-on settings."
	ssoMsgUnverified = "The identity provider says your email address is not verified. Verify it there, then sign in again."
	ssoMsgLinked     = "Your IT-Kajigger account is already linked to another identity at this identity provider. Ask an administrator to unlink it."
)

// ssoUser finds, links, or creates the technician for a verified identity. A non-empty message means the sign-in
// is refused for a reason the person should see.
func (m *module) ssoUser(ctx context.Context, s ssoSettings, issuer string, cl ssoClaims) (int64, string, error) {
	var id int64
	var disabled bool
	err := m.a.DB.QueryRow(ctx, `select id, disabled from users where sso_issuer = $1 and sso_subject = $2`, issuer, cl.Subject).Scan(&id, &disabled)
	if err == nil {
		if disabled {
			return 0, ssoMsgDisabled, nil
		}
		return id, "", nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, "", err
	}
	email, fromClaim := cl.email(s)
	if email == "" {
		return 0, ssoMsgNoEmail, nil
	}
	// An email the provider itself marks as not verified is never trusted, whatever its domain. A user name is trusted
	// only for an allowed domain; email_verified says nothing about it.
	unverified := fromClaim && cl.EmailVerified != nil && !*cl.EmailVerified
	trusted := !unverified && ((fromClaim && cl.EmailVerified != nil && *cl.EmailVerified) || s.domainAllowed(email))
	var name string
	var linkedIssuer, linkedSubject *string
	err = m.a.DB.QueryRow(ctx, `select id, name, disabled, sso_issuer, sso_subject from users where lower(email) = $1`, email).
		Scan(&id, &name, &disabled, &linkedIssuer, &linkedSubject)
	switch {
	case err == nil:
		if unverified {
			return 0, ssoMsgUnverified, nil
		}
		if !trusted {
			return 0, ssoMsgUnconfirm, nil
		}
		if disabled {
			return 0, ssoMsgDisabled, nil
		}
		// Never take over a link: another identity at this provider that shows the same email is refused, and an
		// administrator unlinks the account if the person really has a new identity.
		if linkedSubject != nil && linkedIssuer != nil && *linkedIssuer == issuer {
			slog.Warn("sso sign-in refused: the account is linked to another subject", "user_id", id)
			return 0, ssoMsgLinked, nil
		}
		tag, err := m.a.DB.Exec(ctx, `update users set sso_issuer = $2, sso_subject = $3, updated_at = now()
			where id = $1 and (sso_subject is null or sso_issuer is distinct from $2)`, id, issuer, cl.Subject)
		if err != nil {
			return 0, "", err
		}
		if tag.RowsAffected() == 0 {
			return 0, ssoMsgLinked, nil
		}
		summary := "Linked to single sign-on identity " + truncate(cl.Subject, 200) + " at " + truncate(issuer, 200)
		if linkedSubject != nil && linkedIssuer != nil {
			summary += " (replaces a link to " + truncate(*linkedIssuer, 200) + ")"
		}
		_, _ = m.a.DB.Exec(ctx, `insert into audit_log(user_id, user_name, action, entity_type, entity_id, summary)
			values ($1, $2, 'update', 'user', $3, $4)`, id, name, strconv.FormatInt(id, 10), summary)
		return id, "", nil
	case !errors.Is(err, pgx.ErrNoRows):
		return 0, "", err
	}
	if !s.AutoCreate || !s.domainAllowed(email) {
		return 0, "There is no IT-Kajigger account for " + email + ". Ask an administrator to add you.", nil
	}
	if unverified {
		return 0, ssoMsgUnverified, nil
	}
	name = strings.TrimSpace(cl.Name)
	if name == "" {
		name = email
	}
	err = m.a.DB.QueryRow(ctx, `insert into users (email, name, role_id, sso_issuer, sso_subject, preferences)
		values ($1, $2, coalesce((select id from roles where id = $3), (select id from roles where builtin = 'readonly')), $4, $5, $6::text::jsonb) returning id`,
		email, name, s.DefaultRoleID, issuer, cl.Subject, newUserPreferences()).Scan(&id)
	if err != nil {
		return 0, "", err
	}
	_, _ = m.a.DB.Exec(ctx, `insert into audit_log(user_id, user_name, action, entity_type, entity_id, summary)
		values ($1, $2, 'create', 'user', $1::text, 'Created by single sign-on')`, id, name)
	return id, "", nil
}

// ---------------------------------------------------------------- settings (administrators)

func (m *module) ssoView(ctx context.Context) (map[string]any, error) {
	s, err := m.ssoConfig(ctx)
	if err != nil {
		return nil, err
	}
	secret, err := m.a.GetSecret(ctx, ssoSecretKey)
	if err != nil {
		return nil, err
	}
	if s.AllowedDomains == nil {
		s.AllowedDomains = []string{}
	}
	on := s.usernameAsEmail()
	s.UsernameAsEmail = &on
	return map[string]any{"config": s, "has_client_secret": secret != "", "callback_url": m.callbackURL(),
		"start_url": m.a.PublicURL() + "/api/v1/auth/sso/start"}, nil
}

func (m *module) getSSO(w http.ResponseWriter, r *http.Request) error {
	v, err := m.ssoView(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

func (m *module) putSSO(w http.ResponseWriter, r *http.Request) error {
	// Pointing sign-in at another identity provider is account security, which API keys cannot change.
	if err := noAPIKey(auth.From(r.Context())); err != nil {
		return err
	}
	var in struct {
		ssoSettings
		ClientSecret      *string `json:"client_secret"`
		ClearClientSecret bool    `json:"clear_client_secret"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	s := in.ssoSettings
	s.Issuer = strings.TrimRight(strings.TrimSpace(s.Issuer), "/")
	s.ClientID = strings.TrimSpace(s.ClientID)
	s.Label = strings.TrimSpace(s.Label)
	domains := []string{}
	for _, d := range s.AllowedDomains {
		if d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@")); d != "" {
			domains = append(domains, d)
		}
	}
	s.AllowedDomains = domains
	acrs := []string{}
	for _, v := range s.MFAACRValues {
		if v = strings.TrimSpace(v); v != "" && len(v) <= 512 && !slices.Contains(acrs, v) {
			acrs = append(acrs, v)
		}
	}
	if len(acrs) > 20 {
		return httpx.BadRequest("at most 20 multifactor acr values")
	}
	s.MFAACRValues = acrs
	if s.PasswordLogin != "admins" {
		s.PasswordLogin = "all"
	}
	if s.Issuer != "" {
		u, err := url.Parse(s.Issuer)
		if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
			return httpx.BadRequest("the issuer must be an https:// address")
		}
		if strings.Contains(strings.ToLower(s.Issuer), "login.microsoftonline.com/common") || strings.Contains(strings.ToLower(s.Issuer), "login.microsoftonline.com/organizations") {
			return httpx.BadRequest("use your own tenant's issuer (https://login.microsoftonline.com/<tenant id>/v2.0), not common or organizations")
		}
	}
	if s.Enabled && (s.Issuer == "" || s.ClientID == "") {
		return httpx.BadRequest("the issuer and client ID are required to turn single sign-on on")
	}
	if s.DefaultRoleID != 0 {
		var builtin *string
		if err := m.a.DB.QueryRow(r.Context(), `select builtin from roles where id = $1`, s.DefaultRoleID).Scan(&builtin); err != nil {
			return httpx.BadRequest("the default role does not exist")
		}
		if builtin != nil && *builtin == "admin" {
			return httpx.BadRequest("new technicians cannot get the Administrator role automatically")
		}
	}
	old, err := m.ssoConfig(r.Context())
	if err != nil {
		return err
	}
	if in.ClearClientSecret {
		if err := m.a.SetSecret(r.Context(), ssoSecretKey, ""); err != nil {
			return err
		}
	} else if in.ClientSecret != nil && strings.TrimSpace(*in.ClientSecret) != "" {
		if err := m.a.SetSecret(r.Context(), ssoSecretKey, strings.TrimSpace(*in.ClientSecret)); err != nil {
			return err
		}
	}
	if err := m.a.SetSetting(r.Context(), ssoSettingKey, s); err != nil {
		return err
	}
	providers.Delete(s.Issuer) // discover again with the new settings
	m.a.Audit(r, "update", "setting", ssoSettingKey, 0, ssoAuditSummary(old, s))
	return m.getSSO(w, r)
}

// POST /sso/test {issuer?}: discovery against the issuer (the saved one unless another is sent).
func (m *module) testSSO(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Issuer string `json:"issuer"`
	}
	_ = httpx.Decode(r, &in)
	issuer := strings.TrimRight(strings.TrimSpace(in.Issuer), "/")
	if issuer == "" {
		s, err := m.ssoConfig(r.Context())
		if err != nil {
			return err
		}
		issuer = s.Issuer
	}
	if issuer == "" {
		return httpx.BadRequest("enter the issuer first")
	}
	// The same rule as saving: only an https:// issuer is fetched, so the test cannot be pointed at plain-HTTP
	// internal addresses.
	if u, err := url.Parse(issuer); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return httpx.BadRequest("the issuer must be an https:// address")
	}
	providers.Delete(issuer)
	p, err := provider(r.Context(), issuer)
	if err != nil {
		// The error can carry the body of whatever answered; show only the first line, shortened.
		msg, _, _ := strings.Cut(err.Error(), "\n")
		httpx.OK(w, map[string]any{"ok": false, "error": truncate(msg, 200)})
		return nil
	}
	var meta struct {
		AuthURL  string `json:"authorization_endpoint"`
		TokenURL string `json:"token_endpoint"`
	}
	_ = p.Claims(&meta)
	httpx.OK(w, map[string]any{"ok": true, "authorization_endpoint": meta.AuthURL, "token_endpoint": meta.TokenURL})
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
