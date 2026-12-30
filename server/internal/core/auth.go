package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/version"
)

// loginLimiter throttles failed sign-ins (and two-factor codes) within a 10-minute window: 5 failures per IP and
// email, 30 per IP across all emails (so one address cannot try a password against every account), and 20 per
// email from anywhere. The IP comes from X-Forwarded-For, which a caller can make up, so the
// per-email limit is what actually caps password guessing against one account.
//
// Each attempt is counted when it starts (take) and forgiven when it turns out not to be a failure, so a burst of
// parallel requests cannot all pass the check before the first failure is recorded. Once an account reaches its
// per-email limit, only IP addresses it signed in from before (in the last 90 days) can keep trying, within their
// own per-IP limits: someone who knows the address cannot lock its technician out from everywhere.
type loginLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
	swept time.Time
	// held remembers when an account's hold was last written to the audit log, so it is written once per window.
	held map[string]time.Time
}

// limitHit says which limit refused an attempt.
type limitHit int

const (
	hitNone    limitHit = iota
	hitAddress          // the per-IP-and-email or the per-IP limit
	hitAccount          // the per-email limit
)

// maxEmailLen is the longest email address accepted for sign-in (the limit of an address in mail).
const maxEmailLen = 254

const (
	limitWindow     = 10 * time.Minute
	limitPerIP      = 5
	limitPerEmail   = 20
	limitPerAddress = 30
)

// addressKey is the per-IP key across all emails, derived from a per-IP-and-email key.
func addressKey(ipKey string) string {
	ip, _, _ := strings.Cut(ipKey, "|")
	return "@" + ip
}

// loginKeys returns the per-IP and the per-email limiter keys for a sign-in attempt.
func loginKeys(r *http.Request, email string) (ipKey, emailKey string) {
	e := strings.ToLower(strings.TrimSpace(email))
	return httpx.ClientIP(r) + "|" + e, "*|" + e
}

func (l *loginLimiter) recent(key string, cut time.Time) int {
	kept := l.fails[key][:0]
	for _, t := range l.fails[key] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.fails, key)
	} else {
		l.fails[key] = kept
	}
	return len(kept)
}

func (l *loginLimiter) blocked(ipKey, emailKey string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.check(ipKey, emailKey, false) != hitNone
}

func (l *loginLimiter) check(ipKey, emailKey string, skipAccount bool) limitHit {
	cut := time.Now().Add(-limitWindow)
	if l.recent(ipKey, cut) >= limitPerIP || l.recent(addressKey(ipKey), cut) >= limitPerAddress {
		return hitAddress
	}
	if !skipAccount && l.recent(emailKey, cut) >= limitPerEmail {
		return hitAccount
	}
	return hitNone
}

// take checks the limits and, when none is reached, counts the attempt at once as a failure. It returns the time it
// was counted at, for forgive. skipAccount ignores the per-email limit (for an address the account signed in from).
func (l *loginLimiter) take(ipKey, emailKey string, skipAccount bool) (time.Time, limitHit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if hit := l.check(ipKey, emailKey, skipAccount); hit != hitNone {
		return time.Time{}, hit
	}
	now := time.Now()
	for _, k := range []string{ipKey, addressKey(ipKey), emailKey} {
		l.fails[k] = append(l.fails[k], now)
	}
	l.sweep(now)
	return now, hitNone
}

// forgive takes back an attempt counted by take that turned out not to be a failure.
func (l *loginLimiter) forgive(at time.Time, ipKey, emailKey string) {
	if at.IsZero() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range []string{ipKey, addressKey(ipKey), emailKey} {
		list := l.fails[k]
		for i, t := range list {
			if t.Equal(at) {
				l.fails[k] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(l.fails[k]) == 0 {
			delete(l.fails, k)
		}
	}
}

// note counts a refused attempt against the caller's IP only, so a caller that keeps knocking on a held account is
// stopped by its per-IP limit.
func (l *loginLimiter) note(ipKey string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := addressKey(ipKey)
	l.fails[a] = append(l.fails[a], time.Now())
}

// newHold reports whether the account just reached its per-email limit and the hold has not been reported in this
// window (so the audit log gets one entry per hold, not one per attempt).
func (l *loginLimiter) newHold(emailKey string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.recent(emailKey, now.Add(-limitWindow)) < limitPerEmail {
		return false
	}
	if t, ok := l.held[emailKey]; ok && now.Sub(t) < limitWindow {
		return false
	}
	if l.held == nil {
		l.held = map[string]time.Time{}
	}
	l.held[emailKey] = now
	return true
}

func (l *loginLimiter) fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, k := range keys {
		l.fails[k] = append(l.fails[k], now)
		if !strings.HasPrefix(k, "*|") {
			a := addressKey(k)
			l.fails[a] = append(l.fails[a], now)
		}
	}
	l.sweep(now)
}

// sweep forgets keys that have aged out, so made-up emails or addresses cannot grow the map without bound.
func (l *loginLimiter) sweep(now time.Time) {
	if now.Sub(l.swept) > limitWindow {
		l.swept = now
		for k := range l.fails {
			l.recent(k, now.Add(-limitWindow))
		}
		for k, t := range l.held {
			if now.Sub(t) > limitWindow {
				delete(l.held, k)
			}
		}
	}
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.fails, key)
	l.mu.Unlock()
}

var limiter = &loginLimiter{fails: map[string][]time.Time{}}

// signedInFrom reports whether the technician with this email signed in from ip in the last 90 days (the audit log's
// sign-in entries).
func (m *module) signedInFrom(ctx context.Context, email, ip string) (bool, error) {
	var ok bool
	err := m.a.DB.QueryRow(ctx, `select exists(select 1 from users u
		join audit_log a on a.entity_type = 'user' and a.entity_id = u.id::text
		where lower(u.email) = lower($1) and a.action = 'login' and a.ip = $2 and a.ts > now() - interval '90 days')`, email, ip).Scan(&ok)
	return ok, err
}

// newUserPreferences are a new account's UI preferences: What's new counts as seen for the version that is running,
// so a new technician is not shown notes of releases from before they joined.
func newUserPreferences() string {
	b, _ := json.Marshal(map[string]string{"whats_new_seen": version.Version})
	return string(b)
}

// GET /auth/status: tells the UI whether first-run setup is needed and who is signed in.
func (m *module) authStatus(w http.ResponseWriter, r *http.Request) error {
	setup, err := m.a.SetupState(r.Context())
	if err != nil {
		return err
	}
	// setup_code_required tells the install script that this version asks for the setup code (older ones do not).
	out := map[string]any{"needs_setup": setup == app.SetupOpen, "setup_code_required": setup == app.SetupOpen,
		"setup_closed": setup == app.SetupClosed, "user": nil}
	if u := auth.From(r.Context()); u != nil {
		me, err := m.a.QueryMap(r.Context(), `select id, email, name, totp_enabled, preferences,
			password_hash is not null as has_password, sso_subject is not null as sso_linked from users where id = $1`, u.ID)
		if err != nil {
			return err
		}
		me["role"] = u.Role
		me["role_name"] = u.RoleName
		me["permissions"] = u.PermissionList()
		me["all_clients"] = u.AllClients
		me["client_ids"] = u.ClientIDs
		out["user"] = me
		out["version"] = version.Version // only to signed-in users: it tells an attacker which flaws to try
	}
	// Maintenance mode is shown to everyone, also on the sign-in page; who started it only to signed-in users.
	if mi := m.a.Maint.Info(); mi != nil && auth.From(r.Context()) == nil {
		out["maintenance"] = map[string]any{"reason": mi.Reason, "ends_at": mi.EndsAt}
	} else {
		out["maintenance"] = mi
	}
	sso, err := m.ssoConfig(r.Context())
	if err != nil {
		return err
	}
	out["sso"] = map[string]any{"enabled": sso.Enabled, "label": sso.label(), "password_login": sso.passwordLogin()}
	var company map[string]any
	if _, err := m.a.GetSetting(r.Context(), "company", &company); err != nil {
		return err
	}
	out["company_name"] = company["name"]
	out["logo_url"] = m.a.LogoURL(r.Context())
	// The operating mode decides which pages the UI shows; the company's client id only to signed-in users.
	md := m.a.GetMode(r.Context())
	out["mode"] = md.Mode
	if auth.From(r.Context()) != nil && md.Single() {
		out["company_client_id"] = md.CompanyClientID
	}
	httpx.OK(w, out)
	return nil
}

// POST /auth/setup: creates the first administrator. Only works while the first-run page is open (no users, and the
// server was not set up before), with the setup code in the X-Setup-Code header.
func (m *module) setup(w http.ResponseWriter, r *http.Request) error {
	if err := m.a.CheckSetup(r); err != nil {
		return err
	}
	var in struct{ Name, Email, Password, Company, Mode string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Mode != "" && in.Mode != app.ModeSingle && in.Mode != app.ModeMSP {
		return httpx.BadRequest(`mode must be "single" or "msp"`)
	}
	in.Name, in.Email = strings.TrimSpace(in.Name), strings.TrimSpace(in.Email)
	if in.Name == "" || !strings.Contains(in.Email, "@") {
		return httpx.BadRequest("name and a valid email are required")
	}
	if err := auth.ValidatePassword(in.Password); err != nil {
		return err
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	// A restore from a backup started on this page replaces the database, administrators included.
	var restoring bool
	if err := m.a.DB.QueryRow(r.Context(), `select exists(select 1 from update_runs
		where state not in ('succeeded', 'failed', 'rolled_back', 'rollback_failed', 'canceled'))`).Scan(&restoring); err != nil {
		return err
	}
	if restoring {
		return httpx.Conflict("A backup is being restored on this server. Wait for it to finish, then sign in with an account from the backup.")
	}
	var id int64
	// The where-clause makes this a no-op if another request already created a user.
	err = m.a.DB.QueryRow(r.Context(), `insert into users(email, name, password_hash, role_id, preferences)
		select $1, $2, $3, (select id from roles where builtin = 'admin'), $4::text::jsonb where not exists (select 1 from users) returning id`,
		in.Email, in.Name, hash, newUserPreferences()).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return app.ErrSetUp
	}
	if err != nil {
		return err
	}
	m.a.CloseSetup(httpx.ClientIP(r))
	if c := strings.TrimSpace(in.Company); c != "" {
		if err := m.a.SetSetting(r.Context(), "company", map[string]any{"name": c}); err != nil {
			return err
		}
	}
	if err := m.setupMode(r.Context(), in.Mode); err != nil {
		return err
	}
	if err := m.a.Auth.StartSession(w, r, id); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /auth/login
func (m *module) login(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Email, Password, Code string }
	invalidCred := &httpx.Error{Status: http.StatusUnauthorized, Message: "incorrect email or password", Code: "invalid_credentials"}
	tooMany := &httpx.Error{Status: http.StatusTooManyRequests, Message: "too many failed sign-in attempts; try again in a few minutes"}
	arrived, allowed := limiter.reading(httpx.ClientIP(r))
	if !allowed {
		return tooMany
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	arrived()
	if len(strings.TrimSpace(in.Email)) > maxEmailLen {
		return invalidCred // no account has such an address; nothing about it is kept
	}
	key, emailKey := loginKeys(r, in.Email)
	at, hit := limiter.take(key, emailKey, false)
	if hit == hitAccount {
		// The account is held: only an address it signed in from before may keep trying.
		known, err := m.signedInFrom(r.Context(), strings.TrimSpace(in.Email), httpx.ClientIP(r))
		if err != nil {
			return err
		}
		if known {
			at, hit = limiter.take(key, emailKey, true)
		} else {
			limiter.note(key)
		}
	}
	if hit != hitNone {
		return tooMany
	}
	// The attempt counts as a failure unless it turns out otherwise.
	failed := true
	defer func() {
		if !failed {
			limiter.forgive(at, key, emailKey)
		}
	}()
	var (
		id         int64
		hash       *string
		name       string
		totpOn     bool
		totpSecret []byte
		disabled   bool
		isAdmin    bool
	)
	err := m.a.DB.QueryRow(r.Context(), `select u.id, u.name, u.password_hash, u.totp_enabled, u.totp_secret_enc, u.disabled, 'admin' = any(r.permissions)
		from users u join roles r on r.id = u.role_id where u.email = $1`,
		strings.TrimSpace(in.Email)).Scan(&id, &name, &hash, &totpOn, &totpSecret, &disabled, &isAdmin)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && hash == nil) {
		if err := auth.EqualizeTiming(r.Context(), in.Password); err != nil {
			failed = false
			return err
		}
		return invalidCred
	}
	if err != nil {
		failed = false
		return err
	}
	ok, err := auth.CheckPassword(r.Context(), *hash, in.Password)
	if err != nil {
		failed = false
		return err
	}
	if !ok || disabled {
		m.reportHold(r, emailKey, id, strings.TrimSpace(in.Email))
		return invalidCred
	}
	if sso, err := m.ssoConfig(r.Context()); err != nil {
		failed = false
		return err
	} else if sso.Enabled && sso.passwordLogin() == "admins" && !isAdmin {
		failed = false
		return &httpx.Error{Status: http.StatusForbidden, Message: "sign in with " + sso.label() + " instead", Code: "sso_required"}
	}
	if totpOn {
		if in.Code == "" {
			failed = false
			return &httpx.Error{Status: http.StatusUnauthorized, Message: "enter the code from your authenticator app", Code: "totp_required"}
		}
		secret, err := m.a.Vault.Open(totpSecret)
		if err != nil {
			failed = false
			return err
		}
		if !totp.Validate(strings.TrimSpace(in.Code), secret) || !usedCodes.first(id, strings.TrimSpace(in.Code)) {
			m.reportHold(r, emailKey, id, strings.TrimSpace(in.Email))
			return &httpx.Error{Status: http.StatusUnauthorized, Message: "that code is not valid", Code: "totp_invalid"}
		}
	}
	failed = false
	limiter.reset(key)
	if err := m.a.Auth.StartSessionWith(w, r, id, map[bool]string{true: "totp"}[totpOn]); err != nil {
		return err
	}
	_, _ = m.a.DB.Exec(r.Context(), `insert into audit_log(user_id, user_name, action, entity_type, entity_id, summary, ip)
		values($1,$2,'login','user',$1::text,'Signed in',$3)`, id, name, httpx.ClientIP(r))
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// reportHold writes one audit entry when failed attempts put an existing account on hold.
func (m *module) reportHold(r *http.Request, emailKey string, id int64, email string) {
	if !limiter.newHold(emailKey) {
		return
	}
	_, _ = m.a.DB.Exec(context.WithoutCancel(r.Context()), `insert into audit_log(action, entity_type, entity_id, summary, ip)
		values('login_held', 'user', $1, $2, $3)`, strconv.FormatInt(id, 10),
		fmt.Sprintf("Password sign-in held for %s after %d failed attempts in 10 minutes; only addresses it signed in from before can try for now", email, limitPerEmail),
		httpx.ClientIP(r))
}

// POST /auth/logout
func (m *module) logout(w http.ResponseWriter, r *http.Request) error {
	m.a.Auth.EndSession(w, r)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// noAPIKey refuses account-security changes made with an API key: a leaked key must not be able to take over the
// account (change its password or two-factor) or outlive its own revocation by minting more keys.
func noAPIKey(u *auth.User) error {
	if u.ViaAPIKey {
		return httpx.Forbidden("sign in to IT-Kajigger to do this; API keys cannot change account security")
	}
	return nil
}

// POST /me/password
func (m *module) changePassword(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	if err := noAPIKey(u); err != nil {
		return err
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
		// KeepAPIKeys keeps the account's API keys; by default they are revoked with the old password, since
		// whoever knew it could have made them.
		KeepAPIKeys bool `json:"keep_api_keys"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var hash *string
	if err := m.a.DB.QueryRow(r.Context(), `select password_hash from users where id = $1`, u.ID).Scan(&hash); err != nil {
		return err
	}
	if hash == nil {
		return httpx.BadRequest("your account signs in with single sign-on and has no password; ask an administrator to set one")
	}
	if ok, err := checkOwnPassword(r.Context(), u, *hash, in.Current); err != nil {
		return err
	} else if !ok {
		return httpx.BadRequest("current password is incorrect")
	}
	if err := auth.ValidatePassword(in.New); err != nil {
		return err
	}
	nh, err := auth.HashPassword(in.New)
	if err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(r.Context(), `update users set password_hash = $1, updated_at = now() where id = $2`, nh, u.ID); err != nil {
		return err
	}
	// Sign out everywhere else: whoever knew the old password may hold a session.
	current := ""
	if c, err := r.Cookie(auth.CookieName); err == nil {
		current = auth.HashToken(c.Value)
	}
	if _, err := m.a.DB.Exec(r.Context(), `delete from sessions where user_id = $1 and id <> $2`, u.ID, current); err != nil {
		return err
	}
	var revoked int64
	if !in.KeepAPIKeys {
		tag, err := m.a.DB.Exec(r.Context(), `delete from api_keys where user_id = $1`, u.ID)
		if err != nil {
			return err
		}
		revoked = tag.RowsAffected()
	}
	summary := "Changed own password"
	switch {
	case revoked > 0:
		summary += fmt.Sprintf(" (%d API keys revoked)", revoked)
	case in.KeepAPIKeys:
		summary += " (API keys kept)"
	}
	m.a.Audit(r, "update", "user", u.ID, 0, summary)
	httpx.OK(w, map[string]any{"ok": true, "api_keys_revoked": revoked})
	return nil
}

// confirmLimiter counts wrong passwords given inside a session (changing the password or two-factor, making an API
// key), so a stolen session cannot be used to guess the password. It is apart from the sign-in limiter: guesses here
// never keep the technician from signing in.
var confirmLimiter = &loginLimiter{fails: map[string][]time.Time{}}

// checkOwnPassword checks a signed-in technician's password, limitPerIP wrong ones in limitWindow per account.
func checkOwnPassword(ctx context.Context, u *auth.User, hash, password string) (bool, error) {
	key, all := fmt.Sprintf("u%d|", u.ID), fmt.Sprintf("*|u%d", u.ID)
	at, hit := confirmLimiter.take(key, all, false)
	if hit != hitNone {
		return false, &httpx.Error{Status: http.StatusTooManyRequests, Message: "too many wrong passwords; try again in a few minutes"}
	}
	ok, err := auth.CheckPassword(ctx, hash, password)
	if ok || err != nil {
		confirmLimiter.forgive(at, key, all)
	}
	return ok, err
}

// reauthWindow is how recent a single sign-on must be to stand in for a password (accounts without one).
const reauthWindow = 10 * time.Minute

// confirmIdentity asks a browser session to prove it is the technician before an action that outlives the session:
// the account password, or for an account without one (single sign-on only), a sign-in in the last reauthWindow.
// what completes the sentence in the error ("enter your current password to <what>").
func (m *module) confirmIdentity(r *http.Request, u *auth.User, password, what string) error {
	var hash *string
	if err := m.a.DB.QueryRow(r.Context(), `select password_hash from users where id = $1`, u.ID).Scan(&hash); err != nil {
		return err
	}
	if hash == nil {
		var fresh bool
		if c, err := r.Cookie(auth.CookieName); err == nil {
			if err := m.a.DB.QueryRow(r.Context(), `select exists(select 1 from sessions where id = $1 and created_at > now() - $2::text::interval)`,
				auth.HashToken(c.Value), fmt.Sprintf("%d seconds", int(reauthWindow.Seconds()))).Scan(&fresh); err != nil {
				return err
			}
		}
		if !fresh {
			return &httpx.Error{Status: http.StatusForbidden, Code: "reauth_required",
				Message: fmt.Sprintf("sign in again with single sign-on, then %s within %d minutes", what, int(reauthWindow.Minutes()))}
		}
		return nil
	}
	wrong := &httpx.Error{Status: http.StatusForbidden, Code: "password_required", Message: "enter your current password to " + what}
	if password == "" {
		return wrong
	}
	if ok, err := checkOwnPassword(r.Context(), u, *hash, password); err != nil {
		return err
	} else if !ok {
		return wrong
	}
	return nil
}

// ConfirmIdentity is confirmIdentity for other modules: creating a client export asks for the password too.
func ConfirmIdentity(a *app.App, r *http.Request, u *auth.User, password, what string) error {
	return (&module{a: a}).confirmIdentity(r, u, password, what)
}

// PATCH /me: update own name and UI preferences.
func (m *module) updateMe(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	var in struct {
		Name        *string         `json:"name"`
		Preferences *map[string]any `json:"preferences"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" && strings.TrimSpace(*in.Name) != u.Name {
		if _, err := m.a.DB.Exec(r.Context(), `update users set name = $1, updated_at = now() where id = $2`, strings.TrimSpace(*in.Name), u.ID); err != nil {
			return err
		}
		// Later audit rows carry the new name; this one ties it to the old.
		m.a.Audit(r, "update", "user", u.ID, 0, fmt.Sprintf("Changed own name %q → %q", u.Name, strings.TrimSpace(*in.Name)))
	}
	if in.Preferences != nil {
		// UI preferences are a few small keys; the cap (on the merged result) keeps one account from storing
		// megabytes in its row.
		tag, err := m.a.DB.Exec(r.Context(), `update users set preferences = preferences || $1, updated_at = now()
			where id = $2 and length((preferences || $1)::text) <= 65536`, *in.Preferences, u.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.BadRequest("preferences are limited to 64 KB")
		}
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /me/totp/setup {password}: generates a new secret (not active until confirmed). Refused while two-factor is
// on, so a session alone cannot switch it off; turning it off asks for the password.
func (m *module) totpSetup(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	if err := noAPIKey(u); err != nil {
		return err
	}
	var in struct{ Password string }
	_ = httpx.Decode(r, &in) // an empty body is refused below with the reason
	if err := m.reauthForSecondFactor(r, u, in.Password); err != nil {
		return err
	}
	var on bool
	if err := m.a.DB.QueryRow(r.Context(), `select totp_enabled from users where id = $1`, u.ID).Scan(&on); err != nil {
		return err
	}
	if on {
		return httpx.Conflict("two-factor authentication is already on; turn it off first")
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "IT-Kajigger", AccountName: u.Email})
	if err != nil {
		return err
	}
	enc, err := m.a.Vault.Seal(key.Secret())
	if err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(r.Context(), `update users set totp_secret_enc = $1, totp_enabled = false where id = $2`, enc, u.ID); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"secret": key.Secret(), "url": key.URL()})
	return nil
}

// holdsJIT reports whether the technician has any admin access (JIT) permission: their second factor gates grants, so
// setting one up needs the account password again, not just a stolen session.
func holdsJIT(u *auth.User) bool {
	for _, p := range auth.Permissions {
		if strings.HasPrefix(p.Key, "jit.") && u.Can(p.Key) {
			return true
		}
	}
	return false
}

// reauthForSecondFactor makes sure the session belongs to the technician before an authenticator is added to the
// account: a code from it passes Ghost Shell's "ask for a code" policy and admin access approvals, so a stolen session
// must not be able to add its own. Accounts with a password give it again. An account without one (single sign-on
// only) may add an authenticator only from a sign-in the identity provider reported as multifactor, and never when it
// holds an admin access (JIT) permission: its second factor for those comes from the identity provider.
func (m *module) reauthForSecondFactor(r *http.Request, u *auth.User, password string) error {
	var hasPassword bool
	if err := m.a.DB.QueryRow(r.Context(), `select password_hash is not null from users where id = $1`, u.ID).Scan(&hasPassword); err != nil {
		return err
	}
	if !hasPassword && !holdsJIT(u) {
		if u.SecondFactor != "sso" {
			return &httpx.Error{Status: http.StatusForbidden, Code: "mfa_sign_in_required",
				Message: "this account signs in with single sign-on only; adding an authenticator needs a sign-in your identity provider reports as multifactor"}
		}
		return nil
	}
	return m.checkPassword(r, u, password)
}

func (m *module) checkPassword(r *http.Request, u *auth.User, password string) error {
	var hash *string
	if err := m.a.DB.QueryRow(r.Context(), `select password_hash from users where id = $1`, u.ID).Scan(&hash); err != nil {
		return err
	}
	if hash == nil {
		return httpx.Forbidden("this account signs in with single sign-on only; its second factor comes from the identity provider")
	}
	if password == "" {
		return &httpx.Error{Status: http.StatusForbidden, Code: "password_required", Message: "enter your current password to set up two-factor authentication"}
	}
	if ok, err := checkOwnPassword(r.Context(), u, *hash, password); err != nil {
		return err
	} else if !ok {
		return &httpx.Error{Status: http.StatusForbidden, Code: "password_required", Message: "enter your current password to set up two-factor authentication"}
	}
	return nil
}

// POST /me/totp/enable {code, password}
func (m *module) totpEnable(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	if err := noAPIKey(u); err != nil {
		return err
	}
	var in struct{ Code, Password string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := m.reauthForSecondFactor(r, u, in.Password); err != nil {
		return err
	}
	var enc []byte
	if err := m.a.DB.QueryRow(r.Context(), `select totp_secret_enc from users where id = $1`, u.ID).Scan(&enc); err != nil {
		return err
	}
	secret, err := m.a.Vault.Open(enc)
	if err != nil {
		return err
	}
	if secret == "" || !totp.Validate(strings.TrimSpace(in.Code), secret) {
		return httpx.BadRequest("that code is not valid")
	}
	usedCodes.first(u.ID, strings.TrimSpace(in.Code)) // the code that turned it on cannot also sign in
	if _, err := m.a.DB.Exec(r.Context(), `update users set totp_enabled = true where id = $1`, u.ID); err != nil {
		return err
	}
	m.a.Audit(r, "update", "user", u.ID, 0, "Enabled two-factor authentication")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /me/totp/disable {password}
func (m *module) totpDisable(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	if err := noAPIKey(u); err != nil {
		return err
	}
	var in struct{ Password string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var hash *string
	if err := m.a.DB.QueryRow(r.Context(), `select password_hash from users where id = $1`, u.ID).Scan(&hash); err != nil {
		return err
	}
	if hash == nil {
		return httpx.BadRequest("password is incorrect")
	}
	if ok, err := checkOwnPassword(r.Context(), u, *hash, in.Password); err != nil {
		return err
	} else if !ok {
		return httpx.BadRequest("password is incorrect")
	}
	if _, err := m.a.DB.Exec(r.Context(), `update users set totp_enabled = false, totp_secret_enc = null where id = $1`, u.ID); err != nil {
		return err
	}
	m.a.Audit(r, "update", "user", u.ID, 0, "Disabled two-factor authentication")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// usedCodes remembers two-factor codes that were accepted, so a code seen by someone else (over a shoulder, in a
// phishing proxy) cannot be used again while it is still valid. Codes stay valid for at most 90 seconds (the
// current 30-second step and one on each side), so entries older than that are dropped.
var usedCodes = &codeCache{seen: map[string]time.Time{}}

type codeCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// first records the code for the user and reports whether it had not been used yet.
func (c *codeCache) first(userID int64, code string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, t := range c.seen {
		if now.Sub(t) > 2*time.Minute {
			delete(c.seen, k)
		}
	}
	key := strconv.FormatInt(userID, 10) + "|" + code
	if _, ok := c.seen[key]; ok {
		return false
	}
	c.seen[key] = now
	return true
}
