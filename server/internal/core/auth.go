package core

import (
	"encoding/json"
	"errors"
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
type loginLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
	swept time.Time
}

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
	cut := time.Now().Add(-limitWindow)
	return l.recent(ipKey, cut) >= limitPerIP || l.recent(emailKey, cut) >= limitPerEmail ||
		l.recent(addressKey(ipKey), cut) >= limitPerAddress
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
	// Forget keys that have aged out, so made-up emails or addresses cannot grow the map without bound.
	if now.Sub(l.swept) > limitWindow {
		l.swept = now
		for k := range l.fails {
			l.recent(k, now.Add(-limitWindow))
		}
	}
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.fails, key)
	l.mu.Unlock()
}

var limiter = &loginLimiter{fails: map[string][]time.Time{}}

// newUserPreferences are a new account's UI preferences: What's new counts as seen for the version that is running,
// so a new technician is not shown notes of releases from before they joined.
func newUserPreferences() string {
	b, _ := json.Marshal(map[string]string{"whats_new_seen": version.Version})
	return string(b)
}

// GET /auth/status: tells the UI whether first-run setup is needed and who is signed in.
func (m *module) authStatus(w http.ResponseWriter, r *http.Request) error {
	var users int
	if err := m.a.DB.QueryRow(r.Context(), `select count(*) from users`).Scan(&users); err != nil {
		return err
	}
	out := map[string]any{"needs_setup": users == 0, "user": nil}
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

// POST /auth/setup: creates the first administrator. Only works while there are no users.
func (m *module) setup(w http.ResponseWriter, r *http.Request) error {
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
		return httpx.Conflict("setup has already been completed")
	}
	if err != nil {
		return err
	}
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
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	key, emailKey := loginKeys(r, in.Email)
	if limiter.blocked(key, emailKey) {
		return &httpx.Error{Status: http.StatusTooManyRequests, Message: "too many failed sign-in attempts; try again in a few minutes"}
	}
	var (
		id          int64
		hash        *string
		name        string
		totpOn      bool
		totpSecret  []byte
		disabled    bool
		isAdmin     bool
		invalidCred = &httpx.Error{Status: http.StatusUnauthorized, Message: "incorrect email or password", Code: "invalid_credentials"}
	)
	err := m.a.DB.QueryRow(r.Context(), `select u.id, u.name, u.password_hash, u.totp_enabled, u.totp_secret_enc, u.disabled, 'admin' = any(r.permissions)
		from users u join roles r on r.id = u.role_id where u.email = $1`,
		strings.TrimSpace(in.Email)).Scan(&id, &name, &hash, &totpOn, &totpSecret, &disabled, &isAdmin)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && hash == nil) {
		if err := auth.EqualizeTiming(r.Context(), in.Password); err != nil {
			return err
		}
		limiter.fail(key, emailKey)
		return invalidCred
	}
	if err != nil {
		return err
	}
	ok, err := auth.CheckPassword(r.Context(), *hash, in.Password)
	if err != nil {
		return err
	}
	if !ok || disabled {
		limiter.fail(key, emailKey)
		return invalidCred
	}
	if sso, err := m.ssoConfig(r.Context()); err != nil {
		return err
	} else if sso.Enabled && sso.passwordLogin() == "admins" && !isAdmin {
		return &httpx.Error{Status: http.StatusForbidden, Message: "sign in with " + sso.label() + " instead", Code: "sso_required"}
	}
	if totpOn {
		if in.Code == "" {
			return &httpx.Error{Status: http.StatusUnauthorized, Message: "enter the code from your authenticator app", Code: "totp_required"}
		}
		secret, err := m.a.Vault.Open(totpSecret)
		if err != nil {
			return err
		}
		if !totp.Validate(strings.TrimSpace(in.Code), secret) || !usedCodes.first(id, strings.TrimSpace(in.Code)) {
			limiter.fail(key, emailKey)
			return &httpx.Error{Status: http.StatusUnauthorized, Message: "that code is not valid", Code: "totp_invalid"}
		}
	}
	limiter.reset(key)
	if err := m.a.Auth.StartSessionWith(w, r, id, map[bool]string{true: "totp"}[totpOn]); err != nil {
		return err
	}
	_, _ = m.a.DB.Exec(r.Context(), `insert into audit_log(user_id, user_name, action, entity_type, entity_id, summary, ip)
		values($1,$2,'login','user',$1::text,'Signed in',$3)`, id, name, httpx.ClientIP(r))
	httpx.OK(w, map[string]any{"ok": true})
	return nil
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
	if ok, err := auth.CheckPassword(r.Context(), *hash, in.Current); err != nil {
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
	m.a.Audit(r, "update", "user", u.ID, 0, "Changed own password")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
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
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		if _, err := m.a.DB.Exec(r.Context(), `update users set name = $1, updated_at = now() where id = $2`, strings.TrimSpace(*in.Name), u.ID); err != nil {
			return err
		}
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

// POST /me/totp/setup: generates a new secret (not active until confirmed). Refused while two-factor is on, so a
// session alone cannot switch it off; turning it off asks for the password.
func (m *module) totpSetup(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	if err := noAPIKey(u); err != nil {
		return err
	}
	if err := m.reauthForSecondFactor(r, u); err != nil {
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

// POST /me/totp/enable {code}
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

// reauthForSecondFactor reads {password} from the body (it may be empty for technicians without JIT permissions) and
// checks it when the technician holds a JIT permission.
func (m *module) reauthForSecondFactor(r *http.Request, u *auth.User) error {
	if !holdsJIT(u) {
		return nil
	}
	var in struct{ Password string }
	if err := httpx.Decode(r, &in); err != nil {
		return httpx.BadRequest("enter your password to set up two-factor authentication")
	}
	return m.checkPassword(r, u, in.Password)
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
	if ok, err := auth.CheckPassword(r.Context(), *hash, password); err != nil {
		return err
	} else if !ok {
		return &httpx.Error{Status: http.StatusForbidden, Code: "password_required", Message: "enter your current password to set up two-factor authentication"}
	}
	return nil
}

func (m *module) totpEnable(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	if err := noAPIKey(u); err != nil {
		return err
	}
	var in struct{ Code, Password string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if holdsJIT(u) {
		if err := m.checkPassword(r, u, in.Password); err != nil {
			return err
		}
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
	if ok, err := auth.CheckPassword(r.Context(), *hash, in.Password); err != nil {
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
