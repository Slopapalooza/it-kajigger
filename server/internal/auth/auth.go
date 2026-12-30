// Package auth handles technician authentication: password hashing, sessions, API keys, and request guards.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"

	"kajigger/internal/httpx"
)

const (
	CookieName  = "kj_session"
	sessionTTL  = 30 * 24 * time.Hour // the longest a session lasts, however busy; unused ones end much sooner (sessionIdleSQL)
	idleHeader  = "X-Idle-Seconds"    // how long ago the technician last used the page, sent by the web interface
	csrfHeader  = "X-Requested-With"
	csrfValue   = "kajigger"
	argonTime   = 2
	argonMemory = 64 * 1024
	argonThread = 2
	argonKeyLen = 32
)

// The "sign_in" setting's idle_minutes: a session ends when nobody used it for this long.
const (
	SignInSetting      = "sign_in"
	DefaultIdleMinutes = 12 * 60
	MinIdleMinutes     = 15
	MaxIdleMinutes     = 7 * 24 * 60
)

// sessionIdleSQL is the interval a session s may go unused.
var sessionIdleSQL = fmt.Sprintf(`make_interval(mins => coalesce((select case when jsonb_typeof(value->'idle_minutes') = 'number'
	then least(greatest((value->>'idle_minutes')::numeric, %d), %d)::int end from settings where key = '%s'), %d))`,
	MinIdleMinutes, MaxIdleMinutes, SignInSetting, DefaultIdleMinutes)

// SessionAliveSQL is whether the session s still counts: used recently enough, and within its longest life.
var SessionAliveSQL = `(s.expires_at > now() and s.last_active_at > now() - ` + sessionIdleSQL + `)`

// User is the signed-in technician attached to a request.
type User struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
	// Role is the access level derived from the role's permissions: admin, technician, or readonly.
	Role     string          `json:"role"`
	RoleName string          `json:"role_name"`
	Perms    map[string]bool `json:"-"`
	// AllClients is false when the technician works only with ClientIDs.
	AllClients bool    `json:"-"`
	ClientIDs  []int64 `json:"-"`
	// ViaAPIKey is true when the request authenticated with an API key rather than a browser session.
	ViaAPIKey bool `json:"-"`
	// SecondFactor is "totp" or "sso" when this browser session was signed in with a second factor, else "".
	SecondFactor string `json:"-"`
}

func (u *User) IsAdmin() bool  { return u.Perms[Admin] }
func (u *User) CanWrite() bool { return u.Role == "admin" || u.Role == "technician" }

// Can reports whether the technician's role allows a permission. Administrators can do everything, and a
// technician limited to some clients never gets the permissions that act on every client.
func (u *User) Can(perm string) bool {
	if u.Perms[Admin] {
		return true
	}
	if !u.AllClients && PermissionNeedsAllClients(perm) {
		return false
	}
	return u.Perms[perm]
}

// CanAny reports whether the role allows at least one of the permissions.
func (u *User) CanAny(perms ...string) bool {
	for _, p := range perms {
		if u.Can(p) {
			return true
		}
	}
	return false
}

// ClientAllowed reports whether the technician may work with a client.
func (u *User) ClientAllowed(id int64) bool {
	if u.AllClients {
		return true
	}
	for _, c := range u.ClientIDs {
		if c == id {
			return true
		}
	}
	return false
}

// PermissionList returns the effective permissions as a sorted list (all of them for administrators).
func (u *User) PermissionList() []string {
	out := []string{}
	for _, p := range Permissions {
		if u.Can(p.Key) {
			out = append(out, p.Key)
		}
	}
	return out
}

// userColumns selects what resolve needs about a user, from users u joined to roles r.
const userColumns = `u.id, u.email, u.name, r.name, r.permissions, u.client_access = 'all' or 'admin' = any(r.permissions),
	coalesce((select array_agg(uc.client_id order by uc.client_id) from user_clients uc where uc.user_id = u.id), '{}')`

func scanUser(row pgx.Row, extra ...any) (*User, error) {
	u := &User{}
	var perms []string
	dst := append(extra, &u.ID, &u.Email, &u.Name, &u.RoleName, &perms, &u.AllClients, &u.ClientIDs)
	if err := row.Scan(dst...); err != nil {
		return nil, err
	}
	u.Perms = make(map[string]bool, len(perms))
	for _, p := range perms {
		u.Perms[p] = true
	}
	u.Role = Level(u.Perms)
	return u, nil
}

type ctxKey struct{}

// From returns the signed-in user, or nil.
func From(ctx context.Context) *User {
	u, _ := ctx.Value(ctxKey{}).(*User)
	return u
}

// HashPassword returns an argon2id hash in PHC string format. It takes one of the password slots (see CheckPassword).
func HashPassword(password string) (string, error) {
	if err := acquireHashSlot(context.Background()); err != nil {
		return "", err
	}
	defer releaseHashSlot()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThread, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThread,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// verifyPassword checks a password against a PHC argon2id hash in constant time. Callers use CheckPassword, which
// limits how many run at once.
func verifyPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ValidatePassword enforces the minimum password policy.
func ValidatePassword(pw string) error {
	if len(pw) < 12 {
		return httpx.BadRequest("password must be at least 12 characters")
	}
	return nil
}

// NewToken returns a random URL-safe token with the given prefix and its SHA-256 hex digest.
func NewToken(prefix string) (token, hash string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token)
}

// HashToken returns the SHA-256 hex digest used to store and look up tokens.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Service authenticates requests against the database.
type Service struct {
	DB     *pgxpool.Pool
	Secure bool // set the Secure flag on cookies (public URL is https); used when SecureFunc is nil
	// SecureFunc decides the Secure flag per request: the request arrived over https, or the server address is
	// https (both can change while the server runs: docs/https.md).
	SecureFunc func(r *http.Request) bool
}

// CookieSecure reports whether cookies set in reply to r get the Secure flag.
func (s *Service) CookieSecure(r *http.Request) bool {
	if s.SecureFunc != nil {
		return s.SecureFunc(r)
	}
	return s.Secure
}

// StartSession creates a session row and sets the cookie.
func (s *Service) StartSession(w http.ResponseWriter, r *http.Request, userID int64) error {
	return s.StartSessionWith(w, r, userID, "")
}

// StartSessionWith is StartSession recording the second factor the sign-in used ("totp", "sso", or "" for none).
// Some actions (JIT admin grants) need a session signed in with one.
func (s *Service) StartSessionWith(w http.ResponseWriter, r *http.Request, userID int64, secondFactor string) error {
	token, hash := NewToken("kjs_")
	expires := time.Now().Add(sessionTTL)
	_, err := s.DB.Exec(r.Context(), `insert into sessions(id, user_id, expires_at, ip, user_agent, second_factor) values($1,$2,$3,$4,$5,nullif($6,''))`,
		hash, userID, expires, httpx.ClientIP(r), truncate(r.UserAgent(), 300), secondFactor)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: token, Path: "/", HttpOnly: true, Secure: s.CookieSecure(r),
		SameSite: http.SameSiteLaxMode, Expires: expires})
	_, _ = s.DB.Exec(r.Context(), `update users set last_login_at = now() where id = $1`, userID)
	return nil
}

// RenewSession gives the caller's session a new token (same user, second factor and expiry) and sets it as the
// cookie, so a token that may have crossed the network in clear text stops working. It returns the new token's
// hash, or "" when the request has no session cookie (an API key).
func (s *Service) RenewSession(w http.ResponseWriter, r *http.Request) (string, error) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return "", nil
	}
	token, hash := NewToken("kjs_")
	var expires time.Time
	err = s.DB.QueryRow(r.Context(), `with old as (delete from sessions s where s.id = $1 and `+SessionAliveSQL+` returning *)
		insert into sessions(id, user_id, created_at, expires_at, last_seen_at, last_active_at, ip, user_agent, second_factor)
		select $2, user_id, created_at, expires_at, now(), last_active_at, ip, user_agent, second_factor from old
		returning expires_at`, HashToken(c.Value), hash).Scan(&expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: token, Path: "/", HttpOnly: true, Secure: s.CookieSecure(r),
		SameSite: http.SameSiteLaxMode, Expires: expires})
	return hash, nil
}

// EndSession deletes the current session and clears the cookie.
func (s *Service) EndSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil {
		_, _ = s.DB.Exec(r.Context(), `delete from sessions where id = $1`, HashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", HttpOnly: true, Secure: s.CookieSecure(r),
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

// Middleware resolves the caller (session cookie or "Authorization: Bearer kjk_..." API key) into the context.
// It never rejects; use Require for that.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.resolve(r)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			httpx.Fail(w, r, err)
			return
		}
		if u != nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, u))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Service) resolve(r *http.Request) (*User, error) {
	ctx := r.Context()
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer kjk_") {
		var keyID int64
		u, err := scanUser(s.DB.QueryRow(ctx, `select k.id, `+userColumns+` from api_keys k join users u on u.id = k.user_id
			join roles r on r.id = u.role_id
			where k.key_hash = $1 and (k.expires_at is null or k.expires_at > now()) and not u.disabled`,
			HashToken(strings.TrimPrefix(h, "Bearer "))), &keyID)
		if err != nil {
			return nil, err
		}
		u.ViaAPIKey = true
		_, _ = s.DB.Exec(ctx, `update api_keys set last_used_at = now() where id = $1`, keyID)
		return u, nil
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	hash := HashToken(c.Value)
	var factor *string
	u, err := scanUser(s.DB.QueryRow(ctx, `select s.second_factor, `+userColumns+` from sessions s join users u on u.id = s.user_id
		join roles r on r.id = u.role_id
		where s.id = $1 and `+SessionAliveSQL+` and not u.disabled`, hash), &factor)
	if err != nil {
		return nil, err
	}
	if factor != nil {
		u.SecondFactor = *factor
	}
	_, _ = s.DB.Exec(ctx, `update sessions set last_seen_at = now() where id = $1 and last_seen_at < now() - interval '1 minute'`, hash)
	if idle, ok := idleSeconds(r); ok {
		// Pages refresh themselves, so a request alone does not count as use. Several tabs report; the latest use counts.
		_, _ = s.DB.Exec(ctx, `update sessions set last_active_at = now() - make_interval(secs => $2)
			where id = $1 and last_active_at < now() - make_interval(secs => $2) - interval '30 seconds'`, hash, idle)
	}
	return u, nil
}

// idleSeconds reads how long ago the technician last used the page that sent the request; ok is false when it does not say.
func idleSeconds(r *http.Request) (seconds int, ok bool) {
	n, err := strconv.Atoi(r.Header.Get(idleHeader))
	if err != nil || n < 0 || n > int(sessionTTL.Seconds()) {
		return 0, false
	}
	return n, true
}

// Require rejects unauthenticated requests, blocks writes by read-only users, and enforces the CSRF header
// on cookie-authenticated state-changing requests.
func Require(next http.Handler) http.Handler { return require(next, true) }

// RequireCSRFHeader refuses a write without the X-Requested-With header, for the public sign-in routes: a form on
// another site cannot set the header, so it cannot sign a browser in to an account of its choosing (or out).
func RequireCSRFHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) != csrfValue {
			httpx.Fail(w, r, httpx.Forbidden("missing "+csrfHeader+" header"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireSession is Require without the role check, for routes where any signed-in user acts on their own
// account (password, two-factor, preferences).
func RequireSession(next http.Handler) http.Handler { return require(next, false) }

func require(next http.Handler, checkRole bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := From(r.Context())
		if u == nil {
			httpx.Fail(w, r, httpx.Unauthorized())
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !u.ViaAPIKey && r.Header.Get(csrfHeader) != csrfValue {
				httpx.Fail(w, r, httpx.Forbidden("missing "+csrfHeader+" header"))
				return
			}
			if checkRole && !u.CanWrite() {
				httpx.Fail(w, r, httpx.Forbidden("your role is read-only"))
				return
			}
		}
		httpx.TrustBody(r)
		next.ServeHTTP(w, r)
	})
}

// WithUser returns ctx carrying u, for code that acts as a technician outside an HTTP request (tests, workers).
func WithUser(ctx context.Context, u *User) context.Context {
	return context.WithValue(ctx, ctxKey{}, u)
}

// RequireAdmin rejects callers who are not administrators.
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := From(r.Context()); u == nil || !u.IsAdmin() {
			httpx.Fail(w, r, httpx.Forbidden("administrator role required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
