package rmm

// /support/v1: what the support page (web/src/support) and ITKJ Remote Support call, without signing in. The page
// only reads the company's details and downloads the app. The app enters a code once (redeem) and from then on proves
// itself with the secret the answer gave it; its module reports go to the request's own report address
// (/support/v1/app/r/<request>.<HMAC>/api/...), handled by the module report handlers of remote_public.go.
//
// Guessing codes is limited here (docs/plans/remote-support-code.md, section 4.3): per address, wrong codes block the
// address; across all addresses, too many wrong codes pause six-digit codes (new codes then have nine digits) and
// alert the administrators.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
	kmail "kajigger/internal/mail"
)

// SupportPageCSP is the Content-Security-Policy of everything under /support/: the page loads only its own files and
// talks only to this server. It hands the browser no links of any scheme (the app is started by the person).
const SupportPageCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; " +
	"connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"

// SupportHeaders sets the headers every response under /support/ carries.
func SupportHeaders(h http.Header) {
	h.Set("Content-Security-Policy", SupportPageCSP)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

// MountSupport registers the support page's API and the app's calls (mounted at /support/v1).
func MountSupport(r chi.Router, a *app.App) { get(a).mountSupport(r) }

func (m *module) mountSupport(r chi.Router) {
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			SupportHeaders(w.Header())
			w.Header().Set("Cache-Control", "no-store")
			next.ServeHTTP(w, r)
		})
	})
	r.Get("/page", httpx.H(m.supportPage))
	r.Get("/download", httpx.H(m.supportDownload))
	r.Get("/logo", httpx.H(m.guestLogo))
	r.Post("/app/hello", m.supportAppAPI(false, m.supportHello))
	r.Post("/app/redeem", m.supportAppAPI(false, m.supportRedeem))
	r.Post("/app/ready", m.supportAppAPI(true, m.supportReady))
	r.Post("/app/poll", m.supportAppAPI(true, m.supportPoll))
	r.Post("/app/end", m.supportAppAPI(true, m.supportAppEnd))
	r.Route("/app/r/{credential}/api", func(d chi.Router) {
		d.Post("/heartbeat", m.withSupportReportCredential(m.remoteHeartbeat, func(w http.ResponseWriter) { httpx.OK(w, map[string]any{}) }))
		d.Post("/sysinfo", remoteSysinfo)
		d.Post("/audit/conn", m.withSupportReportCredential(m.remoteAuditConn, remoteReportStored))
		d.Post("/audit/file", m.withSupportReportCredential(m.remoteAuditFile, remoteReportStored))
		d.Post("/audit/chat", m.withSupportReportCredential(m.remoteAuditChat, remoteReportStored))
	})
}

// ---------------------------------------------------------------- limits

const (
	supportCallsPerMinute   = 60 // per address, for calls without a live request's secret; per request for those with one
	supportBadPerAddress    = 5
	supportBadWindow        = 15 * time.Minute
	supportBlockFor         = time.Hour
	supportPauseAfter       = 10 // wrong codes from all addresses within supportPauseWindow
	supportPauseAddresses   = 3  // ... from at least this many addresses; fewer are blocked instead
	supportPauseWindow      = time.Hour
	supportPauseFor         = time.Hour
	supportWrongPerMinute   = 30 // wrong codes of any length from all addresses; beyond it every code waits
	supportDownloadsPerHour = 10
	supportBodyLimit        = 4 << 10
)

// supportAddress is the key an address is limited by: an IPv4 address, or the /64 network of an IPv6 address (one
// home line or one cloud server has a whole /64, so each of its addresses must not get an allowance of its own).
func supportAddress(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		return ip
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// supportLimiter keeps remote support's limits in memory, per server process (like the guest page's). Addresses are
// keyed by supportAddress.
type supportLimiter struct {
	mu          sync.Mutex
	calls       map[string][]time.Time // per address (or "request:<id>"), the last minute
	bad         map[string][]time.Time // per address, wrong codes in the last supportBadWindow
	blocked     map[string]time.Time   // address -> blocked until
	badAll      []supportBad           // wrong codes from every address, the last supportPauseWindow
	wrongRecent []time.Time            // wrong codes from every address, the last minute
	pausedUntil time.Time              // six-digit codes are paused until then
	alerted     time.Time
	downloads   map[string][]time.Time // per address, the last hour
	swept       time.Time
}

type supportBad struct {
	at   time.Time
	addr string
}

func (g *supportLimiter) init(now time.Time) {
	if g.calls == nil {
		g.calls, g.bad, g.blocked, g.downloads = map[string][]time.Time{}, map[string][]time.Time{}, map[string]time.Time{}, map[string][]time.Time{}
	}
	if now.Sub(g.swept) < time.Minute {
		return
	}
	g.swept = now
	for ip, ts := range g.calls {
		if len(since(ts, now.Add(-time.Minute))) == 0 {
			delete(g.calls, ip)
		}
	}
	for ip, ts := range g.bad {
		if len(since(ts, now.Add(-supportBadWindow))) == 0 {
			delete(g.bad, ip)
		}
	}
	for ip, until := range g.blocked {
		if !now.Before(until) {
			delete(g.blocked, ip)
		}
	}
	for ip, ts := range g.downloads {
		if len(since(ts, now.Add(-time.Hour))) == 0 {
			delete(g.downloads, ip)
		}
	}
}

// allowKey counts a call under key; false over the per-minute limit.
func (g *supportLimiter) allowKey(key string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init(now)
	ts := since(g.calls[key], now.Add(-time.Minute))
	if len(ts) >= supportCallsPerMinute {
		g.calls[key] = ts
		return false
	}
	g.calls[key] = append(ts, now)
	return true
}

// allowCall counts a call from ip that carries no live request's secret; false over the per-minute limit. An address
// blocked for wrong codes may still make these calls: the block is for entering codes (blockedAddress).
func (g *supportLimiter) allowCall(ip string, now time.Time) bool {
	return g.allowKey(supportAddress(ip), now)
}

// allowRequest counts a call of a live request's app, found by its secret: limited per request, so that other people
// behind the same address (an office, a carrier's network) cannot cut it off.
func (g *supportLimiter) allowRequest(id string, now time.Time) bool {
	return g.allowKey("request:"+id, now)
}

// blockedAddress is true while ip is blocked for wrong codes.
func (g *supportLimiter) blockedAddress(ip string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init(now)
	until, ok := g.blocked[supportAddress(ip)]
	return ok && now.Before(until)
}

// busy is true while more than supportWrongPerMinute wrong codes came from all addresses in the last minute: then no
// code is tried at all, whatever its length, so guessing from many addresses goes no faster than that.
func (g *supportLimiter) busy(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.wrongRecent = since(g.wrongRecent, now.Add(-time.Minute))
	return len(g.wrongRecent) >= supportWrongPerMinute
}

// wrongCode records a wrong code from ip: the address is blocked at the per-address limit, and too many wrong codes
// from all addresses together pause six-digit codes. That takes wrong codes from at least supportPauseAddresses
// addresses: when fewer sent them all, those addresses are blocked instead, so that one address cannot keep six-digit
// codes paused. alert is true when a pause starts (at most once an hour).
func (g *supportLimiter) wrongCode(ip string, now time.Time) (blocked, alert bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init(now)
	addr := supportAddress(ip)
	ts := append(since(g.bad[addr], now.Add(-supportBadWindow)), now)
	g.bad[addr] = ts
	if len(ts) >= supportBadPerAddress {
		g.blocked[addr] = now.Add(supportBlockFor)
		blocked = true
	}
	g.wrongRecent = append(since(g.wrongRecent, now.Add(-time.Minute)), now)
	all := g.badAll[:0]
	for _, b := range g.badAll {
		if b.at.After(now.Add(-supportPauseWindow)) {
			all = append(all, b)
		}
	}
	g.badAll = append(all, supportBad{at: now, addr: addr})
	if len(g.badAll) > supportPauseAfter {
		from := map[string]bool{}
		for _, b := range g.badAll {
			from[b.addr] = true
		}
		if len(from) < supportPauseAddresses {
			// One or two addresses: they are the ones guessing. Blocked, their wrong codes no longer count.
			for a := range from {
				g.blocked[a] = now.Add(supportBlockFor)
			}
			g.badAll = g.badAll[:0]
			return true, false
		}
		if !now.Before(g.pausedUntil) && now.Sub(g.alerted) > time.Hour {
			g.alerted = now
			alert = true
		}
		g.pausedUntil = now.Add(supportPauseFor)
	}
	return blocked, alert
}

// paused is true while six-digit codes are paused, and says until when.
func (g *supportLimiter) paused(now time.Time) (bool, time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return now.Before(g.pausedUntil), g.pausedUntil
}

// allowDownload counts a download from ip; false over the hourly limit.
func (g *supportLimiter) allowDownload(ip string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init(now)
	addr := supportAddress(ip)
	ts := since(g.downloads[addr], now.Add(-time.Hour))
	if len(ts) >= supportDownloadsPerHour {
		g.downloads[addr] = ts
		return false
	}
	g.downloads[addr] = append(ts, now)
	return true
}

// ---------------------------------------------------------------- the page

var (
	errSupportRateLimited  = guestError(http.StatusTooManyRequests, "rate_limited", "Too many attempts from your network. Try again in an hour.")
	errSupportCallsLimited = guestError(http.StatusTooManyRequests, "rate_limited", "Too many requests. Wait a minute, then try again.")
	errSupportBusy         = guestError(http.StatusTooManyRequests, "busy", "Too many codes are being tried right now. Wait a minute, then enter your code again.")
	errSupportOff         = guestError(http.StatusServiceUnavailable, "unavailable", "Remote support is not available right now. Contact your technician.")
)

// supportCompany is the company's details as the page and the app show them.
func (m *module) supportCompany(ctx context.Context) map[string]any {
	company := kmail.CompanyValues(ctx, m.a)
	var logo any
	if m.a.LogoURL(ctx) != "" {
		logo = "/support/v1/logo"
	}
	return map[string]any{"name": company["company_name"], "phone": company["company_phone"], "email": company["company_email"],
		"website": company["company_website"], "logo_url": logo}
}

// GET /support/v1/page: what the support page shows.
func (m *module) supportPage(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	enabled := m.supportNotReady(ri) == ""
	out := map[string]any{"company": m.supportCompany(ctx), "enabled": enabled, "source_url": guestSourceURL}
	appInfo := map[string]any{"published": false}
	if p, ok := ri.packageFor("support", "windows", "x86_64"); ok && enabled {
		if m.supportPackageCurrent(ri, p) {
			appInfo = map[string]any{"published": true, "version": p.Version, "size": p.Size, "sha256": p.SHA256, "signed": p.Signed,
				"download_url": "/support/v1/download?os=windows&arch=x86_64"}
		} else {
			appInfo = map[string]any{"published": false, "preparing": true}
		}
	}
	out["app"] = appInfo
	httpx.OK(w, out)
	return nil
}

// GET /support/v1/download?os=windows&arch=x86_64: the published ITKJ Remote Support.
func (m *module) supportDownload(w http.ResponseWriter, r *http.Request) error {
	ri, err := m.remoteInstance(r.Context())
	if err != nil {
		return err
	}
	if m.supportNotReady(ri) != "" {
		return errSupportOff
	}
	if !m.supportLimits.allowDownload(httpx.ClientIP(r), time.Now()) {
		return guestError(http.StatusTooManyRequests, "rate_limited", "Too many downloads from your network. Try again in an hour.")
	}
	// Only a build that carries the current support address is handed out (remote_support_seal.go).
	if p, ok := ri.packageFor("support", "windows", "x86_64"); ok && !m.supportPackageCurrent(ri, p) {
		return guestError(http.StatusServiceUnavailable, "preparing", "ITKJ Remote Support is being prepared for download. Try again in a minute.")
	}
	return m.serveRelease(w, r, "support")
}

// ---------------------------------------------------------------- the app's calls

// supportAppInput is the body of the app's calls. Only the fields a call needs are read.
type supportAppInput struct {
	Secret      string `json:"secret"`
	Code        string `json:"code"`
	Name        string `json:"name"`
	Computer    string `json:"computer"`
	WindowsUser string `json:"windows_user"`
	OS          string `json:"os"`
	AppVersion  string `json:"app_version"`
	ModuleID    string `json:"module_id"`
	Reason      string `json:"reason"`
}

// supportAppRequest is the request an app's secret belongs to.
type supportAppRequest struct {
	ID, State, PersonName, ComputerName, CreatedByName, ModuleID string
	ClientID, CreatedBy                                          *int64
	ReadyAt                                                      *time.Time
}

func (q *supportAppRequest) client() int64 {
	if q.ClientID == nil {
		return 0
	}
	return *q.ClientID
}

type supportAppHandler func(w http.ResponseWriter, r *http.Request, in supportAppInput, q *supportAppRequest) error

// supportAppAPI checks the caller's limits and reads the JSON body; withSecret also finds the request the app's secret
// belongs to (an unknown secret is answered as an ended request).
//
// A call with a live request's secret is limited per request, and any other call per address. So calls of an app
// that is serving someone are not refused because others behind the same address (an office, a carrier's network)
// made many calls or entered wrong codes; the block for wrong codes applies to entering a code only (supportRedeem).
func (m *module) supportAppAPI(withSecret bool, h supportAppHandler) http.HandlerFunc {
	return httpx.H(func(w http.ResponseWriter, r *http.Request) error {
		ip := httpx.ClientIP(r)
		now := time.Now()
		if !withSecret && !m.supportLimits.allowCall(ip, now) {
			return errSupportCallsLimited
		}
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
			return guestError(http.StatusUnsupportedMediaType, "bad_request", "The request must be JSON.")
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, supportBodyLimit+1))
		if err != nil {
			return httpx.BodyError(err, "The request could not be read.")
		}
		if len(body) > supportBodyLimit {
			return guestError(http.StatusRequestEntityTooLarge, "bad_request", "The request is too large.")
		}
		var in supportAppInput
		if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &in) != nil {
			return guestError(http.StatusBadRequest, "bad_request", "The request is not valid.")
		}
		if !withSecret {
			return h(w, r, in, nil)
		}
		q, err := m.supportBySecret(r.Context(), in.Secret)
		if err != nil {
			return err
		}
		if q == nil {
			if !m.supportLimits.allowCall(ip, now) {
				return errSupportCallsLimited
			}
			return guestError(http.StatusNotFound, "request_over",
				"This support request is over. If you still need help, enter your code again or ask your technician for a new one.")
		}
		if !m.supportLimits.allowRequest(q.ID, now) {
			return errSupportCallsLimited
		}
		return h(w, r, in, q)
	})
}

func (m *module) supportBySecret(ctx context.Context, secret string) (*supportAppRequest, error) {
	if len(secret) != 43 {
		return nil, nil
	}
	q := &supportAppRequest{}
	err := m.a.DB.QueryRow(ctx, `select id::text, state, coalesce(person_name, ''), coalesce(computer_name, ''), created_by_name,
			coalesce(module_id, ''), client_id, created_by, ready_at
		from remote_support_requests where secret_hash = $1`, supportSecretHash(secret)).
		Scan(&q.ID, &q.State, &q.PersonName, &q.ComputerName, &q.CreatedByName, &q.ModuleID, &q.ClientID, &q.CreatedBy, &q.ReadyAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return q, nil
}

// POST /support/v1/app/hello {}: what the app shows before the code (the company), and whether support is on.
func (m *module) supportHello(w http.ResponseWriter, r *http.Request, _ supportAppInput, _ *supportAppRequest) error {
	ctx := r.Context()
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"company": m.supportCompany(ctx), "enabled": m.supportNotReady(ri) == ""})
	return nil
}

// appText cleans one line the app reported: at most n characters, no control or direction-changing characters.
func appText(s string, n int) string {
	s = linkDeviceNameClean(strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return strings.TrimSpace(s)
}

// POST /support/v1/app/redeem {code, name, computer, windows_user, os, app_version}: enter a code. The answer is
// everything the app needs for the rest of the request; it is never stored or logged.
func (m *module) supportRedeem(w http.ResponseWriter, r *http.Request, in supportAppInput, _ *supportAppRequest) error {
	ctx := r.Context()
	ip := httpx.ClientIP(r)
	now := time.Now()
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	if m.supportNotReady(ri) != "" {
		return errSupportOff
	}
	if m.supportLimits.blockedAddress(ip, now) {
		return errSupportRateLimited
	}
	if m.supportLimits.busy(now) {
		return errSupportBusy
	}
	name := appText(in.Name, 100)
	if name == "" {
		return guestError(http.StatusBadRequest, "name_required", "Enter your name.")
	}
	code := normalizeSupportCode(in.Code)
	if code == "" {
		return guestError(http.StatusBadRequest, "bad_code", "A code has 6 or 9 digits. Check the code your technician gave you.")
	}
	if paused, _ := m.supportLimits.paused(now); paused && len(code) == 6 {
		return guestError(http.StatusServiceUnavailable, "paused", "Six-digit codes do not work for a while. Ask your technician for a new code.")
	}
	hash, err := m.supportCodeHash(ctx, code)
	if err != nil {
		return err
	}
	computer, winUser := appText(in.Computer, 100), appText(in.WindowsUser, 100)
	osName, version := appText(in.OS, 100), appText(in.AppVersion, 50)
	secret, err := newSupportSecret()
	if err != nil {
		return err
	}
	password, err := newRemotePassword()
	if err != nil {
		return err
	}
	sealed, err := m.a.Vault.Seal(password)
	if err != nil {
		return err
	}
	s := ri.Settings
	var (
		id, state, makerName string
		clientID, makerID    *int64
		wrong, reused        bool
		answer               *httpx.Error
	)
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var (
			expires                          time.Time
			enteredIP, enteredComputer       string
			connectedSession                 bool
		)
		err := tx.QueryRow(ctx, `select r.id::text, r.state, r.code_expires_at, coalesce(r.entered_ip, ''), coalesce(r.computer_name, ''),
				r.client_id, r.created_by, coalesce((select u.name from users u where u.id = r.created_by), r.created_by_name),
				exists(select 1 from remote_sessions s where s.support_request_id = r.id and s.status in ('launched', 'connected'))
			from remote_support_requests r where r.code_hash = $1 and r.created_at > now() - interval '8 days'
			order by r.created_at desc limit 1 for update`, hash).
			Scan(&id, &state, &expires, &enteredIP, &enteredComputer, &clientID, &makerID, &makerName, &connectedSession)
		if errors.Is(err, pgx.ErrNoRows) {
			wrong = true
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case state == "code" && !now.Before(expires), state == "expired":
			answer = guestError(http.StatusGone, "expired", "This code has expired. Ask your technician for a new one.")
			return nil
		case state == "canceled":
			wrong = true // a canceled code reads like a wrong one
			return nil
		case state == "ended":
			answer = guestError(http.StatusGone, "used", "This code has already been used. Ask your technician for a new one if you need help again.")
			return nil
		case state == "waiting" || state == "connected":
			// The same computer starting the app again while nobody is connected takes its request over; anyone else is
			// told the code was used, and the request is flagged: someone may have entered it first.
			if state == "connected" || connectedSession || enteredIP != ip || !strings.EqualFold(enteredComputer, computer) {
				reused = true
				answer = guestError(http.StatusConflict, "used", "This code has already been used. Ask your technician for a new one.")
				_, err := tx.Exec(ctx, `update remote_support_requests set reused_at = now(), reused_ip = nullif($2, ''), reused_name = nullif($3, ''),
						updated_at = now() where id = $1::text::uuid`, id, ip, name)
				return err
			}
		}
		_, err = tx.Exec(ctx, `update remote_support_requests set state = 'waiting', person_name = $2, computer_name = nullif($3, ''),
				windows_user = nullif($4, ''), os = nullif($5, ''), app_version = nullif($6, ''), entered_at = now(), entered_ip = nullif($7, ''),
				entered_count = entered_count + 1, secret_hash = $8, password_enc = $9, module_id = null, ready_at = null, last_seen_at = now(),
				wait_until = now() + make_interval(mins => $10::int), end_reason = null, updated_at = now()
			where id = $1::text::uuid`, id, name, computer, winUser, osName, version, ip, supportSecretHash(secret), sealed, s.SupportWaitMinutes)
		return err
	})
	if err != nil {
		return err
	}
	var cid int64
	if clientID != nil {
		cid = *clientID
	}
	if wrong {
		blocked, alert := m.supportLimits.wrongCode(ip, now)
		if alert {
			slog.Warn("remote support: many wrong codes from many addresses; six-digit codes are paused")
			go m.notify(notification{Severity: "moderate", Title: "Support codes are being guessed",
				Message: "More than " + strconv.Itoa(supportPauseAfter) + " wrong support codes were entered in the last hour. Someone may be guessing codes. " +
					"Six-digit codes are paused for an hour; new codes have nine digits meanwhile, and addresses that keep trying are blocked.",
				Link: "/remote-sessions"})
		}
		if blocked {
			return errSupportRateLimited
		}
		return guestError(http.StatusNotFound, "wrong_code", "This code is not valid. Check the code your technician gave you.")
	}
	if reused {
		m.a.LogActivity(ctx, app.Activity{ClientID: cid, Kind: "remote.support", Severity: "warning",
			Message: fmt.Sprintf("A support code was entered again from %s by \"%s\" after it was used. Make sure you connect to the right computer.", ip, name),
			Data:    map[string]any{"support_request_id": id, "ip": ip}})
		m.a.AuditGuest(r, supportActor(name), cid, "support_code_reused", "remote_support", id,
			"A support code was entered again from "+ip+" after it was used", map[string]any{"support_request_id": id})
	}
	if answer != nil {
		return answer
	}
	who := supportWho(name, computer)
	summary := fmt.Sprintf("%s entered a support code (code by %s)", who, makerName)
	if osName != "" {
		summary = fmt.Sprintf("%s (%s) entered a support code (code by %s)", who, osName, makerName)
	}
	m.a.AuditGuest(r, supportActor(name), cid, "support_request", "remote_support", id, summary,
		map[string]any{"support_request_id": id, "computer": computer, "windows_user": winUser, "os": osName, "app_version": version})
	m.a.LogActivity(ctx, app.Activity{ClientID: cid, Kind: "remote.support", Message: summary + " from " + ip,
		Data: map[string]any{"support_request_id": id, "ip": ip}})

	tokenKey, err := m.remoteTokenPublicKey(ctx)
	if err != nil {
		return err
	}
	reportURL, err := m.supportReportURL(ctx, s, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{
		"request_id": id, "secret": secret, "password": password, "rendezvous": ri.Rendezvous, "relay": ri.Relay,
		"server_key": ri.Key, "token_key": tokenKey, "report_url": reportURL, "poll_seconds": supportPollSeconds,
		"technician": makerName, "company": m.supportCompany(ctx), "wait_minutes": s.SupportWaitMinutes,
		"permissions": map[string]any{"keyboard": true, "clipboard": s.supportClipboard(), "file_transfer": s.supportFileTransfer(),
			"audio": s.SupportAudio},
	})
	return nil
}

// POST /support/v1/app/ready {secret, module_id}: the app registered with the rendezvous server under module_id. The
// request now shows as waiting, and the code's maker is told.
func (m *module) supportReady(w http.ResponseWriter, r *http.Request, in supportAppInput, q *supportAppRequest) error {
	ctx := r.Context()
	moduleID := digitsOnly(in.ModuleID)
	if moduleID != in.ModuleID || len(moduleID) < 6 || len(moduleID) > remoteModuleIDMax {
		return guestError(http.StatusBadRequest, "bad_request", "The app's ID is not valid.")
	}
	if q.State != "waiting" && q.State != "connected" {
		return m.supportPollAnswer(w, r, q)
	}
	// The ID is the app's word, and Connect sends a technician's viewer, with a token signed for that ID, to whatever has
	// it. So it may not be a managed device's reported ID or another live request's (the app picks ten random digits; a
	// module's ID has nine at most).
	var taken bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from devices where regexp_replace(coalesce(remote ->> 'id', ''), '\D', '', 'g') = $1)
			or exists(select 1 from remote_support_requests where module_id = $1 and id <> $2::text::uuid and state in ('waiting', 'connected'))`,
		moduleID, q.ID).Scan(&taken); err != nil {
		return err
	}
	if taken {
		slog.Warn("remote support: an app registered under an ID that is already taken", "request", q.ID)
		return guestError(http.StatusConflict, "id_taken", "This computer's ID is already in use. Close ITKJ Remote Support and enter your code again.")
	}
	if q.ModuleID != "" && q.ModuleID != moduleID {
		// A new ID while a technician's session is opening or connected would send the viewer elsewhere.
		var busy bool
		if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from remote_sessions s where s.support_request_id = $1::text::uuid
			and `+supportLiveSession+`)`, q.ID).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return guestError(http.StatusConflict, "busy", "A technician is connecting. Keep this window open.")
		}
	}
	if _, err := m.a.DB.Exec(ctx, `update remote_support_requests set module_id = $2, ready_at = coalesce(ready_at, now()), last_seen_at = now(),
			updated_at = now() where id = $1::text::uuid`, q.ID, moduleID); err != nil {
		return err
	}
	if q.ReadyAt == nil {
		m.supportWaiting(context.WithoutCancel(ctx), q)
	}
	q.ModuleID = moduleID
	return m.supportPollAnswer(w, r, q)
}

// supportWaiting tells the code's maker (by email) and, when the settings say so, the alert channels that someone is
// waiting: a code sent ahead is used when nobody watches the code dialog.
func (m *module) supportWaiting(ctx context.Context, q *supportAppRequest) {
	who := supportWho(q.PersonName, q.ComputerName)
	msg := who + " is waiting for remote support, with a code " + q.CreatedByName + " made."
	link := m.a.PublicURL() + "/remote-sessions"
	go func() {
		bg, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if q.CreatedBy != nil {
			var email string
			if m.a.DB.QueryRow(bg, `select coalesce(email, '') from users where id = $1`, *q.CreatedBy).Scan(&email) == nil && email != "" {
				body := msg + "\n\nConnect from Remote sessions in IT-Kajigger: " + link + "\n"
				if err := supportSendMail(bg, m.a, []string{email}, nonEmpty(q.PersonName, "Someone")+" is waiting for remote support", body); err != nil {
					slog.Warn("support: tell the code's maker", "request", q.ID, "err", err)
				}
			}
		}
		if ri, err := m.remoteInstance(bg); err == nil && ri.Settings.SupportNotifyChannels {
			m.notify(notification{Severity: "minor", Title: "Waiting for remote support", Message: msg, ClientID: q.client(), Link: "/remote-sessions"})
		}
	}()
}

// POST /support/v1/app/poll {secret}: the request's state, every few seconds. Also how the server knows the app is
// still open.
func (m *module) supportPoll(w http.ResponseWriter, r *http.Request, _ supportAppInput, q *supportAppRequest) error {
	if q.State == "waiting" || q.State == "connected" {
		if _, err := m.a.DB.Exec(r.Context(), `update remote_support_requests set last_seen_at = now() where id = $1::text::uuid`, q.ID); err != nil {
			return err
		}
	}
	m.sweepRemoteSessions(context.WithoutCancel(r.Context()))
	return m.supportPollAnswer(w, r, q)
}

// supportPollAnswer is what the app shows: waiting, connecting (a technician clicked Connect), connected, or ended
// with the reason.
func (m *module) supportPollAnswer(w http.ResponseWriter, r *http.Request, q *supportAppRequest) error {
	row, err := m.a.QueryMap(r.Context(), `select r.state, r.end_reason, r.wait_until,
			(select row_to_json(x) from (select s.status, coalesce((select u.name from users u where u.id = s.user_id), s.user_name) as technician,
					s.ends_at, (s.status = 'ended') as reconnecting
				from remote_sessions s where s.support_request_id = r.id and `+supportLiveSession+`
				order by s.created_at desc limit 1) x) as session
		from remote_support_requests r where r.id = $1::text::uuid`, q.ID)
	if err != nil {
		return err
	}
	state, _ := row["state"].(string)
	out := map[string]any{"state": state, "poll_seconds": supportPollSeconds, "wait_until": row["wait_until"]}
	switch state {
	case "waiting", "connected":
		out["state"] = "waiting"
		if raw, ok := row["session"].(map[string]any); ok && raw != nil {
			out["technician"], out["ends_at"] = raw["technician"], raw["ends_at"]
			switch raw["status"] {
			case "armed", "launched":
				out["state"] = "connecting"
			default:
				out["state"] = "connected"
			}
		}
	default:
		out["state"] = "ended"
		out["message"] = nonEmpty(stringOf(row["end_reason"]), "This support request is over.")
	}
	httpx.OK(w, out)
	return nil
}

func stringOf(v any) string { s, _ := v.(string); return s }

// POST /support/v1/app/end {secret, reason}: the person ended the request (End session, Cancel, or closing the app).
// A request nobody connected to gives its code back until it expires.
func (m *module) supportAppEnd(w http.ResponseWriter, r *http.Request, in supportAppInput, q *supportAppRequest) error {
	text := "The person ended the support session."
	switch in.Reason {
	case "canceled":
		text = "The person canceled the support request."
	case "closed":
		text = "The person closed ITKJ Remote Support."
	}
	m.endSupport(context.WithoutCancel(r.Context()), q.ID, supportEnd{by: supportActor(q.PersonName), reason: text, giveBack: true, person: true, r: r})
	httpx.OK(w, map[string]any{"state": "ended", "message": text})
	return nil
}

// ---------------------------------------------------------------- the app's reports

// supportReportMAC is the credential part of a request's report address.
func supportReportMAC(key []byte, id string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("itkj-remote-support-report-v1:" + id))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:remoteReportMACBytes])
}

// supportReportURL is the address the app's module reports to (it adds /api/...).
func (m *module) supportReportURL(ctx context.Context, s remoteSettings, id string) (string, error) {
	key, err := m.remoteReportKey(ctx)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(m.supportBaseURL(s), "/") + "/support/v1/app/r/" + id + "." + supportReportMAC(key, id), nil
}

// withSupportReportCredential is withRemoteReportCredential for a support request: the credential names a live
// request, and a report that names a module ID must name the one the app registered under.
func (m *module) withSupportReportCredential(next func(w http.ResponseWriter, r *http.Request) error, ignored func(w http.ResponseWriter)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		key, err := m.remoteReportKey(r.Context())
		if err != nil {
			slog.Error("remote access report key", "err", err)
			remoteReportRefused(w, http.StatusServiceUnavailable, "Reports cannot be checked right now.")
			return
		}
		refuse := func() {
			if m.reportAuth.refusals.allow(clientAddress(r), remoteRefusalsPerMinute, now) {
				remoteReportRefused(w, http.StatusUnauthorized, "This report address is not valid.")
			} else {
				remoteReportRefused(w, http.StatusTooManyRequests, "Too many requests.")
			}
		}
		id, mac, ok := strings.Cut(chi.URLParam(r, "credential"), ".")
		if !ok || !uuidRe.MatchString(id) || id != strings.ToLower(id) || !hmac.Equal([]byte(mac), []byte(supportReportMAC(key, id))) {
			refuse()
			return
		}
		if key, limit := reportLimitFor(r, "support:"+id); !m.reportAuth.devices.allow(key, limit, now) {
			w.Header().Set("Retry-After", "60")
			remoteReportRefused(w, http.StatusTooManyRequests, "Too many reports from this computer.")
			return
		}
		body, err := readRemoteReport(w, r)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		var moduleID string
		var live bool
		// A request that ended still gets its heartbeats answered for an hour, so the module closes every connection it
		// still has (remoteHeartbeat); its other reports are taken for 5 minutes.
		window := "5 minutes"
		if strings.HasSuffix(r.URL.Path, "/heartbeat") {
			window = "1 hour"
		}
		err = m.a.DB.QueryRow(r.Context(), `select coalesce(module_id, ''),
				state in ('waiting', 'connected') or (state = 'ended' and ended_at > now() - $2::text::interval)
			from remote_support_requests where id = $1::text::uuid`, id, window).Scan(&moduleID, &live)
		if errors.Is(err, pgx.ErrNoRows) {
			refuse()
			return
		}
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		var l looseJSON
		_ = json.Unmarshal(body, &l)
		if named := digitsOnly(l.text("id")); !live || (named != "" && named != moduleID) {
			ignored(w)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		// The handlers act only on this request's sessions (remoteSourceMatch).
		r = r.WithContext(context.WithValue(r.Context(), reportSupportKey{}, id))
		httpx.H(next).ServeHTTP(w, r)
	}
}
