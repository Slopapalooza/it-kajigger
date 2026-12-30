package rmm

// /guest/v1: what the guest page (web/src/guest) calls, without signing in. Every call but the viewer download and the
// logo is a POST whose JSON body carries the link's secret, so the secret never appears in a URL. Unknown secrets
// count against the caller's address; ten in ten minutes block it for half an hour (guestLimiter).

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
	kmail "kajigger/internal/mail"
)

// GuestPageCSP is the Content-Security-Policy of everything under /guest/: the page loads only its own files, talks
// only to this server, and may hand the browser nothing but ITKJ Remote Viewer's link scheme (through a hidden frame,
// as the technician app does).
const GuestPageCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; " +
	"connect-src 'self'; frame-src " + remoteScheme + ":; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"

// GuestHeaders sets the headers every response under /guest/ carries.
func GuestHeaders(h http.Header) {
	h.Set("Content-Security-Policy", GuestPageCSP)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

// MountGuest registers the guest API (mounted at /guest/v1).
func MountGuest(r chi.Router, a *app.App) { get(a).mountGuest(r) }

func (m *module) mountGuest(r chi.Router) {
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			GuestHeaders(w.Header())
			w.Header().Set("Cache-Control", "no-store")
			next.ServeHTTP(w, r)
		})
	})
	r.Post("/link", m.guestAPI(m.guestLinkView))
	r.Post("/sessions", m.guestAPI(m.guestStartSession))
	r.Post("/sessions/{sid}", m.guestAPI(m.guestSessionState))
	r.Post("/sessions/{sid}/launch", m.guestAPI(m.guestLaunch))
	r.Post("/sessions/{sid}/end", m.guestAPI(m.guestEnd))
	r.Get("/viewer", httpx.H(m.guestViewer))
	r.Get("/logo", httpx.H(m.guestLogo))
}

// ---------------------------------------------------------------- rate limits

const (
	guestCallsPerMinute   = 60
	guestBadPerWindow     = 10
	guestBadWindow        = 10 * time.Minute
	guestBlockFor         = 30 * time.Minute
	guestScanAlertAt      = 200 // unknown secrets from all addresses within guestBadWindow
	guestDownloadsPerHour = 10
	guestBodyLimit        = 4 << 10
)

// guestLimiter keeps the guest API's limits in memory, per server process (like the sign-in limits).
type guestLimiter struct {
	mu        sync.Mutex
	calls     map[string][]time.Time // per address, the last minute
	bad       map[string][]time.Time // per address, unknown secrets in the last guestBadWindow
	blocked   map[string]time.Time   // address -> blocked until
	badAll    []time.Time            // unknown secrets from every address
	alerted   time.Time
	downloads map[string][]time.Time // per address, the last hour
	swept     time.Time
}

func since(ts []time.Time, cut time.Time) []time.Time {
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	return kept
}

func (g *guestLimiter) init(now time.Time) {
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
		if len(since(ts, now.Add(-guestBadWindow))) == 0 {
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

// allowCall counts a call from ip; false when the address is blocked or over the per-minute limit.
func (g *guestLimiter) allowCall(ip string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init(now)
	if until, ok := g.blocked[ip]; ok && now.Before(until) {
		return false
	}
	ts := since(g.calls[ip], now.Add(-time.Minute))
	if len(ts) >= guestCallsPerMinute {
		g.calls[ip] = ts
		return false
	}
	g.calls[ip] = append(ts, now)
	return true
}

// badSecret records an unknown secret from ip, blocks the address at the limit, and reports true when the unknown
// secrets from every address together look like someone guessing (at most once an hour).
func (g *guestLimiter) badSecret(ip string, now time.Time) (scanning bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init(now)
	ts := append(since(g.bad[ip], now.Add(-guestBadWindow)), now)
	g.bad[ip] = ts
	if len(ts) >= guestBadPerWindow {
		g.blocked[ip] = now.Add(guestBlockFor)
	}
	g.badAll = append(since(g.badAll, now.Add(-guestBadWindow)), now)
	if len(g.badAll) > guestScanAlertAt && now.Sub(g.alerted) > time.Hour {
		g.alerted = now
		return true
	}
	return false
}

// allowDownload counts a viewer download from ip; false over the hourly limit.
func (g *guestLimiter) allowDownload(ip string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init(now)
	ts := since(g.downloads[ip], now.Add(-time.Hour))
	if len(ts) >= guestDownloadsPerHour {
		g.downloads[ip] = ts
		return false
	}
	g.downloads[ip] = append(ts, now)
	return true
}

// ---------------------------------------------------------------- the API

var (
	errGuestRateLimited = guestError(http.StatusTooManyRequests, "rate_limited", "Too many attempts from your network. Try again in 30 minutes.")
	errGuestInvalid     = guestError(http.StatusNotFound, "invalid_link", "This link is not valid. Check that you copied all of it.")
)

type guestHandler func(w http.ResponseWriter, r *http.Request, l *guestLink) error

// guestAPI checks the caller's limits, reads the secret from the JSON body, and hands the handler the link it belongs
// to. An unknown secret counts against the caller's address.
func (m *module) guestAPI(h guestHandler) http.HandlerFunc {
	return httpx.H(func(w http.ResponseWriter, r *http.Request) error {
		ip := httpx.ClientIP(r)
		now := time.Now()
		if !m.guestLimits.allowCall(ip, now) {
			return errGuestRateLimited
		}
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
			return guestError(http.StatusUnsupportedMediaType, "bad_request", "The request must be JSON.")
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, guestBodyLimit+1))
		if err != nil {
			return httpx.BodyError(err, "The request could not be read.")
		}
		if len(body) > guestBodyLimit {
			return guestError(http.StatusRequestEntityTooLarge, "bad_request", "The request is too large.")
		}
		var in struct {
			Token string `json:"token"`
		}
		if json.Unmarshal(body, &in) != nil {
			return guestError(http.StatusBadRequest, "bad_request", "The request is not valid.")
		}
		l, err := m.guestLinkByToken(r.Context(), in.Token)
		if err != nil {
			return err
		}
		if l == nil {
			if m.guestLimits.badSecret(ip, now) {
				slog.Warn("guest links: many unknown links from many addresses; someone may be guessing")
				go m.notify(notification{Severity: "moderate", Title: "Guest links are being guessed",
					Message: "More than " + strconv.Itoa(guestScanAlertAt) + " guest links that do not exist were tried in the last 10 minutes. Someone may be guessing links. Valid links keep working, and addresses that keep trying are blocked for 30 minutes."})
			}
			return errGuestInvalid
		}
		return h(w, r, l)
	})
}

// guestSessionSelect is a guest session as the guest page sees it. seconds_left counts down to its time limit.
const guestSessionSelect = `select s.id::text as id, s.status, s.mode, s.error, s.created_at, s.launched_at, s.connected_at, s.ended_at, s.ends_at,
		(s.status = 'launched' and s.peer_ip is null and cardinality(s.conn_ids) = 0
			and s.launched_at < now() - interval '` + "30" + ` seconds') as no_answer,
		coalesce(s.status = 'ended' and s.reconnect_until > now() and s.password_enc is not null, false) as reconnecting,
		greatest(0, floor(extract(epoch from (s.ends_at - now()))))::bigint as seconds_left
	from remote_sessions s where s.guest_link_id = $1::text::uuid`

func (m *module) guestSessionRow(ctx context.Context, l *guestLink, sid string) (map[string]any, error) {
	if !uuidRe.MatchString(sid) {
		return nil, guestError(http.StatusNotFound, "not_found", "This session was not found.")
	}
	rows, err := m.a.QueryMaps(ctx, guestSessionSelect+` and s.id = $2::text::uuid`, l.ID, strings.ToLower(sid))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, guestError(http.StatusNotFound, "not_found", "This session was not found.")
	}
	return rows[0], nil
}

// POST /guest/v1/link {token}: what the page shows. A link that does not work any more gets only its state, its expiry,
// and the company's details: not the computer, the guest, or who made it. A link whose last session is still going
// (a one-session link, once connected, reads "used") keeps showing it, so a reloaded page can still end it.
func (m *module) guestLinkView(w http.ResponseWriter, r *http.Request, l *guestLink) error {
	ctx := r.Context()
	m.sweepRemoteSessions(context.WithoutCancel(ctx))
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	company := kmail.CompanyValues(ctx, m.a)
	var logo any
	if m.a.LogoURL(ctx) != "" {
		logo = "/guest/v1/logo"
	}
	out := map[string]any{
		"company": map[string]any{"name": company["company_name"], "phone": company["company_phone"], "email": company["company_email"],
			"website": company["company_website"], "logo_url": logo},
		"source_url": guestSourceURL, "expires_at": l.ExpiresAt,
	}
	state := l.state(time.Now())
	var rp remotePolicy
	if state == "active" {
		var approval string
		_ = m.a.DB.QueryRow(ctx, `select approval from devices where id = $1`, l.DeviceID).Scan(&approval)
		if ep, err := m.resolvePolicy(ctx, l.DeviceID); err == nil {
			rp = ep.Cfg.remote()
		}
		if m.guestNotReady(ri) != "" || approval != "approved" || !rp.Enabled || !rp.GuestLinks {
			state = "paused"
		}
	}
	out["state"] = state
	var live any
	if state == "active" || state == "used" {
		if rows, err := m.a.QueryMaps(ctx, guestSessionSelect+` and `+guestLiveCond+` order by s.created_at desc limit 1`, l.ID); err == nil && len(rows) > 0 {
			live = rows[0]
		}
	}
	if state != "active" && live == nil {
		httpx.OK(w, out)
		return nil
	}
	if state == "used" {
		if ep, err := m.resolvePolicy(ctx, l.DeviceID); err == nil {
			rp = ep.Cfg.remote()
		}
	}
	m.recordGuestOpen(ctx, r, l)
	viewer := map[string]any{"published": false}
	if p, ok := ri.packageFor("viewer", "windows", "x86_64"); ok {
		viewer = map[string]any{"published": true, "version": p.Version, "size": p.Size, "sha256": p.SHA256, "signed": p.Signed,
			"download_url": "/guest/v1/viewer?os=windows&arch=x86_64"}
	}
	var sessionsLeft any
	if l.MaxSessions != nil {
		sessionsLeft = max(0, *l.MaxSessions-int64(l.SessionsUsed))
	}
	out["link"] = map[string]any{
		"guest_name": l.GuestName, "guest_org": l.GuestOrg, "invited_by": l.CreatedByName, "message": l.Message,
		"computer": l.DeviceLabel, "computer_online": m.hub.online(l.DeviceID), "asks": guestAsks(rp.Access, l.Access),
		"control": l.Control, "clipboard": l.Clipboard && rp.Clipboard, "file_transfer": l.FileTransfer && rp.FileTransfer,
		"audio": l.Audio && rp.Audio, "session_minutes": l.SessionMinutes, "sessions_left": sessionsLeft,
		"warn_minutes": int(guestWarnBefore / time.Minute),
	}
	out["server_host"] = remoteHost(ri.Rendezvous)
	out["viewer"] = viewer
	out["live_session"] = live
	httpx.OK(w, out)
	return nil
}

// recordGuestOpen counts the page being opened, and remembers from where. The first open from each new address (up to
// guestOpenIPsMax of them) goes to the device's activity feed.
func (m *module) recordGuestOpen(ctx context.Context, r *http.Request, l *guestLink) {
	ip := httpx.ClientIP(r)
	var fresh bool
	_ = m.a.DB.QueryRow(ctx, `select $2 <> '' and not ($2 = any(opened_ips)) and cardinality(opened_ips) < $3
		from remote_guest_links where id = $1::text::uuid`, l.ID, ip, guestOpenIPsMax).Scan(&fresh)
	// The page asks again every 20 seconds while it is open: only a visit after a half-hour gap, or from another
	// address, counts as opening it again.
	_, err := m.a.DB.Exec(ctx, `update remote_guest_links set opened_count = opened_count +
				case when last_opened_at is null or last_opened_at < now() - interval '30 minutes' or last_opened_ip is distinct from nullif($2, '') then 1 else 0 end,
			first_opened_at = coalesce(first_opened_at, now()),
			last_opened_at = now(), last_opened_ip = nullif($2, ''),
			opened_ips = case when $2 = '' or $2 = any(opened_ips) or cardinality(opened_ips) >= $3 then opened_ips else array_append(opened_ips, $2) end
		where id = $1::text::uuid`, l.ID, ip, guestOpenIPsMax)
	if err != nil {
		slog.Warn("guest link: record an open", "link", l.ID, "err", err)
		return
	}
	if fresh {
		m.a.LogActivity(ctx, app.Activity{ClientID: l.client(), DeviceID: l.DeviceID, Kind: "remote.guest_link",
			Message: "The guest link of " + guestWho(l.GuestName, l.GuestOrg) + " was opened from " + ip, Data: map[string]any{"guest_link_id": l.ID, "ip": ip}})
	}
}

// POST /guest/v1/sessions {token}: start a session.
func (m *module) guestStartSession(w http.ResponseWriter, r *http.Request, l *guestLink) error {
	sid, err := m.startGuestSession(r, l)
	if err != nil {
		return err
	}
	row, err := m.guestSessionRow(r.Context(), l, sid)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// POST /guest/v1/sessions/{sid} {token}: the session's state, for polling.
func (m *module) guestSessionState(w http.ResponseWriter, r *http.Request, l *guestLink) error {
	m.sweepRemoteSessions(context.WithoutCancel(r.Context()))
	row, err := m.guestSessionRow(r.Context(), l, chi.URLParam(r, "sid"))
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// POST /guest/v1/sessions/{sid}/launch {token}: the launch link, once, while the session is armed. It carries the
// session's password and token, and is never stored or logged.
func (m *module) guestLaunch(w http.ResponseWriter, r *http.Request, l *guestLink) error {
	sid := chi.URLParam(r, "sid")
	if !uuidRe.MatchString(sid) {
		return guestError(http.StatusNotFound, "not_found", "This session was not found.")
	}
	m.sweepRemoteSessions(context.WithoutCancel(r.Context()))
	link, err := m.launchGuestSession(r, l, strings.ToLower(sid))
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"launch_url": link})
	return nil
}

// POST /guest/v1/sessions/{sid}/end {token}: the guest ends their session.
func (m *module) guestEnd(w http.ResponseWriter, r *http.Request, l *guestLink) error {
	ctx := r.Context()
	row, err := m.guestSessionRow(ctx, l, chi.URLParam(r, "sid"))
	if err != nil {
		return err
	}
	sid, _ := row["id"].(string)
	m.endGuestSessions(context.WithoutCancel(ctx), guestEndFilter{linkID: l.ID, ids: []string{sid}}, "The guest ended the session.")
	m.auditGuest(r, l, "remote_end", "remote_session", sid, "Guest remote control ended by the guest")
	if row, err = m.guestSessionRow(ctx, l, sid); err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// GET /guest/v1/viewer?os=windows&arch=x86_64: the published viewer, the same file as /agent/v1/download/viewer.
func (m *module) guestViewer(w http.ResponseWriter, r *http.Request) error {
	if !m.guestLimits.allowDownload(httpx.ClientIP(r), time.Now()) {
		return guestError(http.StatusTooManyRequests, "rate_limited", "Too many downloads from your network. Try again in an hour.")
	}
	return m.serveRelease(w, r, "viewer")
}

// GET /guest/v1/logo: the company logo, for the guest page.
func (m *module) guestLogo(w http.ResponseWriter, r *http.Request) error {
	logo, err := m.a.Logo(r.Context())
	if err != nil {
		return err
	}
	if logo == nil {
		return httpx.NotFound("logo")
	}
	h := w.Header()
	h.Set("Content-Type", logo.Mime)
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("Content-Length", strconv.Itoa(len(logo.Data)))
	_, _ = w.Write(logo.Data)
	return nil
}
