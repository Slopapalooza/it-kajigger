package psa

// Client portal. A client's contacts with portal access sign in with a one-time link sent by email (or a password
// they set there), open and follow tickets, see their invoices and quotes, and read the articles shared with them.
//
// Everything is under /api/v1/portal and authenticated by the portal session cookie, never a technician session.
// A contact with the "user" role sees the tickets they asked for; a "manager" sees all of the client's tickets and
// its invoices and quotes (as do billing contacts).

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/billing"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

const (
	portalCookie     = "kj_portal"
	portalSessionTTL = 7 * 24 * time.Hour
	portalTokenTTL   = 30 * time.Minute
)

type portalSettings struct {
	Enabled      bool   `json:"enabled"`
	Title        string `json:"title"`
	Welcome      string `json:"welcome"`
	NewTickets   bool   `json:"new_tickets"`
	ShowInvoices bool   `json:"show_invoices"`
	// PaymentMethods lets portal managers and billing contacts save a card or bank account for payments.
	PaymentMethods bool `json:"payment_methods"`
	ShowQuotes     bool `json:"show_quotes"`
	ShowArticles   bool `json:"show_articles"`
}

func loadPortalSettings(ctx context.Context, m *module) portalSettings {
	s := portalSettings{Enabled: false, NewTickets: true, ShowInvoices: true, ShowQuotes: true, ShowArticles: true, PaymentMethods: true}
	_, _ = m.a.GetSetting(ctx, "portal", &s)
	if m.a.SingleCompany(ctx) {
		// The portal is an employee self-service portal in single company mode: no invoices, quotes, or payments.
		s.ShowInvoices, s.ShowQuotes, s.PaymentMethods = false, false, false
	}
	return s
}

type portalUser struct {
	ContactID, ClientID int64
	Name, Email, Role   string
	Billing             bool
	ClientName          string
	HasPassword         bool
}

func (p *portalUser) manager() bool { return p.Role == "manager" }

type portalKey struct{}

func portalFrom(ctx context.Context) *portalUser {
	u, _ := ctx.Value(portalKey{}).(*portalUser)
	return u
}

// MountPortal registers the portal API on the public router (it has its own sign-in).
func (m *module) mountPortal(pub chi.Router) {
	h := httpx.H
	pub.Route("/portal", func(r chi.Router) {
		r.Use(m.portalMiddleware)
		r.Get("/status", h(m.portalStatus))
		r.Post("/auth/request", h(m.portalRequestLink))
		r.Post("/auth/token", h(m.portalUseToken))
		r.Post("/auth/password", h(m.portalPasswordLogin))
		r.Post("/auth/logout", h(m.portalLogout))
		r.Group(func(r chi.Router) {
			r.Use(m.requirePortal)
			r.Post("/me/password", h(m.portalSetPassword))
			r.Get("/tickets", h(m.portalTickets))
			r.Post("/tickets", h(m.portalNewTicket))
			r.Get("/tickets/{id}", h(m.portalTicket))
			r.Post("/tickets/{id}/replies", h(m.portalReply))
			r.Post("/tickets/{id}/close", h(m.portalClose))
			r.Post("/tickets/{id}/files", h(m.portalUpload))
			r.Get("/files/{id}", h(m.portalDownload))
			msp := r.With(m.a.RequireMSP) // billing pages: MSP mode only
			msp.Get("/invoices", h(m.portalInvoices))
			msp.Get("/billing", h(m.portalBilling))
			msp.Post("/billing/setup", h(m.portalBillingSetup))
			msp.Post("/billing/method", h(m.portalBillingSave))
			msp.Delete("/billing/method", h(m.portalBillingRemove))
			msp.Get("/quotes", h(m.portalQuotes))
			r.Get("/articles", h(m.portalArticles))
			r.Get("/articles/{id}", h(m.portalArticle))
		})
	})
}

// portalMiddleware resolves the portal session; it never rejects (requirePortal does). Writes need the same CSRF
// header as the technician API.
func (m *module) portalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Requested-With") != "kajigger" {
			httpx.Fail(w, r, httpx.Forbidden("missing X-Requested-With header"))
			return
		}
		if c, err := r.Cookie(portalCookie); err == nil && c.Value != "" {
			hash := auth.HashToken(c.Value)
			p := &portalUser{}
			err := m.a.DB.QueryRow(r.Context(), `select k.id, k.client_id, k.name, coalesce(k.email::text, ''), k.portal_role, k.is_billing, c.name,
					k.portal_password_hash is not null
				from portal_sessions s join contacts k on k.id = s.contact_id join clients c on c.id = k.client_id
				where s.id = $1 and s.expires_at > now() and k.portal_access and k.archived_at is null and c.archived_at is null`, hash).
				Scan(&p.ContactID, &p.ClientID, &p.Name, &p.Email, &p.Role, &p.Billing, &p.ClientName, &p.HasPassword)
			if err == nil {
				_, _ = m.a.DB.Exec(r.Context(), `update portal_sessions set last_seen_at = now() where id = $1 and last_seen_at < now() - interval '1 minute'`, hash)
				r = r.WithContext(context.WithValue(r.Context(), portalKey{}, p))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requirePortal admits a signed-in contact while the portal is on. Turning the portal off ends existing sessions'
// access at once, not when they expire.
func (m *module) requirePortal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if portalFrom(r.Context()) == nil {
			httpx.Fail(w, r, httpx.Unauthorized())
			return
		}
		if !loadPortalSettings(r.Context(), m).Enabled {
			httpx.Fail(w, r, httpx.Forbidden("the portal is not open"))
			return
		}
		httpx.TrustBody(r)
		next.ServeHTTP(w, r)
	})
}

func (m *module) portalStatus(w http.ResponseWriter, r *http.Request) error {
	s := loadPortalSettings(r.Context(), m)
	var company map[string]any
	_, _ = m.a.GetSetting(r.Context(), "company", &company)
	title := strings.TrimSpace(s.Title)
	if title == "" {
		if n, _ := company["name"].(string); n != "" {
			title = n + " support"
		} else {
			title = "Support portal"
		}
	}
	out := map[string]any{"enabled": s.Enabled, "title": title, "welcome": s.Welcome, "user": nil, "logo_url": m.a.LogoURL(r.Context())}
	if p := portalFrom(r.Context()); p != nil && s.Enabled {
		out["user"] = map[string]any{"contact_id": p.ContactID, "name": p.Name, "email": p.Email, "client_name": p.ClientName, "role": p.Role,
			"has_password": p.HasPassword}
		out["features"] = map[string]any{"new_tickets": s.NewTickets, "invoices": s.ShowInvoices && (p.manager() || p.Billing),
			"billing": s.ShowInvoices && s.PaymentMethods && (p.manager() || p.Billing) && billing.OnlinePaymentsReady(r.Context(), m.a),
			"quotes":  s.ShowQuotes && (p.manager() || p.Billing), "articles": s.ShowArticles}
	}
	httpx.OK(w, out)
	return nil
}

// ---------------------------------------------------------------- sign-in

// portalLimiter throttles link requests and password attempts per address and IP. Keys are SHA-256 digests (32
// bytes), so no caller-chosen string is kept in memory, and the map holds at most portalLimiterMaxKeys of them.
var portalLimiter = struct {
	sync.Mutex
	hits  map[string][]time.Time
	swept time.Time
}{hits: map[string][]time.Time{}}

const (
	portalLimiterMaxKeys = 100_000
	portalLimiterKeep    = time.Hour // the longest window any caller uses
	// portalMaxEmailLen is the longest email address accepted for sign-in (the limit of an address in mail).
	portalMaxEmailLen = 254
)

// portalThrottled counts an attempt for key and reports whether it is over max within window. Keys not seen for an
// hour are forgotten. When the map is full of keys that are still counting, a new key is refused (as throttled)
// rather than making room by forgetting counts an attacker built up.
func portalThrottled(key string, max int, window time.Duration) bool {
	sum := sha256.Sum256([]byte(key))
	k := string(sum[:])
	portalLimiter.Lock()
	defer portalLimiter.Unlock()
	now := time.Now()
	full := len(portalLimiter.hits) >= portalLimiterMaxKeys
	if since := now.Sub(portalLimiter.swept); since > time.Minute || (full && since > time.Second) {
		portalLimiter.swept = now
		old := now.Add(-portalLimiterKeep)
		for key, v := range portalLimiter.hits {
			if len(v) == 0 || v[len(v)-1].Before(old) {
				delete(portalLimiter.hits, key)
			}
		}
	}
	hits, seen := portalLimiter.hits[k]
	if !seen && len(portalLimiter.hits) >= portalLimiterMaxKeys {
		return true
	}
	cut := now.Add(-window)
	kept := hits[:0]
	for _, t := range hits {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= max {
		portalLimiter.hits[k] = kept
		return true
	}
	portalLimiter.hits[k] = append(kept, now)
	return false
}

const (
	portalLinksPerDay = 10
	portalLinkGap     = 5 * time.Minute
)

// portalLinkAllowed decides whether a requested sign-in link is sent to a contact: at most portalLinksPerDay in 24
// hours, and none while an unused link from the last portalLinkGap is still valid (it is most likely on its way). The
// requester gets the same answer either way.
func (m *module) portalLinkAllowed(ctx context.Context, contactID int64) (bool, error) {
	var day, fresh int
	err := m.a.DB.QueryRow(ctx, `select count(*) filter (where created_at > now() - interval '24 hours'),
			count(*) filter (where used_at is null and expires_at > now() and created_at > now() - $2::text::interval)
		from portal_tokens where contact_id = $1`, contactID, fmt.Sprintf("%d seconds", int(portalLinkGap.Seconds()))).Scan(&day, &fresh)
	if err != nil {
		return false, err
	}
	return day < portalLinksPerDay && fresh == 0, nil
}

// POST /portal/auth/request {email}: emails a sign-in link to a contact with portal access. The answer is the same
// whether or not the address is known.
func (m *module) portalRequestLink(w http.ResponseWriter, r *http.Request) error {
	if !loadPortalSettings(r.Context(), m).Enabled {
		return httpx.Forbidden("the portal is not open")
	}
	tooMany := &httpx.Error{Status: http.StatusTooManyRequests, Message: "too many requests; try again in a few minutes"}
	if portalThrottled("ip|"+httpx.ClientIP(r), 10, 15*time.Minute) { // before the body is read
		return tooMany
	}
	var in struct{ Email string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if len(email) > portalMaxEmailLen || !validEmail(email) {
		return httpx.BadRequest("enter your email address")
	}
	if portalThrottled("link|"+email, 3, 15*time.Minute) {
		return tooMany
	}
	var contactID int64
	err := m.a.DB.QueryRow(r.Context(), `select k.id from contacts k join clients c on c.id = k.client_id
		where lower(k.email::text) = $1 and k.portal_access and k.archived_at is null and c.archived_at is null order by k.is_primary desc, k.id limit 1`, email).Scan(&contactID)
	if err == nil {
		// Sent in the background, so a known address answers as fast as an unknown one.
		ctx := context.WithoutCancel(r.Context())
		go func() {
			if ok, err := m.portalLinkAllowed(ctx, contactID); err != nil || !ok {
				if err != nil {
					slog.Warn("portal sign-in link not sent", "contact_id", contactID, "err", err)
				} else {
					slog.Info("portal sign-in link not sent: a recent link is unused, or the daily limit is reached", "contact_id", contactID)
				}
				return
			}
			if err := m.sendPortalLink(ctx, contactID, false); err != nil {
				slog.Warn("portal sign-in link not sent", "contact_id", contactID, "err", err)
			}
		}()
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// sendPortalLink emails a one-time sign-in link. invite words it as an invitation.
func (m *module) sendPortalLink(ctx context.Context, contactID int64, invite bool) error {
	var name, email, clientName string
	if err := m.a.DB.QueryRow(ctx, `select k.name, k.email::text, c.name from contacts k join clients c on c.id = k.client_id where k.id = $1 and k.email is not null`,
		contactID).Scan(&name, &email, &clientName); err != nil {
		return err
	}
	token, hash := auth.NewToken("kjp_")
	if _, err := m.a.DB.Exec(ctx, `insert into portal_tokens (hash, contact_id, expires_at) values ($1, $2, now() + $3::interval)`,
		hash, contactID, fmt.Sprintf("%d minutes", int((portalTokenTTL*map[bool]time.Duration{true: 48 * 2, false: 1}[invite]).Minutes()))); err != nil {
		return err
	}
	s := loadPortalSettings(ctx, m)
	title := s.Title
	if title == "" {
		title = "our support portal"
	}
	link := strings.TrimRight(m.a.PublicURL(), "/") + "/portal/login?token=" + token
	first := ""
	if f := strings.Fields(name); len(f) > 0 {
		first = f[0]
	}
	key := "portal_signin"
	if invite {
		key = "portal_invite"
	}
	subject, body, err := mail.RenderEmail(ctx, m.a, key, map[string]string{"first_name": first, "contact_name": strings.TrimSpace(name),
		"client_name": clientName, "portal_title": title, "link": link})
	if err != nil {
		return err
	}
	return m.sendDirect(ctx, []string{email}, subject, body)
}

// sendDirect sends a message that belongs to no ticket by the outgoing email method. While that method is SMTP, a
// Microsoft 365 mailbox that sends ticket email is preferred, as it was before other methods existed.
func (m *module) sendDirect(ctx context.Context, to []string, subject, body string) error {
	msg := &mail.Message{To: to, Subject: subject, Text: body, Auto: true}
	if s, err := mail.LoadSettings(ctx, m.a); err != nil {
		return err
	} else if s.ActiveMethod() != mail.MethodSMTP {
		return mail.SendMessage(ctx, m.a, msg)
	}
	var mbID int64
	var address string
	err := m.a.DB.QueryRow(ctx, `select id, address::text from mailboxes where enabled and kind = 'graph' and send_via_graph order by id limit 1`).Scan(&mbID, &address)
	if err != nil {
		return mail.SendMessage(ctx, m.a, msg)
	}
	mail.Brand(ctx, m.a, msg)
	g, err := m.graphFor(ctx, mbID)
	if err != nil {
		return err
	}
	s, _ := loadEmailSettings(ctx, m.a)
	raw, err := msg.Build(address, s.FromName)
	if err != nil {
		return err
	}
	return g.SendMIME(ctx, raw)
}

func (m *module) startPortalSession(w http.ResponseWriter, r *http.Request, contactID int64) error {
	token, hash := auth.NewToken("kjps_")
	expires := time.Now().Add(portalSessionTTL)
	if _, err := m.a.DB.Exec(r.Context(), `insert into portal_sessions (id, contact_id, expires_at, ip, user_agent) values ($1, $2, $3, $4, $5)`,
		hash, contactID, expires, httpx.ClientIP(r), truncateText(r.UserAgent(), 300)); err != nil {
		return err
	}
	_, _ = m.a.DB.Exec(r.Context(), `update contacts set portal_last_login_at = now() where id = $1`, contactID)
	http.SetCookie(w, &http.Cookie{Name: portalCookie, Value: token, Path: "/", HttpOnly: true, Secure: m.a.Auth.CookieSecure(r), SameSite: http.SameSiteLaxMode, Expires: expires})
	return nil
}

// POST /portal/auth/token {token}
func (m *module) portalUseToken(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Token string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if !loadPortalSettings(r.Context(), m).Enabled {
		return httpx.Forbidden("the portal is not open")
	}
	var contactID int64
	err := m.a.DB.QueryRow(r.Context(), `update portal_tokens t set used_at = now() from contacts k
		where t.hash = $1 and t.used_at is null and t.expires_at > now() and k.id = t.contact_id and k.portal_access and k.archived_at is null
		returning t.contact_id`, auth.HashToken(strings.TrimSpace(in.Token))).Scan(&contactID)
	if errors.Is(err, pgx.ErrNoRows) {
		return &httpx.Error{Status: http.StatusUnauthorized, Code: "invalid_link", Message: "this sign-in link has expired or was already used; ask for a new one"}
	}
	if err != nil {
		return err
	}
	if err := m.startPortalSession(w, r, contactID); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /portal/auth/password {email, password}
func (m *module) portalPasswordLogin(w http.ResponseWriter, r *http.Request) error {
	if !loadPortalSettings(r.Context(), m).Enabled {
		return httpx.Forbidden("the portal is not open")
	}
	ip := httpx.ClientIP(r)
	tooMany := &httpx.Error{Status: http.StatusTooManyRequests, Message: "too many failed sign-in attempts; try again in a few minutes"}
	// Per IP across addresses (one caller trying many addresses), before the body is read.
	if portalThrottled("pwip|"+ip, 60, 10*time.Minute) {
		return tooMany
	}
	var in struct{ Email, Password string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	bad := &httpx.Error{Status: http.StatusUnauthorized, Code: "invalid_credentials", Message: "incorrect email or password"}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if len(email) > portalMaxEmailLen || !strings.Contains(email, "@") {
		return bad // no contact has such an address
	}
	// Per address and IP, and per address from anywhere (an attacker rotating IPs). A blocked address can still sign in
	// with an emailed link.
	if portalThrottled("pw|"+ip+"|"+email, 6, 10*time.Minute) || portalThrottled("pwacct|"+email, 20, time.Hour) {
		return tooMany
	}
	var id int64
	var hash *string
	err := m.a.DB.QueryRow(r.Context(), `select k.id, k.portal_password_hash from contacts k join clients c on c.id = k.client_id
		where lower(k.email::text) = $1 and k.portal_access and k.archived_at is null and c.archived_at is null order by k.is_primary desc, k.id limit 1`, email).Scan(&id, &hash)
	if err != nil || hash == nil {
		if err := auth.EqualizeTiming(r.Context(), in.Password); err != nil {
			return err
		}
		return bad
	}
	if ok, err := auth.CheckPassword(r.Context(), *hash, in.Password); err != nil {
		return err
	} else if !ok {
		return bad
	}
	if err := m.startPortalSession(w, r, id); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (m *module) portalLogout(w http.ResponseWriter, r *http.Request) error {
	if c, err := r.Cookie(portalCookie); err == nil {
		_, _ = m.a.DB.Exec(r.Context(), `delete from portal_sessions where id = $1`, auth.HashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: portalCookie, Value: "", Path: "/", HttpOnly: true, Secure: m.a.Auth.CookieSecure(r), SameSite: http.SameSiteLaxMode, MaxAge: -1})
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (m *module) portalSetPassword(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Password string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := auth.ValidatePassword(in.Password); err != nil {
		return err
	}
	h, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	p := portalFrom(r.Context())
	if _, err := m.a.DB.Exec(r.Context(), `update contacts set portal_password_hash = $2 where id = $1`, p.ContactID, h); err != nil {
		return err
	}
	// A new password ends every other session and unused sign-in link: a stolen cookie or link stops working.
	current := ""
	if c, err := r.Cookie(portalCookie); err == nil {
		current = auth.HashToken(c.Value)
	}
	if _, err := m.a.DB.Exec(r.Context(), `delete from portal_sessions where contact_id = $1 and id <> $2`, p.ContactID, current); err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(r.Context(), `delete from portal_tokens where contact_id = $1 and used_at is null`, p.ContactID); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// ---------------------------------------------------------------- tickets

// portalTicketScope is the condition for the tickets a contact sees ($1 = contact id, $2 = client id, $3 = email).
// Tickets opened by monitoring alerts stay with the technicians.
func portalTicketScope(p *portalUser) string {
	if p.manager() {
		// $1 and $3 are unused but must have a type.
		return "t.client_id = $2 and t.source <> 'alert' and $1::bigint is not null and $3::text is not null"
	}
	return "t.client_id = $2 and t.source <> 'alert' and (t.contact_id = $1 or lower(t.requester_email) = $3)"
}

const portalTicketCols = `select t.id, t.number, t.subject, t.status, t.priority, t.created_at, t.updated_at, t.resolved_at,
	coalesce(ct.name, t.requester_name) as requester, au.name as assigned_name,
	(select max(r.created_at) from ticket_replies r where r.ticket_id = t.id and r.kind = 'public') as last_reply_at
	from tickets t left join contacts ct on ct.id = t.contact_id left join users au on au.id = t.assigned_to`

func (m *module) portalTickets(w http.ResponseWriter, r *http.Request) error {
	p := portalFrom(r.Context())
	cond := "true"
	switch r.URL.Query().Get("status") {
	case "open":
		cond = "t.status not in ('resolved', 'closed')"
	case "closed":
		cond = "t.status in ('resolved', 'closed')"
	}
	items, err := m.a.QueryMaps(r.Context(), portalTicketCols+" where "+portalTicketScope(p)+" and "+cond+" order by t.updated_at desc limit 300",
		p.ContactID, p.ClientID, strings.ToLower(p.Email))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// portalTicketID returns the ticket in the URL when the contact may see it.
func (m *module) portalTicketID(r *http.Request) (int64, error) {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return 0, err
	}
	p := portalFrom(r.Context())
	var ok bool
	if err := m.a.DB.QueryRow(r.Context(), `select exists (select 1 from tickets t where t.id = $4 and `+portalTicketScope(p)+`)`,
		p.ContactID, p.ClientID, strings.ToLower(p.Email), id).Scan(&ok); err != nil {
		return 0, err
	}
	if !ok {
		return 0, httpx.NotFound("ticket")
	}
	return id, nil
}

func (m *module) portalTicket(w http.ResponseWriter, r *http.Request) error {
	id, err := m.portalTicketID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	t, err := m.a.QueryMap(ctx, `select x.*, d.details from (`+portalTicketCols+` where t.id = $1) x join tickets d on d.id = x.id`, id)
	if err != nil {
		return err
	}
	// Only public replies: internal notes and system lines stay with the technicians.
	if t["replies"], err = m.a.QueryMaps(ctx, `select r.id, coalesce(u.name, ct.name, r.author_name, 'Support') as author_name,
			r.author_contact_id is not null or r.author_user_id is null as from_client, r.body, r.created_at
		from ticket_replies r left join users u on u.id = r.author_user_id left join contacts ct on ct.id = r.author_contact_id
		where r.ticket_id = $1 and r.kind = 'public' order by r.created_at, r.id`, id); err != nil {
		return err
	}
	// Internal attachments (sent with an internal note) stay with the technicians too.
	if t["attachments"], err = m.a.QueryMaps(ctx, `select id, name, mime, size, created_at from files
		where entity_type = 'ticket' and entity_id = $1 and not internal order by id`, id); err != nil {
		return err
	}
	httpx.OK(w, t)
	return nil
}

func (m *module) portalNewTicket(w http.ResponseWriter, r *http.Request) error {
	p := portalFrom(r.Context())
	if !loadPortalSettings(r.Context(), m).NewTickets {
		return httpx.Forbidden("new requests are not taken in the portal; email us instead")
	}
	var in struct{ Subject, Details, Priority string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Subject) == "" {
		return httpx.BadRequest("enter a subject")
	}
	prio := in.Priority
	if prio != "low" && prio != "high" && prio != "critical" {
		prio = "medium"
	}
	id, number, err := CreateTicket(r.Context(), m.a, TicketInput{ClientID: p.ClientID, ContactID: p.ContactID, Subject: truncateText(in.Subject, 250),
		Details: in.Details, Priority: prio, Source: "portal", RequesterName: p.Name, RequesterEmail: p.Email})
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "number": number})
	return nil
}

func (m *module) portalReply(w http.ResponseWriter, r *http.Request) error {
	id, err := m.portalTicketID(r)
	if err != nil {
		return err
	}
	var in struct{ Body string }
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	body := strings.TrimSpace(in.Body)
	if body == "" {
		return httpx.BadRequest("write a reply")
	}
	p := portalFrom(r.Context())
	replyID, err := m.clientReply(r.Context(), id, p.ContactID, p.Name, body, "portal")
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": replyID})
	return nil
}

// clientReply adds a public reply from a contact (portal) and reopens a resolved or on-hold ticket.
func (m *module) clientReply(ctx context.Context, ticketID, contactID int64, name, body, via string) (int64, error) {
	var replyID int64
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		t, err := lockTicket(ctx, tx, ticketID)
		if err != nil {
			return err
		}
		if t.Status == "closed" {
			return httpx.Conflict("this request is closed; open a new one")
		}
		if err := tx.QueryRow(ctx, `insert into ticket_replies (ticket_id, kind, author_contact_id, author_name, body, via)
			values ($1, 'public', $2, $3, $4, $5) returning id`, ticketID, contactID, name, body, via).Scan(&replyID); err != nil {
			return err
		}
		set := &setter{}
		set.raw("updated_at = now()")
		if t.Status == "resolved" || t.Status == "on_hold" {
			setStatus(set, "open")
			if err := addSystemReply(ctx, tx, ticketID, nil, fmt.Sprintf("Status changed from %s to Open by a reply from %s", label(t.Status), name)); err != nil {
				return err
			}
		}
		if err := set.exec(ctx, tx, "tickets", ticketID); err != nil {
			return err
		}
		return m.slaSync(ctx, tx, ticketID, false)
	})
	if err != nil {
		return 0, err
	}
	m.notifyClientReply(ctx, ticketID, replyID, name, body)
	return replyID, nil
}

// POST /portal/tickets/{id}/close: the client says the request is done (resolved, so a later reply reopens it).
func (m *module) portalClose(w http.ResponseWriter, r *http.Request) error {
	id, err := m.portalTicketID(r)
	if err != nil {
		return err
	}
	p := portalFrom(r.Context())
	err = pgx.BeginFunc(r.Context(), m.a.DB, func(tx pgx.Tx) error {
		t, err := lockTicket(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if t.Status == "resolved" || t.Status == "closed" {
			return nil
		}
		set := &setter{}
		setStatus(set, "resolved")
		set.raw("updated_at = now()")
		if err := set.exec(r.Context(), tx, "tickets", id); err != nil {
			return err
		}
		if err := m.slaSync(r.Context(), tx, id, false); err != nil {
			return err
		}
		return addSystemReply(r.Context(), tx, id, nil, fmt.Sprintf("Status changed from %s to Resolved by %s in the portal", label(t.Status), p.Name))
	})
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (m *module) portalUpload(w http.ResponseWriter, r *http.Request) error {
	id, err := m.portalTicketID(r)
	if err != nil {
		return err
	}
	var closed bool
	_ = m.a.DB.QueryRow(r.Context(), `select status = 'closed' from tickets where id = $1`, id).Scan(&closed)
	if closed {
		return errTicketClosed
	}
	p := portalFrom(r.Context())
	if portalThrottled("upload|"+strconv.FormatInt(p.ContactID, 10), 30, time.Hour) {
		return &httpx.Error{Status: http.StatusTooManyRequests, Message: "too many uploads; try again later"}
	}
	// Streamed to disk, never held in memory whole.
	r.Body = http.MaxBytesReader(w, r.Body, 25<<20+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		return httpx.BadRequest(`send the file as multipart form data in a "file" field (up to 25 MiB)`)
	}
	var part *multipart.Part
	for {
		part, err = mr.NextPart()
		if err != nil {
			return httpx.BadRequest(`send the file as multipart form data in a "file" field (up to 25 MiB)`)
		}
		if part.FormName() == "file" {
			break
		}
	}
	fid, err := SaveFile(r.Context(), m.a, FileInput{ClientID: p.ClientID, EntityType: "ticket", EntityID: id, Name: part.FileName(),
		Content: part, Limit: 25 << 20})
	if errors.Is(err, errTooLarge) {
		return &httpx.Error{Status: http.StatusRequestEntityTooLarge, Message: "the file is larger than 25 MiB"}
	}
	if err != nil {
		return uploadError(err)
	}
	_, _ = m.a.DB.Exec(r.Context(), `update tickets set updated_at = now() where id = $1`, id)
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": fid})
	return nil
}

func (m *module) portalDownload(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	p := portalFrom(r.Context())
	var ok bool
	if err := m.a.DB.QueryRow(r.Context(), `select exists (select 1 from files f join tickets t on t.id = f.entity_id
			where f.id = $4 and f.entity_type = 'ticket' and not f.internal and `+portalTicketScope(p)+`)
		or exists (select 1 from files f join documents d on d.id = f.entity_id where f.id = $4 and f.entity_type = 'document'
			and d.portal_visible and d.archived_at is null and (d.client_id is null or d.client_id = $2))`,
		p.ContactID, p.ClientID, strings.ToLower(p.Email), id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return httpx.NotFound("file")
	}
	return m.serveFile(w, r, id)
}

// ---------------------------------------------------------------- invoices, quotes, articles

func (m *module) portalInvoices(w http.ResponseWriter, r *http.Request) error {
	p := portalFrom(r.Context())
	if !(p.manager() || p.Billing) || !loadPortalSettings(r.Context(), m).ShowInvoices {
		return httpx.Forbidden("ask your company's portal manager for invoices")
	}
	items, err := m.a.QueryMaps(r.Context(), `select i.prefix || i.number as number, i.status, i.issue_date, i.due_date, i.currency, i.total, (i.total - i.amount_paid) as balance,
			(i.status in ('sent','viewed','partial') and i.due_date < current_date) as overdue, '/pay/' || i.public_key as url
		from invoices i where i.client_id = $1 and i.status not in ('draft', 'void') order by i.issue_date desc, i.number desc limit 200`, p.ClientID)
	if err != nil {
		return err
	}
	feeNote := ""
	if ps, err := billing.PortalPaymentSetup(r.Context(), m.a, p.ClientID); err == nil && ps.Enabled {
		feeNote = ps.FeeNote
	}
	httpx.OK(w, map[string]any{"items": items, "total": len(items), "fee_note": feeNote})
	return nil
}

func (m *module) portalQuotes(w http.ResponseWriter, r *http.Request) error {
	p := portalFrom(r.Context())
	if !(p.manager() || p.Billing) || !loadPortalSettings(r.Context(), m).ShowQuotes {
		return httpx.Forbidden("ask your company's portal manager for quotes")
	}
	items, err := m.a.QueryMaps(r.Context(), `select q.prefix || q.number as number, q.title, q.status, q.issue_date, q.expires_on, q.currency, q.total,
			'/quote/' || q.public_key as url
		from quotes q where q.client_id = $1 and q.status <> 'draft' order by q.issue_date desc, q.number desc limit 200`, p.ClientID)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) portalArticles(w http.ResponseWriter, r *http.Request) error {
	p := portalFrom(r.Context())
	if !loadPortalSettings(r.Context(), m).ShowArticles {
		return httpx.Forbidden("articles are not shared in the portal")
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	items, err := m.a.QueryMaps(r.Context(), `select d.id, d.title, d.updated_at, d.client_id is null as general
		from documents d where d.portal_visible and d.archived_at is null and (d.client_id is null or d.client_id = $1)
			and ($2 = '' or d.title ilike '%' || $2 || '%' or d.content ilike '%' || $2 || '%')
		order by d.client_id is null, lower(d.title) limit 300`, p.ClientID, q)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) portalArticle(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	p := portalFrom(r.Context())
	row, err := m.a.QueryMap(r.Context(), `select d.id, d.title, d.content, d.updated_at from documents d
		where d.id = $1 and d.portal_visible and d.archived_at is null and (d.client_id is null or d.client_id = $2)`, id, p.ClientID)
	if err != nil {
		return notFound(err, "article")
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- technician side

// POST /contacts/{id}/portal-invite: give the contact portal access (if needed) and email a sign-in link.
func (m *module) portalInvite(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if !loadPortalSettings(r.Context(), m).Enabled {
		return httpx.Conflict("turn the portal on first (Administration › Client portal)")
	}
	var email *string
	var clientID int64
	var grant contactPortal
	var had bool
	if err := m.a.DB.QueryRow(r.Context(), `with old as (select portal_access from contacts where id = $1)
		update contacts set portal_access = true, updated_at = now() where id = $1 and archived_at is null
		returning email::text, client_id, portal_role, is_billing, (select portal_access from old)`, id).
		Scan(&email, &clientID, &grant.role, &grant.billing, &had); err != nil {
		return notFound(err, "contact")
	}
	if email == nil || !strings.Contains(*email, "@") {
		if !had {
			_, _ = m.a.DB.Exec(r.Context(), `update contacts set portal_access = false where id = $1`, id)
		}
		return httpx.BadRequest("the contact has no email address")
	}
	grant.access, grant.email = true, *email
	if !had {
		m.a.Audit(r, "portal_grant", "contact", id, clientID, portalGrantSummary(grant))
	}
	if err := m.sendPortalLink(r.Context(), id, true); err != nil {
		return httpx.BadRequest("the invitation could not be sent: " + err.Error())
	}
	m.a.Audit(r, "invite", "contact", id, clientID, "Invited to the client portal: sign-in link sent to "+*email)
	httpx.OK(w, map[string]any{"ok": true, "to": *email})
	return nil
}

// ---------------------------------------------------------------- payment method

func (m *module) portalBillingAllowed(r *http.Request) (*portalUser, error) {
	p := portalFrom(r.Context())
	s := loadPortalSettings(r.Context(), m)
	if !(p.manager() || p.Billing) || !s.ShowInvoices || !s.PaymentMethods {
		return nil, httpx.Forbidden("ask your company's portal manager to set up payments")
	}
	return p, nil
}

// GET /portal/billing: the saved payment method, the accepted methods, and any card processing fee.
func (m *module) portalBilling(w http.ResponseWriter, r *http.Request) error {
	p, err := m.portalBillingAllowed(r)
	if err != nil {
		return err
	}
	ps, err := billing.PortalPaymentSetup(r.Context(), m.a, p.ClientID)
	if err != nil {
		return err
	}
	httpx.OK(w, ps)
	return nil
}

// POST /portal/billing/setup starts saving a card or bank account and returns the Stripe client secret.
func (m *module) portalBillingSetup(w http.ResponseWriter, r *http.Request) error {
	p, err := m.portalBillingAllowed(r)
	if err != nil {
		return err
	}
	if portalThrottled("setup|"+strconv.FormatInt(p.ContactID, 10), 10, time.Hour) {
		return &httpx.Error{Status: http.StatusTooManyRequests, Message: "too many attempts; try again later"}
	}
	secret, err := billing.PortalStartSetup(r.Context(), m.a, p.ClientID, p.Name)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"client_secret": secret})
	return nil
}

// POST /portal/billing/method {setup_intent_id}: save the confirmed payment method.
func (m *module) portalBillingSave(w http.ResponseWriter, r *http.Request) error {
	p, err := m.portalBillingAllowed(r)
	if err != nil {
		return err
	}
	var in struct {
		SetupIntentID string `json:"setup_intent_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if !strings.HasPrefix(in.SetupIntentID, "seti_") {
		return httpx.BadRequest("setup_intent_id is required")
	}
	state, err := billing.PortalFinishSetup(r.Context(), m.a, p.ClientID, in.SetupIntentID)
	if err != nil {
		return err
	}
	ps, err := billing.PortalPaymentSetup(r.Context(), m.a, p.ClientID)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"state": state, "setup": ps})
	return nil
}

// DELETE /portal/billing/method removes the saved payment method (automatic payments stop).
func (m *module) portalBillingRemove(w http.ResponseWriter, r *http.Request) error {
	p, err := m.portalBillingAllowed(r)
	if err != nil {
		return err
	}
	if err := billing.PortalRemoveMethod(r.Context(), m.a, p.ClientID, p.Name); err != nil {
		return err
	}
	return m.portalBilling(w, r)
}
