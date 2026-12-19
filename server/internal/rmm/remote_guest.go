package rmm

// Guest remote access (docs/plans/guest-remote-access.md, docs/remote-access.md "Guest access", docs/api/rmm.md
// "Guest links"). A technician makes a link that lets someone outside the company see or control one device until
// the link expires. The guest opens a public page (remote_guest_public.go), downloads ITKJ Remote Viewer, and starts
// sessions: each one is an ordinary remote session (remote_sessions.go) with its own one-session password and a token
// narrowed by the link, that ends at the link's session limit.
//
// The link's secret is shown once, when it is made, and only its SHA-256 is stored. Neither the secret nor a guest
// session's launch link is ever logged, audited, or stored.
//
//	remote_guest.go         settings, links (the technician API), guest sessions, the sweep
//	remote_guest_public.go  /guest/v1: what the guest page calls without signing in, and its rate limits

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	kmail "kajigger/internal/mail"
)

const (
	// guestTokenBytes is the link secret's length: 32 random bytes, 43 characters of base64url.
	guestTokenBytes = 32
	guestTokenLen   = 43

	guestDefaultMaxLinkDays = 7
	guestMaxLinkDaysLimit   = 30
	// guestDefaultLinkMinutes is how long a link lasts when the request does not say (1 day).
	guestDefaultLinkMinutes = 24 * 60
	guestMinLinkMinutes     = 15

	// One guest session lasts guestDefaultSessionMinutes unless the link says otherwise (3 hours, enough for a
	// training session; the maintainer's decision of 2026-12-17), and never more than the longest any session may stay
	// connected.
	guestDefaultSessionMinutes = 180
	guestMinSessionMinutes     = 15
	guestMaxSessionMinutes     = int(remoteMaxConnected / time.Minute)

	// guestStartsPerHour caps the sessions one link may start in an hour, so a leaked link that asks the person at the
	// computer cannot fill their screen with Accept prompts.
	guestStartsPerHour = 5
	// guestWarnBefore is when the guest page warns that a session is about to reach its limit.
	guestWarnBefore = 15 * time.Minute
	// guestOpenIPsMax bounds the addresses a link remembers having opened its page (and puts in the activity feed).
	guestOpenIPsMax = 20
	// guestKickSeconds is how long heartbeats keep telling the module to close a second viewer of a guest session.
	guestKickSeconds = 60

	// guestSourceURL is where the guest page offers the source code (AGPL section 13).
	guestSourceURL = "https://github.com/Slopapalooza/it-kajigger"

	guestTimeLimitText = "The guest session reached its time limit."
)

// ---------------------------------------------------------------- settings

// allowHTTPGuest lets a development server make guest links on a plain http address. Everywhere else links need https:
// the page hands out launch links that carry a session's password.
func allowHTTPGuest() bool { return os.Getenv("KAJIGGER_ALLOW_HTTP_GUEST") == "1" }

// applyGuestSettings changes the guest fields of the remote access settings that were sent and returns what changed,
// each starting with "guest " (putRemoteSettings keeps them out of the module's configuration).
func applyGuestSettings(s *remoteSettings, enabled *bool, guestURL *string, maxDays *int, notify *bool) ([]string, error) {
	var changed []string
	if enabled != nil && *enabled != s.GuestEnabled {
		s.GuestEnabled = *enabled
		changed = append(changed, map[bool]string{true: "guest access turned on", false: "guest access turned off"}[s.GuestEnabled])
	}
	if guestURL != nil {
		v := strings.TrimSpace(*guestURL)
		if v != "" {
			norm, err := app.NormalizeServerURL(v)
			if err != nil {
				return nil, httpx.BadRequest("The guest page address must be a web address such as https://support.example.com, without a path.")
			}
			if !strings.HasPrefix(norm, "https://") && !allowHTTPGuest() {
				return nil, httpx.BadRequest("The guest page address must be an https address.")
			}
			v = norm
		}
		if v != s.GuestURL {
			s.GuestURL = v
			changed = append(changed, "guest page address")
		}
	}
	if maxDays != nil {
		if *maxDays < 1 || *maxDays > guestMaxLinkDaysLimit {
			return nil, httpx.BadRequest(fmt.Sprintf("The longest a guest link may last must be between 1 and %d days.", guestMaxLinkDaysLimit))
		}
		if *maxDays != s.GuestMaxLinkDays {
			s.GuestMaxLinkDays = *maxDays
			changed = append(changed, "guest link maximum")
		}
	}
	if notify != nil && *notify != s.guestNotifyChannels() {
		v := *notify
		s.GuestNotifyChannels = &v
		changed = append(changed, "guest notifications")
	}
	return changed, nil
}

// guestBaseURL is the address guest links use: the guest page address, or the server address.
func (m *module) guestBaseURL(s remoteSettings) string {
	if s.GuestURL != "" {
		return s.GuestURL
	}
	return m.a.PublicURL()
}

// guestNotReady says why guest links cannot be made or used right now, or "" when they can.
func (m *module) guestNotReady(ri *remoteInstance) string {
	s := ri.Settings
	switch {
	case !ri.Ready:
		return "Remote access is not ready on this server. " + ri.NotReadyReason
	case !s.GuestEnabled:
		return "Guest access is turned off for this server. An administrator turns it on under Remote access."
	case !s.DeviceTokenCheck:
		return "Guest access needs \"Devices check session tokens\" to be on (Remote access settings)."
	case !strings.HasPrefix(m.guestBaseURL(s), "https://") && !allowHTTPGuest():
		return "Guest links need an https address. Switch the server to https, or enter an https guest page address."
	}
	return ""
}

// privateHost is true for an address or name that people outside the company's network cannot reach: a private,
// loopback, or link-local address, or a name without a domain or under a local-only one.
func privateHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	if !strings.Contains(host, ".") || host == "localhost" {
		return true
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".lan", ".home.arpa", ".corp"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// guestSettingsView is the "guest" part of the remote access settings: the values, whether links can be made, and
// what an administrator should check for guests outside the network.
func (m *module) guestSettingsView(ctx context.Context, ri *remoteInstance) map[string]any {
	s := ri.Settings
	base := m.guestBaseURL(s)
	var warnings []string
	if u, err := url.Parse(base); err == nil {
		if !strings.HasPrefix(base, "https://") {
			warnings = append(warnings, "Guest links need an https address. Switch the server to https (Administration › HTTPS), or enter an https guest page address.")
		}
		if privateHost(u.Hostname()) {
			warnings = append(warnings, "The guest page address "+u.Hostname()+" is a private address or a name without a public domain, so guests outside your network cannot open it.")
		}
	}
	if h := remoteHost(ri.Rendezvous); h != "" && privateHost(h) {
		warnings = append(warnings, "Guests' viewers connect to the rendezvous server at "+h+", which is a private address. Guests outside your network can reach it only through a name that resolves to an address forwarding TCP 21115-21117 to it.")
	}
	if !s.DeviceTokenCheck {
		warnings = append(warnings, "Guest access needs \"Devices check session tokens\" to be on.")
	}
	if sig, err := m.loadSigningSettings(ctx); err == nil && sig.Mode != "azure" && sig.Mode != "presigned" {
		warnings = append(warnings, "ITKJ Remote Viewer is signed with this server's own certificate, so Windows tells guests the publisher is unknown, and some guests' computers refuse it. A publicly trusted signature (Code signing) avoids that.")
	}
	var reason any
	if r := m.guestNotReady(ri); r != "" {
		reason = r
	}
	return map[string]any{
		"enabled": s.GuestEnabled, "url": s.GuestURL, "effective_url": base, "max_link_days": s.GuestMaxLinkDays,
		"notify_channels": s.guestNotifyChannels(), "ready": reason == nil, "not_ready_reason": reason,
		"warnings": nonNilStrings(warnings), "default_session_minutes": guestDefaultSessionMinutes,
		"max_session_minutes": guestMaxSessionMinutes, "warn_minutes": int(guestWarnBefore / time.Minute),
	}
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---------------------------------------------------------------- the link

// newGuestToken returns a link secret and its SHA-256.
func newGuestToken() (string, []byte, error) {
	b := make([]byte, guestTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	return token, guestTokenHash(token), nil
}

func guestTokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// wellFormedGuestToken is true for 43 characters of base64url: the only thing worth looking up.
func wellFormedGuestToken(token string) bool {
	if len(token) != guestTokenLen {
		return false
	}
	for _, c := range token {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// guestLinkURL is the address the guest opens. The secret is in the fragment, which browsers never send: it reaches
// no server or proxy log and no Referer, and a program that fetches the address for a preview gets the empty page.
func guestLinkURL(base, token string) string {
	return strings.TrimRight(base, "/") + "/guest/#" + token
}

// guestLinkInput is the body of POST /rmm/devices/{id}/guest-links.
type guestLinkInput struct {
	GuestName        string `json:"guest_name"`
	GuestOrg         string `json:"guest_org"`
	GuestEmail       string `json:"guest_email"`
	Reason           string `json:"reason"`
	Message          string `json:"message"`
	DeviceLabel      string `json:"device_label"`
	Access           string `json:"access"` // prompt | unattended
	Control          *bool  `json:"control"`
	Clipboard        bool   `json:"clipboard"`
	FileTransfer     bool   `json:"file_transfer"`
	Audio            bool   `json:"audio"`
	SessionMinutes   int    `json:"session_minutes"`
	ExpiresInMinutes int    `json:"expires_in_minutes"`
	// SingleUse: one session, or any number until the link expires. Unset: one session for unattended links.
	SingleUse *bool `json:"single_use"`
	SendEmail bool  `json:"send_email"`
}

// guestLinkSpec is a checked guestLinkInput.
type guestLinkSpec struct {
	GuestName, GuestOrg, GuestEmail, Reason, Message, DeviceLabel, Access string
	Control, Clipboard, FileTransfer, Audio                             bool
	SessionMinutes, ExpiresInMinutes                                    int
	MaxSessions                                                         *int
}

// oneLine trims a text field and refuses control characters; n is the most characters it may have.
func oneLine(label, s string, n int, required bool) (string, error) {
	s = strings.TrimSpace(s)
	if required && s == "" {
		return "", httpx.BadRequest(label + " is required.")
	}
	if utf8.RuneCountInString(s) > n {
		return "", httpx.BadRequest(fmt.Sprintf("%s may have at most %d characters.", label, n))
	}
	return linkDeviceNameClean(s), nil
}

// linkDeviceNameClean drops control and direction-changing characters (as for the names in launch links).
func linkDeviceNameClean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x2028 || r == 0x2029 {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// checkGuestLink validates a link request against the device's policy and the instance's longest link. deviceName is
// the default for what the guest page calls the computer.
func checkGuestLink(in guestLinkInput, rp remotePolicy, maxLinkDays int, deviceName string) (guestLinkSpec, error) {
	var sp guestLinkSpec
	var err error
	if sp.GuestName, err = oneLine("The guest's name", in.GuestName, 100, true); err != nil {
		return sp, err
	}
	if sp.GuestOrg, err = oneLine("The guest's organization", in.GuestOrg, 100, false); err != nil {
		return sp, err
	}
	if sp.Reason, err = oneLine("The reason", in.Reason, 500, true); err != nil {
		return sp, err
	}
	sp.Message = strings.TrimSpace(strings.ToValidUTF8(in.Message, ""))
	if utf8.RuneCountInString(sp.Message) > 1000 {
		return sp, httpx.BadRequest("The message to the guest may have at most 1000 characters.")
	}
	if sp.DeviceLabel, err = oneLine("The computer's name for the guest", in.DeviceLabel, 100, false); err != nil {
		return sp, err
	}
	if sp.DeviceLabel == "" {
		sp.DeviceLabel = linkDeviceName(deviceName)
	}
	if e := strings.TrimSpace(in.GuestEmail); e != "" {
		addr, perr := mail.ParseAddress(e)
		if perr != nil || addr.Address != e || len(e) > 254 {
			return sp, httpx.BadRequest("The guest's email address is not valid.")
		}
		sp.GuestEmail = e
	}
	if in.SendEmail && sp.GuestEmail == "" {
		return sp, httpx.BadRequest("Enter the guest's email address to send them the link.")
	}
	switch in.Access {
	case "", "prompt":
		sp.Access = "prompt"
	case "unattended":
		if rp.Access == "prompt" {
			return sp, &httpx.Error{Status: http.StatusConflict, Code: "mode_not_allowed",
				Message: "This device's policy requires the person at the computer to accept every connection, so a guest link cannot connect without asking."}
		}
		sp.Access = "unattended"
	default:
		return sp, httpx.BadRequest("access must be prompt or unattended.")
	}
	sp.Control = in.Control == nil || *in.Control
	refuse := func(what string) error {
		return &httpx.Error{Status: http.StatusConflict, Code: "not_allowed_by_policy", Message: "This device's policy does not allow " + what + "."}
	}
	if in.Clipboard && !rp.Clipboard {
		return sp, refuse("the clipboard")
	}
	if in.FileTransfer && !rp.FileTransfer {
		return sp, refuse("file transfer")
	}
	if in.Audio && !rp.Audio {
		return sp, refuse("audio")
	}
	sp.Clipboard, sp.FileTransfer, sp.Audio = in.Clipboard, in.FileTransfer, in.Audio
	sp.SessionMinutes = in.SessionMinutes
	if sp.SessionMinutes == 0 {
		sp.SessionMinutes = guestDefaultSessionMinutes
	}
	if sp.SessionMinutes < guestMinSessionMinutes || sp.SessionMinutes > guestMaxSessionMinutes {
		return sp, httpx.BadRequest(fmt.Sprintf("A guest session may last between %d minutes and %d hours.", guestMinSessionMinutes, guestMaxSessionMinutes/60))
	}
	sp.ExpiresInMinutes = in.ExpiresInMinutes
	if sp.ExpiresInMinutes == 0 {
		sp.ExpiresInMinutes = guestDefaultLinkMinutes
	}
	if sp.ExpiresInMinutes < guestMinLinkMinutes || sp.ExpiresInMinutes > maxLinkDays*24*60 {
		return sp, httpx.BadRequest(fmt.Sprintf("A guest link may last between %d minutes and %d days on this server.", guestMinLinkMinutes, maxLinkDays))
	}
	single := sp.Access == "unattended"
	if in.SingleUse != nil {
		single = *in.SingleUse
	}
	if single {
		one := 1
		sp.MaxSessions = &one
	}
	return sp, nil
}

// guestLinkSelect is a link as the technician API returns it. state is active, withdrawn, expired, or used; the
// handlers turn an active link into "paused" when guest access is off for the instance or the device's policy.
// live_session is the link's session that is still going (or may still reconnect), if any.
const guestLinkSelect = `select l.id::text as id, l.device_id, coalesce(d.display_name, d.hostname) as device_name, d.client_id,
		(select c.name from clients c where c.id = d.client_id) as client_name,
		l.created_by, coalesce((select u.name from users u where u.id = l.created_by), l.created_by_name) as created_by_name,
		l.created_via, l.guest_name, l.guest_org, l.guest_email, l.reason, l.message, l.device_label, l.access, l.control,
		l.clipboard, l.file_transfer, l.audio, l.session_minutes, l.max_sessions, l.sessions_used, l.expires_at,
		l.withdrawn_at, l.withdrawn_by_name, l.withdrawn_reason, l.opened_count, l.first_opened_at, l.last_opened_at,
		l.last_opened_ip, l.created_at,
		case when l.withdrawn_at is not null then 'withdrawn' when l.expires_at <= now() then 'expired'
			when l.max_sessions is not null and l.sessions_used >= l.max_sessions then 'used' else 'active' end as state,
		(select row_to_json(x) from (select s.id::text as id, s.status, s.mode, s.connected_at, s.ends_at, s.peer_ip,
				coalesce(s.status = 'ended' and s.reconnect_until > now() and s.password_enc is not null, false) as reconnecting
			from remote_sessions s where s.guest_link_id = l.id and ` + guestLiveCond + `
			order by s.created_at desc limit 1) x) as live_session
	from remote_guest_links l join devices d on d.id = l.device_id`

// guestLiveCond matches remote_sessions s that are still going, or may still take their viewer back.
const guestLiveCond = `(s.status in ('arming', 'armed', 'launched', 'connected')
	or (s.status = 'ended' and s.reconnect_until > now() and s.password_enc is not null))`

// decorateGuestLinks turns active links into "paused" where guest links cannot start sessions for a reason outside
// the link: guest access is off for the server, or the device's policy does not allow it.
func (m *module) decorateGuestLinks(ctx context.Context, rows ...map[string]any) {
	ri, _ := m.remoteInstance(ctx)
	policies := map[int64]bool{}
	for _, row := range rows {
		if row["state"] != "active" {
			continue
		}
		deviceID, _ := row["device_id"].(int64)
		allowed, seen := policies[deviceID]
		if !seen {
			if ep, err := m.resolvePolicy(ctx, deviceID); err == nil {
				rp := ep.Cfg.remote()
				allowed = rp.Enabled && rp.GuestLinks
			}
			policies[deviceID] = allowed
		}
		if ri == nil || m.guestNotReady(ri) != "" || !allowed {
			row["state"] = "paused"
		}
	}
}

func (m *module) guestLinkRow(ctx context.Context, id string) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, guestLinkSelect+` where l.id = $1::text::uuid`, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("guest link")
	}
	if err != nil {
		return nil, err
	}
	m.decorateGuestLinks(ctx, row)
	return row, nil
}

// guestLinkID reads the {id} URL parameter of a guest link route and checks the technician's access to its client
// (the access middleware does too; this keeps each handler safe on its own).
func (m *module) guestLinkID(r *http.Request) (string, error) {
	id := chi.URLParam(r, "id")
	if !uuidRe.MatchString(id) {
		return "", httpx.NotFound("guest link")
	}
	id = strings.ToLower(id)
	var clientID *int64
	err := m.a.DB.QueryRow(r.Context(), `select d.client_id from remote_guest_links l join devices d on d.id = l.device_id
		where l.id = $1::text::uuid`, id).Scan(&clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", httpx.NotFound("guest link")
	}
	if err != nil {
		return "", err
	}
	if err := access.Allowed(r, clientID, false); err != nil {
		return "", err
	}
	return id, nil
}

// POST /rmm/devices/{id}/guest-links: make a link. The response carries the link's address (url) once; it cannot be
// read back later.
func (m *module) createGuestLink(w http.ResponseWriter, r *http.Request) error {
	deviceID, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in guestLinkInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	if reason := m.guestNotReady(ri); reason != "" {
		return remoteConflict("guest_not_ready", reason)
	}
	var clientID *int64
	var name, approval string
	err = m.a.DB.QueryRow(ctx, `select client_id, coalesce(display_name, hostname), approval from devices where id = $1`, deviceID).
		Scan(&clientID, &name, &approval)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("device")
	}
	if err != nil {
		return err
	}
	if approval != "approved" {
		return remoteConflict("device_not_approved", "The device has not been approved.")
	}
	ep, err := m.resolvePolicy(ctx, deviceID)
	if err != nil {
		return err
	}
	rp := ep.Cfg.remote()
	if !rp.Enabled {
		return remoteConflict("remote_not_ready", "Remote access is turned off in this device's policy.")
	}
	if !rp.GuestLinks {
		return remoteConflict("guest_not_allowed", "This device's policy does not allow guest links.")
	}
	sp, err := checkGuestLink(in, rp, ri.Settings.GuestMaxLinkDays, name)
	if err != nil {
		return err
	}
	token, hash, err := newGuestToken()
	if err != nil {
		return err
	}
	var id string
	err = m.a.DB.QueryRow(ctx, `insert into remote_guest_links(token_hash, device_id, client_id, created_by, created_by_name, created_ip,
			guest_name, guest_org, guest_email, reason, message, device_label, access, control, clipboard, file_transfer, audio,
			session_minutes, max_sessions, expires_at)
		values($1,$2,$3,$4,$5,$6,$7,nullif($8,''),nullif($9,''),$10,nullif($11,''),$12,$13,$14,$15,$16,$17,$18,$19,
			now() + make_interval(mins => $20::int))
		returning id::text`, hash, deviceID, clientID, nullID(u.ID), u.Name, httpx.ClientIP(r), sp.GuestName, sp.GuestOrg,
		sp.GuestEmail, sp.Reason, sp.Message, sp.DeviceLabel, sp.Access, sp.Control, sp.Clipboard, sp.FileTransfer, sp.Audio,
		sp.SessionMinutes, sp.MaxSessions, sp.ExpiresInMinutes).Scan(&id)
	if err != nil {
		return err
	}
	var cid int64
	if clientID != nil {
		cid = *clientID
	}
	who := guestWho(sp.GuestName, sp.GuestOrg)
	what := map[string]string{"prompt": "the person at the computer is asked", "unattended": "connects without asking where the policy allows"}[sp.Access]
	summary := fmt.Sprintf("Guest link for %s made for %s (%s, %s): %s", name, who, what, guestControlText(sp.Control), sp.Reason)
	m.a.AuditMeta(r, "guest_link_create", "remote_guest_link", id, cid, summary, map[string]any{"device_id": deviceID,
		"access": sp.Access, "control": sp.Control, "clipboard": sp.Clipboard, "file_transfer": sp.FileTransfer, "audio": sp.Audio,
		"session_minutes": sp.SessionMinutes, "expires_in_minutes": sp.ExpiresInMinutes, "max_sessions": sp.MaxSessions})
	m.a.LogActivity(ctx, app.Activity{ClientID: cid, DeviceID: deviceID, UserID: u.ID, Kind: "remote.guest_link",
		Message: fmt.Sprintf("%s invited %s to remote control: %s", u.Name, who, sp.Reason), Data: map[string]any{"guest_link_id": id}})

	link := guestLinkURL(m.guestBaseURL(ri.Settings), token)
	row, err := m.guestLinkRow(ctx, id)
	if err != nil {
		return err
	}
	row["url"] = link
	if in.SendEmail {
		if err := m.sendGuestInvite(ctx, row, link, u.Name); err != nil {
			slog.Warn("guest link: send the invitation", "link", id, "err", err)
			row["email_sent"], row["email_error"] = false, "The email could not be sent: "+err.Error()
		} else {
			row["email_sent"] = true
			m.a.Audit(r, "guest_link_email", "remote_guest_link", id, cid, "Guest link for "+name+" emailed to "+sp.GuestEmail)
		}
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// nullID is nil for the System user (ID 0, which has no row in users).
func nullID(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

// guestWho names a guest: "Pat Smith (Acme Payroll)".
func guestWho(name, org string) string {
	if org != "" {
		return name + " (" + org + ")"
	}
	return name
}

func guestControlText(control bool) string {
	if control {
		return "control"
	}
	return "view only"
}

// guestTokenName is the name a guest session's token carries, which the device shows in its Accept prompt and
// connection window: "Guest: Pat Smith, Acme Payroll".
func guestTokenName(name, org string) string {
	n := "Guest: " + name
	if org != "" {
		n += ", " + org
	}
	return remoteTokenName(n)
}

// sendGuestInvite emails a new link to the guest.
func (m *module) sendGuestInvite(ctx context.Context, row map[string]any, link, invitedBy string) error {
	str := func(k string) string { s, _ := row[k].(string); return s }
	expires, _ := row["expires_at"].(time.Time)
	host := ""
	if u, err := url.Parse(link); err == nil {
		host = u.Hostname()
	}
	subject, body, err := kmail.RenderEmail(ctx, m.a, "remote_guest_invite", map[string]string{
		"guest_name": str("guest_name"), "invited_by": invitedBy, "computer": str("device_label"), "message": str("message"),
		"expires": expires.UTC().Format("January 2, 2006 at 3:04 PM") + " UTC", "link": link, "host": host,
	})
	if err != nil {
		return err
	}
	return kmail.Send(ctx, m.a, []string{str("guest_email")}, subject, body)
}

// GET /rmm/remote/guest-links?device_id=&client_id=&state=&q=&limit=&offset= (newest first). state is one of active,
// paused, withdrawn, expired, used, or live (links with a session going).
func (m *module) listGuestLinks(w http.ResponseWriter, r *http.Request) error {
	m.sweepRemoteSessions(context.WithoutCancel(r.Context()))
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	if v, ok := httpx.QInt64(r, "device_id"); ok {
		add("l.device_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("d.client_id = ?", v)
	}
	state := r.URL.Query().Get("state")
	switch state {
	case "", "paused":
	case "active":
		where = append(where, "l.withdrawn_at is null and l.expires_at > now() and (l.max_sessions is null or l.sessions_used < l.max_sessions)")
	case "withdrawn":
		where = append(where, "l.withdrawn_at is not null")
	case "expired":
		where = append(where, "l.withdrawn_at is null and l.expires_at <= now()")
	case "used":
		where = append(where, "l.withdrawn_at is null and l.expires_at > now() and l.max_sessions is not null and l.sessions_used >= l.max_sessions")
	case "live":
		where = append(where, "exists (select 1 from remote_sessions s where s.guest_link_id = l.id and "+guestLiveCond+")")
	default:
		return httpx.BadRequest("state must be active, paused, withdrawn, expired, used, or live.")
	}
	if state == "paused" {
		where = append(where, "l.withdrawn_at is null and l.expires_at > now() and (l.max_sessions is null or l.sessions_used < l.max_sessions)")
	}
	if v := strings.TrimSpace(r.URL.Query().Get("q")); v != "" {
		add(`(l.guest_name ilike '%' || ? || '%' or coalesce(l.guest_org, '') ilike '%' || ? || '%' or l.reason ilike '%' || ? || '%'
			or l.created_by_name ilike '%' || ? || '%' or coalesce(d.display_name, d.hostname) ilike '%' || ? || '%' or l.device_label ilike '%' || ? || '%')`, v)
	}
	where = append(where, access.FilterArgs(r, "d.client_id", &args, false))
	cond := strings.Join(where, " and ")
	limit := httpx.QInt(r, "limit", 50, 1, 500)
	offset := httpx.QInt(r, "offset", 0, 0, 1<<30)
	if state == "active" || state == "paused" {
		// Paused is decided after the query (instance settings and each device's policy), so both are filtered here.
		items, err := m.a.QueryMaps(r.Context(), guestLinkSelect+" where "+cond+" order by l.created_at desc, l.id limit 2000", args...)
		if err != nil {
			return err
		}
		m.decorateGuestLinks(r.Context(), items...)
		kept := items[:0]
		for _, it := range items {
			if it["state"] == state {
				kept = append(kept, it)
			}
		}
		total := int64(len(kept))
		kept = kept[min(offset, len(kept)):]
		kept = kept[:min(limit, len(kept))]
		httpx.OK(w, httpx.List{Items: kept, Total: total})
		return nil
	}
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from remote_guest_links l join devices d on d.id = l.device_id where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), guestLinkSelect+" where "+cond+" order by l.created_at desc, l.id limit "+
		strconv.Itoa(limit)+" offset "+strconv.Itoa(offset), args...)
	if err != nil {
		return err
	}
	m.decorateGuestLinks(r.Context(), items...)
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// GET /rmm/remote/guest-links/{id}
func (m *module) getGuestLink(w http.ResponseWriter, r *http.Request) error {
	id, err := m.guestLinkID(r)
	if err != nil {
		return err
	}
	m.sweepRemoteSessions(context.WithoutCancel(r.Context()))
	row, err := m.guestLinkRow(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// POST /rmm/remote/guest-links/{id}/withdraw {reason?}: the link stops working, and its session ends at once.
func (m *module) withdrawGuestLink(w http.ResponseWriter, r *http.Request) error {
	id, err := m.guestLinkID(r)
	if err != nil {
		return err
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	reason, err := oneLine("The reason", in.Reason, 500, false)
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	var deviceID int64
	var clientID *int64
	var guest, org, deviceName string
	err = m.a.DB.QueryRow(ctx, `update remote_guest_links l set withdrawn_at = now(), withdrawn_by = $2, withdrawn_by_name = $3,
			withdrawn_reason = nullif($4, ''), updated_at = now()
		from devices d where d.id = l.device_id and l.id = $1::text::uuid and l.withdrawn_at is null
		returning l.device_id, d.client_id, l.guest_name, coalesce(l.guest_org, ''), coalesce(d.display_name, d.hostname)`,
		id, nullID(u.ID), u.Name, reason).Scan(&deviceID, &clientID, &guest, &org, &deviceName)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// Already withdrawn: nothing to record, but make sure nothing of it is still going.
	case err != nil:
		return err
	default:
		var cid int64
		if clientID != nil {
			cid = *clientID
		}
		summary := "Guest link for " + deviceName + " (" + guestWho(guest, org) + ") withdrawn"
		if reason != "" {
			summary += ": " + reason
		}
		m.a.Audit(r, "guest_link_withdraw", "remote_guest_link", id, cid, summary)
		m.a.LogActivity(ctx, app.Activity{ClientID: cid, DeviceID: deviceID, UserID: u.ID, Kind: "remote.guest_link",
			Message: u.Name + " withdrew the guest link of " + guestWho(guest, org), Data: map[string]any{"guest_link_id": id}})
	}
	m.endGuestSessions(context.WithoutCancel(ctx), guestEndFilter{linkID: id}, "The guest link was withdrawn.")
	row, err := m.guestLinkRow(ctx, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// POST /rmm/remote/guest-links/{id}/extend {expires_in_minutes}: the link lasts that long from now (within the
// server's longest link). An expired link works again; a withdrawn one does not.
func (m *module) extendGuestLink(w http.ResponseWriter, r *http.Request) error {
	id, err := m.guestLinkID(r)
	if err != nil {
		return err
	}
	var in struct {
		ExpiresInMinutes int `json:"expires_in_minutes"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	maxDays := ri.Settings.GuestMaxLinkDays
	if in.ExpiresInMinutes < guestMinLinkMinutes || in.ExpiresInMinutes > maxDays*24*60 {
		return httpx.BadRequest(fmt.Sprintf("A guest link may last between %d minutes and %d days on this server.", guestMinLinkMinutes, maxDays))
	}
	var clientID *int64
	var deviceName, guest, org string
	var expires time.Time
	err = m.a.DB.QueryRow(ctx, `update remote_guest_links l set expires_at = now() + make_interval(mins => $2::int), updated_at = now()
		from devices d where d.id = l.device_id and l.id = $1::text::uuid and l.withdrawn_at is null
		returning d.client_id, coalesce(d.display_name, d.hostname), l.guest_name, coalesce(l.guest_org, ''), l.expires_at`,
		id, in.ExpiresInMinutes).Scan(&clientID, &deviceName, &guest, &org, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return remoteConflict("withdrawn", "This guest link was withdrawn. Make a new one.")
	}
	if err != nil {
		return err
	}
	var cid int64
	if clientID != nil {
		cid = *clientID
	}
	m.a.Audit(r, "guest_link_extend", "remote_guest_link", id, cid, fmt.Sprintf("Guest link for %s (%s) now expires %s UTC",
		deviceName, guestWho(guest, org), expires.UTC().Format("2006-01-02 15:04")))
	row, err := m.guestLinkRow(ctx, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- guest sessions

// guestLink is a link as the guest API works with it.
type guestLink struct {
	ID, GuestName, GuestOrg, GuestEmail, CreatedByName, Reason, Message, DeviceLabel, Access string
	DeviceID                                                                                int64
	ClientID, CreatedBy, MaxSessions                                                        *int64
	Control, Clipboard, FileTransfer, Audio                                                 bool
	SessionMinutes, SessionsUsed                                                            int
	ExpiresAt                                                                               time.Time
	WithdrawnAt                                                                             *time.Time
	CreatedVia                                                                              string
}

func (l *guestLink) client() int64 {
	if l.ClientID == nil {
		return 0
	}
	return *l.ClientID
}

// state is active, withdrawn, expired, or used.
func (l *guestLink) state(now time.Time) string {
	switch {
	case l.WithdrawnAt != nil:
		return "withdrawn"
	case !now.Before(l.ExpiresAt):
		return "expired"
	case l.MaxSessions != nil && int64(l.SessionsUsed) >= *l.MaxSessions:
		return "used"
	}
	return "active"
}

// guestLinkByToken returns the link a secret belongs to, or nil.
func (m *module) guestLinkByToken(ctx context.Context, token string) (*guestLink, error) {
	if !wellFormedGuestToken(token) {
		return nil, nil
	}
	l := &guestLink{}
	err := m.a.DB.QueryRow(ctx, `select l.id::text, l.device_id, d.client_id, l.guest_name, coalesce(l.guest_org, ''),
			coalesce(l.guest_email, ''), coalesce((select u.name from users u where u.id = l.created_by), l.created_by_name),
			l.created_by, l.created_via, l.reason, coalesce(l.message, ''), l.device_label, l.access, l.control, l.clipboard,
			l.file_transfer, l.audio, l.session_minutes, l.max_sessions, l.sessions_used, l.expires_at, l.withdrawn_at
		from remote_guest_links l join devices d on d.id = l.device_id where l.token_hash = $1`, guestTokenHash(token)).
		Scan(&l.ID, &l.DeviceID, &l.ClientID, &l.GuestName, &l.GuestOrg, &l.GuestEmail, &l.CreatedByName, &l.CreatedBy,
			&l.CreatedVia, &l.Reason, &l.Message, &l.DeviceLabel, &l.Access, &l.Control, &l.Clipboard, &l.FileTransfer, &l.Audio,
			&l.SessionMinutes, &l.MaxSessions, &l.SessionsUsed, &l.ExpiresAt, &l.WithdrawnAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return l, nil
}

// guestMode is the mode a guest session is armed in. The link never allows more than the device's policy allows a
// technician:
//
//	policy access         link asks                link connects without asking
//	unattended            prompt (refused alone)   unattended
//	prompt                prompt (refused alone)   prompt (refused alone)
//	prompt_if_signed_in   prompt (refused alone)   prompt while someone is signed in, unattended otherwise
//
// "Refused alone": with nobody signed in there is nobody to accept, and refusal says so.
func guestMode(policyAccess, linkAccess string, signedIn bool) (mode, refusal string) {
	mode = "prompt"
	if linkAccess == "unattended" {
		switch policyAccess {
		case "unattended":
			mode = "unattended"
		case "prompt":
		default: // prompt_if_signed_in
			if !signedIn {
				mode = "unattended"
			}
		}
	}
	if mode == "prompt" && !signedIn {
		return "", "Nobody is signed in at the computer to accept the connection. Try again when someone is there."
	}
	return mode, ""
}

// guestAsks describes, for the guest page, whether the person at the computer is asked: always, never, or only while
// someone is signed in.
func guestAsks(policyAccess, linkAccess string) string {
	if linkAccess != "unattended" || policyAccess == "prompt" {
		return "always"
	}
	if policyAccess == "unattended" {
		return "never"
	}
	return "when_signed_in"
}

// guestPerm is what a guest session may use: what the link allows, within what the device's policy allows now.
func guestPerm(l *guestLink, rp remotePolicy) *remoteTokenPerm {
	return &remoteTokenPerm{Keyboard: l.Control, Clipboard: l.Clipboard && rp.Clipboard, FileTransfer: l.FileTransfer && rp.FileTransfer,
		Audio: l.Audio && rp.Audio}
}

// guestError is an answer to the guest page: a status, a code the page acts on, and a sentence it shows.
func guestError(status int, code, msg string) *httpx.Error {
	return &httpx.Error{Status: status, Code: code, Message: msg}
}

// guestStateError is the answer to a session request on a link that does not work.
func guestStateError(state string) *httpx.Error {
	switch state {
	case "withdrawn":
		return guestError(http.StatusGone, "withdrawn", "This link was withdrawn.")
	case "expired":
		return guestError(http.StatusGone, "expired", "This link has expired.")
	case "used":
		return guestError(http.StatusGone, "used", "This link has been used.")
	}
	return guestError(http.StatusConflict, "paused", "Remote access through this link is paused.")
}

// startGuestSession asks the link's device to arm for one guest session and returns the session's ID.
func (m *module) startGuestSession(r *http.Request, l *guestLink) (string, error) {
	ctx := r.Context()
	if st := l.state(time.Now()); st != "active" {
		return "", guestStateError(st)
	}
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return "", err
	}
	if m.guestNotReady(ri) != "" {
		return "", guestStateError("paused")
	}
	var (
		approval, deviceName string
		isolated             bool
		rawReport, rawUsers  []byte
	)
	err = m.a.DB.QueryRow(ctx, `select approval, coalesce(display_name, hostname), coalesce(isolation_desired, false) or coalesce(isolation_actual, false),
			remote, coalesce(metrics -> 'logged_in_users', '[]'::jsonb) from devices where id = $1`, l.DeviceID).
		Scan(&approval, &deviceName, &isolated, &rawReport, &rawUsers)
	if err != nil {
		return "", err
	}
	ep, err := m.resolvePolicy(ctx, l.DeviceID)
	if err != nil {
		return "", err
	}
	rp := ep.Cfg.remote()
	var report *remoteReport
	_ = json.Unmarshal(rawReport, &report)
	switch {
	case approval != "approved" || !rp.Enabled || !rp.GuestLinks:
		return "", guestStateError("paused")
	case isolated:
		return "", guestError(http.StatusConflict, "isolated", "The computer is isolated from the network right now, so guests cannot connect. Contact the company that invited you.")
	case !m.hub.online(l.DeviceID):
		return "", guestError(http.StatusConflict, "device_offline", "The computer is offline. Try again when it is on and connected.")
	case !report.running():
		return "", guestError(http.StatusConflict, "not_ready", "Remote access is not available on the computer right now. Try again in a few minutes.")
	}
	var users []string
	_ = json.Unmarshal(rawUsers, &users)
	signedIn := false
	for _, user := range users {
		signedIn = signedIn || strings.TrimSpace(user) != ""
	}
	mode, refusal := guestMode(rp.Access, l.Access, signedIn)
	if refusal != "" {
		return "", guestError(http.StatusConflict, "nobody_signed_in", refusal)
	}
	var recent int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from remote_sessions where guest_link_id = $1::text::uuid and created_at > now() - interval '1 hour'`,
		l.ID).Scan(&recent); err != nil {
		return "", err
	}
	if recent >= guestStartsPerHour {
		return "", guestError(http.StatusTooManyRequests, "too_many_starts", "This link has started too many sessions in the last hour. Try again later.")
	}
	perm := guestPerm(l, rp)
	permJSON, _ := json.Marshal(perm)
	password, err := newRemotePassword()
	if err != nil {
		return "", err
	}
	sealed, err := m.a.Vault.Seal(password)
	if err != nil {
		return "", err
	}
	endsAt := time.Now().Add(time.Duration(l.SessionMinutes) * time.Minute)
	if l.ExpiresAt.Before(endsAt) {
		endsAt = l.ExpiresAt
	}
	ttl := ri.Settings.SessionTTLSeconds
	userName := guestTokenName(l.GuestName, l.GuestOrg)
	var sid string
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// Requests for one device take turns (as in createRemoteSession). A guest never replaces another session: arming
		// would end a technician's pending request, or stop a connected one from reconnecting.
		if _, err := tx.Exec(ctx, `select 1 from devices where id = $1 for update`, l.DeviceID); err != nil {
			return err
		}
		var busy bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from remote_sessions s where s.device_id = $1 and `+guestLiveCond+`)`,
			l.DeviceID).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return guestError(http.StatusConflict, "busy", "Someone is already working on this computer. Try again in a few minutes.")
		}
		return tx.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, reason, password_enc, ttl_seconds,
				guest_link_id, ends_at, perm)
			values($1,$2,null,$3,$4,$5,$6,$7,$8::text::uuid,$9,$10::text::jsonb) returning id::text`,
			l.DeviceID, l.ClientID, userName, mode, l.Reason, sealed, ttl, l.ID, endsAt, string(permJSON)).Scan(&sid)
	})
	if err != nil {
		return "", err
	}
	frame := map[string]any{"type": "remote", "action": "arm", "session_id": sid, "mode": mode, "ttl_seconds": ttl, "password": password}
	if !m.hub.sendTo(l.DeviceID, frame) {
		m.failRemoteSession(ctx, sid, l.DeviceID, "The device went offline before it could be asked.", "arming")
		return "", guestError(http.StatusConflict, "device_offline", "The computer is offline. Try again when it is on and connected.")
	}
	time.AfterFunc(remoteArmTimeout+time.Second, func() {
		bg, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		m.sweepRemoteSessions(bg)
	})
	what := map[string]string{"unattended": "unattended", "prompt": "the signed-in user is asked to accept"}[mode]
	who := guestWho(l.GuestName, l.GuestOrg)
	m.auditGuest(r, l, "remote_request", "remote_session", sid, fmt.Sprintf("Remote control of %s requested by guest %s (%s), link by %s",
		deviceName, who, what, l.CreatedByName))
	m.a.LogActivity(ctx, app.Activity{ClientID: l.client(), DeviceID: l.DeviceID, Kind: "remote.requested",
		Message: fmt.Sprintf("Remote control requested by guest %s (%s), invited by %s", who, what, l.CreatedByName),
		Data:    map[string]any{"session_id": sid, "mode": mode, "guest_link_id": l.ID}})
	return sid, nil
}

// auditGuest records something a guest did, under the guest's name, with the link and the guest's address.
func (m *module) auditGuest(r *http.Request, l *guestLink, action, entityType string, entityID any, summary string) {
	m.a.AuditGuest(r, guestTokenName(l.GuestName, l.GuestOrg), l.client(), action, entityType, entityID, summary,
		map[string]any{"guest_link_id": l.ID, "guest_name": l.GuestName, "guest_org": l.GuestOrg})
}

// launchGuestSession hands out the launch link of an armed guest session, once.
func (m *module) launchGuestSession(r *http.Request, l *guestLink, sid string) (string, error) {
	ctx := r.Context()
	key, err := m.remoteTokenKey(ctx)
	if err != nil {
		return "", err
	}
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return "", err
	}
	var link, deviceName string
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var (
			status   string
			moduleID *string
			sealed   []byte
			endsAt   *time.Time
			permRaw  []byte
		)
		err := tx.QueryRow(ctx, `select s.status, s.module_id, s.password_enc, s.ends_at, s.perm, coalesce(d.display_name, d.hostname)
			from remote_sessions s join devices d on d.id = s.device_id
			where s.id = $1::text::uuid and s.guest_link_id = $2::text::uuid for update of s`, sid, l.ID).
			Scan(&status, &moduleID, &sealed, &endsAt, &permRaw, &deviceName)
		if errors.Is(err, pgx.ErrNoRows) {
			return guestError(http.StatusNotFound, "not_found", "This session was not found.")
		}
		if err != nil {
			return err
		}
		switch status {
		case "armed":
		case "arming":
			return guestError(http.StatusConflict, "not_armed", "The computer is not ready yet.")
		case "launched", "connected":
			return guestError(http.StatusConflict, "already_launched", "This session has already been opened. Start a new one if the viewer did not open.")
		default:
			return guestError(http.StatusConflict, "session_over", "This session is over. Start a new one.")
		}
		if len(sealed) == 0 || moduleID == nil || digitsOnly(*moduleID) == "" || endsAt == nil {
			return guestError(http.StatusConflict, "session_over", "This session is over. Start a new one.")
		}
		password, err := m.a.Vault.Open(sealed)
		if err != nil {
			return err
		}
		var perm remoteTokenPerm
		if json.Unmarshal(permRaw, &perm) != nil {
			perm = *remoteSessionPerm(nil)
			perm.Keyboard = false
		}
		// The token ends with the session: neither the rendezvous server nor the device takes a connection for it later.
		token := signRemoteToken(key, sid, *moduleID, *endsAt, &perm, guestTokenName(l.GuestName, l.GuestOrg))
		link = launchURL(*moduleID, ri.Rendezvous, ri.Key, password, token, l.DeviceLabel)
		_, err = tx.Exec(ctx, `update remote_sessions set status = 'launched', launched_at = now() where id = $1::text::uuid`, sid)
		return err
	})
	if err != nil {
		return "", err
	}
	m.auditGuest(r, l, "remote_launch", "remote_session", sid, "Remote control of "+deviceName+" opened in the guest's viewer")
	m.a.LogActivity(ctx, app.Activity{ClientID: l.client(), DeviceID: l.DeviceID, Kind: "remote.launched",
		Message: "Remote control opened in the viewer by guest " + guestWho(l.GuestName, l.GuestOrg), Data: map[string]any{"session_id": sid, "guest_link_id": l.ID}})
	return link, nil
}

// guestEndFilter picks the guest sessions endGuestSessions ends: those of one link, of one device, with given IDs, or
// (all empty) every live guest session.
type guestEndFilter struct {
	linkID   string
	deviceID int64
	ids      []string
}

// endGuestSessions ends live guest sessions (and closes the reconnect window of those that may still reconnect): the
// device is disarmed, and for a minute its heartbeat is answered with the sessions' connections to close. reason is a
// sentence shown to technicians and to the guest.
func (m *module) endGuestSessions(ctx context.Context, f guestEndFilter, reason string) {
	ids := f.ids
	if ids == nil {
		ids = []string{}
	}
	rows, err := m.a.DB.Query(ctx, `update remote_sessions s set status = 'ended',
			ended_at = case when s.status = 'ended' then s.ended_at else now() end, error = $1, password_enc = null,
			reconnect_until = case when s.reconnect_until > now() then now() else s.reconnect_until end,
			disconnect_until = now() + make_interval(secs => $2::int)
		where s.guest_link_id is not null and ($3 = '' or s.guest_link_id::text = $3) and ($4::bigint = 0 or s.device_id = $4)
			and (cardinality($5::text[]) = 0 or s.id::text = any($5)) and `+guestLiveCond+`
		returning s.id::text, s.device_id, coalesce(s.client_id, 0)`, reason, remoteDisconnectSeconds, f.linkID, f.deviceID, ids)
	if err != nil {
		slog.Warn("end guest sessions", "err", err)
		return
	}
	type ended struct {
		id               string
		deviceID, client int64
	}
	var done []ended
	for rows.Next() {
		var e ended
		if rows.Scan(&e.id, &e.deviceID, &e.client) == nil {
			done = append(done, e)
		}
	}
	rows.Close()
	for _, e := range done {
		m.hub.sendTo(e.deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": e.id})
		m.a.LogActivity(ctx, app.Activity{ClientID: e.client, DeviceID: e.deviceID, Kind: "remote.ended",
			Message: "Guest remote control ended. " + reason, Data: map[string]any{"session_id": e.id}})
	}
}

// sweepGuestSessions ends guest sessions that may not go on: past their time limit, of a link that was withdrawn or
// expired, while guest access is off for the server or the device's policy, or while the device is isolated. It runs
// with sweepRemoteSessions.
func (m *module) sweepGuestSessions(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select s.id::text, s.device_id, coalesce(s.ends_at <= now(), false), l.withdrawn_at is not null,
			l.expires_at <= now(), coalesce(d.isolation_desired, false) or coalesce(d.isolation_actual, false)
		from remote_sessions s join remote_guest_links l on l.id = s.guest_link_id join devices d on d.id = s.device_id
		where `+guestLiveCond)
	if err != nil {
		return
	}
	type live struct {
		id                                    string
		deviceID                              int64
		timeUp, withdrawn, expired, isolated bool
	}
	var all []live
	for rows.Next() {
		var s live
		if rows.Scan(&s.id, &s.deviceID, &s.timeUp, &s.withdrawn, &s.expired, &s.isolated) == nil {
			all = append(all, s)
		}
	}
	rows.Close()
	if len(all) == 0 {
		return
	}
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return
	}
	instanceOff := m.guestNotReady(ri) != ""
	allowed := map[int64]bool{}
	byReason := map[string][]string{}
	for _, s := range all {
		ok, seen := allowed[s.deviceID]
		if !seen {
			if ep, err := m.resolvePolicy(ctx, s.deviceID); err == nil {
				rp := ep.Cfg.remote()
				ok = rp.Enabled && rp.GuestLinks
			} else {
				ok = true // a policy that cannot be read right now ends nothing
			}
			allowed[s.deviceID] = ok
		}
		reason := ""
		switch {
		case s.timeUp:
			reason = guestTimeLimitText
		case s.withdrawn:
			reason = "The guest link was withdrawn."
		case s.expired:
			reason = "The guest link expired."
		case instanceOff:
			reason = "Guest access was turned off for this server."
		case !ok:
			reason = "The device's policy no longer allows guest access."
		case s.isolated:
			reason = "The device was isolated, which ends guest sessions."
		}
		if reason != "" {
			byReason[reason] = append(byReason[reason], s.id)
		}
	}
	for reason, ids := range byReason {
		m.endGuestSessions(ctx, guestEndFilter{ids: ids}, reason)
	}
}

// guestConnected counts a guest session's first connection against its link and tells the link's maker, and the alert
// channels when the settings say so.
func (m *module) guestConnected(ctx context.Context, linkID, sid, peerIP string) {
	var deviceID int64
	var clientID *int64
	var guest, org, maker, deviceName string
	var makerID *int64
	err := m.a.DB.QueryRow(ctx, `update remote_guest_links l set sessions_used = sessions_used + 1, updated_at = now()
		from devices d where d.id = l.device_id and l.id = $1::text::uuid
		returning l.device_id, d.client_id, l.guest_name, coalesce(l.guest_org, ''), l.created_by_name, l.created_by, coalesce(d.display_name, d.hostname)`,
		linkID).Scan(&deviceID, &clientID, &guest, &org, &maker, &makerID, &deviceName)
	if err != nil {
		slog.Warn("guest link: count a session", "link", linkID, "err", err)
		return
	}
	who := guestWho(guest, org)
	msg := fmt.Sprintf("Guest %s connected to %s through ITKJ Remote, with the link %s made.", who, deviceName, maker)
	if peerIP != "" {
		msg = fmt.Sprintf("Guest %s connected to %s through ITKJ Remote from %s, with the link %s made.", who, deviceName, peerIP, maker)
	}
	go func() {
		bg, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if makerID != nil {
			var email string
			if m.a.DB.QueryRow(bg, `select coalesce(email, '') from users where id = $1`, *makerID).Scan(&email) == nil && email != "" {
				body := msg + "\n\nEnd the session or withdraw the link in IT-Kajigger: " + m.a.PublicURL() + "/guest-links\n"
				if err := kmail.Send(bg, m.a, []string{email}, "Guest connected to "+deviceName, body); err != nil {
					slog.Warn("guest link: tell the maker", "link", linkID, "err", err)
				}
			}
		}
		if ri, err := m.remoteInstance(bg); err == nil && ri.Settings.guestNotifyChannels() {
			var cid int64
			if clientID != nil {
				cid = *clientID
			}
			m.notify(notification{Severity: "minor", Title: "Guest connected", Message: msg, Device: deviceName, ClientID: cid,
				DeviceID: deviceID, Link: m.a.PublicURL() + "/guest-links"})
		}
	}()
}

// ---------------------------------------------------------------- one viewer per guest session

// guestSecondViewer is true when a connection report for a guest session comes from another address while the session
// already has a connection: someone else is using the guest's launch link. That connection is closed (kickGuestConn).
func guestSecondViewer(isGuest bool, conns int, peerIP, ip string) bool {
	return isGuest && conns > 0 && peerIP != "" && ip != "" && ip != peerIP
}

// kickGuestConn tells the module to close one connection of a guest session, and records it (kickExtraConn).
func (m *module) kickGuestConn(ctx context.Context, s *reportedSession, rep remoteConnReport) error {
	return m.kickExtraConn(ctx, s, rep, "A second viewer tried to join a guest session from another address ("+rep.IP+"); the device is being told to close it")
}

// kickExtraConn tells the module to close one connection of a session that goes on, and records it with what. The
// heartbeat answers name the connection at once for the next minute (kick_conns), and after that for as long as the
// module still lists it (remoteHeartbeat). Numbers the module no longer lists leave kick_conns, so its bound counts
// only connections that are still open; one more than that is closed all the same, a minute later, as a connection
// of no session.
func (m *module) kickExtraConn(ctx context.Context, s *reportedSession, rep remoteConnReport, what string) error {
	tag, err := m.a.DB.Exec(ctx, `update remote_sessions set kick_until = now() + make_interval(secs => $3::int),
			kick_conns = case when $2 = '' or $2 = any(kick_conns) or cardinality(kick_conns) >= $4 then kick_conns else array_append(kick_conns, $2) end
		where id = $1::text::uuid`, s.id, rep.ConnID, guestKickSeconds, remoteMaxConns)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: s.client(), DeviceID: s.deviceID, Kind: "remote.failed", Severity: "warning",
		Message: what, Data: map[string]any{"session_id": s.id, "peer_ip": rep.IP}})
	return nil
}
