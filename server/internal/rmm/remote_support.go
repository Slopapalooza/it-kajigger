package rmm

// Remote support with a code (docs/plans/remote-support-code.md, docs/remote-access.md "Remote support",
// docs/api/rmm.md "Remote support"). A technician makes a code; the person who needs help runs ITKJ Remote Support on
// a computer IT-Kajigger does not manage and enters their name and the code; their request waits until a technician
// connects. A support session is an ordinary remote session (remote_sessions.go) without a device: it belongs to its
// request, the app holds the one-session password, and the module's reports (remote_public.go) arrive at the request's
// own report address.
//
// The code's digits are shown once, when the code is made, and only an HMAC of them is stored. Neither the digits, the
// app's secret, the session password, nor a launch link is ever logged, audited, or stored in the clear.
//
//	remote_support.go         settings, codes and requests (the technician API), connecting, ending, the sweep
//	remote_support_public.go  /support/v1: the support page and the app's calls, without signing in, and their limits

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	kmail "kajigger/internal/mail"
)

const (
	// A code valid for supportShortCodeMinutes or less (read out on the phone) has six digits; a longer one (sent
	// ahead, waiting in an inbox) has nine. A day-long six-digit code is far easier to guess (plan, section 4.3).
	supportShortCodeMinutes = 60
	supportMinCodeMinutes   = 15

	supportDefaultCodeMinutes    = 24 * 60 // the maintainer's decision of 2026-12-17
	supportDefaultMaxCodeDays    = 3
	supportMaxCodeDaysLimit      = 7
	supportDefaultWaitMinutes    = 30
	supportDefaultSessionMinutes = 240

	// Live codes: few short ones keep the odds of a guess down.
	supportShortPerTech   = 5
	supportShortPerServer = 30
	supportLongPerTech    = 50

	// supportPollSeconds is how often the app asks for its state; supportAppLostSeconds without a call ends the request.
	supportPollSeconds    = 5
	supportAppLostSeconds = 60

	// supportCodeLock is the advisory lock that makes code generation take turns (codes stay unique).
	supportCodeLock = 727278

	supportAppName = "ITKJ Remote Support"
)

// ---------------------------------------------------------------- settings

// normalizeSupport puts the remote support settings in range, with their defaults.
func (s *remoteSettings) normalizeSupport() {
	if s.SupportMaxCodeDays < 1 || s.SupportMaxCodeDays > supportMaxCodeDaysLimit {
		s.SupportMaxCodeDays = supportDefaultMaxCodeDays
	}
	if s.SupportCodeMinutes < supportMinCodeMinutes || s.SupportCodeMinutes > s.SupportMaxCodeDays*24*60 {
		s.SupportCodeMinutes = min(supportDefaultCodeMinutes, s.SupportMaxCodeDays*24*60)
	}
	if s.SupportWaitMinutes < 10 || s.SupportWaitMinutes > 120 {
		s.SupportWaitMinutes = supportDefaultWaitMinutes
	}
	if s.SupportSessionMinutes < 60 || s.SupportSessionMinutes > int(remoteMaxConnected/time.Minute) {
		s.SupportSessionMinutes = supportDefaultSessionMinutes
	}
}

func (s remoteSettings) supportClipboard() bool    { return s.SupportClipboard == nil || *s.SupportClipboard }
func (s remoteSettings) supportFileTransfer() bool { return s.SupportFileTransfer == nil || *s.SupportFileTransfer }

// supportSettingsInput is the remote support part of PUT /rmm/remote/settings.
type supportSettingsInput struct {
	SupportEnabled        *bool   `json:"support_enabled"`
	SupportURL            *string `json:"support_url"`
	SupportCodeMinutes    *int    `json:"support_code_minutes"`
	SupportMaxCodeDays    *int    `json:"support_max_code_days"`
	SupportWaitMinutes    *int    `json:"support_wait_minutes"`
	SupportSessionMinutes *int    `json:"support_session_minutes"`
	SupportClipboard      *bool   `json:"support_clipboard"`
	SupportFileTransfer   *bool   `json:"support_file_transfer"`
	SupportAudio          *bool   `json:"support_audio"`
	SupportNotifyChannels *bool   `json:"support_notify_channels"`
}

// applySupportSettings changes the remote support settings that were sent and returns what changed, each starting with
// "support " (putRemoteSettings keeps them out of the module's configuration).
func applySupportSettings(s *remoteSettings, in supportSettingsInput) ([]string, error) {
	var changed []string
	flag := func(dst *bool, v *bool, what string) {
		if v != nil && *v != *dst {
			*dst = *v
			changed = append(changed, "support "+what)
		}
	}
	optional := func(get func() bool, set func(bool), v *bool, what string) {
		if v != nil && *v != get() {
			set(*v)
			changed = append(changed, "support "+what)
		}
	}
	if in.SupportEnabled != nil && *in.SupportEnabled != s.SupportEnabled {
		s.SupportEnabled = *in.SupportEnabled
		changed = append(changed, map[bool]string{true: "support turned on", false: "support turned off"}[s.SupportEnabled])
	}
	if in.SupportURL != nil {
		v := strings.TrimSpace(*in.SupportURL)
		if v != "" {
			norm, err := app.NormalizeServerURL(v)
			if err != nil {
				return nil, httpx.BadRequest("The support page address must be a web address such as https://support.example.com, without a path.")
			}
			if !strings.HasPrefix(norm, "https://") && !allowHTTPGuest() {
				return nil, httpx.BadRequest("The support page address must be an https address.")
			}
			v = norm
		}
		if v != s.SupportURL {
			s.SupportURL = v
			changed = append(changed, "support page address")
		}
	}
	number := func(dst *int, v *int, lo, hi int, msg, what string) error {
		if v == nil {
			return nil
		}
		if *v < lo || *v > hi {
			return httpx.BadRequest(msg)
		}
		if *v != *dst {
			*dst = *v
			changed = append(changed, "support "+what)
		}
		return nil
	}
	if err := number(&s.SupportMaxCodeDays, in.SupportMaxCodeDays, 1, supportMaxCodeDaysLimit,
		fmt.Sprintf("The longest a support code may last must be between 1 and %d days.", supportMaxCodeDaysLimit), "code maximum"); err != nil {
		return nil, err
	}
	if err := number(&s.SupportCodeMinutes, in.SupportCodeMinutes, supportMinCodeMinutes, s.SupportMaxCodeDays*24*60,
		"How long a support code is valid must be between 15 minutes and the longest a code may last.", "code lifetime"); err != nil {
		return nil, err
	}
	if s.SupportCodeMinutes > s.SupportMaxCodeDays*24*60 {
		s.SupportCodeMinutes = s.SupportMaxCodeDays * 24 * 60
	}
	if err := number(&s.SupportWaitMinutes, in.SupportWaitMinutes, 10, 120,
		"How long a request waits for a technician must be between 10 and 120 minutes.", "waiting time"); err != nil {
		return nil, err
	}
	if err := number(&s.SupportSessionMinutes, in.SupportSessionMinutes, 60, int(remoteMaxConnected/time.Minute),
		"The longest support session must be between 1 and 12 hours.", "session limit"); err != nil {
		return nil, err
	}
	optional(s.supportClipboard, func(v bool) { s.SupportClipboard = &v }, in.SupportClipboard, "clipboard")
	optional(s.supportFileTransfer, func(v bool) { s.SupportFileTransfer = &v }, in.SupportFileTransfer, "file transfer")
	flag(&s.SupportAudio, in.SupportAudio, "audio")
	flag(&s.SupportNotifyChannels, in.SupportNotifyChannels, "notifications")
	return changed, nil
}

// supportBaseURL is the address sealed into ITKJ Remote Support and announced to people: the support page address,
// else the guest page address, else the server address.
func (m *module) supportBaseURL(s remoteSettings) string {
	switch {
	case s.SupportURL != "":
		return s.SupportURL
	case s.GuestURL != "":
		return s.GuestURL
	}
	return m.a.PublicURL()
}

// supportNotReady says why support codes cannot be made or used right now, or "" when they can.
func (m *module) supportNotReady(ri *remoteInstance) string {
	s := ri.Settings
	switch {
	case !ri.Ready:
		return "Remote access is not ready on this server. " + ri.NotReadyReason
	case !s.SupportEnabled:
		return "Remote support is turned off for this server. An administrator turns it on under Remote access."
	case !s.DeviceTokenCheck:
		return "Remote support needs \"Devices check session tokens\" to be on (Remote access settings)."
	case !strings.HasPrefix(m.supportBaseURL(s), "https://") && !allowHTTPGuest():
		return "Remote support needs an https address. Switch the server to https, or enter an https support page address."
	}
	return ""
}

// supportSettingsView is the "support" part of the remote access settings.
func (m *module) supportSettingsView(ctx context.Context, ri *remoteInstance) map[string]any {
	s := ri.Settings
	base := m.supportBaseURL(s)
	var warnings []string
	if u, err := url.Parse(base); err == nil {
		if !strings.HasPrefix(base, "https://") {
			warnings = append(warnings, "Remote support needs an https address. Switch the server to https (Administration › HTTPS), or enter an https support page address.")
		}
		if privateHost(u.Hostname()) {
			warnings = append(warnings, "The support page address "+u.Hostname()+" is a private address or a name without a public domain, so people outside your network cannot reach it.")
		}
	}
	if h := remoteHost(ri.Rendezvous); h != "" && privateHost(h) {
		warnings = append(warnings, "ITKJ Remote Support registers with the rendezvous server at "+h+", which is a private address. People outside your network reach it only through a name that resolves to an address forwarding TCP 21115-21117 and UDP 21116 to it.")
	}
	if !s.DeviceTokenCheck {
		warnings = append(warnings, "Remote support needs \"Devices check session tokens\" to be on.")
	}
	if sig, err := m.loadSigningSettings(ctx); err == nil && sig.Mode != "azure" && sig.Mode != "presigned" {
		warnings = append(warnings, "ITKJ Remote Support is signed with this server's own certificate, so Windows tells people the publisher is unknown, and some computers refuse it. A publicly trusted signature (Code signing) avoids that.")
	}
	if sig, err := m.loadSigningSettings(ctx); err == nil && sig.Mode == "presigned" {
		warnings = append(warnings, supportSignedHereText)
	}
	if p, ok := ri.packageFor("support", "windows", "x86_64"); !ok {
		warnings = append(warnings, "No ITKJ Remote Support build is published on this server yet, so the support page has nothing to download.")
	} else if !m.supportPackageCurrent(ri, p) {
		warnings = append(warnings, "ITKJ Remote Support is being signed again with the support address "+base+". The support page offers it when that is done; the activity feed says if it fails.")
	}
	var reason any
	if r := m.supportNotReady(ri); r != "" {
		reason = r
	}
	paused, until := m.supportLimits.paused(time.Now())
	var pausedUntil any
	if paused {
		pausedUntil = until
	}
	return map[string]any{
		"enabled": s.SupportEnabled, "url": s.SupportURL, "effective_url": base, "page_url": strings.TrimRight(base, "/") + "/support/",
		"code_minutes": s.SupportCodeMinutes, "max_code_days": s.SupportMaxCodeDays, "wait_minutes": s.SupportWaitMinutes,
		"session_minutes": s.SupportSessionMinutes, "clipboard": s.supportClipboard(), "file_transfer": s.supportFileTransfer(),
		"audio": s.SupportAudio, "notify_channels": s.SupportNotifyChannels, "ready": reason == nil, "not_ready_reason": reason,
		"warnings": nonNilStrings(warnings), "short_code_minutes": supportShortCodeMinutes, "six_digit_paused_until": pausedUntil,
	}
}

// ---------------------------------------------------------------- codes

// supportDigits is how many digits a code valid for minutes has.
func supportDigits(minutes int) int {
	if minutes <= supportShortCodeMinutes {
		return 6
	}
	return 9
}

// newSupportCode returns n random digits.
func newSupportCode(n int) (string, error) {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
	v, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*s", n, v.String()), nil
}

// normalizeSupportCode keeps the digits of what someone typed ("482 913", "482-913") and returns "" unless that is six
// or nine digits and nothing else but spaces and dashes.
func normalizeSupportCode(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == ' ':
		default:
			return ""
		}
	}
	if b.Len() != 6 && b.Len() != 9 {
		return ""
	}
	return b.String()
}

// formatSupportCode groups a code in threes: "482 913", "482 913 507".
func formatSupportCode(code string) string {
	var parts []string
	for i := 0; i < len(code); i += 3 {
		parts = append(parts, code[i:min(i+3, len(code))])
	}
	return strings.Join(parts, " ")
}

// supportCodeHash is the code's HMAC under the report key (a sealed server secret), so a live code cannot be read
// out of the database or a backup.
func (m *module) supportCodeHash(ctx context.Context, code string) ([]byte, error) {
	key, err := m.remoteReportKey(ctx)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, key)
	h.Write([]byte("itkj-support-code-v1:" + code))
	return h.Sum(nil), nil
}

// supportSecretHash is how the app's secret is stored.
func supportSecretHash(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// newSupportSecret returns the app's credential for one request: 32 random bytes, base64url.
func newSupportSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// sameSupportName is true when the name typed in the app plausibly is the person the code was made for: the same
// words, or the same first word ("Pat" for "Pat Smith"), ignoring case, accents left aside, and extra spaces.
func sameSupportName(forName, typed string) bool {
	norm := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	}
	a, b := norm(forName), norm(typed)
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	return a[0] == b[0] || strings.Join(a, " ") == strings.Join(b, " ")
}

// ---------------------------------------------------------------- requests (the technician API)

// supportSelect is a request as the technician API returns it. live_session is its session that is still going (or
// may still reconnect), if any. The code's digits are never part of it.
const supportSelect = `select r.id::text as id, r.state, r.code_digits, r.code_expires_at, r.created_by,
		coalesce((select u.name from users u where u.id = r.created_by), r.created_by_name) as created_by_name, r.created_at,
		r.client_id, (select c.name from clients c where c.id = r.client_id) as client_name,
		r.ticket_id, (select t.number from tickets t where t.id = r.ticket_id) as ticket_number,
		(select t.subject from tickets t where t.id = r.ticket_id) as ticket_subject,
		r.note, r.for_name, r.person_name, r.computer_name, r.windows_user, r.os, r.app_version, r.entered_at, r.entered_ip,
		r.entered_count, r.ready_at is not null as app_ready, r.last_seen_at, r.wait_until, r.connected_at, r.ended_at,
		r.ended_by_name, r.end_reason, r.reused_at, r.reused_ip, r.reused_name,
		(select row_to_json(x) from (select s.id::text as id, s.status, s.user_id,
				coalesce((select u.name from users u where u.id = s.user_id), s.user_name) as user_name,
				s.connected_at, s.ends_at, s.peer_ip, s.perm,
				(s.status = 'launched' and s.peer_ip is null and cardinality(s.conn_ids) = 0
					and s.launched_at < now() - interval '30 seconds') as no_answer,
				coalesce(s.status = 'ended' and s.reconnect_until > now(), false) as reconnecting
			from remote_sessions s where s.support_request_id = r.id and ` + supportLiveSession + `
			order by s.created_at desc limit 1) x) as live_session
	from remote_support_requests r`

// supportLiveSession matches remote_sessions s of a request that are still going, or may still take their viewer back.
const supportLiveSession = `(s.status in ('armed', 'launched', 'connected') or (s.status = 'ended' and s.reconnect_until > now()))`

// decorateSupport adds what is decided outside the query: name_differs (the name typed in the app is not the one the
// code was made for) and code_expired (a code whose time ran out before the sweep marked it).
func decorateSupport(rows ...map[string]any) {
	for _, row := range rows {
		forName, _ := row["for_name"].(string)
		person, _ := row["person_name"].(string)
		row["name_differs"] = forName != "" && person != "" && !sameSupportName(forName, person)
		exp, _ := row["code_expires_at"].(time.Time)
		row["code_expired"] = row["state"] == "code" && !exp.IsZero() && !time.Now().Before(exp)
	}
}

func (m *module) supportRow(ctx context.Context, id string) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, supportSelect+` where r.id = $1::text::uuid`, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("support request")
	}
	if err != nil {
		return nil, err
	}
	decorateSupport(row)
	return row, nil
}

// supportID reads the {id} URL parameter of a support route and checks the technician's access to its client (the
// access middleware does too; this keeps each handler safe on its own).
func (m *module) supportID(r *http.Request) (string, error) {
	id := chi.URLParam(r, "id")
	if !uuidRe.MatchString(id) {
		return "", httpx.NotFound("support request")
	}
	id = strings.ToLower(id)
	var clientID *int64
	err := m.a.DB.QueryRow(r.Context(), `select client_id from remote_support_requests where id = $1::text::uuid`, id).Scan(&clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", httpx.NotFound("support request")
	}
	if err != nil {
		return "", err
	}
	if err := access.Allowed(r, clientID, false); err != nil {
		return "", err
	}
	return id, nil
}

// supportCodeInput is the body of POST /rmm/remote/support.
type supportCodeInput struct {
	ClientID    *int64 `json:"client_id"`
	TicketID    *int64 `json:"ticket_id"`
	Note        string `json:"note"`
	ForName     string `json:"for_name"`
	Email       string `json:"email"`
	SendEmail   bool   `json:"send_email"`
	CodeMinutes int    `json:"code_minutes"`
}

// POST /rmm/remote/support: make a support code. The response carries the code's digits (code) once; they cannot be
// read back later.
func (m *module) createSupportCode(w http.ResponseWriter, r *http.Request) error {
	var in supportCodeInput
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	ctx := r.Context()
	u := auth.From(ctx)
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	if reason := m.supportNotReady(ri); reason != "" {
		return remoteConflict("support_not_ready", reason)
	}
	s := ri.Settings
	note, err := oneLine("The note", in.Note, 500, false)
	if err != nil {
		return err
	}
	forName, err := oneLine("The person's name", in.ForName, 100, false)
	if err != nil {
		return err
	}
	email := strings.TrimSpace(in.Email)
	if email != "" {
		addr, perr := mail.ParseAddress(email)
		if perr != nil || addr.Address != email || len(email) > 254 {
			return httpx.BadRequest("The email address is not valid.")
		}
	}
	if in.SendEmail && email == "" {
		return httpx.BadRequest("Enter the person's email address to send them the code.")
	}
	minutes := in.CodeMinutes
	if minutes == 0 {
		minutes = s.SupportCodeMinutes
	}
	if minutes < supportMinCodeMinutes || minutes > s.SupportMaxCodeDays*24*60 {
		return httpx.BadRequest(fmt.Sprintf("A support code may be valid between %d minutes and %d days on this server.", supportMinCodeMinutes, s.SupportMaxCodeDays))
	}
	// The ticket names the client when no client is given, and must belong to the one that is.
	clientID := in.ClientID
	if clientID != nil && *clientID == 0 {
		clientID = nil
	}
	if in.TicketID != nil {
		var ticketClient *int64
		err := m.a.DB.QueryRow(ctx, `select client_id from tickets where id = $1`, *in.TicketID).Scan(&ticketClient)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.BadRequest("The ticket was not found.")
		}
		if err != nil {
			return err
		}
		switch {
		case clientID == nil:
			clientID = ticketClient
		case ticketClient != nil && *ticketClient != *clientID:
			return httpx.BadRequest("The ticket belongs to another client.")
		}
	}
	if clientID != nil {
		var exists bool
		if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from clients where id = $1)`, *clientID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return httpx.BadRequest("The client was not found.")
		}
	}
	// A technician limited to selected clients makes codes for one of them (a code without a client is for
	// technicians with every client).
	if err := access.Allowed(r, clientID, false); err != nil {
		if clientID == nil {
			return httpx.BadRequest("Choose one of your clients for the code.")
		}
		return err
	}
	digits := supportDigits(minutes)
	pausedNote := ""
	if paused, until := m.supportLimits.paused(time.Now()); paused && digits == 6 {
		digits = 9
		pausedNote = "Six-digit codes are paused until " + until.UTC().Format("15:04") + " UTC because someone was guessing codes, so this code has nine digits."
	}
	var id, code string
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, int64(supportCodeLock)); err != nil {
			return err
		}
		// Few live codes keep the odds of a guess down (plan, section 4.3).
		var mineShort, allShort, mineLong int
		if err := tx.QueryRow(ctx, `select count(*) filter (where code_digits = 6 and created_by is not distinct from $1),
				count(*) filter (where code_digits = 6), count(*) filter (where code_digits = 9 and created_by is not distinct from $1)
			from remote_support_requests where state = 'code' and code_expires_at > now()`, nullID(u.ID)).Scan(&mineShort, &allShort, &mineLong); err != nil {
			return err
		}
		switch {
		case digits == 6 && mineShort >= supportShortPerTech:
			return remoteConflict("too_many_codes", fmt.Sprintf("You have %d short support codes that nobody has entered yet. Cancel one, or make a code that lasts longer than an hour.", mineShort))
		case digits == 6 && allShort >= supportShortPerServer:
			return remoteConflict("too_many_codes", "This server has too many short support codes that nobody has entered yet. Make a code that lasts longer than an hour.")
		case digits == 9 && mineLong >= supportLongPerTech:
			return remoteConflict("too_many_codes", fmt.Sprintf("You have %d support codes that nobody has entered yet. Cancel some first.", mineLong))
		}
		// Never the same as a live code, and not reused within a day.
		for try := 0; ; try++ {
			if try == 50 {
				return errors.New("support code: no free code found")
			}
			c, err := newSupportCode(digits)
			if err != nil {
				return err
			}
			hash, err := m.supportCodeHash(ctx, c)
			if err != nil {
				return err
			}
			var taken bool
			if err := tx.QueryRow(ctx, `select exists(select 1 from remote_support_requests where code_hash = $1
					and (created_at > now() - interval '1 day' or code_expires_at > now() or state in ('waiting', 'connected')))`, hash).Scan(&taken); err != nil {
				return err
			}
			if taken {
				continue
			}
			code = c
			return tx.QueryRow(ctx, `insert into remote_support_requests(code_hash, code_digits, code_expires_at, created_by, created_by_name,
					created_ip, client_id, ticket_id, note, for_name)
				values($1, $2, now() + make_interval(mins => $3::int), $4, $5, $6, $7, $8, nullif($9, ''), nullif($10, ''))
				returning id::text`, hash, digits, minutes, nullID(u.ID), u.Name, httpx.ClientIP(r), clientID, in.TicketID, note, forName).Scan(&id)
		}
	})
	if err != nil {
		return err
	}
	var cid int64
	if clientID != nil {
		cid = *clientID
	}
	summary := fmt.Sprintf("Support code made (%d digits, valid %s)", digits, supportDuration(minutes))
	if forName != "" {
		summary += " for " + forName
	}
	if note != "" {
		summary += ": " + note
	}
	m.a.AuditMeta(r, "support_code_create", "remote_support", id, cid, summary, map[string]any{"ticket_id": in.TicketID,
		"digits": digits, "code_minutes": minutes})
	row, err := m.supportRow(ctx, id)
	if err != nil {
		return err
	}
	row["code"] = code
	row["code_display"] = formatSupportCode(code)
	row["page_url"] = strings.TrimRight(m.supportBaseURL(s), "/") + "/support/"
	if pausedNote != "" {
		row["code_note"] = pausedNote
	}
	if in.SendEmail {
		if err := m.sendSupportCode(ctx, row, email, code, u.Name); err != nil {
			slog.Warn("support code: send the code", "request", id, "err", err)
			row["email_sent"], row["email_error"] = false, "The email could not be sent: "+err.Error()
		} else {
			row["email_sent"] = true
			m.a.Audit(r, "support_code_email", "remote_support", id, cid, "Support code emailed to "+email)
		}
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// supportDuration says how long a code is valid: "1 hour", "24 hours", "3 days".
func supportDuration(minutes int) string {
	switch {
	case minutes%(24*60) == 0 && minutes >= 48*60:
		return strconv.Itoa(minutes/(24*60)) + " days"
	case minutes%60 == 0 && minutes > 60:
		return strconv.Itoa(minutes/60) + " hours"
	case minutes == 60:
		return "1 hour"
	}
	return strconv.Itoa(minutes) + " minutes"
}

// sendSupportCode emails a new code to the person, with the support page's address.
func (m *module) sendSupportCode(ctx context.Context, row map[string]any, to, code, technician string) error {
	str := func(k string) string { s, _ := row[k].(string); return s }
	expires, _ := row["code_expires_at"].(time.Time)
	page := str("page_url")
	host := ""
	if u, err := url.Parse(page); err == nil {
		host = u.Hostname()
	}
	subject, body, err := kmail.RenderEmail(ctx, m.a, "remote_support_code", map[string]string{
		"person_name": nonEmpty(str("for_name"), "there"), "technician": technician, "code": formatSupportCode(code),
		"page": page, "host": host, "expires": expires.UTC().Format("January 2, 2006 at 3:04 PM") + " UTC",
	})
	if err != nil {
		return err
	}
	return supportSendMail(ctx, m.a, []string{to}, subject, body)
}

// supportSendMail sends remote support's emails; tests replace it to see what would be sent.
var supportSendMail = kmail.Send

// supportTokenName is the name ITKJ Remote Support's Accept prompt shows: the technician and their company, since the
// person may not know the technician's name.
func supportTokenName(technician, company string) string {
	if company = strings.TrimSpace(company); company != "" {
		return remoteTokenName(technician + " at " + company)
	}
	return remoteTokenName(technician)
}

// GET /rmm/remote/support?state=&client_id=&ticket_id=&mine=&q=&limit=&offset= (entered requests first, then newest
// first). state is live (code, waiting, or connected), entered (waiting or connected), or one of code, waiting,
// connected, ended, expired, canceled.
func (m *module) listSupport(w http.ResponseWriter, r *http.Request) error {
	m.sweepRemoteSessions(context.WithoutCancel(r.Context()))
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("r.client_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "ticket_id"); ok {
		add("r.ticket_id = ?", v)
	}
	switch state := r.URL.Query().Get("state"); state {
	case "":
	case "live":
		where = append(where, "r.state in ('code', 'waiting', 'connected')")
	case "entered":
		where = append(where, "r.state in ('waiting', 'connected')")
	case "code", "waiting", "connected", "ended", "expired", "canceled":
		add("r.state = ?", state)
	default:
		return httpx.BadRequest("state must be live, entered, code, waiting, connected, ended, expired, or canceled.")
	}
	if r.URL.Query().Get("mine") == "true" {
		u := auth.From(r.Context())
		add("r.created_by = ?", u.ID)
	}
	if v := strings.TrimSpace(r.URL.Query().Get("q")); v != "" {
		add(`(coalesce(r.person_name, '') ilike '%' || ? || '%' or coalesce(r.computer_name, '') ilike '%' || ? || '%'
			or coalesce(r.for_name, '') ilike '%' || ? || '%' or coalesce(r.note, '') ilike '%' || ? || '%'
			or r.created_by_name ilike '%' || ? || '%' or coalesce(r.entered_ip, '') ilike '%' || ? || '%')`, v)
	}
	where = append(where, access.FilterArgs(r, "r.client_id", &args, false))
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from remote_support_requests r where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), supportSelect+" where "+cond+` order by (r.state in ('waiting', 'connected')) desc,
		r.created_at desc, r.id limit `+strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	decorateSupport(items...)
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// GET /rmm/remote/support/{id}
func (m *module) getSupport(w http.ResponseWriter, r *http.Request) error {
	id, err := m.supportID(r)
	if err != nil {
		return err
	}
	m.sweepRemoteSessions(context.WithoutCancel(r.Context()))
	row, err := m.supportRow(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// POST /rmm/remote/support/{id}/cancel {reason?}: a code is taken back; a request (waiting or connected) ends, and so
// does its session.
func (m *module) cancelSupport(w http.ResponseWriter, r *http.Request) error {
	id, err := m.supportID(r)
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
	u := auth.From(r.Context())
	text := u.Name + " ended the support session."
	if reason != "" {
		text = u.Name + " ended the support session: " + reason
	}
	m.endSupport(context.WithoutCancel(r.Context()), id, supportEnd{by: u.Name, userID: u.ID, reason: text, r: r})
	row, err := m.supportRow(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// POST /rmm/remote/support/{id}/connect {view_only?, reason?, client_id?}: start a session to the person's computer.
// The app already holds the request's password, so the session is armed at once; the technician then opens it with
// POST /rmm/remote/support/{id}/launch (or /rmm/remote/sessions/{sid}/launch).
func (m *module) connectSupport(w http.ResponseWriter, r *http.Request) error {
	id, err := m.supportID(r)
	if err != nil {
		return err
	}
	var in struct {
		ViewOnly bool   `json:"view_only"`
		Reason   string `json:"reason"`
		ClientID *int64 `json:"client_id"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	reason := clipText(in.Reason, 500)
	ctx := r.Context()
	u := auth.From(ctx)
	m.sweepRemoteSessions(context.WithoutCancel(ctx))
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	if msg := m.supportNotReady(ri); msg != "" {
		return remoteConflict("support_not_ready", msg)
	}
	s := ri.Settings
	if in.ClientID != nil && *in.ClientID != 0 {
		if err := access.Allowed(r, in.ClientID, false); err != nil {
			return err
		}
	}
	perm := &remoteTokenPerm{Keyboard: !in.ViewOnly, Clipboard: s.supportClipboard(), FileTransfer: s.supportFileTransfer(), Audio: s.SupportAudio}
	permJSON, _ := json.Marshal(perm)
	var sid, person, computer string
	var clientID *int64
	var replaced int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var (
			state             string
			moduleID          *string
			sealed            []byte
			lastSeen          *time.Time
			reqClient         *int64
			sessionUntil      *time.Time
			connectedName     string
			connectedSomebody bool
		)
		err := tx.QueryRow(ctx, `select r.state, r.module_id, r.password_enc, r.last_seen_at, r.client_id, coalesce(r.person_name, ''),
				coalesce(r.computer_name, ''), (select min(s.ends_at) from remote_sessions s where s.support_request_id = r.id),
				coalesce((select coalesce((select u.name from users u where u.id = s.user_id), s.user_name) from remote_sessions s
					where s.support_request_id = r.id and (s.status = 'connected' or (s.status = 'ended' and s.reconnect_until > now()))
					order by s.created_at desc limit 1), ''),
				exists(select 1 from remote_sessions s where s.support_request_id = r.id
					and (s.status = 'connected' or (s.status = 'ended' and s.reconnect_until > now())))
			from remote_support_requests r where r.id = $1::text::uuid for update`, id).
			Scan(&state, &moduleID, &sealed, &lastSeen, &reqClient, &person, &computer, &sessionUntil, &connectedName, &connectedSomebody)
		if err != nil {
			return err
		}
		switch {
		case state == "code":
			return remoteConflict("not_entered", "Nobody has entered this code yet.")
		case state != "waiting" && state != "connected":
			return remoteConflict("support_over", "This support request is over. Make a new code.")
		case connectedSomebody:
			return remoteConflict("busy", connectedName+" is connected to this computer.")
		case moduleID == nil || *moduleID == "" || len(sealed) == 0:
			return remoteConflict("not_ready", "ITKJ Remote Support is still starting on the computer. Try again in a few seconds.")
		case lastSeen == nil || time.Since(*lastSeen) > supportAppLostSeconds*time.Second:
			return remoteConflict("app_gone", "ITKJ Remote Support stopped answering on the computer.")
		}
		clientID = reqClient
		if clientID == nil && in.ClientID != nil && *in.ClientID != 0 {
			clientID = in.ClientID
			if _, err := tx.Exec(ctx, `update remote_support_requests set client_id = $2, updated_at = now() where id = $1::text::uuid`, id, *clientID); err != nil {
				return err
			}
		}
		// The first session sets the request's time limit; later ones (after a launch that failed) keep it.
		endsAt := time.Now().Add(time.Duration(s.SupportSessionMinutes) * time.Minute)
		if sessionUntil != nil {
			endsAt = *sessionUntil
		}
		if !time.Now().Before(endsAt) {
			return remoteConflict("support_over", "This support request reached its time limit. Make a new code.")
		}
		// A session that is still opening (its launch failed, or another technician clicked Connect first) is replaced.
		tag, err := tx.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now(), password_enc = null,
				disconnect_until = now() + make_interval(secs => $2::int), error = 'Replaced by a newer Connect.'
			where support_request_id = $1::text::uuid and status in ('armed', 'launched')`, id, remoteDisconnectSeconds)
		if err != nil {
			return err
		}
		replaced = tag.RowsAffected()
		return tx.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, reason, password_enc, ttl_seconds,
				support_request_id, ends_at, perm, module_id, status, armed_at)
			values(null, $1, $2, $3, 'prompt', nullif($4, ''), $5, $6, $7::text::uuid, $8, $9::text::jsonb, $10, 'armed', now())
			returning id::text`, clientID, nullID(u.ID), u.Name, reason, sealed, ri.Settings.SessionTTLSeconds, id, endsAt,
			string(permJSON), *moduleID).Scan(&sid)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("support request")
	}
	if err != nil {
		return err
	}
	var cid int64
	if clientID != nil {
		cid = *clientID
	}
	who := supportWho(person, computer)
	what := "control"
	if in.ViewOnly {
		what = "view only"
	}
	summary := fmt.Sprintf("Remote support for %s started (%s)", who, what)
	if reason != "" {
		summary += ": " + reason
	}
	m.a.Audit(r, "remote_request", "remote_session", sid, cid, summary)
	m.a.LogActivity(ctx, app.Activity{ClientID: cid, UserID: u.ID, Kind: "remote.support",
		Message: fmt.Sprintf("%s is connecting to %s (remote support, %s)", u.Name, who, what),
		Data:    map[string]any{"session_id": sid, "support_request_id": id, "replaced": replaced}})
	row, err := m.remoteSession(ctx, sid)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// supportWho names a person and their computer: "Pat Smith on DESKTOP-4KQ2".
func supportWho(person, computer string) string {
	switch {
	case person != "" && computer != "":
		return person + " on " + computer
	case person != "":
		return person
	case computer != "":
		return computer
	}
	return "the support computer"
}

// POST /rmm/remote/support/{id}/launch: the launch link of the request's armed session, for the technician who
// clicked Connect.
func (m *module) launchSupportRequest(w http.ResponseWriter, r *http.Request) error {
	drainBody(r)
	id, err := m.supportID(r)
	if err != nil {
		return err
	}
	var sid string
	err = m.a.DB.QueryRow(r.Context(), `select id::text from remote_sessions where support_request_id = $1::text::uuid
		order by created_at desc limit 1`, id).Scan(&sid)
	if errors.Is(err, pgx.ErrNoRows) {
		return remoteConflict("session_over", "Click Connect first.")
	}
	if err != nil {
		return err
	}
	return m.launchSupport(w, r, id, sid)
}

// sessionSupportRequest is the support request a session belongs to, or "" for a device's session.
func (m *module) sessionSupportRequest(ctx context.Context, sid string) string {
	var reqID string
	_ = m.a.DB.QueryRow(ctx, `select coalesce(support_request_id::text, '') from remote_sessions where id = $1::text::uuid`, sid).Scan(&reqID)
	return reqID
}

// launchSupport hands out a support session's launch link, once, to the technician who started it.
func (m *module) launchSupport(w http.ResponseWriter, r *http.Request, reqID, sid string) error {
	ctx := r.Context()
	u := auth.From(ctx)
	m.sweepRemoteSessions(context.WithoutCancel(ctx))
	tokenName := supportTokenName(u.Name, kmail.CompanyValues(ctx, m.a)["company_name"])
	key, err := m.remoteTokenKey(ctx)
	if err != nil {
		return err
	}
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	var link, who string
	var clientID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var (
			userID           *int64
			client           *int64
			status           string
			moduleID         *string
			sealed           []byte
			endsAt           *time.Time
			permRaw          []byte
			person, computer string
		)
		err := tx.QueryRow(ctx, `select s.user_id, s.client_id, s.status, s.module_id, s.password_enc, s.ends_at, s.perm,
				coalesce(r.person_name, ''), coalesce(r.computer_name, '')
			from remote_sessions s join remote_support_requests r on r.id = s.support_request_id
			where s.id = $1::text::uuid and s.support_request_id = $2::text::uuid for update of s`, sid, reqID).
			Scan(&userID, &client, &status, &moduleID, &sealed, &endsAt, &permRaw, &person, &computer)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("remote session")
		}
		if err != nil {
			return err
		}
		if userID == nil || *userID != u.ID {
			return httpx.Forbidden("Only the technician who clicked Connect can open this session.")
		}
		switch status {
		case "armed":
		case "launched", "connected":
			return remoteConflict("already_launched", "This session has already been opened. Click Connect again if the viewer did not open.")
		default:
			return remoteConflict("session_over", "This session is no longer active. Click Connect again.")
		}
		if len(sealed) == 0 || moduleID == nil || digitsOnly(*moduleID) == "" || endsAt == nil {
			return remoteConflict("session_over", "This session is no longer active. Click Connect again.")
		}
		password, err := m.a.Vault.Open(sealed)
		if err != nil {
			return err
		}
		var perm remoteTokenPerm
		if json.Unmarshal(permRaw, &perm) != nil {
			perm = remoteTokenPerm{}
		}
		if client != nil {
			clientID = *client
		}
		who = supportWho(person, computer)
		// The token ends with the request's time limit: nothing reconnects after it.
		token := signRemoteToken(key, sid, *moduleID, *endsAt, &perm, tokenName)
		link = launchURL(*moduleID, ri.Rendezvous, ri.Key, password, token, linkDeviceName(who))
		_, err = tx.Exec(ctx, `update remote_sessions set status = 'launched', launched_at = now() where id = $1::text::uuid`, sid)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "remote_launch", "remote_session", sid, clientID, "Remote support for "+who+" opened in the viewer")
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, UserID: u.ID, Kind: "remote.launched",
		Message: "Remote support for " + who + " opened in the viewer by " + u.Name, Data: map[string]any{"session_id": sid, "support_request_id": reqID}})
	viewer := ri.viewerInfo(r.URL.Query().Get("os"), r.URL.Query().Get("arch"))
	httpx.OK(w, map[string]any{"launch_url": link, "session_id": sid,
		"viewer": map[string]any{"published": viewer["published"], "version": viewer["version"], "download_url": viewer["download_url"]}})
	return nil
}

// endSupportFromSession is End on a support session (POST /rmm/remote/sessions/{sid}/end): the request ends.
func (m *module) endSupportFromSession(w http.ResponseWriter, r *http.Request, reqID, sid string) error {
	u := auth.From(r.Context())
	m.endSupport(context.WithoutCancel(r.Context()), reqID, supportEnd{by: u.Name, userID: u.ID, reason: u.Name + " ended the support session.", r: r})
	row, err := m.remoteSession(r.Context(), sid)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("remote session")
	}
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- ending

// supportEnd says who ends a request and why. reason is a sentence for technicians and for the person's app.
// giveBack: a request nobody connected to gives its code back until it expires (the person may try again later);
// a technician's cancel never does. r, when set, is the request to audit with (a technician, or the person's app).
type supportEnd struct {
	by       string
	userID   int64
	reason   string
	giveBack bool
	person   bool // the person ended it (audited under their name)
	r        *http.Request
}

// endSupport ends a code or a request and its sessions: the app reads the reason at its next poll, and the module is
// told through its heartbeat answers to close the session's connections.
func (m *module) endSupport(ctx context.Context, id string, e supportEnd) {
	var (
		prev, person, computer string
		clientID, ticketID     *int64
		connectedAt, enteredAt *time.Time
		newState               string
	)
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var codeExpires time.Time
		err := tx.QueryRow(ctx, `select state, coalesce(person_name, ''), coalesce(computer_name, ''), client_id, ticket_id, connected_at,
				entered_at, code_expires_at
			from remote_support_requests where id = $1::text::uuid for update`, id).
			Scan(&prev, &person, &computer, &clientID, &ticketID, &connectedAt, &enteredAt, &codeExpires)
		if err != nil {
			return err
		}
		switch {
		case prev == "code":
			newState = "canceled"
			_, err = tx.Exec(ctx, `update remote_support_requests set state = 'canceled', ended_at = now(), ended_by_name = $2,
					end_reason = $3, updated_at = now() where id = $1::text::uuid`, id, e.by, e.reason)
		case prev != "waiting" && prev != "connected":
			return nil // over already
		case e.giveBack && connectedAt == nil && time.Now().Before(codeExpires):
			// Nobody connected: the code works again until it expires. The app's secret and password are forgotten.
			newState = "code"
			_, err = tx.Exec(ctx, `update remote_support_requests set state = 'code', secret_hash = null, password_enc = null, module_id = null,
					ready_at = null, wait_until = null, last_seen_at = null, end_reason = $2, updated_at = now()
				where id = $1::text::uuid`, id, e.reason)
		default:
			newState = "ended"
			_, err = tx.Exec(ctx, `update remote_support_requests set state = 'ended', ended_at = now(), ended_by_name = $2, end_reason = $3,
					password_enc = null, updated_at = now() where id = $1::text::uuid`, id, e.by, e.reason)
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update remote_sessions s set status = 'ended',
				ended_at = case when s.status = 'ended' then s.ended_at else now() end, error = $2, password_enc = null,
				reconnect_until = case when s.reconnect_until > now() then now() else s.reconnect_until end,
				disconnect_until = now() + make_interval(secs => $3::int)
			where s.support_request_id = $1::text::uuid and `+supportLiveSession, id, e.reason, remoteDisconnectSeconds)
		return err
	})
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("end support request", "request", id, "err", err)
		}
		return
	}
	if newState == "" {
		return
	}
	var cid int64
	if clientID != nil {
		cid = *clientID
	}
	who := supportWho(person, computer)
	action, summary := "support_end", "Remote support for "+who+" ended. "+e.reason
	switch newState {
	case "canceled":
		action, summary = "support_code_cancel", "Support code canceled. "+e.reason
	case "code":
		summary = "Remote support request of " + who + " ended before anyone connected; the code works again until it expires. " + e.reason
	}
	switch {
	case e.r != nil && e.person:
		m.a.AuditGuest(e.r, supportActor(person), cid, action, "remote_support", id, summary, map[string]any{"support_request_id": id})
	case e.r != nil:
		m.a.Audit(e.r, action, "remote_support", id, cid, summary)
	default:
		m.a.AuditMetaAs(ctx, e.userID, nonEmpty(e.by, "System"), cid, action, "remote_support", id, summary, nil)
	}
	if newState != "canceled" {
		m.a.LogActivity(ctx, app.Activity{ClientID: cid, UserID: e.userID, Kind: "remote.support", Message: summary,
			Data: map[string]any{"support_request_id": id}})
	}
	if newState == "ended" && connectedAt != nil && ticketID != nil {
		m.supportTicketNote(ctx, id, *ticketID)
	}
}

// supportActor is how the audit log names the person: "Support: Pat Smith".
func supportActor(person string) string {
	return remoteTokenName("Support: " + nonEmpty(person, "unknown"))
}

// endAllSupport ends every live code and request (remote support was turned off).
func (m *module) endAllSupport(ctx context.Context, reason string) {
	rows, err := m.a.DB.Query(ctx, `select id::text from remote_support_requests where state in ('code', 'waiting', 'connected')`)
	if err != nil {
		slog.Warn("end support requests", "err", err)
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		m.endSupport(ctx, id, supportEnd{by: "System", reason: reason})
	}
}

// supportConnected marks a request connected when its session's first connection is accepted, and records it.
func (m *module) supportConnected(ctx context.Context, reqID, sid string) {
	var person, computer, tech string
	var clientID *int64
	var first bool
	err := m.a.DB.QueryRow(ctx, `update remote_support_requests r set state = 'connected', connected_at = coalesce(r.connected_at, now()),
			updated_at = now()
		where r.id = $1::text::uuid and r.state in ('waiting', 'connected')
		returning coalesce(r.person_name, ''), coalesce(r.computer_name, ''), r.client_id, r.connected_at = now(),
			coalesce((select coalesce((select u.name from users u where u.id = s.user_id), s.user_name) from remote_sessions s where s.id = $2::text::uuid), '')`,
		reqID, sid).Scan(&person, &computer, &clientID, &first, &tech)
	if err != nil {
		return
	}
	if !first {
		return
	}
	var cid int64
	if clientID != nil {
		cid = *clientID
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: cid, Kind: "remote.support", Severity: "success",
		Message: tech + " connected to " + supportWho(person, computer) + " (remote support)", Data: map[string]any{"session_id": sid, "support_request_id": reqID}})
}

// supportTicketNote adds a system note to the code's ticket when a request a technician connected to ends.
func (m *module) supportTicketNote(ctx context.Context, reqID string, ticketID int64) {
	var person, computer, osName, tech string
	var connected, ended *time.Time
	var chats int
	err := m.a.DB.QueryRow(ctx, `select coalesce(r.person_name, ''), coalesce(r.computer_name, ''), coalesce(r.os, ''), r.connected_at, r.ended_at,
			coalesce((select string_agg(distinct coalesce((select u.name from users u where u.id = s.user_id), s.user_name), ', ')
				from remote_sessions s where s.support_request_id = r.id and s.connected_at is not null), ''),
			(select count(*) from remote_session_messages m join remote_sessions s on s.id = m.session_id where s.support_request_id = r.id)
		from remote_support_requests r where r.id = $1::text::uuid`, reqID).Scan(&person, &computer, &osName, &connected, &ended, &tech, &chats)
	if err != nil || connected == nil {
		return
	}
	end := time.Now()
	if ended != nil {
		end = *ended
	}
	minutes := int(end.Sub(*connected).Round(time.Minute) / time.Minute)
	computerText := computer
	if osName != "" {
		computerText += " (" + osName + ")"
	}
	body := fmt.Sprintf("Remote support: %s connected to %s's computer %s from %s to %s UTC, %d minutes.", nonEmpty(tech, "A technician"),
		nonEmpty(person, "the person"), nonEmpty(computerText, "(name not reported)"), connected.UTC().Format("Jan 2 15:04"),
		end.UTC().Format("15:04"), max(minutes, 1))
	if chats > 0 {
		body += fmt.Sprintf(" %d chat %s.", chats, map[bool]string{true: "message", false: "messages"}[chats == 1])
	}
	if _, err := m.a.DB.Exec(ctx, `insert into ticket_replies(ticket_id, kind, author_name, body) values($1, 'system', 'Remote support', $2)`, ticketID, body); err != nil {
		slog.Warn("support: ticket note", "request", reqID, "err", err)
		return
	}
	_, _ = m.a.DB.Exec(ctx, `update tickets set updated_at = now() where id = $1`, ticketID)
}

// ---------------------------------------------------------------- the sweep

// sweepSupport moves codes and requests on: a code past its expiry expires, a request whose app stopped answering or
// that nobody connected to in time ends (giving its code back when nobody connected), a request past its time limit
// ends, and one whose session dropped and did not come back waits again. It runs with sweepRemoteSessions.
func (m *module) sweepSupport(ctx context.Context) {
	// A support session keeps a sealed copy of its request's password for its launch and reconnects; once the session
	// is over and may not reconnect, the copy goes.
	_, _ = m.a.DB.Exec(ctx, `update remote_sessions set password_enc = null where support_request_id is not null and password_enc is not null
		and status in ('ended', 'expired', 'failed') and (reconnect_until is null or reconnect_until <= now())`)
	rows, err := m.a.DB.Query(ctx, `update remote_support_requests set state = 'expired', ended_at = now(), end_reason = 'The code expired before anyone entered it.',
			updated_at = now()
		where state = 'code' and code_expires_at <= now() returning id::text, coalesce(client_id, 0)`)
	if err == nil {
		type expired struct {
			id     string
			client int64
		}
		var done []expired
		for rows.Next() {
			var e expired
			if rows.Scan(&e.id, &e.client) == nil {
				done = append(done, e)
			}
		}
		rows.Close()
		for _, e := range done {
			m.a.LogActivity(ctx, app.Activity{ClientID: e.client, Kind: "remote.support", Message: "A support code expired before anyone entered it",
				Data: map[string]any{"support_request_id": e.id}})
		}
	}

	type due struct {
		id                         string
		lost, waitOver, timeUp, ok bool
	}
	rows, err = m.a.DB.Query(ctx, `select r.id::text,
			coalesce(r.last_seen_at, r.entered_at) < now() - make_interval(secs => $1::int),
			r.state = 'waiting' and r.wait_until <= now() and not exists(select 1 from remote_sessions s where s.support_request_id = r.id
				and s.status in ('armed', 'launched')),
			exists(select 1 from remote_sessions s where s.support_request_id = r.id and s.ends_at <= now()),
			r.state = 'connected' and not exists(select 1 from remote_sessions s where s.support_request_id = r.id and `+supportLiveSession+`)
		from remote_support_requests r where r.state in ('waiting', 'connected')`, supportAppLostSeconds)
	if err != nil {
		return
	}
	var all []due
	for rows.Next() {
		var d due
		if rows.Scan(&d.id, &d.lost, &d.waitOver, &d.timeUp, &d.ok) == nil {
			all = append(all, d)
		}
	}
	rows.Close()
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return
	}
	for _, d := range all {
		switch {
		case d.timeUp:
			m.endSupport(ctx, d.id, supportEnd{by: "System", reason: "The support session reached its time limit."})
		case d.lost:
			m.endSupport(ctx, d.id, supportEnd{by: "System", reason: "ITKJ Remote Support stopped answering (the app was closed, or the computer went offline).", giveBack: true})
		case d.waitOver:
			m.endSupport(ctx, d.id, supportEnd{by: "System", reason: "No technician connected in time.", giveBack: true})
		case d.ok:
			// The session dropped and its viewer did not come back: the request waits for a technician again.
			_, _ = m.a.DB.Exec(ctx, `update remote_support_requests set state = 'waiting', wait_until = now() + make_interval(mins => $2::int),
					updated_at = now() where id = $1::text::uuid and state = 'connected'`, d.id, ri.Settings.SupportWaitMinutes)
		}
	}
}
