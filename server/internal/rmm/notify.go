package rmm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

type notification struct {
	Severity string
	Title    string
	Message  string
	Device   string
	ClientID int64
	DeviceID int64
	AlertID  int64
	Link     string // the page to open, when it is not the device: a path below the public URL
	Test     bool
}

type channel struct {
	ID          int64
	Name, Type  string
	Config      map[string]any
	Secret      string // webhook URL or SMTP password
	MinSeverity string
}

func (m *module) loadChannels(ctx context.Context, onlyID int64) ([]channel, error) {
	rows, err := m.a.DB.Query(ctx, `select id, name, type, config, config_enc, min_severity from notification_channels
		where (enabled or $1 <> 0) and ($1 = 0 or id = $1)`, onlyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []channel
	for rows.Next() {
		var c channel
		var cfg, enc []byte
		if err := rows.Scan(&c.ID, &c.Name, &c.Type, &cfg, &enc, &c.MinSeverity); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(cfg, &c.Config)
		if c.Secret, err = m.a.Vault.Open(enc); err != nil {
			slog.Warn("notification channel secret unreadable", "channel", c.ID)
			continue
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// notifySlots bounds how many alerts are being delivered at once. A burst (a site going offline) then queues
// instead of opening hundreds of connections to the same chat service.
var notifySlots = make(chan struct{}, 4)

// notify fans an alert out to every enabled channel whose minimum severity it meets. An unknown severity counts as
// moderate, as in raiseAlert: it would otherwise rank below every channel's minimum and reach nobody.
func (m *module) notify(n notification) {
	n.Severity = knownSeverity(n.Severity)
	notifySlots <- struct{}{}
	defer func() { <-notifySlots }()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	channels, err := m.loadChannels(ctx, 0)
	if err != nil {
		slog.Warn("load notification channels", "err", err)
		return
	}
	for _, c := range channels {
		if severityRank[n.Severity] < severityRank[c.MinSeverity] {
			continue
		}
		if err := m.deliver(ctx, c, n); err != nil {
			slog.Warn("notification failed", "channel", c.Name, "err", err)
		}
	}
}

func (m *module) deliver(ctx context.Context, c channel, n notification) error {
	link := m.a.PublicURL()
	if n.DeviceID > 0 {
		link = fmt.Sprintf("%s/c/%d/devices/%d", m.a.PublicURL(), n.ClientID, n.DeviceID)
	}
	if n.Link != "" {
		link = m.a.PublicURL() + n.Link
	}
	headline := fmt.Sprintf("[%s] %s", strings.ToUpper(n.Severity), n.Title)
	if n.Device != "" {
		headline += " on " + n.Device
	}
	switch c.Type {
	case "webhook":
		return postJSON(ctx, c.Secret, map[string]any{"source": "it-kajigger", "severity": n.Severity, "title": n.Title, "message": n.Message,
			"device": n.Device, "device_id": n.DeviceID, "client_id": n.ClientID, "alert_id": n.AlertID, "url": link, "test": n.Test})
	case "slack":
		// Titles and messages can carry device text (script output, agent messages): escaped, they cannot
		// mention @channel or make links.
		return postJSON(ctx, c.Secret, map[string]any{"text": fmt.Sprintf("*%s*\n%s\n<%s|Open in IT-Kajigger>", slackEscape(headline), slackEscape(n.Message), link)})
	case "teams":
		return postJSON(ctx, c.Secret, map[string]any{"text": fmt.Sprintf("**%s**\n\n%s\n\n[Open in IT-Kajigger](%s)", teamsEscape(headline), teamsEscape(n.Message), link)})
	case "email":
		var clientName string
		if n.ClientID > 0 {
			_ = m.a.DB.QueryRow(ctx, `select name from clients where id = $1`, n.ClientID).Scan(&clientName)
		}
		subject, body, err := mail.RenderEmail(ctx, m.a, "alert", map[string]string{"severity": n.Severity, "severity_upper": strings.ToUpper(n.Severity),
			"title": n.Title, "device": n.Device, "client_name": clientName, "message": n.Message, "link": link})
		if err != nil {
			return err
		}
		return m.sendMail(ctx, c, subject, body)
	}
	return errors.New("unknown channel type " + c.Type)
}

// slackEscape escapes the three characters Slack's message format gives meaning to (links, mentions).
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// teamsEscape keeps device text from becoming markup or links in a Teams message.
func teamsEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]").Replace(s)
}

func postJSON(ctx context.Context, rawURL string, body any) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("channel URL is not a valid http(s) URL")
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// Redirects are not followed: a 307 would re-send the alert to wherever the endpoint points, and the
	// redirected URL would not be redacted below.
	client := &http.Client{Timeout: 15 * time.Second, Transport: channelTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		// The error names the URL (which holds the webhook's secret) as Go wrote it; keep only the cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return errors.New("request failed: " + redactURL(err.Error(), rawURL))
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("endpoint answered HTTP %d", res.StatusCode)
	}
	return nil
}

// channelTransport posts webhook, Teams, and Slack alerts. It refuses to connect to loopback, link-local (where
// cloud hosts answer metadata requests), unspecified, and multicast addresses, checked on the address actually
// dialed after the host name is looked up, so a channel URL cannot reach the server's own services and the test
// button cannot be used to probe them (review A2-23). Private addresses stay allowed: on-premises chat servers live
// there.
var channelTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: refuseInternalAddress}).DialContext
	return t
}()

func refuseInternalAddress(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%s is a loopback, link-local, or other internal address; notification channels may not post there", host)
	}
	return nil
}

// redactURL keeps webhook URLs (which embed secrets) out of logs and error messages.
func redactURL(msg, rawURL string) string {
	return strings.ReplaceAll(msg, rawURL, "<channel url>")
}

// sendMail delivers an alert email. A channel sends through the outgoing email settings (send_via "outgoing") or its
// own SMTP server: host, port, username, from, tls (starttls|tls|none), with the password as the channel's secret.
// to is a comma-separated list either way. A channel saved before send_via existed has an SMTP host and keeps it.
func (m *module) sendMail(ctx context.Context, c channel, subject, body string) error {
	str := func(k string) string { s, _ := c.Config[k].(string); return strings.TrimSpace(s) }
	host, from, to := str("host"), str("from"), str("to")
	if to == "" {
		return errors.New("the email channel has no recipients")
	}
	msg := &mail.Message{To: strings.Split(to, ","), Subject: subject, Text: body}
	if channelSendVia(c.Config) == "outgoing" {
		return mail.SendMessage(ctx, m.a, msg)
	}
	if host == "" || from == "" {
		return errors.New("email channel needs host, from, and to")
	}
	cfg := mail.Config{Host: host, Port: 587, Username: str("username"), From: from, TLS: str("tls")}
	switch p := c.Config["port"].(type) {
	case float64:
		cfg.Port = int(p)
	case string:
		if n, err := strconv.Atoi(p); err == nil {
			cfg.Port = n
		}
	}
	mail.Brand(ctx, m.a, msg)
	raw, err := msg.Build(from, "")
	if err != nil {
		return err
	}
	return mail.SendRaw(ctx, cfg, c.Secret, msg.Recipients(), raw)
}

// channelSendVia is how an email channel sends: "outgoing" (the outgoing email settings) or "smtp" (its own server).
func channelSendVia(cfg map[string]any) string {
	switch v, _ := cfg["send_via"].(string); v {
	case "outgoing", "smtp":
		return v
	}
	if h, _ := cfg["host"].(string); strings.TrimSpace(h) != "" {
		return "smtp"
	}
	return "outgoing"
}

// ---------------------------------------------------------------- REST (admin)

func (m *module) listChannels(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), `select id, name, type, config, min_severity, enabled, created_at, (config_enc is not null) as has_secret
		from notification_channels order by name`)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

type channelInput struct {
	Name        *string         `json:"name"`
	Type        *string         `json:"type"`
	Config      *map[string]any `json:"config"`
	Secret      *string         `json:"secret"` // webhook URL (webhook/slack/teams) or SMTP password (email)
	MinSeverity *string         `json:"min_severity"`
	Enabled     *bool           `json:"enabled"`
}

func (m *module) saveChannel(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if r.Method == http.MethodPatch {
		var err error
		if id, err = httpx.ID(r, "id"); err != nil {
			return err
		}
	}
	var in channelInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Type != nil && !map[string]bool{"email": true, "webhook": true, "teams": true, "slack": true}[*in.Type] {
		return httpx.BadRequest("type must be email, webhook, teams, or slack")
	}
	if in.MinSeverity != nil {
		if _, ok := severityRank[*in.MinSeverity]; !ok {
			return httpx.BadRequest("invalid min_severity")
		}
	}
	var enc []byte
	if in.Secret != nil && *in.Secret != "" {
		var err error
		if enc, err = m.a.Vault.Seal(*in.Secret); err != nil {
			return err
		}
	}
	var cfg *string
	if in.Config != nil {
		b, _ := json.Marshal(*in.Config)
		s := string(b)
		cfg = &s
	}
	ctx := r.Context()
	if id == 0 {
		if in.Name == nil || strings.TrimSpace(*in.Name) == "" || in.Type == nil {
			return httpx.BadRequest("name and type are required")
		}
		if err := m.a.DB.QueryRow(ctx, `insert into notification_channels(name, type, config, config_enc, min_severity, enabled)
			values($1,$2,coalesce($3::text::jsonb,'{}'),$4,coalesce($5,'moderate'),coalesce($6,true)) returning id`,
			*in.Name, *in.Type, cfg, enc, in.MinSeverity, in.Enabled).Scan(&id); err != nil {
			return err
		}
		m.a.Audit(r, "create", "notification_channel", id, 0, "Added notification channel "+*in.Name+" ("+*in.Type+")")
	} else {
		// The secret means something different for each type (an SMTP password, a webhook URL), so a new type
		// needs a new secret: the old webhook URL must never be sent to a mail server as a password.
		clearSecret := false
		if in.Type != nil && enc == nil {
			var cur string
			if err := m.a.DB.QueryRow(ctx, `select type from notification_channels where id = $1`, id).Scan(&cur); err != nil {
				return err
			}
			if cur != *in.Type {
				// An email channel that sends through the outgoing email settings needs no secret of its own.
				if *in.Type == "email" && in.Config != nil && channelSendVia(*in.Config) == "outgoing" {
					clearSecret = true
				} else {
					return httpx.BadRequest("enter the " + map[string]string{"email": "SMTP password", "webhook": "webhook URL",
						"teams": "Teams webhook URL", "slack": "Slack webhook URL"}[*in.Type] + " for the new channel type")
				}
			}
		}
		var before channelBefore
		if err := m.a.DB.QueryRow(ctx, `select name, type, config, config_enc, min_severity, enabled from notification_channels where id = $1`, id).
			Scan(&before.name, &before.typ, &before.config, &before.secret, &before.minSeverity, &before.enabled); errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("notification channel")
		} else if err != nil {
			return err
		}
		if clearSecret {
			if _, err := m.a.DB.Exec(ctx, `update notification_channels set config_enc = null where id = $1`, id); err != nil {
				return err
			}
		}
		if _, err := m.a.DB.Exec(ctx, `update notification_channels set name = coalesce($2, name), type = coalesce($3, type),
			config = coalesce($4::text::jsonb, config), config_enc = coalesce($5, config_enc), min_severity = coalesce($6, min_severity),
			enabled = coalesce($7, enabled) where id = $1`, id, in.Name, in.Type, cfg, enc, in.MinSeverity, in.Enabled); err != nil {
			return err
		}
		m.a.Audit(r, "update", "notification_channel", id, 0, m.channelChanges(before, &in))
	}
	httpx.OK(w, map[string]any{"id": id})
	return nil
}

// channelBefore is a channel as stored before an update, for the audit entry.
type channelBefore struct {
	name, typ, minSeverity string
	config                 []byte
	secret                 []byte
	enabled                bool
}

// channelChanges says in the audit entry which channel changed and how, never with the URL or password: whether its
// destination (the webhook URL, the email recipients or SMTP server) changed (review A2-32).
func (m *module) channelChanges(b channelBefore, in *channelInput) string {
	name := b.name
	var parts []string
	if in.Name != nil && strings.TrimSpace(*in.Name) != b.name {
		name = strings.TrimSpace(*in.Name)
		parts = append(parts, "renamed from "+b.name)
	}
	typ := b.typ
	if in.Type != nil && *in.Type != b.typ {
		typ = *in.Type
		parts = append(parts, "type "+b.typ+" to "+typ)
	}
	destination := false
	if in.Secret != nil && *in.Secret != "" && typ != "email" {
		old, err := m.a.Vault.Open(b.secret)
		destination = err != nil || old != *in.Secret
	}
	if in.Config != nil {
		var oldCfg map[string]any
		_ = json.Unmarshal(b.config, &oldCfg)
		for _, k := range []string{"to", "host", "port", "send_via", "from"} {
			if fmt.Sprint(oldCfg[k]) != fmt.Sprint((*in.Config)[k]) {
				destination = true
			}
		}
	}
	if destination {
		parts = append(parts, "new destination")
	}
	if in.MinSeverity != nil && *in.MinSeverity != b.minSeverity {
		parts = append(parts, "minimum severity "+*in.MinSeverity)
	}
	if in.Enabled != nil && *in.Enabled != b.enabled {
		parts = append(parts, map[bool]string{true: "turned on", false: "turned off"}[*in.Enabled])
	}
	summary := "Updated notification channel " + name
	if len(parts) > 0 {
		summary += ": " + strings.Join(parts, "; ")
	}
	return summary
}

func (m *module) deleteChannel(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var name string
	if err := m.a.DB.QueryRow(r.Context(), `delete from notification_channels where id = $1 returning name`, id).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("notification channel")
	} else if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "notification_channel", id, 0, "Deleted notification channel "+name)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /rmm/notification-channels/{id}/test
func (m *module) testChannel(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	chans, err := m.loadChannels(r.Context(), id)
	if err != nil {
		return err
	}
	if len(chans) == 0 {
		return httpx.NotFound("notification channel")
	}
	err = m.deliver(r.Context(), chans[0], notification{Severity: "minor", Title: "Test notification",
		Message: "This is a test from IT-Kajigger. If you can read it, the channel works.", Test: true})
	if err != nil {
		httpx.OK(w, map[string]any{"ok": false, "error": err.Error()})
		return nil
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}
