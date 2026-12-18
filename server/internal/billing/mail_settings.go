package billing

// Administration › Settings › Outgoing email (/settings-mail): how IT-Kajigger sends email (SMTP, Microsoft 365, or
// Google Workspace; see internal/mail/settings.go), the Microsoft 365 certificate, and the test email. Passwords,
// client secrets, and private keys are write-only: answers say only whether one is saved.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

var (
	tenantRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,99}$`)
	guidRe   = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	addrRe   = regexp.MustCompile(`^[^\s@<>,;"]+@[^\s@<>,;"]+\.[^\s@<>,;"]+$`)
)

func (m *module) mailView(ctx context.Context) (map[string]any, error) {
	s, err := mail.LoadSettings(ctx, m.a)
	if err != nil {
		return nil, err
	}
	method := s.ActiveMethod()
	cfg := s.Config
	cfg.Method, cfg.GraphAuth = method, s.GraphAuthOrDefault()
	cfg.GraphCert, cfg.GraphNextCert = "", "" // shown below with their details
	problems := map[string]string{}
	for _, x := range []string{mail.MethodSMTP, mail.MethodMicrosoft365, mail.MethodGoogle} {
		problems[x] = s.Problem(ctx, m.a, x)
	}
	var cert, next *mail.CertView
	if s.GraphKey != "" {
		cert = mail.ViewCertificate(s.GraphCert)
	}
	if s.GraphNextKey != "" {
		next = mail.ViewCertificate(s.GraphNextCert)
	}
	boxes, err := m.a.QueryMaps(ctx, `select id, name, address::text as address, graph_auth, send_via_graph, enabled from mailboxes where kind = 'graph' order by id`)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"config": cfg, "method": method, "configured": problems[method] == "", "problems": problems,
		"from":         mail.FromAddress(ctx, m.a),
		"has_password": s.Password != "", "has_graph_secret": s.GraphSecret != "", "has_google_key": s.GoogleKey != "",
		"graph_certificate": cert, "graph_next_certificate": next, "graph_mailboxes": boxes,
	}, nil
}

func (m *module) getMail(w http.ResponseWriter, r *http.Request) error {
	v, err := m.mailView(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

// mailInput is a change to the outgoing email settings. Absent fields keep their saved values.
type mailInput struct {
	Method   *string `json:"method"`
	Host     *string `json:"host"`
	Port     *int    `json:"port"`
	Username *string `json:"username"`
	From     *string `json:"from"`
	TLS      *string `json:"tls"`
	FromName *string `json:"from_name"`

	GraphMailboxID *int64  `json:"graph_mailbox_id"`
	GraphTenantID  *string `json:"graph_tenant_id"`
	GraphClientID  *string `json:"graph_client_id"`
	GraphAuth      *string `json:"graph_auth"`
	GraphSender    *string `json:"graph_sender"`

	GoogleSender *string `json:"google_sender"`
	GoogleFrom   *string `json:"google_from"`

	// Write-only secrets. Omitted or "" keeps the saved one.
	Password       *string `json:"password"`
	ClearPassword  bool    `json:"clear_password"` // remove the SMTP password (a server that needs none)
	GraphSecret    *string `json:"graph_secret"`
	GoogleKey      *string `json:"google_key"` // the service account's JSON key file, as text
	ClearGoogleKey bool    `json:"clear_google_key"`
}

func trimmed(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func (m *module) putMail(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in mailInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	s, err := mail.LoadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	prevMethod := s.ActiveMethod()
	c := &s.Config
	var changed []string
	// SMTP
	if in.Host != nil {
		c.Host = trimmed(in.Host)
	}
	if in.Port != nil {
		if *in.Port < 0 || *in.Port > 65535 {
			return httpx.BadRequest("invalid port")
		}
		c.Port = *in.Port
	}
	if in.Username != nil {
		c.Username = trimmed(in.Username)
	}
	if in.From != nil {
		c.From = trimmed(in.From)
	}
	if in.TLS != nil || c.TLS == "" {
		c.TLS = trimmed(in.TLS)
		if c.TLS != "tls" && c.TLS != "none" {
			c.TLS = "starttls"
		}
	}
	if c.Host != "" && !strings.Contains(c.From, "@") {
		return httpx.BadRequest("a from address is required")
	}
	if in.FromName != nil {
		c.FromName = strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(*in.FromName))
		if len(c.FromName) > 120 {
			return httpx.BadRequest("the from name can be at most 120 characters")
		}
	}
	// Microsoft 365
	if in.GraphMailboxID != nil {
		c.GraphMailboxID = max(*in.GraphMailboxID, 0)
		if c.GraphMailboxID > 0 {
			var ok bool
			if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from mailboxes where id = $1 and kind = 'graph')`, c.GraphMailboxID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return httpx.BadRequest("graph_mailbox_id must be a Microsoft 365 ticket mailbox")
			}
		}
	}
	if in.GraphTenantID != nil {
		if c.GraphTenantID = trimmed(in.GraphTenantID); c.GraphTenantID != "" && !tenantRe.MatchString(c.GraphTenantID) {
			return httpx.BadRequest("the tenant ID should be the Directory (tenant) ID, such as 72f988bf-86f1-41af-91ab-2d7cd011db47, or the tenant's domain")
		}
	}
	if in.GraphClientID != nil {
		if c.GraphClientID = trimmed(in.GraphClientID); c.GraphClientID != "" && !guidRe.MatchString(c.GraphClientID) {
			return httpx.BadRequest("the client ID should be the Application (client) ID, such as 1950a258-227b-4e31-a9cf-717495945fc2")
		}
	}
	if in.GraphAuth != nil {
		switch a := trimmed(in.GraphAuth); a {
		case mail.AuthCertificate, mail.AuthSecret:
			c.GraphAuth = a
		default:
			return httpx.BadRequest("graph_auth must be certificate or secret")
		}
	}
	for _, f := range []struct {
		in   *string
		dst  *string
		what string
	}{{in.GraphSender, &c.GraphSender, "the Microsoft 365 sending mailbox"}, {in.GoogleSender, &c.GoogleSender, "the Google Workspace user"},
		{in.GoogleFrom, &c.GoogleFrom, "the send-as address"}} {
		if f.in == nil {
			continue
		}
		if *f.dst = trimmed(f.in); *f.dst != "" && !addrRe.MatchString(*f.dst) {
			return httpx.BadRequest(f.what + " must be an email address")
		}
	}
	// Secrets
	if in.ClearPassword {
		s.Password = ""
		changed = append(changed, "SMTP password removed")
	} else if p := trimmed(in.Password); p != "" {
		s.Password = *in.Password
		changed = append(changed, "new SMTP password")
	}
	if v := trimmed(in.GraphSecret); v != "" {
		if len(v) > 1024 {
			return httpx.BadRequest("the client secret is too long")
		}
		s.GraphSecret = v
		changed = append(changed, "new Microsoft 365 client secret")
	}
	if in.ClearGoogleKey {
		s.GoogleKey, c.GoogleClientEmail, c.GoogleClientID, c.GoogleKeyID, c.GoogleProjectID = "", "", "", "", ""
		changed = append(changed, "Google service account key removed")
	} else if v := trimmed(in.GoogleKey); v != "" {
		k, err := mail.ParseGoogleKey(v)
		if err != nil {
			return httpx.BadRequest(err.Error())
		}
		s.GoogleKey, c.GoogleClientEmail, c.GoogleClientID, c.GoogleKeyID, c.GoogleProjectID = k.KeyPEM, k.ClientEmail, k.ClientID, k.KeyID, k.ProjectID
		changed = append(changed, "new Google service account key ("+k.ClientEmail+")")
	}
	if in.Method != nil {
		switch v := trimmed(in.Method); v {
		case mail.MethodSMTP, mail.MethodMicrosoft365, mail.MethodGoogle:
			c.Method = v
		default:
			return httpx.BadRequest("method must be smtp, microsoft365, or google")
		}
	}
	// Microsoft 365 and Google become the method in use only when they can send: a half-finished setup must not stop
	// the email that works today. SMTP may be left unset (nothing is sent).
	method := s.ActiveMethod()
	if method != mail.MethodSMTP {
		if p := s.Problem(ctx, m.a, method); p != "" {
			return httpx.BadRequest(fmt.Sprintf("%s cannot send yet: %s", mail.MethodLabel(method), p))
		}
	}
	if err := m.a.SetSetting(ctx, "mail", s.Config); err != nil {
		return err
	}
	for name, v := range map[string]string{mail.SecretPassword: s.Password, mail.SecretGraphSecret: s.GraphSecret, mail.SecretGoogleKey: s.GoogleKey} {
		if err := m.a.SetSecret(ctx, name, v); err != nil {
			return err
		}
	}
	summary := "Updated outgoing email settings"
	if method != prevMethod {
		summary += "; email now goes out through " + mail.MethodLabel(method)
	}
	if len(changed) > 0 {
		summary += " (" + strings.Join(changed, ", ") + ")"
	}
	m.a.Audit(r, "update", "setting", "mail", 0, summary)
	return m.getMail(w, r)
}

// POST /settings-mail/test {method?}: send a short message to the signed-in administrator by the method given (the
// one in use when omitted), so a method can be proved before it is switched on. A new Microsoft 365 certificate is
// what the test signs in with; when the test succeeds, it replaces the old one.
func (m *module) testMail(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Method string `json:"method"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	u := auth.From(ctx)
	s, err := mail.LoadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	method := in.Method
	if method == "" {
		method = s.ActiveMethod()
	}
	if method != mail.MethodSMTP && method != mail.MethodMicrosoft365 && method != mail.MethodGoogle {
		return httpx.BadRequest("method must be smtp, microsoft365, or google")
	}
	out := map[string]any{"to": u.Email, "method": method}
	sender, err := s.Sender(ctx, m.a, method, true)
	if err == nil {
		msg := &mail.Message{To: []string{u.Email}, Subject: "IT-Kajigger test email",
			Text: "This is a test from IT-Kajigger, sent through " + sender.Label + ". If you can read it, outgoing email works."}
		mail.Brand(ctx, m.a, msg)
		err = sender.SendNow(ctx, msg)
	}
	if err != nil {
		e := err.Error()
		if sender != nil && sender.UsesNextCertificate {
			e = "The test used the new certificate, which Microsoft did not accept yet. Upload it to the app registration, or discard it. " + e
		}
		out["ok"], out["error"] = false, e
		httpx.OK(w, out)
		return nil
	}
	out["ok"] = true
	if sender.UsesNextCertificate {
		if err := m.promoteCertificate(ctx); err != nil {
			return err
		}
		m.a.Audit(r, "update", "setting", "mail", 0, "Outgoing email through Microsoft 365 now signs in with the new certificate")
		out["certificate_switched"] = true
	}
	httpx.OK(w, out)
	return nil
}

func (m *module) promoteCertificate(ctx context.Context) error {
	s, err := mail.LoadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	if s.GraphNextCert == "" || s.GraphNextKey == "" {
		return nil
	}
	s.GraphCert, s.GraphNextCert = s.GraphNextCert, ""
	if err := m.a.SetSecret(ctx, mail.SecretGraphKey, s.GraphNextKey); err != nil {
		return err
	}
	if err := m.a.SetSecret(ctx, mail.SecretGraphNextKey, ""); err != nil {
		return err
	}
	return m.a.SetSetting(ctx, "mail", s.Config)
}

// certificateName is the name in certificates IT-Kajigger makes: the product and the server's host name, so the
// app registration shows which server a certificate belongs to.
func certificateName(publicURL string) string {
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
		return "IT-Kajigger " + u.Hostname()
	}
	return "IT-Kajigger"
}

// POST /settings-mail/certificate: make a certificate for Microsoft 365. The first one is used at once; a later one
// waits until a test email with it succeeds, so a renewal never stops email.
func (m *module) createMailCertificate(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	s, err := mail.LoadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	certPEM, keyPEM, err := mail.NewCertificate(certificateName(m.a.PublicURL()), time.Now())
	if err != nil {
		return err
	}
	summary := "Created a certificate for outgoing email through Microsoft 365"
	if s.GraphCert == "" || s.GraphKey == "" {
		s.GraphCert = certPEM
		err = m.a.SetSecret(ctx, mail.SecretGraphKey, keyPEM)
	} else {
		s.GraphNextCert = certPEM
		err = m.a.SetSecret(ctx, mail.SecretGraphNextKey, keyPEM)
		summary = "Created a new certificate for outgoing email through Microsoft 365 (used once a test email with it succeeds)"
	}
	if err != nil {
		return err
	}
	if err := m.a.SetSetting(ctx, "mail", s.Config); err != nil {
		return err
	}
	m.a.Audit(r, "create", "setting", "mail", 0, summary)
	return m.getMail(w, r)
}

// DELETE /settings-mail/certificate/next: discard a new certificate that was never proved.
func (m *module) discardMailCertificate(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	s, err := mail.LoadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	if s.GraphNextCert == "" && s.GraphNextKey == "" {
		return httpx.NotFound("new certificate")
	}
	s.GraphNextCert = ""
	if err := m.a.SetSecret(ctx, mail.SecretGraphNextKey, ""); err != nil {
		return err
	}
	if err := m.a.SetSetting(ctx, "mail", s.Config); err != nil {
		return err
	}
	m.a.Audit(r, "delete", "setting", "mail", 0, "Discarded the new Microsoft 365 certificate for outgoing email")
	return m.getMail(w, r)
}
