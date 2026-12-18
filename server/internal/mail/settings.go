package mail

// Outgoing email settings and the sender they make. One method sends everything IT-Kajigger emails: SMTP (the
// default, and what an install that never chose has), Microsoft 365 through Microsoft Graph, or Google Workspace
// through the Gmail API. The settings live in the "mail" setting; passwords, secrets, and private keys are sealed
// settings of their own (the Secret* names) and never leave the server.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
)

// Sending methods.
const (
	MethodSMTP         = "smtp"
	MethodMicrosoft365 = "microsoft365"
	MethodGoogle       = "google"
)

// Microsoft 365 credentials.
const (
	AuthCertificate = "certificate"
	AuthSecret      = "secret"
)

// Sealed settings holding the methods' secrets.
const (
	SecretPassword     = "mail.password"       // SMTP password
	SecretGraphSecret  = "mail.graph_secret"   // Microsoft 365 client secret
	SecretGraphKey     = "mail.graph_key"      // private key of the Microsoft 365 certificate in use
	SecretGraphNextKey = "mail.graph_next_key" // private key of a new certificate, until a test with it succeeds
	SecretGoogleKey    = "mail.google_key"     // the Google service account's private key
)

// Config is the "mail" setting. Each method keeps its own fields, so switching back finds them as they were.
type Config struct {
	Method string `json:"method,omitempty"` // smtp (default) | microsoft365 | google

	// SMTP. The password is the sealed setting SecretPassword.
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	From     string `json:"from"` // address
	TLS      string `json:"tls"`  // starttls (default) | tls | none

	// The display name on outgoing email, for every method.
	FromName string `json:"from_name"`

	// Microsoft 365. Either a ticket mailbox's connection (GraphMailboxID) or an app registration of its own.
	GraphMailboxID int64  `json:"graph_mailbox_id,omitempty"`
	GraphTenantID  string `json:"graph_tenant_id,omitempty"`
	GraphClientID  string `json:"graph_client_id,omitempty"`
	GraphAuth      string `json:"graph_auth,omitempty"`      // certificate (default) | secret
	GraphSender    string `json:"graph_sender,omitempty"`    // the mailbox email is sent from
	GraphCert      string `json:"graph_cert,omitempty"`      // the certificate in use (public, PEM)
	GraphNextCert  string `json:"graph_next_cert,omitempty"` // a new certificate, until a test with it succeeds

	// Google Workspace. The private key is the sealed setting SecretGoogleKey; the rest is public.
	GoogleClientEmail string `json:"google_client_email,omitempty"` // the service account
	GoogleClientID    string `json:"google_client_id,omitempty"`    // its unique ID, for domain-wide delegation
	GoogleKeyID       string `json:"google_key_id,omitempty"`
	GoogleProjectID   string `json:"google_project_id,omitempty"`
	GoogleSender      string `json:"google_sender,omitempty"` // the Workspace user email is sent as
	GoogleFrom        string `json:"google_from,omitempty"`   // optional: one of that user's aliases or send-as addresses
}

// ActiveMethod is the method in use (smtp when none was chosen).
func (c Config) ActiveMethod() string {
	switch c.Method {
	case MethodMicrosoft365, MethodGoogle:
		return c.Method
	}
	return MethodSMTP
}

// GraphAuthOrDefault is the Microsoft 365 credential kind (certificate when none was chosen).
func (c Config) GraphAuthOrDefault() string {
	if c.GraphAuth == AuthSecret {
		return AuthSecret
	}
	return AuthCertificate
}

// MethodLabel names a method for people.
func MethodLabel(method string) string {
	switch method {
	case MethodMicrosoft365:
		return "Microsoft 365"
	case MethodGoogle:
		return "Google Workspace"
	}
	return "SMTP"
}

// Settings is the saved configuration with its secrets opened.
type Settings struct {
	Config
	Password, GraphSecret, GraphKey, GraphNextKey, GoogleKey string
}

// LoadSettings reads the "mail" setting and opens its secrets.
func LoadSettings(ctx context.Context, a *app.App) (*Settings, error) {
	s := &Settings{}
	if _, err := a.GetSetting(ctx, "mail", &s.Config); err != nil {
		return nil, err
	}
	for name, dst := range map[string]*string{SecretPassword: &s.Password, SecretGraphSecret: &s.GraphSecret, SecretGraphKey: &s.GraphKey,
		SecretGraphNextKey: &s.GraphNextKey, SecretGoogleKey: &s.GoogleKey} {
		v, err := a.GetSecret(ctx, name)
		if err != nil {
			return nil, err
		}
		*dst = v
	}
	return s, nil
}

// graphMailbox is the Microsoft 365 connection stored with a ticket mailbox.
type graphMailbox struct {
	ID                        int64
	Name, Address             string
	Tenant, Client, Auth      string
	Secret, Cert, Key         string
	NextCert, NextKey         string
	HasSecret, HasCertificate bool
}

func loadGraphMailbox(ctx context.Context, a *app.App, id int64) (*graphMailbox, error) {
	var mb graphMailbox
	var secretEnc, keyEnc, nextKeyEnc []byte
	err := a.DB.QueryRow(ctx, `select id, name, address::text, coalesce(graph_tenant_id, ''), coalesce(graph_client_id, ''), graph_auth,
			graph_secret_enc, coalesce(graph_cert, ''), graph_key_enc, coalesce(graph_next_cert, ''), graph_next_key_enc
		from mailboxes where id = $1 and kind = 'graph'`, id).Scan(&mb.ID, &mb.Name, &mb.Address, &mb.Tenant, &mb.Client, &mb.Auth,
		&secretEnc, &mb.Cert, &keyEnc, &mb.NextCert, &nextKeyEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("the Microsoft 365 ticket mailbox chosen for outgoing email no longer exists")
	}
	if err != nil {
		return nil, err
	}
	for _, x := range []struct {
		enc []byte
		dst *string
	}{{secretEnc, &mb.Secret}, {keyEnc, &mb.Key}, {nextKeyEnc, &mb.NextKey}} {
		if x.enc == nil {
			continue
		}
		v, err := a.Vault.Open(x.enc)
		if err != nil {
			return nil, err
		}
		*x.dst = v
	}
	mb.HasSecret = mb.Secret != ""
	mb.HasCertificate = mb.Cert != "" && mb.Key != ""
	return &mb, nil
}

func (mb *graphMailbox) problem() string {
	switch {
	case mb.Tenant == "" || mb.Client == "":
		return fmt.Sprintf("the ticket mailbox %s has no tenant ID or client ID", mb.Name)
	case mb.Auth == AuthCertificate && !mb.HasCertificate:
		return fmt.Sprintf("the ticket mailbox %s has no certificate yet", mb.Name)
	case mb.Auth != AuthCertificate && !mb.HasSecret:
		return fmt.Sprintf("the ticket mailbox %s has no client secret", mb.Name)
	}
	return ""
}

// MailboxGraph returns the (cached) Graph client of a Microsoft 365 ticket mailbox. next signs in with the mailbox's
// new certificate when it has one (to test it before it is used).
func MailboxGraph(ctx context.Context, a *app.App, mailboxID int64, next bool) (*Graph, error) {
	mb, err := loadGraphMailbox(ctx, a, mailboxID)
	if err != nil {
		return nil, err
	}
	certPEM, keyPEM := mb.Cert, mb.Key
	if next && mb.NextCert != "" && mb.NextKey != "" {
		certPEM, keyPEM = mb.NextCert, mb.NextKey
	} else if p := mb.problem(); p != "" {
		return nil, errors.New(strings.ToUpper(p[:1]) + p[1:])
	}
	return graphClient(mb.Tenant, mb.Client, mb.Auth, mb.Secret, certPEM, keyPEM, mb.Address)
}

// Problem says why method cannot send yet, or "" when it can.
func (s *Settings) Problem(ctx context.Context, a *app.App, method string) string {
	switch method {
	case MethodSMTP:
		if strings.TrimSpace(s.Host) == "" {
			return "no SMTP server is set up"
		}
		if !validAddr(s.From) {
			return "the SMTP from address is missing"
		}
	case MethodMicrosoft365:
		if s.GraphMailboxID > 0 {
			mb, err := loadGraphMailbox(ctx, a, s.GraphMailboxID)
			if err != nil {
				return err.Error()
			}
			return mb.problem()
		}
		switch {
		case strings.TrimSpace(s.GraphTenantID) == "":
			return "the Microsoft 365 tenant ID is missing"
		case strings.TrimSpace(s.GraphClientID) == "":
			return "the Microsoft 365 client ID is missing"
		case !validAddr(s.GraphSender):
			return "the Microsoft 365 sending mailbox is missing"
		case s.GraphAuthOrDefault() == AuthCertificate && (s.GraphCert == "" || s.GraphKey == ""):
			return "no certificate has been created for Microsoft 365"
		case s.GraphAuthOrDefault() == AuthSecret && s.GraphSecret == "":
			return "the Microsoft 365 client secret is missing"
		}
	case MethodGoogle:
		switch {
		case s.GoogleKey == "" || s.GoogleClientEmail == "":
			return "no Google service account key is uploaded"
		case !validAddr(s.GoogleSender):
			return "the Google Workspace user to send as is missing"
		case s.GoogleFrom != "" && !validAddr(s.GoogleFrom):
			return "the Google Workspace send-as address is not valid"
		}
	default:
		return "unknown sending method " + method
	}
	return ""
}

// Sender delivers built messages by one method.
type Sender struct {
	Method   string
	Label    string // "SMTP", "Microsoft 365", "Google Workspace"
	From     string // address
	FromName string
	// UsesNextCertificate is set when the sender signs in with Microsoft 365's new certificate.
	UsesNextCertificate bool
	send                func(ctx context.Context, rcpts []string, raw []byte) error
}

// Send builds m and delivers it. Microsoft 365 and Google send from their own mailbox, so m.From is set to it; over
// SMTP a From already on m is kept.
func (s *Sender) Send(ctx context.Context, m *Message) error {
	if s.Method != MethodSMTP || strings.TrimSpace(m.From) == "" {
		m.From = s.From
	}
	if m.FromName == "" {
		m.FromName = s.FromName
	}
	raw, err := m.Build(s.From, s.FromName)
	if err != nil {
		return err
	}
	return s.send(ctx, m.Recipients(), raw)
}

// Sender returns a sender for method. next signs in to Microsoft 365 with the new certificate (to test it).
// The error wraps ErrNotConfigured when the method is not completely set up.
func (s *Settings) Sender(ctx context.Context, a *app.App, method string, next bool) (*Sender, error) {
	out := &Sender{Method: method, Label: MethodLabel(method), FromName: strings.TrimSpace(s.FromName)}
	eff := s
	if next && method == MethodMicrosoft365 && s.GraphMailboxID == 0 && s.GraphAuthOrDefault() == AuthCertificate &&
		s.GraphNextCert != "" && s.GraphNextKey != "" {
		c := *s
		c.GraphCert, c.GraphKey = s.GraphNextCert, s.GraphNextKey
		eff, out.UsesNextCertificate = &c, true
	}
	if p := eff.Problem(ctx, a, method); p != "" {
		return nil, fmt.Errorf("%w: %s", ErrNotConfigured, p)
	}
	switch method {
	case MethodSMTP:
		cfg, password := eff.Config, eff.Password
		out.From = strings.TrimSpace(cfg.From)
		out.send = func(ctx context.Context, rcpts []string, raw []byte) error {
			return SendRaw(ctx, cfg, password, rcpts, raw)
		}
	case MethodMicrosoft365:
		var g *Graph
		var err error
		if eff.GraphMailboxID > 0 {
			var mb *graphMailbox
			if mb, err = loadGraphMailbox(ctx, a, eff.GraphMailboxID); err != nil {
				return nil, err
			}
			out.From = mb.Address
			g, err = graphClient(mb.Tenant, mb.Client, mb.Auth, mb.Secret, mb.Cert, mb.Key, mb.Address)
		} else {
			out.From = strings.TrimSpace(eff.GraphSender)
			g, err = graphClient(eff.GraphTenantID, eff.GraphClientID, eff.GraphAuthOrDefault(), eff.GraphSecret, eff.GraphCert, eff.GraphKey, out.From)
		}
		if err != nil {
			return nil, err
		}
		out.send = func(ctx context.Context, _ []string, raw []byte) error { return g.SendMIME(ctx, raw) }
	case MethodGoogle:
		g, err := gmailClient(eff.GoogleClientEmail, eff.GoogleKeyID, eff.GoogleKey, strings.TrimSpace(eff.GoogleSender))
		if err != nil {
			return nil, err
		}
		out.From = strings.TrimSpace(eff.GoogleSender)
		if f := strings.TrimSpace(eff.GoogleFrom); f != "" {
			out.From = f
		}
		out.send = func(ctx context.Context, _ []string, raw []byte) error { return g.Send(ctx, raw) }
	}
	return out, nil
}

// Outgoing returns the sender for the method in use. The error wraps ErrNotConfigured when it is not set up.
func Outgoing(ctx context.Context, a *app.App) (*Sender, error) {
	s, err := LoadSettings(ctx, a)
	if err != nil {
		return nil, err
	}
	return s.Sender(ctx, a, s.ActiveMethod(), false)
}

// Configured reports whether outgoing email can be sent (the method in use is completely set up).
func Configured(ctx context.Context, a *app.App) bool {
	s, err := LoadSettings(ctx, a)
	return err == nil && s.Problem(ctx, a, s.ActiveMethod()) == ""
}

// FromAddress is the address outgoing email is sent from ("" when none is set).
func FromAddress(ctx context.Context, a *app.App) string {
	s, err := LoadSettings(ctx, a)
	if err != nil {
		return ""
	}
	return s.fromAddress(ctx, a, s.ActiveMethod())
}

func (s *Settings) fromAddress(ctx context.Context, a *app.App, method string) string {
	switch method {
	case MethodMicrosoft365:
		if s.GraphMailboxID > 0 {
			var addr string
			_ = a.DB.QueryRow(ctx, `select address::text from mailboxes where id = $1`, s.GraphMailboxID).Scan(&addr)
			return addr
		}
		return strings.TrimSpace(s.GraphSender)
	case MethodGoogle:
		if f := strings.TrimSpace(s.GoogleFrom); f != "" {
			return f
		}
		return strings.TrimSpace(s.GoogleSender)
	}
	return strings.TrimSpace(s.From)
}

// FromAddresses is every address the saved settings send from, for every method (so IT-Kajigger recognizes its own
// mail whichever method sent it).
func FromAddresses(ctx context.Context, a *app.App) []string {
	s, err := LoadSettings(ctx, a)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range []string{MethodSMTP, MethodMicrosoft365, MethodGoogle} {
		if addr := s.fromAddress(ctx, a, m); validAddr(addr) {
			out = append(out, addr)
		}
	}
	if validAddr(s.GoogleSender) {
		out = append(out, strings.TrimSpace(s.GoogleSender))
	}
	return out
}

// SendMessage brands and delivers a message by the method in use (see SendNow).
func SendMessage(ctx context.Context, a *app.App, m *Message) error {
	s, err := Outgoing(ctx, a)
	if err != nil {
		return err
	}
	Brand(ctx, a, m)
	return s.SendNow(ctx, m)
}

// SendNow sends m for someone waiting on the answer: when the provider asks to wait 10 seconds or less, it waits
// once and tries again; a longer wait is returned as the ThrottledError.
func (s *Sender) SendNow(ctx context.Context, m *Message) error {
	err := s.Send(ctx, m)
	if t, ok := IsThrottled(err); ok && t.RetryAfter > 0 && t.RetryAfter <= 10*time.Second {
		select {
		case <-time.After(t.RetryAfter):
		case <-ctx.Done():
			return err
		}
		err = s.Send(ctx, m)
	}
	return err
}

// MailboxInUse reports whether outgoing email sends through the Microsoft 365 ticket mailbox id right now.
func MailboxInUse(ctx context.Context, a *app.App, id int64) (bool, error) {
	var cfg Config
	if _, err := a.GetSetting(ctx, "mail", &cfg); err != nil {
		return false, err
	}
	return id > 0 && cfg.GraphMailboxID == id && cfg.ActiveMethod() == MethodMicrosoft365, nil
}

// ForgetMailbox drops a deleted ticket mailbox from the outgoing email settings.
func ForgetMailbox(ctx context.Context, a *app.App, id int64) error {
	var cfg Config
	found, err := a.GetSetting(ctx, "mail", &cfg)
	if err != nil || !found || cfg.GraphMailboxID != id {
		return err
	}
	cfg.GraphMailboxID = 0
	return a.SetSetting(ctx, "mail", cfg)
}

// ---------------------------------------------------------------- clients, cached so their tokens are reused

// TestEndpoints replaces the providers' addresses. Only tests set it.
type TestEndpoints struct{ GraphToken, GraphBase, GoogleToken, GmailBase string }

var testEndpoints atomic.Pointer[TestEndpoints]

// SetTestEndpoints points Graph and Gmail clients made from now on at test servers (nil restores the real ones).
func SetTestEndpoints(e *TestEndpoints) {
	testEndpoints.Store(e)
	clients.Lock()
	clients.m = nil
	clients.Unlock()
}

var clients struct {
	sync.Mutex
	m map[string]any
}

// cachedClient returns the client made for these exact inputs before, or makes one. A change to any input (a new
// secret, another mailbox) makes a new client, so a stale token is never used.
func cachedClient[T any](parts []string, build func() (T, error)) (T, error) {
	h := sha256.New()
	if e := testEndpoints.Load(); e != nil {
		parts = append(parts, e.GraphToken, e.GraphBase, e.GoogleToken, e.GmailBase)
	}
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	key := hex.EncodeToString(h.Sum(nil))
	clients.Lock()
	defer clients.Unlock()
	if c, ok := clients.m[key].(T); ok {
		return c, nil
	}
	c, err := build()
	if err != nil {
		return c, err
	}
	if clients.m == nil || len(clients.m) > 64 {
		clients.m = map[string]any{}
	}
	clients.m[key] = c
	return c, nil
}

func graphClient(tenant, client, auth, secret, certPEM, keyPEM, mailbox string) (*Graph, error) {
	return cachedClient([]string{"graph", tenant, client, auth, secret, certPEM, keyPEM, mailbox}, func() (*Graph, error) {
		g := &Graph{TenantID: strings.TrimSpace(tenant), ClientID: strings.TrimSpace(client), Mailbox: mailbox}
		if auth == AuthCertificate {
			c, err := ParseCertificate(certPEM, keyPEM)
			if err != nil {
				return nil, fmt.Errorf("the Microsoft 365 certificate cannot be used: %w", err)
			}
			g.Cert = c
		} else {
			g.ClientSecret = secret
		}
		if e := testEndpoints.Load(); e != nil {
			g.TokenURL, g.BaseURL = e.GraphToken, e.GraphBase
		}
		return g, nil
	})
}

func gmailClient(serviceAccount, keyID, keyPEM, user string) (*Gmail, error) {
	return cachedClient([]string{"gmail", serviceAccount, keyID, keyPEM, user}, func() (*Gmail, error) {
		key, err := parseRSAKey(keyPEM)
		if err != nil {
			return nil, fmt.Errorf("the Google service account key cannot be used: %w", err)
		}
		g := &Gmail{ServiceAccount: serviceAccount, KeyID: keyID, Key: key, User: user}
		if e := testEndpoints.Load(); e != nil {
			g.TokenURL, g.BaseURL = e.GoogleToken, e.GmailBase
		}
		return g, nil
	})
}
