// Package mail sends email through the SMTP server configured under Administration > Settings: plain text, with an
// HTML alternative carrying the company logo when one is uploaded (html.go). Templates are in templates.go.
package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/app"
)

// ErrNotConfigured means no SMTP server has been set up.
var ErrNotConfigured = errors.New("outgoing email is not configured")

// Config is the "mail" setting. The password is stored separately as the sealed secret "mail.password".
type Config struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	From     string `json:"from"`      // address
	FromName string `json:"from_name"` // display name
	TLS      string `json:"tls"`       // starttls (default) | tls | none
}

// Load returns the saved configuration and password. ok is false when email is not set up.
func Load(ctx context.Context, a *app.App) (cfg Config, password string, ok bool, err error) {
	if _, err = a.GetSetting(ctx, "mail", &cfg); err != nil {
		return
	}
	if password, err = a.GetSecret(ctx, "mail.password"); err != nil {
		return
	}
	ok = strings.TrimSpace(cfg.Host) != "" && strings.Contains(cfg.From, "@")
	return
}

// Send delivers one message (branded when a logo is uploaded).
// MaxMessage is the largest inbound message that is read whole (50 MB, the attachment limit). A larger one is not
// filed as a ticket: a cut copy would lose attachments without saying so.
const MaxMessage = 50 << 20

// ErrTooLarge means an inbound message is larger than MaxMessage.
var ErrTooLarge = errors.New("the message is larger than 50 MB")

func Send(ctx context.Context, a *app.App, to []string, subject, body string) error {
	return SendMessage(ctx, a, &Message{To: to, Subject: subject, Text: body})
}

func oneLine(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

// SendRaw delivers an already built message over SMTP. The envelope sender is the configuration's From.
func SendRaw(ctx context.Context, cfg Config, password string, rcpts []string, raw []byte) error {
	if len(rcpts) == 0 {
		return errors.New("no valid recipient address")
	}
	port := cfg.Port
	if port == 0 {
		port = 587
	}
	host := strings.TrimSpace(cfg.Host)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if cfg.TLS == "tls" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer cl.Close()
	if cfg.TLS != "tls" && cfg.TLS != "none" {
		if ok, _ := cl.Extension("STARTTLS"); ok {
			if err := cl.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return err
			}
		} else if cfg.Username != "" {
			return errors.New("the mail server does not offer STARTTLS; refusing to send the password in clear text")
		}
	}
	if cfg.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", cfg.Username, password, host)); err != nil {
			return err
		}
	}
	if err := cl.Mail(cfg.From); err != nil {
		return err
	}
	// A recipient the server refuses for good (5xx, such as an unknown mailbox) is skipped, so one bad watcher
	// address does not keep the message from everyone else.
	accepted, firstReject := 0, error(nil)
	for _, r := range rcpts {
		err := cl.Rcpt(r)
		var te *textproto.Error
		switch {
		case err == nil:
			accepted++
		case errors.As(err, &te) && te.Code >= 500:
			slog.Warn("mail recipient refused", "to", r, "err", err)
			if firstReject == nil {
				firstReject = err
			}
		default:
			return err
		}
	}
	if accepted == 0 {
		return firstReject
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}
