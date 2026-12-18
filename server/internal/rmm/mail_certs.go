package rmm

// Microsoft 365 certificates that IT-Kajigger made (outgoing email, ticket mailboxes) expire after two years. Thirty
// days ahead, and again once expired, a notice goes to the alert channels, once per certificate and stage.

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"kajigger/internal/mail"
)

type mailCert struct {
	what, link, pem string
}

func (m *module) checkMailCertificates(ctx context.Context) {
	var certs []mailCert
	if s, err := mail.LoadSettings(ctx, m.a); err == nil && s.ActiveMethod() == mail.MethodMicrosoft365 && s.GraphMailboxID == 0 &&
		s.GraphAuthOrDefault() == mail.AuthCertificate && s.GraphKey != "" {
		certs = append(certs, mailCert{"Outgoing email through Microsoft 365", "/admin/settings?tab=email", s.GraphCert})
	}
	rows, err := m.a.DB.Query(ctx, `select name, graph_cert from mailboxes where kind = 'graph' and graph_auth = 'certificate' and graph_cert is not null`)
	if err != nil {
		slog.Warn("email certificates", "err", err)
		return
	}
	for rows.Next() {
		var name, pemText string
		if rows.Scan(&name, &pemText) == nil {
			certs = append(certs, mailCert{"The ticket mailbox " + name, "/admin/ticket-email", pemText})
		}
	}
	rows.Close()
	if len(certs) == 0 {
		return
	}
	sent := map[string]string{} // thumbprint -> stage already announced
	if _, err := m.a.GetSetting(ctx, "mail_cert_notices", &sent); err != nil {
		slog.Warn("email certificates", "err", err)
		return
	}
	now, changed := time.Now(), false
	for _, c := range certs {
		info := mail.CertInfoFromPEM(c.pem)
		if info == nil {
			continue
		}
		stage, severity, title := "", "", ""
		switch left := info.ExpiresAt.Sub(now); {
		case left <= 0:
			stage, severity, title = "expired", "critical", "Microsoft 365 certificate expired"
		case left <= 30*24*time.Hour:
			stage, severity, title = "soon", "major", "Microsoft 365 certificate expires soon"
		default:
			continue
		}
		if sent[info.Thumbprint] == stage {
			continue
		}
		msg := fmt.Sprintf("%s signs in to Microsoft 365 with a certificate that expires on %s. Create a new certificate, upload it to the app registration, and send a test; email keeps working until the test succeeds.",
			c.what, info.ExpiresAt.UTC().Format("January 2, 2006"))
		if stage == "expired" {
			msg = fmt.Sprintf("%s signs in to Microsoft 365 with a certificate that expired on %s, so it cannot send or read email. Create a new certificate, upload it to the app registration, and send a test.",
				c.what, info.ExpiresAt.UTC().Format("January 2, 2006"))
		}
		go m.notify(notification{Severity: severity, Title: title, Message: msg, Link: c.link})
		sent[info.Thumbprint], changed = stage, true
	}
	if changed {
		if err := m.a.SetSetting(ctx, "mail_cert_notices", sent); err != nil {
			slog.Warn("email certificates", "err", err)
		}
	}
}
