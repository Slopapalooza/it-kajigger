package tlscert

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mholt/acmez/v3/acme"

	"kajigger/internal/version"
)

// StartWorkers runs the renewal worker: every 30 minutes it refreshes the CA's renewal window and renews the active
// ACME certificate when it is due. It also warns before an uploaded certificate expires.
func (s *Service) StartWorkers(ctx context.Context) {
	go func() {
		// Spread instances that start together; wait for the server to settle.
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute + time.Duration(mrand.Int64N(int64(2*time.Minute)))):
		}
		t := time.NewTicker(30 * time.Minute)
		defer t.Stop()
		for {
			s.renewTick(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// certRow is the active certificate as the worker and the status page see it.
type certRow struct {
	ID                       int64
	Source, Directory        string
	Names                    []string
	NotBefore, NotAfter      time.Time
	ARIStart, ARIEnd, ARISel *time.Time
	ARIRetry                 *time.Time
	ARIExplanation, Issuer   string
	CreatedAt                time.Time
	Chain                    string
}

func (s *Service) activeRow(ctx context.Context) (*certRow, error) {
	var c certRow
	err := s.a.DB.QueryRow(ctx, `select id, source, directory, names, not_before, not_after, ari_start, ari_end, ari_selected,
		ari_retry_after, ari_explanation, issuer, created_at, chain_pem from tls_certificates where active`).Scan(&c.ID, &c.Source, &c.Directory,
		&c.Names, &c.NotBefore, &c.NotAfter, &c.ARIStart, &c.ARIEnd, &c.ARISel, &c.ARIRetry, &c.ARIExplanation, &c.Issuer, &c.CreatedAt, &c.Chain)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}

// renewAt is when the certificate should be renewed: the time chosen inside the CA's suggested window (ARI) when
// there is one, else two thirds into its lifetime. Never a fixed number of days: lifetimes are getting shorter.
func (c *certRow) renewAt() time.Time {
	if c.ARISel != nil && c.ARIStart != nil && c.ARIEnd != nil && c.ARIStart.Before(*c.ARIEnd) {
		return *c.ARISel
	}
	life := c.NotAfter.Sub(c.NotBefore)
	return c.NotBefore.Add(life * 2 / 3)
}

// renewTick is one round of the worker.
func (s *Service) renewTick(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("https: renewal worker panicked", "panic", rec)
		}
	}()
	// Maintenance mode (an update, a restore): no background work. A certificate ordered after the update's backup
	// would be lost by a rollback, and ordering it again counts against the CA's limits.
	if s.a.Maint.Active() {
		return
	}
	s.failStale(ctx)
	c, err := s.activeRow(ctx)
	if err != nil || c == nil {
		if err != nil {
			slog.Warn("https: renewal check", "err", err)
		}
		return
	}
	s.expiryNotice(ctx, c)
	cfg := s.Config()
	if c.Source != "acme" || !cfg.AutoRenew || c.Directory == "" {
		return
	}
	// The CA's window can move (for example after a mass revocation), so it is fetched again when the CA says so.
	if c.ARIRetry == nil || time.Now().After(*c.ARIRetry) {
		if leaf := firstCert(c.Chain); leaf != nil {
			s.refreshARI(ctx, c.ID, leaf, c.Directory)
			if fresh, err := s.activeRow(ctx); err == nil && fresh != nil {
				c = fresh
			}
		}
	}
	due := c.renewAt()
	if time.Now().Before(due) {
		return
	}
	// Back off after failed renewals of this certificate: 1, 2, 4, 8 hours, then every 12 hours, but at least
	// every 2 hours in its last 3 days.
	var failures int
	var last *time.Time
	_ = s.a.DB.QueryRow(ctx, `select count(*), max(created_at) from tls_orders where kind = 'renew' and status = 'failed' and created_at > $1`,
		c.CreatedAt).Scan(&failures, &last)
	if failures > 0 && last != nil {
		wait := time.Hour << min(failures-1, 4)
		if wait > 12*time.Hour {
			wait = 12 * time.Hour
		}
		if time.Until(c.NotAfter) < 72*time.Hour && wait > 2*time.Hour {
			wait = 2 * time.Hour
		}
		if time.Since(*last) < wait {
			return
		}
	}
	if cfg.readyToOrder(true, true) != "" || len(cfg.Names) == 0 {
		return
	}
	if _, err := s.StartOrder(ctx, KindRenew, nil); err != nil && !errors.Is(err, errOrderRunning) {
		slog.Warn("https: start renewal", "err", err)
		msg := strings.TrimSuffix(capitalize(err.Error()), ".") + "."
		// Recorded as a failed renewal, so the pauses above and the warning banner count it like any other.
		if _, err := s.a.DB.Exec(ctx, `insert into tls_orders(kind, status, names, challenge, directory, error, finished_at)
			values('renew', 'failed', $1, $2, $3, $4, now())`, cfg.Names, cfg.Challenge, cfg.directory(), clip(msg, 1000)); err != nil {
			slog.Warn("https: record failed renewal", "err", err)
		}
		s.renewalFailed(msg)
	}
}

// refreshARI asks the CA for the certificate's renewal window (RFC 9773) and stores it. CAs without ARI are
// left alone: renewAt then falls back to two thirds of the lifetime.
func (s *Service) refreshARI(ctx context.Context, id int64, leaf *x509.Certificate, dir string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := &acme.Client{Directory: dir, HTTPClient: s.ACMEHTTPClient, UserAgent: "IT-Kajigger/" + version.Version}
	ri, err := client.GetRenewalInfo(ctx, leaf)
	if err != nil {
		retry := time.Now().Add(6 * time.Hour)
		if errors.Is(err, acme.ErrUnsupported) {
			retry = time.Now().Add(7 * 24 * time.Hour)
		} else {
			slog.Info("https: renewal information unavailable", "err", err)
		}
		_, _ = s.a.DB.Exec(ctx, `update tls_certificates set ari_retry_after = $2 where id = $1`, id, retry)
		return
	}
	retry := time.Now().Add(6 * time.Hour)
	if ri.RetryAfter != nil && ri.RetryAfter.After(time.Now()) {
		retry = *ri.RetryAfter
	}
	var start, end, sel *time.Time
	if ri.HasWindow() {
		st, en, se := ri.SuggestedWindow.Start, ri.SuggestedWindow.End, ri.SelectedTime
		start, end, sel = &st, &en, &se
		// Keep the time already chosen while it is still inside the window, so the plan does not jump around.
		var old *time.Time
		_ = s.a.DB.QueryRow(ctx, `select ari_selected from tls_certificates where id = $1`, id).Scan(&old)
		if old != nil && !old.Before(st) && !old.After(en) {
			sel = old
		}
	}
	_, err = s.a.DB.Exec(ctx, `update tls_certificates set ari_start = $2, ari_end = $3, ari_selected = $4, ari_retry_after = $5,
		ari_explanation = $6 where id = $1`, id, start, end, sel, retry, clip(ri.ExplanationURL, 500))
	if err != nil {
		slog.Warn("https: save renewal window", "err", err)
	}
}

func firstCert(chain string) *x509.Certificate {
	if certs := pemCerts([]byte(chain)); len(certs) > 0 {
		return certs[0]
	}
	return nil
}

// notice is what was last sent, so each warning goes out once.
type notice struct {
	CertID int64  `json:"cert_id"`
	Stage  string `json:"stage"` // "14d", "3d", "expired"
}

// expiryNotice warns through the alert channels when the active certificate is 14 days, then 3 days, from
// expiring, and when it has expired. For an ACME certificate that renews on time this never fires.
func (s *Service) expiryNotice(ctx context.Context, c *certRow) {
	left := time.Until(c.NotAfter)
	life := c.NotAfter.Sub(c.NotBefore)
	stage := ""
	switch {
	case left <= 0:
		stage = "expired"
	case left < 3*24*time.Hour && life > 6*24*time.Hour:
		stage = "3d"
	case left < 14*24*time.Hour && life > 30*24*time.Hour:
		stage = "14d"
	}
	if stage == "" {
		return
	}
	var n notice
	_, _ = s.a.GetSetting(ctx, noticeKey, &n)
	if n.CertID == c.ID && n.Stage == stage {
		return
	}
	if err := s.a.SetSetting(ctx, noticeKey, notice{CertID: c.ID, Stage: stage}); err != nil {
		return
	}
	names := strings.Join(c.Names, ", ")
	if stage == "expired" {
		notify("critical", "HTTPS certificate expired", fmt.Sprintf("The HTTPS certificate for %s expired on %s. Browsers and agents refuse the server until it is replaced: open Administration › HTTPS.",
			names, c.NotAfter.UTC().Format("Jan 2, 2006")))
		return
	}
	what := "Replace it under Administration › HTTPS."
	if c.Source == "acme" {
		what = "Automatic renewal has not succeeded: open Administration › HTTPS to see why."
	}
	notify("major", "HTTPS certificate expires soon", fmt.Sprintf("The HTTPS certificate for %s expires on %s. %s", names,
		c.NotAfter.UTC().Format("Jan 2, 2006 15:04 UTC"), what))
}

// renewalFailed sends a notification about a failed renewal, at most every 12 hours.
func (s *Service) renewalFailed(msg string) {
	s.mu.Lock()
	if time.Since(s.notified) < 12*time.Hour {
		s.mu.Unlock()
		return
	}
	s.notified = time.Now()
	s.mu.Unlock()
	notify("major", "HTTPS certificate renewal failed", msg+" The server keeps the current certificate and tries again; open Administration › HTTPS for details.")
}

func (s *Service) clearNotice() {
	s.mu.Lock()
	s.notified = time.Time{}
	s.mu.Unlock()
}
