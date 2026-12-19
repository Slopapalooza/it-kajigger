package tlscert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"

	"kajigger/internal/app"
	"kajigger/internal/version"
)

// Order kinds.
const (
	KindOrder = "order" // started by an administrator; the certificate becomes active
	KindRenew = "renew" // started by the renewal worker
	KindTest  = "test"  // a run against the staging CA; the certificate is thrown away
)

// errOrderRunning is returned when another order has not finished.
var errOrderRunning = errors.New("another certificate order is running; wait for it to finish")

// step is one line of an order's log.
type step struct {
	At    time.Time `json:"at"`
	Level string    `json:"level"` // info, success, warning, error, detail
	Text  string    `json:"text"`
}

// orderLog appends steps to the order row as they happen, so the page can follow along.
type orderLog struct {
	s  *Service
	id int64
	mu sync.Mutex
}

func (l *orderLog) add(level, text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, _ := json.Marshal([]step{{At: time.Now().UTC(), Level: level, Text: clip(text, 2000)}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := l.s.a.DB.Exec(ctx, `update tls_orders set log = log || $2::text::jsonb where id = $1`, l.id, string(entry)); err != nil {
		slog.Warn("https: order log", "order", l.id, "err", err)
	}
}

// Starter names who started an order (nil for the renewal worker).
type Starter struct {
	ID   int64
	Name string
}

// StartOrder records an order and runs it in the background. It returns the order's id at once.
func (s *Service) StartOrder(ctx context.Context, kind string, by *Starter) (int64, error) {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return 0, err
	}
	if err := cfg.validate(); err != nil {
		return 0, err
	}
	cfTok, _ := s.a.GetSecret(ctx, cfTokenKey)
	eab, _ := s.a.GetSecret(ctx, eabHMACKey)
	if msg := cfg.readyToOrder(cfTok != "", eab != ""); msg != "" {
		return 0, errors.New(msg)
	}
	s.failStale(ctx)
	dir := cfg.directory()
	if kind == KindTest {
		dir = cfg.testDirectory()
	}
	var byID *int64
	byName := ""
	if by != nil {
		byName = by.Name
		if by.ID > 0 {
			byID = &by.ID
		}
	}
	var id int64
	err = s.a.DB.QueryRow(ctx, `insert into tls_orders(kind, names, challenge, directory, started_by, started_by_name)
		values($1, $2, $3, $4, $5, $6) returning id`, kind, cfg.Names, cfg.Challenge, dir, byID, byName).Scan(&id)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return 0, errOrderRunning
	}
	if err != nil {
		return 0, err
	}
	// The certificate in use when the order starts. If an administrator uploads or activates another one before the
	// order finishes, the new certificate is kept but not activated over theirs.
	activeAtStart, err := s.activeID(ctx)
	if err != nil {
		s.finish(id, "failed", "Could not read the active certificate.", 0)
		return 0, err
	}
	octx, cancel := context.WithTimeout(context.Background(), orderTimeout)
	s.mu.Lock()
	s.cancels[id] = cancel
	s.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			s.mu.Lock()
			delete(s.cancels, id)
			s.mu.Unlock()
			if rec := recover(); rec != nil {
				slog.Error("https: order panicked", "order", id, "panic", rec)
				s.finish(id, "failed", "The order stopped because of an internal error; see the server log.", 0)
			}
		}()
		s.runOrder(octx, id, kind, cfg, dir, byID, activeAtStart)
	}()
	return id, nil
}

// CancelOrder stops an order running in this process. false when it is not running here.
func (s *Service) CancelOrder(id int64) bool {
	s.mu.Lock()
	cancel, ok := s.cancels[id]
	s.mu.Unlock()
	if ok {
		cancel()
	}
	return ok
}

// failStale marks orders that cannot still be running (their server stopped) as failed. Orders time out after
// orderTimeout, so a running row twice as old is stale.
func (s *Service) failStale(ctx context.Context) {
	_, err := s.a.DB.Exec(ctx, `update tls_orders set status = 'failed', finished_at = now(),
		error = 'The server stopped while this order was running.' where status = 'running' and created_at < now() - $1::interval`,
		fmt.Sprintf("%d seconds", int((2*orderTimeout).Seconds())))
	if err != nil {
		slog.Warn("https: clear stale orders", "err", err)
	}
}

func (s *Service) finish(id int64, status, errText string, certID int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.a.DB.Exec(ctx, `update tls_orders set status = $2, error = $3, certificate_id = nullif($4, 0), finished_at = now()
		where id = $1 and status = 'running'`, id, status, clip(errText, 4000), certID)
	if err != nil {
		slog.Warn("https: finish order", "order", id, "err", err)
	}
}

// runOrder does the whole order: account, order, challenges, certificate, checks, storage, activation.
func (s *Service) runOrder(ctx context.Context, id int64, kind string, cfg Config, dir string, by *int64, activeAtStart int64) {
	l := &orderLog{s: s, id: id}
	ca := caName(dir)
	fail := func(err error) {
		msg := explain(err, cfg.Challenge, ca)
		if ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
			l.add("error", "Canceled.")
			s.finish(id, "canceled", "Canceled.", 0)
			return
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			msg = fmt.Sprintf("The order did not finish within %d minutes. %s", int(orderTimeout.Minutes()), msg)
		}
		l.add("error", msg)
		s.finish(id, "failed", msg, 0)
		if kind == KindRenew {
			s.renewalFailed(msg)
		}
		s.a.LogActivity(context.Background(), app.Activity{Kind: "https.order_failed", Severity: "error",
			Message: fmt.Sprintf("HTTPS certificate %s for %s failed: %s", kindNoun(kind), strings.Join(cfg.Names, ", "), msg)})
	}

	l.add("info", fmt.Sprintf("Requesting a certificate for %s from %s (%s).", strings.Join(cfg.Names, ", "), ca, challengeLabel(cfg.Challenge)))
	solver, err := s.solver(ctx, cfg, l)
	if err != nil {
		fail(err)
		return
	}
	client := &acmez.Client{
		Client: &acme.Client{Directory: dir, HTTPClient: s.ACMEHTTPClient, UserAgent: "IT-Kajigger/" + version.Version,
			PollTimeout: 3 * time.Minute, Logger: slog.New(&logHandler{l: l})},
		ChallengeSolvers: map[string]acmez.Solver{cfg.Challenge: solver},
	}
	d, err := client.GetDirectory(ctx)
	if err != nil {
		fail(fmt.Errorf("reaching the CA at %s: %w", dir, err))
		return
	}
	if cfg.Profile != "" && d.Meta != nil && d.Meta.Profiles != nil {
		if _, ok := d.Meta.Profiles[cfg.Profile]; !ok {
			fail(fmt.Errorf("%s does not offer the profile %q", ca, cfg.Profile))
			return
		}
	}
	account, err := s.account(ctx, client, dir, cfg, l)
	if err != nil {
		fail(err)
		return
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fail(err)
		return
	}
	csr, err := acmez.NewCSR(key, cfg.Names)
	if err != nil {
		fail(err)
		return
	}
	params, err := acmez.OrderParametersFromCSR(account, csr)
	if err != nil {
		fail(err)
		return
	}
	params.Profile = cfg.Profile
	// A renewal names the certificate it replaces (ARI), which lets the CA exempt it from rate limits. CAs refuse
	// that when the new order shares no name with the old certificate, so only then.
	if cur := s.active.Load(); cur != nil && kind != KindTest && s.issuedBy(ctx, cur.ID) == dir && sharesName(cur.Leaf, cfg.Names) {
		params.Replaces = cur.Leaf
	}
	chains, err := client.ObtainCertificate(ctx, params)
	if err != nil {
		fail(err)
		return
	}
	if len(chains) == 0 {
		fail(errors.New("the CA issued no certificate"))
		return
	}
	keyPEM, err := keyToPEM(key)
	if err != nil {
		fail(err)
		return
	}
	ac, err := parsePair(chains[0].ChainPEM, []byte(keyPEM))
	if err != nil {
		fail(fmt.Errorf("the certificate from the CA does not work with its key: %w", err))
		return
	}
	if missing := uncovered(ac.Leaf, cfg.Names); missing != "" {
		fail(fmt.Errorf("the certificate from the CA does not cover %s", missing))
		return
	}
	l.add("success", fmt.Sprintf("%s issued the certificate (valid until %s).", ca, ac.Leaf.NotAfter.UTC().Format("Jan 2, 2006 15:04 UTC")))
	if kind == KindTest {
		l.add("success", "The test worked: this server can get certificates this way. The test certificate is not kept (staging certificates are not trusted by browsers).")
		s.finish(id, "succeeded", "", 0)
		return
	}
	// An administrator may have canceled the order from another server instance meanwhile.
	var status string
	if err := s.a.DB.QueryRow(ctx, `select status from tls_orders where id = $1`, id).Scan(&status); err != nil || status != "running" {
		l.add("error", "Canceled before the certificate was saved.")
		return
	}
	certID, activated, err := s.store(context.WithoutCancel(ctx), "acme", string(chains[0].ChainPEM), keyPEM, ac, dir, by, true, &activeAtStart)
	if err != nil {
		fail(fmt.Errorf("saving the certificate: %w", err))
		return
	}
	if activated {
		l.add("success", "The certificate is saved and the server uses it now.")
	} else {
		l.add("warning", "The certificate is saved but not in use: an administrator chose another certificate while the order ran. "+
			"Make it the active one under Earlier certificates if it should replace theirs.")
	}
	s.refreshARI(context.WithoutCancel(ctx), certID, ac.Leaf, dir)
	s.finish(id, "succeeded", "", certID)
	s.a.LogActivity(context.Background(), app.Activity{Kind: "https.certificate_issued", Severity: "success",
		Message: fmt.Sprintf("HTTPS certificate %s for %s from %s (valid until %s)", map[bool]string{true: "renewed", false: "issued"}[kind == KindRenew],
			strings.Join(cfg.Names, ", "), ca, ac.Leaf.NotAfter.UTC().Format("2006-01-02"))})
	if kind == KindRenew {
		s.clearNotice()
	}
}

// solver returns the challenge solver for the configured check.
func (s *Service) solver(ctx context.Context, cfg Config, l *orderLog) (acmez.Solver, error) {
	switch cfg.Challenge {
	case ChallengeALPN:
		return alpnSolver{s: s}, nil
	case ChallengeDNS:
		p, err := s.DNSProvider(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return &dnsSolver{s: s, provider: p, log: l.add}, nil
	}
	return httpSolver{s: s}, nil
}

// account returns the ACME account for the directory, creating it the first time.
func (s *Service) account(ctx context.Context, client *acmez.Client, dir string, cfg Config, l *orderLog) (acme.Account, error) {
	var contact []string
	if cfg.Email != "" {
		contact = []string{"mailto:" + cfg.Email}
	}
	var email, location string
	var keyEnc []byte
	err := s.a.DB.QueryRow(ctx, `select email, location, key_enc from acme_accounts where directory = $1`, dir).Scan(&email, &location, &keyEnc)
	if err == nil {
		keyPEM, err := s.a.Vault.Open(keyEnc)
		if err != nil {
			return acme.Account{}, fmt.Errorf("opening the ACME account key: %w", err)
		}
		key, err := keyFromPEM(keyPEM)
		if err != nil {
			return acme.Account{}, fmt.Errorf("reading the ACME account key: %w", err)
		}
		acct := acme.Account{Location: location, PrivateKey: key, Contact: contact}
		got, err := client.GetAccount(ctx, acct)
		if err == nil && got.Status == acme.StatusValid {
			got.PrivateKey = key
			if email != cfg.Email {
				got.Contact = contact
				if upd, err := client.UpdateAccount(ctx, got); err == nil {
					got = upd
					got.PrivateKey = key
					_, _ = s.a.DB.Exec(ctx, `update acme_accounts set email = $2 where directory = $1`, dir, cfg.Email)
				} else {
					l.add("warning", "Could not change the account's contact email: "+err.Error())
				}
			}
			return got, nil
		}
		// The CA no longer knows the account (or deactivated it): make a new one below.
		l.add("warning", "The saved ACME account is not valid at the CA any more; creating a new one.")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return acme.Account{}, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return acme.Account{}, err
	}
	acct := acme.Account{Contact: contact, TermsOfServiceAgreed: cfg.TOSAgreed, PrivateKey: key}
	if cfg.CA == "custom" && cfg.EABKeyID != "" {
		mac, err := s.a.GetSecret(ctx, eabHMACKey)
		if err != nil {
			return acme.Account{}, err
		}
		if err := acct.SetExternalAccountBinding(ctx, client.Client, acme.EAB{KeyID: cfg.EABKeyID, MACKey: mac}); err != nil {
			return acme.Account{}, fmt.Errorf("External Account Binding: %w", err)
		}
	}
	created, err := client.NewAccount(ctx, acct)
	if err != nil {
		return acme.Account{}, fmt.Errorf("creating the ACME account: %w", err)
	}
	created.PrivateKey = key
	keyPEM, err := keyToPEM(key)
	if err != nil {
		return acme.Account{}, err
	}
	enc, err := s.a.Vault.Seal(keyPEM)
	if err != nil {
		return acme.Account{}, err
	}
	_, err = s.a.DB.Exec(ctx, `insert into acme_accounts(directory, email, location, key_enc) values($1, $2, $3, $4)
		on conflict (directory) do update set email = excluded.email, location = excluded.location, key_enc = excluded.key_enc, created_at = now()`,
		dir, cfg.Email, created.Location, enc)
	if err != nil {
		return acme.Account{}, err
	}
	l.add("info", "Created an ACME account at "+caName(dir)+".")
	return created, nil
}

// activeLock serializes changes to which certificate is active (transaction-level advisory lock).
const activeLock = `select pg_advisory_xact_lock(hashtext('kajigger.tls_active'))`

// activeID returns the id of the active certificate, 0 when there is none.
func (s *Service) activeID(ctx context.Context) (int64, error) {
	var id int64
	err := s.a.DB.QueryRow(ctx, `select coalesce(max(id), 0) from tls_certificates where active`).Scan(&id)
	return id, err
}

// store saves a certificate and, when activate is set, makes it the one the server serves. With expect, it activates
// only while the active certificate is still *expect (0: none), so an order that finishes after an administrator chose
// another certificate does not replace theirs; it reports whether it activated.
func (s *Service) store(ctx context.Context, source, chainPEM, keyPEM string, ac *activeCert, dir string, by *int64, activate bool,
	expect *int64) (int64, bool, error) {
	enc, err := s.a.Vault.Seal(keyPEM)
	if err != nil {
		return 0, false, err
	}
	names := certNames(ac.Leaf)
	var id int64
	err = pgx.BeginFunc(ctx, s.a.DB, func(tx pgx.Tx) error {
		if activate {
			if _, err := tx.Exec(ctx, activeLock); err != nil {
				return err
			}
			if expect != nil {
				var cur int64
				if err := tx.QueryRow(ctx, `select coalesce(max(id), 0) from tls_certificates where active`).Scan(&cur); err != nil {
					return err
				}
				activate = cur == *expect
			}
		}
		if activate {
			if _, err := tx.Exec(ctx, `update tls_certificates set active = false, retired_at = now() where active`); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, `insert into tls_certificates(source, names, issuer, serial, not_before, not_after, chain_pem, key_enc,
			directory, active, created_by) values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) returning id`,
			source, names, issuerName(ac.Leaf), serialHex(ac.Leaf), ac.Leaf.NotBefore, ac.Leaf.NotAfter, chainPEM, enc, dir, activate, by).Scan(&id)
	})
	if err != nil {
		return 0, false, err
	}
	if activate {
		if err := s.loadActive(ctx); err != nil {
			slog.Warn("https: load the new certificate", "err", err)
		}
	}
	return id, activate, nil
}

// issuedBy returns the ACME directory that issued a stored certificate ("" for uploaded ones).
func (s *Service) issuedBy(ctx context.Context, id int64) string {
	var dir string
	_ = s.a.DB.QueryRow(ctx, `select directory from tls_certificates where id = $1`, id).Scan(&dir)
	return dir
}

// sharesName reports whether the certificate names at least one of names exactly.
func sharesName(leaf *x509.Certificate, names []string) bool {
	for _, n := range names {
		for _, d := range leaf.DNSNames {
			if strings.EqualFold(n, d) {
				return true
			}
		}
	}
	return false
}

// uncovered returns the first of names the certificate is not valid for ("" when it covers them all). A wildcard
// name is checked with a host name under it.
func uncovered(leaf *x509.Certificate, names []string) string {
	for _, n := range names {
		host := n
		if strings.HasPrefix(n, "*.") {
			host = "kajigger-check." + n[2:]
		}
		if err := leaf.VerifyHostname(host); err != nil {
			return n
		}
	}
	return ""
}

func certNames(leaf *x509.Certificate) []string {
	names := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 && leaf.Subject.CommonName != "" {
		names = append(names, leaf.Subject.CommonName)
	}
	return names
}

func issuerName(leaf *x509.Certificate) string {
	parts := []string{}
	if leaf.Issuer.CommonName != "" {
		parts = append(parts, leaf.Issuer.CommonName)
	}
	if len(leaf.Issuer.Organization) > 0 {
		parts = append(parts, leaf.Issuer.Organization[0])
	}
	return strings.Join(parts, ", ")
}

func serialHex(leaf *x509.Certificate) string { return hex.EncodeToString(leaf.SerialNumber.Bytes()) }

// fingerprint is the SHA-256 of the leaf certificate, as browsers show it.
func fingerprint(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// explain turns an ACME or network error into a sentence an administrator can act on.
func explain(err error, challenge, ca string) string {
	var p acme.Problem
	if !errors.As(err, &p) {
		if errors.Is(err, context.DeadlineExceeded) {
			return "The CA did not answer in time. Try again later."
		}
		return capitalize(err.Error())
	}
	detail := strings.TrimSpace(p.Detail)
	for _, sp := range p.Subproblems {
		if sp.Detail != "" {
			detail += " " + sp.Identifier.Value + ": " + sp.Detail
		}
	}
	hint := ""
	switch p.Type {
	case acme.ProblemTypeCAA:
		hint = "The name's CAA records in DNS do not allow " + ca + " to issue for it. Add a CAA record for the CA, or remove the restriction."
	case acme.ProblemTypeDNS:
		hint = "The CA could not look up the name in DNS. Check that the name exists and its DNS servers answer."
	case acme.ProblemTypeConnection, acme.ProblemTypeTLS:
		switch challenge {
		case ChallengeHTTP:
			hint = "The CA could not reach this server on port 80. Forward port 80 to it (KAJIGGER_PORT=80 in .env) and allow it through the firewall, or use another check."
		case ChallengeALPN:
			hint = "The CA could not reach this server on port 443. Forward port 443 to it (KAJIGGER_HTTPS_PORT=443 in .env) and allow it through the firewall, or use another check."
		default:
			hint = "The CA could not connect to check the name."
		}
	case acme.ProblemTypeUnauthorized, acme.ProblemTypeIncorrectResponse:
		switch challenge {
		case ChallengeDNS:
			hint = "The CA did not find the right TXT record. Check that the Cloudflare zone is the one the name's DNS really uses."
		default:
			hint = "The CA reached a server that did not give the right answer. Check that the name points to this server and nothing in front of it (another web server, a proxy) answers instead."
		}
	case acme.ProblemTypeRateLimited:
		hint = ca + " is limiting requests for this name or account. Wait for the time it gives before trying again; use Test run to try settings without counting against the limit."
	case acme.ProblemTypeRejectedIdentifier, acme.ProblemTypeUnsupportedIdentifier:
		hint = ca + " will not issue a certificate for this name."
	case acme.ProblemTypeExternalAccountRequired:
		hint = ca + " needs External Account Binding: enter the key ID and MAC key it gave you under Advanced."
	case acme.ProblemTypeUserActionRequired:
		hint = ca + " needs you to act first (usually to agree to new terms of service)."
		if p.Instance != "" {
			hint += " See " + p.Instance
		}
	case acme.ProblemTypeInvalidContact, acme.ProblemTypeUnsupportedContact:
		hint = ca + " does not accept the contact email address. Change it or leave it empty."
	}
	if hint == "" {
		return capitalize(strings.TrimSpace(ca + " refused: " + detail))
	}
	if detail != "" {
		return hint + " (" + ca + ": " + detail + ")"
	}
	return hint
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func kindNoun(kind string) string {
	switch kind {
	case KindRenew:
		return "renewal"
	case KindTest:
		return "test run"
	}
	return "order"
}

func challengeLabel(c string) string {
	switch c {
	case ChallengeALPN:
		return "checked over port 443"
	case ChallengeDNS:
		return "checked with a DNS record"
	}
	return "checked over port 80"
}

// clip makes text safe to store: at most n bytes, cut at a character boundary.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	for n > 0 && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n] + "..."
}

// logHandler copies the ACME client's own log lines into the order log as details.
type logHandler struct {
	l     *orderLog
	attrs []slog.Attr
}

func (h *logHandler) Enabled(_ context.Context, lvl slog.Level) bool { return lvl >= slog.LevelInfo }

func (h *logHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	add := func(a slog.Attr) bool {
		switch a.Key {
		case "identifier", "challenge_type", "challenge", "problem", "error", "order", "status":
			fmt.Fprintf(&b, " %s=%v", a.Key, a.Value.Resolve())
		}
		return true
	}
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(add)
	level := "detail"
	if r.Level >= slog.LevelWarn {
		level = "warning"
	}
	h.l.add(level, b.String())
	return nil
}

func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &logHandler{l: h.l, attrs: append(append([]slog.Attr{}, h.attrs...), attrs...)}
}

func (h *logHandler) WithGroup(string) slog.Handler { return h }

// pemCerts splits a PEM bundle into certificates.
func pemCerts(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out
		}
		if block.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
}
