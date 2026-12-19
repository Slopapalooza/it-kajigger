package tlscert

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Mount registers the administrators' API under /system/https (administrators only, like the rest of /system).
func Mount(priv chi.Router, s *Service) {
	admin := priv.With(auth.RequireAdmin)
	h := httpx.H
	admin.Get("/system/https", h(s.getStatus))
	admin.Get("/system/https/problem", h(s.getProblem))
	admin.Put("/system/https/config", h(s.putConfig))
	admin.Post("/system/https/preflight", h(s.postPreflight))
	admin.Post("/system/https/orders", h(s.postOrder))
	admin.Get("/system/https/orders/{id}", h(s.getOrder))
	admin.Post("/system/https/orders/{id}/cancel", h(s.cancelOrder))
	admin.Post("/system/https/upload", h(s.postUpload))
	admin.Post("/system/https/self-signed", h(s.postSelfSigned))
	admin.Get("/system/https/certificates/{id}/download", h(s.downloadCert))
	admin.Post("/system/https/certificates/{id}/activate", h(s.activateCert))
	admin.Delete("/system/https/certificates/{id}", h(s.deleteCert))
	admin.Post("/system/https/switch", h(s.postSwitch))
}

type certOut struct {
	ID          int64      `json:"id"`
	Source      string     `json:"source"`
	Names       []string   `json:"names"`
	Issuer      string     `json:"issuer"`
	CA          string     `json:"ca"`
	Serial      string     `json:"serial"`
	NotBefore   time.Time  `json:"not_before"`
	NotAfter    time.Time  `json:"not_after"`
	Active      bool       `json:"active"`
	CreatedAt   time.Time  `json:"created_at"`
	RetiredAt   *time.Time `json:"retired_at"`
	RenewAt     *time.Time `json:"renew_at,omitempty"`
	ARIStart    *time.Time `json:"ari_start,omitempty"`
	ARIEnd      *time.Time `json:"ari_end,omitempty"`
	ARIInfo     string     `json:"ari_explanation,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
}

type orderOut struct {
	ID            int64      `json:"id"`
	Kind          string     `json:"kind"`
	Status        string     `json:"status"`
	Names         []string   `json:"names"`
	Challenge     string     `json:"challenge"`
	CA            string     `json:"ca"`
	Error         string     `json:"error"`
	CertificateID *int64     `json:"certificate_id"`
	StartedBy     string     `json:"started_by"`
	CreatedAt     time.Time  `json:"created_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	Log           []step     `json:"log,omitempty"`
}

type problem struct {
	Severity string `json:"severity"` // warning, error
	Message  string `json:"message"`
}

// agentStats says which address agents use, so the page can show how the move to https is going.
type agentStats struct {
	Total int `json:"total"`
	// Current: agents configured with the server address. Other: another address (plain http, or a different
	// name). Old: agents that do not report their address (before 0.1.26) and so cannot move on their own.
	Current      int `json:"current"`
	Other        int `json:"other"`
	OtherOffline int `json:"other_offline"`
	Old          int `json:"old"`
}

// integration is something outside IT-Kajigger that was given the server address and has to be told the new one.
type integration struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Path   string `json:"path"`
}

func (s *Service) getStatus(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return err
	}
	cfTok, err := s.a.GetSecret(ctx, cfTokenKey)
	if err != nil {
		return err
	}
	eab, err := s.a.GetSecret(ctx, eabHMACKey)
	if err != nil {
		return err
	}
	row, err := s.activeRow(ctx)
	if err != nil {
		return err
	}
	certs, err := s.listCerts(ctx)
	if err != nil {
		return err
	}
	orders, err := s.listOrders(ctx, 10)
	if err != nil {
		return err
	}
	var running *int64
	for _, o := range orders {
		if o.Status == "running" {
			id := o.ID
			running = &id
		}
	}
	var active *certOut
	for i := range certs {
		if certs[i].Active {
			c := certs[i]
			if row != nil {
				ra := row.renewAt()
				if row.Source == "acme" {
					c.RenewAt = &ra
				}
				c.ARIStart, c.ARIEnd, c.ARIInfo = row.ARIStart, row.ARIEnd, row.ARIExplanation
			}
			if ac := s.active.Load(); ac != nil && ac.ID == c.ID {
				c.Fingerprint = fingerprint(ac.Leaf)
			}
			active = &c
		}
	}
	agents, err := s.agentStats(ctx)
	if err != nil {
		return err
	}
	addr := s.a.PublicURL()
	terms := ""
	if cfg.CA != "custom" {
		terms = "https://letsencrypt.org/repository/"
	}
	httpx.OK(w, map[string]any{
		"config": cfg, "has_cloudflare_token": cfTok != "", "has_eab_hmac": eab != "",
		"address": map[string]any{"current": addr, "environment": s.a.Cfg.PublicURL, "overridden": s.a.AddressOverridden(),
			"https": strings.HasPrefix(addr, "https://"), "host": hostOf(addr)},
		"listener": map[string]any{"tls_listen": s.a.Cfg.TLSListen, "published_http_port": s.a.Cfg.PublishedHTTPPort,
			"published_https_port": s.a.Cfg.PublishedHTTPSPort},
		"request":     map[string]any{"https": httpx.RequestIsHTTPS(r), "direct_tls": r.TLS != nil, "host": hostOnly(r.Host)},
		"certificate": active, "certificates": certs, "orders": orders, "running_order": running,
		"agents": agents, "remote": s.remoteKeyState(cfg, time.Now()), "problem": s.problem(ctx, cfg, row), "integrations": s.integrations(ctx),
		"ca":    map[string]any{"name": caName(cfg.directory()), "directory": cfg.directory(), "test_directory": cfg.testDirectory(), "terms_url": terms},
		"ready": cfg.readyToOrder(cfTok != "", eab != ""),
	})
	return nil
}

func (s *Service) getProblem(w http.ResponseWriter, r *http.Request) error {
	row, err := s.activeRow(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"problem": s.problem(r.Context(), s.Config(), row)})
	return nil
}

// problem is what the banner and the page's status card warn about; nil when all is well (or HTTPS is not used).
// A certificate error comes first, then HTTPS only refusing ITKJ Remote, then a certificate warning.
func (s *Service) problem(ctx context.Context, cfg Config, row *certRow) *problem {
	cp := s.certProblem(ctx, cfg, row)
	if cp != nil && cp.Severity == "error" {
		return cp
	}
	if rp := s.remoteKeyProblem(cfg, time.Now()); rp != nil {
		return rp
	}
	return cp
}

func (s *Service) certProblem(ctx context.Context, cfg Config, row *certRow) *problem {
	addr := s.a.PublicURL()
	switched := cfg.Redirect && strings.HasPrefix(addr, "https://")
	if row == nil {
		if switched {
			return &problem{"error", "The server address is https, but there is no certificate: browsers and agents cannot connect over https."}
		}
		return nil
	}
	now := time.Now()
	day := func(t time.Time) string { return t.UTC().Format("Jan 2, 2006") }
	if now.After(row.NotAfter) {
		return &problem{"error", fmt.Sprintf("The HTTPS certificate expired on %s.", day(row.NotAfter))}
	}
	if hosts, err := s.hostsInUse(ctx, cfg); err == nil {
		if leaf := s.active.Load(); leaf != nil {
			if h := uncovered(leaf.Leaf, hosts); h != "" {
				return &problem{"error", fmt.Sprintf("The certificate does not cover %s, which browsers and agents connect to.", h)}
			}
		}
	}
	var lastErr string
	var failed int
	_ = s.a.DB.QueryRow(ctx, `select count(*), coalesce((array_agg(error order by created_at desc))[1], '') from tls_orders
		where kind = 'renew' and status = 'failed' and created_at > $1`, row.CreatedAt).Scan(&failed, &lastErr)
	left := row.NotAfter.Sub(now)
	life := row.NotAfter.Sub(row.NotBefore)
	if row.Source == "acme" {
		if failed > 0 {
			sev := "warning"
			if left < life/6 {
				sev = "error"
			}
			return &problem{sev, fmt.Sprintf("Renewing the certificate failed (%d %s): %s The current certificate is valid until %s.",
				failed, map[bool]string{true: "attempt", false: "attempts"}[failed == 1], strings.TrimSuffix(lastErr, ".")+".", day(row.NotAfter))}
		}
		if !cfg.AutoRenew && left < life/3 {
			return &problem{"warning", fmt.Sprintf("Automatic renewal is off and the certificate expires on %s.", day(row.NotAfter))}
		}
		return nil
	}
	if left < 14*24*time.Hour {
		if row.Source == "self_signed" {
			return &problem{"warning", fmt.Sprintf("The self-signed certificate expires on %s. Create a new one and install it on the devices again, or order one from Let's Encrypt.", day(row.NotAfter))}
		}
		return &problem{"warning", fmt.Sprintf("The uploaded certificate expires on %s. Upload its replacement, or order one from Let's Encrypt.", day(row.NotAfter))}
	}
	return nil
}

func (s *Service) listCerts(ctx context.Context) ([]certOut, error) {
	rows, err := s.a.DB.Query(ctx, `select id, source, names, issuer, directory, serial, not_before, not_after, active, created_at, retired_at
		from tls_certificates order by active desc, created_at desc limit 10`)
	if err != nil {
		return nil, err
	}
	out := []certOut{}
	for rows.Next() {
		var c certOut
		var dir string
		if err := rows.Scan(&c.ID, &c.Source, &c.Names, &c.Issuer, &dir, &c.Serial, &c.NotBefore, &c.NotAfter, &c.Active, &c.CreatedAt, &c.RetiredAt); err != nil {
			rows.Close()
			return nil, err
		}
		if dir != "" {
			c.CA = caName(dir)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Service) listOrders(ctx context.Context, limit int) ([]orderOut, error) {
	rows, err := s.a.DB.Query(ctx, `select id, kind, status, names, challenge, directory, error, certificate_id, started_by_name, created_at, finished_at
		from tls_orders order by created_at desc limit $1`, limit)
	if err != nil {
		return nil, err
	}
	out := []orderOut{}
	for rows.Next() {
		var o orderOut
		var dir string
		if err := rows.Scan(&o.ID, &o.Kind, &o.Status, &o.Names, &o.Challenge, &dir, &o.Error, &o.CertificateID, &o.StartedBy, &o.CreatedAt, &o.FinishedAt); err != nil {
			rows.Close()
			return nil, err
		}
		o.CA = caName(dir)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Service) agentStats(ctx context.Context) (agentStats, error) {
	var st agentStats
	addr := s.a.PublicURL()
	err := s.a.DB.QueryRow(ctx, `select count(*),
			count(*) filter (where agent_server_url = $1),
			count(*) filter (where agent_server_url <> '' and agent_server_url <> $1),
			count(*) filter (where agent_server_url <> '' and agent_server_url <> $1 and not online),
			count(*) filter (where agent_server_url = '')
		from devices where approval = 'approved'`, addr).Scan(&st.Total, &st.Current, &st.Other, &st.OtherOffline, &st.Old)
	return st, err
}

// hostsInUse returns the host names browsers and agents reach the https listener by: the server address while it
// is switched to https, and each address agents were moved to that an approved agent still uses.
func (s *Service) hostsInUse(ctx context.Context, cfg Config) ([]string, error) {
	var hosts []string
	add := func(h string) {
		if h != "" && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	if addr := s.a.PublicURL(); cfg.Redirect && strings.HasPrefix(addr, "https://") {
		add(hostOf(addr))
	}
	if len(cfg.MovedTo) == 0 {
		return hosts, nil
	}
	rows, err := s.a.DB.Query(ctx, `select distinct agent_server_url from devices where approval = 'approved' and agent_server_url = any($1)`, cfg.MovedTo)
	if err != nil {
		return nil, err
	}
	urls, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, u := range urls {
		add(hostOf(u))
	}
	return hosts, nil
}

// checkReplacement refuses a certificate that would cut off browsers or agents if it replaced the one in use: one
// that does not cover a host name in use, or that does not lead to a trusted root (unless the administrator
// confirmed that, and HSTS is off: with HSTS, browsers give no way past a certificate warning).
func (s *Service) checkReplacement(ctx context.Context, certs []*x509.Certificate, allowUntrusted bool) error {
	if len(certs) == 0 {
		return httpx.BadRequest("This certificate could not be read.")
	}
	cfg := s.Config()
	hosts, err := s.hostsInUse(ctx, cfg)
	if err != nil {
		return err
	}
	if h := uncovered(certs[0], hosts); h != "" {
		return httpx.BadRequest("This certificate does not cover " + h + ", which browsers and agents connect to, so they would refuse it.")
	}
	problem := trustProblem(certs)
	switch {
	case problem == "":
		return nil
	case cfg.HSTS:
		return httpx.BadRequest("This certificate " + problem + ". HSTS is on, so browsers would refuse it with no way past the warning.")
	case !allowUntrusted:
		return &httpx.Error{Status: http.StatusConflict, Code: "untrusted_certificate",
			Message: "This certificate " + problem + ". Browsers and agents refuse it unless its root certificate is installed on every device."}
	}
	return nil
}

// namesCover reports whether a certificate for names would cover host (a wildcard covers one label).
func namesCover(names []string, host string) bool {
	for _, n := range names {
		if n == host {
			return true
		}
		if rest, ok := strings.CutPrefix(n, "*."); ok {
			if _, parent, found := strings.Cut(host, "."); found && parent == rest {
				return true
			}
		}
	}
	return false
}

// isolatedBehind names the approved devices that are isolated (or about to be) and do not use the server's address.
func (s *Service) isolatedBehind(ctx context.Context) ([]string, error) {
	rows, err := s.a.DB.Query(ctx, `select coalesce(display_name, hostname) as n from devices where approval = 'approved'
		and (isolation_desired or isolation_actual) and agent_server_url <> $1 order by n limit 11`, s.a.PublicURL())
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	if len(names) > 10 {
		names = append(names[:10], "and more")
	}
	return names, nil
}

// integrations lists what was given the current address and needs the new one after a switch.
func (s *Service) integrations(ctx context.Context) []integration {
	out := []integration{}
	var sso struct {
		Enabled bool `json:"enabled"`
	}
	if ok, _ := s.a.GetSetting(ctx, "sso", &sso); ok && sso.Enabled {
		out = append(out, integration{"Single sign-on", "Change the redirect URI registered with your identity provider.", "/admin/sso"})
	}
	if key, _ := s.a.GetSecret(ctx, "stripe.secret_key"); key != "" {
		out = append(out, integration{"Stripe", "Change the webhook endpoint in the Stripe dashboard.", "/admin/billing/receivables"})
	}
	var acc struct {
		Provider string `json:"provider"`
	}
	if ok, _ := s.a.GetSetting(ctx, "accounting", &acc); ok {
		switch acc.Provider {
		case "qbo", "xero":
			out = append(out, integration{map[string]string{"qbo": "QuickBooks Online", "xero": "Xero"}[acc.Provider],
				"Change the redirect URI in the app's developer settings, then connect again.", "/admin/accounting"})
		case "qbd":
			out = append(out, integration{"QuickBooks Desktop", "Download the Web Connector file again and add it to the Web Connector.", "/admin/accounting"})
		}
	}
	var hooks int
	_ = s.a.DB.QueryRow(ctx, `select count(*) from backup_monitors where webhook_enabled`).Scan(&hooks)
	if hooks > 0 {
		out = append(out, integration{"Backup monitoring", fmt.Sprintf("Change the webhook address in the backup product for %d %s.", hooks,
			map[bool]string{true: "monitor", false: "monitors"}[hooks == 1]), "/admin/backups"})
	}
	return out
}

type configIn struct {
	Names           []string `json:"names"`
	Challenge       *string  `json:"challenge"`
	CA              *string  `json:"ca"`
	Directory       *string  `json:"directory"`
	EABKeyID        *string  `json:"eab_key_id"`
	Email           *string  `json:"email"`
	Profile         *string  `json:"profile"`
	TOSAgreed       *bool    `json:"tos_agreed"`
	AutoRenew       *bool    `json:"auto_renew"`
	HTTPSOnly       *bool    `json:"https_only"`
	HSTS            *bool    `json:"hsts"`
	CloudflareToken *string  `json:"cloudflare_token"` // nil keeps it; "" removes it
	EABHMAC         *string  `json:"eab_hmac"`
}

func (s *Service) putConfig(w http.ResponseWriter, r *http.Request) error {
	var in configIn
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return err
	}
	before := cfg
	if in.Names != nil {
		cfg.Names = normalizeNames(in.Names)
	}
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	set(&cfg.Challenge, in.Challenge)
	set(&cfg.CA, in.CA)
	set(&cfg.Directory, in.Directory)
	set(&cfg.EABKeyID, in.EABKeyID)
	set(&cfg.Email, in.Email)
	set(&cfg.Profile, in.Profile)
	for _, b := range []struct {
		dst *bool
		v   *bool
	}{{&cfg.TOSAgreed, in.TOSAgreed}, {&cfg.AutoRenew, in.AutoRenew}, {&cfg.HTTPSOnly, in.HTTPSOnly}, {&cfg.HSTS, in.HSTS}} {
		if b.v != nil {
			*b.dst = *b.v
		}
	}
	if in.Challenge != nil && *in.Challenge != ChallengeHTTP && *in.Challenge != ChallengeALPN && *in.Challenge != ChallengeDNS {
		return httpx.BadRequest("unknown check: " + *in.Challenge)
	}
	if in.CA != nil && *in.CA != "letsencrypt" && *in.CA != "custom" {
		return httpx.BadRequest("unknown CA: " + *in.CA)
	}
	cfg.normalize()
	if err := cfg.validate(); err != nil {
		return httpx.BadRequest(capitalize(err.Error()) + ".")
	}
	if !cfg.Redirect {
		cfg.HTTPSOnly, cfg.HSTS = false, false
	}
	// An isolated device can reach only the address it uses, so it cannot move until the isolation ends. Refusing
	// that address would leave it unreachable, with no way to end the isolation from here.
	if cfg.HTTPSOnly && !before.HTTPSOnly {
		names, err := s.isolatedBehind(ctx)
		if err != nil {
			return err
		}
		if len(names) > 0 {
			return httpx.BadRequest("These isolated devices still use the plain http address and cannot move until their isolation ends: " +
				strings.Join(names, ", ") + ". End their isolation (or wait until they move), then turn on HTTPS only.")
		}
	}
	// While the server address is https, its host name must stay the certificate's first name: a renewal for a
	// different name would leave browsers and agents with a certificate that does not match.
	if cfg.Redirect && strings.HasPrefix(s.a.PublicURL(), "https://") && len(cfg.Names) > 0 && cfg.Names[0] != hostOf(s.a.PublicURL()) {
		return httpx.BadRequest("The server's address is " + s.a.PublicURL() + ", so the first name must stay " + hostOf(s.a.PublicURL()) +
			". To use another name, switch back to http first.")
	}
	// Agents that moved to an https address stay there, even after a switch back to http: renewals must keep
	// covering it.
	if in.Names != nil {
		hosts, err := s.hostsInUse(ctx, cfg)
		if err != nil {
			return err
		}
		for _, h := range hosts {
			if !namesCover(cfg.Names, h) {
				return httpx.BadRequest("Agents connect to " + h + ", so the names must include it: a certificate without it would cut them off.")
			}
		}
	}
	if in.CloudflareToken != nil {
		tok := strings.TrimSpace(*in.CloudflareToken)
		if len(tok) > 200 || strings.ContainsAny(tok, " \t\r\n") {
			return httpx.BadRequest("That is not a Cloudflare API token.")
		}
		if err := s.a.SetSecret(ctx, cfTokenKey, tok); err != nil {
			return err
		}
	}
	if in.EABHMAC != nil {
		mac := strings.TrimSpace(*in.EABHMAC)
		if mac != "" {
			if _, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(mac, "=")); err != nil {
				return httpx.BadRequest("The MAC key must be the base64url text the CA gave you.")
			}
			mac = strings.TrimRight(mac, "=")
		}
		if err := s.a.SetSecret(ctx, eabHMACKey, mac); err != nil {
			return err
		}
	}
	if err := s.a.SetSetting(ctx, configKey, cfg); err != nil {
		return err
	}
	s.cfg.Store(&cfg)
	s.a.Audit(r, "update", "https_config", "", 0, configSummary(before, cfg, in))
	return s.getStatus(w, r)
}

// configSummary describes a settings change for the audit log, without secrets.
func configSummary(before, after Config, in configIn) string {
	var parts []string
	if strings.Join(before.Names, ",") != strings.Join(after.Names, ",") {
		parts = append(parts, "names "+strings.Join(after.Names, ", "))
	}
	if before.Challenge != after.Challenge {
		parts = append(parts, "check "+after.Challenge)
	}
	if before.directory() != after.directory() {
		parts = append(parts, "CA "+after.directory())
	}
	if before.AutoRenew != after.AutoRenew {
		parts = append(parts, fmt.Sprintf("automatic renewal %v", onOff(after.AutoRenew)))
	}
	if before.HTTPSOnly != after.HTTPSOnly {
		parts = append(parts, fmt.Sprintf("HTTPS only %v", onOff(after.HTTPSOnly)))
	}
	if before.HSTS != after.HSTS {
		parts = append(parts, fmt.Sprintf("HSTS %v", onOff(after.HSTS)))
	}
	if !before.TOSAgreed && after.TOSAgreed {
		parts = append(parts, "agreed to the CA's terms of service")
	}
	if in.CloudflareToken != nil {
		parts = append(parts, map[bool]string{true: "removed the Cloudflare token", false: "saved a Cloudflare token"}[strings.TrimSpace(*in.CloudflareToken) == ""])
	}
	if in.EABHMAC != nil {
		parts = append(parts, "changed the EAB MAC key")
	}
	if len(parts) == 0 {
		return "Saved the HTTPS settings"
	}
	return "HTTPS settings: " + strings.Join(parts, "; ")
}

func onOff(b bool) string { return map[bool]string{true: "on", false: "off"}[b] }

func (s *Service) postPreflight(w http.ResponseWriter, r *http.Request) error {
	cfg, err := s.loadConfig(r.Context())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	httpx.OK(w, map[string]any{"checks": s.preflight(ctx, cfg)})
	return nil
}

func (s *Service) postOrder(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Test bool `json:"test"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	u := auth.From(r.Context())
	kind := KindOrder
	if in.Test {
		kind = KindTest
	}
	id, err := s.StartOrder(r.Context(), kind, &Starter{ID: u.ID, Name: u.Name})
	if errors.Is(err, errOrderRunning) {
		return httpx.Conflict(capitalize(err.Error()) + ".")
	}
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he
		}
		if strings.HasPrefix(err.Error(), "Enter") || strings.HasPrefix(err.Error(), "Agree") {
			return httpx.BadRequest(err.Error())
		}
		return httpx.BadRequest(capitalize(err.Error()) + ".")
	}
	cfg := s.Config()
	s.a.Audit(r, map[bool]string{true: "test", false: "order"}[in.Test], "https_certificate", id, 0,
		fmt.Sprintf("Started a certificate %s for %s", kindNoun(kind), strings.Join(cfg.Names, ", ")))
	httpx.JSON(w, http.StatusAccepted, map[string]any{"id": id})
	return nil
}

func (s *Service) getOrder(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var o orderOut
	var dir string
	var log []byte
	err = s.a.DB.QueryRow(r.Context(), `select id, kind, status, names, challenge, directory, error, certificate_id, started_by_name, created_at,
		finished_at, log from tls_orders where id = $1`, id).Scan(&o.ID, &o.Kind, &o.Status, &o.Names, &o.Challenge, &dir, &o.Error,
		&o.CertificateID, &o.StartedBy, &o.CreatedAt, &o.FinishedAt, &log)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("order")
	}
	if err != nil {
		return err
	}
	o.CA = caName(dir)
	o.Log = []step{}
	_ = json.Unmarshal(log, &o.Log)
	httpx.OK(w, o)
	return nil
}

func (s *Service) cancelOrder(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	tag, err := s.a.DB.Exec(r.Context(), `update tls_orders set status = 'canceled', error = 'Canceled.', finished_at = now()
		where id = $1 and status = 'running'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.Conflict("This order is not running.")
	}
	// The order stops here if it runs in this process; elsewhere, it sees the canceled row before saving anything.
	s.CancelOrder(id)
	s.a.Audit(r, "cancel", "https_certificate", id, 0, "Canceled a certificate order")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (s *Service) postUpload(w http.ResponseWriter, r *http.Request) error {
	var in uploadInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	chain, key, ac, err := parseUpload(in)
	if err != nil {
		return httpx.BadRequest(capitalize(err.Error()) + ".")
	}
	if err := s.checkReplacement(r.Context(), pemCerts([]byte(chain)), in.AllowUntrusted); err != nil {
		return err
	}
	u := auth.From(r.Context())
	id, _, err := s.store(r.Context(), "upload", chain, key, ac, "", &u.ID, true, nil)
	if err != nil {
		return err
	}
	s.a.Audit(r, "upload", "https_certificate", id, 0, fmt.Sprintf("Uploaded an HTTPS certificate for %s (valid until %s)",
		strings.Join(certNames(ac.Leaf), ", "), ac.Leaf.NotAfter.UTC().Format("2006-01-02")))
	return s.getStatus(w, r)
}

func (s *Service) activateCert(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var chain string
	var notAfter time.Time
	err = s.a.DB.QueryRow(ctx, `select chain_pem, not_after from tls_certificates where id = $1`, id).Scan(&chain, &notAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("certificate")
	}
	if err != nil {
		return err
	}
	if time.Now().After(notAfter) {
		return httpx.BadRequest("This certificate has expired.")
	}
	var in struct {
		AllowUntrusted bool `json:"allow_untrusted"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	if err := s.checkReplacement(ctx, pemCerts([]byte(chain)), in.AllowUntrusted); err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, s.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, activeLock); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update tls_certificates set active = false, retired_at = now() where active and id <> $1`, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update tls_certificates set active = true, retired_at = null where id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	if err := s.loadActive(ctx); err != nil {
		return err
	}
	s.a.Audit(r, "activate", "https_certificate", id, 0, "Made an earlier HTTPS certificate the active one")
	return s.getStatus(w, r)
}

func (s *Service) deleteCert(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	tag, err := s.a.DB.Exec(r.Context(), `delete from tls_certificates where id = $1 and not active`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.BadRequest("Only a certificate that is not in use can be deleted.")
	}
	s.a.Audit(r, "delete", "https_certificate", id, 0, "Deleted an HTTPS certificate that was not in use")
	return s.getStatus(w, r)
}

// postSwitch moves the server address to https (or back to the address in .env).
//
// Switching to https is only possible from a page opened over https at the new address: that shows the
// administrator's own browser reaches the server there. It does not prove the certificate is trusted (a browser
// lets people click past a warning), so uploads are checked against the system's trusted roots as well. Agents
// follow on their own (they test the new address before they use it).
func (s *Service) postSwitch(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		To string `json:"to"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return err
	}
	switch in.To {
	case "https":
		if len(cfg.Names) == 0 {
			return httpx.BadRequest("Get a certificate first.")
		}
		name := cfg.Names[0]
		ac := s.active.Load()
		if ac == nil {
			return httpx.BadRequest("Get a certificate first.")
		}
		if uncovered(ac.Leaf, []string{name}) != "" {
			return httpx.BadRequest("The active certificate does not cover " + name + ".")
		}
		if !httpx.RequestIsHTTPS(r) || hostOnly(r.Host) != name {
			return httpx.BadRequest("Open https://" + name + "/admin/https and switch from there: that shows your browser reaches the server over https.")
		}
		addr, err := app.NormalizeServerURL("https://" + r.Host)
		if err != nil {
			return httpx.BadRequest(err.Error())
		}
		if err := s.a.SaveServerAddress(ctx, addr); err != nil {
			return err
		}
		now := time.Now().UTC()
		cfg.Redirect, cfg.SwitchedAt = true, &now
		if !slices.Contains(cfg.MovedTo, addr) {
			cfg.MovedTo = append(cfg.MovedTo, addr)
			if len(cfg.MovedTo) > 10 {
				cfg.MovedTo = cfg.MovedTo[len(cfg.MovedTo)-10:]
			}
		}
		if err := s.a.SetSetting(ctx, configKey, cfg); err != nil {
			return err
		}
		s.cfg.Store(&cfg)
		// Sign-in cookies set before now may lack the Secure flag, and a browser still sends those over plain http,
		// where they can be read on the way. Everyone else signs in again; the caller keeps working on a new token.
		if err := s.endClearTextSessions(w, r); err != nil {
			return err
		}
		s.a.Audit(r, "switch", "server_address", "", 0, "Switched the server address to "+addr)
		s.a.LogActivity(ctx, app.Activity{Kind: "https.switched", Severity: "info", Message: "The server address is now " + addr + "; agents move to it on their own."})
		addressChanged()
	case "http":
		if err := s.a.SaveServerAddress(ctx, ""); err != nil {
			return err
		}
		cfg.Redirect, cfg.HTTPSOnly, cfg.HSTS, cfg.SwitchedAt = false, false, false, nil
		if err := s.a.SetSetting(ctx, configKey, cfg); err != nil {
			return err
		}
		s.cfg.Store(&cfg)
		s.a.Audit(r, "switch", "server_address", "", 0, "Switched the server address back to "+s.a.PublicURL()+" (from .env)")
		s.a.LogActivity(ctx, app.Activity{Kind: "https.switched", Severity: "info", Message: "The server address is back to " + s.a.PublicURL() + "."})
	default:
		return httpx.BadRequest(`"to" must be https or http`)
	}
	return s.getStatus(w, r)
}

// endClearTextSessions signs out every technician and portal session except the caller's, whose session gets a new
// token in a Secure cookie.
func (s *Service) endClearTextSessions(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	keep, err := s.a.Auth.RenewSession(w, r)
	if err != nil {
		return err
	}
	tech, err := s.a.DB.Exec(ctx, `delete from sessions where id <> $1`, keep)
	if err != nil {
		return err
	}
	portal, err := s.a.DB.Exec(ctx, `delete from portal_sessions`)
	if err != nil {
		return err
	}
	if n := tech.RowsAffected() + portal.RowsAffected(); n > 0 {
		s.a.LogActivity(ctx, app.Activity{Kind: "https.sessions_ended", Severity: "info",
			Message: fmt.Sprintf("Signed out %d technician and %d portal sessions that began over http; they sign in again over https.",
				tech.RowsAffected(), portal.RowsAffected())})
	}
	return nil
}

// hostOf returns the host name (no port) of a URL.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// hostOnly strips the port from a Host header.
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}
