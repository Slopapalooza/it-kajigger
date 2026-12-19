package psa

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/httpx"
)

// Network lookups for domains (DNS and RDAP) and certificates (TLS), plus the endpoints that run them.

const (
	lookupTimeout    = 10 * time.Second
	rdapBootstrapURL = "https://data.iana.org/rdap/dns.json"
	rdapBootstrapTTL = 7 * 24 * time.Hour
	whoisRawMax      = 64 << 10
)

var lookupHTTP = &http.Client{Timeout: 15 * time.Second}

// ---------------------------------------------------------------- routes

func (m *module) domainRoutes(r chi.Router) {
	m.domains.Mount(r, m.a)
	// Registered after Mount on purpose: this replaces the generated list, which would return the stored RDAP
	// response (whois_raw, up to 64 KiB) for every row.
	r.Get("/", httpx.H(m.listDomains))
	r.Post("/{id}/refresh", httpx.H(m.refreshDomainNow))
}

func (m *module) certificateRoutes(r chi.Router) {
	m.certificates.Mount(r, m.a)
	r.Post("/fetch", httpx.H(m.previewCertificate))
	r.Post("/{id}/refresh", httpx.H(m.refreshCertificateNow))
}

// ---------------------------------------------------------------- domains

const domainListCols = `select t.id, t.client_id, t.name, t.description, t.registrar_id, t.dns_host_id, t.web_host_id,
	t.mail_host_id, t.expires_at, t.ip, t.name_servers, t.mail_servers, t.txt_records, t.last_checked_at, t.notes,
	t.archived_at, t.created_at, t.updated_at`

var domainSorts = map[string]string{
	"id": "t.id", "name": "t.name", "expires_at": "t.expires_at", "last_checked_at": "t.last_checked_at",
	"created_at": "t.created_at", "updated_at": "t.updated_at", "client_name": "client_name", "registrar_name": "registrar_name",
}

func (m *module) listDomains(w http.ResponseWriter, r *http.Request) error {
	f := &filter{}
	f.archived(r)
	if err := f.ids(r, "client_id", "t.client_id", "registrar_id", "t.registrar_id"); err != nil {
		return err
	}
	f.search(r, "t.name", "t.description", "t.notes")
	f.access(r, "t.client_id", false)
	list, err := m.page(r, domainListCols+m.domains.Extra, " from domains t", f, orderBy(r, domainSorts, "t.name, t.id"))
	if err != nil {
		return err
	}
	httpx.OK(w, list)
	return nil
}

func (m *module) refreshDomainNow(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	problems, err := m.refreshDomain(r.Context(), id)
	if err != nil {
		return err
	}
	row, err := m.fetchResource(r.Context(), m.domains, id)
	if err != nil {
		return err
	}
	name, _ := row["name"].(string)
	clientID, _ := row["client_id"].(int64)
	m.a.Audit(r, "update", "domain", id, clientID, "Refreshed DNS and registration data for "+name)
	row["lookup_errors"] = problems
	httpx.OK(w, row)
	return nil
}

// refreshDomain looks up DNS records and the registration expiry and stores whatever succeeded. Lookups that
// fail are reported in the returned list and leave the stored values untouched.
func (m *module) refreshDomain(ctx context.Context, id int64) (problems []string, err error) {
	var name string
	if err := m.a.DB.QueryRow(ctx, `select name from domains where id = $1`, id).Scan(&name); err != nil {
		return nil, notFound(err, "domain")
	}
	dns := lookupDNS(ctx, name)
	problems = append([]string{}, dns.problems...)

	var expires, raw *string
	if reg, err := m.lookupRDAP(ctx, name); err != nil {
		problems = append(problems, "registration: "+err.Error())
	} else {
		raw = &reg.raw
		if reg.expires != nil {
			day := reg.expires.UTC().Format("2006-01-02")
			expires = &day
		} else {
			problems = append(problems, "registration: the registry did not report an expiration date")
		}
	}
	// A nil parameter keeps the stored value; an empty string (the record type no longer exists) clears it.
	_, err = m.a.DB.Exec(ctx, `update domains set
			ip           = case when $2::text is null then ip else nullif($2, '') end,
			name_servers = case when $3::text is null then name_servers else nullif($3, '') end,
			mail_servers = case when $4::text is null then mail_servers else nullif($4, '') end,
			txt_records  = case when $5::text is null then txt_records else nullif($5, '') end,
			expires_at   = coalesce($6::text::date, expires_at),
			whois_raw    = coalesce($7, whois_raw),
			last_checked_at = now()
		where id = $1`, id, dns.ip, dns.nameServers, dns.mailServers, dns.txt, expires, raw)
	return problems, err
}

// dnsRecords holds newline-separated record lists. A nil field means that lookup failed.
type dnsRecords struct {
	ip, nameServers, mailServers, txt *string
	problems                          []string
}

func lookupDNS(ctx context.Context, name string) dnsRecords {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	res := &net.Resolver{}

	type answer struct {
		lines []string
		err   error
	}
	var a, ns, mx, txt answer
	var wg sync.WaitGroup
	wg.Go(func() {
		ips, err := res.LookupIP(ctx, "ip4", name)
		for _, ip := range ips {
			a.lines = append(a.lines, ip.String())
		}
		sort.Strings(a.lines)
		a.err = err
	})
	wg.Go(func() {
		recs, err := res.LookupNS(ctx, name)
		for _, rec := range recs {
			ns.lines = append(ns.lines, strings.ToLower(strings.TrimSuffix(rec.Host, ".")))
		}
		sort.Strings(ns.lines)
		ns.err = err
	})
	wg.Go(func() {
		recs, err := res.LookupMX(ctx, name)
		sort.SliceStable(recs, func(i, j int) bool { return recs[i].Pref < recs[j].Pref })
		for _, rec := range recs {
			host := strings.ToLower(strings.TrimSuffix(rec.Host, "."))
			if host == "" {
				host = "." // a "null MX" (RFC 7505): the domain accepts no mail
			}
			mx.lines = append(mx.lines, fmt.Sprintf("%d %s", rec.Pref, host))
		}
		mx.err = err
	})
	wg.Go(func() {
		recs, err := res.LookupTXT(ctx, name)
		sort.Strings(recs)
		txt.lines, txt.err = recs, err
	})
	wg.Wait()

	// "No such record" is only a real answer when the name demonstrably resolves; otherwise it is a failure
	// (expired domain, resolver outage) and must not wipe what is on file.
	resolves := a.err == nil || ns.err == nil
	var out dnsRecords
	collect := func(label string, ans answer) *string {
		var dnsErr *net.DNSError
		switch {
		case ans.err == nil || len(ans.lines) > 0:
			s := strings.Join(ans.lines, "\n")
			return &s
		case resolves && errors.As(ans.err, &dnsErr) && dnsErr.IsNotFound:
			empty := ""
			return &empty
		}
		out.problems = append(out.problems, label+": "+ans.err.Error())
		return nil
	}
	out.ip = collect("A", a)
	out.nameServers = collect("NS", ns)
	out.mailServers = collect("MX", mx)
	out.txt = collect("TXT", txt)
	return out
}

// ---------------------------------------------------------------- RDAP

// rdapServices caches the IANA bootstrap registry (TLD -> RDAP base URL) in memory and under the data
// directory, so a restart does not fetch it again.
type rdapServices struct {
	mu     sync.Mutex
	loaded time.Time
	byTLD  map[string]string
}

var rdapBootstrap rdapServices

func (c *rdapServices) base(ctx context.Context, dataDir, tld string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byTLD == nil || time.Since(c.loaded) > rdapBootstrapTTL {
		if err := c.load(ctx, dataDir); err != nil && c.byTLD == nil {
			return "", fmt.Errorf("could not load the RDAP bootstrap registry: %w", err)
		}
	}
	base := c.byTLD[tld]
	if base == "" {
		return "", fmt.Errorf("no RDAP service is registered for .%s", tld)
	}
	return base, nil
}

func (c *rdapServices) load(ctx context.Context, dataDir string) error {
	path := filepath.Join(dataDir, "cache", "rdap-dns.json")
	if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < rdapBootstrapTTL {
		if raw, err := os.ReadFile(path); err == nil && c.parse(raw) == nil {
			c.loaded = st.ModTime()
			return nil
		}
	}
	raw, status, err := httpGet(ctx, rdapBootstrapURL, "application/json", 4<<20)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("%s returned HTTP %d", rdapBootstrapURL, status)
	}
	if err == nil {
		err = c.parse(raw)
	}
	if err != nil {
		// Keep working from an expired copy and try the download again in an hour.
		if old, rerr := os.ReadFile(path); rerr == nil && c.parse(old) == nil || c.byTLD != nil {
			c.loaded = time.Now().Add(time.Hour - rdapBootstrapTTL)
		}
		return err
	}
	c.loaded = time.Now()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err == nil {
		_ = os.WriteFile(path, raw, 0o640)
	}
	return nil
}

func (c *rdapServices) parse(raw []byte) error {
	var doc struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	byTLD := map[string]string{}
	for _, svc := range doc.Services {
		if len(svc) < 2 {
			continue
		}
		var base string
		for _, u := range svc[1] {
			if strings.HasPrefix(u, "https://") {
				base = strings.TrimRight(u, "/") + "/"
				break
			}
		}
		if base == "" {
			continue
		}
		for _, tld := range svc[0] {
			byTLD[strings.ToLower(tld)] = base
		}
	}
	if len(byTLD) == 0 {
		return errors.New("the RDAP bootstrap registry is empty")
	}
	c.byTLD = byTLD
	return nil
}

type registration struct {
	expires *time.Time
	raw     string // RDAP response, capped at whoisRawMax
}

// lookupRDAP asks the TLD's registry for the domain. A host such as www.example.com is retried as its parent
// domains, because only the registered domain has an RDAP record.
func (m *module) lookupRDAP(ctx context.Context, name string) (*registration, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*lookupTimeout)
	defer cancel()
	labels := strings.Split(name, ".")
	base, err := rdapBootstrap.base(ctx, m.a.Cfg.DataDir, labels[len(labels)-1])
	if err != nil {
		return nil, err
	}
	for i := 0; i+2 <= len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		raw, status, err := httpGet(ctx, base+"domain/"+candidate, "application/rdap+json", 1<<20)
		if err != nil {
			return nil, err
		}
		// Registries answer 404 for an unregistered name; some answer 400 for a name below a registered domain.
		if status == http.StatusNotFound || status == http.StatusBadRequest {
			continue
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("the registry returned HTTP %d", status)
		}
		return parseRDAP(raw)
	}
	return nil, errors.New("the registry has no record of this domain")
}

func parseRDAP(raw []byte) (*registration, error) {
	var doc struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("the registry returned an unreadable response: %w", err)
	}
	if len(raw) > whoisRawMax {
		raw = raw[:whoisRawMax]
	}
	reg := &registration{raw: strings.ReplaceAll(strings.ToValidUTF8(string(raw), ""), "\x00", "")}
	for _, ev := range doc.Events {
		if strings.EqualFold(ev.Action, "expiration") {
			for _, layout := range timestampLayouts {
				if t, err := time.Parse(layout, ev.Date); err == nil {
					reg.expires = &t
					break
				}
			}
		}
	}
	return reg, nil
}

// httpGet fetches a URL and returns at most max bytes of the body.
func httpGet(ctx context.Context, url, accept string, max int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "IT-Kajigger")
	resp, err := lookupHTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, max))
	return body, resp.StatusCode, err
}

// ---------------------------------------------------------------- certificates

type certInfo struct {
	Subject   string    `json:"subject"`
	IssuedBy  string    `json:"issued_by"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	DNSNames  []string  `json:"dns_names"`
	PublicKey string    `json:"public_key"` // leaf certificate, PEM
}

// Why a certificate could not be read. The messages are fixed: the raw dial error would tell a caller which ports
// on which hosts are open, closed, or filtered.
var (
	errCertReserved = errors.New("the host is this server itself or a reserved address, which is never checked")
	errCertInternal = errors.New("the host is on an internal network address; an administrator can allow internal " +
		"hosts under Administration › Settings › Documentation")
	errCertNoHost  = errors.New("the host name could not be found in DNS")
	errCertConnect = errors.New("no certificate could be read: the connection failed or timed out, or the service there does not use TLS")
)

// certAddressAllowed says whether the server may connect to ip to read a certificate. Loopback, link-local
// (cloud metadata services included), multicast, and unspecified addresses never are; private and shared ranges
// only when internal hosts are allowed.
func certAddressAllowed(ip netip.Addr, internal bool) error {
	ip = ip.Unmap()
	switch {
	case !ip.IsValid(), ip.IsLoopback(), ip.IsUnspecified(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(),
		ip.IsInterfaceLocalMulticast(), ip.IsMulticast(), ip.Is4() && (ip.As4()[0] == 0 || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})):
		return errCertReserved
	case ip.IsPrivate(), cgnatRange.Contains(ip), benchmarkRange.Contains(ip):
		if !internal {
			return errCertInternal
		}
	}
	return nil
}

var (
	cgnatRange     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkRange = netip.MustParsePrefix("198.18.0.0/15")
)

// certLookup resolves host for a certificate check; a test replaces it.
var certLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// certAddresses resolves host and keeps the addresses the server may connect to.
func certAddresses(ctx context.Context, host string, internal bool) ([]netip.Addr, error) {
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else if ips, err = certLookup(ctx, host); err != nil || len(ips) == 0 {
		return nil, errCertNoHost
	}
	var allowed []netip.Addr
	var refused error
	for _, ip := range ips {
		if err := certAddressAllowed(ip, internal); err != nil {
			if refused == nil || err == errCertReserved {
				refused = err
			}
			continue
		}
		allowed = append(allowed, ip.Unmap())
	}
	if len(allowed) == 0 {
		return nil, refused
	}
	return allowed, nil
}

// internalCertHosts reports whether an administrator allows certificate checks on internal addresses (setting
// "certificates", internal_hosts).
func (m *module) internalCertHosts(ctx context.Context) bool {
	var v struct {
		InternalHosts bool `json:"internal_hosts"`
	}
	_, _ = m.a.GetSetting(ctx, "certificates", &v)
	return v.InternalHosts
}

// fetchCertificate connects to host:port and reads the certificate the server presents. It connects only to an
// address it checked (so a name cannot resolve to another address between the check and the connection).
func fetchCertificate(ctx context.Context, host string, port int, internal bool) (*certInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	addrs, err := certAddresses(ctx, host, internal)
	if err != nil {
		return nil, err
	}
	serverName := host
	if _, err := netip.ParseAddr(host); err == nil {
		serverName = ""
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: lookupTimeout},
		// Verification is off deliberately: the point is to document expired, self-signed, and legacy
		// certificates too. Nothing is sent over the connection.
		Config: &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
	}
	var conn net.Conn
	for _, ip := range addrs {
		if conn, err = dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String()); err == nil {
			break
		}
	}
	if err != nil {
		return nil, errCertConnect
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("the server did not present a certificate")
	}
	leaf := certs[0]
	info := &certInfo{
		Subject:   leaf.Subject.CommonName,
		IssuedBy:  leaf.Issuer.CommonName,
		IssuedAt:  leaf.NotBefore.UTC(),
		ExpiresAt: leaf.NotAfter.UTC(),
		DNSNames:  leaf.DNSNames,
		PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
	}
	if info.Subject == "" {
		if len(leaf.DNSNames) > 0 {
			info.Subject = leaf.DNSNames[0]
		} else {
			info.Subject = leaf.Subject.String()
		}
	}
	if info.IssuedBy == "" {
		info.IssuedBy = leaf.Issuer.String()
	} else if len(leaf.Issuer.Organization) > 0 {
		info.IssuedBy += " (" + leaf.Issuer.Organization[0] + ")"
	}
	if info.DNSNames == nil {
		info.DNSNames = []string{}
	}
	return info, nil
}

func (m *module) previewCertificate(w http.ResponseWriter, r *http.Request) error {
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	domain, port := in.text("domain"), in.integer("port")
	if in.err != nil {
		return in.err
	}
	if domain == nil {
		return httpx.BadRequest("domain is required")
	}
	host, ok := normalizeHost(*domain)
	if !ok {
		return httpx.BadRequest("domain must be a host name or IP address")
	}
	p := int64(443)
	if port != nil {
		p = *port
	}
	if p < 1 || p > 65535 {
		return httpx.BadRequest("port must be between 1 and 65535")
	}
	info, err := fetchCertificate(r.Context(), host, int(p), m.internalCertHosts(r.Context()))
	if err != nil {
		return &httpx.Error{Status: http.StatusBadGateway, Code: "lookup_failed",
			Message: fmt.Sprintf("could not read a certificate from %s:%d: %v", host, p, err)}
	}
	httpx.OK(w, map[string]any{"domain": host, "port": p, "subject": info.Subject, "issued_by": info.IssuedBy,
		"issued_at": info.IssuedAt, "expires_at": info.ExpiresAt, "dns_names": info.DNSNames, "public_key": info.PublicKey})
	return nil
}

func (m *module) refreshCertificateNow(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.refreshCertificate(r.Context(), id); err != nil {
		return err
	}
	row, err := m.fetchResource(r.Context(), m.certificates, id)
	if err != nil {
		return err
	}
	name, _ := row["name"].(string)
	clientID, _ := row["client_id"].(int64)
	m.a.Audit(r, "update", "certificate", id, clientID, "Refreshed certificate details for "+name)
	httpx.OK(w, row)
	return nil
}

// refreshCertificate re-reads the certificate from its host. A failed connection is recorded in last_error and
// keeps the details already on file.
func (m *module) refreshCertificate(ctx context.Context, id int64) error {
	var host *string
	var port int
	if err := m.a.DB.QueryRow(ctx, `select domain, port from certificates where id = $1`, id).Scan(&host, &port); err != nil {
		return notFound(err, "certificate")
	}
	if host == nil || *host == "" {
		return httpx.BadRequest("this certificate has no domain to check")
	}
	info, err := fetchCertificate(ctx, *host, port, m.internalCertHosts(ctx))
	if err != nil {
		_, err = m.a.DB.Exec(ctx, `update certificates set last_error = $2, last_checked_at = now() where id = $1`, id, err.Error())
		return err
	}
	_, err = m.a.DB.Exec(ctx, `update certificates set subject = $2, issued_by = $3, expires_at = $4, public_key = $5,
		last_error = null, last_checked_at = now() where id = $1`, id, info.Subject, info.IssuedBy, info.ExpiresAt, info.PublicKey)
	return err
}
