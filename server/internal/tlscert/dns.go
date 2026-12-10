package tlscert

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/libdns/cloudflare"
	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3/acme"
)

// DNSProvider is what dns-01 needs from a DNS host's API: list the zones the credentials can change, add a TXT
// record, and remove it again.
type DNSProvider interface {
	libdns.RecordAppender
	libdns.RecordDeleter
	libdns.ZoneLister
}

// cloudflareProvider builds the Cloudflare provider from the sealed API token.
func cloudflareProvider(s *Service) func(ctx context.Context, cfg Config) (DNSProvider, error) {
	return func(ctx context.Context, cfg Config) (DNSProvider, error) {
		token, err := s.a.GetSecret(ctx, cfTokenKey)
		if err != nil {
			return nil, err
		}
		if token == "" {
			return nil, errors.New("no Cloudflare API token is saved")
		}
		return &cloudflare.Provider{APIToken: token, HTTPClient: &http.Client{Timeout: 30 * time.Second}}, nil
	}
}

// findZone picks the zone that holds name: the longest zone name name ends with, among the zones the provider
// lists. Zone names come back with a trailing dot.
func findZone(ctx context.Context, p DNSProvider, name string) (string, error) {
	zones, err := p.ListZones(ctx)
	if err != nil {
		return "", fmt.Errorf("listing DNS zones: %w", err)
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	best := ""
	for _, z := range zones {
		zn := strings.TrimSuffix(strings.ToLower(z.Name), ".")
		if (name == zn || strings.HasSuffix(name, "."+zn)) && len(zn) > len(best) {
			best = zn
		}
	}
	if best == "" {
		return "", fmt.Errorf("the DNS provider has no zone for %s that these credentials can change", name)
	}
	return best + ".", nil
}

// dnsSolver solves dns-01: it adds the TXT record through the provider, waits until the zone's own name servers
// give it out, and removes it afterwards.
type dnsSolver struct {
	s        *Service
	provider DNSProvider
	log      func(level, text string)

	mu      sync.Mutex
	records map[string]dnsRecord // by challenge token
}

type dnsRecord struct {
	zone string
	rec  libdns.TXT
	fqdn string
}

func (d *dnsSolver) Present(ctx context.Context, c acme.Challenge) error {
	fqdn := c.DNS01TXTRecordName()
	zone, err := findZone(ctx, d.provider, fqdn)
	if err != nil {
		return err
	}
	rec := libdns.TXT{Name: libdns.RelativeName(fqdn+".", zone), Text: c.DNS01KeyAuthorization(), TTL: time.Minute}
	if _, err := d.provider.AppendRecords(ctx, zone, []libdns.Record{rec}); err != nil {
		return fmt.Errorf("adding the TXT record %s: %w", fqdn, err)
	}
	d.mu.Lock()
	if d.records == nil {
		d.records = map[string]dnsRecord{}
	}
	d.records[c.Token] = dnsRecord{zone: zone, rec: rec, fqdn: fqdn}
	d.mu.Unlock()
	d.log("info", "Added the TXT record "+fqdn+" in the zone "+strings.TrimSuffix(zone, "."))
	return nil
}

// Wait polls the zone's name servers for the record (for up to three minutes, Service.DNSWait). When they do not
// show it by then, the CA is asked anyway: it may see more than this server can.
func (d *dnsSolver) Wait(ctx context.Context, c acme.Challenge) error {
	d.mu.Lock()
	r, ok := d.records[c.Token]
	d.mu.Unlock()
	if !ok {
		return nil
	}
	want := c.DNS01KeyAuthorization()
	deadline := time.Now().Add(d.s.DNSWait)
	for {
		seen, err := txtOnNameServers(ctx, r.zone, r.fqdn, want)
		if seen {
			d.log("info", "The zone's name servers give out the TXT record.")
			return nil
		}
		if time.Now().After(deadline) {
			msg := fmt.Sprintf("The zone's name servers did not show the TXT record within %s; asking the CA anyway.", d.s.DNSWait)
			if err != nil {
				msg += " (" + err.Error() + ")"
			}
			d.log("warning", msg)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(5*time.Second, d.s.DNSWait)):
		}
	}
}

func (d *dnsSolver) CleanUp(ctx context.Context, c acme.Challenge) error {
	d.mu.Lock()
	r, ok := d.records[c.Token]
	delete(d.records, c.Token)
	d.mu.Unlock()
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if _, err := d.provider.DeleteRecords(ctx, r.zone, []libdns.Record{r.rec}); err != nil {
		d.log("warning", "Could not remove the TXT record "+r.fqdn+": "+err.Error())
		return err
	}
	return nil
}

// txtOnNameServers asks every name server of the zone for the TXT record and reports whether all of them have
// the value.
func txtOnNameServers(ctx context.Context, zone, fqdn, want string) (bool, error) {
	nss, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil || len(nss) == 0 {
		return false, fmt.Errorf("looking up the zone's name servers: %v", err)
	}
	for _, ns := range nss {
		host := strings.TrimSuffix(ns.Host, ".")
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(host, "53"))
		}}
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		txts, err := r.LookupTXT(qctx, fqdn+".")
		cancel()
		if err != nil || !slices.Contains(txts, want) {
			return false, err
		}
	}
	return true, nil
}
