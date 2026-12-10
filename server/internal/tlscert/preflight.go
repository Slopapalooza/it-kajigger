package tlscert

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// check is one line of the checks run before an order, shown next to the setup form.
type check struct {
	ID     string `json:"id"`
	Status string `json:"status"` // ok, warning, fail, info
	Text   string `json:"text"`
}

// preflight checks what can be checked from here before asking the CA, which counts failed attempts against its
// rate limits. It never contacts the CA. A failed reachability probe is only a warning: many networks cannot
// reach their own public address from inside, while the CA, on the internet, can.
func (s *Service) preflight(ctx context.Context, cfg Config) []check {
	var out []check
	add := func(id, status, text string) { out = append(out, check{ID: id, Status: status, Text: text}) }
	if len(cfg.Names) == 0 {
		add("names", "fail", "Enter the server's host name.")
		return out
	}
	if err := cfg.validate(); err != nil {
		add("names", "fail", capitalize(err.Error())+".")
		return out
	}

	// DNS: the names must point here for the http and port 443 checks.
	var wg sync.WaitGroup
	results := make([]check, len(cfg.Names))
	for i, n := range cfg.Names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = s.dnsCheck(ctx, n, cfg.Challenge)
		}()
	}
	wg.Wait()
	out = append(out, results...)

	switch cfg.Challenge {
	case ChallengeHTTP:
		switch p := s.a.Cfg.PublishedHTTPPort; {
		case p == 80:
			add("port", "ok", "Port 80 on this host is forwarded to IT-Kajigger.")
		case p > 0:
			add("port", "fail", fmt.Sprintf("The CA checks on port 80, but this host forwards port %d to IT-Kajigger. Set KAJIGGER_PORT=80 in .env and run docker compose up -d, or use the port 443 or DNS check.", p))
		default:
			add("port", "info", "The CA checks on port 80: it must reach this server there.")
		}
	case ChallengeALPN:
		switch p := s.a.Cfg.PublishedHTTPSPort; {
		case s.a.Cfg.TLSListen == "":
			add("port", "fail", "The server's https listener is off (KAJIGGER_TLS_LISTEN=off), so the port 443 check cannot work.")
		case p == 443:
			add("port", "ok", "Port 443 on this host is forwarded to IT-Kajigger.")
		case p > 0:
			add("port", "fail", fmt.Sprintf("The CA checks on port 443, but this host forwards port %d. Set KAJIGGER_HTTPS_PORT=443 in .env and run docker compose up -d, or use another check.", p))
		default:
			add("port", "info", "The CA checks on port 443: it must reach this server there.")
		}
	case ChallengeDNS:
		out = append(out, s.dnsProviderCheck(ctx, cfg)...)
	}

	if cfg.Challenge != ChallengeDNS {
		for _, n := range cfg.Names {
			if strings.HasPrefix(n, "*.") {
				continue
			}
			out = append(out, s.probe(ctx, n, cfg.Challenge))
		}
	}
	if !cfg.TOSAgreed {
		add("tos", "fail", "Agree to the CA's terms of service.")
	}
	return out
}

func (s *Service) dnsCheck(ctx context.Context, name, challenge string) check {
	id := "dns:" + name
	if strings.HasPrefix(name, "*.") {
		return check{ID: id, Status: "info", Text: name + " is a wildcard: the DNS check covers it."}
	}
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(lctx, name)
	if err != nil || len(addrs) == 0 {
		if challenge == ChallengeDNS {
			return check{ID: id, Status: "warning", Text: name + " does not resolve from here. The DNS check does not need it to, but browsers and agents must find the server under this name."}
		}
		return check{ID: id, Status: "fail", Text: name + " does not resolve in DNS. Point it to this server's public address first."}
	}
	public := false
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			public = true
		}
	}
	text := name + " points to " + strings.Join(addrs, ", ") + "."
	if !public && challenge != ChallengeDNS {
		return check{ID: id, Status: "warning", Text: text + " Those are private addresses, but the CA checks from the internet. If the server is only on your own network, use the DNS check."}
	}
	return check{ID: id, Status: "ok", Text: text}
}

// probe fetches a one-time answer through the public name, the way the CA will: http://name/ for the port 80 check,
// https://name/ for the port 443 check (the certificate is not checked; there may be none yet).
func (s *Service) probe(ctx context.Context, name, challenge string) check {
	id := "reach:" + name
	tok := randomToken()
	want := randomToken()
	if err := s.storeChallenge(ctx, "probe", tok, name, want); err != nil {
		return check{ID: id, Status: "warning", Text: "Could not run the reachability check: " + err.Error()}
	}
	defer func() { _ = s.dropChallenge(ctx, tok) }()
	scheme := "http"
	if challenge == ChallengeALPN {
		scheme = "https"
	}
	target := scheme + "://" + name + "/.well-known/acme-challenge/" + tok
	client := &http.Client{Timeout: 8 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, Proxy: http.ProxyFromEnvironment},
		// This server never redirects the challenge path, so a redirect means something else answered. Not
		// following it also keeps the probe from being sent on to addresses inside the network.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(pctx, http.MethodGet, target, nil)
	resp, err := client.Do(req)
	if err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == want {
			return check{ID: id, Status: "ok", Text: "Reached this server at " + scheme + "://" + name + "/."}
		}
		err = fmt.Errorf("another server answered (HTTP %d)", resp.StatusCode)
		if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
			err = fmt.Errorf("another server answered with a redirect (HTTP %d to %s)", resp.StatusCode, clip(loc, 100))
		}
	}
	return check{ID: id, Status: "warning", Text: fmt.Sprintf("Could not reach this server at %s://%s/ from here: %s. That is expected if this network cannot reach its own public address; the CA checks from the internet. Use Test run to be sure.",
		scheme, name, shortErr(err))}
}

func (s *Service) dnsProviderCheck(ctx context.Context, cfg Config) []check {
	p, err := s.DNSProvider(ctx, cfg)
	if err != nil {
		return []check{{ID: "provider", Status: "fail", Text: "Cloudflare: " + capitalize(err.Error()) + "."}}
	}
	var out []check
	seen := map[string]bool{}
	for _, n := range cfg.Names {
		base := strings.TrimPrefix(n, "*.")
		zctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		zone, err := findZone(zctx, p, "_acme-challenge."+base)
		cancel()
		if err != nil {
			out = append(out, check{ID: "zone:" + n, Status: "fail", Text: "Cloudflare: " + capitalize(err.Error()) + ". The token needs Zone Read and DNS Edit permission for the zone."})
			continue
		}
		zone = strings.TrimSuffix(zone, ".")
		if !seen[zone] {
			seen[zone] = true
			out = append(out, check{ID: "zone:" + zone, Status: "ok", Text: "The Cloudflare token can change the zone " + zone + "."})
		}
	}
	return out
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// shortErr strips the request URL Go puts in front of client errors.
func shortErr(err error) string {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) {
		if inner := ue.Unwrap(); inner != nil && strings.Contains(err.Error(), "Get \"") {
			err = inner
		}
	}
	return err.Error()
}
