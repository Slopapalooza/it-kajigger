// Package tlscert lets the server answer https itself (docs/https.md): it orders certificates from an ACME CA such as
// Let's Encrypt, renews them, accepts uploaded ones, serves the active one on the TLS listener, and moves the server
// address (and with it browsers and agents) from http to https.
package tlscert

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	configKey    = "https.config"
	cfTokenKey   = "https.cloudflare_token" // Cloudflare API token for dns-01, sealed
	eabHMACKey   = "https.eab_hmac"         // External Account Binding MAC key for a custom CA, sealed
	noticeKey    = "https.notice"           // which expiry and renewal notifications were sent
	maxNames     = 10
	orderTimeout = 15 * time.Minute

	// Let's Encrypt's production and staging directories.
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"

	ChallengeHTTP = "http-01"
	ChallengeALPN = "tls-alpn-01"
	ChallengeDNS  = "dns-01"
)

// Config is what an administrator sets under Administration > HTTPS.
type Config struct {
	// Names the certificate covers. The first is the server's host name: the https address becomes
	// https://<first name>. A wildcard (*.example.com) needs the dns-01 check.
	Names []string `json:"names"`
	// Challenge is how the CA checks that this server controls the names: http-01 (port 80), tls-alpn-01 (port
	// 443), or dns-01 (a TXT record created through the DNS provider's API).
	Challenge   string `json:"challenge"`
	DNSProvider string `json:"dns_provider"` // cloudflare (the only one so far)
	// CA is letsencrypt or custom. A custom CA has its own directory URL and, if it asks for one, an External
	// Account Binding key ID (the MAC key is sealed under eabHMACKey).
	CA        string `json:"ca"`
	Directory string `json:"directory"`
	EABKeyID  string `json:"eab_key_id"`
	Email     string `json:"email"`   // contact for the ACME account (optional)
	Profile   string `json:"profile"` // ACME profile; "" = the CA's default
	// TOSAgreed records that an administrator agreed to the CA's terms of service, which creating an ACME
	// account needs.
	TOSAgreed bool `json:"tos_agreed"`
	AutoRenew bool `json:"auto_renew"`

	// Redirect is on once the server was switched to https: browsers that come over plain http are sent to the
	// https address. Agents and API calls on plain http keep working until HTTPSOnly is on.
	Redirect   bool       `json:"redirect"`
	SwitchedAt *time.Time `json:"switched_at,omitempty"`
	// HTTPSOnly refuses agents and API calls over plain http (after every agent moved to the https address).
	HTTPSOnly bool `json:"https_only"`
	// HSTS tells browsers to use https for this host name for a year, even when a link says http.
	HSTS bool `json:"hsts"`
	// MovedTo lists the https addresses agents were sent to. Agents that moved stay there after a switch back to
	// http, so the certificate must keep covering those names while any agent uses one.
	MovedTo []string `json:"moved_to,omitempty"`
}

func defaultConfig() Config {
	return Config{Challenge: ChallengeHTTP, DNSProvider: "cloudflare", CA: "letsencrypt", AutoRenew: true}
}

// directory is the ACME directory orders go to.
func (c Config) directory() string {
	if c.CA == "custom" {
		return c.Directory
	}
	return LetsEncrypt
}

// testDirectory is where a test run goes: Let's Encrypt's staging CA, or the custom CA itself (the certificate a
// test run gets is never used).
func (c Config) testDirectory() string {
	if c.CA == "custom" {
		return c.Directory
	}
	return LetsEncryptStaging
}

// caName names the CA in messages.
func caName(directory string) string {
	switch directory {
	case LetsEncrypt:
		return "Let's Encrypt"
	case LetsEncryptStaging:
		return "Let's Encrypt (staging)"
	}
	if u, err := url.Parse(directory); err == nil && u.Host != "" {
		return u.Host
	}
	return "the CA"
}

func (s *Service) loadConfig(ctx context.Context) (Config, error) {
	c := defaultConfig()
	if _, err := s.a.GetSetting(ctx, configKey, &c); err != nil {
		return defaultConfig(), err
	}
	c.normalize()
	return c, nil
}

// normalize repairs values a hand-edited or older setting may hold.
func (c *Config) normalize() {
	switch c.Challenge {
	case ChallengeHTTP, ChallengeALPN, ChallengeDNS:
	default:
		c.Challenge = ChallengeHTTP
	}
	if c.DNSProvider != "cloudflare" {
		c.DNSProvider = "cloudflare"
	}
	if c.CA != "custom" {
		c.CA = "letsencrypt"
	}
	if c.Names == nil {
		c.Names = []string{}
	}
}

// validate checks a configuration before it is saved or used for an order.
func (c Config) validate() error {
	if len(c.Names) > maxNames {
		return fmt.Errorf("a certificate can cover at most %d names here", maxNames)
	}
	seen := map[string]bool{}
	for _, n := range c.Names {
		if err := validName(n); err != nil {
			return err
		}
		if strings.HasPrefix(n, "*.") && c.Challenge != ChallengeDNS {
			return fmt.Errorf("%s is a wildcard name: wildcard certificates need the DNS check", n)
		}
		if seen[n] {
			return fmt.Errorf("%s is listed twice", n)
		}
		seen[n] = true
	}
	if len(c.Names) > 0 && strings.HasPrefix(c.Names[0], "*.") {
		return errors.New("the first name is the server's own host name, so it cannot be a wildcard")
	}
	if c.CA == "custom" {
		u, err := url.Parse(c.Directory)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("enter the CA's ACME directory URL (it starts with https://)")
		}
	}
	if c.Email != "" && (!strings.Contains(c.Email, "@") || strings.ContainsAny(c.Email, " <>,;\"") || len(c.Email) > 200) {
		return errors.New("enter a valid email address, or leave it empty")
	}
	if len(c.Profile) > 64 || strings.ContainsAny(c.Profile, " /\\\"'") {
		return errors.New("the profile name is not valid")
	}
	if len(c.EABKeyID) > 256 {
		return errors.New("the key ID is too long")
	}
	return nil
}

// readyToOrder says what is missing before an order can start ("" when nothing).
func (c Config) readyToOrder(hasCFToken, hasEAB bool) string {
	switch {
	case len(c.Names) == 0:
		return "Enter the server's host name first."
	case !c.TOSAgreed:
		return "Agree to the CA's terms of service first."
	case c.Challenge == ChallengeDNS && !hasCFToken:
		return "Enter a Cloudflare API token for the DNS check first."
	case c.CA == "custom" && c.EABKeyID != "" && !hasEAB:
		return "Enter the External Account Binding MAC key for the key ID first."
	}
	return ""
}

// validName accepts a DNS host name (lower case, ASCII or punycode), optionally with a leading "*." label.
// Addresses and single-label names are refused: public CAs do not issue certificates for them.
func validName(n string) error {
	bad := func() error { return fmt.Errorf("%q is not a host name such as rmm.example.com", n) }
	if n == "" || len(n) > 253 || n != strings.ToLower(n) || strings.HasSuffix(n, ".") {
		return bad()
	}
	if net.ParseIP(n) != nil {
		return fmt.Errorf("%s is an IP address: enter the host name that points to this server", n)
	}
	rest := strings.TrimPrefix(n, "*.")
	labels := strings.Split(rest, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%s is not a full host name such as rmm.example.com", n)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return bad()
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return bad()
			}
		}
	}
	return nil
}

// normalizeNames trims, lower-cases, and drops empty entries.
func normalizeNames(in []string) []string {
	out := []string{}
	for _, n := range in {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}
