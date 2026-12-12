package tlscert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"

	"kajigger/internal/app"
)

// Hooks connect the package to the RMM module, which it cannot import: notifications go out through the alert
// channels (Administration > Notifications).
type Hooks struct {
	Notify func(severity, title, message, link string)
	// AddressChanged tells connected agents about a new server address.
	AddressChanged func()
}

var hooks atomic.Pointer[Hooks]

// SetHooks installs the hooks (called by the RMM module at startup).
func SetHooks(h Hooks) { hooks.Store(&h) }

func addressChanged() {
	if h := hooks.Load(); h != nil && h.AddressChanged != nil {
		h.AddressChanged()
	}
}

func notify(severity, title, message string) {
	if h := hooks.Load(); h != nil && h.Notify != nil {
		go h.Notify(severity, title, message, "/admin/https")
	}
}

// Service holds the active certificate and the HTTPS settings for the TLS listener, the redirect middleware, and
// the challenge handler. One per server process.
type Service struct {
	a        *app.App
	cfg      atomic.Pointer[Config]
	active   atomic.Pointer[activeCert]
	fallback *tls.Certificate

	// ACMEHTTPClient is the HTTP client ACME requests use (tests point it at a test CA).
	ACMEHTTPClient *http.Client
	// DNSProvider builds the DNS provider for dns-01 (tests replace Cloudflare).
	DNSProvider func(ctx context.Context, cfg Config) (DNSProvider, error)
	// DNSWait is how long dns-01 waits for the zone's name servers to show the TXT record (tests shorten it).
	DNSWait time.Duration

	mu      sync.Mutex
	cancels map[int64]context.CancelFunc // orders running in this process
	// stamp is what Watch last saw: the active certificate's id and the config's last change.
	stamp string
	// alpn caches tls-alpn-01 challenge certificates by name for a few seconds; the CA validates from several
	// places at once.
	alpnMu    sync.Mutex
	alpnCache map[string]alpnEntry
	// notified remembers the last renewal-failure notification, so a failing renewal does not page every hour.
	notified time.Time

	// How ITKJ Remote's rendezvous server last fetched the token key (remote_key.go), and when each scheme's fetch
	// was last written to the database (http, https).
	keyMu      sync.Mutex
	keyFetches keyFetches
	keyWritten [2]time.Time
}

type alpnEntry struct {
	cert    *tls.Certificate
	expires time.Time
}

// activeCert is the certificate the TLS listener serves.
type activeCert struct {
	ID    int64
	Cert  *tls.Certificate
	Leaf  *x509.Certificate
	Names []string
}

// New creates the service. Call Load before serving.
func New(a *app.App) *Service {
	s := &Service{a: a, cancels: map[int64]context.CancelFunc{}, alpnCache: map[string]alpnEntry{},
		ACMEHTTPClient: &http.Client{Timeout: 60 * time.Second}, DNSWait: 3 * time.Minute}
	s.DNSProvider = cloudflareProvider(s)
	c := defaultConfig()
	s.cfg.Store(&c)
	fb, err := selfSigned()
	if err != nil {
		slog.Error("https: cannot create the stand-in certificate", "err", err)
	}
	s.fallback = fb
	return s
}

// Config is the current HTTPS configuration.
func (s *Service) Config() Config { return *s.cfg.Load() }

// Load reads the configuration and the active certificate.
func (s *Service) Load(ctx context.Context) error {
	c, err := s.loadConfig(ctx)
	if err != nil {
		return err
	}
	s.cfg.Store(&c)
	if err := s.loadKeyFetches(ctx); err != nil {
		return err
	}
	return s.loadActive(ctx)
}

// loadActive reads the active certificate and opens its key. A certificate that cannot be used is logged and
// left out, so the server keeps running (on the stand-in certificate) until an administrator fixes it.
func (s *Service) loadActive(ctx context.Context) error {
	var id int64
	var chain string
	var keyEnc []byte
	var names []string
	err := s.a.DB.QueryRow(ctx, `select id, chain_pem, key_enc, names from tls_certificates where active`).Scan(&id, &chain, &keyEnc, &names)
	if errors.Is(err, pgx.ErrNoRows) {
		s.active.Store(nil)
		return nil
	}
	if err != nil {
		return err
	}
	if cur := s.active.Load(); cur != nil && cur.ID == id {
		return nil
	}
	keyPEM, err := s.a.Vault.Open(keyEnc)
	if err != nil {
		slog.Error("https: the active certificate's key cannot be opened", "id", id, "err", err)
		s.active.Store(nil)
		return nil
	}
	ac, err := parsePair([]byte(chain), []byte(keyPEM))
	if err != nil {
		slog.Error("https: the active certificate cannot be used", "id", id, "err", err)
		s.active.Store(nil)
		return nil
	}
	ac.ID, ac.Names = id, names
	s.active.Store(ac)
	slog.Info("https: serving certificate", "id", id, "names", strings.Join(names, ","), "expires", ac.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// Watch reloads the configuration and the active certificate when another instance (or the renewal worker)
// changed them.
func (s *Service) Watch(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var stamp string
		err := s.a.DB.QueryRow(ctx, `select coalesce((select id::text from tls_certificates where active), '-') || '/' ||
			coalesce((select updated_at::text from settings where key = $1), '-')`, configKey).Scan(&stamp)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("https: watch", "err", err)
			}
			continue
		}
		if stamp == s.stamp {
			continue
		}
		if err := s.Load(ctx); err != nil {
			slog.Warn("https: reload", "err", err)
			continue
		}
		s.stamp = stamp
	}
}

// TLSConfig is the TLS listener's configuration: TLS 1.2 and later, the active certificate (the stand-in
// self-signed one before there is any), and tls-alpn-01 challenge certificates while an order runs.
func (s *Service) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: s.getCertificate,
		NextProtos:     []string{"h2", "http/1.1", acmez.ACMETLS1Protocol},
	}
}

func (s *Service) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if slices.Contains(hello.SupportedProtos, acmez.ACMETLS1Protocol) {
		return s.alpnCertificate(hello)
	}
	if c := s.active.Load(); c != nil {
		return c.Cert, nil
	}
	if s.fallback != nil {
		return s.fallback, nil
	}
	return nil, errors.New("no certificate")
}

// alpnCertificate answers a tls-alpn-01 validation: the challenge certificate for the name the CA asks for.
func (s *Service) alpnCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if name == "" {
		return nil, errors.New("tls-alpn-01: no server name")
	}
	// The CA asks only for configured names; anything else is refused without a database lookup, so handshakes
	// from the internet cannot make the server query the database at will.
	if cfg := s.cfg.Load(); cfg == nil || !slices.Contains(cfg.Names, name) {
		return nil, fmt.Errorf("tls-alpn-01: %s is not a configured name", name)
	}
	s.alpnMu.Lock()
	if e, ok := s.alpnCache[name]; ok && time.Now().Before(e.expires) {
		s.alpnMu.Unlock()
		return e.cert, nil
	}
	s.alpnMu.Unlock()
	ctx, cancel := context.WithTimeout(hello.Context(), 5*time.Second)
	defer cancel()
	var keyAuth string
	err := s.a.DB.QueryRow(ctx, `select key_auth from acme_challenges where type = 'tls-alpn-01' and name = $1 and expires_at > now()
		order by expires_at desc limit 1`, name).Scan(&keyAuth)
	if err != nil {
		return nil, fmt.Errorf("tls-alpn-01: no challenge for %s", name)
	}
	cert, err := acmez.TLSALPN01ChallengeCert(acme.Challenge{Identifier: acme.Identifier{Type: "dns", Value: name}, KeyAuthorization: keyAuth})
	if err != nil {
		return nil, err
	}
	s.alpnMu.Lock()
	s.alpnCache[name] = alpnEntry{cert: cert, expires: time.Now().Add(5 * time.Second)}
	s.alpnMu.Unlock()
	return cert, nil
}

// Active returns the active certificate, or nil.
func (s *Service) Active() *activeCert { return s.active.Load() }

// parsePair checks a PEM chain and private key belong together and returns them ready to serve.
func parsePair(chainPEM, keyPEM []byte) (*activeCert, error) {
	cert, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	cert.Leaf = leaf
	return &activeCert{Cert: &cert, Leaf: leaf}, nil
}

// selfSigned makes the stand-in certificate served before the server has a real one. Browsers warn about it; it
// lets the TLS listener answer at all (the reachability check, tls-alpn-01).
func selfSigned() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "IT-Kajigger (no certificate yet)"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// keyToPEM encodes a private key as PKCS #8 PEM.
func keyToPEM(key crypto.Signer) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// keyFromPEM decodes a PKCS #8, PKCS #1, or SEC 1 private key.
func keyFromPEM(s string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("no PEM key")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, errors.New("the key cannot sign")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("unknown key format")
}
