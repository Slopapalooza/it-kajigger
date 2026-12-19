package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// selfSignedLife is how long a self-signed certificate is valid. Apple platforms refuse TLS certificates valid for
// longer than 825 days, even ones a person chose to trust.
const selfSignedLife = 825 * 24 * time.Hour

// postSelfSigned creates a self-signed certificate for the configured names (and any name agents still use) and puts
// it in use. Nothing trusts it until its certificate is installed as a trusted root, so the caller must confirm that
// with allow_untrusted, and HSTS must be off: with HSTS, browsers give no way past the warning.
func (s *Service) postSelfSigned(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		AllowUntrusted bool `json:"allow_untrusted"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	ctx := r.Context()
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return err
	}
	if len(cfg.Names) == 0 {
		return httpx.BadRequest("Enter the server's host name under Certificate from a CA and save it first.")
	}
	if cfg.HSTS {
		return httpx.BadRequest("HSTS is on, so browsers would refuse a self-signed certificate with no way past the warning.")
	}
	if !in.AllowUntrusted {
		return &httpx.Error{Status: http.StatusConflict, Code: "untrusted_certificate",
			Message: "Browsers and agents refuse a self-signed certificate unless it is installed as a trusted root on every device."}
	}
	hosts, err := s.hostsInUse(ctx, cfg)
	if err != nil {
		return err
	}
	names := slices.Clone(cfg.Names)
	for _, h := range hosts {
		if !namesCover(names, h) {
			names = append(names, h)
		}
	}
	chain, key, ac, err := newSelfSigned(names, time.Now())
	if err != nil {
		return err
	}
	if err := s.checkReplacement(ctx, pemCerts([]byte(chain)), true); err != nil {
		return err
	}
	var by *int64 // ID 0 is the server itself (System), which has no row in users
	if u := auth.From(ctx); u != nil && u.ID != 0 {
		by = &u.ID
	}
	id, _, err := s.store(ctx, "self_signed", chain, key, ac, "", by, true, nil)
	if err != nil {
		return err
	}
	s.a.Audit(r, "create", "https_certificate", id, 0, fmt.Sprintf("Created a self-signed HTTPS certificate for %s (valid until %s)",
		strings.Join(names, ", "), ac.Leaf.NotAfter.UTC().Format("2006-01-02")))
	return s.getStatus(w, r)
}

// newSelfSigned makes a self-signed server certificate for names (the first one is its subject) and returns it and
// its key as PEM. It is not a CA certificate: installed as a trusted root, it vouches only for itself.
func newSelfSigned(names []string, now time.Time) (chainPEM, keyPEM string, ac *activeCert, err error) {
	if len(names) == 0 {
		return "", "", nil, errors.New("no names")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: names[0], Organization: []string{"IT-Kajigger self-signed"}},
		DNSNames:              names,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(selfSignedLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return "", "", nil, err
	}
	chainPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if keyPEM, err = keyToPEM(key); err != nil {
		return "", "", nil, err
	}
	ac, err = parsePair([]byte(chainPEM), []byte(keyPEM))
	return chainPEM, keyPEM, ac, err
}

// downloadCert sends a stored certificate's chain as a .crt file (PEM), for installing it as a trusted root on the
// devices that connect. It holds no private key.
func (s *Service) downloadCert(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var chain string
	var names []string
	err = s.a.DB.QueryRow(r.Context(), `select chain_pem, names from tls_certificates where id = $1`, id).Scan(&chain, &names)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("certificate")
	}
	if err != nil {
		return err
	}
	name := "it-kajigger"
	if len(names) > 0 {
		name = strings.ReplaceAll(names[0], "*", "wildcard")
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + ".crt"}))
	w.Header().Set("Cache-Control", "no-store")
	_, err = w.Write([]byte(chain))
	return err
}
