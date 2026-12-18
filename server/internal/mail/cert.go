package mail

// Certificates for signing in to Microsoft 365 (Entra ID) without a client secret. IT-Kajigger makes the key pair
// and a self-signed certificate; the administrator uploads the certificate (public part) to the app registration,
// and the private key never leaves the server (it is sealed with the vault).

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // Entra ID names certificates by their SHA-1 thumbprint (x5t); it is not used for security.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// CertificateLifetime is how long a certificate IT-Kajigger makes is valid.
const CertificateLifetime = 2 * 365 * 24 * time.Hour

// Certificate is a certificate with its private key, used to sign client assertions.
type Certificate struct {
	Cert *x509.Certificate
	Key  *rsa.PrivateKey
}

// CertInfo is what the settings pages show about a certificate.
type CertInfo struct {
	Thumbprint string    `json:"thumbprint"` // SHA-1, upper-case hex: what the app registration shows
	Subject    string    `json:"subject"`
	NotBefore  time.Time `json:"not_before"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// NewCertificate makes an RSA key pair and a self-signed certificate named after the server, as PEM.
func NewCertificate(name string, now time.Time) (certPEM, keyPEM string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", err
	}
	name = strings.TrimSpace(oneLine(name))
	if name == "" {
		name = "IT-Kajigger"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(CertificateLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), nil
}

// ParseCertificate reads a certificate and its RSA private key from PEM, and checks that they belong together.
func ParseCertificate(certPEM, keyPEM string) (*Certificate, error) {
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := parseRSAKey(keyPEM)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the certificate and the private key do not belong together")
	}
	return &Certificate{Cert: cert, Key: key}, nil
}

func parseCertPEM(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate found")
	}
	return x509.ParseCertificate(block.Bytes)
}

// parseRSAKey reads an RSA private key in PKCS #8 or PKCS #1 PEM.
func parseRSAKey(keyPEM string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("no private key found")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("the private key is not an RSA key")
	}
	k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the private key cannot be read")
	}
	return k, nil
}

// CertInfoFromPEM describes a certificate. nil when certPEM is empty or unreadable.
func CertInfoFromPEM(certPEM string) *CertInfo {
	if strings.TrimSpace(certPEM) == "" {
		return nil
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return nil
	}
	sum := sha1.Sum(cert.Raw) //nolint:gosec // a name, not a security check
	return &CertInfo{Thumbprint: strings.ToUpper(hex.EncodeToString(sum[:])), Subject: cert.Subject.CommonName,
		NotBefore: cert.NotBefore, ExpiresAt: cert.NotAfter}
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// newJTI returns a random UUID (version 4) for a token's jti claim.
func newJTI() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// signJWT encodes header and claims and signs them: PS256 (RSASSA-PSS with SHA-256) or RS256.
func signJWT(key *rsa.PrivateKey, alg string, header, claims map[string]any) (string, error) {
	header["alg"], header["typ"] = alg, "JWT"
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64url(h) + "." + b64url(c)
	digest := sha256.Sum256([]byte(input))
	var sig []byte
	switch alg {
	case "PS256":
		sig, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "RS256":
		sig, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	default:
		return "", fmt.Errorf("unsupported signing algorithm %s", alg)
	}
	if err != nil {
		return "", err
	}
	return input + "." + b64url(sig), nil
}

// clientAssertion is the signed JWT Entra ID accepts in place of a client secret: PS256, the certificate named by its
// SHA-256 thumbprint (x5t#S256) and, for older token services, its SHA-1 thumbprint (x5t); five minutes of life.
func (c *Certificate) clientAssertion(clientID, audience string, now time.Time) (string, error) {
	s1 := sha1.Sum(c.Cert.Raw) //nolint:gosec // a name, not a security check
	s256 := sha256.Sum256(c.Cert.Raw)
	return signJWT(c.Key, "PS256", map[string]any{"x5t": b64url(s1[:]), "x5t#S256": b64url(s256[:])}, map[string]any{
		"aud": audience, "iss": clientID, "sub": clientID, "jti": newJTI(),
		"iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	})
}

// CertView is a certificate as the settings pages show it: its details, and the certificate itself (PEM) to upload to
// the app registration.
type CertView struct {
	CertInfo
	PEM string `json:"pem"`
}

// ViewCertificate describes a certificate for the settings pages. nil when certPEM is empty or unreadable.
func ViewCertificate(certPEM string) *CertView {
	info := CertInfoFromPEM(certPEM)
	if info == nil {
		return nil
	}
	return &CertView{CertInfo: *info, PEM: certPEM}
}
