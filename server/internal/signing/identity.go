// Package signing creates and loads code-signing identities and puts Authenticode signatures on Windows
// programs (PE files: .exe and .dll). It has no database or HTTP server dependencies, so it can be tested on
// its own; internal/rmm decides when to sign and where identities are kept.
//
// A file that already carries a signature is never changed unless the caller says the existing signature is
// the server's own (SignOptions.ReplaceExisting). Nothing here removes a signature.
package signing

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// KeyBits is the size of the RSA key of a certificate this package creates. Windows code signing policy
// needs RSA (not ECDSA) with at most 4096 bits; 3072 is the current minimum for publicly trusted
// code-signing certificates, so the built-in certificate matches it.
const KeyBits = 3072

// Identity is a code-signing certificate with its private key.
type Identity struct {
	Certificate *x509.Certificate
	// Chain holds the issuing certificates that came with an uploaded certificate (never the leaf). They are
	// included in signatures so Windows can build the chain to a root it trusts.
	Chain []*x509.Certificate
	Key   *rsa.PrivateKey
}

// A ProblemError describes something wrong with a file or a certificate in a sentence that can be shown to
// the person who supplied it.
type ProblemError struct{ Message string }

func (e *ProblemError) Error() string { return e.Message }

func problem(format string, args ...any) error {
	return &ProblemError{Message: fmt.Sprintf(format, args...)}
}

// Generate creates a self-signed code-signing identity: an RSA end-entity certificate whose only purpose is
// code signing (key usage digital signature, extended key usage code signing, not a certificate authority),
// which is the shape Microsoft documents for a self-signed signing certificate. organization may be empty.
func Generate(commonName, organization string, years int, now time.Time) (*Identity, error) {
	return generate(commonName, organization, years, now, KeyBits)
}

func generate(commonName, organization string, years int, now time.Time, bits int) (*Identity, error) {
	commonName, organization = strings.TrimSpace(commonName), strings.TrimSpace(organization)
	if commonName == "" {
		return nil, problem("The certificate needs a name (common name).")
	}
	if len(commonName) > 64 || len(organization) > 64 {
		return nil, problem("The certificate name and the organization are limited to 64 characters each.")
	}
	if years < 1 || years > 10 {
		return nil, problem("The certificate can be valid for 1 to 10 years.")
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	subject := pkix.Name{CommonName: commonName}
	if organization != "" {
		subject.Organization = []string{organization}
	}
	keyID := sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             now.Add(-time.Hour).UTC(), // tolerate a device clock that runs a little behind
		NotAfter:              now.AddDate(years, 0, 0).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          keyID[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Identity{Certificate: cert, Key: key}, nil
}

// Load reads a certificate and its private key from a PFX/P12 file or from PEM text (a certificate, its
// private key, and optionally the issuing certificates). password may be empty. Problems with the file come
// back as a *ProblemError; the password and the key never appear in an error.
func Load(data []byte, password string) (*Identity, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, problem("The file is empty.")
	}
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		return loadPEM(data, password)
	}
	return loadPFX(data, password)
}

func loadPFX(data []byte, password string) (*Identity, error) {
	key, cert, chain, err := pkcs12.DecodeChain(data, password)
	switch {
	case errors.Is(err, pkcs12.ErrIncorrectPassword):
		if password == "" {
			return nil, problem("This file is protected by a password. Enter the password.")
		}
		return nil, problem("The password is not correct for this file.")
	case err != nil:
		return nil, problem("The file could not be read as a PFX/P12 file or as PEM text. It must hold one certificate and its private key.")
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, problem("The private key is not an RSA key. Windows code signing needs an RSA key (ECDSA is not supported).")
	}
	// DecodeChain takes the first certificate in the file as the leaf; some tools export the issuer first. The
	// signing certificate is the one the private key belongs to.
	all := append([]*x509.Certificate{cert}, chain...)
	for i, c := range all {
		if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && pub.Equal(&rsaKey.PublicKey) {
			rest := append(append([]*x509.Certificate{}, all[:i]...), all[i+1:]...)
			return &Identity{Certificate: c, Chain: rest, Key: rsaKey}, nil
		}
	}
	return &Identity{Certificate: cert, Chain: chain, Key: rsaKey}, nil
}

func loadPEM(data []byte, password string) (*Identity, error) {
	var certs []*x509.Certificate
	var key *rsa.PrivateKey
	sawKey := false
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, problem("A certificate in the file could not be read.")
			}
			certs = append(certs, c)
		case block.Type == "ENCRYPTED PRIVATE KEY":
			return nil, problem("The private key in this PEM file is encrypted in a way the server cannot read. Upload a PFX/P12 file instead, or PEM text whose key is not encrypted.")
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			sawKey = true
			der := block.Bytes
			//nolint:staticcheck // legacy "Proc-Type: 4,ENCRYPTED" PEM is still what some tools export
			if x509.IsEncryptedPEMBlock(block) {
				var err error
				//nolint:staticcheck
				if der, err = x509.DecryptPEMBlock(block, []byte(password)); err != nil {
					if password == "" {
						return nil, problem("The private key in this file is protected by a password. Enter the password.")
					}
					return nil, problem("The password is not correct for the private key in this file.")
				}
			}
			k, err := parseRSAKey(der)
			if err != nil {
				return nil, err
			}
			key = k
		}
	}
	if len(certs) == 0 {
		return nil, problem("The file holds no certificate.")
	}
	if key == nil {
		if sawKey {
			return nil, problem("The private key in the file could not be read.")
		}
		return nil, problem("The file holds no private key. Signing needs the certificate together with its private key.")
	}
	id := &Identity{Key: key}
	for _, c := range certs {
		pub, ok := c.PublicKey.(*rsa.PublicKey)
		if ok && id.Certificate == nil && pub.Equal(&key.PublicKey) {
			id.Certificate = c
			continue
		}
		id.Chain = append(id.Chain, c)
	}
	if id.Certificate == nil {
		return nil, problem("The private key in the file does not belong to any certificate in it.")
	}
	return id, nil
}

func parseRSAKey(der []byte) (*rsa.PrivateKey, error) {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, problem("The private key is not an RSA key. Windows code signing needs an RSA key (ECDSA is not supported).")
	}
	if _, err := x509.ParseECPrivateKey(der); err == nil {
		return nil, problem("The private key is not an RSA key. Windows code signing needs an RSA key (ECDSA is not supported).")
	}
	return nil, problem("The private key in the file could not be read.")
}

// Check reports whether the identity can be used for Windows code signing at the given time: an RSA key of
// 2048 to 4096 bits that belongs to the certificate, the code signing purpose, and a validity period that
// includes now. The error is a *ProblemError.
func (id *Identity) Check(now time.Time) error {
	if id == nil || id.Certificate == nil || id.Key == nil {
		return problem("Signing needs a certificate together with its private key.")
	}
	pub, ok := id.Certificate.PublicKey.(*rsa.PublicKey)
	if !ok {
		return problem("The certificate does not have an RSA key. Windows code signing needs an RSA key (ECDSA is not supported).")
	}
	if !pub.Equal(&id.Key.PublicKey) {
		return problem("The private key does not belong to the certificate.")
	}
	if bits := pub.N.BitLen(); bits < 2048 || bits > 4096 {
		return problem("The certificate has a %d-bit RSA key. Windows code signing needs 2048 to 4096 bits.", bits)
	}
	if !HasCodeSigningPurpose(id.Certificate) {
		return problem("The certificate is not valid for code signing (it lacks the code signing purpose in its extended key usage).")
	}
	// Agents add a self-issued signing certificate to the machine's trusted root store, and refuse to
	// for one that could also issue certificates or serve any purpose (docs/agent-protocol.md section 10).
	// Such a certificate is refused here too, so it never becomes the identity in the first place.
	c := id.Certificate
	if (c.BasicConstraintsValid && c.IsCA) || c.KeyUsage&x509.KeyUsageCertSign != 0 {
		return problem("The certificate can issue other certificates (it is a certificate authority). Use a certificate made for code signing only.")
	}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageAny {
			return problem("The certificate is valid for any purpose. Use a certificate whose extended key usage names code signing only.")
		}
	}
	// A self-issued certificate goes into the trusted root store of managed devices, where agents accept it only
	// when code signing is its one purpose; one that could also authenticate web servers or clients is refused.
	if bytes.Equal(c.RawSubject, c.RawIssuer) && (len(c.ExtKeyUsage) != 1 || len(c.UnknownExtKeyUsage) > 0) {
		return problem("A self-signed certificate must name code signing as its only purpose. This one has other purposes as well.")
	}
	if now.After(id.Certificate.NotAfter) {
		return problem("The certificate expired on %s.", id.Certificate.NotAfter.UTC().Format("January 2, 2006"))
	}
	if now.Before(id.Certificate.NotBefore) {
		return problem("The certificate is not valid until %s.", id.Certificate.NotBefore.UTC().Format("January 2, 2006"))
	}
	return nil
}

// HasCodeSigningPurpose reports whether the certificate names code signing (or any purpose) in its extended
// key usage. A certificate without the extension is refused: nothing says it was issued for signing code.
func HasCodeSigningPurpose(c *x509.Certificate) bool {
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageCodeSigning || u == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

// KeyPEM returns the private key as PKCS#8 PEM text. It is what the caller seals in the vault; it must never
// be returned to a client or logged.
func (id *Identity) KeyPEM() (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(id.Key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// Restore rebuilds an identity from what was stored: the certificate (DER), the issuing certificates (DER,
// may be empty), and the private key as returned by KeyPEM.
func Restore(certDER []byte, chainDER [][]byte, keyPEM string) (*Identity, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("stored signing certificate: %w", err)
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("stored signing key is not PEM")
	}
	key, err := parseRSAKey(block.Bytes)
	if err != nil {
		return nil, errors.New("stored signing key could not be read")
	}
	id := &Identity{Certificate: cert, Key: key}
	for _, der := range chainDER {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("stored signing certificate chain: %w", err)
		}
		id.Chain = append(id.Chain, c)
	}
	return id, nil
}

// CertInfo is the public description of a certificate.
type CertInfo struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	SHA256     string    `json:"sha256"` // hex SHA-256 of the DER certificate
	SHA1       string    `json:"sha1"`   // hex SHA-1 (what Windows calls the thumbprint)
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	SelfIssued bool      `json:"self_issued"`
	Key        string    `json:"key"` // for example "RSA 3072"
}

// Describe returns the public description of a certificate.
func Describe(c *x509.Certificate) CertInfo {
	s256, s1 := sha256.Sum256(c.Raw), sha1.Sum(c.Raw)
	return CertInfo{
		Subject: SubjectString(c), Issuer: c.Issuer.String(),
		SHA256: hex.EncodeToString(s256[:]), SHA1: hex.EncodeToString(s1[:]),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		SelfIssued: bytes.Equal(c.RawSubject, c.RawIssuer), Key: keyDescription(c),
	}
}

// SubjectString is the certificate's subject as one line (RFC 2253 order: "CN=Example,O=Example Inc").
func SubjectString(c *x509.Certificate) string { return c.Subject.String() }

// Fingerprint is the hex SHA-256 of the DER certificate, the value publishers are pinned by.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// SubjectFingerprint is the lowercase hex SHA-256 of the certificate's subject exactly as it is encoded in
// the certificate (the raw DER name). Two certificates have the same value only when their subjects are
// identical byte for byte, so it identifies a publisher without comparing name strings, whose text form
// differs between tools.
func SubjectFingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubject)
	return hex.EncodeToString(sum[:])
}

func keyDescription(c *x509.Certificate) string {
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", pub.N.BitLen())
	default:
		return c.PublicKeyAlgorithm.String()
	}
}
