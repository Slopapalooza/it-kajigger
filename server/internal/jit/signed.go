package jit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Signature domains (docs/jit-admin.md section 4.2). The domain is signed together with the statement, so a
// signature made for one purpose never passes for another.
const (
	domainUp     = "itkj-jit-up-v1"
	domainPolicy = "itkj-jit-policy-v1"
	domainRotate = "itkj-jit-rotate-v1"
	// Grants (section 4.2). Contract 1's grant domain, itkj-jit-grant-v1, is no longer signed under; a grant signed
	// under it never passes as one of these.
	domainGrantV2 = "itkj-jit-grant-v2"
)

// Signed is the one shape everything signed takes: the statement is the base64 of the JSON bytes exactly as they
// were signed.
type Signed struct {
	KeyID     string `json:"key_id"`
	Statement string `json:"statement"`
	Signature string `json:"signature"`
}

var (
	errWrongKey     = errors.New("signed by another key")
	errBadKey       = errors.New("the public key is not an Ed25519 key")
	errMalformed    = errors.New("the signed statement is malformed")
	errBadSignature = errors.New("the signature does not verify")
)

// KeyID is the first 16 hex characters of the SHA-256 of the raw 32-byte public key.
func KeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func signedMessage(domain string, statement []byte) []byte {
	m := make([]byte, 0, len(domain)+1+len(statement))
	m = append(m, domain...)
	m = append(m, '\n')
	return append(m, statement...)
}

// Sign signs statement for domain.
func Sign(domain string, statement []byte, key ed25519.PrivateKey) Signed {
	pub := key.Public().(ed25519.PublicKey)
	return Signed{
		KeyID:     KeyID(pub),
		Statement: base64.StdEncoding.EncodeToString(statement),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, signedMessage(domain, statement))),
	}
}

// Verify checks s for domain with pub and returns the statement bytes. The caller parses them and checks
// everything else (audience, freshness, replay).
func Verify(s Signed, domain string, pub []byte) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errBadKey
	}
	if s.KeyID != KeyID(pub) {
		return nil, errWrongKey
	}
	statement, err := base64.StdEncoding.DecodeString(s.Statement)
	if err != nil {
		return nil, errMalformed
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errMalformed
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), signedMessage(domain, statement), sig) {
		return nil, errBadSignature
	}
	return statement, nil
}
