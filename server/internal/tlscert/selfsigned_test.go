package tlscert

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestNewSelfSigned(t *testing.T) {
	now := time.Now()
	chain, key, ac, err := newSelfSigned([]string{"rmm.example.com", "*.example.net"}, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ac.Leaf
	if leaf.IsCA || leaf.Subject.CommonName != "rmm.example.com" || leaf.Issuer.String() != leaf.Subject.String() {
		t.Fatalf("leaf: CA %v, subject %q, issuer %q", leaf.IsCA, leaf.Subject, leaf.Issuer)
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 825*24*time.Hour+time.Hour {
		t.Fatalf("valid for %v, longer than Apple platforms accept", life)
	}
	// Untrusted as it is; installed as a trusted root, it is valid for its names and nothing else.
	if trustProblem([]*x509.Certificate{leaf}) == "" {
		t.Fatal("a self-signed certificate should not lead to a trusted root")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	for _, host := range []string{"rmm.example.com", "a.example.net"} {
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	if uncovered(leaf, []string{"other.example.com"}) == "" {
		t.Error("covers a name it was not made for")
	}
	// The upload path accepts it too, so a downloaded copy with its key could be uploaded elsewhere.
	if _, _, _, err := parseUpload(uploadInput{Certificate: chain, PrivateKey: key}); err != nil {
		t.Fatalf("parseUpload: %v", err)
	}
}
