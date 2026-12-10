package jit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"kajigger/internal/jit/wire"
)

// oldGrantDomain is contract 1's grant domain. Nothing is signed under it any more; the first test vector of section
// 4.2 uses it, and a signature under it must never pass as a grant v2.
const oldGrantDomain = "itkj-jit-grant-v1"

// The test vector of docs/jit-admin.md section 4.2; the broker's jit-common crate tests against the same one.
func TestSignedStatementVector(t *testing.T) {
	seed := bytes.Repeat([]byte{0x07}, ed25519.SeedSize)
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public().(ed25519.PublicKey)
	if got := base64.StdEncoding.EncodeToString(pub); got != "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=" {
		t.Fatalf("public key = %s", got)
	}
	statement := []byte(`{"v":1,"type":"launch"}`)
	s := Sign(oldGrantDomain, statement, key)
	want := Signed{KeyID: "fe812c12f3ab4ce6", Statement: "eyJ2IjoxLCJ0eXBlIjoibGF1bmNoIn0=",
		Signature: "YjNWSOuYlUiN20pZ1EH9/LvDMDlgxOiqEiBGZgVEgcct3H67iYsviApXLMWP6PI0Q9vq+K+EO3EBiXuON4WfBA=="}
	if s != want {
		t.Fatalf("signed = %+v, want %+v", s, want)
	}
	got, err := Verify(want, oldGrantDomain, pub)
	if err != nil || !bytes.Equal(got, statement) {
		t.Fatalf("verify = %q, %v", got, err)
	}
}

// The second vector of docs/jit-admin.md section 4.2: a grant v2 statement under the grant-v2 domain, with the
// same key. The broker's jit-common crate tests against the same one.
func TestSignedStatementVectorGrantV2(t *testing.T) {
	if domainGrantV2 != wire.DomainGrantV2 {
		t.Fatalf("domain = %s, want %s", domainGrantV2, wire.DomainGrantV2)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x07}, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	statement := []byte(`{"v":2,"type":"native_release"}`)
	s := Sign(domainGrantV2, statement, key)
	want := Signed{KeyID: "fe812c12f3ab4ce6", Statement: "eyJ2IjoyLCJ0eXBlIjoibmF0aXZlX3JlbGVhc2UifQ==",
		Signature: "A3UrjFzZ2VAjpOLdAfcqhZJDa6Qg9ecm1LdlYbRE1F/SwO4gp5Gyn06VJpkSq3Mw77bjmj5EndZhza8dHjfDDw=="}
	if s != want {
		t.Fatalf("signed = %+v, want %+v", s, want)
	}
	if got, err := Verify(want, domainGrantV2, pub); err != nil || !bytes.Equal(got, statement) {
		t.Fatalf("verify = %q, %v", got, err)
	}
	// Neither grant domain accepts the other's signature.
	if _, err := Verify(want, oldGrantDomain, pub); err != errBadSignature {
		t.Fatalf("v2 signature under v1: %v", err)
	}
	v1 := Sign(oldGrantDomain, statement, key)
	if _, err := Verify(v1, domainGrantV2, pub); err != errBadSignature {
		t.Fatalf("v1 signature under v2: %v", err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	_, a, _ := ed25519.GenerateKey(nil)
	_, b, _ := ed25519.GenerateKey(nil)
	pubA, pubB := a.Public().(ed25519.PublicKey), b.Public().(ed25519.PublicKey)
	s := Sign(domainPolicy, []byte(`{}`), a)
	if _, err := Verify(s, domainGrantV2, pubA); err != errBadSignature {
		t.Fatalf("other domain: %v", err)
	}
	if _, err := Verify(s, domainPolicy, pubB); err != errWrongKey {
		t.Fatalf("other key: %v", err)
	}
	forged := s
	forged.KeyID = KeyID(pubB)
	if _, err := Verify(forged, domainPolicy, pubB); err != errBadSignature {
		t.Fatalf("forged key id: %v", err)
	}
	changed := s
	changed.Statement = base64.StdEncoding.EncodeToString([]byte(`{"a":1}`))
	if _, err := Verify(changed, domainPolicy, pubA); err != errBadSignature {
		t.Fatalf("changed statement: %v", err)
	}
	if _, err := Verify(Signed{KeyID: s.KeyID, Statement: "!", Signature: s.Signature}, domainPolicy, pubA); err != errMalformed {
		t.Fatalf("bad base64: %v", err)
	}
	if _, err := Verify(s, domainPolicy, []byte{1, 2, 3}); err != errBadKey {
		t.Fatalf("short key: %v", err)
	}
}
