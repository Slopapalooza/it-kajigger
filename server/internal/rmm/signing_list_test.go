package rmm

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

// The agent checks these lists (agent/crates/agent/src/signing/pin.rs); the vector below is pinned on both
// sides, so a change to the format here that the agent would not accept fails one of the two tests.
func TestSignedPublisherListFormat(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	key := ed25519.NewKeyFromSeed(seed)
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	pubs := []signingPublisher{{Match: "certificate", SHA256: "ab", Subject: "CN=Example MSP Code Signing", Certificate: "AAEC", SelfIssued: true,
		current: true, builds: 3}}
	list, statement, signature, err := signPublisherList(key, 7, at, pubs)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), signingListMessage(statement), signature) {
		t.Fatal("the signature does not verify")
	}
	var parsed map[string]any
	if err := json.Unmarshal(statement, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["v"] != float64(1) || parsed["seq"] != float64(7) || parsed["key"] != list.Key || parsed["issued_at"] != "2026-11-28T12:00:00Z" {
		t.Errorf("statement = %s", statement)
	}
	if got := parsed["publishers"].([]any)[0].(map[string]any); got["match"] != "certificate" || got["current"] != nil || got["builds"] != nil {
		t.Errorf("publisher = %v (unexported fields must not be signed)", got)
	}
	const wantStatement = `eyJ2IjoxLCJzZXEiOjcsImtleSI6ImViVldMby9tVlBsQWVMRVM2S21McDVBZmhUcm1sYjdYNE9PUkM2MEVsbVE9IiwiaXNzdWVkX2F0IjoiMjAyNi0xMS0yOFQxMjowMDowMFoiLCJwdWJsaXNoZXJzIjpbeyJtYXRjaCI6ImNlcnRpZmljYXRlIiwic2hhMjU2IjoiYWIiLCJzdWJqZWN0IjoiQ049RXhhbXBsZSBNU1AgQ29kZSBTaWduaW5nIiwiY2VydGlmaWNhdGUiOiJBQUVDIiwic2VsZl9pc3N1ZWQiOnRydWV9XX0=`
	if list.Statement != wantStatement {
		t.Errorf("statement changed; update the vector in pin.rs too:\nkey %s\nstatement %s\nsignature %s", list.Key, list.Statement, list.Signature)
	}
	// An empty list is an empty array, never null.
	_, empty, _, _ := signPublisherList(key, 8, at, nil)
	var e struct {
		Publishers []any `json:"publishers"`
	}
	if err := json.Unmarshal(empty, &e); err != nil || e.Publishers == nil {
		t.Errorf("empty statement = %s", empty)
	}
	if fp := signingListKeyFingerprint(list.Key); len(fp) != 64 {
		t.Errorf("fingerprint = %q", fp)
	}
	if signingListKeyFingerprint("not base64!") != "" {
		t.Error("a bad key has no fingerprint")
	}
	if list.Signature != "/TO1TsntXe/c1s+gifEb4GO1chzn5078Il/lHNECCBoC0vtIsM09e/PYiDlraJhB08XX72ZEUd5h54rfugX3BQ==" {
		t.Errorf("signature = %s", list.Signature)
	}
	_ = base64.StdEncoding
}
