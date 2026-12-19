package signing

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sassoftware/relic/v8/lib/pkcs7"
	"github.com/sassoftware/relic/v8/lib/pkcs9"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ---------------------------------------------------------------- helpers

var (
	helloOnce sync.Once
	helloPath string
	helloErr  error
)

// helloExe builds a tiny Windows program with the Go toolchain, once per test run. The tests sign a real
// executable, not a hand-made header.
func helloExe(t *testing.T) string {
	t.Helper()
	helloOnce.Do(func() {
		goBin, err := exec.LookPath("go")
		if err != nil {
			helloErr = err
			return
		}
		dir, err := os.MkdirTemp("", "kajigger-signing-*")
		if err != nil {
			helloErr = err
			return
		}
		src := filepath.Join(dir, "hello.go")
		if err := os.WriteFile(src, []byte("package main\n\nfunc main() { println(\"hello\") }\n"), 0o600); err != nil {
			helloErr = err
			return
		}
		out := filepath.Join(dir, "hello.exe")
		cmd := exec.Command(goBin, "build", "-o", out, src)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
		if b, err := cmd.CombinedOutput(); err != nil {
			helloErr = errors.New("go build: " + err.Error() + ": " + string(b))
			return
		}
		helloPath = out
	})
	if helloErr != nil {
		t.Skipf("cannot build the test executable: %v", helloErr)
	}
	return helloPath
}

// guardedTimestampTransport is the transport timestamp requests use in production. The tests' timestamp services
// listen on loopback, which it refuses, so the other tests run with a plain transport
// (TestTimestampRefusesInternalAddresses checks the guarded one).
var guardedTimestampTransport = timestampTransport

func TestMain(m *testing.M) {
	timestampTransport = http.DefaultTransport
	code := m.Run()
	if helloPath != "" {
		_ = os.RemoveAll(filepath.Dir(helloPath))
	}
	os.Exit(code)
}

// testIdentity is a 2048-bit identity: quick to make, and signing does not depend on the key size.
func testIdentity(t *testing.T, name string) *Identity {
	t.Helper()
	id, err := generate(name, "Test Org", 1, time.Now(), 2048)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func inspectFile(t *testing.T, path string) *Info {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := Inspect(f)
	if err != nil {
		t.Fatalf("inspect %s: %v", filepath.Base(path), err)
	}
	return info
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fakeTSA answers RFC 3161 requests with a token signed by its own certificate.
func fakeTSA(t *testing.T, at time.Time) (http.Handler, *int) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Test Timestamp Authority"},
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	calls := 0
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		var req pkcs9.TimeStampReq
		if _, err := asn1.Unmarshal(body, &req); err != nil || r.Header.Get("Content-Type") != "application/timestamp-query" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		info, err := asn1.Marshal(pkcs9.TSTInfo{Version: 1, Policy: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
			MessageImprint: req.MessageImprint, SerialNumber: big.NewInt(int64(calls)), Nonce: req.Nonce,
			GenTime: asn1.RawValue{Tag: asn1.TagGeneralizedTime, Bytes: []byte(at.UTC().Format("20060102150405Z"))}})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		b := pkcs7.NewBuilder(key, []*x509.Certificate{cert}, crypto.SHA256)
		if err := b.SetContent(pkcs9.OidTSTInfo, info); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = b.AddAuthenticatedAttribute(pkcs7.OidAttributeSigningTime, at.UTC())
		token, err := b.Sign()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out, err := asn1.Marshal(pkcs9.TimeStampResp{Status: pkcs9.PKIStatusInfo{Status: pkcs9.StatusGranted}, TimeStampToken: *token})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(out)
	}), &calls
}

func isProblem(err error, containing string) bool {
	var p *ProblemError
	return errors.As(err, &p) && strings.Contains(p.Message, containing)
}

// ---------------------------------------------------------------- identities

func TestGenerateIsACodeSigningEndEntity(t *testing.T) {
	now := time.Now()
	id, err := Generate("Example MSP Code Signing", "Example MSP", 5, now)
	if err != nil {
		t.Fatal(err)
	}
	c := id.Certificate
	if bits := id.Key.N.BitLen(); bits != 3072 {
		t.Errorf("key size = %d, want 3072", bits)
	}
	if c.Subject.CommonName != "Example MSP Code Signing" || len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != "Example MSP" {
		t.Errorf("subject = %s", c.Subject)
	}
	if SubjectString(c) != "CN=Example MSP Code Signing,O=Example MSP" {
		t.Errorf("subject string = %q", SubjectString(c))
	}
	if c.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("key usage = %v, want digital signature only", c.KeyUsage)
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning || len(c.UnknownExtKeyUsage) != 0 {
		t.Errorf("extended key usage = %v %v, want code signing only", c.ExtKeyUsage, c.UnknownExtKeyUsage)
	}
	if !c.BasicConstraintsValid || c.IsCA {
		t.Errorf("basic constraints: valid=%v ca=%v, want an end entity", c.BasicConstraintsValid, c.IsCA)
	}
	if err := c.CheckSignatureFrom(c); err == nil {
		t.Error("the certificate must not be usable as an issuer")
	}
	if err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		t.Errorf("self-signature does not verify: %v", err)
	}
	if got := c.NotAfter.Sub(now); got < 5*365*24*time.Hour-48*time.Hour || got > 5*366*24*time.Hour+48*time.Hour {
		t.Errorf("validity = %s, want about five years", got)
	}
	d := Describe(c)
	if !d.SelfIssued || d.Key != "RSA 3072" || len(d.SHA256) != 64 || len(d.SHA1) != 40 || d.SHA256 != Fingerprint(c) {
		t.Errorf("describe = %+v", d)
	}
	if err := id.Check(now); err != nil {
		t.Errorf("check: %v", err)
	}
	if err := id.Check(now.AddDate(6, 0, 0)); !isProblem(err, "expired") {
		t.Errorf("check after expiry = %v, want an expiry problem", err)
	}

	// Without an organization the subject is the name alone.
	plain, err := generate("Plain", "", 1, now, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if SubjectString(plain.Certificate) != "CN=Plain" {
		t.Errorf("subject = %q", SubjectString(plain.Certificate))
	}
	for _, bad := range []struct {
		name  string
		years int
	}{{"", 5}, {"x", 0}, {"x", 11}, {strings.Repeat("n", 65), 5}} {
		if _, err := generate(bad.name, "", bad.years, now, 2048); !isProblem(err, "") {
			t.Errorf("generate(%q, %d years) = %v, want a problem", bad.name, bad.years, err)
		}
	}
}

func TestStoredIdentityRoundTrip(t *testing.T) {
	id := testIdentity(t, "Round Trip")
	keyPEM, err := id.KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Restore(id.Certificate.Raw, nil, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Key.Equal(id.Key) || !back.Certificate.Equal(id.Certificate) {
		t.Error("the restored identity differs")
	}
	if _, err := Restore(id.Certificate.Raw, nil, "not a key"); err == nil {
		t.Error("a broken stored key must be refused")
	}
}

func TestLoadPFXAndPEM(t *testing.T) {
	now := time.Now()
	id := testIdentity(t, "Uploaded")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(id.Key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Certificate.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(id.Key)})

	// A second certificate standing in for an issuing certificate.
	other := testIdentity(t, "Issuer Stand-in")
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Certificate.Raw})

	pfx, err := pkcs12.Modern.Encode(id.Key, id.Certificate, []*x509.Certificate{other.Certificate}, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Load(pfx, "s3cret")
	if err != nil {
		t.Fatalf("pfx: %v", err)
	}
	if !got.Certificate.Equal(id.Certificate) || !got.Key.Equal(id.Key) || len(got.Chain) != 1 {
		t.Errorf("pfx: wrong identity (chain %d)", len(got.Chain))
	}
	if err := got.Check(now); err != nil {
		t.Errorf("pfx check: %v", err)
	}
	if _, err := Load(pfx, "wrong"); !isProblem(err, "password is not correct") {
		t.Errorf("pfx with a wrong password = %v", err)
	}
	if _, err := Load(pfx, ""); !isProblem(err, "Enter the password") {
		t.Errorf("pfx without its password = %v", err)
	}
	legacy, err := pkcs12.Legacy.Encode(id.Key, id.Certificate, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(legacy, ""); err != nil {
		t.Errorf("legacy pfx without a password: %v", err)
	}

	// PEM in either order, with either key encoding, and with an extra certificate.
	for name, data := range map[string][]byte{
		"cert then key": append(append([]byte{}, certPEM...), keyPEM...),
		"key then cert": append(append([]byte{}, rsaPEM...), certPEM...),
		"with chain":    bytes.Join([][]byte{otherPEM, keyPEM, certPEM}, nil),
	} {
		got, err := Load(data, "")
		if err != nil {
			t.Errorf("pem %s: %v", name, err)
			continue
		}
		if !got.Certificate.Equal(id.Certificate) || !got.Key.Equal(id.Key) {
			t.Errorf("pem %s: wrong identity", name)
		}
		if name == "with chain" && (len(got.Chain) != 1 || !got.Chain[0].Equal(other.Certificate)) {
			t.Errorf("pem %s: chain = %d certificates", name, len(got.Chain))
		}
	}

	if _, err := Load(certPEM, ""); !isProblem(err, "no private key") {
		t.Errorf("certificate without a key = %v", err)
	}
	if _, err := Load(keyPEM, ""); !isProblem(err, "no certificate") {
		t.Errorf("key without a certificate = %v", err)
	}
	if _, err := Load(append(append([]byte{}, otherPEM...), keyPEM...), ""); !isProblem(err, "does not belong") {
		t.Errorf("mismatched key = %v", err)
	}
	if _, err := Load([]byte("hello, this is not a certificate"), ""); !isProblem(err, "could not be read") {
		t.Errorf("garbage = %v", err)
	}
	if _, err := Load(nil, ""); !isProblem(err, "empty") {
		t.Errorf("empty = %v", err)
	}

	// ECDSA keys are refused in both formats.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecTmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "EC"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	ecDER, _ := x509.CreateCertificate(rand.Reader, ecTmpl, ecTmpl, &ecKey.PublicKey, ecKey)
	ecCert, _ := x509.ParseCertificate(ecDER)
	ecKeyDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecKeyDER})...)
	if _, err := Load(ecPEM, ""); !isProblem(err, "not an RSA key") {
		t.Errorf("ecdsa pem = %v", err)
	}
	ecPFX, err := pkcs12.Modern.Encode(ecKey, ecCert, nil, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(ecPFX, "pw"); !isProblem(err, "not an RSA key") {
		t.Errorf("ecdsa pfx = %v", err)
	}

	// A certificate without the code signing purpose loads but does not pass the check.
	tlsTmpl := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "Web server"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	tlsDER, _ := x509.CreateCertificate(rand.Reader, tlsTmpl, tlsTmpl, &id.Key.PublicKey, id.Key)
	tlsID, err := Load(append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsDER}), keyPEM...), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := tlsID.Check(now); !isProblem(err, "not valid for code signing") {
		t.Errorf("check without the code signing purpose = %v", err)
	}

	// A certificate authority, or one valid for any purpose, is refused even with the code signing purpose.
	for name, tmpl := range map[string]*x509.Certificate{
		"certificate authority": {SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			BasicConstraintsValid: true, IsCA: true},
		"any purpose": {SerialNumber: big.NewInt(6), Subject: pkix.Name{CommonName: "Any"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageAny}},
	} {
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &id.Key.PublicKey, id.Key)
		loaded, err := Load(append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM...), "")
		if err != nil {
			t.Fatal(err)
		}
		if err := loaded.Check(now); !isProblem(err, map[string]string{"certificate authority": "certificate authority", "any purpose": "any purpose"}[name]) {
			t.Errorf("%s: check = %v", name, err)
		}
	}
}

// ---------------------------------------------------------------- signing

func TestSignAndInspectARealExecutable(t *testing.T) {
	exe := helloExe(t)
	dir := t.TempDir()
	id := testIdentity(t, "Test Signer")
	original, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}

	before := inspectFile(t, exe)
	if !before.PE || before.Signed {
		t.Fatalf("unsigned build: PE=%v signed=%v", before.PE, before.Signed)
	}

	signed := filepath.Join(dir, "signed.exe")
	res, err := SignPE(context.Background(), exe, signed, id, SignOptions{Description: "Test program"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Timestamped || res.TimestampProblem != "" {
		t.Errorf("no timestamp was asked for: %+v", res)
	}
	if after, _ := os.ReadFile(exe); !bytes.Equal(after, original) {
		t.Error("signing changed the source file")
	}
	info := inspectFile(t, signed)
	if !info.PE || !info.Signed {
		t.Fatalf("signed build: PE=%v signed=%v", info.PE, info.Signed)
	}
	if !info.DigestOK || info.Problem != "" {
		t.Errorf("digest does not match: %q", info.Problem)
	}
	if info.CertSHA256 != Fingerprint(id.Certificate) || !info.Certificate.Equal(id.Certificate) {
		t.Errorf("signer = %s (%s), want the test certificate", info.Subject, info.CertSHA256)
	}
	if info.Subject != "CN=Test Signer,O=Test Org" || !info.SelfIssued || info.Timestamped {
		t.Errorf("info = %+v", info)
	}
	rawSubject := sha256.Sum256(id.Certificate.RawSubject)
	if info.SubjectSHA256 != hex.EncodeToString(rawSubject[:]) || info.SubjectSHA256 != SubjectFingerprint(id.Certificate) {
		t.Errorf("subject fingerprint = %s, want the SHA-256 of the certificate's raw subject", info.SubjectSHA256)
	}
	if info.SubjectSHA256 == info.CertSHA256 || info.SubjectSHA256 != strings.ToLower(info.SubjectSHA256) || len(info.SubjectSHA256) != 64 {
		t.Errorf("subject fingerprint %q must be 64 lowercase hex characters and differ from the certificate's", info.SubjectSHA256)
	}
	// A new certificate with the same name has the same subject fingerprint and a different certificate one.
	renewed, err := generate("Test Signer", "Test Org", 1, time.Now(), 2048)
	if err != nil {
		t.Fatal(err)
	}
	if SubjectFingerprint(renewed.Certificate) != info.SubjectSHA256 || Fingerprint(renewed.Certificate) == info.CertSHA256 {
		t.Error("a renewed certificate keeps its subject fingerprint and changes its certificate fingerprint")
	}
	// The signer can be read without checking the file against the digest.
	{
		f, err := os.Open(signed)
		if err != nil {
			t.Fatal(err)
		}
		who, err := InspectSigner(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !who.Signed || who.CertSHA256 != info.CertSHA256 || who.SubjectSHA256 != info.SubjectSHA256 || who.Subject != info.Subject || who.DigestOK {
			t.Errorf("signer only: %+v", who)
		}
	}
	signedBytes, _ := os.ReadFile(signed)
	if len(signedBytes) <= len(original) {
		t.Errorf("signed file is %d bytes, the original %d", len(signedBytes), len(original))
	}

	// One flipped byte in the program's body breaks the digest check and nothing else.
	for _, offset := range []int{len(original) / 2, 0x400, len(original) - 1} {
		tampered := append([]byte{}, signedBytes...)
		tampered[offset] ^= 0x01
		path := filepath.Join(dir, "tampered.exe")
		if err := os.WriteFile(path, tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		got := inspectFile(t, path)
		if !got.Signed || got.DigestOK || got.Problem == "" {
			t.Errorf("byte %d flipped: signed=%v digestOK=%v problem=%q, want a failed digest check", offset, got.Signed, got.DigestOK, got.Problem)
		}
		if got.CertSHA256 != info.CertSHA256 {
			t.Errorf("byte %d flipped: the signer is still readable, got %s", offset, got.CertSHA256)
		}
	}

	// A signed file is never signed again unless the caller says the signature is the server's own.
	again := filepath.Join(dir, "again.exe")
	if _, err := SignPE(context.Background(), signed, again, id, SignOptions{}); !errors.Is(err, ErrAlreadySigned) {
		t.Errorf("signing a signed file = %v, want ErrAlreadySigned", err)
	}
	if _, err := os.Stat(again); !errors.Is(err, os.ErrNotExist) {
		t.Error("a refused signature must not leave a file behind")
	}
	other := testIdentity(t, "Second Signer")
	if _, err := SignPE(context.Background(), signed, again, other, SignOptions{ReplaceExisting: true}); err != nil {
		t.Fatal(err)
	}
	replaced := inspectFile(t, again)
	if !replaced.Signed || !replaced.DigestOK || replaced.CertSHA256 != Fingerprint(other.Certificate) {
		t.Errorf("re-signed: %+v", replaced)
	}
	// Signing again with the same identity gives the same file: the earlier signature was replaced, not
	// added to (RSA PKCS #1 v1.5 signatures are deterministic, and there is no timestamp here).
	same := filepath.Join(dir, "same.exe")
	if _, err := SignPE(context.Background(), again, same, id, SignOptions{Description: "Test program", ReplaceExisting: true}); err != nil {
		t.Fatal(err)
	}
	if sameBytes, _ := os.ReadFile(same); !bytes.Equal(sameBytes, signedBytes) {
		t.Errorf("signing again with the first identity gave a different file (%d bytes, first %d)", len(sameBytes), len(signedBytes))
	}

	// The chain of an uploaded certificate travels in the signature.
	withChain := &Identity{Certificate: id.Certificate, Key: id.Key, Chain: []*x509.Certificate{other.Certificate}}
	chained := filepath.Join(dir, "chained.exe")
	if _, err := SignPE(context.Background(), exe, chained, withChain, SignOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := inspectFile(t, chained); !got.Signed || !got.DigestOK || got.CertSHA256 != Fingerprint(id.Certificate) {
		t.Errorf("signed with a chain: %+v", got)
	}
}

func TestFilesThatAreNotPrograms(t *testing.T) {
	dir := t.TempDir()
	id := testIdentity(t, "Test Signer")
	for name, content := range map[string][]byte{
		"empty":       {},
		"text":        []byte("#!/bin/sh\necho hello\n"),
		"elf":         append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 200)...),
		"mz only":     append([]byte{'M', 'Z'}, make([]byte, 200)...),
		"short mz":    {'M', 'Z', 0},
		"zip archive": append([]byte{'P', 'K', 3, 4}, make([]byte, 100)...),
	} {
		path := filepath.Join(dir, "file.bin")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if info := inspectFile(t, path); info.PE || info.Signed {
			t.Errorf("%s: PE=%v signed=%v", name, info.PE, info.Signed)
		}
		out := filepath.Join(dir, "out.bin")
		if _, err := SignPE(context.Background(), path, out, id, SignOptions{}); !errors.Is(err, ErrNotPE) {
			t.Errorf("%s: sign = %v, want ErrNotPE", name, err)
		}
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a failed signature left a file behind", name)
		}
	}
}

func TestTimestamp(t *testing.T) {
	exe := helloExe(t)
	dir := t.TempDir()
	id := testIdentity(t, "Test Signer")
	at := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	tsa, calls := fakeTSA(t, at)
	good := httptest.NewServer(tsa)
	defer good.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "out of order", http.StatusServiceUnavailable)
	}))
	defer broken.Close()
	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not a timestamp")) }))
	defer garbage.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()

	// The first service that answers is used; the ones before it are skipped over.
	out := filepath.Join(dir, "stamped.exe")
	res, err := SignPE(context.Background(), exe, out, id, SignOptions{
		TimestampURLs: []string{"ftp://not-http.example/", broken.URL, garbage.URL, slow.URL, good.URL}, TimestampTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Timestamped || res.TimestampURL != good.URL || res.TimestampProblem != "" || *calls != 1 {
		t.Errorf("result = %+v after %d calls", res, *calls)
	}
	info := inspectFile(t, out)
	if !info.Signed || !info.DigestOK || !info.Timestamped || !info.SigningTime.Equal(at) {
		t.Errorf("stamped: signed=%v digestOK=%v timestamped=%v at %s (want %s)", info.Signed, info.DigestOK, info.Timestamped, info.SigningTime, at)
	}
	if info.CertSHA256 != Fingerprint(id.Certificate) {
		t.Errorf("the signer of a timestamped file is the signing certificate, got %s", info.Subject)
	}

	// When no service answers the file is signed anyway, and the result says so.
	plain := filepath.Join(dir, "plain.exe")
	res, err = SignPE(context.Background(), exe, plain, id, SignOptions{TimestampURLs: []string{broken.URL, slow.URL}, TimestampTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if res.Timestamped || !strings.Contains(res.TimestampProblem, "HTTP 503") || !strings.Contains(res.TimestampProblem, "no answer within") {
		t.Errorf("result = %+v", res)
	}
	if info := inspectFile(t, plain); !info.Signed || !info.DigestOK || info.Timestamped {
		t.Errorf("unstamped: %+v", info)
	}

	// A canceled request is an error, not an unstamped signature.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SignPE(ctx, exe, filepath.Join(dir, "canceled.exe"), id, SignOptions{TimestampURLs: []string{good.URL}}); err == nil {
		t.Error("signing with a canceled context must fail")
	}
}

func TestCheckTimestampURL(t *testing.T) {
	for _, ok := range []string{"http://timestamp.digicert.com", "https://ts.example.com/rfc3161"} {
		if err := CheckTimestampURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "timestamp.digicert.com", "ftp://ts.example.com", "file:///etc/passwd", "http://", "http://user:pw@ts.example.com"} {
		if err := CheckTimestampURL(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}
