package signing

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/pkcs7"
)

// ---------------------------------------------------------------- a fake Artifact Signing service

// fakeCA is a root and an issuing CA, standing in for Microsoft's Identity Verification root and its
// "ID Verified CS EOC CA", which issue a new code-signing certificate every day for the same subject.
type fakeCA struct {
	root, issuer       *x509.Certificate
	rootKey, issuerKey *rsa.PrivateKey
	subject            pkix.Name
	serial             int64
}

func newFakeCA(t *testing.T) *fakeCA {
	t.Helper()
	ca := &fakeCA{subject: pkix.Name{CommonName: "Example MSP LLC", Organization: []string{"Example MSP LLC"},
		Locality: []string{"Portland"}, Province: []string{"Oregon"}, Country: []string{"US"}}}
	mk := func(name string, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		ca.serial++
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(ca.serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, key
	}
	ca.root, ca.rootKey = mk("Test Identity Verification Root", nil, nil)
	ca.issuer, ca.issuerKey = mk("Test ID Verified CS EOC CA 01", ca.root, ca.rootKey)
	return ca
}

// leaf issues one day's certificate: a new key and serial number, the same subject, valid for three days.
func (ca *fakeCA) leaf(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca.serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(ca.serial), Subject: ca.subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(71 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 97, 1, 0}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.issuer, &key.PublicKey, ca.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

// encodeCertificates encodes certificates the way Artifact Signing does: a PKCS #7 bundle, as base64 text with
// CRLF every 64 characters, base64-encoded again.
func encodeCertificates(t *testing.T, certs ...*x509.Certificate) string {
	t.Helper()
	raw := make(pkcs7.RawCertificates, len(certs))
	for i, c := range certs {
		raw[i] = asn1.RawValue{FullBytes: c.Raw}
	}
	content, _ := pkcs7.NewContentInfo(pkcs7.OidData, nil)
	bundle := pkcs7.ContentInfoSignedData{ContentType: pkcs7.OidSignedData,
		Content: pkcs7.SignedData{Version: 1, DigestAlgorithmIdentifiers: []pkix.AlgorithmIdentifier{}, ContentInfo: content, Certificates: raw}}
	der, err := bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	text := base64.StdEncoding.EncodeToString(der)
	var lines []string
	for len(text) > 64 {
		lines, text = append(lines, text[:64]), text[64:]
	}
	lines = append(lines, text)
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\r\n")))
}

// fakeAzure is Microsoft Entra ID's token endpoint and the Artifact Signing data plane, under one test server.
type fakeAzure struct {
	t  *testing.T
	ca *fakeCA

	mu         sync.Mutex
	cert       *x509.Certificate
	key        *rsa.PrivateKey
	ops        map[string]*fakeOp
	tokens     int
	signs      int
	polls      int
	pending    int    // status requests answered "InProgress" before an operation finishes
	newShape   bool   // answer in the shape of the 2024-06-15 specification: "id", "Running", and "result"
	finalState string // "" for Succeeded
	// wrongCert makes the service return a certificate other than the one it signed with.
	wrongCert *x509.Certificate
	// signError and tokenError, when set, are the status and body of a refusal.
	signStatus, tokenStatus int
	signError, tokenError   string
}

type fakeOp struct {
	sig   []byte
	chain string
	polls int
}

const (
	fakeTenant = "11111111-2222-3333-4444-555555555555"
	fakeClient = "66666666-7777-8888-9999-000000000000"
	fakeSecret = "client-secret-that-must-never-show"
	fakeToken  = "the-access-token"
)

func newFakeAzure(t *testing.T) (*fakeAzure, *httptest.Server) {
	t.Helper()
	f := &fakeAzure{t: t, ca: newFakeCA(t), ops: map[string]*fakeOp{}}
	f.rotate()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

// rotate makes the service sign with a new day's certificate from now on.
func (f *fakeAzure) rotate() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cert, f.key = f.ca.leaf(f.t)
}

func (f *fakeAzure) current() *x509.Certificate {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cert
}

func (f *fakeAzure) counts() (tokens, signs, polls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens, f.signs, f.polls
}

func (f *fakeAzure) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	const signPath = "/codesigningaccounts/example-account/certificateprofiles/example-profile/sign"
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/"+fakeTenant+"/oauth2/v2.0/token":
		f.tokens++
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != fakeClient ||
			r.PostForm.Get("scope") != "https://codesigning.azure.net/.default" {
			reply(http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "AADSTS900144: bad form."})
			return
		}
		if f.tokenStatus != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.tokenStatus)
			_, _ = w.Write([]byte(f.tokenError))
			return
		}
		if r.PostForm.Get("client_secret") != fakeSecret {
			reply(http.StatusUnauthorized, map[string]string{"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
			return
		}
		reply(http.StatusOK, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": fakeToken})
		return
	case r.Header.Get("Authorization") != "Bearer "+fakeToken:
		reply(http.StatusUnauthorized, map[string]any{"errorDetail": map[string]any{"code": "Unauthorized", "message": "No token."}})
		return
	case r.URL.Query().Get("api-version") != AzureAPIVersion:
		reply(http.StatusBadRequest, map[string]any{"errorDetail": map[string]any{"code": "BadApiVersion", "message": "Wrong api-version."}})
		return
	case r.Method == http.MethodPost && r.URL.Path == signPath:
		f.signs++
		if f.signStatus != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.signStatus)
			_, _ = w.Write([]byte(f.signError))
			return
		}
		var in struct{ SignatureAlgorithm, Digest string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.SignatureAlgorithm != "RS256" {
			reply(http.StatusBadRequest, map[string]any{"errorDetail": map[string]any{"code": "BadRequest", "message": "Bad body."}})
			return
		}
		digest, err := base64.StdEncoding.DecodeString(in.Digest)
		if err != nil || len(digest) != 32 {
			reply(http.StatusBadRequest, map[string]any{"errorDetail": map[string]any{"code": "BadRequest", "message": "Bad digest."}})
			return
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest)
		if err != nil {
			reply(http.StatusInternalServerError, nil)
			return
		}
		returned := f.cert
		if f.wrongCert != nil {
			returned = f.wrongCert
		}
		id := fmt.Sprintf("op-%d", f.signs)
		f.ops[id] = &fakeOp{sig: sig, chain: encodeCertificates(f.t, returned, f.ca.issuer, f.ca.root)}
		reply(http.StatusAccepted, f.status(id, "InProgress", nil))
		return
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, signPath+"/"):
		f.polls++
		op := f.ops[strings.TrimPrefix(r.URL.Path, signPath+"/")]
		if op == nil {
			reply(http.StatusNotFound, map[string]any{"errorDetail": map[string]any{"code": "NotFound", "message": "No such operation."}})
			return
		}
		if op.polls++; op.polls <= f.pending {
			reply(http.StatusOK, f.status(strings.TrimPrefix(r.URL.Path, signPath+"/"), "InProgress", nil))
			return
		}
		state := "Succeeded"
		if f.finalState != "" {
			state = f.finalState
		}
		reply(http.StatusOK, f.status(strings.TrimPrefix(r.URL.Path, signPath+"/"), state, op))
		return
	}
	reply(http.StatusNotFound, map[string]any{"errorDetail": map[string]any{"code": "NotFound", "message": "Not found: " + r.URL.Path}})
}

// status is an operation's status in the shape the service answers with (caller holds f.mu).
func (f *fakeAzure) status(id, state string, op *fakeOp) map[string]any {
	var sig, chain any
	if op != nil && state == "Succeeded" {
		sig, chain = base64.StdEncoding.EncodeToString(op.sig), op.chain
	}
	if f.newShape {
		if state == "InProgress" {
			state = "Running"
		}
		out := map[string]any{"id": id, "status": state}
		if sig != nil {
			out["result"] = map[string]any{"signature": sig, "signingCertificate": chain}
		}
		if state == "Failed" {
			out["error"] = map[string]any{"code": "SigningFailed", "message": "The certificate profile is not active"}
		}
		return out
	}
	return map[string]any{"operationId": id, "status": state, "signature": sig, "signingCertificate": chain}
}

func (f *fakeAzure) signer(t *testing.T, srv *httptest.Server, secret string) *AzureSigner {
	t.Helper()
	s, err := NewAzureSigner(AzureConfig{Endpoint: srv.URL, Account: "example-account", Profile: "example-profile",
		TenantID: fakeTenant, ClientID: fakeClient, ClientSecret: secret, AuthorityURL: srv.URL, AllowHTTP: true,
		HTTPClient: srv.Client(), PollInterval: 20 * time.Millisecond, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func azureError(t *testing.T, err error, containing ...string) *AzureError {
	t.Helper()
	var ae *AzureError
	if !errors.As(err, &ae) {
		t.Fatalf("want an *AzureError, got %T: %v", err, err)
	}
	for _, c := range containing {
		if !strings.Contains(ae.Message, c) {
			t.Errorf("error %q does not mention %q", ae.Message, c)
		}
	}
	if strings.Contains(ae.Message, fakeSecret) || strings.Contains(ae.Message, fakeToken) {
		t.Errorf("error %q holds the secret or the token", ae.Message)
	}
	return ae
}

// ---------------------------------------------------------------- tests

// A build signed through Artifact Signing carries a complete Authenticode signature that relic verifies: the
// day's certificate and the issuing CA (not the root), and a timestamp, which these certificates require.
func TestAzureSignsAnExecutable(t *testing.T) {
	exe := helloExe(t)
	az, srv := newFakeAzure(t)
	az.pending = 2 // the operation is still running for the first two status requests
	tsa, stamps := fakeTSA(t, time.Now())
	tsaSrv := httptest.NewServer(tsa)
	defer tsaSrv.Close()
	signer := az.signer(t, srv, fakeSecret)

	dir := t.TempDir()
	out := filepath.Join(dir, "signed.exe")
	res, err := SignPE(context.Background(), exe, out, signer, SignOptions{Description: "Test program",
		TimestampURLs: []string{tsaSrv.URL}, RequireTimestamp: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Timestamped || *stamps != 1 {
		t.Errorf("timestamped %v after %d timestamp requests", res.Timestamped, *stamps)
	}
	if !bytes.Equal(res.Certificate.Raw, az.current().Raw) {
		t.Error("the result names a certificate other than the one the service signed with")
	}
	if len(res.Chain) != 2 || !bytes.Equal(res.Chain[1].Raw, az.ca.issuer.Raw) {
		t.Errorf("chain has %d certificates; want the signing certificate and its issuing CA, without the root", len(res.Chain))
	}
	info := inspectFile(t, out)
	if !info.Signed || !info.DigestOK || !info.Timestamped {
		t.Fatalf("signed %v, digest ok %v, timestamped %v (%s)", info.Signed, info.DigestOK, info.Timestamped, info.Problem)
	}
	if info.CertSHA256 != Fingerprint(az.current()) || info.SubjectSHA256 != SubjectFingerprint(az.current()) {
		t.Error("the file is not signed by the service's certificate")
	}
	// relic's own verification, with the certificates the signature carries.
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sigs, err := authenticode.VerifyPE(f, false)
	if err != nil || len(sigs) != 1 {
		t.Fatalf("relic verification: %v", err)
	}
	carried := sigs[0].Intermediates // every certificate the signature carries
	if len(carried) != 2 {
		t.Errorf("the signature carries %d certificates, want 2", len(carried))
	}
	if sigs[0].OpusInfo == nil || len(sigs[0].OpusInfo.ProgramName.Unicode) == 0 && sigs[0].OpusInfo.ProgramName.ASCII == "" {
		t.Error("the program name is missing from the signature")
	}
	roots := x509.NewCertPool()
	roots.AddCert(az.ca.root)
	if _, err := sigs[0].Certificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: certPool(carried...),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		t.Errorf("the signer does not chain to the root with the certificates in the signature: %v", err)
	}
	if tokens, signs, polls := az.counts(); tokens != 1 || signs != 1 || polls != 3 {
		t.Errorf("tokens %d, sign requests %d, status requests %d; want 1, 1, 3", tokens, signs, polls)
	}
}

func certPool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

// The certificate changes from one day to the next, even between two files of one build. Each file names the
// certificate it was actually signed with; the subject, which agents match on, stays the same. The access
// token is reused.
func TestAzureCertificateRotation(t *testing.T) {
	exe := helloExe(t)
	az, srv := newFakeAzure(t)
	tsa, _ := fakeTSA(t, time.Now())
	tsaSrv := httptest.NewServer(tsa)
	defer tsaSrv.Close()
	signer := az.signer(t, srv, fakeSecret)
	opts := SignOptions{TimestampURLs: []string{tsaSrv.URL}, RequireTimestamp: true}

	dir := t.TempDir()
	first := az.current()
	a, err := SignPE(context.Background(), exe, filepath.Join(dir, "a.exe"), signer, opts)
	if err != nil {
		t.Fatal(err)
	}
	az.rotate()
	b, err := SignPE(context.Background(), exe, filepath.Join(dir, "b.exe"), signer, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Certificate.Raw, first.Raw) || !bytes.Equal(b.Certificate.Raw, az.current().Raw) || bytes.Equal(a.Certificate.Raw, b.Certificate.Raw) {
		t.Fatal("each file must record the certificate of the day it was signed")
	}
	ia, ib := inspectFile(t, filepath.Join(dir, "a.exe")), inspectFile(t, filepath.Join(dir, "b.exe"))
	if !ia.DigestOK || !ib.DigestOK || ia.CertSHA256 == ib.CertSHA256 {
		t.Error("both files verify, with different certificates")
	}
	if ia.SubjectSHA256 != ib.SubjectSHA256 || ia.Subject != ib.Subject {
		t.Errorf("the publisher changed with the certificate: %s / %s", ia.Subject, ib.Subject)
	}
	if tokens, signs, _ := az.counts(); tokens != 1 || signs != 2 {
		t.Errorf("%d tokens for %d signatures; one token serves both", tokens, signs)
	}
}

// A service that returns a certificate the signature does not belong to (a rotation it got wrong, or anything
// else) is refused: the signature is checked against the certificates, and nothing is written.
func TestAzureRefusesASignatureThatDoesNotMatchItsCertificate(t *testing.T) {
	exe := helloExe(t)
	az, srv := newFakeAzure(t)
	az.wrongCert, _ = az.ca.leaf(t)
	out := filepath.Join(t.TempDir(), "signed.exe")
	_, err := SignPE(context.Background(), exe, out, az.signer(t, srv, fakeSecret), SignOptions{})
	azureError(t, err, "does not match")
	if _, statErr := os.Stat(out); !errors.Is(statErr, os.ErrNotExist) {
		t.Error("a file was written")
	}
}

// The newer response shape (the 2024-06-15 specification): "id", "Running", and the result in "result".
func TestAzureNewerResponseShape(t *testing.T) {
	az, srv := newFakeAzure(t)
	az.newShape, az.pending = true, 1
	digest := make([]byte, 32)
	_, _ = rand.Read(digest)
	sig, chain, err := az.signer(t, srv, fakeSecret).SignDigest(context.Background(), digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(chain[0].PublicKey.(*rsa.PublicKey), crypto.SHA256, digest, sig); err != nil || !bytes.Equal(chain[0].Raw, az.current().Raw) {
		t.Errorf("signature or certificate wrong: %v", err)
	}
}

// What Azure says when it refuses, in words an administrator can act on, never with the secret or the token.
func TestAzureErrors(t *testing.T) {
	digest := make([]byte, 32)
	ctx := context.Background()

	t.Run("wrong client secret", func(t *testing.T) {
		az, srv := newFakeAzure(t)
		_, _, err := az.signer(t, srv, "wrong").SignDigest(ctx, digest)
		ae := azureError(t, err, "AADSTS7000215", "Invalid client secret provided", "client secret")
		if ae.Status != http.StatusUnauthorized || ae.Code != "invalid_client" {
			t.Errorf("status %d, code %q", ae.Status, ae.Code)
		}
		if _, signs, _ := az.counts(); signs != 0 {
			t.Error("a sign request was sent without a token")
		}
	})
	t.Run("token error description trimmed", func(t *testing.T) {
		az, srv := newFakeAzure(t)
		az.tokenStatus = http.StatusBadRequest
		az.tokenError = `{"error":"invalid_request","error_description":"AADSTS90002: Tenant '` + fakeTenant + `' not found.\r\nTrace ID: abc\r\nCorrelation ID: def"}`
		_, _, err := az.signer(t, srv, fakeSecret).SignDigest(ctx, digest)
		ae := azureError(t, err, "AADSTS90002", "not found")
		if strings.Contains(ae.Message, "Trace ID") {
			t.Errorf("trace IDs are noise for the administrator: %q", ae.Message)
		}
	})
	t.Run("missing role", func(t *testing.T) {
		az, srv := newFakeAzure(t)
		az.signStatus = http.StatusForbidden
		az.signError = `{"errorDetail":{"code":"InternalError","message":"Response status code does not indicate success: 403 (Forbidden).","target":null}}`
		_, _, err := az.signer(t, srv, fakeSecret).SignDigest(ctx, digest)
		ae := azureError(t, err, "HTTP 403", "InternalError", "Forbidden", "Artifact Signing Certificate Profile Signer")
		if ae.Status != http.StatusForbidden {
			t.Errorf("status %d", ae.Status)
		}
	})
	t.Run("error in the Azure.Core shape", func(t *testing.T) {
		az, srv := newFakeAzure(t)
		az.signStatus = http.StatusNotFound
		az.signError = `{"error":{"code":"CertificateProfileNotFound","message":"The certificate profile was not found"}}`
		_, _, err := az.signer(t, srv, fakeSecret).SignDigest(ctx, digest)
		azureError(t, err, "CertificateProfileNotFound", "example-account", "example-profile")
	})
	t.Run("error in the ASP.NET shape", func(t *testing.T) {
		az, srv := newFakeAzure(t)
		az.signStatus = http.StatusBadRequest
		az.signError = `{"title":"One or more validation errors occurred.","status":400,"errors":{"digest":["The digest field is required."]}}`
		_, _, err := az.signer(t, srv, fakeSecret).SignDigest(ctx, digest)
		azureError(t, err, "validation errors", "digest: The digest field is required")
	})
	t.Run("operation failed", func(t *testing.T) {
		az, srv := newFakeAzure(t)
		az.newShape, az.finalState = true, "Failed"
		_, _, err := az.signer(t, srv, fakeSecret).SignDigest(ctx, digest)
		azureError(t, err, "status Failed", "SigningFailed", "not active")
	})
	t.Run("operation never finishes", func(t *testing.T) {
		az, srv := newFakeAzure(t)
		az.pending = 1 << 30
		s := az.signer(t, srv, fakeSecret)
		s.cfg.Timeout = 300 * time.Millisecond
		_, _, err := s.SignDigest(ctx, digest)
		azureError(t, err, "did not finish", "InProgress")
		if _, _, polls := az.counts(); polls < 3 {
			t.Errorf("only %d status requests before giving up", polls)
		}
	})
	t.Run("service unreachable", func(t *testing.T) {
		az, srv := newFakeAzure(t)
		s := az.signer(t, srv, fakeSecret)
		srv.Close()
		_, _, err := s.SignDigest(ctx, digest)
		azureError(t, err, "could not be reached")
	})
	t.Run("missing settings", func(t *testing.T) {
		_, err := NewAzureSigner(AzureConfig{Endpoint: "https://eus.codesigning.azure.net", Account: "a", Profile: "p", TenantID: fakeTenant, ClientID: fakeClient})
		if !isProblem(err, "client secret is missing") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("http endpoint", func(t *testing.T) {
		// The access token goes to the endpoint, so plain http is refused unless a test allows it.
		_, err := NewAzureSigner(AzureConfig{Endpoint: "http://eus.codesigning.azure.net", Account: "a", Profile: "p", TenantID: fakeTenant, ClientID: fakeClient, ClientSecret: "s"})
		if !isProblem(err, "must start with https://") {
			t.Errorf("got %v", err)
		}
	})
}

// With RequireTimestamp, a file is refused rather than signed without a timestamp: an Artifact Signing
// certificate is valid for three days, and a signature without a timestamp stops verifying then.
func TestRequiredTimestampRefusesToSign(t *testing.T) {
	exe := helloExe(t)
	az, srv := newFakeAzure(t)
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer broken.Close()
	dir := t.TempDir()
	out := filepath.Join(dir, "signed.exe")

	_, err := SignPE(context.Background(), exe, out, az.signer(t, srv, fakeSecret), SignOptions{TimestampURLs: []string{broken.URL}, RequireTimestamp: true})
	var te *TimestampError
	if !errors.Is(err, ErrTimestampRequired) || !errors.As(err, &te) || !strings.Contains(te.Message, "HTTP 503") || !strings.Contains(te.Message, "not signed") {
		t.Fatalf("got %v", err)
	}
	if _, statErr := os.Stat(out); !errors.Is(statErr, os.ErrNotExist) {
		t.Error("a file was written without a timestamp")
	}
	// No services at all is refused before anything is sent to Azure.
	_, err = SignPE(context.Background(), exe, out, az.signer(t, srv, fakeSecret), SignOptions{RequireTimestamp: true})
	if !errors.Is(err, ErrTimestampRequired) {
		t.Fatalf("without services: %v", err)
	}
	if _, signs, _ := az.counts(); signs != 1 {
		t.Errorf("%d sign requests; the one without services must not reach Azure", signs)
	}
	// The programs inside a setup file are refused the same way.
	id := testIdentity(t, "Payload Signer")
	setup := filepath.Join(dir, "setup.exe")
	exeBytes, _ := os.ReadFile(exe)
	if err := os.WriteFile(setup, packed(t, exeBytes, map[string][]byte{"./app.exe": exeBytes}, []string{"./app.exe"}, "app.exe"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = SignAppended(context.Background(), setup, filepath.Join(dir, "inner.exe"), id, SignOptions{TimestampURLs: []string{broken.URL}, RequireTimestamp: true}, nil)
	if !errors.Is(err, ErrTimestampRequired) {
		t.Fatalf("payload: %v", err)
	}
}

// The signingCertificate value of a real Artifact Signing response, from jsign's test resources
// (https://github.com/ebourg/jsign, jsign-crypto/src/test/resources/services/trustedsigning-sign.json,
// Apache-2.0): the day's certificate, the issuing CA, the intermediate, and Microsoft's root.
func TestParseRealArtifactSigningCertificates(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "artifact-signing-certificate.txt"))
	if err != nil {
		t.Fatal(err)
	}
	certs, err := ParseAzureCertificates(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"", "Microsoft ID Verified CS EOC CA 01", "Microsoft ID Verified Code Signing PCA 2021", "Microsoft Identity Verification Root Certificate Authority 2020"}
	if len(certs) != len(want) {
		t.Fatalf("%d certificates, want %d", len(certs), len(want))
	}
	for i, w := range want {
		if w != "" && certs[i].Subject.CommonName != w {
			t.Errorf("certificate %d is %q, want %q", i, certs[i].Subject.CommonName, w)
		}
	}
	leaf := certs[0]
	if !HasCodeSigningPurpose(leaf) || leaf.IsCA || leaf.NotAfter.Sub(leaf.NotBefore) != 72*time.Hour {
		t.Errorf("the first certificate should be a code-signing certificate valid for 72 hours: %s, %s to %s", leaf.Subject, leaf.NotBefore, leaf.NotAfter)
	}
	// The chain is built from what came back: the leaf, then its issuers, without the root. (The signature in
	// the real response is over a digest the fixture does not give, so the chain is ordered from the leaf.)
	chain := []*x509.Certificate{leaf}
	for cur := leaf; ; {
		var next *x509.Certificate
		for _, c := range certs {
			if c != cur && bytes.Equal(c.RawSubject, cur.RawIssuer) {
				next = c
			}
		}
		if next == nil || bytes.Equal(next.RawSubject, next.RawIssuer) {
			break
		}
		chain, cur = append(chain, next), next
	}
	if len(chain) != 3 {
		t.Errorf("chain of %d certificates", len(chain))
	}
	// Encoded once, or a bare certificate, is read too.
	if c, err := ParseAzureCertificates(base64.StdEncoding.EncodeToString(leaf.Raw)); err != nil || len(c) != 1 {
		t.Errorf("bare certificate: %v", err)
	}
	if _, err := ParseAzureCertificates("not base64!"); err == nil {
		t.Error("garbage was accepted")
	}
}
