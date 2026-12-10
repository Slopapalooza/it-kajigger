package signing

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sassoftware/relic/v8/lib/pkcs7"
)

// Azure Artifact Signing (formerly Trusted Signing): Microsoft holds the key, the server sends a digest and
// gets back the signature and the certificate it was made with. The certificate is renewed daily and valid for
// 72 hours, so signatures must carry a timestamp (see SignOptions.RequireTimestamp).
//
// The REST calls follow what the clients proven against the live service send, not the newer published
// specification, whose api-version 2024-06-15 and ":sign" path no client was found using against the service:
//
//   - jsign, AzureTrustedSigningService.java and its test fixture of a captured response
//     https://github.com/ebourg/jsign/blob/master/jsign-crypto/src/main/java/net/jsign/jca/AzureTrustedSigningService.java
//     https://github.com/ebourg/jsign/blob/master/jsign-crypto/src/test/resources/services/trustedsigning-sign.json
//   - the token request, jsign AzureCredentials.java (client credentials, scope https://codesigning.azure.net/.default)
//   - Microsoft's specification, for the field names and the error shape:
//     https://github.com/Azure/azure-rest-api-specs/tree/main/specification/artifactsigning/data-plane/ArtifactSigning
//   - Microsoft Learn, https://learn.microsoft.com/azure/artifact-signing/ (certificate lifetime, roles, regions)
//
// Sign:  POST {endpoint}/codesigningaccounts/{account}/certificateprofiles/{profile}/sign?api-version=2022-06-15-preview
//        {"signatureAlgorithm": "RS256", "digest": base64} -> 202 {"operationId", "status": "InProgress", ...}
// Poll:  GET  .../sign/{operationId}?api-version=... -> 200 {"operationId", "status", "signature", "signingCertificate"}
//        until status is "Succeeded" (anything other than InProgress, NotStarted, or Running is a failure).
// The result fields are also read from a "result" object, the shape the newer specification describes.
// signature is base64; signingCertificate is base64 of base64 (MIME, CRLF every 64 characters) of a PKCS #7
// SignedData whose certificates are the signing certificate, the issuing CAs, and the root.
// Errors come as {"errorDetail": {"code", "message"}}, {"error": {"code", "message"}}, or ASP.NET's
// {"title", "status", "errors"}.

// AzureAPIVersion is the data-plane version sent with every request.
const AzureAPIVersion = "2022-06-15-preview"

const (
	azureScope            = "https://codesigning.azure.net/.default"
	defaultAzureAuthority = "https://login.microsoftonline.com"
	defaultAzureTimeout   = 2 * time.Minute
	defaultAzurePoll      = time.Second
	azureBodyMax          = 1 << 20
)

// AzureConfig is an Artifact Signing account, its certificate profile, and the Microsoft Entra app
// registration that may sign with it (role "Artifact Signing Certificate Profile Signer").
type AzureConfig struct {
	Endpoint     string // the account's region endpoint, for example https://eus.codesigning.azure.net
	Account      string
	Profile      string
	TenantID     string
	ClientID     string
	ClientSecret string

	// AuthorityURL replaces https://login.microsoftonline.com (tests).
	AuthorityURL string
	// AllowHTTP accepts an http:// endpoint (tests against a local fake). Otherwise the endpoint must be https,
	// because the access token is sent there.
	AllowHTTP  bool
	HTTPClient *http.Client
	// Timeout bounds one signature, token and polling included; zero means two minutes.
	Timeout time.Duration
	// PollInterval is the longest wait between status requests; zero means one second.
	PollInterval time.Duration
}

// AzureSigner signs with Artifact Signing. It keeps its access token until shortly before it expires, so one
// signer should be used for all the files of one build. It is safe for concurrent use.
type AzureSigner struct {
	cfg    AzureConfig
	client *http.Client

	mu       sync.Mutex
	token    string
	tokenEnd time.Time
}

// An AzureError is a refusal from Artifact Signing or Microsoft Entra ID, in a sentence that can be shown to
// the administrator. It never holds the client secret or the access token.
type AzureError struct {
	Status  int    // HTTP status, 0 when the operation itself failed
	Code    string // Azure's error code, if any
	Message string // complete sentence(s)
}

func (e *AzureError) Error() string { return e.Message }

// NewAzureSigner checks the configuration and returns a signer. Missing values come back as a *ProblemError.
func NewAzureSigner(cfg AzureConfig) (*AzureSigner, error) {
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	for _, f := range []struct{ v, name string }{{cfg.Endpoint, "endpoint"}, {cfg.Account, "account name"},
		{cfg.Profile, "certificate profile name"}, {cfg.TenantID, "tenant ID"}, {cfg.ClientID, "client ID"}, {cfg.ClientSecret, "client secret"}} {
		if strings.TrimSpace(f.v) == "" {
			return nil, problem("The Artifact Signing %s is missing.", f.name)
		}
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, problem("The Artifact Signing endpoint is not a web address.")
	}
	if u.Scheme != "https" && !cfg.AllowHTTP {
		return nil, problem("The Artifact Signing endpoint must start with https://.")
	}
	if cfg.AuthorityURL == "" {
		cfg.AuthorityURL = defaultAzureAuthority
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultAzureTimeout
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultAzurePoll
	}
	client := cfg.HTTPClient
	if client == nil {
		// No redirects: a redirect would carry the access token to another address.
		client = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &AzureSigner{cfg: cfg, client: client}, nil
}

// SignDigest asks Artifact Signing to sign a SHA-256 digest (RS256) and returns the signature and the chain:
// the certificate it was signed with (checked against the signature), then the issuing CAs. The root is left
// out, as SignTool does; Windows has it.
func (a *AzureSigner) SignDigest(ctx context.Context, digest []byte) ([]byte, []*x509.Certificate, error) {
	if len(digest) != crypto.SHA256.Size() {
		return nil, nil, errors.New("signing: Artifact Signing is sent SHA-256 digests only")
	}
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	token, err := a.accessToken(ctx)
	if err != nil {
		return nil, nil, err
	}
	base := a.cfg.Endpoint + "/codesigningaccounts/" + url.PathEscape(a.cfg.Account) + "/certificateprofiles/" + url.PathEscape(a.cfg.Profile) + "/sign"
	query := "?api-version=" + AzureAPIVersion
	body, _ := json.Marshal(map[string]string{"signatureAlgorithm": "RS256", "digest": base64.StdEncoding.EncodeToString(digest)})
	var op azureOperation
	if err := a.call(ctx, http.MethodPost, base+query, token, body, &op); err != nil {
		return nil, nil, err
	}
	// Poll as jsign does: quickly at first (the signature is usually ready within a second), then at most
	// PollInterval apart, until the operation finishes or the time is up.
	for i := 0; !op.done(); i++ {
		if op.OperationID == "" {
			return nil, nil, &AzureError{Message: "Artifact Signing accepted the request but did not say which operation to follow."}
		}
		wait := min(a.cfg.PollInterval, time.Duration(50+10*i)*time.Millisecond)
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, nil, &AzureError{Message: fmt.Sprintf("Artifact Signing did not finish the signature within %s (last status %q).", a.cfg.Timeout, op.Status)}
			}
			return nil, nil, ctx.Err()
		case <-time.After(wait):
		}
		id := op.OperationID
		op = azureOperation{}
		if err := a.call(ctx, http.MethodGet, base+"/"+url.PathEscape(id)+query, token, nil, &op); err != nil {
			return nil, nil, err
		}
		if op.OperationID == "" {
			op.OperationID = id
		}
	}
	if !strings.EqualFold(op.Status, "Succeeded") {
		msg := fmt.Sprintf("Artifact Signing could not sign (status %s).", op.Status)
		if e := op.err(); e != "" {
			msg = fmt.Sprintf("Artifact Signing could not sign (status %s): %s", op.Status, e)
		}
		return nil, nil, &AzureError{Code: op.Status, Message: msg}
	}
	sigText, certText := op.Signature, op.SigningCertificate
	if op.Result != nil {
		sigText, certText = nonEmptyString(sigText, op.Result.Signature), nonEmptyString(certText, op.Result.SigningCertificate)
	}
	sig, err := base64.StdEncoding.DecodeString(sigText)
	if err != nil || len(sig) == 0 {
		return nil, nil, &AzureError{Message: "Artifact Signing reported success but returned no readable signature."}
	}
	certs, err := ParseAzureCertificates(certText)
	if err != nil {
		return nil, nil, err
	}
	chain, err := azureChain(certs, digest, sig)
	if err != nil {
		return nil, nil, err
	}
	return sig, chain, nil
}

// azureOperation is the status of a sign operation, in either response shape.
type azureOperation struct {
	OperationID        string          `json:"operationId"`
	ID                 string          `json:"id"`
	Status             string          `json:"status"`
	Signature          string          `json:"signature"`
	SigningCertificate string          `json:"signingCertificate"`
	Result             *azureResult    `json:"result"`
	Error              json.RawMessage `json:"error"`
	ErrorDetail        json.RawMessage `json:"errorDetail"`
}

type azureResult struct {
	Signature          string `json:"signature"`
	SigningCertificate string `json:"signingCertificate"`
}

func (op *azureOperation) done() bool {
	if op.OperationID == "" {
		op.OperationID = op.ID
	}
	switch strings.ToLower(strings.ReplaceAll(op.Status, " ", "")) {
	case "inprogress", "notstarted", "running", "":
		return false
	}
	return true
}

func (op *azureOperation) err() string {
	for _, raw := range []json.RawMessage{op.ErrorDetail, op.Error} {
		var e azureErrorBody
		if len(raw) > 0 && json.Unmarshal(raw, &e) == nil && (e.Message != "" || e.Code != "") {
			return strings.TrimSpace(strings.TrimSpace(e.Code+" "+e.Message)) + "."
		}
	}
	return ""
}

type azureErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func nonEmptyString(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// call sends one request to the data plane and decodes a 2xx answer into out.
func (a *AzureSigner) call(ctx context.Context, method, u, token string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return networkError(ctx, "Artifact Signing", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, azureBodyMax))
	if err != nil {
		return networkError(ctx, "Artifact Signing", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return dataPlaneError(resp, raw, a.cfg)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &AzureError{Status: resp.StatusCode, Message: "Artifact Signing answered with something that is not JSON (HTTP " + fmt.Sprint(resp.StatusCode) + ")."}
	}
	return nil
}

// networkError says that a service could not be reached, without the URL (which the administrator knows) or
// anything sent to it.
func networkError(ctx context.Context, service string, err error) error {
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return &AzureError{Message: service + " did not answer in time."}
		}
		return ctx.Err()
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return &AzureError{Message: service + " could not be reached: " + err.Error() + "."}
}

// dataPlaneError turns a failed data-plane answer into a sentence, with a hint for the usual causes.
func dataPlaneError(resp *http.Response, raw []byte, cfg AzureConfig) error {
	code, msg := azureErrorText(raw)
	if code == "" {
		code = resp.Header.Get("x-ms-error-code")
	}
	text := fmt.Sprintf("Artifact Signing refused the request (HTTP %d", resp.StatusCode)
	if code != "" {
		text += ", " + code
	}
	text += ")"
	if msg != "" {
		text += ": " + strings.TrimRight(msg, ". ") + "."
	} else {
		text += "."
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		text += " The access token was not accepted; check the tenant ID."
	case http.StatusForbidden:
		text += " Check that the app registration has the Artifact Signing Certificate Profile Signer role on the account or certificate profile, that the identity validation is completed, and that the endpoint is the region the account is in."
	case http.StatusNotFound:
		text += fmt.Sprintf(" Check the account name (%s), the certificate profile name (%s), and that the endpoint is the region the account is in.", cfg.Account, cfg.Profile)
	}
	return &AzureError{Status: resp.StatusCode, Code: code, Message: text}
}

// azureErrorText reads Azure's error code and message from any of the shapes it uses.
func azureErrorText(raw []byte) (code, msg string) {
	var body struct {
		ErrorDetail *azureErrorBody `json:"errorDetail"`
		Error       *azureErrorBody `json:"error"`
		Title       string          `json:"title"`
		Detail      string          `json:"detail"`
		Errors      map[string][]string
	}
	if json.Unmarshal(raw, &body) != nil {
		return "", ""
	}
	for _, e := range []*azureErrorBody{body.ErrorDetail, body.Error} {
		if e != nil && (e.Code != "" || e.Message != "") {
			return e.Code, e.Message
		}
	}
	msg = nonEmptyString(body.Detail, body.Title)
	for field, list := range body.Errors {
		msg = strings.TrimRight(msg, ". ") + "; " + field + ": " + strings.Join(list, " ")
	}
	return "", strings.TrimPrefix(msg, "; ")
}

// accessToken returns a Microsoft Entra ID token for Artifact Signing (client credentials), reusing one that is
// valid for at least another two minutes.
func (a *AzureSigner) accessToken(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && time.Until(a.tokenEnd) > 2*time.Minute {
		return a.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {a.cfg.ClientID}, "client_secret": {a.cfg.ClientSecret}, "scope": {azureScope}}
	u := strings.TrimRight(a.cfg.AuthorityURL, "/") + "/" + url.PathEscape(a.cfg.TenantID) + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return "", networkError(ctx, "Microsoft Entra ID", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, azureBodyMax))
	if err != nil {
		return "", networkError(ctx, "Microsoft Entra ID", err)
	}
	var tok struct {
		AccessToken      string          `json:"access_token"`
		ExpiresIn        json.RawMessage `json:"expires_in"` // a number, or a number in a string
		Error            string          `json:"error"`
		ErrorDescription string          `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &tok)
	if resp.StatusCode != http.StatusOK || tok.AccessToken == "" {
		// error_description starts with the AADSTS code and a sentence, followed by trace and correlation IDs.
		desc := tok.ErrorDescription
		if i := strings.Index(desc, "Trace ID:"); i > 0 {
			desc = desc[:i]
		}
		desc = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(desc, "\r", " "), "\n", " "))
		text := fmt.Sprintf("Microsoft Entra ID did not issue an access token (HTTP %d", resp.StatusCode)
		if tok.Error != "" {
			text += ", " + tok.Error
		}
		text += ")"
		if desc != "" {
			text += ": " + strings.TrimRight(desc, ". ") + "."
		} else {
			text += "."
		}
		text += " Check the tenant ID, the client ID, and the client secret (and that the secret has not expired)."
		return "", &AzureError{Status: resp.StatusCode, Code: tok.Error, Message: text}
	}
	seconds := 3600
	if s := strings.Trim(string(tok.ExpiresIn), `"`); s != "" {
		_, _ = fmt.Sscan(s, &seconds)
	}
	a.token, a.tokenEnd = tok.AccessToken, time.Now().Add(time.Duration(seconds)*time.Second)
	return a.token, nil
}

// ParseAzureCertificates decodes Artifact Signing's signingCertificate value: base64 of the base64 (MIME) text
// of a PKCS #7 certificate bundle. A value encoded once, a bare DER certificate, or a sequence of them is read too.
func ParseAzureCertificates(value string) ([]*x509.Certificate, error) {
	bad := &AzureError{Message: "Artifact Signing returned a signing certificate that could not be read."}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil || len(der) == 0 {
		return nil, bad
	}
	// The first layer usually decodes to base64 text (with line breaks), not to DER (which starts with 0x30).
	if der[0] != 0x30 {
		text := strings.TrimSpace(string(der))
		text = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(text, "-----BEGIN PKCS7-----"), "-----END PKCS7-----"))
		inner, err := base64.StdEncoding.DecodeString(strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(text))
		if err != nil || len(inner) == 0 {
			return nil, bad
		}
		der = inner
	}
	if p, err := pkcs7.Unmarshal(der); err == nil {
		certs, err := p.Content.Certificates.Parse()
		if err == nil && len(certs) > 0 {
			return certs, nil
		}
	}
	if certs, err := x509.ParseCertificates(der); err == nil && len(certs) > 0 {
		return certs, nil
	}
	return nil, bad
}

// azureChain orders what Artifact Signing returned: the certificate whose key made sig over digest, then its
// issuers up to (not including) the self-signed root.
func azureChain(certs []*x509.Certificate, digest, sig []byte) ([]*x509.Certificate, error) {
	var leaf *x509.Certificate
	for _, c := range certs {
		if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig) == nil {
			leaf = c
			break
		}
	}
	if leaf == nil {
		return nil, &AzureError{Message: "The signature from Artifact Signing does not match any certificate it returned, so it was not used."}
	}
	if !HasCodeSigningPurpose(leaf) {
		return nil, &AzureError{Message: "The certificate Artifact Signing signed with is not valid for code signing."}
	}
	chain := []*x509.Certificate{leaf}
	for cur := leaf; len(chain) <= len(certs); {
		var next *x509.Certificate
		for _, c := range certs {
			if c != cur && bytes.Equal(c.RawSubject, cur.RawIssuer) && cur.CheckSignatureFrom(c) == nil {
				next = c
				break
			}
		}
		if next == nil || bytes.Equal(next.RawSubject, next.RawIssuer) {
			break // the root (or nothing more): Windows has its own copy
		}
		chain = append(chain, next)
		cur = next
	}
	return chain, nil
}
