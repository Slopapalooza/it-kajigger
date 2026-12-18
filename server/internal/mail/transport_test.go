package mail

// Sending through Microsoft Graph and the Gmail API, against httptest servers standing in for Microsoft's and
// Google's token and mail endpoints. No real tenant is contacted.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// jwtParts decodes a compact JWT's header and claims and returns its signing input and signature.
func jwtParts(t *testing.T, tok string) (header, claims map[string]any, input string, sig []byte) {
	t.Helper()
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	dec := func(s string, v any) {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		if v != nil {
			if err := json.Unmarshal(b, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	dec(p[0], &header)
	dec(p[1], &claims)
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	if err != nil {
		t.Fatal(err)
	}
	return header, claims, p[0] + "." + p[1], sig
}

func testMessage(t *testing.T) []byte {
	t.Helper()
	m := &Message{To: []string{"pat@client.test"}, Subject: "[#1004] Printer jams", Text: "Hello", InReplyTo: "abc@client.test",
		References: []string{"kj-ticket-5@msp.test"}, MessageID: "kj.reply.1@msp.test"}
	raw, err := m.Build("support@msp.test", "MSP Support")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fakeMicrosoft is a token endpoint and a Graph sendMail endpoint for one mailbox.
type fakeMicrosoft struct {
	srv       *httptest.Server
	mu        sync.Mutex
	tokens    int
	forms     []map[string]string
	sent      [][]byte
	paths     []string
	tokenFail string // a JSON error body for the token endpoint
	sendFail  func(w http.ResponseWriter)
}

func newFakeMicrosoft(t *testing.T) *fakeMicrosoft {
	f := &fakeMicrosoft{}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.tokens++
		form := map[string]string{}
		for k := range r.PostForm {
			form[k] = r.PostForm.Get(k)
		}
		f.forms = append(f.forms, form)
		if f.tokenFail != "" {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, f.tokenFail)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"graph-token","expires_in":3600}`)
	})
	mux.HandleFunc("/v1.0/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer graph-token" {
			w.WriteHeader(401)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.paths = append(f.paths, r.URL.EscapedPath())
		if f.sendFail != nil {
			f.sendFail(w)
			return
		}
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/sendMail") || r.Header.Get("Content-Type") != "text/plain" {
			w.WriteHeader(400)
			return
		}
		b, _ := io.ReadAll(r.Body)
		raw, err := base64.StdEncoding.DecodeString(string(b))
		if err != nil {
			w.WriteHeader(400)
			return
		}
		f.sent = append(f.sent, raw)
		w.WriteHeader(202)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeMicrosoft) graph(mailbox string) *Graph {
	return &Graph{TenantID: "tenant", ClientID: "11111111-2222-3333-4444-555555555555", Mailbox: mailbox,
		TokenURL: f.srv.URL + "/token", BaseURL: f.srv.URL + "/v1.0"}
}

func TestGraphSendsMIMEWithSecret(t *testing.T) {
	f := newFakeMicrosoft(t)
	g := f.graph("odd/box@msp.test")
	g.ClientSecret = "s3cret"
	raw := testMessage(t)
	ctx := context.Background()
	for range 2 {
		if err := g.SendMIME(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}
	if f.tokens != 1 {
		t.Errorf("%d token requests for two sends; the token must be reused", f.tokens)
	}
	form := f.forms[0]
	if form["grant_type"] != "client_credentials" || form["client_secret"] != "s3cret" || form["scope"] != "https://graph.microsoft.com/.default" ||
		form["client_assertion"] != "" {
		t.Errorf("token request %v", form)
	}
	if len(f.sent) != 2 || !bytes.Equal(f.sent[0], raw) {
		t.Fatalf("sendMail got %d messages; the first differs from what was built", len(f.sent))
	}
	if f.paths[0] != "/v1.0/users/odd%2Fbox@msp.test/sendMail" {
		t.Errorf("sendMail path %q: the mailbox must be one escaped path segment", f.paths[0])
	}
	// Threading headers and the subject tag travel unchanged in the MIME.
	for _, want := range []string{"Message-ID: <kj.reply.1@msp.test>", "In-Reply-To: <abc@client.test>", "References: <kj-ticket-5@msp.test>", "Subject: [#1004] Printer jams"} {
		if !strings.Contains(string(f.sent[0]), want) {
			t.Errorf("sent message lacks %q", want)
		}
	}
}

func TestGraphCertificateAssertion(t *testing.T) {
	certPEM, keyPEM, err := NewCertificate("IT-Kajigger kj.msp.test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ParseCertificate(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeMicrosoft(t)
	g := f.graph("support@msp.test")
	g.Cert = cert
	if err := g.SendMIME(context.Background(), testMessage(t)); err != nil {
		t.Fatal(err)
	}
	form := f.forms[0]
	if form["client_secret"] != "" || form["client_assertion_type"] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("token request %v", form)
	}
	header, claims, input, sig := jwtParts(t, form["client_assertion"])
	s256 := sha256.Sum256(cert.Cert.Raw)
	if header["alg"] != "PS256" || header["typ"] != "JWT" || header["x5t#S256"] != base64.RawURLEncoding.EncodeToString(s256[:]) || header["x5t"] == nil {
		t.Errorf("assertion header %v", header)
	}
	if claims["aud"] != f.srv.URL+"/token" || claims["iss"] != g.ClientID || claims["sub"] != g.ClientID || claims["jti"] == "" {
		t.Errorf("assertion claims %v", claims)
	}
	if exp, iat := claims["exp"].(float64), claims["iat"].(float64); exp-iat <= 0 || exp-iat > 600 {
		t.Errorf("assertion lives %v seconds; Entra wants 5 to 10 minutes", exp-iat)
	}
	digest := sha256.Sum256([]byte(input))
	pub := cert.Cert.PublicKey.(*rsa.PublicKey)
	if err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		t.Errorf("the assertion's signature does not verify with the certificate: %v", err)
	}
}

func TestGraphErrors(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		tokenFail string
		sendFail  func(w http.ResponseWriter)
		want      string
		throttled time.Duration
	}{
		{name: "bad secret", tokenFail: `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x","error_codes":[7000215]}`,
			want: "Microsoft rejected the client secret"},
		{name: "unknown certificate", tokenFail: `{"error":"invalid_client","error_description":"AADSTS700027: Client assertion failed signature validation.","error_codes":[700027]}`,
			want: "Upload IT-Kajigger's certificate"},
		{name: "no such tenant", tokenFail: `{"error":"invalid_request","error_description":"AADSTS90002: Tenant 'x' not found.","error_codes":[90002]}`,
			want: "The tenant ID is wrong"},
		{name: "no such app", tokenFail: `{"error":"unauthorized_client","error_description":"AADSTS700016: Application with identifier 'x' was not found.","error_codes":[700016]}`,
			want: "no app with this client ID"},
		{name: "not allowed to send", sendFail: func(w http.ResponseWriter) {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"error":{"code":"ErrorAccessDenied","message":"Access is denied. Check credentials and try again."}}`)
		}, want: "The app may not use the mailbox support@msp.test"},
		{name: "no mailbox", sendFail: func(w http.ResponseWriter) {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":{"code":"ErrorInvalidUser","message":"The requested user 'support@msp.test' is invalid."}}`)
		}, want: "has no Exchange Online mailbox"},
		{name: "throttled", sendFail: func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			_, _ = io.WriteString(w, `{"error":{"code":"ApplicationThrottled","message":"Application is over its MailboxConcurrency limit."}}`)
		}, want: "Microsoft 365 is limiting how fast support@msp.test can send", throttled: 7 * time.Second},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeMicrosoft(t)
			f.tokenFail, f.sendFail = c.tokenFail, c.sendFail
			g := f.graph("support@msp.test")
			g.ClientSecret = "s3cret"
			err := g.SendMIME(ctx, testMessage(t))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "graph-token") {
				t.Errorf("the error shows a secret or token: %v", err)
			}
			if strings.Contains(err.Error(), "Trace ID") {
				t.Errorf("only the first line of Microsoft's message belongs in the error: %v", err)
			}
			th, ok := IsThrottled(err)
			if ok != (c.throttled > 0) || (ok && th.RetryAfter != c.throttled) {
				t.Errorf("throttled %v (%+v), want %v", ok, th, c.throttled)
			}
		})
	}
}

func TestGraphRefusesTooLargeMessages(t *testing.T) {
	f := newFakeMicrosoft(t)
	g := f.graph("support@msp.test")
	g.ClientSecret = "s3cret"
	m := &Message{To: []string{"pat@client.test"}, Subject: "Invoice", Text: "Attached.",
		Attachments: []Attachment{{Name: "big.pdf", ContentType: "application/pdf", Data: bytes.Repeat([]byte{0xAB}, 3_800_000)}}}
	raw, err := m.Build("support@msp.test", "")
	if err != nil {
		t.Fatal(err)
	}
	err = g.SendMIME(context.Background(), raw)
	var tl *TooLargeError
	if !errors.As(err, &tl) || !strings.Contains(err.Error(), "Microsoft 365 takes at most 3 MB through Graph in one request.") {
		t.Fatalf("error %v", err)
	}
	if !strings.HasPrefix(err.Error(), "The email is 5.2 MB;") {
		t.Errorf("error %q should give the message's size", err)
	}
	if f.tokens != 0 || len(f.paths) != 0 {
		t.Error("a message over the limit must not reach Microsoft")
	}
}

// ---------------------------------------------------------------- Google

func googleKeyFile(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	b, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "kj-mail", "private_key_id": "kid-1",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "kj-mail@kj-mail.iam.gserviceaccount.com", "client_id": "109876543210",
		"token_uri": "https://attacker.example/token",
	})
	return string(b), key
}

type fakeGoogle struct {
	srv       *httptest.Server
	mu        sync.Mutex
	tokens    int
	assertion string
	sent      [][]byte
	tokenFail string
	sendFail  func(w http.ResponseWriter)
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	f := &fakeGoogle{}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.tokens++
		if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			w.WriteHeader(400)
			return
		}
		f.assertion = r.PostForm.Get("assertion")
		if f.tokenFail != "" {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, f.tokenFail)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"gmail-token","expires_in":3599,"token_type":"Bearer"}`)
	})
	mux.HandleFunc("/upload/gmail/v1/users/me/messages/send", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gmail-token" || r.URL.Query().Get("uploadType") != "media" ||
			r.Header.Get("Content-Type") != "message/rfc822" || r.Method != http.MethodPost {
			w.WriteHeader(400)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.sendFail != nil {
			f.sendFail(w)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.sent = append(f.sent, b)
		_, _ = io.WriteString(w, `{"id":"18c","threadId":"18c","labelIds":["SENT"]}`)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func TestParseGoogleKey(t *testing.T) {
	file, _ := googleKeyFile(t)
	k, err := ParseGoogleKey(file)
	if err != nil {
		t.Fatal(err)
	}
	if k.ClientEmail != "kj-mail@kj-mail.iam.gserviceaccount.com" || k.ClientID != "109876543210" || k.KeyID != "kid-1" || k.ProjectID != "kj-mail" {
		t.Errorf("parsed %+v", k)
	}
	// The file's token_uri is never used: tokens always come from Google's fixed address.
	if g := NewGmail(k, "support@msp.test"); g.tokenURL() != GoogleTokenURL {
		t.Errorf("token URL %q", g.tokenURL())
	}
	for _, bad := range []string{`{"type":"authorized_user"}`, `not json`, `{"type":"service_account","client_email":"a@b.c","private_key":"nope"}`} {
		if _, err := ParseGoogleKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestGmailSendsAsTheUser(t *testing.T) {
	file, key := googleKeyFile(t)
	k, _ := ParseGoogleKey(file)
	f := newFakeGoogle(t)
	g := NewGmail(k, "support@msp.test")
	g.TokenURL, g.BaseURL = f.srv.URL+"/token", f.srv.URL
	raw := testMessage(t)
	for range 2 {
		if err := g.Send(context.Background(), raw); err != nil {
			t.Fatal(err)
		}
	}
	if f.tokens != 1 {
		t.Errorf("%d token requests for two sends", f.tokens)
	}
	if len(f.sent) != 2 || !bytes.Equal(f.sent[0], raw) {
		t.Fatal("the upload must carry the built message unchanged")
	}
	header, claims, input, sig := jwtParts(t, f.assertion)
	if header["alg"] != "RS256" || header["kid"] != "kid-1" {
		t.Errorf("assertion header %v", header)
	}
	if claims["iss"] != k.ClientEmail || claims["sub"] != "support@msp.test" || claims["scope"] != GmailScope || claims["aud"] != f.srv.URL+"/token" {
		t.Errorf("assertion claims %v", claims)
	}
	if exp, iat := claims["exp"].(float64), claims["iat"].(float64); exp-iat > 3600 {
		t.Errorf("assertion lives %v seconds; Google allows at most an hour", exp-iat)
	}
	digest := sha256.Sum256([]byte(input))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Errorf("the assertion's signature does not verify: %v", err)
	}
}

func TestGmailErrors(t *testing.T) {
	file, _ := googleKeyFile(t)
	k, _ := ParseGoogleKey(file)
	cases := []struct {
		name      string
		tokenFail string
		sendFail  func(w http.ResponseWriter)
		want      string
		throttled bool
	}{
		{name: "no delegation", tokenFail: `{"error":"unauthorized_client","error_description":"Client is unauthorized to retrieve access tokens using this method, or client not authorized for any of the scopes requested."}`,
			want: "Domain-wide delegation for this service account is missing the gmail.send scope"},
		{name: "no such user", tokenFail: `{"error":"invalid_grant","error_description":"Invalid email or User ID"}`,
			want: "There is no Google Workspace user support@msp.test"},
		{name: "key deleted", tokenFail: `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`,
			want: "Upload a new key"},
		{name: "API off", sendFail: func(w http.ResponseWriter) {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"error":{"code":403,"message":"Gmail API has not been used in project 123 before or it is disabled.","errors":[{"reason":"accessNotConfigured"}],"status":"PERMISSION_DENIED"}}`)
		}, want: "Turn on the Gmail API"},
		{name: "sending limit", sendFail: func(w http.ResponseWriter) {
			w.WriteHeader(429)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"User-rate limit exceeded (Mail sending)","status":"RESOURCE_EXHAUSTED"}}`)
		}, want: "Google Workspace is limiting how fast support@msp.test can send", throttled: true},
		{name: "rate limit 403", sendFail: func(w http.ResponseWriter) {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"error":{"code":403,"message":"User Rate Limit Exceeded","errors":[{"reason":"userRateLimitExceeded"}]}}`)
		}, want: "is limiting how fast", throttled: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeGoogle(t)
			f.tokenFail, f.sendFail = c.tokenFail, c.sendFail
			g := NewGmail(k, "support@msp.test")
			g.TokenURL, g.BaseURL = f.srv.URL+"/token", f.srv.URL
			err := g.Send(context.Background(), testMessage(t))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "gmail-token") {
				t.Errorf("the error shows a key or token: %v", err)
			}
			if _, ok := IsThrottled(err); ok != c.throttled {
				t.Errorf("throttled %v, want %v", ok, c.throttled)
			}
		})
	}
}

// ---------------------------------------------------------------- the rest

func TestCertificate(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	certPEM, keyPEM, err := NewCertificate("IT-Kajigger kj.msp.test", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCertificate(certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	info := CertInfoFromPEM(certPEM)
	if info == nil || len(info.Thumbprint) != 40 || strings.ToUpper(info.Thumbprint) != info.Thumbprint || info.Subject != "IT-Kajigger kj.msp.test" {
		t.Fatalf("info %+v", info)
	}
	if want := now.Add(CertificateLifetime); !info.ExpiresAt.Equal(want) {
		t.Errorf("expires %v, want %v", info.ExpiresAt, want)
	}
	if strings.Contains(certPEM, "PRIVATE") || !strings.Contains(keyPEM, "PRIVATE KEY") {
		t.Error("the certificate must hold only the public part")
	}
	_, otherKey, _ := NewCertificate("other", now)
	if _, err := ParseCertificate(certPEM, otherKey); err == nil {
		t.Error("a certificate with another key's private key was accepted")
	}
}

func TestBuildWithAttachments(t *testing.T) {
	m := &Message{To: []string{"pat@client.test"}, Subject: "[#1004] Your invoice", Text: "See the attached invoice.", MessageID: "inv.1@msp.test",
		InReplyTo: "abc@client.test", References: []string{"kj-ticket-5@msp.test"},
		HTML: "<p>See the attached invoice.</p>", Inline: []Inline{{CID: LogoCID, ContentType: "image/png", Name: "logo.png", Data: []byte("PNG")}},
		Attachments: []Attachment{{Name: "Rechnung März.pdf", ContentType: "application/pdf", Data: bytes.Repeat([]byte("%PDF"), 100)}}}
	raw, err := m.Build("billing@msp.test", "MSP Billing")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "Content-Type: multipart/mixed;") || !strings.Contains(s, "Content-Type: multipart/alternative;") {
		t.Fatalf("structure:\n%s", s[:min(len(s), 1500)])
	}
	in, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if in.MessageID != "inv.1@msp.test" || in.Subject != m.Subject || !strings.Contains(in.Text, "See the attached invoice.") {
		t.Errorf("parsed %+v", in)
	}
	found := false
	for _, a := range in.Attachments {
		if a.Name == "Rechnung März.pdf" && a.ContentType == "application/pdf" && bytes.Equal(a.Data, m.Attachments[0].Data) {
			found = true
		}
	}
	if !found {
		t.Errorf("the PDF did not come through: %+v", in.Attachments)
	}
	if !strings.Contains(s, "In-Reply-To: <abc@client.test>\r\n") || !strings.Contains(s, "References: <kj-ticket-5@msp.test>\r\n") {
		t.Error("threading headers are missing")
	}
	// Without attachments the message stays exactly as before: no multipart/mixed wrapper.
	m.Attachments, m.HTML, m.Inline = nil, "", nil
	plain, _ := m.Build("billing@msp.test", "")
	if strings.Contains(string(plain), "multipart") || !strings.Contains(string(plain), "Content-Type: text/plain; charset=utf-8\r\n") {
		t.Errorf("plain message:\n%s", plain)
	}
}

func TestSenderSendsFromItsMailbox(t *testing.T) {
	var got []byte
	var rcpts []string
	s := &Sender{Method: MethodMicrosoft365, Label: "Microsoft 365", From: "support@msp.test", FromName: "MSP Support",
		send: func(_ context.Context, r []string, raw []byte) error { rcpts, got = r, raw; return nil }}
	m := &Message{From: "someone.else@msp.test", To: []string{"pat@client.test"}, Cc: []string{"boss@client.test"}, Subject: "Hi", Text: "Hello"}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "From: \"MSP Support\" <support@msp.test>\r\n") {
		t.Errorf("Microsoft 365 must send from its own mailbox:\n%s", got)
	}
	if len(rcpts) != 2 {
		t.Errorf("recipients %v", rcpts)
	}
	// Over SMTP, a From the caller chose is kept (the server decides whether it may be used).
	s.Method = MethodSMTP
	m = &Message{From: "alerts@msp.test", To: []string{"pat@client.test"}, Subject: "Hi", Text: "Hello"}
	_ = s.Send(context.Background(), m)
	if !strings.Contains(string(got), "<alerts@msp.test>") {
		t.Errorf("SMTP From:\n%s", got)
	}
}

func TestSendNowWaitsOnceForShortThrottling(t *testing.T) {
	calls := 0
	s := &Sender{Method: MethodGoogle, From: "support@msp.test", send: func(context.Context, []string, []byte) error {
		calls++
		if calls == 1 {
			return &ThrottledError{Provider: "Google Workspace", RetryAfter: 10 * time.Millisecond}
		}
		return nil
	}}
	if err := s.SendNow(context.Background(), &Message{To: []string{"pat@client.test"}, Text: "x"}); err != nil || calls != 2 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
	calls = 0
	s.send = func(context.Context, []string, []byte) error {
		calls++
		return &ThrottledError{Provider: "Google Workspace", RetryAfter: time.Hour}
	}
	if err := s.SendNow(context.Background(), &Message{To: []string{"pat@client.test"}, Text: "x"}); err == nil || calls != 1 {
		t.Fatalf("a long wait must come back as an error at once: %v after %d calls", err, calls)
	}
}

func TestRetryAfterAndSizes(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{"": 0, "30": 30 * time.Second, "Fri, 18 Dec 2026 12:02:00 GMT": 2 * time.Minute, "soon": 0} {
		h := http.Header{}
		if v != "" {
			h.Set("Retry-After", v)
		}
		if got := retryAfter(h, now); got != want {
			t.Errorf("Retry-After %q: %v, want %v", v, got, want)
		}
	}
	for n, want := range map[int]string{3_000_000: "3 MB", 5_200_000: "5.2 MB", 35_000_000: "35 MB", 1_260_000: "1.3 MB"} {
		if got := megabytes(n); got != want {
			t.Errorf("megabytes(%d) = %q, want %q", n, got, want)
		}
	}
	if got := (&TooLargeError{Size: 40_000_000, Max: GmailMaxMessage, Provider: "Google Workspace"}).Error(); got != "The email is 40 MB; Google Workspace takes at most 35 MB." {
		t.Errorf("%q", got)
	}
}
