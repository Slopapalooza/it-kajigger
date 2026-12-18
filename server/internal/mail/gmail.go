package mail

// Google Workspace: sending through the Gmail API as one Workspace user, with a service account that has
// domain-wide delegation for the gmail.send scope only. The service account signs a JWT with its private key and
// exchanges it for an access token that acts as the user (the JWT bearer grant); there is no sign-in page and no
// refresh token.

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// GmailScope is the only scope IT-Kajigger asks for: send email, nothing else.
	GmailScope = "https://www.googleapis.com/auth/gmail.send"
	// GoogleTokenURL is where service accounts get tokens. It is fixed: the token_uri in an uploaded key file is not
	// trusted, so a crafted file cannot send the signed assertion anywhere else.
	GoogleTokenURL = "https://oauth2.googleapis.com/token"
	// GmailMaxMessage is the largest message sent through the Gmail API's upload endpoint (Google's limit is 35 MiB).
	GmailMaxMessage = 35_000_000
)

// GoogleKey is a service account's key, read from the JSON key file Google Cloud gives out.
type GoogleKey struct {
	ClientEmail string // the service account
	ClientID    string // its unique ID: the client ID for domain-wide delegation
	KeyID       string
	ProjectID   string
	KeyPEM      string // the private key (sealed when stored)
	key         *rsa.PrivateKey
}

// ParseGoogleKey reads a service account key file (JSON).
func ParseGoogleKey(text string) (*GoogleKey, error) {
	if len(text) > 32<<10 {
		return nil, errors.New("this is not a service account key file: it is too large")
	}
	var f struct {
		Type         string `json:"type"`
		ProjectID    string `json:"project_id"`
		PrivateKeyID string `json:"private_key_id"`
		PrivateKey   string `json:"private_key"`
		ClientEmail  string `json:"client_email"`
		ClientID     string `json:"client_id"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &f); err != nil {
		return nil, errors.New("this is not a service account key file from Google Cloud (a JSON file)")
	}
	if f.Type != "service_account" {
		return nil, errors.New("this is not a service account key file from Google Cloud: its type is not service_account")
	}
	if !validAddr(f.ClientEmail) || strings.TrimSpace(f.PrivateKey) == "" {
		return nil, errors.New("the key file has no service account address or no private key")
	}
	key, err := parseRSAKey(f.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("the key file's private key cannot be read: %w", err)
	}
	return &GoogleKey{ClientEmail: strings.TrimSpace(f.ClientEmail), ClientID: strings.TrimSpace(f.ClientID), KeyID: strings.TrimSpace(f.PrivateKeyID),
		ProjectID: strings.TrimSpace(f.ProjectID), KeyPEM: f.PrivateKey, key: key}, nil
}

// Gmail sends as one Google Workspace user through the Gmail API.
type Gmail struct {
	ServiceAccount string // client_email
	KeyID          string
	Key            *rsa.PrivateKey
	User           string // the Workspace user to send as

	// Endpoints, replaceable in tests.
	TokenURL string // default GoogleTokenURL
	BaseURL  string // default https://gmail.googleapis.com
	HTTP     *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewGmail returns a client that sends as user with the service account key.
func NewGmail(k *GoogleKey, user string) *Gmail {
	return &Gmail{ServiceAccount: k.ClientEmail, KeyID: k.KeyID, Key: k.key, User: user}
}

func (g *Gmail) client() *http.Client {
	if g.HTTP != nil {
		return g.HTTP
	}
	return &http.Client{Timeout: 90 * time.Second}
}

func (g *Gmail) tokenURL() string {
	if g.TokenURL != "" {
		return g.TokenURL
	}
	return GoogleTokenURL
}

func (g *Gmail) base() string {
	if g.BaseURL != "" {
		return strings.TrimRight(g.BaseURL, "/")
	}
	return "https://gmail.googleapis.com"
}

// assertion is the JWT the service account signs to act as the user: RS256, gmail.send only, one hour.
func (g *Gmail) assertion(now time.Time) (string, error) {
	header := map[string]any{}
	if g.KeyID != "" {
		header["kid"] = g.KeyID
	}
	return signJWT(g.Key, "RS256", header, map[string]any{
		"iss": g.ServiceAccount, "sub": g.User, "scope": GmailScope, "aud": g.tokenURL(),
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
}

func (g *Gmail) accessToken(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token != "" && time.Now().Before(g.expiry) {
		return g.token, nil
	}
	if g.Key == nil {
		return "", errors.New("no service account key is saved")
	}
	assertion, err := g.assertion(time.Now())
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.tokenURL(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.client().Do(req)
	if err != nil {
		return "", errors.New("Google sign-in failed: " + cleanTransportError(err))
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		return "", g.signInError(resp.Status, out.Error, out.Description)
	}
	g.token = out.AccessToken
	g.expiry = time.Now().Add(time.Duration(max(out.ExpiresIn-120, 60)) * time.Second)
	return g.token, nil
}

func (g *Gmail) signInError(status, code, desc string) error {
	d := strings.ToLower(desc)
	var advice string
	switch {
	case code == "unauthorized_client":
		advice = "Domain-wide delegation for this service account is missing the gmail.send scope (Google Admin console › Security › Access and data control › API controls). A change can take up to 24 hours, usually minutes."
	case code == "invalid_grant" && (strings.Contains(d, "email or user id") || strings.Contains(d, "not a valid email")):
		advice = fmt.Sprintf("There is no Google Workspace user %s, or it is suspended.", g.User)
	case code == "invalid_grant" && strings.Contains(d, "signature"):
		advice = "Google does not accept this key: it was deleted or replaced in Google Cloud. Upload a new key."
	case code == "invalid_grant" && strings.Contains(d, "account not found"):
		advice = "The service account no longer exists in Google Cloud."
	case code == "invalid_grant" && (strings.Contains(d, "iat") || strings.Contains(d, "exp") || strings.Contains(d, "short-lived")):
		advice = "Google refused the sign-in because this server's clock is wrong. Check the server's date and time."
	case code == "invalid_client" || code == "disabled_client":
		advice = "Google does not accept this service account or key: it may be disabled or deleted."
	}
	said := strings.TrimSpace(strings.Trim(code+": "+firstLine(desc, 240), ": "))
	if said == "" {
		said = status
	}
	if advice == "" {
		return errors.New("Google sign-in failed: " + said)
	}
	return errors.New(advice + " Google said: " + said)
}

// SignIn gets an access token as the user, which proves the key, the delegation, and the user.
func (g *Gmail) SignIn(ctx context.Context) error {
	_, err := g.accessToken(ctx)
	return err
}

// Send sends an already built message as the user (media upload, so up to GmailMaxMessage). The copy goes to Sent.
func (g *Gmail) Send(ctx context.Context, raw []byte) error {
	if len(raw) > GmailMaxMessage {
		return &TooLargeError{Size: len(raw), Max: GmailMaxMessage, Provider: "Google Workspace"}
	}
	tok, err := g.accessToken(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.base()+"/upload/gmail/v1/users/me/messages/send?uploadType=media", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "message/rfc822")
	resp, err := g.client().Do(req)
	if err != nil {
		return errors.New("Gmail API: " + cleanTransportError(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 300 {
		return nil
	}
	return g.apiError(resp, body)
}

func (g *Gmail) apiError(resp *http.Response, raw []byte) error {
	var e struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Status  string `json:"status"`
			Errors  []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
			Details []struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	reasons := map[string]bool{}
	for _, r := range e.Error.Errors {
		reasons[r.Reason] = true
	}
	for _, r := range e.Error.Details {
		reasons[r.Reason] = true
	}
	said := firstLine(e.Error.Message, 240)
	if said == "" {
		said = resp.Status
	}
	msg := strings.ToLower(e.Error.Message)
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable ||
		reasons["rateLimitExceeded"] || reasons["userRateLimitExceeded"] || reasons["dailyLimitExceeded"]:
		return &ThrottledError{Provider: "Google Workspace", Mailbox: g.User, RetryAfter: retryAfter(resp.Header, time.Now()), Detail: said}
	case reasons["accessNotConfigured"] || reasons["SERVICE_DISABLED"] || strings.Contains(msg, "has not been used in project"):
		return errors.New("Turn on the Gmail API in the service account's Google Cloud project (APIs & Services › Library › Gmail API). Google said: " + said)
	case strings.Contains(msg, "mail service not enabled"):
		return fmt.Errorf("Gmail is not turned on for %s. Google said: %s", g.User, said)
	case reasons["insufficientPermissions"] || strings.Contains(msg, "insufficient authentication scopes"):
		return errors.New("Domain-wide delegation for this service account is missing the gmail.send scope. Google said: " + said)
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		return errors.New("The email is too large for Google Workspace. Google said: " + said)
	}
	return errors.New("Google Workspace: " + said)
}
