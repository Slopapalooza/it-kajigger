package mail

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// GraphMaxMessage is the largest message sent through Microsoft Graph's sendMail in one request. Graph requests are
// capped near 4 MB and the MIME travels base64-encoded (4/3 larger), so 3 MB of message is the most that fits.
const GraphMaxMessage = 3_000_000

// Graph reads and sends one Microsoft 365 mailbox through Microsoft Graph with an app registration's client
// credentials: a client secret, or a certificate (Cert) whose private key signs a client assertion. Reading ticket
// mail needs Mail.ReadWrite and sending needs Mail.Send, both limited to the mailbox in Exchange Online (RBAC for
// Applications, or an application access policy).
type Graph struct {
	TenantID, ClientID, ClientSecret string
	Cert                             *Certificate // used instead of ClientSecret when set
	Mailbox                          string       // the mailbox's address or object id

	// Endpoints, replaceable in tests.
	TokenURL string // default https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token
	BaseURL  string // default https://graph.microsoft.com/v1.0
	HTTP     *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

func (g *Graph) client() *http.Client {
	if g.HTTP != nil {
		return g.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (g *Graph) base() string {
	if g.BaseURL != "" {
		return strings.TrimRight(g.BaseURL, "/")
	}
	return "https://graph.microsoft.com/v1.0"
}

func (g *Graph) tokenURL() (string, error) {
	if g.TokenURL != "" {
		return g.TokenURL, nil
	}
	tenant := strings.TrimSpace(g.TenantID)
	if tenant == "" {
		return "", errors.New("the tenant ID is missing")
	}
	return "https://login.microsoftonline.com/" + url.PathEscape(tenant) + "/oauth2/v2.0/token", nil
}

func (g *Graph) accessToken(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token != "" && time.Now().Before(g.expiry) {
		return g.token, nil
	}
	tokenURL, err := g.tokenURL()
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {g.ClientID}, "scope": {"https://graph.microsoft.com/.default"}}
	if g.Cert != nil {
		assertion, err := g.Cert.clientAssertion(g.ClientID, tokenURL, time.Now())
		if err != nil {
			return "", err
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	} else {
		if g.ClientSecret == "" {
			return "", errors.New("no client secret or certificate is saved")
		}
		form.Set("client_secret", g.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.client().Do(req)
	if err != nil {
		return "", errors.New("Microsoft sign-in failed: " + cleanTransportError(err))
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
		Codes       []int  `json:"error_codes"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		return "", graphSignInError(resp.Status, out.Error, out.Description, out.Codes, g.Cert != nil)
	}
	g.token = out.AccessToken
	g.expiry = time.Now().Add(time.Duration(max(out.ExpiresIn-120, 60)) * time.Second)
	return g.token, nil
}

// graphSignInError turns a token endpoint refusal into what to do about it, followed by Microsoft's own words.
func graphSignInError(status, code, desc string, codes []int, withCert bool) error {
	has := func(n int) bool {
		for _, c := range codes {
			if c == n {
				return true
			}
		}
		return strings.Contains(desc, fmt.Sprintf("AADSTS%d:", n))
	}
	var advice string
	switch {
	case has(7000215):
		advice = "Microsoft rejected the client secret. Enter the secret's value (not its ID), or create a new secret in the app registration and enter it here."
	case has(7000222):
		advice = "The client secret has expired. Create a new one in the app registration and enter it here."
	case has(700027) || has(700023):
		advice = "Microsoft does not accept this certificate. Upload IT-Kajigger's certificate (.cer) to the app registration under Certificates & secrets."
	case has(700024) || has(700025):
		advice = "Microsoft refused the sign-in because this server's clock is wrong. Check the server's date and time."
	case has(700016):
		advice = "There is no app with this client ID in the tenant. Check the client ID and the tenant ID."
	case has(90002) || has(900023) || has(90013):
		advice = "The tenant ID is wrong. Copy the Directory (tenant) ID from the app registration's overview."
	case has(7000112):
		advice = "The app is disabled in the tenant."
	case has(53003):
		advice = "A Conditional Access policy blocked the app's sign-in."
	case code == "invalid_client" && withCert:
		advice = "Microsoft does not accept this certificate. Upload IT-Kajigger's certificate (.cer) to the app registration under Certificates & secrets."
	case code == "invalid_client":
		advice = "Microsoft rejected the client ID or client secret."
	}
	said := firstLine(desc, 240)
	if said == "" {
		said = code
	}
	if said == "" {
		said = status
	}
	if advice == "" {
		return errors.New("Microsoft sign-in failed: " + said)
	}
	return errors.New(advice + " Microsoft said: " + said)
}

// cleanTransportError drops the request URL from a network error (it names the endpoint, which is not useful).
func cleanTransportError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return err.Error()
}

// call sends one Graph request and decodes a JSON answer into out (when not nil).
func (g *Graph) call(ctx context.Context, method, path, contentType string, body io.Reader, out any) ([]byte, error) {
	tok, err := g.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, g.base()+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := g.client().Do(req)
	if err != nil {
		return nil, errors.New("Microsoft Graph: " + cleanTransportError(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 60<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, g.apiError(resp, raw)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

// apiError explains a Graph refusal: throttling becomes a ThrottledError, access and mailbox problems say what to fix.
func (g *Graph) apiError(resp *http.Response, raw []byte) error {
	var e struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	said := firstLine(e.Error.Message, 240)
	if e.Error.Code != "" {
		said = strings.TrimSpace(said + " (" + e.Error.Code + ")")
	}
	if said == "" {
		said = resp.Status
	}
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		return &ThrottledError{Provider: "Microsoft 365", Mailbox: g.Mailbox, RetryAfter: retryAfter(resp.Header, time.Now()), Detail: said}
	case resp.StatusCode == http.StatusForbidden || e.Error.Code == "ErrorAccessDenied":
		return fmt.Errorf("The app may not use the mailbox %s. Give it Mail.Send for this mailbox to send (and Mail.ReadWrite to read ticket mail); a new role assignment can take up to two hours. Microsoft said: %s", g.Mailbox, said)
	case resp.StatusCode == http.StatusNotFound && (e.Error.Code == "ErrorInvalidUser" || e.Error.Code == "ResourceNotFound" ||
		e.Error.Code == "MailboxNotEnabledForRESTAPI" || e.Error.Code == "Request_ResourceNotFound"):
		return fmt.Errorf("%s has no Exchange Online mailbox in this tenant. Microsoft said: %s", g.Mailbox, said)
	case e.Error.Code == "MailboxNotEnabledForRESTAPI":
		return fmt.Errorf("%s has no Exchange Online mailbox in this tenant. Microsoft said: %s", g.Mailbox, said)
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		return fmt.Errorf("The email is too large for Microsoft 365 through Graph. Microsoft said: %s", said)
	}
	return errors.New("Microsoft 365: " + said)
}

func (g *Graph) userPath() string { return "/users/" + url.PathEscape(g.Mailbox) }

// SignIn gets an access token, which proves the tenant, app, and credential (not the mailbox permissions).
func (g *Graph) SignIn(ctx context.Context) error {
	_, err := g.accessToken(ctx)
	return err
}

// Check signs in and reads the mailbox's inbox folder, to prove the settings work.
func (g *Graph) Check(ctx context.Context) error {
	_, err := g.call(ctx, http.MethodGet, g.userPath()+"/mailFolders/inbox?$select=id,displayName,unreadItemCount", "", nil, nil)
	return err
}

// UnreadIDs returns up to max unread messages in the inbox, oldest first.
func (g *Graph) UnreadIDs(ctx context.Context, max int) ([]string, error) {
	var out struct {
		Value []struct {
			ID       string    `json:"id"`
			Received time.Time `json:"receivedDateTime"`
		} `json:"value"`
	}
	// Oldest first, so replies are not handled before the messages they answer when more than a batch is waiting.
	q := url.Values{"$filter": {"isRead eq false"}, "$select": {"id,receivedDateTime"}, "$orderby": {"receivedDateTime asc"}, "$top": {fmt.Sprint(max)}}
	if _, err := g.call(ctx, http.MethodGet, g.userPath()+"/mailFolders/inbox/messages?"+q.Encode(), "", nil, &out); err != nil {
		return nil, err
	}
	sort.Slice(out.Value, func(i, j int) bool { return out.Value[i].Received.Before(out.Value[j].Received) })
	ids := make([]string, len(out.Value))
	for i, v := range out.Value {
		ids[i] = v.ID
	}
	return ids, nil
}

// MIME returns a message's full RFC 5322 content.
// A message larger than MaxMessage comes back cut at that size, with ErrTooLarge.
func (g *Graph) MIME(ctx context.Context, id string) ([]byte, error) {
	raw, err := g.call(ctx, http.MethodGet, g.userPath()+"/messages/"+url.PathEscape(id)+"/$value", "", nil, nil)
	if err == nil && len(raw) > MaxMessage {
		return raw[:MaxMessage], ErrTooLarge
	}
	return raw, err
}

// MarkRead marks a message read so the next poll skips it.
func (g *Graph) MarkRead(ctx context.Context, id string) error {
	_, err := g.call(ctx, http.MethodPatch, g.userPath()+"/messages/"+url.PathEscape(id), "application/json", bytes.NewReader([]byte(`{"isRead":true}`)), nil)
	return err
}

// SendMIME sends an already built message from the mailbox (needs Mail.Send). The copy goes to Sent Items.
// A message over GraphMaxMessage is refused before it is sent.
func (g *Graph) SendMIME(ctx context.Context, raw []byte) error {
	if len(raw) > GraphMaxMessage {
		return &TooLargeError{Size: len(raw), Max: GraphMaxMessage, Provider: "Microsoft 365", Route: "through Graph in one request"}
	}
	_, err := g.call(ctx, http.MethodPost, g.userPath()+"/sendMail", "text/plain", strings.NewReader(base64.StdEncoding.EncodeToString(raw)), nil)
	return err
}
