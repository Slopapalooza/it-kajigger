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

// Graph reads and sends one Microsoft 365 mailbox through Microsoft Graph with an app registration's client
// credentials. The app needs the Mail.ReadWrite application permission (and Mail.Send to send through the
// mailbox); an Exchange application access policy should limit it to the support mailbox.
type Graph struct {
	TenantID, ClientID, ClientSecret string
	Mailbox                          string // the mailbox's address or object id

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

func (g *Graph) accessToken(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token != "" && time.Now().Before(g.expiry) {
		return g.token, nil
	}
	tokenURL := g.TokenURL
	if tokenURL == "" {
		if g.TenantID == "" {
			return "", errors.New("the tenant ID is missing")
		}
		tokenURL = "https://login.microsoftonline.com/" + url.PathEscape(g.TenantID) + "/oauth2/v2.0/token"
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {g.ClientID}, "client_secret": {g.ClientSecret},
		"scope": {"https://graph.microsoft.com/.default"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.client().Do(req)
	if err != nil {
		return "", err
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
		msg := out.Description
		if msg == "" {
			msg = out.Error
		}
		if msg == "" {
			msg = resp.Status
		}
		if i := strings.Index(msg, "\r\n"); i > 0 {
			msg = msg[:i]
		}
		return "", fmt.Errorf("Microsoft sign-in failed: %s", msg)
	}
	g.token = out.AccessToken
	g.expiry = time.Now().Add(time.Duration(max(out.ExpiresIn-120, 60)) * time.Second)
	return g.token, nil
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
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 60<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error.Message != "" {
			return nil, fmt.Errorf("Microsoft Graph: %s (%s)", e.Error.Message, e.Error.Code)
		}
		return nil, fmt.Errorf("Microsoft Graph: %s", resp.Status)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

func (g *Graph) userPath() string { return "/users/" + url.PathEscape(g.Mailbox) }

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
func (g *Graph) SendMIME(ctx context.Context, raw []byte) error {
	_, err := g.call(ctx, http.MethodPost, g.userPath()+"/sendMail", "text/plain", strings.NewReader(base64.StdEncoding.EncodeToString(raw)), nil)
	return err
}
