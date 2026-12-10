package netbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"kajigger/internal/app"
)

const (
	settingKey      = "netbox"       // JSON setting: url, verify_tls, public_url
	secretKey       = "netbox.token" // sealed API token
	requestTimeout  = 30 * time.Second
	maxParallel     = 6        // concurrent requests to NetBox, shared by every caller of one Client
	maxResponseSize = 64 << 20 // bytes read from one NetBox response
	catalogTTL      = 30 * time.Second
	metaTTL         = 10 * time.Minute
	summaryTTL      = 60 * time.Second
	maxPageSize     = 1000 // NetBox's own MAX_PAGE_SIZE default
)

// Config is the saved integration setting. The API token is stored separately, sealed.
type Config struct {
	URL       string `json:"url"`
	VerifyTLS bool   `json:"verify_tls"`
	PublicURL string `json:"public_url"`
}

// loadConfig reads the saved setting and token. VerifyTLS defaults to true when it was never saved.
func loadConfig(ctx context.Context, a *app.App) (Config, string, error) {
	var raw struct {
		URL       string `json:"url"`
		VerifyTLS *bool  `json:"verify_tls"`
		PublicURL string `json:"public_url"`
	}
	if _, err := a.GetSetting(ctx, settingKey, &raw); err != nil {
		return Config{}, "", err
	}
	cfg := Config{URL: strings.TrimRight(strings.TrimSpace(raw.URL), "/"), VerifyTLS: true,
		PublicURL: strings.TrimRight(strings.TrimSpace(raw.PublicURL), "/")}
	if raw.VerifyTLS != nil {
		cfg.VerifyTLS = *raw.VerifyTLS
	}
	token, err := a.GetSecret(ctx, secretKey)
	if err != nil {
		return Config{}, "", err
	}
	return cfg, strings.TrimSpace(token), nil
}

// Client talks to one NetBox instance. It is safe for concurrent use.
type Client struct {
	base      string // e.g. https://netbox.example.com (no trailing slash)
	publicURL string
	token     string
	hc        *http.Client
	sem       chan struct{}
	cache     *ttlCache
}

// The Client is rebuilt only when the saved settings change, so its connection pool, concurrency limit,
// and catalog cache are shared across requests.
var shared struct {
	sync.Mutex
	fingerprint string
	client      *Client
}

// NewClient returns the client for the saved NetBox settings, or ErrNotConfigured.
func NewClient(ctx context.Context, a *app.App) (*Client, error) {
	cfg, token, err := loadConfig(ctx, a)
	if err != nil {
		return nil, err
	}
	if cfg.URL == "" || token == "" {
		return nil, ErrNotConfigured
	}
	sum := sha256.Sum256([]byte(cfg.URL + "\x00" + token + "\x00" + cfg.PublicURL + "\x00" + strconv.FormatBool(cfg.VerifyTLS)))
	fp := hex.EncodeToString(sum[:])
	shared.Lock()
	defer shared.Unlock()
	if shared.client == nil || shared.fingerprint != fp {
		if shared.client != nil {
			shared.client.hc.CloseIdleConnections()
		}
		shared.client, shared.fingerprint = newClient(cfg, token), fp
	}
	return shared.client, nil
}

func newClient(cfg Config, token string) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS, MinVersion: tls.VersionTLS12} //nolint:gosec // opt-in per saved setting
	tr.MaxIdleConnsPerHost = maxParallel
	return &Client{
		base: cfg.URL, publicURL: cfg.PublicURL, token: token,
		sem:   make(chan struct{}, maxParallel),
		cache: newTTLCache(),
		hc: &http.Client{
			Timeout:   requestTimeout,
			Transport: tr,
			// Writes are never replayed through a redirect; reads may follow a few on the same host
			// (the Authorization header must not travel anywhere else).
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if via[0].Method != http.MethodGet || len(via) > 3 || req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
	}
}

// WebURL is the base of the NetBox web UI that browsers should be sent to.
func (c *Client) WebURL() string {
	if c.publicURL != "" {
		return c.publicURL
	}
	return c.base
}

// APIError is a non-2xx answer from NetBox.
type APIError struct {
	Status int
	Detail string         // NetBox's "detail" message, when it sent one
	Fields map[string]any // field validation errors from a 400
}

func (e *APIError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("netbox: HTTP %d: %s", e.Status, e.Detail)
	}
	if len(e.Fields) > 0 {
		b, _ := json.Marshal(e.Fields)
		return fmt.Sprintf("netbox: HTTP %d: %s", e.Status, b)
	}
	return fmt.Sprintf("netbox: HTTP %d", e.Status)
}

// ConnError means NetBox could not be reached at all (DNS, refused, TLS, timeout).
type ConnError struct{ Reason string }

func (e *ConnError) Error() string { return "netbox: " + e.Reason }

// IsNotFound reports whether err is a NetBox 404.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

func authHeader(token string) string {
	if strings.HasPrefix(token, "nbt_") {
		return "Bearer " + token // v2 token
	}
	return "Token " + token // legacy v1 token
}

// do performs one request. path is relative to /api/ ("dcim/devices/12/"). body is JSON-encoded when non-nil.
func (c *Client) do(ctx context.Context, method, path string, q url.Values, body any) ([]byte, http.Header, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		rd = bytes.NewReader(b)
	}
	u := c.base + "/api/" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, nil, &ConnError{Reason: "the configured NetBox URL is not valid"}
	}
	req.Header.Set("Authorization", authHeader(c.token))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	defer func() { <-c.sem }()

	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, nil, ctx.Err()
		}
		return nil, nil, &ConnError{Reason: connReason(err)}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, nil, &ConnError{Reason: "the connection to NetBox dropped while reading the response"}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return data, resp.Header, nil
	}
	return nil, nil, parseAPIError(resp.StatusCode, data)
}

func parseAPIError(status int, data []byte) *APIError {
	e := &APIError{Status: status}
	var v any
	if json.Unmarshal(data, &v) != nil {
		if status >= 300 && status < 400 {
			e.Detail = "NetBox answered with a redirect"
		}
		return e
	}
	switch t := v.(type) {
	case map[string]any:
		if d, ok := t["detail"].(string); ok && len(t) == 1 {
			e.Detail = d
		} else {
			e.Fields = t
		}
	case []any:
		e.Fields = map[string]any{"__all__": t}
	case string:
		e.Detail = t
	}
	return e
}

// connReason turns a transport error into a short message that is safe to show (it never holds the token).
func connReason(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "the request to NetBox timed out"
		}
		err = ue.Err
	}
	var dns *net.DNSError
	var certErr *tls.CertificateVerificationError
	switch {
	case errors.As(err, &dns):
		return "the NetBox host name could not be resolved"
	case errors.As(err, &certErr):
		return "the NetBox TLS certificate could not be verified (turn off certificate verification for self-signed certificates)"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return "the connection to NetBox was refused"
	case strings.Contains(msg, "certificate"), strings.Contains(msg, "x509"), strings.Contains(msg, "tls:"):
		return "the TLS handshake with NetBox failed: " + msg
	case strings.Contains(msg, "server gave HTTP response to HTTPS client"):
		return "NetBox answered in plain HTTP; use an http:// URL"
	}
	return "could not connect to NetBox: " + msg
}

func objPath(endpoint string, id int64) string {
	if id > 0 {
		return endpoint + "/" + strconv.FormatInt(id, 10) + "/"
	}
	return endpoint + "/"
}

type listEnvelope struct {
	Count   int64             `json:"count"`
	Results []json.RawMessage `json:"results"`
}

// List returns one page of an endpoint ("dcim/devices") and the total number of matches.
func (c *Client) List(ctx context.Context, endpoint string, q url.Values) ([]json.RawMessage, int64, error) {
	data, _, err := c.do(ctx, http.MethodGet, objPath(endpoint, 0), q, nil)
	if err != nil {
		return nil, 0, err
	}
	return decodeList(data)
}

func decodeList(data []byte) ([]json.RawMessage, int64, error) {
	var env listEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, 0, &ConnError{Reason: "NetBox sent a response that is not a list; check the configured URL"}
	}
	if env.Results == nil {
		env.Results = []json.RawMessage{}
	}
	return env.Results, env.Count, nil
}

// ListCached is List with a short-lived cache, for shared catalog data. Any write to the endpoint clears it.
func (c *Client) ListCached(ctx context.Context, endpoint string, q url.Values) ([]json.RawMessage, int64, error) {
	type page struct {
		items []json.RawMessage
		total int64
	}
	key := endpoint + "\x00list?" + q.Encode()
	if v, ok := c.cache.get(key); ok {
		p := v.(page)
		return p.items, p.total, nil
	}
	items, total, err := c.List(ctx, endpoint, q)
	if err == nil {
		c.cache.set(key, page{items, total}, catalogTTL)
	}
	return items, total, err
}

// Count returns how many records match the filters.
func (c *Client) Count(ctx context.Context, endpoint string, q url.Values) (int64, error) {
	qq := cloneValues(q)
	for _, k := range []string{"offset", "ordering", "fields", "omit"} {
		qq.Del(k)
	}
	qq.Set("limit", "1")
	qq.Set("brief", "true")
	_, n, err := c.List(ctx, endpoint, qq)
	return n, err
}

// All pages through an endpoint and returns every match, up to max records.
func (c *Client) All(ctx context.Context, endpoint string, q url.Values, max int) ([]json.RawMessage, error) {
	out := []json.RawMessage{}
	qq := cloneValues(q)
	for {
		size := min(maxPageSize, max-len(out))
		qq.Set("limit", strconv.Itoa(size))
		qq.Set("offset", strconv.Itoa(len(out)))
		items, total, err := c.List(ctx, endpoint, qq)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		if len(items) == 0 || int64(len(out)) >= total || len(out) >= max {
			return out, nil
		}
	}
}

// First returns the first match as a decoded object, or nil when nothing matches.
func (c *Client) First(ctx context.Context, endpoint string, q url.Values) (map[string]any, error) {
	qq := cloneValues(q)
	qq.Set("limit", "1")
	if !qq.Has("ordering") {
		qq.Set("ordering", "id")
	}
	items, _, err := c.List(ctx, endpoint, qq)
	if err != nil || len(items) == 0 {
		return nil, err
	}
	return decodeObject(items[0])
}

// Get returns one record.
func (c *Client) Get(ctx context.Context, endpoint string, id int64, q url.Values) (json.RawMessage, error) {
	data, _, err := c.do(ctx, http.MethodGet, objPath(endpoint, id), q, nil)
	return data, err
}

// Create posts a new record and returns it.
func (c *Client) Create(ctx context.Context, endpoint string, body any) (json.RawMessage, error) {
	data, _, err := c.do(ctx, http.MethodPost, objPath(endpoint, 0), nil, body)
	c.invalidate(endpoint)
	return data, err
}

// Update patches a record (partial update) and returns it.
func (c *Client) Update(ctx context.Context, endpoint string, id int64, body any) (json.RawMessage, error) {
	data, _, err := c.do(ctx, http.MethodPatch, objPath(endpoint, id), nil, body)
	c.invalidate(endpoint)
	return data, err
}

// Delete removes a record.
func (c *Client) Delete(ctx context.Context, endpoint string, id int64) error {
	_, _, err := c.do(ctx, http.MethodDelete, objPath(endpoint, id), nil, nil)
	c.invalidate(endpoint)
	return err
}

// invalidate drops cached reads of an endpoint after a write to it, including remembered catalog ids.
func (c *Client) invalidate(endpoint string) {
	c.cache.invalidate(endpoint)
	c.cache.invalidate("ensure\x00" + endpoint)
}

// Status calls /api/status/ and returns the NetBox version.
func (c *Client) Status(ctx context.Context) (string, error) {
	data, _, err := c.do(ctx, http.MethodGet, "status/", nil, nil)
	if err != nil {
		return "", err
	}
	var st struct {
		Version string `json:"netbox-version"`
	}
	if json.Unmarshal(data, &st) != nil || st.Version == "" {
		return "", &ConnError{Reason: "the server at this URL did not answer like a NetBox API; check the URL"}
	}
	return st.Version, nil
}

// ---------------------------------------------------------------- JSON helpers

// decodeObject decodes a JSON object keeping numbers exact (json.Number).
func decodeObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// asID reads a JSON value as a positive integer id. Only real JSON integers count: NetBox would also accept
// {"name": ...} lookups for relations, which must not slip past ownership checks.
func asID(v any) (int64, bool) {
	switch t := v.(type) {
	case json.Number:
		n, err := t.Int64()
		return n, err == nil && n > 0
	case float64:
		n := int64(t)
		return n, float64(n) == t && n > 0
	case int64:
		return t, t > 0
	case int:
		return int64(t), t > 0
	}
	return 0, false
}

// refID returns the id of a nested object ({"id": 3, ...}) under key, or 0.
func refID(m map[string]any, key string) int64 {
	if sub, ok := m[key].(map[string]any); ok {
		id, _ := asID(sub["id"])
		return id
	}
	return 0
}

// choiceValue returns the raw value of a {value,label} choice field (or a plain string).
func choiceValue(m map[string]any, key string) string {
	switch t := m[key].(type) {
	case map[string]any:
		s, _ := t["value"].(string)
		return s
	case string:
		return t
	}
	return ""
}

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func objID(m map[string]any) int64 {
	id, _ := asID(m["id"])
	return id
}

func cloneValues(q url.Values) url.Values {
	out := make(url.Values, len(q)+2)
	for k, v := range q {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// ---------------------------------------------------------------- TTL cache

type cacheEntry struct {
	expires time.Time
	value   any
}

// ttlCache is a small in-memory cache. Keys start with "<endpoint>\x00" so one endpoint can be cleared at once.
type ttlCache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
}

func newTTLCache() *ttlCache { return &ttlCache{m: map[string]cacheEntry{}} }

func (c *ttlCache) get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || time.Now().After(e.expires) {
		delete(c.m, key)
		return nil, false
	}
	return e.value, true
}

func (c *ttlCache) set(key string, v any, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= 2000 {
		now := time.Now()
		for k, e := range c.m {
			if now.After(e.expires) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= 2000 {
			c.m = map[string]cacheEntry{}
		}
	}
	c.m[key] = cacheEntry{expires: time.Now().Add(ttl), value: v}
}

// invalidate drops everything cached for an endpoint ("dcim/manufacturers") or key prefix.
func (c *ttlCache) invalidate(endpoint string) { c.invalidatePrefix(endpoint + "\x00") }

func (c *ttlCache) invalidatePrefix(prefix string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.m {
		if strings.HasPrefix(k, prefix) {
			delete(c.m, k)
		}
	}
}
