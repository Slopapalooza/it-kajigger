// Package httpx has small helpers for JSON request/response handling.
package httpx

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Error is an error with an HTTP status that is safe to show to the caller.
type Error struct {
	Status  int            `json:"-"`
	Message string         `json:"error"`
	Code    string         `json:"code,omitempty"`
	Fields  map[string]any `json:"fields,omitempty"`
}

func (e *Error) Error() string { return e.Message }

func BadRequest(msg string) *Error { return &Error{Status: http.StatusBadRequest, Message: msg} }
func NotFound(what string) *Error {
	return &Error{Status: http.StatusNotFound, Message: what + " not found", Code: "not_found"}
}
func Forbidden(msg string) *Error {
	return &Error{Status: http.StatusForbidden, Message: msg, Code: "forbidden"}
}
func Unauthorized() *Error {
	return &Error{Status: http.StatusUnauthorized, Message: "sign in required", Code: "unauthorized"}
}
func Conflict(msg string) *Error { return &Error{Status: http.StatusConflict, Message: msg} }

// JSON writes v as a JSON response.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		if err := json.NewEncoder(w).Encode(v); err != nil {
			slog.Warn("write response", "err", err)
		}
	}
}

// OK writes a 200 JSON response.
func OK(w http.ResponseWriter, v any) { JSON(w, http.StatusOK, v) }

// List is the standard list envelope.
type List struct {
	Items any   `json:"items"`
	Total int64 `json:"total"`
}

// Fail maps an error to a JSON error response. Unknown errors become a generic 500 and are logged.
func Fail(w http.ResponseWriter, r *http.Request, err error) {
	var he *Error
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &he):
		JSON(w, he.Status, he)
	case errors.Is(err, pgx.ErrNoRows):
		JSON(w, http.StatusNotFound, &Error{Message: "not found", Code: "not_found"})
	case errors.As(err, &pg) && pg.Code == "23505":
		JSON(w, http.StatusConflict, &Error{Message: "a record with that value already exists", Code: "duplicate"})
	case errors.As(err, &pg) && pg.Code == "23503":
		JSON(w, http.StatusConflict, &Error{Message: "this record is referenced by, or refers to, another record that prevents the change", Code: "reference"})
	// Check constraint, bad syntax, not null, date/time format and range, numeric range, value too long.
	case errors.As(err, &pg) && (pg.Code == "23514" || pg.Code == "22P02" || pg.Code == "23502" || pg.Code == "22007" || pg.Code == "22008" ||
		pg.Code == "22003" || pg.Code == "22001"):
		JSON(w, http.StatusBadRequest, &Error{Message: "invalid value: " + pg.Message, Code: "invalid"})
	default:
		// The route pattern, not the path: a public link carries its secret in the path (/pay/{key}).
		slog.Error("request failed", "method", r.Method, "route", routePattern(r), "err", err)
		JSON(w, http.StatusInternalServerError, &Error{Message: "internal server error", Code: "internal"})
	}
}

// routePattern is the matched route ("/api/v1/pay/{key}"), or "unrouted" outside a chi router.
func routePattern(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); p != "" {
			return p
		}
	}
	return "unrouted"
}

// Handler is an http handler that returns an error.
type Handler func(w http.ResponseWriter, r *http.Request) error

// H adapts a Handler to http.HandlerFunc.
func H(h Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			Fail(w, r, err)
		}
	}
}

// Decode reads a JSON body (max 8 MiB; 64 KiB from a caller without a credential, see GuardBodies) into v. A body sent
// as multipart is refused: the access middleware does not inspect the client ids of a multipart upload route's body, so
// a JSON handler must never accept one dressed as multipart. Any other Content-Type, or none (API clients that send
// none), is read as JSON.
func Decode(r *http.Request, v any) error {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "multipart/") {
		return BadRequest("this request takes a JSON body, not a multipart form")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return BodyError(err, "could not read request body")
	}
	if len(body) == 0 {
		return BadRequest("request body is empty")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return BadRequest("invalid JSON: " + err.Error())
	}
	return nil
}

// ID returns a positive int64 URL parameter.
func ID(r *http.Request, name string) (int64, error) {
	v, err := strconv.ParseInt(chi.URLParam(r, name), 10, 64)
	if err != nil || v <= 0 {
		return 0, BadRequest("invalid " + name)
	}
	return v, nil
}

// QInt reads an integer query parameter with a default and bounds.
func QInt(r *http.Request, name string, def, min, max int) int {
	s := r.URL.Query().Get(name)
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

// QInt64 reads an optional int64 query parameter; ok is false when absent or invalid.
func QInt64(r *http.Request, name string) (int64, bool) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

// trustedProxies are the networks whose X-Forwarded-For and X-Real-IP headers ClientIP believes. Set once at
// startup (SetTrustedProxies); by default the loopback, private and link-local ranges, where a reverse proxy on the
// same host or Docker network connects from. proxiesDefault says the default is in use (KAJIGGER_TRUSTED_PROXIES
// is not set): then the first forwarding header believed is logged, since without a proxy anyone reaching the
// server through Docker's bridge gateway (IPv6 clients, for example) is believed too.
var (
	trustedProxies = DefaultTrustedProxies()
	proxiesDefault = true
	warnDefault    sync.Once
	// realIPOnly (KAJIGGER_CLIENT_IP_HEADER=x-real-ip) believes X-Real-IP alone, for a proxy that sets it but passes a
	// client's own X-Forwarded-For along.
	realIPOnly bool
)

// DefaultTrustedProxies returns the loopback, private (RFC 1918, unique local) and link-local networks.
func DefaultTrustedProxies() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "169.254.0.0/16", "fe80::/10"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}

// SetTrustedProxies replaces the trusted proxy networks. An empty list trusts no forwarding headers at all.
// Call it before serving.
func SetTrustedProxies(nets []*net.IPNet) {
	trustedProxies = nets
	proxiesDefault = false
}

// SetClientIPHeader names the header that carries the client's address behind a trusted proxy: "x-real-ip" for
// X-Real-IP only; anything else for X-Forwarded-For, or X-Real-IP when there is none. Call it before serving.
func SetClientIPHeader(h string) { realIPOnly = strings.EqualFold(strings.TrimSpace(h), "x-real-ip") }

// believed notes that a forwarding header from peer was taken: logged once when the default trusted ranges are in use.
func believed(peer net.IP, header string) {
	if !proxiesDefault {
		return
	}
	warnDefault.Do(func() {
		slog.Warn("believing forwarding headers from a private address because KAJIGGER_TRUSTED_PROXIES is not set; "+
			"set it to the reverse proxy's address, or to none when there is no proxy (docs/https.md)", "from", peer.String(), "header", header)
	})
}

func trustedProxy(ip net.IP) bool {
	for _, n := range trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// RequestIsHTTPS reports whether the browser or agent reached the server over https: the connection is TLS, or
// a trusted proxy (see ClientIP) says in X-Forwarded-Proto that it took the request over https.
func RequestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil || !trustedProxy(peer) {
		return false
	}
	// The right-most value is what the trusted proxy in front of the server saw: values further left came from
	// earlier hops (or from the client, when a proxy appends instead of replacing).
	values := r.Header.Values("X-Forwarded-Proto")
	if len(values) == 0 {
		return false
	}
	last := values[len(values)-1]
	if i := strings.LastIndexByte(last, ','); i >= 0 {
		last = last[i+1:]
	}
	https := strings.EqualFold(strings.TrimSpace(last), "https")
	if https {
		believed(peer, "X-Forwarded-Proto")
	}
	return https
}

// ClientIP returns the caller's address. Forwarding headers count only when the connection comes from a trusted
// proxy; otherwise anyone could choose their own address and slip past the per-address sign-in limits. Behind
// proxies, the client is the right-most X-Forwarded-For entry that is not itself a trusted proxy (entries further
// left are whatever the client sent), or X-Real-IP when there is no X-Forwarded-For. So the proxy must set or append
// X-Forwarded-For; one that sets only X-Real-IP passes a client's own X-Forwarded-For along, and then
// KAJIGGER_CLIENT_IP_HEADER=x-real-ip (SetClientIPHeader) makes X-Real-IP the only header believed.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil || !trustedProxy(peer) {
		return host
	}
	if realIPOnly {
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
			believed(peer, "X-Real-IP")
			return ip.String()
		}
		return host
	}
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		believed(peer, "X-Forwarded-For")
		hops := strings.Split(strings.Join(xff, ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			ip := net.ParseIP(strings.TrimSpace(hops[i]))
			if ip == nil {
				return host // a malformed entry: believe nothing to its left
			}
			if !trustedProxy(ip) || i == 0 {
				return ip.String()
			}
		}
	}
	if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
		believed(peer, "X-Real-IP")
		return ip.String()
	}
	return host
}
