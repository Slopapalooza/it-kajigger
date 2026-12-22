package billing

import (
	"crypto/sha256"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/httpx"
)

// The public payment routes (what a payment costs, paying, and refreshing its state) each ask Stripe, so they take a
// limited number of requests in payWindow: per invoice link, generous for a client who tries several cards, and per
// address over all links, generous for an office that pays many invoices in one sitting. Reading an invoice is not limited.
const (
	payWindow     = 10 * time.Minute
	payPerInvoice = 30
	payPerAddress = 150
	// payLimitKeys bounds the memory: while this many links and addresses are being counted, new ones are refused.
	payLimitKeys = 100_000
)

// requestCounter counts recent requests by key. Keys are kept as SHA-256 digests, so no caller-chosen text stays in memory.
type requestCounter struct {
	mu    sync.Mutex
	hits  map[[sha256.Size]byte][]time.Time
	swept time.Time
}

var payRequests = &requestCounter{hits: map[[sha256.Size]byte][]time.Time{}}

// allow counts a request for key and reports whether it is within max for payWindow. Refused requests are not
// counted, so waiting always helps.
func (c *requestCounter) allow(key string, max int, now time.Time) bool {
	k := sha256.Sum256([]byte(key))
	cut := now.Add(-payWindow)
	c.mu.Lock()
	defer c.mu.Unlock()
	if since := now.Sub(c.swept); since > time.Minute || (len(c.hits) >= payLimitKeys && since > time.Second) {
		c.swept = now
		for key, times := range c.hits {
			if !times[len(times)-1].After(cut) {
				delete(c.hits, key)
			}
		}
	}
	times, known := c.hits[k]
	if !known && len(c.hits) >= payLimitKeys {
		return false
	}
	for len(times) > 0 && !times[0].After(cut) {
		times = times[1:]
	}
	if len(times) >= max {
		c.hits[k] = times
		return false
	}
	c.hits[k] = append(times, now)
	return true
}

// addressGroup is the address requests are counted under: an IPv6 caller usually has a whole /64 to itself.
func addressGroup(addr string) string {
	ip := net.ParseIP(addr)
	if ip == nil || ip.To4() != nil {
		return addr
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// limitPayments is the middleware of the public payment routes.
func limitPayments(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		if !payRequests.allow("address|"+addressGroup(httpx.ClientIP(r)), payPerAddress, now) ||
			!payRequests.allow("invoice|"+chi.URLParam(r, "key"), payPerInvoice, now) {
			w.Header().Set("Retry-After", "120")
			httpx.Fail(w, r, &httpx.Error{Status: http.StatusTooManyRequests, Code: "too_many_requests",
				Message: "too many payment requests; wait a few minutes and try again"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
