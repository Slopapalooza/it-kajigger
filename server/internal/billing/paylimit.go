package billing

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/httpx"
)

// The public payment routes (what a payment costs, paying, and refreshing its state) each ask Stripe, so they take a
// limited number of requests in payWindow: per invoice, generous for a client who tries several cards, and per
// address over all invoices, generous for an office that pays many in one sitting. Reading an invoice is not limited.
// Several clients can have one address (an office, or a server that does not see the real one), so requests that are
// not answered do not count toward it, and links that belong to no invoice are counted apart from real ones.
const (
	payWindow     = 10 * time.Minute
	payPerInvoice = 30
	payPerAddress = 150
	payNoInvoice  = 30 // per address, with links that belong to no invoice
	// payLimitKeys bounds the memory: while this many invoices and addresses are being counted, new ones are refused.
	payLimitKeys = 100_000
)

// requestCounter counts recent requests by key. Keys are kept as SHA-256 digests, so no caller-chosen text stays in memory.
type requestCounter struct {
	mu    sync.Mutex
	hits  map[[sha256.Size]byte][]time.Time
	swept time.Time
}

func newRequestCounter() *requestCounter {
	return &requestCounter{hits: map[[sha256.Size]byte][]time.Time{}}
}

// payRequests counts requests for invoices, and lostLinks those with links that belong to none.
var payRequests, lostLinks = newRequestCounter(), newRequestCounter()

// limit is how many requests a key may make in payWindow.
type limit struct {
	key string
	max int
}

// allow reports whether a request is within all its limits, and counts it for each if so. A request that one limit
// refuses counts for none, so waiting always helps.
func (c *requestCounter) allow(now time.Time, limits ...limit) bool {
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
	for _, l := range limits {
		k := sha256.Sum256([]byte(l.key))
		times, known := c.hits[k]
		if !known && len(c.hits) >= payLimitKeys {
			return false
		}
		recent := 0
		for i := len(times); i > 0 && times[i-1].After(cut); i-- {
			recent++
		}
		if recent >= l.max {
			return false
		}
	}
	for _, l := range limits {
		k := sha256.Sum256([]byte(l.key))
		times := c.hits[k]
		for len(times) > 0 && !times[0].After(cut) {
			times = times[1:]
		}
		c.hits[k] = append(times, now)
	}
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

// linkedInvoice returns the invoice a public link belongs to, or 0. A draft has no working link.
func (m *module) linkedInvoice(ctx context.Context, key string) (int64, error) {
	if len(key) < 30 || strings.ContainsFunc(key, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_'
	}) {
		return 0, nil
	}
	var id int64
	err := m.a.DB.QueryRow(ctx, `select id from invoices where public_key = $1 and status <> 'draft'`, key).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// limitPayments is the middleware of the public payment routes. find returns the invoice a link belongs to, or 0.
func limitPayments(find func(ctx context.Context, key string) (int64, error)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			now, address := time.Now(), addressGroup(httpx.ClientIP(r))
			id, err := find(r.Context(), chi.URLParam(r, "key"))
			if err != nil {
				httpx.Fail(w, r, err)
				return
			}
			if id == 0 && lostLinks.allow(now, limit{address, payNoInvoice}) {
				httpx.Fail(w, r, httpx.NotFound("invoice"))
				return
			}
			if id == 0 || !payRequests.allow(now, limit{"invoice|" + strconv.FormatInt(id, 10), payPerInvoice}, limit{"address|" + address, payPerAddress}) {
				w.Header().Set("Retry-After", "120")
				httpx.Fail(w, r, &httpx.Error{Status: http.StatusTooManyRequests, Code: "too_many_requests",
					Message: "too many payment requests; wait a few minutes and try again"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
