package billing

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// The public payment routes answer a limited number of requests per invoice link and per address.
func TestPublicPaymentLimits(t *testing.T) {
	saved := payRequests
	defer func() { payRequests = saved }()
	fresh := func() { payRequests = &requestCounter{hits: map[[sha256.Size]byte][]time.Time{}} }
	r := chi.NewRouter()
	r.With(limitPayments).Post("/public/invoices/{key}/pay", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	call := func(key, addr string) int {
		req := httptest.NewRequest("POST", "/public/invoices/"+key+"/pay", nil)
		req.RemoteAddr = addr
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code == http.StatusTooManyRequests && w.Header().Get("Retry-After") == "" {
			t.Error("no Retry-After")
		}
		return w.Code
	}

	// One link, from a different address each time.
	fresh()
	for i := range payPerInvoice {
		if c := call("a", fmt.Sprintf("198.51.100.%d:1000", i)); c != http.StatusOK {
			t.Fatalf("request %d for one invoice: %d", i+1, c)
		}
	}
	if c := call("a", "203.0.113.1:1000"); c != http.StatusTooManyRequests {
		t.Errorf("request %d for one invoice: %d, want 429", payPerInvoice+1, c)
	}
	if c := call("b", "203.0.113.1:1000"); c != http.StatusOK {
		t.Errorf("another invoice: %d", c)
	}

	// One address, over many links. The addresses of one IPv6 /64 count as one.
	fresh()
	for i := range payPerAddress {
		if c := call(fmt.Sprintf("k%d", i), fmt.Sprintf("[2001:db8::%x]:1000", i+1)); c != http.StatusOK {
			t.Fatalf("request %d from one address: %d", i+1, c)
		}
	}
	if c := call("new", "[2001:db8::ffff]:1000"); c != http.StatusTooManyRequests {
		t.Errorf("request %d from one address: %d, want 429", payPerAddress+1, c)
	}
	if c := call("new", "[2001:db8:0:1::1]:1000"); c != http.StatusOK {
		t.Errorf("another address: %d", c)
	}
}

func TestRequestCounterForgets(t *testing.T) {
	c := &requestCounter{hits: map[[sha256.Size]byte][]time.Time{}}
	now := time.Now()
	for range 3 {
		c.allow("k", 2, now)
	}
	if c.allow("k", 2, now.Add(payWindow/2)) {
		t.Error("allowed past the limit within the window")
	}
	if !c.allow("k", 2, now.Add(payWindow+time.Second)) {
		t.Error("refused after the window")
	}
	c.allow("other", 2, now.Add(3*payWindow))
	if len(c.hits) != 1 {
		t.Errorf("%d keys are kept, want only the recent one", len(c.hits))
	}
}
