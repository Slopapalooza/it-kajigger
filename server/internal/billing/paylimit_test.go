package billing

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// The public payment routes answer a limited number of requests per invoice and per address. Links that belong to no
// invoice, and requests that are refused, take nothing from the others behind the same address.
func TestPublicPaymentLimits(t *testing.T) {
	savedPay, savedLost := payRequests, lostLinks
	defer func() { payRequests, lostLinks = savedPay, savedLost }()
	fresh := func() { payRequests, lostLinks = newRequestCounter(), newRequestCounter() }
	find := func(_ context.Context, key string) (int64, error) { // links are numbers here; anything else is made up
		id, _ := strconv.ParseInt(key, 10, 64)
		return id, nil
	}
	r := chi.NewRouter()
	r.With(limitPayments(find)).Post("/public/invoices/{key}/pay", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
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
		if c := call("1", fmt.Sprintf("198.51.100.%d:1000", i)); c != http.StatusOK {
			t.Fatalf("request %d for one invoice: %d", i+1, c)
		}
	}
	if c := call("1", "203.0.113.1:1000"); c != http.StatusTooManyRequests {
		t.Errorf("request %d for one invoice: %d, want 429", payPerInvoice+1, c)
	}
	if c := call("2", "203.0.113.1:1000"); c != http.StatusOK {
		t.Errorf("another invoice: %d", c)
	}

	// One address, over many links. The addresses of one IPv6 /64 count as one.
	fresh()
	for i := range payPerAddress {
		if c := call(strconv.Itoa(i+1), fmt.Sprintf("[2001:db8::%x]:1000", i+1)); c != http.StatusOK {
			t.Fatalf("request %d from one address: %d", i+1, c)
		}
	}
	if c := call("1000", "[2001:db8::ffff]:1000"); c != http.StatusTooManyRequests {
		t.Errorf("request %d from one address: %d, want 429", payPerAddress+1, c)
	}
	if c := call("1000", "[2001:db8:0:1::1]:1000"); c != http.StatusOK {
		t.Errorf("another address: %d", c)
	}

	// Many requests with links that belong to no invoice, and many more with one real link: another client behind the same
	// address still pays.
	fresh()
	for i := range 2 * payPerAddress {
		want := http.StatusNotFound
		if i >= payNoInvoice {
			want = http.StatusTooManyRequests
		}
		if c := call(fmt.Sprintf("made-up-%d", i), "192.0.2.1:1000"); c != want {
			t.Fatalf("request %d with a link of no invoice: %d, want %d", i+1, c, want)
		}
	}
	if n := len(payRequests.hits); n != 0 {
		t.Errorf("links of no invoice left %d entries in the count of payments", n)
	}
	for range 2 * payPerAddress {
		call("1", "192.0.2.1:1000")
	}
	if c := call("2", "192.0.2.1:2000"); c != http.StatusOK {
		t.Errorf("another client behind the same address: %d", c)
	}
}

func TestRequestCounterForgets(t *testing.T) {
	c := newRequestCounter()
	now := time.Now()
	for range 3 {
		c.allow(now, limit{"k", 2})
	}
	if c.allow(now.Add(payWindow/2), limit{"k", 2}) {
		t.Error("allowed past the limit within the window")
	}
	if !c.allow(now.Add(payWindow+time.Second), limit{"k", 2}) {
		t.Error("refused after the window")
	}
	c.allow(now.Add(3*payWindow), limit{"other", 2})
	if len(c.hits) != 1 {
		t.Errorf("%d keys are kept, want only the recent one", len(c.hits))
	}
}
