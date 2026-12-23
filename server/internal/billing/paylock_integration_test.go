//go:build integration

package billing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stripe/stripe-go/v87"

	"kajigger/internal/app"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// fakeStripe stands in for Stripe's API: every token is a debit card, and every charge succeeds after a moment. Like
// Stripe, it answers a repeated idempotency key with the first answer.
type fakeStripe struct {
	mu      sync.Mutex
	charges map[string]int // invoice id -> payments made
	byKey   map[string][]byte
	n       int
	stamp   string
	during  func()           // runs while a charge is being made
	intents []map[string]any // every charge, for the list
	lose    bool             // charges are made, but their answers are lost, also when they are asked for again
}

func (s *fakeStripe) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	switch {
	case strings.HasPrefix(r.URL.Path, "/v1/confirmation_tokens/"):
		fmt.Fprintf(w, `{"id":%q,"object":"confirmation_token","payment_method_preview":{"type":"card","card":{"brand":"visa","last4":"4242","funding":"debit"}}}`, id)
	case r.URL.Path == "/v1/customers":
		fmt.Fprintf(w, `{"id":"cus_%s","object":"customer"}`, s.stamp)
	case strings.HasPrefix(r.URL.Path, "/v1/payment_methods/"):
		fmt.Fprintf(w, `{"id":%q,"object":"payment_method","type":"card","card":{"brand":"visa","last4":"4242","funding":"debit"}}`, id)
	case r.URL.Path == "/v1/payment_intents" && r.Method == "GET":
		_ = r.ParseForm()
		since, _ := strconv.ParseInt(r.Form.Get("created[gte]"), 10, 64)
		s.mu.Lock()
		defer s.mu.Unlock()
		found := []map[string]any{}
		for _, pi := range s.intents {
			if pi["customer"] == r.Form.Get("customer") && pi["created"].(int64) >= since {
				found = append(found, pi)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": found, "has_more": false, "url": "/v1/payment_intents"})
	case r.URL.Path == "/v1/payment_intents":
		_ = r.ParseForm()
		time.Sleep(50 * time.Millisecond)
		s.mu.Lock()
		if s.during != nil {
			s.during()
		}
		body := s.byKey[r.Header.Get("Idempotency-Key")]
		if body == nil {
			s.n++
			md := map[string]string{}
			for k, v := range r.PostForm {
				if name, ok := strings.CutPrefix(k, "metadata["); ok {
					md[strings.TrimSuffix(name, "]")] = v[0]
				}
			}
			s.charges[md["kajigger_invoice_id"]]++
			amount, _ := strconv.Atoi(r.PostForm.Get("amount"))
			pi := map[string]any{"id": fmt.Sprintf("pi_%s_%d", s.stamp, s.n), "object": "payment_intent", "status": "succeeded",
				"amount": amount, "currency": "usd", "created": time.Now().Unix(), "customer": r.PostForm.Get("customer"), "metadata": md}
			s.intents = append(s.intents, pi)
			body, _ = json.Marshal(pi)
			s.byKey[r.Header.Get("Idempotency-Key")] = body
		}
		lose := s.lose
		s.mu.Unlock()
		if lose {
			panic(http.ErrAbortHandler) // the connection breaks
		}
		_, _ = w.Write(body)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":{"type":"invalid_request_error","message":"not simulated"}}`)
	}
}

func (s *fakeStripe) made(invoiceID int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.charges[strconv.FormatInt(invoiceID, 10)]
}

// newFakeStripe sends the module's Stripe calls to a stand-in and stores made-up keys for the length of the test.
func newFakeStripe(f *moneyFixture) *fakeStripe {
	f.t.Helper()
	s := &fakeStripe{charges: map[string]int{}, byKey: map[string][]byte{}, stamp: strings.ReplaceAll(f.stamp, ".", "")}
	srv := httptest.NewServer(s)
	real := stripe.GetBackend(stripe.APIBackend)
	stripe.SetBackend(stripe.APIBackend, stripe.GetBackendWithConfig(stripe.APIBackend, &stripe.BackendConfig{URL: stripe.String(srv.URL),
		MaxNetworkRetries: stripe.Int64(0), LeveledLogger: &stripe.LeveledLogger{Level: stripe.LevelNull}}))
	a := f.m.a
	var before *string
	_ = a.DB.QueryRow(f.ctx, `select value::text from settings where key = 'billing'`).Scan(&before)
	f.must(a.SetSetting(f.ctx, "billing", map[string]any{"stripe_publishable_key": "pk_test_standin"}))
	f.must(a.SetSecret(f.ctx, "stripe.secret_key", "sk_test_standin"))
	f.t.Cleanup(func() {
		srv.Close()
		stripe.SetBackend(stripe.APIBackend, real)
		_, _ = a.DB.Exec(f.ctx, `delete from settings where key in ('billing', 'stripe.secret_key')`)
		if before != nil {
			_, _ = a.DB.Exec(f.ctx, `insert into settings(key, value) values('billing', $1::text::jsonb)`, *before)
		}
	})
	return s
}

// pay calls the public pay route for an invoice with a token of its own and returns the status and error code. The
// call gives up after a while, so a test of a stuck server ends.
func (f *moneyFixture) pay(m *module, invoiceID int64, token string, cents int64) (int, string) {
	var key string
	ctx, cancel := context.WithTimeout(f.ctx, 40*time.Second)
	defer cancel()
	if err := m.a.DB.QueryRow(ctx, `select public_key from invoices where id = $1`, invoiceID).Scan(&key); err != nil {
		return 0, err.Error()
	}
	b, _ := json.Marshal(map[string]any{"confirmation_token": token, "expected_total_cents": cents})
	r := httptest.NewRequest("POST", "/", bytes.NewReader(b))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("key", key)
	w := httptest.NewRecorder()
	if err := m.publicPay(w, r.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rctx))); err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he.Status, he.Code
		}
		return 0, err.Error()
	}
	return w.Code, ""
}

// poolAnswers checks every so often, until stop, that an unrelated query gets a connection.
func (f *moneyFixture) poolAnswers(stop <-chan struct{}) <-chan error {
	out := make(chan error, 1)
	go func() {
		for {
			ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
			_, err := f.m.a.DB.Exec(ctx, `select 1`)
			cancel()
			if err != nil {
				out <- err
				return
			}
			select {
			case <-stop:
				out <- nil
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	return out
}

// Many payment requests for one invoice at the same moment: the invoice is charged once, every request is answered, and
// the rest of the server keeps its database connections.
func TestManyPaymentsOfOneInvoice(t *testing.T) {
	f := newMoneyFixture(t, "One invoice")
	s := newFakeStripe(f)
	inv := f.invoice("sent", "100")
	stop := make(chan struct{})
	pool := f.poolAnswers(stop)
	var wg sync.WaitGroup
	codes := make([]string, 60)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, code := f.pay(f.m, inv, fmt.Sprintf("ctoken_%s_%d", s.stamp, i), 10000)
			codes[i] = fmt.Sprint(c, " ", code)
		}()
	}
	wg.Wait()
	close(stop)
	if err := <-pool; err != nil {
		t.Errorf("an unrelated query got no connection while payments were waiting: %v", err)
	}
	count := map[string]int{}
	for _, c := range codes {
		count[c]++
	}
	if count["200 "] != 1 || count["409 "] != len(codes)-1 {
		t.Errorf("answers: %v, want one payment and %d told that the invoice is paid", count, len(codes)-1)
	}
	if n := s.made(inv); n != 1 {
		t.Errorf("the invoice was charged %d times", n)
	}
	if st, paid := f.invoiceState(inv); st != "paid" || paid != "100.00" {
		t.Errorf("the invoice is %s with %s paid", st, paid)
	}
	if n := len(serverGate.invoices); n != 0 {
		t.Errorf("%d invoices are still queued", n)
	}
}

// More invoices paid at the same moment than there are connections: all are paid, each once.
func TestManyInvoicesPaidAtOnce(t *testing.T) {
	f := newMoneyFixture(t, "Many invoices")
	s := newFakeStripe(f)
	invoices := make([]int64, 40)
	for i := range invoices {
		invoices[i] = f.invoice("sent", "10")
	}
	stop := make(chan struct{})
	pool := f.poolAnswers(stop)
	var wg sync.WaitGroup
	for i, inv := range invoices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, code := f.pay(f.m, inv, fmt.Sprintf("ctoken_%s_%d", s.stamp, i), 1000); c != http.StatusOK {
				t.Errorf("invoice %d: %d %s", i, c, code)
			}
		}()
	}
	wg.Wait()
	close(stop)
	if err := <-pool; err != nil {
		t.Errorf("an unrelated query got no connection: %v", err)
	}
	for _, inv := range invoices {
		if n := s.made(inv); n != 1 {
			t.Errorf("an invoice was charged %d times", n)
		}
	}
}

// Two servers with one database: a payment on one and a payment on the other charge once. A request that waits for the
// other server holds no connection, and is told to try again when that takes too long.
func TestPaymentsOnTwoServers(t *testing.T) {
	f := newMoneyFixture(t, "Two servers")
	s := newFakeStripe(f)
	pool, err := db.Open(f.ctx, f.m.a.Cfg.DatabaseURL)
	f.must(err)
	t.Cleanup(pool.Close)
	other := &module{a: &app.App{Cfg: f.m.a.Cfg, DB: pool, Vault: f.m.a.Vault}, gate: newPayGate()}
	for range 5 {
		inv := f.invoice("sent", "25")
		var wg sync.WaitGroup
		for i, m := range []*module{f.m, other, f.m, other} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				f.pay(m, inv, fmt.Sprintf("ctoken_%s_%d_%d", s.stamp, inv, i), 2500)
			}()
		}
		wg.Wait()
		if n := s.made(inv); n != 1 {
			t.Fatalf("the invoice was charged %d times", n)
		}
	}

	was := payLockWait
	payLockWait = time.Second
	defer func() { payLockWait = was }()
	inv := f.invoice("sent", "25")
	release, held := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- other.withPaymentLock(f.ctx, inv, func(context.Context) error { close(held); <-release; return nil })
	}()
	<-held
	answers := make(chan string, 10)
	for i := range cap(answers) {
		go func() {
			c, code := f.pay(f.m, inv, fmt.Sprintf("ctoken_%s_wait_%d", s.stamp, i), 2500)
			answers <- fmt.Sprint(c, " ", code)
		}()
	}
	time.Sleep(payLockWait / 2)
	if n := f.m.a.DB.Stat().AcquiredConns(); n > 2 {
		t.Errorf("%d connections are held by requests that wait", n)
	}
	for range cap(answers) {
		if a := <-answers; a != "409 payment_pending" {
			t.Errorf("a request that waited too long got %q", a)
		}
	}
	if n := s.made(inv); n != 0 {
		t.Errorf("a request that did not get its turn charged the invoice")
	}
	close(release)
	f.must(<-done)
	if c, code := f.pay(f.m, inv, "ctoken_"+s.stamp+"_after", 2500); c != http.StatusOK {
		t.Errorf("after the other server finished: %d %s", c, code)
	}
}

// Requests that cannot lead to a payment are refused without waiting for a turn.
func TestPayRefusedBeforeWaiting(t *testing.T) {
	f := newMoneyFixture(t, "Refused early")
	newFakeStripe(f)
	open, void := f.invoice("sent", "10"), f.invoice("sent", "10")
	_, err := f.m.a.DB.Exec(f.ctx, `update invoices set status = 'void' where id = $1`, void)
	f.must(err)
	hold := func(inv int64) func() {
		pass, err := serverGate.turn(f.ctx, inv)
		f.must(err)
		return pass
	}
	defer hold(open)()
	defer hold(void)()
	start := time.Now()
	if c, _ := f.pay(f.m, open, "nonsense", 1000); c != http.StatusBadRequest {
		t.Errorf("a made-up token: %d", c)
	}
	if c, _ := f.pay(f.m, void, "ctoken_x", 1000); c != http.StatusNotFound {
		t.Errorf("a void invoice: %d", c)
	}
	f.must(f.m.a.SetSecret(f.ctx, "stripe.secret_key", ""))
	if c, code := f.pay(f.m, open, "ctoken_x", 1000); code != "stripe_not_configured" {
		t.Errorf("without Stripe: %d %s", c, code)
	}
	if d := time.Since(start); d > payLockWait/2 {
		t.Errorf("the refusals took %s", d)
	}
}

// Many Stripe events at the same moment, two deliveries of each: all are handled, each once.
func TestManyStripeEventsAtOnce(t *testing.T) {
	f := newMoneyFixture(t, "Many events")
	const n = 40
	var ids []string
	for i := range n {
		ids = append(ids, fmt.Sprintf("evt_test_%s_%d", f.stamp, i))
	}
	t.Cleanup(func() { _, _ = f.m.a.DB.Exec(f.ctx, `delete from stripe_events where id = any($1)`, ids) })
	inv := f.invoice("sent", "1000")
	ctx, cancel := context.WithTimeout(f.ctx, 40*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := range 2 * n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw := fmt.Sprintf(`{"id":"pi_ev_%s_%d","status":"succeeded","amount":100,"currency":"usd","metadata":{"kajigger_invoice_id":"%d","kajigger_client_id":"%d","base_cents":"100","method":"card"}}`,
				f.stamp, i%n, inv, f.clientID)
			ev := &stripe.Event{ID: ids[i%n], Type: "payment_intent.succeeded", Data: &stripe.EventData{Raw: json.RawMessage(raw)}}
			if err := f.m.processEvent(ctx, ev); err != nil {
				t.Errorf("event %d: %v", i%n, err)
			}
		}()
	}
	wg.Wait()
	if _, paid := f.invoiceState(inv); paid != "40.00" {
		t.Errorf("paid %s after %d events of 1.00", paid, n)
	}
}

// The payer closes or reloads the page while the charge is being made. The payment is recorded before the next attempt
// gets its turn, so the invoice is charged once.
func TestPayerLeavesDuringTheCharge(t *testing.T) {
	f := newMoneyFixture(t, "Payer leaves")
	s := newFakeStripe(f)
	inv := f.invoice("sent", "100")
	var key string
	f.must(f.m.a.DB.QueryRow(f.ctx, `select public_key from invoices where id = $1`, inv).Scan(&key))
	ctx, cancel := context.WithCancel(f.ctx)
	s.during = cancel
	b, _ := json.Marshal(map[string]any{"confirmation_token": "ctoken_first" + s.stamp, "expected_total_cents": 10000})
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("key", key)
	r := httptest.NewRequest("POST", "/", bytes.NewReader(b))
	_ = f.m.publicPay(httptest.NewRecorder(), r.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rctx))) // nobody reads the answer
	if ctx.Err() == nil {
		t.Fatal("the payer did not leave during the charge")
	}
	if st, paid := f.invoiceState(inv); st != "paid" || paid != "100.00" {
		t.Errorf("after the payer left, the invoice is %s with %s paid", st, paid)
	}
	if c, _ := f.pay(f.m, inv, "ctoken_second"+s.stamp, 10000); c != http.StatusConflict {
		t.Errorf("the second attempt: %d, want 409", c)
	}
	if n := s.made(inv); n != 1 {
		t.Errorf("the invoice was charged %d times", n)
	}
}

// Stripe makes a charge, but its answer never arrives and no webhook tells of it. The next attempt, by the client or by
// automatic billing, finds the payment instead of making another one.
func TestPaymentWithLostAnswer(t *testing.T) {
	f := newMoneyFixture(t, "Lost answer")
	s := newFakeStripe(f)
	lose := func(on bool) {
		s.mu.Lock()
		s.lose = on
		s.mu.Unlock()
	}
	lost := func() int64 {
		t.Helper()
		inv := f.invoice("sent", "100")
		lose(true)
		defer lose(false)
		if c, _ := f.pay(f.m, inv, fmt.Sprintf("ctoken_%s_%d_lost", s.stamp, inv), 10000); c == http.StatusOK || s.made(inv) != 1 {
			t.Fatalf("the answer was not lost: %d, %d charges", c, s.made(inv))
		}
		if st, _ := f.invoiceState(inv); st != "sent" {
			t.Fatalf("the invoice is %s before the next attempt", st)
		}
		return inv
	}
	check := func(who string, inv int64) {
		t.Helper()
		if n := s.made(inv); n != 1 {
			t.Errorf("%s: the invoice was charged %d times", who, n)
		}
		if st, paid := f.invoiceState(inv); st != "paid" || paid != "100.00" {
			t.Errorf("%s: the invoice is %s with %s paid", who, st, paid)
		}
	}
	inv := lost()
	if c, _ := f.pay(f.m, inv, fmt.Sprintf("ctoken_%s_%d_again", s.stamp, inv), 10000); c != http.StatusConflict {
		t.Errorf("paying again: %d, want 409", c)
	}
	check("the client", inv)

	inv = lost()
	_, err := f.m.a.DB.Exec(f.ctx, `update clients set autopay_method_id = 'pm_standin' where id = $1`, f.clientID)
	f.must(err)
	if _, err := f.m.chargeSaved(f.ctx, inv, "autopay", 0); err == nil {
		t.Error("automatic billing charged an invoice that was paid")
	}
	check("automatic billing", inv)

	// A payment from before the invoice was made belongs to another invoice with the same ID, from before a restore.
	inv = f.invoice("sent", "100")
	s.mu.Lock()
	s.intents = append(s.intents, map[string]any{"id": "pi_older_" + s.stamp, "object": "payment_intent", "status": "succeeded", "amount": 10000, "currency": "usd",
		"created": time.Now().Add(-24 * time.Hour).Unix(), "customer": "cus_" + s.stamp, "metadata": map[string]string{
			"kajigger_invoice_id": strconv.FormatInt(inv, 10), "kajigger_client_id": strconv.FormatInt(f.clientID, 10), "base_cents": "10000", "method": "card"}})
	s.mu.Unlock()
	if c, code := f.pay(f.m, inv, fmt.Sprintf("ctoken_%s_%d", s.stamp, inv), 10000); c != http.StatusOK {
		t.Errorf("an invoice with an older payment of the same ID: %d %s", c, code)
	}
	check("the newer invoice", inv)
}

// The limits are in place on each public payment route, and not on reading the invoice. Requests with links that belong to
// no invoice do not keep a client behind the same address from paying.
func TestPublicPaymentRoutesAreLimited(t *testing.T) {
	f := newMoneyFixture(t, "Limits")
	savedPay, savedLost := payRequests, lostLinks
	defer func() { payRequests, lostLinks = savedPay, savedLost }()
	r := chi.NewRouter()
	Mount(r, chi.NewRouter(), f.m.a)
	var real, draft string
	f.must(f.m.a.DB.QueryRow(f.ctx, `select public_key from invoices where id = $1`, f.invoice("sent", "10")).Scan(&real))
	f.must(f.m.a.DB.QueryRow(f.ctx, `select public_key from invoices where id = $1`, f.invoice("draft", "10")).Scan(&draft))
	call := func(method, link, path string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/public/invoices/"+link+path, strings.NewReader(`{"confirmation_token":"nonsense"}`)))
		return w.Code
	}
	for path, answer := range map[string]int{"/quote": http.StatusBadRequest, "/pay": http.StatusBadRequest, "/sync": http.StatusOK} {
		payRequests, lostLinks = newRequestCounter(), newRequestCounter()
		for i, link := range []string{strings.Repeat("x", 43), "short", draft, strings.Repeat("%20", 40)} {
			for range payPerAddress {
				if c := call("POST", link, path); c != http.StatusNotFound && c != http.StatusTooManyRequests {
					t.Fatalf("%s with link %d of no invoice: %d", path, i, c)
				}
			}
		}
		for i := range payPerInvoice {
			if c := call("POST", real, path); c != answer {
				t.Fatalf("%s, request %d: %d, want %d", path, i+1, c, answer)
			}
		}
		if c := call("POST", real, path); c != http.StatusTooManyRequests {
			t.Errorf("%s, request %d: %d, want 429", path, payPerInvoice+1, c)
		}
		if c := call("GET", real, ""); c != http.StatusOK {
			t.Errorf("reading the invoice after that: %d, want 200", c)
		}
	}
}
