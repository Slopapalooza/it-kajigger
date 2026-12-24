package billing

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"kajigger/internal/httpx"
)

// Payments of one invoice take turns (withPaymentLock). While a payment runs, it keeps one database connection for the
// lock and borrows a second one for its work, so two rules keep payments from using up the connection pool, which
// every page and agent shares:
//
//   - Nothing waits for its turn while it holds a connection: requests for one invoice queue in memory, and a lock
//     another server holds is asked for again after a pause.
//   - Only a few payments, and a few Stripe events (processEvent has the same shape), run at the same time.

const (
	// Together these can hold 2 x (5 + 3) = 16 of the pool's 25 connections (internal/db).
	paymentSlots = 5
	eventSlots   = 3

	payLockRetry = 100 * time.Millisecond
	// workerPayWait is how long the billing worker waits for its turn. Nobody is watching it, and it charges once.
	workerPayWait = 2 * time.Minute
	// payWorkTime is how long the work under the lock may take. Stripe answers within seconds.
	payWorkTime = time.Minute
	// eventWait is how long a Stripe event waits for a slot; after that Stripe delivers it again later.
	eventWait = 8 * time.Second
)

// payLockWait is how long a request waits for its turn before it is told to try again. A variable for tests.
var payLockWait = 10 * time.Second

// errWaitedTooLong: the turn did not come in time.
var errWaitedTooLong = errors.New("waited too long")

// payGate is one server's queue for payments and Stripe events.
type payGate struct {
	mu       sync.Mutex
	invoices map[int64]*payTurn
	payments chan struct{}
	events   chan struct{}
}

// payTurn is the turn to pay one invoice; it is dropped when nobody holds or awaits it.
type payTurn struct {
	held  chan struct{}
	users int
}

func newPayGate() *payGate {
	return &payGate{invoices: map[int64]*payTurn{}, payments: make(chan struct{}, paymentSlots), events: make(chan struct{}, eventSlots)}
}

// serverGate is shared by the HTTP handlers and the billing worker, which have a module each.
var serverGate = newPayGate()

func (m *module) payGate() *payGate {
	if m.gate != nil {
		return m.gate
	}
	return serverGate
}

// take waits for a place in ch until ctx ends and returns the function that gives it back.
func take(ctx context.Context, ch chan struct{}) (func(), error) {
	if ctx.Err() != nil {
		return nil, errWaitedTooLong // a place that is free at the last moment is of no use
	}
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, errWaitedTooLong
	}
}

// turn waits for the invoice's turn on this server and returns the function that passes it on.
func (g *payGate) turn(ctx context.Context, invoiceID int64) (func(), error) {
	g.mu.Lock()
	t := g.invoices[invoiceID]
	if t == nil {
		t = &payTurn{held: make(chan struct{}, 1)}
		g.invoices[invoiceID] = t
	}
	t.users++
	g.mu.Unlock()
	leave := func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if t.users--; t.users == 0 {
			delete(g.invoices, invoiceID)
		}
	}
	release, err := take(ctx, t.held)
	if err != nil {
		leave()
		return nil, err
	}
	return func() { release(); leave() }, nil
}

// withPaymentLock runs fn while holding a lock on the invoice's payments. Two attempts at once (two browser tabs, a
// payer and autopay) would otherwise both pass the "nothing in flight" check and charge twice; the second waits for the
// first and then finds its payment. When the turn does not come within payLockWait, fn does not run and the caller is
// told to try again (409 payment_pending). fn must not take a payment lock itself.
//
// fn gets a context that goes on when the caller leaves (a closed or reloaded page): Stripe may have the charge already,
// and it must be recorded before the next attempt gets its turn.
func (m *module) withPaymentLock(ctx context.Context, invoiceID int64, fn func(ctx context.Context) error) error {
	return m.withPaymentLockWait(ctx, payLockWait, invoiceID, fn)
}

func (m *module) withPaymentLockWait(ctx context.Context, max time.Duration, invoiceID int64, fn func(ctx context.Context) error) error {
	wait, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	g := m.payGate()
	pass, err := g.turn(wait, invoiceID)
	if err != nil {
		return stillPaying(ctx)
	}
	defer pass()
	if wait.Err() != nil {
		return stillPaying(ctx)
	}
	free, err := take(wait, g.payments)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &httpx.Error{Status: http.StatusServiceUnavailable, Code: "payments_busy", Message: "other payments are being processed; try again in a minute"}
	}
	defer free()
	for {
		got, err := m.tryPaymentLock(ctx, wait, invoiceID, fn)
		if got || (err != nil && wait.Err() == nil) {
			return err
		}
		select {
		case <-wait.Done():
			return stillPaying(ctx)
		case <-time.After(payLockRetry):
		}
	}
}

// tryPaymentLock runs fn if no other server holds the invoice's lock (a transaction-level advisory lock). It reports
// whether fn ran, and never waits for the lock: the connection goes back to the pool when the lock is taken.
func (m *module) tryPaymentLock(ctx, wait context.Context, invoiceID int64, fn func(ctx context.Context) error) (bool, error) {
	tx, err := m.a.DB.Begin(wait)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // releases the lock
	var got bool
	if err := tx.QueryRow(wait, `select pg_try_advisory_xact_lock(727275, ($1 % 2147483647)::int)`, invoiceID).Scan(&got); err != nil || !got {
		return false, err
	}
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), payWorkTime)
	defer cancel()
	return true, fn(work)
}

// stillPaying is the answer when the invoice's turn did not come, or ctx's own error when the caller left.
func stillPaying(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return &httpx.Error{Status: http.StatusConflict, Code: "payment_pending",
		Message: "another payment or refund for this invoice is being processed; try again in a minute"}
}
