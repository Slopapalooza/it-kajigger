package auth

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"

	"kajigger/internal/httpx"
)

// Every password hash or check allocates argon2Memory (64 MiB). Sign-in pages are public, so without a cap a burst
// of requests (no valid address needed) would allocate gigabytes at once. hashSlots caps how many run at the same
// time; a few more wait briefly for a slot, and the rest are told to try again.
const (
	hashConcurrency = 4
	hashMaxWaiting  = 64
	hashMaxWait     = 10 * time.Second
)

var (
	hashSlots   = make(chan struct{}, hashConcurrency)
	hashWaiting atomic.Int32
)

// ErrBusy is the answer when every password slot is taken and the queue is full or the wait ran out.
var ErrBusy = &httpx.Error{Status: http.StatusServiceUnavailable, Code: "busy",
	Message: "the server is busy with other sign-ins; try again in a moment"}

func acquireHashSlot(ctx context.Context) error {
	select {
	case hashSlots <- struct{}{}:
		return nil
	default:
	}
	if hashWaiting.Add(1) > hashMaxWaiting {
		hashWaiting.Add(-1)
		return ErrBusy
	}
	defer hashWaiting.Add(-1)
	t := time.NewTimer(hashMaxWait)
	defer t.Stop()
	select {
	case hashSlots <- struct{}{}:
		return nil
	case <-t.C:
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseHashSlot() { <-hashSlots }

// CheckPassword checks a password against a stored argon2id hash, waiting for one of the few password slots. It
// returns ErrBusy (503) when the server is already checking as many passwords as it allows.
func CheckPassword(ctx context.Context, hash, password string) (bool, error) {
	if err := acquireHashSlot(ctx); err != nil {
		return false, err
	}
	defer releaseHashSlot()
	return verifyPassword(hash, password), nil
}

// dummyHash has the cost of a real password hash; checking against it never succeeds.
const dummyHash = "$argon2id$v=19$m=65536,t=2,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// EqualizeTiming spends as long as a real password check (and takes a slot like one), so an unknown address
// answers as slowly as a known one.
func EqualizeTiming(ctx context.Context, password string) error {
	_, err := CheckPassword(ctx, dummyHash, password)
	return err
}
