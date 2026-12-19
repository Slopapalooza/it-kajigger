package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// No more than hashConcurrency password checks run at once, however many requests arrive together.
func TestPasswordChecksAreCapped(t *testing.T) {
	var running, peak atomic.Int32
	var wg sync.WaitGroup
	for range 3 * hashConcurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := acquireHashSlot(context.Background()); err != nil {
				t.Error(err)
				return
			}
			n := running.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			running.Add(-1)
			releaseHashSlot()
		}()
	}
	wg.Wait()
	if p := peak.Load(); p > hashConcurrency {
		t.Fatalf("%d checks ran at once, the cap is %d", p, hashConcurrency)
	}
}

// With every slot taken and the queue full, a check is refused at once with ErrBusy.
func TestPasswordCheckBusyWhenQueueFull(t *testing.T) {
	for range hashConcurrency {
		hashSlots <- struct{}{}
	}
	defer func() {
		for range hashConcurrency {
			<-hashSlots
		}
	}()
	hashWaiting.Add(hashMaxWaiting)
	defer hashWaiting.Add(-hashMaxWaiting)
	if _, err := CheckPassword(context.Background(), dummyHash, "x"); !errors.Is(err, error(ErrBusy)) {
		t.Fatalf("err = %v, want ErrBusy", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	hashWaiting.Add(-hashMaxWaiting)
	defer hashWaiting.Add(hashMaxWaiting)
	if _, err := CheckPassword(ctx, dummyHash, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request: err = %v", err)
	}
}

func TestCheckPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := CheckPassword(context.Background(), h, "correct horse battery"); err != nil || !ok {
		t.Fatalf("right password: %v %v", ok, err)
	}
	if ok, err := CheckPassword(context.Background(), h, "wrong"); err != nil || ok {
		t.Fatalf("wrong password: %v %v", ok, err)
	}
	if err := EqualizeTiming(context.Background(), "anything"); err != nil {
		t.Fatal(err)
	}
}
