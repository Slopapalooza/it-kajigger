package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// Shutdown waits for every listener: an idle plain http one must not cut off a request still running on the other.
func TestDrainWaitsForEveryListener(t *testing.T) {
	started, finished := make(chan struct{}), make(chan struct{})
	busy := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		close(finished)
	})}
	idle := &http.Server{Handler: http.NotFoundHandler()}
	for _, s := range []*http.Server{busy, idle} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if s == busy {
			go func() { _, _ = http.Get("http://" + ln.Addr().String() + "/") }()
		}
		go func() { _ = s.Serve(ln) }()
	}
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	drained := drainOnCancel(ctx, 5*time.Second, idle, busy)
	cancel()
	<-drained
	select {
	case <-finished:
	default:
		t.Fatal("shutdown finished while a request was still running")
	}
}
