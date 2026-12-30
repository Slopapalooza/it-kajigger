package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"kajigger/internal/httpx"
)

// lateBody is a request body that does not arrive before its deadline.
type lateBody struct{ reads *int }

func (b lateBody) Read([]byte) (int, error) { *b.reads++; return 0, os.ErrDeadlineExceeded }

// A sign-in counts against its address before the server waits for its body, so an address cannot keep any number of them
// open. One that arrives is counted as before, by email.
func TestSignInCountsBeforeTheBody(t *testing.T) {
	saved := limiter
	limiter = &loginLimiter{fails: map[string][]time.Time{}}
	t.Cleanup(func() { limiter = saved })
	m, reads := &module{}, 0
	post := func(ip string, body io.Reader) int {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", body)
		r.RemoteAddr = ip + ":40000"
		w := httptest.NewRecorder()
		httpx.H(m.login)(w, r)
		return w.Code
	}
	for i := range limitPerAddress {
		if code := post("192.0.2.1", lateBody{&reads}); code != http.StatusRequestTimeout {
			t.Fatalf("attempt %d: %d, want 408", i+1, code)
		}
	}
	reads = 0
	if code := post("192.0.2.1", lateBody{&reads}); code != http.StatusTooManyRequests || reads != 0 {
		t.Errorf("one more: %d after %d reads of the body, want 429 and none", code, reads)
	}
	if code := post("192.0.2.2", lateBody{&reads}); code != http.StatusRequestTimeout {
		t.Errorf("another address: %d, want 408", code)
	}
	// A body that arrives is no longer counted for being on its way (this one is refused before the database is asked).
	long := `{"email": "` + strings.Repeat("x", maxEmailLen) + `@example.test", "password": "x"}`
	for i := range 2 * limitPerAddress {
		if code := post("192.0.2.3", strings.NewReader(long)); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d with a body: %d, want 401", i+1, code)
		}
	}
	if n := len(limiter.fails["@192.0.2.3"]); n != 0 {
		t.Errorf("%d attempts still count as on their way", n)
	}
}
