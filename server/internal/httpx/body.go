package httpx

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"
)

// What a request may send before its caller has shown a credential. An enrollment, the largest of these an agent sends,
// is a few KiB: the computer's description and at most three device keys.
const (
	openBodyMax  = 64 << 10
	openBodyTime = 10 * time.Second
)

// NoBodyLimit is a size limit for BodyLimit that nothing reaches.
const NoBodyLimit int64 = math.MaxInt64

// GuardBodies gives the body of every request a small size limit (64 KiB) and a deadline (10 seconds for all of it), so
// a caller without a credential can neither make the server keep much nor keep it waiting. A new route has both without
// asking for them. TrustBody lifts them once the caller is known (auth.Require does it for signed-in technicians), and
// BodyLimit sets others.
//
// It wraps the whole server, outside every other middleware: the deadline belongs to the connection (HTTP/1) or the
// stream (HTTP/2) and covers a body no handler reads, too, since net/http reads on to the next request. It ends with
// the body, so what follows one is not affected: slow handlers, WebSockets, and further requests on the connection.
func GuardBodies(next http.Handler) http.Handler { return guardBodies(next, openBodyMax, openBodyTime) }

func guardBodies(next http.Handler, max int64, within time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		g := &bodyGuard{w: w, body: r.Body, length: r.ContentLength, max: max, within: within}
		g.arm()
		// Only the copy gets the guard: net/http looks at the type of the body in its own request.
		r = r.WithContext(context.WithValue(r.Context(), bodyGuardKey{}, g))
		r.Body = g
		next.ServeHTTP(w, r)
	})
}

// BodyLimit replaces the limits GuardBodies set: max bytes, all of them within the given time from now (0: no
// deadline). It can be called while the body is being read; what was read counts. Without GuardBodies it does nothing.
func BodyLimit(r *http.Request, max int64, within time.Duration) {
	g, _ := r.Context().Value(bodyGuardKey{}).(*bodyGuard)
	if g == nil || g.err != nil {
		return
	}
	g.max, g.within = max, within
	g.arm()
}

// TrustBody lifts the limits GuardBodies set, for a caller whose credential was checked. Uploads over slow lines take
// their time; the handler has a size limit of its own.
func TrustBody(r *http.Request) { BodyLimit(r, NoBodyLimit, 0) }

// BodyError is the answer to a request whose body could not be read: 413 when it is over the limit, 408 when it did not
// arrive in time, else 400 with msg.
func BodyError(err error, msg string) *Error {
	var over *http.MaxBytesError
	switch {
	case errors.As(err, &over):
		return &Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "the request is too large"}
	case BodyTimedOut(err):
		return &Error{Status: http.StatusRequestTimeout, Code: "request_timeout", Message: "the request took too long to arrive"}
	}
	return BadRequest(msg)
}

// BodyTimedOut reports whether reading a body failed because it did not arrive in time.
func BodyTimedOut(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }

type bodyGuardKey struct{}

// bodyGuard is a request body with a size limit and a deadline. Like any body it is read by one goroutine at a time.
type bodyGuard struct {
	w      http.ResponseWriter // the server's own, which sets deadlines and closes the connection after the answer
	body   io.ReadCloser
	length int64 // the Content-Length, or -1
	max    int64
	within time.Duration
	n      int64 // bytes read
	begun  bool
	err    error // how the body ended
}

// arm starts the deadline over, or clears it when there is none. A writer without deadlines (in tests) has none.
func (g *bodyGuard) arm() {
	var at time.Time
	if g.within > 0 {
		at = time.Now().Add(g.within)
	}
	_ = http.NewResponseController(g.w).SetReadDeadline(at)
}

func (g *bodyGuard) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !g.begun {
		g.begun = true
		if g.length > g.max {
			return 0, g.tooLarge()
		}
		g.arm() // what the server did before it asked for the body is not the caller's time
	}
	room := g.max - g.n
	if int64(len(p))-1 > room {
		p = p[:room+1] // one more than fits tells whether there is more
	}
	n, err := g.body.Read(p)
	if int64(n) > room {
		g.n = g.max
		return int(room), g.tooLarge()
	}
	g.n += int64(n)
	if err != nil {
		g.err = err
	}
	if err == io.EOF {
		// The connection's deadline must not outlast the body: net/http goes on reading to notice a caller that hangs
		// up, and would take the deadline for that and cancel the request.
		_ = http.NewResponseController(g.w).SetReadDeadline(time.Time{})
	}
	return n, err
}

// tooLarge ends the body. A MaxBytesReader that overflows tells the server to answer at once and to close the
// connection, where it would otherwise wait for the rest of the body first; only net/http can tell it that.
func (g *bodyGuard) tooLarge() error {
	_, _ = http.MaxBytesReader(g.w, io.NopCloser(strings.NewReader("x")), 0).Read(make([]byte, 1))
	g.err = &http.MaxBytesError{Limit: g.max}
	return g.err
}

func (g *bodyGuard) Close() error { return g.body.Close() }
