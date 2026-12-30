package httpx_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

const (
	testMax    = 4 << 10
	testWithin = 500 * time.Millisecond
	// patience is how long a test waits for an answer that should come at once or with the deadline.
	patience = 10 * time.Second
)

// testRoutes are handlers of every kind the server has.
func testRoutes() http.Handler {
	mux := http.NewServeMux()
	answer := func(w http.ResponseWriter, r *http.Request) error {
		var in struct{ Text string }
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
		httpx.OK(w, map[string]any{"length": len(in.Text)})
		return nil
	}
	mux.HandleFunc("POST /open", httpx.H(answer))
	mux.HandleFunc("POST /unread", httpx.H(func(http.ResponseWriter, *http.Request) error { return httpx.Unauthorized() }))
	// Works for longer than a body may take, after it read the body.
	mux.HandleFunc("POST /slow", httpx.H(func(w http.ResponseWriter, r *http.Request) error {
		var in map[string]any
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
		select {
		case <-time.After(3 * testWithin):
		case <-r.Context().Done():
			return errors.New("the request was canceled while the handler worked")
		}
		httpx.OK(w, in)
		return nil
	}))
	// Reads the body only after longer than a body may take.
	mux.HandleFunc("POST /late", httpx.H(func(w http.ResponseWriter, r *http.Request) error {
		time.Sleep(2 * testWithin)
		return answer(w, r)
	}))
	signedIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				r = r.WithContext(auth.WithUser(r.Context(), &auth.User{ID: 1, Role: "technician", ViaAPIKey: true}))
			}
			next.ServeHTTP(w, r)
		})
	}
	count := httpx.H(func(w http.ResponseWriter, r *http.Request) error {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return httpx.BodyError(err, "could not read the upload")
		}
		httpx.OK(w, map[string]any{"length": n})
		return nil
	})
	mux.Handle("POST /upload", signedIn(auth.Require(count)))
	mux.Handle("POST /own-account", signedIn(auth.RequireSession(count)))
	// Learns from the first bytes of the body that the caller may send more, as the QuickBooks Web Connector does.
	mux.HandleFunc("POST /ticket", httpx.H(func(w http.ResponseWriter, r *http.Request) error {
		httpx.BodyLimit(r, 8, testWithin)
		first := make([]byte, 6)
		if _, err := io.ReadFull(r.Body, first); err != nil {
			return httpx.BodyError(err, "no ticket")
		}
		if string(first) == "ticket" {
			httpx.BodyLimit(r, 3*testMax, 0)
		}
		return count2(w, r)
	}))
	mux.HandleFunc("GET /ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			kind, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if err := c.Write(r.Context(), kind, data); err != nil {
				return
			}
		}
	})
	return httpx.GuardBodiesFor(mux, testMax, testWithin)
}

func count2(w http.ResponseWriter, r *http.Request) error {
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil {
		return httpx.BodyError(err, "could not read the rest")
	}
	httpx.OK(w, map[string]any{"length": n})
	return nil
}

// front is one way to reach the server.
type front struct {
	name   string
	url    string
	client *http.Client
	http2  bool
}

// fronts serves the routes over plain http, the built-in https (HTTP/1 and HTTP/2), and behind a reverse proxy that
// passes bodies on as they arrive.
func fronts(t *testing.T) []front {
	t.Helper()
	plain := start(t, "http", testRoutes(), (*httptest.Server).Start)
	tls1 := start(t, "https", testRoutes(), (*httptest.Server).StartTLS)
	tls2 := start(t, "https with HTTP/2", testRoutes(), func(s *httptest.Server) {
		s.EnableHTTP2 = true
		s.StartTLS()
	})
	to, _ := url.Parse(plain.URL)
	rp := httputil.NewSingleHostReverseProxy(to)
	proxy := start(t, "reverse proxy", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Like other proxies, pass an early answer on without waiting for the rest of the body. Go's proxy may then still
		// be reading that body, so the caller's connection does not take another request; the one to the server does.
		_ = http.NewResponseController(w).EnableFullDuplex()
		if r.Method == http.MethodPost {
			w.Header().Set("Connection", "close")
		}
		rp.ServeHTTP(w, r)
	}), (*httptest.Server).Start)
	return []front{{"http", plain.URL, plain.Client(), false}, {"https", tls1.URL, tls1.Client(), false},
		{"https with HTTP/2", tls2.URL, tls2.Client(), true}, {"reverse proxy", proxy.URL, proxy.Client(), false}}
}

// start runs a server until the test ends, and fails the test when it logs a panic.
func start(t *testing.T, name string, h http.Handler, run func(*httptest.Server)) *httptest.Server {
	t.Helper()
	var log lockedBuffer
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = stdlog.New(&log, "", 0)
	run(s)
	t.Cleanup(func() {
		s.Close()
		if out := log.String(); strings.Contains(out, "panic") {
			t.Errorf("%s: %s", name, out)
		}
	})
	return s
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func onEveryFront(t *testing.T, f func(t *testing.T, on front)) {
	for _, on := range fronts(t) {
		t.Run(on.name, func(t *testing.T) { f(t, on) })
	}
}

type answer struct {
	status int
	code   string
	length int
	body   string
	took   time.Duration
}

// post sends a body whose length is not announced (chunked, or HTTP/2 frames) unless length is set.
func (on front) post(t *testing.T, path string, body io.Reader, length int64, key string) answer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	if _, ok := body.(io.Closer); !ok {
		body = io.NopCloser(body)
	}
	r, err := http.NewRequestWithContext(ctx, "POST", on.url+path, body)
	if err != nil {
		t.Fatal(err)
	}
	r.ContentLength = length
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		r.Header.Set("Authorization", key)
	}
	start := time.Now()
	res, err := on.client.Do(r)
	if err != nil {
		t.Fatalf("POST %s: %v (after %s)", path, err, time.Since(start))
	}
	defer res.Body.Close()
	if on.http2 != (res.ProtoMajor == 2) {
		t.Fatalf("answered with %s", res.Proto)
	}
	data, _ := io.ReadAll(res.Body)
	var out struct {
		Code   string `json:"code"`
		Length int    `json:"length"`
	}
	_ = json.Unmarshal(data, &out)
	return answer{res.StatusCode, out.Code, out.Length, string(data), time.Since(start)}
}

// stalled is a body that sends its first bytes and then nothing more, until the test ends.
func stalled(t *testing.T, first string) io.Reader {
	pr, pw := io.Pipe()
	go func() { _, _ = pw.Write([]byte(first)) }()
	t.Cleanup(func() { _ = pw.Close() })
	return pr
}

func jsonOf(n int) string { return `{"text": "` + strings.Repeat("x", n) + `"}` }

func TestUnfinishedBodyIsAnswered(t *testing.T) {
	onEveryFront(t, func(t *testing.T, on front) {
		if got := on.post(t, "/open", stalled(t, `{"text": "`), -1, ""); got.status != 408 || got.code != "request_timeout" {
			t.Errorf("a body that stops: %+v, want 408", got)
		}
		if got := on.post(t, "/unread", stalled(t, `{"text": "`), -1, ""); got.status != 401 {
			t.Errorf("a body that stops, for a handler that does not read it: %+v, want 401", got)
		}
		// The connection is fine for whoever comes next, also when a proxy keeps it open.
		for range 3 {
			if got := on.post(t, "/open", strings.NewReader(jsonOf(100)), -1, ""); got.status != 200 || got.length != 100 {
				t.Errorf("an ordinary request afterward: %+v", got)
			}
		}
	})
}

// A body that trickles in never lasts longer than one that stops.
func TestTricklingBodyIsEnded(t *testing.T) {
	onEveryFront(t, func(t *testing.T, on front) {
		pr, pw := io.Pipe()
		go func() {
			for _, err := pw.Write([]byte(`{"text": "`)); err == nil; _, err = pw.Write([]byte("x")) {
				time.Sleep(testWithin / 10)
			}
		}()
		defer pr.Close()
		if got := on.post(t, "/open", pr, -1, ""); got.status != 408 || got.took > 6*testWithin {
			t.Errorf("%+v, want 408 soon after %s", got, testWithin)
		}
	})
}

func TestOversizedBodyIsRefused(t *testing.T) {
	onEveryFront(t, func(t *testing.T, on front) {
		if got := on.post(t, "/open", strings.NewReader(jsonOf(testMax-50)), -1, ""); got.status != 200 {
			t.Errorf("a body just under the limit: %+v", got)
		}
		if got := on.post(t, "/open", strings.NewReader(jsonOf(testMax)), -1, ""); got.status != 413 || got.code != "too_large" {
			t.Errorf("a body over the limit: %+v, want 413", got)
		}
		// Announced as too large, or already too large: the answer does not wait for the rest.
		for what, length := range map[string]int64{"announced": 2 * testMax, "sent": -1} {
			got := on.post(t, "/open", stalled(t, jsonOf(testMax)), length, "")
			if got.status != 413 || got.took > testWithin/2 {
				t.Errorf("a body %s as too large that then stops: %+v, want 413 at once", what, got)
			}
		}
	})
}

// The deadline is over with the body: a handler may work for longer, and the server must not take the deadline for a
// caller that hung up.
func TestDeadlineEndsWithTheBody(t *testing.T) {
	onEveryFront(t, func(t *testing.T, on front) {
		for what, length := range map[string]int64{"announced": int64(len(jsonOf(5))), "not announced": -1} {
			if got := on.post(t, "/slow", strings.NewReader(jsonOf(5)), length, ""); got.status != 200 || got.took < 2*testWithin {
				t.Errorf("a slow handler, length %s: %+v", what, got)
			}
		}
		if got := on.post(t, "/late", strings.NewReader(jsonOf(5)), -1, ""); got.status != 200 {
			t.Errorf("a handler that asks for the body late: %+v", got)
		}
	})
}

// slowUpload sends n bytes over several times the deadline.
func slowUpload(n int) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		piece := bytes.Repeat([]byte("x"), n/8)
		for range 8 {
			if _, err := pw.Write(piece); err != nil {
				return
			}
			time.Sleep(testWithin / 3)
		}
		_ = pw.Close()
	}()
	return pr
}

func TestSignedInUploadHasNoDeadline(t *testing.T) {
	onEveryFront(t, func(t *testing.T, on front) {
		for _, path := range []string{"/upload", "/own-account"} {
			if got := on.post(t, path, slowUpload(16*testMax), 16*testMax, "key"); got.status != 200 || got.length != 16*testMax || got.took < 2*testWithin {
				t.Errorf("%s: a slow, large upload by a technician: %+v", path, got)
			}
			if got := on.post(t, path, slowUpload(16*testMax), -1, ""); got.status != 401 {
				t.Errorf("%s: the same without a sign-in: %+v, want 401", path, got)
			}
		}
	})
}

func TestBodyLimitWhileReading(t *testing.T) {
	onEveryFront(t, func(t *testing.T, on front) {
		if got := on.post(t, "/ticket", io.MultiReader(strings.NewReader("ticket"), slowUpload(2*testMax)), -1, ""); got.status != 200 || got.length != 2*testMax {
			t.Errorf("a caller with a ticket: %+v", got)
		}
		if got := on.post(t, "/ticket", strings.NewReader("ticket"+strings.Repeat("x", 4*testMax)), -1, ""); got.status != 413 {
			t.Errorf("more than a ticket allows: %+v, want 413", got)
		}
		if got := on.post(t, "/ticket", strings.NewReader("nothing here"), -1, ""); got.status != 413 {
			t.Errorf("a caller without one: %+v, want 413", got)
		}
	})
}

// An agent's WebSocket stays open while nothing is sent, on a connection that carried a request with a body before.
func TestWebSocketOutlivesTheDeadline(t *testing.T) {
	for _, on := range fronts(t) {
		if on.http2 {
			continue // WebSockets are HTTP/1 connections
		}
		t.Run(on.name, func(t *testing.T) {
			if got := on.post(t, "/open", strings.NewReader(jsonOf(5)), -1, ""); got.status != 200 {
				t.Fatalf("%+v", got)
			}
			ctx, cancel := context.WithTimeout(context.Background(), patience)
			defer cancel()
			c, _, err := websocket.Dial(ctx, on.url+"/ws", &websocket.DialOptions{HTTPClient: on.client})
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseNow()
			for range 2 {
				time.Sleep(2 * testWithin)
				if err := c.Write(ctx, websocket.MessageText, []byte("still here")); err != nil {
					t.Fatal(err)
				}
				if _, data, err := c.Read(ctx); err != nil || string(data) != "still here" {
					t.Fatalf("%q, %v", data, err)
				}
			}
		})
	}
}

// Two requests on one HTTP/2 connection have a deadline each: the one that stalls does not end the other.
func TestHTTP2StreamsHaveTheirOwnDeadlines(t *testing.T) {
	var on front
	for _, f := range fronts(t) {
		if f.http2 {
			on = f
		}
	}
	done := make(chan answer, 1)
	go func() { done <- on.post(t, "/upload", slowUpload(16*testMax), -1, "key") }()
	for range 2 {
		if got := on.post(t, "/open", stalled(t, "{"), -1, ""); got.status != 408 {
			t.Errorf("the stalled one: %+v", got)
		}
	}
	if got := <-done; got.status != 200 || got.length != 16*testMax {
		t.Errorf("the upload beside it: %+v", got)
	}
}

// On HTTP/1 a connection that was ended is closed, and one whose requests were complete can be used again after any
// time: the deadline of one request is not left behind for the next.
func TestKeptAliveConnection(t *testing.T) {
	s := start(t, "http", testRoutes(), (*httptest.Server).Start)
	c, err := net.Dial("tcp", s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(patience))
	in := bufio.NewReader(c)
	call := func(path, body string, length int) (int, bool) {
		t.Helper()
		if _, err := fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", path, length, body); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(in, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode, res.Close
	}
	body := jsonOf(5)
	for _, path := range []string{"/open", "/unread", "/open"} {
		if status, closes := call(path, body, len(body)); (status != 200 && status != 401) || closes {
			t.Fatalf("%s: %d, closes the connection: %v", path, status, closes)
		}
		time.Sleep(2 * testWithin)
	}
	if status, closes := call("/open", body, len(body)+1); status != 408 || !closes {
		t.Errorf("a body one byte short: %d, closes the connection: %v", status, closes)
	}
	if _, err := in.ReadByte(); err != io.EOF {
		t.Errorf("the connection is still open: %v", err)
	}
}

// Handlers are also called without the guard (tests, a handler's own recorder): then the limits are left alone.
func TestLimitsWithoutTheGuard(t *testing.T) {
	r := httptest.NewRequest("POST", "/", strings.NewReader(jsonOf(5)))
	httpx.TrustBody(r)
	httpx.BodyLimit(r, 1, time.Second)
	var in map[string]any
	if err := httpx.Decode(r, &in); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	testRoutes().ServeHTTP(w, httptest.NewRequest("POST", "/open", strings.NewReader(jsonOf(2*testMax))))
	if w.Code != 413 {
		t.Errorf("with a recorder: %d, want 413", w.Code)
	}
}
