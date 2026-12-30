package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"

	"kajigger/internal/access"
	"kajigger/internal/accounting"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/billing"
	"kajigger/internal/branding"
	"kajigger/internal/config"
	"kajigger/internal/core"
	"kajigger/internal/fields"
	"kajigger/internal/jit"
	"kajigger/internal/netbox"
	"kajigger/internal/psa"
	"kajigger/internal/reports"
	"kajigger/internal/rmm"
	"kajigger/internal/serverhealth"
	"kajigger/internal/tlscert"
	"kajigger/internal/update"
)

// routesWithoutDatabase mounts what main mounts, over a database that refuses every connection: enough for requests that
// carry no credential. Some modules keep the first app they are mounted with, so this comes before every test of the
// package.
var routesWithoutDatabase = func() chi.Router {
	pc, err := pgxpool.ParseConfig("postgres://nobody@127.0.0.1:1/none")
	if err != nil {
		panic(err)
	}
	pc.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no database in this test")
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		panic(err)
	}
	a := &app.App{Cfg: &config.Config{PublicURL: "http://localhost"}, DB: pool, Auth: &auth.Service{DB: pool},
		Maint: app.NewMaintenance(pool)}
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(a.Auth.Middleware)
		priv := api.With(auth.Require, access.Middleware(pool))
		core.Mount(api, priv, a)
		psa.Mount(api, priv, a)
		billing.Mount(api, priv, a)
		netbox.Mount(api, priv, a)
		rmm.Mount(api, priv, a)
		jit.Mount(api, priv, a)
		fields.Mount(priv, a)
		reports.Mount(priv, a)
		accounting.Mount(api, priv, a)
		branding.Mount(api, priv, a)
		update.Mount(api, priv, a)
		serverhealth.Mount(priv, a)
		tlscert.Mount(priv, tlscert.New(a))
	})
	r.Route("/agent/v1", func(ag chi.Router) { rmm.MountAgent(ag, a) })
	r.Route("/remote/v1", func(rm chi.Router) { rmm.MountRemote(rm, a) })
	r.Route("/guest/v1", func(g chi.Router) { rmm.MountGuest(g, a) })
	r.Route("/support/v1", func(s chi.Router) { rmm.MountSupport(s, a) })
	return r
}()

// everyRoute lists the server's routes as "METHOD /path", with values for the parameters, and one path nothing serves.
func everyRoute(t *testing.T, r chi.Router) []string {
	t.Helper()
	param := regexp.MustCompile(`\{[^}]+\}`)
	out := []string{"POST /agent/v1/no-such-route"}
	err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		out = append(out, method+" "+strings.ReplaceAll(param.ReplaceAllString(route, "1"), "/*", "/x"))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 500 {
		t.Fatalf("only %d routes: is every module mounted?", len(out))
	}
	return out
}

// serve runs routes on the server main uses, on a loopback port.
func serve(t *testing.T, routes http.Handler) string {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = newServer("", routes)
	ts.Start()
	t.Cleanup(func() {
		ts.CloseClientConnections()
		ts.Close()
	})
	return ts.Listener.Addr().String()
}

// send writes the head of a request without a credential, and body.
func send(addr, route, framing, body string) (net.Conn, error) {
	method, path, _ := strings.Cut(route, " ")
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	_, err = fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: localhost\r\nX-Requested-With: kajigger\r\nContent-Type: application/json\r\n%s\r\n\r\n%s",
		method, path, framing, body)
	return c, err
}

// A request without a credential whose body never arrives ends, whatever it calls: such a request must not keep a
// connection, and what was read of its body, for as long as the caller likes.
func TestUnfinishedBodyIsEnded(t *testing.T) {
	r := routesWithoutDatabase
	addr := serve(t, r)
	const limit = 20 * time.Second // the deadline for a body is 10 seconds
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		open []string
	)
	for _, route := range everyRoute(t, r) {
		// One after the other: Windows refuses connections when hundreds arrive at once.
		c, err := send(addr, route, "Content-Length: 60000", `{"hostname": "`)
		if err != nil {
			t.Errorf("%s: %v", route, err)
			continue
		}
		wg.Go(func() {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(limit))
			if _, err := io.Copy(io.Discard, c); errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
				mu.Lock()
				open = append(open, route)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(open) > 0 {
		slices.Sort(open)
		t.Fatalf("%d calls still wait for a body after %s, for example:\n  %s", len(open), limit, strings.Join(open[:min(len(open), 25)], "\n  "))
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// largeOpenBodies are the calls without a sign-in that may read more than 64 KiB, and how much.
var largeOpenBodies = map[string]int64{
	"POST /api/v1/stripe/webhook": 1 << 20, // the signature is over the whole event
}

type countedBody struct {
	io.ReadCloser
	n *int64
}

func (c countedBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	*c.n += int64(n)
	return n, err
}

// A request without a credential gets at most 64 KiB of its body into the server's memory (and one byte, which shows that
// there is more).
func TestOversizedBodyIsRefusedEarly(t *testing.T) {
	r := routesWithoutDatabase
	var mu sync.Mutex
	read := map[string]int64{}
	addr := serve(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var n int64
		req.Body = countedBody{req.Body, &n}
		r.ServeHTTP(w, req)
		mu.Lock()
		read[req.Method+" "+req.URL.Path] = n
		mu.Unlock()
	}))
	const size = 2 << 20
	body := `{"hostname": "` + strings.Repeat("x", size) + `"}`
	routes := everyRoute(t, r)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 32)
	for _, route := range routes {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			c, err := send(addr, route, "Transfer-Encoding: chunked", "")
			if err != nil {
				t.Errorf("%s: %v", route, err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			go func() { _, _ = fmt.Fprintf(c, "%x\r\n%s\r\n0\r\n\r\n", len(body), body) }()
			if res, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil && res.StatusCode < 300 && res.StatusCode != http.StatusSwitchingProtocols &&
				!strings.HasPrefix(route, "GET ") && !strings.HasSuffix(route, "/sysinfo") && !strings.HasSuffix(route, "/logout") {
				t.Errorf("%s took a body of %d bytes: %s", route, len(body), res.Status)
			}
		})
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(read) < 400 {
		t.Fatalf("only %d calls reached the routes", len(read))
	}
	for route, n := range read {
		if limit := max(largeOpenBodies[route], 64<<10) + 1; n > limit {
			t.Errorf("%s read %d bytes of the body; the limit is %d", route, n, limit)
		}
	}
}
