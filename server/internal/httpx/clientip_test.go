package httpx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestClientIP(t *testing.T) {
	cases := []struct {
		name, remote, xff, realIP, want string
	}{
		{"direct, no headers", "203.0.113.5:4000", "", "", "203.0.113.5"},
		{"direct client cannot pick its address", "203.0.113.5:4000", "1.2.3.4", "5.6.7.8", "203.0.113.5"},
		{"proxy on the host", "127.0.0.1:5000", "198.51.100.7", "", "198.51.100.7"},
		{"client-sent entries left of the proxy's are ignored", "172.18.0.1:5000", "1.2.3.4, 198.51.100.7", "", "198.51.100.7"},
		{"chain of trusted proxies", "10.0.0.2:5000", "198.51.100.7, 10.0.0.9", "", "198.51.100.7"},
		{"only private hops", "10.0.0.2:5000", "192.168.1.20", "", "192.168.1.20"},
		{"malformed right-most entry", "127.0.0.1:5000", "1.2.3.4, junk", "", "127.0.0.1"},
		{"X-Real-IP from a proxy", "127.0.0.1:5000", "", "198.51.100.8", "198.51.100.8"},
		{"IPv6 client behind a proxy", "[::1]:5000", "2001:db8::1", "", "2001:db8::1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = c.remote
			if c.xff != "" {
				r.Header.Set("X-Forwarded-For", c.xff)
			}
			if c.realIP != "" {
				r.Header.Set("X-Real-IP", c.realIP)
			}
			if got := ClientIP(r); got != c.want {
				t.Fatalf("ClientIP = %q, want %q", got, c.want)
			}
		})
	}
}

func TestClientIPNoTrustedProxies(t *testing.T) {
	defer SetTrustedProxies(DefaultTrustedProxies())
	SetTrustedProxies([]*net.IPNet{})
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := ClientIP(r); got != "127.0.0.1" {
		t.Fatalf("ClientIP = %q, want the peer address", got)
	}
}

func TestRequestIsHTTPS(t *testing.T) {
	cases := []struct {
		name, remote string
		proto        []string
		want         bool
	}{
		{"plain http, direct", "203.0.113.5:4000", nil, false},
		{"a direct client cannot claim https", "203.0.113.5:4000", []string{"https"}, false},
		{"proxy on the host says https", "127.0.0.1:5000", []string{"https"}, true},
		{"proxy says http", "127.0.0.1:5000", []string{"http"}, false},
		{"client-sent value left of the proxy's is ignored", "172.18.0.1:5000", []string{"https, http"}, false},
		{"proxy appended https", "172.18.0.1:5000", []string{"http, https"}, true},
		{"last of several headers counts", "127.0.0.1:5000", []string{"https", "http"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = c.remote
			for _, p := range c.proto {
				r.Header.Add("X-Forwarded-Proto", p)
			}
			if got := RequestIsHTTPS(r); got != c.want {
				t.Fatalf("RequestIsHTTPS = %v, want %v", got, c.want)
			}
		})
	}
}

func TestRoutePatternHidesPathValues(t *testing.T) {
	r := chi.NewRouter()
	var got string
	r.Get("/pay/{key}", func(w http.ResponseWriter, req *http.Request) { got = routePattern(req) })
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/pay/secret-token-123", nil))
	if got != "/pay/{key}" {
		t.Fatalf("routePattern = %q", got)
	}
	if p := routePattern(httptest.NewRequest("GET", "/x", nil)); p != "unrouted" {
		t.Fatalf("outside a router: %q", p)
	}
}

// Behind a proxy that sets only X-Real-IP and passes the client's own X-Forwarded-For along, x-real-ip makes the
// client unable to choose its address.
func TestClientIPRealIPOnly(t *testing.T) {
	defer SetClientIPHeader("")
	SetClientIPHeader("X-Real-IP")
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("X-Real-IP", "198.51.100.9")
	if got := ClientIP(r); got != "198.51.100.9" {
		t.Fatalf("ClientIP = %q, want the X-Real-IP address", got)
	}
	r.Header.Del("X-Real-IP")
	if got := ClientIP(r); got != "127.0.0.1" {
		t.Fatalf("ClientIP = %q, want the peer without X-Real-IP", got)
	}
	// A direct client still cannot pick its address.
	r.RemoteAddr = "203.0.113.5:4000"
	r.Header.Set("X-Real-IP", "198.51.100.9")
	if got := ClientIP(r); got != "203.0.113.5" {
		t.Fatalf("ClientIP = %q, want the peer", got)
	}
}
