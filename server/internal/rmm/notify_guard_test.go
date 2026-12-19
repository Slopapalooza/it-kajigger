package rmm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Webhook, Teams, and Slack channels may not post to loopback, link-local, or unspecified addresses; private ones
// stay allowed (review A2-23).
func TestChannelURLInternalAddresses(t *testing.T) {
	for _, c := range []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1:80", false}, {"[::1]:443", false}, {"169.254.169.254:80", false}, {"[fe80::1]:80", false},
		{"0.0.0.0:80", false}, {"[::ffff:127.0.0.1]:80", false}, {"224.0.0.1:80", false},
		{"10.0.0.5:443", true}, {"192.168.1.20:8065", true}, {"172.16.100.4:443", true}, {"52.96.0.1:443", true},
	} {
		if err := refuseInternalAddress("tcp", c.addr, nil); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want allowed %v", c.addr, err, c.ok)
		}
	}
	// End to end: a server on loopback is never reached.
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer srv.Close()
	err := postJSON(context.Background(), srv.URL+"/hook", map[string]string{"text": "x"})
	if err == nil || hit || !strings.Contains(err.Error(), "internal address") {
		t.Errorf("post to loopback: err %v, reached %v", err, hit)
	}
}
