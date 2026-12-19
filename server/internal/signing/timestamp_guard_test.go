package signing

import (
	"context"
	"crypto"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sassoftware/relic/v8/lib/pkcs9"
)

// TestTimestampRefusesInternalAddresses: timestamp requests never connect to loopback, link-local, unspecified, or
// multicast addresses; private addresses stay allowed (review A2-23).
func TestTimestampRefusesInternalAddresses(t *testing.T) {
	for _, a := range []string{"127.0.0.1:80", "[::1]:443", "169.254.169.254:80", "[fe80::1]:80", "0.0.0.0:80", "[::]:80",
		"224.0.0.1:80", "[::ffff:127.0.0.1]:80"} {
		if refuseInternalAddress("tcp", a, nil) == nil {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"10.0.0.5:80", "192.168.1.10:443", "172.16.100.93:80", "[fd00::5]:443", "93.184.216.34:80"} {
		if err := refuseInternalAddress("tcp", a, nil); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	// End to end: the production client does not reach a timestamp service on loopback.
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()
	saved := timestampTransport
	timestampTransport = guardedTimestampTransport
	defer func() { timestampTransport = saved }()
	ts := &timestamper{urls: []string{srv.URL}}
	if _, err := ts.Timestamp(context.Background(), &pkcs9.Request{Hash: crypto.SHA256, EncryptedDigest: []byte("signature")}); err == nil {
		t.Fatal("a loopback timestamp service answered")
	}
	if hits != 0 || len(ts.problems) != 1 || !strings.Contains(ts.problems[0], "internal address") {
		t.Fatalf("hits %d, problems %v", hits, ts.problems)
	}
}
