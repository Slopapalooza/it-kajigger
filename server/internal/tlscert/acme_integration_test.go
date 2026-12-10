//go:build integration

// Certificate orders against Pebble, Let's Encrypt's test CA, run in-process with a fake DNS server
// (challtestsrv) that points every name at 127.0.0.1. Covers http-01, tls-alpn-01 (as a renewal that replaces
// the first certificate), dns-01 with a wildcard, a test run, renewal information, and a failure. Needs a migrated
// throwaway database:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_cr_https go test -tags integration ./internal/tlscert
//
// The test removes what it creates.
package tlscert

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/letsencrypt/challtestsrv"
	"github.com/letsencrypt/pebble/v2/ca"
	pdb "github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/libdns/libdns"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/vault"
)

type harness struct {
	s       *Service
	a       *app.App
	dns     *challtestsrv.ChallSrv
	dir     string
	tlsAddr string
}

func testApp(t *testing.T) *app.App {
	t.Helper()
	dsn := os.Getenv("KAJIGGER_DATABASE_URL")
	if !strings.Contains(dsn, "kajigger_cr_") && !strings.Contains(dsn, "kajigger_features") {
		t.Skip("set KAJIGGER_DATABASE_URL to a throwaway kajigger_cr_* database")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(os.Getenv("KAJIGGER_MASTER_KEY"))
	if len(key) != 32 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	a := &app.App{Cfg: &config.Config{PublicURL: "http://127.0.0.1:8080", TLSListen: ":0"}, DB: pool, Vault: v, Auth: &auth.Service{DB: pool}}
	clean := func() {
		for _, q := range []string{`delete from tls_orders`, `delete from tls_certificates`, `delete from acme_accounts`, `delete from acme_challenges`,
			`delete from settings where key like 'https.%' or key = 'server.address'`} {
			if _, err := pool.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
	}
	clean()
	t.Cleanup(clean)
	return a
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func newHarness(t *testing.T) *harness {
	a := testApp(t)
	quiet := log.New(io.Discard, "", 0)

	dnsAddr := "127.0.0.1:" + strconv.Itoa(freePort(t))
	dnsSrv, err := challtestsrv.New(challtestsrv.Config{DNSAddrs: []string{dnsAddr}, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv.SetDefaultDNSIPv4("127.0.0.1")
	dnsSrv.SetDefaultDNSIPv6("")
	go dnsSrv.Run()
	t.Cleanup(dnsSrv.Shutdown)

	s := New(a)
	s.DNSWait = time.Second
	r := chi.NewRouter()
	r.Use(s.Middleware)
	r.Get("/.well-known/acme-challenge/{token}", s.ServeChallenge)
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	plain := httptest.NewServer(r)
	t.Cleanup(plain.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsSrv := &http.Server{Handler: r, TLSConfig: s.TLSConfig(), ErrorLog: quiet}
	go func() { _ = tlsSrv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = tlsSrv.Close() })

	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	store := pdb.NewMemoryStore()
	authority := ca.New(quiet, store, "", "ecdsa", 0, 1, map[string]ca.Profile{
		"default":    {Description: "default"},
		"shortlived": {Description: "six days", ValidityPeriod: uint64(160 * time.Hour / time.Second)},
	})
	validator := va.New(quiet, plain.Listener.Addr().(*net.TCPAddr).Port, ln.Addr().(*net.TCPAddr).Port, false, dnsAddr, store)
	front := wfe.New(quiet, store, validator, authority, nil, false, false, 0, 0)
	acmeSrv := httptest.NewUnstartedServer(front.Handler())
	acmeSrv.StartTLS()
	t.Cleanup(acmeSrv.Close)
	s.ACMEHTTPClient = acmeSrv.Client()

	h := &harness{s: s, a: a, dns: dnsSrv, dir: acmeSrv.URL + wfe.DirectoryPath, tlsAddr: ln.Addr().String()}
	h.configure(t, Config{Names: []string{"kj.example.test"}, Challenge: ChallengeHTTP})
	return h
}

func (h *harness) configure(t *testing.T, c Config) {
	t.Helper()
	c.CA, c.Directory, c.TOSAgreed, c.AutoRenew = "custom", h.dir, true, true
	if c.DNSProvider == "" {
		c.DNSProvider = "cloudflare"
	}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if c.Challenge == ChallengeDNS {
		// The fake provider needs no token, but an order checks that one is saved.
		if err := h.a.SetSecret(context.Background(), cfTokenKey, "test-token"); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.a.SetSetting(context.Background(), configKey, c); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// run starts an order and waits for it to finish.
func (h *harness) run(t *testing.T, kind string) orderOut {
	t.Helper()
	ctx := context.Background()
	id, err := h.s.StartOrder(ctx, kind, &Starter{ID: 0, Name: "test"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		var o orderOut
		if err := h.a.DB.QueryRow(ctx, `select id, status, error from tls_orders where id = $1`, id).Scan(&o.ID, &o.Status, &o.Error); err != nil {
			t.Fatal(err)
		}
		if o.Status != "running" {
			var log string
			_ = h.a.DB.QueryRow(ctx, `select log::text from tls_orders where id = $1`, id).Scan(&log)
			t.Logf("order %d %s: %s", id, o.Status, log)
			return o
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("order %d did not finish", id)
	return orderOut{}
}

// served is the certificate the TLS listener presents for name.
func (h *harness) served(t *testing.T, name string) string {
	t.Helper()
	conn, err := tls.Dial("tcp", h.tlsAddr, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return serialHex(conn.ConnectionState().PeerCertificates[0])
}

// fakeDNS puts dns-01 records into the fake DNS server the CA asks.
type fakeDNS struct {
	srv   *challtestsrv.ChallSrv
	wrong bool
}

func (f *fakeDNS) ListZones(context.Context) ([]libdns.Zone, error) {
	return []libdns.Zone{{Name: "other.test."}, {Name: "example.test."}}, nil
}

func (f *fakeDNS) AppendRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	for _, r := range recs {
		rr := r.RR()
		val := rr.Data
		if f.wrong {
			val = "not-the-right-value"
		}
		f.srv.AddDNSTXTRecord(libdns.AbsoluteName(rr.Name, zone), val)
	}
	return recs, nil
}

func (f *fakeDNS) DeleteRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	for _, r := range recs {
		f.srv.DeleteDNSTXTRecord(libdns.AbsoluteName(r.RR().Name, zone))
	}
	return recs, nil
}

func TestACMEOrders(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	stand := h.served(t, "kj.example.test")

	t.Run("test run keeps nothing", func(t *testing.T) {
		if o := h.run(t, KindTest); o.Status != "succeeded" {
			t.Fatalf("test run: %s %s", o.Status, o.Error)
		}
		var n int
		_ = h.a.DB.QueryRow(ctx, `select count(*) from tls_certificates`).Scan(&n)
		if n != 0 || h.s.Active() != nil {
			t.Fatalf("a test run stored a certificate (%d rows)", n)
		}
	})

	var first string
	t.Run("http-01", func(t *testing.T) {
		o := h.run(t, KindOrder)
		if o.Status != "succeeded" {
			t.Fatalf("order: %s %s", o.Status, o.Error)
		}
		ac := h.s.Active()
		if ac == nil || uncovered(ac.Leaf, []string{"kj.example.test"}) != "" {
			t.Fatal("no active certificate for kj.example.test")
		}
		first = serialHex(ac.Leaf)
		if got := h.served(t, "kj.example.test"); got != first || got == stand {
			t.Fatalf("the TLS listener serves %s, want %s", got, first)
		}
		var ari *time.Time
		_ = h.a.DB.QueryRow(ctx, `select ari_start from tls_certificates where active`).Scan(&ari)
		if ari == nil {
			t.Error("no renewal window (ARI) was stored")
		}
		var left int
		_ = h.a.DB.QueryRow(ctx, `select count(*) from acme_challenges`).Scan(&left)
		if left != 0 {
			t.Errorf("%d challenge rows were left behind", left)
		}
	})

	t.Run("tls-alpn-01 renewal replaces the certificate", func(t *testing.T) {
		// The second name is new to the CA, so it is really checked over tls-alpn-01 (the CA reuses the earlier
		// authorization for the first); the first name keeps the renewal a replacement (ARI).
		h.configure(t, Config{Names: []string{"kj.example.test", "alpn.example.test"}, Challenge: ChallengeALPN})
		o := h.run(t, KindRenew)
		if o.Status != "succeeded" {
			t.Fatalf("renewal: %s %s", o.Status, o.Error)
		}
		var log string
		_ = h.a.DB.QueryRow(ctx, `select log::text from tls_orders where id = $1`, o.ID).Scan(&log)
		if !strings.Contains(log, "identifier=alpn.example.test challenge_type=tls-alpn-01") {
			t.Fatal("alpn.example.test was not validated over tls-alpn-01")
		}
		second := serialHex(h.s.Active().Leaf)
		if second == first {
			t.Fatal("the renewal did not replace the certificate")
		}
		if got := h.served(t, "kj.example.test"); got != second {
			t.Fatalf("the TLS listener serves %s, want the renewed %s", got, second)
		}
		var active, retired int
		_ = h.a.DB.QueryRow(ctx, `select count(*) filter (where active), count(*) filter (where retired_at is not null) from tls_certificates`).Scan(&active, &retired)
		if active != 1 || retired != 1 {
			t.Fatalf("active %d, retired %d; want 1 and 1", active, retired)
		}
	})

	t.Run("dns-01 with a wildcard and a profile", func(t *testing.T) {
		fake := &fakeDNS{srv: h.dns}
		h.s.DNSProvider = func(context.Context, Config) (DNSProvider, error) { return fake, nil }
		h.configure(t, Config{Names: []string{"kj.example.test", "*.kj.example.test"}, Challenge: ChallengeDNS, Profile: "shortlived"})
		o := h.run(t, KindOrder)
		if o.Status != "succeeded" {
			t.Fatalf("order: %s %s", o.Status, o.Error)
		}
		leaf := h.s.Active().Leaf
		if uncovered(leaf, []string{"kj.example.test", "*.kj.example.test"}) != "" {
			t.Fatalf("the certificate covers %v", leaf.DNSNames)
		}
		if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 7*24*time.Hour {
			t.Errorf("the shortlived profile gave a %s certificate", life)
		}
		if txt := h.dns.GetDNSTXTRecords("_acme-challenge.kj.example.test."); len(txt) != 0 {
			t.Errorf("TXT records left behind: %v", txt)
		}
	})

	t.Run("a wrong TXT record fails with an explanation", func(t *testing.T) {
		fake := &fakeDNS{srv: h.dns, wrong: true}
		h.s.DNSProvider = func(context.Context, Config) (DNSProvider, error) { return fake, nil }
		// A name the CA has not validated yet: it reuses earlier authorizations.
		h.configure(t, Config{Names: []string{"fresh.example.test"}, Challenge: ChallengeDNS})
		before := serialHex(h.s.Active().Leaf)
		o := h.run(t, KindRenew)
		if o.Status != "failed" || !strings.Contains(o.Error, "TXT record") {
			t.Fatalf("want a failure about the TXT record, got %s: %s", o.Status, o.Error)
		}
		if serialHex(h.s.Active().Leaf) != before {
			t.Fatal("a failed renewal changed the active certificate")
		}
		p := h.s.problem(ctx, h.s.Config(), mustRow(t, h))
		if p == nil || p.Severity != "warning" || !strings.Contains(p.Message, "Renewing the certificate failed") {
			t.Fatalf("problem = %+v", p)
		}
	})

	t.Run("an unknown profile stops the order early", func(t *testing.T) {
		h.configure(t, Config{Names: []string{"kj.example.test"}, Challenge: ChallengeHTTP, Profile: "nonesuch"})
		o := h.run(t, KindTest)
		if o.Status != "failed" || !strings.Contains(o.Error, "nonesuch") {
			t.Fatalf("got %s: %s", o.Status, o.Error)
		}
	})
}

func mustRow(t *testing.T, h *harness) *certRow {
	row, err := h.s.activeRow(context.Background())
	if err != nil || row == nil {
		t.Fatal("no active certificate row", err)
	}
	return row
}
