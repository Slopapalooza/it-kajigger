package psa

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// Certificate checks never reach this server's own or reserved addresses, and internal ones only when allowed
// (review A2-13).
func TestCertificateAddresses(t *testing.T) {
	for _, c := range []struct {
		ip       string
		internal bool
		want     error
	}{
		{"93.184.216.34", false, nil},
		{"2606:2800:220:1::1", false, nil},
		{"127.0.0.1", true, errCertReserved},
		{"::1", true, errCertReserved},
		{"::ffff:127.0.0.1", true, errCertReserved},
		{"169.254.169.254", true, errCertReserved},
		{"fe80::1", true, errCertReserved},
		{"0.0.0.0", true, errCertReserved},
		{"0.1.2.3", true, errCertReserved},
		{"224.0.0.1", true, errCertReserved},
		{"255.255.255.255", true, errCertReserved},
		{"10.1.2.3", false, errCertInternal},
		{"172.20.0.5", false, errCertInternal},
		{"192.168.1.1", false, errCertInternal},
		{"100.100.1.1", false, errCertInternal},
		{"fd00::5", false, errCertInternal},
		{"::ffff:10.0.0.1", false, errCertInternal},
		{"10.1.2.3", true, nil},
		{"fd00::5", true, nil},
	} {
		if got := certAddressAllowed(netip.MustParseAddr(c.ip), c.internal); got != c.want {
			t.Errorf("%s (internal %v): %v, want %v", c.ip, c.internal, got, c.want)
		}
	}

	saved := certLookup
	t.Cleanup(func() { certLookup = saved })
	names := map[string][]string{
		"mixed.example":    {"10.0.0.5", "93.184.216.34"},
		"internal.example": {"10.0.0.5"},
		"local.example":    {"10.0.0.5", "127.0.0.1"},
	}
	certLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		list, ok := names[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []netip.Addr
		for _, s := range list {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
	ctx := context.Background()
	if got, err := certAddresses(ctx, "mixed.example", false); err != nil || len(got) != 1 || got[0].String() != "93.184.216.34" {
		t.Errorf("mixed: %v %v", got, err)
	}
	if _, err := certAddresses(ctx, "internal.example", false); err != errCertInternal {
		t.Errorf("internal name: %v", err)
	}
	if got, err := certAddresses(ctx, "internal.example", true); err != nil || len(got) != 1 {
		t.Errorf("internal name, allowed: %v %v", got, err)
	}
	if _, err := certAddresses(ctx, "local.example", false); err != errCertReserved {
		t.Errorf("a name with a loopback address: %v", err)
	}
	if _, err := certAddresses(ctx, "missing.example", true); err != errCertNoHost {
		t.Errorf("missing name: %v", err)
	}
	// The connection itself is never attempted for a refused address.
	if _, err := fetchCertificate(ctx, "127.0.0.1", 5432, true); err != errCertReserved {
		t.Errorf("fetch from loopback: %v", err)
	}
}
