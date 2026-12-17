package rmm

import "testing"

// TestPublicAddress: only public internet addresses name a device's internet line; addresses on the server's own
// network, behind carrier-grade NAT, or local to the device do not.
func TestPublicAddress(t *testing.T) {
	for addr, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"::ffff:198.51.100.20": "198.51.100.20",
		"2001:db8::1":          "2001:db8::1",
		"172.16.100.40":        "",
		"10.1.2.3":             "",
		"192.168.1.5":          "",
		"100.64.0.9":           "",
		"100.127.255.1":        "",
		"127.0.0.1":            "",
		"::1":                  "",
		"169.254.10.10":        "",
		"fe80::1%eth0":         "",
		"fd00::5":              "",
		"":                     "",
		"not an address":       "",
	} {
		if got := publicAddress(addr); got != want {
			t.Errorf("publicAddress(%q) = %q, want %q", addr, got, want)
		}
	}
}
