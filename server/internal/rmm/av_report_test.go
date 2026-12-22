package rmm

import "testing"

func TestSameProduct(t *testing.T) {
	for _, c := range []struct {
		software, product string
		same              bool
	}{
		{"Northwall Endpoint Security", "Northwall Endpoint Security", true},
		{"northwall endpoint security 7.2.1 (x64)", "Northwall Endpoint Security", true},
		{"Northwall® Endpoint Security, version 7", "Northwall Endpoint Security", true},
		{"Northwall Endpoint Security", "Northwall Endpoint Security Antimalware", true},
		{"Northwall Antivirus 2026", "Northwall Antivirus", true},
		// Other programs of the same company.
		{"Northwall Endpoint Security Console", "Northwall Endpoint Security", false},
		{"Northwall", "Northwall Antivirus", false},
		{"Northwall VPN", "Northwall Antivirus", false},
		{"7.2 (x64)", "2026", false},
		{"", "", false},
	} {
		if got := sameProduct(c.software, c.product); got != c.same {
			t.Errorf("sameProduct(%q, %q) = %v", c.software, c.product, got)
		}
	}
}
