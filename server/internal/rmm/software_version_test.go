package rmm

import "testing"

func TestCmpNatural(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"10.0.1", "9.12", 1},
		{"1.10", "1.9", 1},
		{"158.0.4370.45", "158.0.4370.45", 0},
		{"24.004.20272", "24.4.20271", 1},
		{"1.0", "1.0.1", -1},
		{"1.0", "1.beta", 1},
		{"", "1", -1},
	} {
		if got := cmpNatural(c.a, c.b); got != c.want {
			t.Errorf("cmpNatural(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := cmpNatural(c.b, c.a); got != -c.want {
			t.Errorf("cmpNatural(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestSoftwareInventoryOrderWhitelist(t *testing.T) {
	def := softwareInventoryOrder("")
	for _, s := range []string{"name; drop table devices", "-devices", "1", "client_id"} {
		if got := softwareInventoryOrder(s); got != def {
			t.Errorf("softwareInventoryOrder(%q) = %q, want the default", s, got)
		}
	}
	if softwareInventoryOrder("name") == def || softwareInventoryOrder("publisher") == def {
		t.Error("known sort keys should change the order")
	}
}

func TestValidPackageIDMatchesAgent(t *testing.T) {
	for s, want := range map[string]bool{
		"googlechrome": true, "7zip.install": true, "vcredist140": true, "dotnet-8.0-runtime": true,
		"": false, "all": false, "ALL": false, ".hidden": false, "-x": false, "_x": false, "a b": false, "a;b": false,
	} {
		if got := validPackageID(s); got != want {
			t.Errorf("validPackageID(%q) = %v, want %v", s, got, want)
		}
	}
	for s, want := range map[string]bool{
		"": true, "1.2.3": true, "1.2.3-beta": true, "1.0+build.5": true,
		"-1": false, "1.2 3": false, "1.2;calc": false, `1"`: false,
	} {
		if got := validChocoVersion(s); got != want {
			t.Errorf("validChocoVersion(%q) = %v, want %v", s, got, want)
		}
	}
}
