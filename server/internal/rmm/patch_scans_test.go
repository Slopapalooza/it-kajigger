package rmm

import "testing"

func TestPackageVersionReached(t *testing.T) {
	for _, c := range []struct {
		have, want string
		reached    bool
	}{
		{"2.46.0", "2.46.0", true},
		{"2.46", "2.46.0", true}, // Chocolatey pads versions, its older versions do not
		{"2.46.1", "2.46.0", true},
		{"131.0.6778.86", "131.0.6778.109", false}, // numbers, not text
		{"2.45.1", "2.46.0", false},
		{"14.0.24215.20170201", "14.50.35719", false},
		{"3.0.0", "3.0.0-beta1", true},
		{"3.0.0-beta1", "3.0.0", false},
		{"3.0.0-beta1", "3.0.0-beta1", true},
		{"3.0.0-beta1", "3.0.0-beta2", false},
		{"1.2.3+build5", "1.2.3", true},
		{"", "1.0", false},
		{"1.0", "", false},
		{"", "", false},
		{"nightly", "nightly", true},
		{"nightly", "1.0", false},
		{"1.2.3.4.5", "1.2.3.4", false},
	} {
		if got := packageVersionReached(c.have, c.want); got != c.reached {
			t.Errorf("packageVersionReached(%q, %q) = %v, want %v", c.have, c.want, got, c.reached)
		}
	}
}
