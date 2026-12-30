package rmm

import "testing"

func TestMovedOn(t *testing.T) {
	for _, c := range []struct {
		from, version, current string
		want                   bool
	}{
		{"0.1.49", "0.1.50", "0.1.49", false}, // still where it was
		{"0.1.49", "0.1.50", "0.1.50", true},  // got there after all
		{"0.1.49", "0.1.50", "0.1.51", true},  // a later build got through
		{"0.1.44", "0.1.51", "0.1.50", false}, // newer than before, but not there yet
		{"0.1.49", "0.1.50", "0.1.50-alpha.1", false},
		{"", "0.1.50", "0.1.51", true},
		{"0.1.49", "0.1.50", "", false},
		// Stepping back to an older version.
		{"0.1.51", "0.1.50", "0.1.51", false},
		{"0.1.51", "0.1.50", "0.1.50", true},
		{"0.1.51", "0.1.50", "0.1.52", true},
	} {
		if got := movedOn(c.from, c.version, c.current); got != c.want {
			t.Errorf("movedOn(%q, %q, %q) = %v", c.from, c.version, c.current, got)
		}
	}
}
