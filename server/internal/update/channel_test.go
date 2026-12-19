package update

import "testing"

func TestOffered(t *testing.T) {
	for _, c := range []struct {
		channel, v string
		pre        bool
		want       bool
	}{
		{"stable", "0.1.25", false, true},
		{"stable", "0.1.25", true, false}, // marked a pre-release on GitHub
		{"stable", "0.1.25-beta.1", false, false},
		{"stable", "0.1.25-alpha.1", true, false},
		{"beta", "0.1.25", false, true},
		{"beta", "0.1.25-rc.2", true, true},
		{"beta", "0.1.25-beta.1", true, true},
		{"beta", "0.1.25-alpha.3", true, false},
		{"alpha", "0.1.25", false, true},
		{"alpha", "0.1.25-rc.1", true, true},
		{"alpha", "0.1.25-alpha.3", true, true},
		{"alpha", "0.1.25-ALPHA.3", true, true},
		{"alpha", "dev", false, false},
		{"nightly", "0.1.25", false, false},
	} {
		if got := offered(c.channel, c.v, c.pre); got != c.want {
			t.Errorf("offered(%s, %s, %v) = %v, want %v", c.channel, c.v, c.pre, got, c.want)
		}
	}
}
