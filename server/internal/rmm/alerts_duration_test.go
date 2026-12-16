package rmm

import (
	"testing"
	"time"
)

func TestPlainDuration(t *testing.T) {
	for _, c := range []struct {
		in   time.Duration
		want string
	}{
		{0, "0 minutes"},
		{time.Minute, "1 minute"},
		{15 * time.Minute, "15 minutes"},
		{time.Hour, "1 hour"},
		{90 * time.Minute, "1 hour 30 minutes"},
		{24 * time.Hour, "1 day"},
		{72 * time.Hour, "3 days"},
		{30 * time.Hour, "1 day 6 hours"},
	} {
		if got := plainDuration(c.in); got != c.want {
			t.Errorf("plainDuration(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
