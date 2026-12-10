package billing

import "testing"

func TestFeeNote(t *testing.T) {
	base := Settings{Currency: "usd", CardEnabled: true, ACHEnabled: true, CardFeeEnabled: true, CardFeePercent: 2.9, CardFeeFixed: 0.3}
	cases := []struct {
		name   string
		s      Settings
		exempt bool
		want   string
	}{
		{"percent and fixed", base, false, "Card payments include a processing fee of 2.9% + $0.30. Bank account (ACH) payments have no processing fee."},
		{"exempt client", base, true, ""},
		{"fees off", func() Settings { s := base; s.CardFeeEnabled = false; return s }(), false, ""},
		{"cards off", func() Settings { s := base; s.CardEnabled = false; return s }(), false, ""},
		{"credit only, no ACH", func() Settings {
			s := base
			s.CardFeeCreditOnly, s.ACHEnabled, s.CardFeeFixed = true, false, 0
			return s
		}(), false,
			"Card payments include a processing fee of 2.9% on credit cards; debit and prepaid cards have no fee."},
	}
	for _, c := range cases {
		if got := c.s.FeeNote(c.exempt); got != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}
