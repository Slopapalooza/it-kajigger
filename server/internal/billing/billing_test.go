package billing

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestCardFee(t *testing.T) {
	s := Settings{CardEnabled: true, ACHEnabled: true, CardFeeEnabled: true, CardFeePercent: 2.9, CardFeeFixed: 0.30, CardFeeCreditOnly: true}
	cases := []struct {
		name    string
		base    int64
		funding string
		exempt  bool
		want    int64
	}{
		{"credit card", 10000, "credit", false, 320},    // 2.9% of 100.00 = 2.90, plus 0.30
		{"rounding half up", 1234, "credit", false, 66}, // 35.786 -> 36, plus 30
		{"debit pays no fee", 10000, "debit", false, 0},
		{"prepaid pays no fee", 10000, "prepaid", false, 0},
		{"unknown funding pays no fee", 10000, "", false, 0},
		{"exempt client", 10000, "credit", true, 0},
		{"nothing owed", 0, "credit", false, 0},
	}
	for _, c := range cases {
		if got := s.cardFeeCents(c.base, c.funding, c.exempt); got != c.want {
			t.Errorf("%s: fee = %d, want %d", c.name, got, c.want)
		}
	}
	s.CardFeeCreditOnly = false
	if got := s.cardFeeCents(10000, "debit", false); got != 320 {
		t.Errorf("all cards: fee = %d, want 320", got)
	}
	s.CardFeeEnabled = false
	if got := s.cardFeeCents(10000, "credit", false); got != 0 {
		t.Errorf("fee disabled: fee = %d, want 0", got)
	}
}

func TestPrice(t *testing.T) {
	s := Settings{CardEnabled: true, ACHEnabled: true, CardFeeEnabled: true, CardFeePercent: 3, CardFeeCreditOnly: true}
	c, err := s.price(50000, "card", "credit", nil, false)
	if err != nil || c.Method != "card" || c.Fee != 1500 || c.Total != 51500 {
		t.Fatalf("credit card: %+v %v", c, err)
	}
	c, err = s.price(50000, "us_bank_account", "", nil, false)
	if err != nil || c.Method != "ach" || c.Fee != 0 || c.Total != 50000 {
		t.Fatalf("ach must never carry a fee: %+v %v", c, err)
	}
	if _, err := s.price(50000, "klarna", "", nil, false); err == nil {
		t.Fatal("unsupported method types must be refused")
	}
	s.ACHEnabled = false
	if _, err := s.price(50000, "us_bank_account", "", nil, false); err == nil {
		t.Fatal("ach must be refused when it is switched off")
	}
	if got := s.methods(); len(got) != 1 || got[0] != "card" {
		t.Fatalf("methods = %v", got)
	}
}

func TestAdvance(t *testing.T) {
	d := time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
	if got := advance(d, "weekly"); got.Format("2006-01-02") != "2026-02-07" {
		t.Errorf("weekly: %s", got)
	}
	if got := advance(time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), "monthly"); got.Format("2006-01-02") != "2026-12-15" {
		t.Errorf("monthly: %s", got)
	}
	if got := advance(time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), "quarterly"); got.Format("2006-01-02") != "2027-02-15" {
		t.Errorf("quarterly: %s", got)
	}
	if got := advance(time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), "annual"); got.Format("2006-01-02") != "2027-11-15" {
		t.Errorf("annual: %s", got)
	}
}

func TestMoney(t *testing.T) {
	for cents, want := range map[int64]string{0: "$0.00", 5: "$0.05", 123456: "$1234.56", -250: "-$2.50"} {
		if got := money(cents, "usd"); got != want {
			t.Errorf("money(%d) = %q, want %q", cents, got, want)
		}
	}
}

func TestTimeRollupIncludesMaterials(t *testing.T) {
	var n pgtype.Numeric
	if err := n.Scan("189.00"); err != nil {
		t.Fatal(err)
	}
	clients := []map[string]any{{"client_id": int64(7), "materials_amount": n}}
	addTimeRollup(clients, []timeGroup{{ClientID: 7, Minutes: 30, Hours: "0.5", Amount: "50.00"}})
	if got := clients[0]["amount"]; got != 239.0 {
		t.Fatalf("amount = %v, want 239", got)
	}
}

func TestAmountText(t *testing.T) {
	for v, want := range map[float64]string{0: "USD 0.00", 1250: "USD 1,250.00", 1234567.891: "USD 1,234,567.89", -45.5: "USD -45.50", 999.999: "USD 1,000.00"} {
		if got := amountText("usd", v); got != want {
			t.Errorf("amountText(%v) = %q, want %q", v, got, want)
		}
	}
}
