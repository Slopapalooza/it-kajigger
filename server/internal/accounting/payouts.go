package accounting

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v87"

	"kajigger/internal/app"
)

// Stripe payouts. Card and ACH payments are deposited to clearing accounts (the Stripe balance). Each payout
// that reaches the bank is read from Stripe with the balance transactions it pays out, and recorded as: the
// gross of its payments out of each clearing account, Stripe's fees to the fee expense account, and the net to
// the bank. QuickBooks Online and Desktop get one journal entry; Xero (whose journals cannot touch bank accounts)
// gets a transfer from each clearing bank account to the bank and a "spend money" for the fees.

// payoutPart is what a payout holds from one kind of payment, in cents.
type payoutPart struct {
	Bucket string `json:"bucket"` // card | ach
	Gross  int64  `json:"gross"`
	Fee    int64  `json:"fee"`
}

type fetchedPayout struct {
	ID, Arrival, Currency string
	Amount                int64
	Parts                 []payoutPart
}

// stripeBackendURL points the Stripe client elsewhere (tests).
var stripeBackendURL string

func stripeClient(key string) *stripe.Client {
	if stripeBackendURL == "" {
		return stripe.NewClient(key)
	}
	return stripe.NewClient(key, stripe.WithBackends(stripe.NewBackendsWithConfig(&stripe.BackendConfig{URL: stripe.String(stripeBackendURL)})))
}

// achSource reports whether a balance transaction's source is an ACH payment or its refund.
func achSource(id string) bool { return strings.HasPrefix(id, "py_") || strings.HasPrefix(id, "pyr_") }

// readPayouts lists paid payouts arriving on or after since that known does not have yet, with what each holds.
// methodOf returns "ach" or "card" for a charge IT-Kajigger recorded ("" when it does not know it).
func readPayouts(ctx context.Context, sc *stripe.Client, since time.Time, known func(string) bool, methodOf func(string) string) ([]fetchedPayout, error) {
	params := &stripe.PayoutListParams{Status: stripe.String("paid"), ArrivalDateRange: &stripe.RangeQueryParams{GreaterThanOrEqual: since.Unix()}}
	params.Limit = stripe.Int64(100)
	var out []fetchedPayout
	n := 0
	for po, err := range sc.V1Payouts.List(ctx, params).All(ctx) {
		if err != nil {
			return out, err
		}
		if n++; n > 300 {
			break
		}
		if known(po.ID) {
			continue
		}
		fp := fetchedPayout{ID: po.ID, Arrival: time.Unix(po.ArrivalDate, 0).UTC().Format("2006-01-02"), Currency: strings.ToUpper(string(po.Currency)), Amount: po.Amount}
		parts := map[string]*payoutPart{"card": {Bucket: "card"}, "ach": {Bucket: "ach"}}
		if po.Automatic {
			bp := &stripe.BalanceTransactionListParams{Payout: stripe.String(po.ID)}
			bp.Limit = stripe.Int64(100)
			for bt, err := range sc.V1BalanceTransactions.List(ctx, bp).All(ctx) {
				if err != nil {
					return out, err
				}
				if strings.HasPrefix(string(bt.Type), "payout") {
					continue // the payout itself
				}
				bucket := "card"
				if bt.Source != nil && (achSource(bt.Source.ID) || methodOf(bt.Source.ID) == "ach") {
					bucket = "ach"
				}
				if bt.Type == "stripe_fee" || bt.Type == "tax_fee" {
					parts[bucket].Fee -= bt.Amount // billing, Radar, and similar fees come out of the balance on their own
					continue
				}
				parts[bucket].Gross += bt.Amount
				parts[bucket].Fee += bt.Fee
			}
		} else {
			// A manual payout cannot be broken down; it moves its amount out of the card clearing account.
			parts["card"].Gross = po.Amount
		}
		// Whatever the transactions do not explain (rounding, adjustments) stays with cards, so the entry balances.
		sum := parts["card"].Gross - parts["card"].Fee + parts["ach"].Gross - parts["ach"].Fee
		parts["card"].Gross += po.Amount - sum
		for _, b := range []string{"card", "ach"} {
			if parts[b].Gross != 0 || parts[b].Fee != 0 {
				fp.Parts = append(fp.Parts, *parts[b])
			}
		}
		out = append(out, fp)
	}
	return out, nil
}

// fetchPayouts reads new payouts from Stripe into accounting_payouts.
func fetchPayouts(ctx context.Context, a *app.App, cfg *Settings) error {
	key, err := a.GetSecret(ctx, "stripe.secret_key")
	if err != nil || key == "" {
		return err
	}
	since, err := time.Parse("2006-01-02", cfg.syncFrom())
	if err != nil {
		return err
	}
	known := map[string]bool{}
	rows, err := a.DB.Query(ctx, `select stripe_payout_id from accounting_payouts where arrival_date >= $1::text::date`, cfg.syncFrom())
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			known[id] = true
		}
	}
	rows.Close()
	methodOf := func(chargeID string) string {
		var m string
		_ = a.DB.QueryRow(ctx, `select method from payments where stripe_charge_id = $1`, chargeID).Scan(&m)
		return m
	}
	got, err := readPayouts(ctx, stripeClient(key), since, func(id string) bool { return known[id] }, methodOf)
	for _, p := range got {
		parts, _ := json.Marshal(p.Parts)
		if _, e := a.DB.Exec(ctx, `insert into accounting_payouts(stripe_payout_id, arrival_date, currency, amount, parts)
			values($1, $2::text::date, $3, $4::numeric / 100, $5::text::jsonb) on conflict (stripe_payout_id) do nothing`,
			p.ID, p.Arrival, p.Currency, p.Amount, string(parts)); e != nil {
			return e
		}
	}
	if err != nil {
		return fmt.Errorf("read Stripe payouts: %s", stripeMessage(err))
	}
	return nil
}

func stripeMessage(err error) string {
	if se, ok := err.(*stripe.Error); ok && se.Msg != "" {
		return se.Msg
	}
	return err.Error()
}

// ---------------------------------------------------------------- recording a payout

// planPart is one clearing account's share of a payout, in cents.
type planPart struct {
	Clearing   Ref
	Gross, Fee int64
}

type payoutPlan struct {
	ID                       int64
	StripeID, Date, Currency string
	Net, FeeTotal            int64
	Bank, Fees               Ref
	Parts                    []planPart
}

func loadPayoutPlan(ctx context.Context, a *app.App, cfg *Settings, id int64) (*payoutPlan, error) {
	pl := &payoutPlan{ID: id}
	var parts []payoutPart
	var raw string
	if err := a.DB.QueryRow(ctx, `select stripe_payout_id, arrival_date::text, currency, (amount * 100)::bigint, parts::text from accounting_payouts where id = $1`, id).
		Scan(&pl.StripeID, &pl.Date, &pl.Currency, &pl.Net, &raw); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(raw), &parts); err != nil {
		return nil, err
	}
	if pl.Bank = cfg.ref(keyPayoutBank); pl.Bank.ID == "" {
		return nil, missingf(keyPayoutBank, "No bank account for Stripe payouts: choose it %s", mapHint)
	}
	idx := map[string]int{}
	for _, p := range parts {
		key := keyStripeCard
		if p.Bucket == "ach" {
			key = keyStripeACH
		}
		acct := cfg.firstRef(key, keyDepositDefault)
		if acct.ID == "" {
			return nil, missingf(key, "No clearing account for Stripe %s payments: choose it %s", map[string]string{"ach": "ACH", "card": "card"}[p.Bucket], mapHint)
		}
		i, ok := idx[acct.ID]
		if !ok {
			pl.Parts = append(pl.Parts, planPart{Clearing: acct})
			i = len(pl.Parts) - 1
			idx[acct.ID] = i
		}
		pl.Parts[i].Gross += p.Gross
		pl.Parts[i].Fee += p.Fee
		pl.FeeTotal += p.Fee
	}
	if pl.FeeTotal != 0 {
		if pl.Fees = cfg.ref(keyStripeFees); pl.Fees.ID == "" {
			return nil, missingf(keyStripeFees, "No expense account for Stripe fees: choose it %s", mapHint)
		}
	}
	return pl, nil
}

// jeLine is a journal entry line: debit or credit an account.
type jeLine struct {
	Account Ref
	Debit   bool
	Cents   int64
	Memo    string
}

// journal turns a payout into balanced journal entry lines: debit the bank (net) and fees, credit each clearing
// account its gross. Negative amounts swap sides.
func (pl *payoutPlan) journal() []jeLine {
	var out []jeLine
	add := func(acct Ref, cents int64, memo string) { // cents > 0 is a debit
		if cents == 0 {
			return
		}
		out = append(out, jeLine{Account: acct, Debit: cents > 0, Cents: abs(cents), Memo: memo})
	}
	add(pl.Bank, pl.Net, "Stripe payout "+pl.StripeID)
	add(pl.Fees, pl.FeeTotal, "Stripe fees")
	for _, p := range pl.Parts {
		add(p.Clearing, -p.Gross, "Stripe payments paid out")
	}
	return out
}

func abs(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

// money formats cents as a decimal amount.
func money(cents int64) string {
	sign := ""
	if cents < 0 {
		sign, cents = "-", -cents
	}
	return fmt.Sprintf("%s%d.%02d", sign, cents/100, cents%100)
}

func (p *pusher) pushPayout(ctx context.Context, id int64) error {
	plan, err := loadPayoutPlan(ctx, p.a, p.cfg, id)
	if err == nil {
		var ext string
		if ext, err = p.r.payout(ctx, plan); err == nil {
			return synced(ctx, p.a, p.provider, "payout", id, "synced", ext, plan.StripeID, "", "", nil)
		}
	}
	failed(ctx, p.a, p.provider, "payout", id, err, nil)
	return err
}
