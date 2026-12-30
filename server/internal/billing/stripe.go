package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stripe/stripe-go/v87"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func notSetUp() *httpx.Error {
	return &httpx.Error{Status: http.StatusConflict, Code: "stripe_not_configured", Message: "online payments are not set up"}
}

// stripeClient builds a client from the stored key. Each call reads the key so a key change applies at once.
func (m *module) stripeClient(ctx context.Context) (*stripe.Client, Settings, error) {
	s, err := m.settings(ctx)
	if err != nil {
		return nil, s, err
	}
	key, err := m.a.GetSecret(ctx, "stripe.secret_key")
	if err != nil {
		return nil, s, err
	}
	if key == "" || s.StripePublishableKey == "" {
		return nil, s, notSetUp()
	}
	return stripe.NewClient(key), s, nil
}

// stripeMessage turns a Stripe error into something safe to show. Card errors carry customer-facing text.
func stripeMessage(err error) string {
	var se *stripe.Error
	if errors.As(err, &se) {
		if se.Type == stripe.ErrorTypeCard && se.Msg != "" {
			return se.Msg
		}
		if se.Msg != "" {
			return "Stripe declined the request: " + se.Msg
		}
	}
	return "the payment processor could not be reached"
}

// POST /billing/stripe/test: checks the saved keys by reading the account balance.
func (m *module) testStripe(w http.ResponseWriter, r *http.Request) error {
	sc, _, err := m.stripeClient(r.Context())
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			httpx.OK(w, map[string]any{"ok": false, "error": he.Message})
			return nil
		}
		return err
	}
	bal, err := sc.V1Balance.Retrieve(r.Context(), nil)
	if err != nil {
		httpx.OK(w, map[string]any{"ok": false, "error": stripeMessage(err)})
		return nil
	}
	httpx.OK(w, map[string]any{"ok": true, "livemode": bal.Livemode})
	return nil
}

// methods lists the Stripe payment method types this installation accepts.
func (s Settings) methods() []string {
	var out []string
	if s.CardEnabled {
		out = append(out, "card")
	}
	if s.ACHEnabled {
		out = append(out, "us_bank_account")
	}
	return out
}

// charge is what a payment will cost for a specific payment method.
type charge struct {
	Method string         `json:"method"` // card | ach
	Detail map[string]any `json:"detail"` // brand, last4, funding / bank_name, last4
	Base   int64          `json:"base_cents"`
	Fee    int64          `json:"fee_cents"`
	Total  int64          `json:"total_cents"`
	// FeeNote explains the fee decision to the payer.
	FeeNote string `json:"fee_note"`
}

func (s Settings) price(base int64, pmType, funding string, detail map[string]any, exempt bool) (charge, error) {
	c := charge{Base: base, Detail: detail}
	switch pmType {
	case "card":
		if !s.CardEnabled {
			return c, httpx.BadRequest("card payments are not accepted for this invoice")
		}
		c.Method = "card"
		c.Fee = s.cardFeeCents(base, funding, exempt)
		switch {
		case c.Fee > 0:
			c.FeeNote = "A card processing fee applies to credit card payments. Pay by bank account to avoid it."
		case s.CardFeeEnabled && !exempt && s.CardFeeCreditOnly:
			c.FeeNote = "No processing fee applies to debit and prepaid cards."
		}
	case "us_bank_account":
		if !s.ACHEnabled {
			return c, httpx.BadRequest("bank payments are not accepted for this invoice")
		}
		c.Method = "ach"
		if s.CardFeeEnabled && !exempt {
			c.FeeNote = "No processing fee applies to bank payments."
		}
	default:
		return c, httpx.BadRequest("that payment method is not accepted")
	}
	c.Total = c.Base + c.Fee
	return c, nil
}

// payable is the slice of an invoice the payment flow needs.
type payable struct {
	ID, ClientID  int64
	Number        string
	Status        string
	Currency      string
	ClientName    string
	BalanceCents  int64
	FeeExempt     bool
	CustomerID    *string
	BillingEmail  *string
	AutopayMethod *string
	Key           string
}

const payableSelect = `select i.id, i.client_id, i.prefix || i.number, i.status, i.currency, c.name, ((i.total - i.amount_paid) * 100)::bigint,
	c.card_fee_exempt, c.stripe_customer_id, c.billing_email::text, c.autopay_method_id, i.public_key
	from invoices i join clients c on c.id = i.client_id`

func (m *module) loadPayable(ctx context.Context, where string, arg any) (*payable, error) {
	p := &payable{}
	err := m.a.DB.QueryRow(ctx, payableSelect+" where "+where, arg).Scan(&p.ID, &p.ClientID, &p.Number, &p.Status, &p.Currency, &p.ClientName,
		&p.BalanceCents, &p.FeeExempt, &p.CustomerID, &p.BillingEmail, &p.AutopayMethod, &p.Key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("invoice")
	}
	return p, err
}

// open refuses payment for invoices that are not sent, or owe nothing.
func (p *payable) open() error {
	switch {
	case p.Status == "draft" || p.Status == "void":
		return httpx.NotFound("invoice")
	case p.Status == "paid" || p.BalanceCents <= 0:
		return httpx.Conflict("this invoice is already paid")
	}
	return nil
}

// checkPayable refuses payment for invoices that are not open or already have a payment in flight.
func (m *module) checkPayable(ctx context.Context, p *payable) error {
	if err := p.open(); err != nil {
		return err
	}
	var pending bool
	if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from payments where invoice_id = $1 and status = 'pending')`, p.ID).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return &httpx.Error{Status: http.StatusConflict, Code: "payment_pending", Message: "a payment for this invoice is already processing"}
	}
	return nil
}

// ensureCustomer returns the client's Stripe customer id, creating the customer on first use.
func (m *module) ensureCustomer(ctx context.Context, sc *stripe.Client, p *payable) (string, error) {
	if p.CustomerID != nil && *p.CustomerID != "" {
		return *p.CustomerID, nil
	}
	params := &stripe.CustomerCreateParams{Name: stripe.String(p.ClientName), Metadata: map[string]string{"kajigger_client_id": strconv.FormatInt(p.ClientID, 10)}}
	if p.BillingEmail != nil && *p.BillingEmail != "" {
		params.Email = stripe.String(*p.BillingEmail)
	}
	params.SetIdempotencyKey("kj-customer-" + strconv.FormatInt(p.ClientID, 10))
	cust, err := sc.V1Customers.Create(ctx, params)
	if err != nil {
		return "", err
	}
	if _, err := m.a.DB.Exec(ctx, `update clients set stripe_customer_id = $2 where id = $1`, p.ClientID, cust.ID); err != nil {
		return "", err
	}
	p.CustomerID = &cust.ID
	return cust.ID, nil
}

// intentMetadata records on the PaymentIntent everything needed to rebuild the payment row from a webhook
// alone, in case the server fails between charging and writing its own record.
func intentMetadata(p *payable, c charge, source string, save bool) map[string]string {
	md := map[string]string{
		"kajigger_invoice_id": strconv.FormatInt(p.ID, 10), "kajigger_client_id": strconv.FormatInt(p.ClientID, 10),
		"invoice_number": p.Number, "base_cents": strconv.FormatInt(c.Base, 10), "fee_cents": strconv.FormatInt(c.Fee, 10),
		"method": c.Method, "source": source,
	}
	if save {
		md["save_for_autopay"] = "1"
	}
	for _, k := range []string{"brand", "last4", "funding", "bank_name"} {
		if v, _ := c.Detail[k].(string); v != "" {
			md["pm_"+k] = v
		}
	}
	return md
}

// applyIntent writes the state of a PaymentIntent to the matching payment row (creating it when missing),
// recalculates the invoice, and saves the payment method for autopay when asked. It is idempotent and is
// called from the confirm response and from webhooks alike.
func (m *module) applyIntent(ctx context.Context, pi *stripe.PaymentIntent) error {
	md := pi.Metadata
	invoiceID, _ := strconv.ParseInt(md["kajigger_invoice_id"], 10, 64)
	if invoiceID == 0 {
		return nil // not one of ours
	}
	clientID, _ := strconv.ParseInt(md["kajigger_client_id"], 10, 64)
	base, _ := strconv.ParseInt(md["base_cents"], 10, 64)
	fee, _ := strconv.ParseInt(md["fee_cents"], 10, 64)
	if base <= 0 {
		base, fee = pi.Amount, 0
	}
	status, failure := "pending", ""
	switch pi.Status {
	case stripe.PaymentIntentStatusSucceeded:
		status = "succeeded"
	case stripe.PaymentIntentStatusCanceled:
		status = "canceled"
	case stripe.PaymentIntentStatusRequiresPaymentMethod:
		status = "failed"
		if pi.LastPaymentError != nil {
			failure = pi.LastPaymentError.Msg
		}
		if failure == "" {
			failure = "The payment did not go through."
		}
	}
	method := md["method"]
	if method != "ach" {
		method = "card"
	}
	source := md["source"]
	if source != "autopay" {
		source = "online"
	}
	detail := map[string]any{}
	for _, k := range []string{"brand", "last4", "funding", "bank_name"} {
		if v := md["pm_"+k]; v != "" {
			detail[k] = v
		}
	}
	detailJSON, _ := json.Marshal(detail)
	var chargeID *string
	if pi.LatestCharge != nil && pi.LatestCharge.ID != "" {
		chargeID = &pi.LatestCharge.ID
	}
	var prev *string
	// A row that already succeeded is never moved backward by a late or out-of-order event.
	err := m.a.DB.QueryRow(ctx, `
		with old as (select status from payments where stripe_payment_intent_id = $1)
		insert into payments(invoice_id, client_id, amount, fee_amount, method, status, source, stripe_payment_intent_id, stripe_charge_id, method_detail, failure_message, paid_at)
		values($2, $3, $4::numeric / 100, $5::numeric / 100, $6, $7, $8, $1, $9, $10::text::jsonb, nullif($11,''), now())
		on conflict (stripe_payment_intent_id) do update set
			status = case when payments.status = 'succeeded' then payments.status else excluded.status end,
			stripe_charge_id = coalesce(excluded.stripe_charge_id, payments.stripe_charge_id),
			failure_message = case when payments.status = 'succeeded' then null else excluded.failure_message end,
			paid_at = case when payments.status <> 'succeeded' and excluded.status = 'succeeded' then now() else payments.paid_at end,
			updated_at = now()
		returning (select status from old)`,
		pi.ID, invoiceID, clientID, base, fee, method, status, source, chargeID, string(detailJSON), failure).Scan(&prev)
	if err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `select recalc_invoice($1)`, invoiceID); err != nil {
		return err
	}
	changed := prev == nil || *prev != status
	if changed && (prev == nil || *prev != "succeeded") {
		number := md["invoice_number"]
		switch status {
		case "succeeded":
			m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.payment", Severity: "success",
				Message: fmt.Sprintf("Payment of %s received for invoice %s (%s)", money(base+fee, string(pi.Currency)), number, method)})
		case "failed":
			m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.payment_failed", Severity: "error",
				Message: fmt.Sprintf("Payment for invoice %s failed: %s", number, failure)})
		}
	}
	if status == "succeeded" && md["save_for_autopay"] == "1" && pi.PaymentMethod != nil && pi.PaymentMethod.ID != "" {
		detail["type"] = method
		dj, _ := json.Marshal(detail)
		if _, err := m.a.DB.Exec(ctx, `update clients set autopay_method_id = $2, autopay_method = $3::text::jsonb where id = $1`, clientID, pi.PaymentMethod.ID, string(dj)); err != nil {
			return err
		}
	}
	return nil
}

func money(cents int64, currency string) string {
	sign := ""
	if cents < 0 {
		sign, cents = "-", -cents
	}
	cur := "$"
	if currency != "" && currency != "usd" {
		cur = currency + " "
	}
	return fmt.Sprintf("%s%s%d.%02d", sign, cur, cents/100, cents%100)
}

// Limits on one of Stripe's event deliveries.
const (
	stripeEventMax  = 1 << 20
	stripeEventTime = 10 * time.Second
)

// POST /api/v1/stripe/webhook: Stripe's event deliveries. The signature is verified before anything in it is used.
func (m *module) stripeWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	secret, err := m.a.GetSecret(ctx, "stripe.webhook_secret")
	if err != nil || secret == "" {
		http.Error(w, "webhook signing secret is not configured", http.StatusServiceUnavailable)
		return
	}
	// The signature is over the whole event, so all of it is read before the caller is known. An event can be larger
	// than what callers without a sign-in may send elsewhere (httpx.GuardBodies).
	httpx.BodyLimit(r, stripeEventMax, stripeEventTime)
	payload, err := io.ReadAll(io.LimitReader(r.Body, stripeEventMax+1))
	if err != nil {
		httpx.Fail(w, r, httpx.BodyError(err, "read error"))
		return
	}
	event, err := stripe.ConstructEvent(payload, r.Header.Get("Stripe-Signature"), secret, stripe.WithIgnoreAPIVersionMismatch())
	if err != nil {
		http.Error(w, "invalid signature", http.StatusBadRequest)
		return
	}
	switch err := m.processEvent(ctx, &event); {
	case err == nil:
		w.WriteHeader(http.StatusOK)
	case errors.Is(err, errEventClaim):
		http.Error(w, "database error", http.StatusInternalServerError)
	default:
		slog.Error("stripe webhook failed", "event", event.ID, "type", event.Type, "err", err)
		http.Error(w, "processing failed", http.StatusInternalServerError)
	}
}

var errEventClaim = errors.New("stripe event could not be claimed")

// processEvent handles a verified event once. The event's id is claimed in a transaction that commits only after
// the event was handled: a second delivery of the same event waits for the first and then finds it done, and when
// handling fails, the request is canceled, or the server stops midway, the claim is rolled back with it, so Stripe's
// retry is processed instead of being answered "already processed". Handling is idempotent (a succeeded payment
// never moves backward), so a retry after a lost commit does no harm. The claim keeps a connection while handling
// borrows another, so only a few events run at once (paylock.go).
func (m *module) processEvent(ctx context.Context, event *stripe.Event) error {
	wait, cancel := context.WithTimeout(ctx, eventWait)
	defer cancel()
	free, err := take(wait, m.payGate().events)
	if err != nil {
		return errors.Join(errEventClaim, err)
	}
	defer free()
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return errors.Join(errEventClaim, err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // a no-op after Commit
	tag, err := tx.Exec(ctx, `insert into stripe_events(id, type) values($1, $2) on conflict do nothing`, event.ID, string(event.Type))
	if err != nil {
		return errors.Join(errEventClaim, err)
	}
	if tag.RowsAffected() == 0 {
		return nil // processed before
	}
	if err := m.handleEvent(ctx, event); err != nil {
		return err
	}
	return tx.Commit(context.WithoutCancel(ctx))
}

// syncStalePending refreshes online payments that have been pending for over an hour from Stripe (run by the
// billing worker). A bank debit's webhook is normally what completes it; this catches one that never arrived.
// Each payment is asked about at most once an hour.
func (m *module) syncStalePending(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select distinct invoice_id from payments where status = 'pending' and stripe_payment_intent_id is not null
		and created_at < now() - interval '1 hour' and updated_at < now() - interval '1 hour' limit 50`)
	if err != nil {
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || len(ids) == 0 {
		return
	}
	sc, _, err := m.stripeClient(ctx)
	if err != nil {
		return
	}
	for _, id := range ids {
		m.syncPending(ctx, sc, id)
		// A payment Stripe still reports as processing is not changed by applyIntent; mark it asked so the next
		// pass moves on to others.
		_, _ = m.a.DB.Exec(ctx, `update payments set updated_at = now() where invoice_id = $1 and status = 'pending' and stripe_payment_intent_id is not null`, id)
	}
}

func (m *module) handleEvent(ctx context.Context, event *stripe.Event) error {
	if event.Data == nil {
		return nil
	}
	switch event.Type {
	case "payment_intent.succeeded", "payment_intent.processing", "payment_intent.payment_failed", "payment_intent.canceled", "payment_intent.requires_action":
		var pi stripe.PaymentIntent
		if err := json.Unmarshal(event.Data.Raw, &pi); err != nil {
			return err
		}
		return m.applyIntent(ctx, &pi)
	case "setup_intent.succeeded":
		var si stripe.SetupIntent
		if err := json.Unmarshal(event.Data.Raw, &si); err != nil {
			return err
		}
		return m.onSetupIntent(ctx, &si)
	case "charge.refunded":
		var ch stripe.Charge
		if err := json.Unmarshal(event.Data.Raw, &ch); err != nil {
			return err
		}
		if ch.PaymentIntent == nil {
			return nil
		}
		return m.applyRefundTotal(ctx, ch.PaymentIntent.ID, ch.AmountRefunded)
	case "charge.dispute.created":
		var d struct {
			PaymentIntent string `json:"payment_intent"`
			Amount        int64  `json:"amount"`
			Reason        string `json:"reason"`
		}
		if err := json.Unmarshal(event.Data.Raw, &d); err != nil {
			return err
		}
		var clientID int64
		var number string
		if err := m.a.DB.QueryRow(ctx, `select p.client_id, i.prefix || i.number from payments p join invoices i on i.id = p.invoice_id
			where p.stripe_payment_intent_id = $1`, d.PaymentIntent).Scan(&clientID, &number); err == nil {
			m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.dispute", Severity: "error",
				Message: fmt.Sprintf("A payment for invoice %s was disputed (%s). Respond in the Stripe Dashboard.", number, d.Reason)})
		}
	}
	return nil
}

// applyRefundTotal sets how much of a payment has been refunded, given Stripe's running total for the charge
// (which includes any card fee), and recalculates the invoice.
func (m *module) applyRefundTotal(ctx context.Context, intentID string, refundedCents int64) error {
	var invoiceID int64
	err := m.a.DB.QueryRow(ctx, `update payments set
			refunded_amount = least(amount, round(amount * $2::numeric / nullif((amount + fee_amount) * 100, 0), 2)), updated_at = now()
		where stripe_payment_intent_id = $1 returning invoice_id`, intentID, refundedCents).Scan(&invoiceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = m.a.DB.Exec(ctx, `select recalc_invoice($1)`, invoiceID)
	return err
}

// POST /billing/payments/{id}/refund {amount?}: refund all (default) or part of a payment. amount is the part
// of the invoice amount to give back; for a card payment with a fee, the matching share of the fee goes back too.
func (m *module) refundPayment(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Amount json.Number `json:"amount"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	ctx := r.Context()
	var invoiceID int64
	if err := m.a.DB.QueryRow(ctx, `select invoice_id from payments where id = $1`, id).Scan(&invoiceID); err != nil {
		return err
	}
	// Refunds of an invoice's payments take turns: two at once would both see the same remaining amount.
	var out map[string]any
	if err := m.withPaymentLock(ctx, invoiceID, func(ctx context.Context) error {
		var err error
		out, err = m.refundLocked(r.WithContext(ctx), id, in.Amount)
		return err
	}); err != nil {
		return err
	}
	httpx.OK(w, out)
	return nil
}

// refundLocked is refundPayment under the invoice's payment lock.
func (m *module) refundLocked(r *http.Request, id int64, amount json.Number) (map[string]any, error) {
	ctx := r.Context()
	var (
		invoiceID, clientID      int64
		amountC, feeC, refundedC int64
		status                   string
		intentID                 *string
	)
	if err := m.a.DB.QueryRow(ctx, `select invoice_id, client_id, (amount * 100)::bigint, (fee_amount * 100)::bigint, (refunded_amount * 100)::bigint, status, stripe_payment_intent_id
		from payments where id = $1`, id).Scan(&invoiceID, &clientID, &amountC, &feeC, &refundedC, &status, &intentID); err != nil {
		return nil, err
	}
	if status != "succeeded" {
		return nil, httpx.Conflict("only a completed payment can be refunded")
	}
	want := amountC - refundedC
	if s := amount.String(); s != "" {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f <= 0 {
			return nil, httpx.BadRequest("enter a refund amount")
		}
		want = int64(f*100 + 0.5)
	}
	if want <= 0 || want > amountC-refundedC {
		return nil, httpx.BadRequest("the refund is more than what remains of this payment")
	}
	if intentID != nil {
		sc, _, err := m.stripeClient(ctx)
		if err != nil {
			return nil, err
		}
		// Give back the same share of the card fee as of the invoice amount.
		gross := want
		if feeC > 0 {
			gross = want + (feeC*want+amountC/2)/amountC
		}
		params := &stripe.RefundCreateParams{PaymentIntent: stripe.String(*intentID), Amount: stripe.Int64(gross)}
		params.SetIdempotencyKey(fmt.Sprintf("kj-refund-%d-%d-%d", id, refundedC, want))
		if _, err := sc.V1Refunds.Create(ctx, params); err != nil {
			return nil, &httpx.Error{Status: http.StatusBadGateway, Message: stripeMessage(err)}
		}
	}
	var tag pgconn.CommandTag
	var err error
	if intentID != nil {
		// Stripe made the refund. Its charge.refunded webhook sets the true running total and may already have
		// arrived; record at least what was read plus this refund, never less than the webhook wrote.
		tag, err = m.a.DB.Exec(ctx, `update payments set refunded_amount = least(amount, greatest(refunded_amount, ($3 + $2)::numeric / 100)), updated_at = now()
			where id = $1 and status = 'succeeded'`, id, want, refundedC)
	} else {
		// Only if nothing else refunded this payment since it was read: two refunds at once must not both count.
		tag, err = m.a.DB.Exec(ctx, `update payments set refunded_amount = refunded_amount + $2::numeric / 100, updated_at = now()
			where id = $1 and status = 'succeeded' and (refunded_amount * 100)::bigint = $3`, id, want, refundedC)
	}
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, httpx.Conflict("this payment changed while the refund was being made; reload it and check what was refunded")
	}
	if _, err := m.a.DB.Exec(ctx, `select recalc_invoice($1)`, invoiceID); err != nil {
		return nil, err
	}
	m.a.Audit(r, "refund", "payment", id, clientID, "Refunded "+money(want, ""))
	return map[string]any{"ok": true, "refunded_cents": want}, nil
}

// chargeSaved pays an invoice's balance with the client's saved payment method (autopay). userID is the technician who
// started it, 0 for the billing worker.
func (m *module) chargeSaved(ctx context.Context, invoiceID int64, source string, userID int64) (out map[string]any, err error) {
	wait := payLockWait
	if userID == 0 {
		wait = workerPayWait
	}
	err = m.withPaymentLockWait(ctx, wait, invoiceID, func(ctx context.Context) error {
		var e error
		out, e = m.chargeSavedLocked(ctx, invoiceID, source, userID)
		return e
	})
	return out, err
}

func (m *module) chargeSavedLocked(ctx context.Context, invoiceID int64, source string, userID int64) (map[string]any, error) {
	p, err := m.loadPayable(ctx, "i.id = $1", invoiceID)
	if err != nil {
		return nil, err
	}
	if p.Status == "draft" || p.Status == "void" {
		return nil, httpx.Conflict("send the invoice before charging it")
	}
	if err := m.checkPayable(ctx, p); err != nil {
		return nil, err
	}
	if p.AutopayMethod == nil || p.CustomerID == nil {
		return nil, httpx.Conflict("this client has no saved payment method")
	}
	sc, s, err := m.stripeClient(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.recordLost(ctx, sc, p); err != nil {
		return nil, err
	}
	if p, err = m.loadPayable(ctx, "i.id = $1", invoiceID); err != nil {
		return nil, err
	}
	if err := m.checkPayable(ctx, p); err != nil {
		return nil, err
	}
	pm, err := sc.V1PaymentMethods.Retrieve(ctx, *p.AutopayMethod, nil)
	if err != nil {
		return nil, &httpx.Error{Status: http.StatusBadGateway, Message: stripeMessage(err)}
	}
	detail, funding := map[string]any{}, ""
	switch {
	case pm.Card != nil:
		funding = string(pm.Card.Funding)
		detail = map[string]any{"brand": string(pm.Card.Brand), "last4": pm.Card.Last4, "funding": funding}
	case pm.USBankAccount != nil:
		detail = map[string]any{"bank_name": pm.USBankAccount.BankName, "last4": pm.USBankAccount.Last4}
	}
	c, err := s.price(p.BalanceCents, string(pm.Type), funding, detail, p.FeeExempt)
	if err != nil {
		return nil, err
	}
	params := &stripe.PaymentIntentCreateParams{
		Amount: stripe.Int64(c.Total), Currency: stripe.String(p.Currency), Customer: stripe.String(*p.CustomerID),
		PaymentMethod: stripe.String(pm.ID), OffSession: stripe.Bool(true), Confirm: stripe.Bool(true),
		Description: stripe.String("Invoice " + p.Number), Metadata: intentMetadata(p, c, "autopay", false),
	}
	params.AddExpand("latest_charge")
	// The same attempt is never charged twice, but a new card, or a new try after a recorded decline, is a new attempt.
	var tries int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from payments where invoice_id = $1 and status in ('failed','canceled')`, p.ID).Scan(&tries); err != nil {
		return nil, err
	}
	params.SetIdempotencyKey(fmt.Sprintf("kj-autopay-%d-%d-%s-%d", p.ID, p.BalanceCents, pm.ID, tries))
	pi, err := sc.V1PaymentIntents.Create(ctx, params)
	if err != nil {
		var se *stripe.Error
		if errors.As(err, &se) && se.PaymentIntent != nil {
			_ = m.applyIntent(ctx, se.PaymentIntent)
		}
		return nil, &httpx.Error{Status: http.StatusPaymentRequired, Message: stripeMessage(err)}
	}
	if err := m.applyIntent(ctx, pi); err != nil {
		return nil, err
	}
	if userID != 0 {
		// A charge a technician started is theirs; the billing worker's charges stay unattributed.
		if _, err := m.a.DB.Exec(ctx, `update payments set created_by = $2 where stripe_payment_intent_id = $1 and created_by is null`, pi.ID, userID); err != nil {
			return nil, err
		}
	}
	return map[string]any{"status": string(pi.Status), "total_cents": c.Total, "fee_cents": c.Fee, "method": c.Method}, nil
}

// DELETE /billing/clients/{id}/autopay: forget the client's saved payment method (and detach it at Stripe).
func (m *module) clearAutopay(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var pmID *string
	if err := m.a.DB.QueryRow(r.Context(), `select autopay_method_id from clients where id = $1`, id).Scan(&pmID); err != nil {
		return err
	}
	if pmID != nil {
		if sc, _, err := m.stripeClient(r.Context()); err == nil {
			if _, err := sc.V1PaymentMethods.Detach(r.Context(), *pmID, nil); err != nil {
				slog.Warn("detach payment method", "client", id, "err", stripeMessage(err))
			}
		}
	}
	if _, err := m.a.DB.Exec(r.Context(), `update clients set autopay_method_id = null, autopay_method = null where id = $1`, id); err != nil {
		return err
	}
	_, _ = m.a.DB.Exec(r.Context(), `update recurring_invoices set autopay = false where client_id = $1`, id)
	m.a.Audit(r, "delete", "autopay_method", id, id, "Removed the saved payment method")
	_ = auth.From
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}
