package billing

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stripe/stripe-go/v87"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// The public invoice page is reached with an unguessable key in the URL, as with any emailed invoice link.
// These handlers reveal only that one invoice and accept only payments toward it.

// GET /public/invoices/{key}
func (m *module) publicInvoice(w http.ResponseWriter, r *http.Request) error {
	key := chi.URLParam(r, "key")
	if len(key) < 30 {
		return httpx.NotFound("invoice")
	}
	ctx := r.Context()
	p, err := m.loadPayable(ctx, "i.public_key = $1", key)
	if err != nil {
		return err
	}
	if p.Status == "draft" {
		return httpx.NotFound("invoice")
	}
	// A technician previewing the link does not count as the client viewing it.
	if auth.From(ctx) == nil && p.Status == "sent" {
		_, _ = m.a.DB.Exec(ctx, `update invoices set status = 'viewed', viewed_at = coalesce(viewed_at, now()) where id = $1 and status = 'sent'`, p.ID)
	}
	inv, err := m.a.QueryMap(ctx, `select i.prefix || i.number as number, i.status, i.issue_date, i.due_date, i.currency, i.notes, i.subtotal, i.tax_total, i.total,
			i.amount_paid, (i.total - i.amount_paid) as balance, ((i.total - i.amount_paid) * 100)::bigint as balance_cents,
			(i.status in ('sent','viewed','partial') and i.due_date < current_date) as overdue,
			c.name as client_name, c.address as client_address, c.city as client_city, c.state as client_state, c.postal_code as client_postal_code,
			c.payment_terms as client_terms
		from invoices i join clients c on c.id = i.client_id where i.id = $1`, p.ID)
	if err != nil {
		return err
	}
	items, err := m.a.QueryMaps(ctx, `select description, quantity, unit_price, amount, tax_percent, tax_amount,
		(select pr.unit from products pr where pr.id = it.product_id) as unit from invoice_items it where invoice_id = $1 order by position, id`, p.ID)
	if err != nil {
		return err
	}
	payments, err := m.a.QueryMaps(ctx, `select amount, fee_amount, refunded_amount, method, status, paid_at, method_detail, failure_message
		from payments where invoice_id = $1 and status in ('succeeded','pending') order by paid_at`, p.ID)
	if err != nil {
		return err
	}
	company := map[string]any{}
	_, _ = m.a.GetSetting(ctx, "company", &company)
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	pay := map[string]any{"enabled": false}
	if sk, _ := m.a.GetSecret(ctx, "stripe.secret_key"); sk != "" && s.StripePublishableKey != "" && len(s.methods()) > 0 {
		pay = map[string]any{
			"enabled": true, "publishable_key": s.StripePublishableKey, "methods": s.methods(), "test_mode": strings.Contains(s.StripePublishableKey, "_test_"),
			"fee": map[string]any{"enabled": s.CardFeeEnabled && !p.FeeExempt && s.CardEnabled, "percent": s.CardFeePercent, "fixed": s.CardFeeFixed, "credit_only": s.CardFeeCreditOnly},
		}
	}
	// The client's own terms text, when it has one, replaces the default.
	terms := s.PaymentTerms
	if t, _ := inv["client_terms"].(string); strings.TrimSpace(t) != "" {
		terms = t
	}
	delete(inv, "client_terms")
	httpx.OK(w, map[string]any{
		"invoice": inv, "items": items, "payments": payments, "pay": pay,
		"company": map[string]any{"name": company["name"], "phone": company["phone"], "email": company["email"], "website": company["website"], "address": company["address"],
			"logo_url": m.a.LogoURL(ctx)},
		"footer": s.InvoiceFooter, "terms": terms,
	})
	return nil
}

// checkToken refuses anything that cannot be a Stripe confirmation token.
func checkToken(tokenID string) error {
	if !strings.HasPrefix(tokenID, "ctoken_") || len(tokenID) > 200 {
		return httpx.BadRequest("confirmation_token is required")
	}
	return nil
}

// tokenCharge prices a payment for the method held in a Stripe confirmation token.
func (m *module) tokenCharge(r *http.Request, tokenID string) (*payable, *stripe.Client, *stripe.ConfirmationToken, charge, Settings, error) {
	ctx := r.Context()
	var zero charge
	if err := checkToken(tokenID); err != nil {
		return nil, nil, nil, zero, Settings{}, err
	}
	p, err := m.loadPayable(ctx, "i.public_key = $1", chi.URLParam(r, "key"))
	if err != nil {
		return nil, nil, nil, zero, Settings{}, err
	}
	sc, s, err := m.stripeClient(ctx)
	if err != nil {
		return nil, nil, nil, zero, s, err
	}
	// Bring any in-flight payment up to date first, so an abandoned attempt does not block a new one, and record one whose
	// answer was lost, so it is not made again.
	m.syncPending(ctx, sc, p.ID)
	if err := m.recordLost(ctx, sc, p); err != nil {
		return nil, nil, nil, zero, s, err
	}
	if p, err = m.loadPayable(ctx, "i.id = $1", p.ID); err != nil {
		return nil, nil, nil, zero, s, err
	}
	if err := m.checkPayable(ctx, p); err != nil {
		return nil, nil, nil, zero, s, err
	}
	ct, err := sc.V1ConfirmationTokens.Retrieve(ctx, tokenID, nil)
	if err != nil {
		return nil, nil, nil, zero, s, &httpx.Error{Status: http.StatusBadGateway, Message: stripeMessage(err)}
	}
	pv := ct.PaymentMethodPreview
	if pv == nil {
		return nil, nil, nil, zero, s, httpx.BadRequest("that payment method could not be read")
	}
	detail, funding := map[string]any{}, ""
	switch {
	case pv.Card != nil:
		funding = pv.Card.Funding
		detail = map[string]any{"brand": pv.Card.Brand, "last4": pv.Card.Last4, "funding": funding}
	case pv.USBankAccount != nil:
		detail = map[string]any{"bank_name": pv.USBankAccount.BankName, "last4": pv.USBankAccount.Last4}
	}
	c, err := s.price(p.BalanceCents, string(pv.Type), funding, detail, p.FeeExempt)
	return p, sc, ct, c, s, err
}

// POST /public/invoices/{key}/quote {confirmation_token}: what paying with this method will cost, including
// any card fee, so the payer can agree before being charged.
func (m *module) publicQuote(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ConfirmationToken string `json:"confirmation_token"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	_, _, _, c, _, err := m.tokenCharge(r, in.ConfirmationToken)
	if err != nil {
		return err
	}
	httpx.OK(w, c)
	return nil
}

// POST /public/invoices/{key}/pay {confirmation_token, expected_total_cents, save}: charge the method.
// The total is recomputed here; the request only proceeds when it matches what the payer was shown.
func (m *module) publicPay(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ConfirmationToken  string `json:"confirmation_token"`
		ExpectedTotalCents int64  `json:"expected_total_cents"`
		Save               bool   `json:"save"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	// What can be refused without the lock is refused before it; tokenCharge checks again under the lock.
	if err := checkToken(in.ConfirmationToken); err != nil {
		return err
	}
	p, err := m.loadPayable(r.Context(), "i.public_key = $1", chi.URLParam(r, "key"))
	if err != nil {
		return err
	}
	if err := p.open(); err != nil {
		return err
	}
	if _, _, err := m.stripeClient(r.Context()); err != nil {
		return err
	}
	return m.withPaymentLock(r.Context(), p.ID, func(ctx context.Context) error {
		return m.publicPayLocked(w, r.WithContext(ctx), in.ConfirmationToken, in.ExpectedTotalCents, in.Save)
	})
}

func (m *module) publicPayLocked(w http.ResponseWriter, r *http.Request, token string, expectedTotal int64, wantSave bool) error {
	in := struct {
		ExpectedTotalCents int64
		Save               bool
	}{expectedTotal, wantSave}
	ctx := r.Context()
	p, sc, ct, c, s, err := m.tokenCharge(r, token)
	if err != nil {
		return err
	}
	if in.ExpectedTotalCents != c.Total {
		httpx.JSON(w, http.StatusConflict, map[string]any{"error": "the amount changed; review the new total", "code": "amount_changed", "quote": c})
		return nil
	}
	customerID, err := m.ensureCustomer(ctx, sc, p)
	if err != nil {
		return &httpx.Error{Status: http.StatusBadGateway, Message: stripeMessage(err)}
	}
	// Stripe.js records the "save for future use" choice on the token; only set it here when it did not.
	save := in.Save || ct.SetupFutureUsage == "off_session"
	params := &stripe.PaymentIntentCreateParams{
		Amount: stripe.Int64(c.Total), Currency: stripe.String(p.Currency), Customer: stripe.String(customerID),
		Confirm: stripe.Bool(true), ConfirmationToken: stripe.String(ct.ID), ReturnURL: stripe.String(m.publicURL(p.Key)),
		Description: stripe.String("Invoice " + p.Number), Metadata: intentMetadata(p, c, "online", save),
		AllowedPaymentMethodTypes: stripe.StringSlice(s.methods()),
	}
	if in.Save && ct.SetupFutureUsage == "" {
		params.SetupFutureUsage = stripe.String("off_session")
	}
	params.AddExpand("latest_charge")
	params.SetIdempotencyKey("kj-pay-" + ct.ID)
	pi, err := sc.V1PaymentIntents.Create(ctx, params)
	if err != nil {
		var se *stripe.Error
		if errors.As(err, &se) && se.PaymentIntent != nil {
			_ = m.applyIntent(ctx, se.PaymentIntent)
		}
		return &httpx.Error{Status: http.StatusPaymentRequired, Code: "payment_failed", Message: stripeMessage(err)}
	}
	if err := m.applyIntent(ctx, pi); err != nil {
		return err
	}
	out := map[string]any{"status": "failed", "total_cents": c.Total, "fee_cents": c.Fee}
	switch pi.Status {
	case stripe.PaymentIntentStatusSucceeded:
		out["status"] = "succeeded"
	case stripe.PaymentIntentStatusProcessing:
		out["status"] = "processing" // ACH: the bank debit takes a few business days
	case stripe.PaymentIntentStatusRequiresAction:
		out["status"] = "requires_action" // 3-D Secure or bank verification, finished by Stripe.js
		out["client_secret"] = pi.ClientSecret
	default:
		if pi.LastPaymentError != nil {
			out["message"] = pi.LastPaymentError.Msg
		}
	}
	httpx.OK(w, out)
	return nil
}

// recordLost records payments of an invoice that Stripe made and this server does not know, because the server stopped or
// the connection broke before Stripe's answer arrived. The webhook does the same, but it can be late or not set up.
func (m *module) recordLost(ctx context.Context, sc *stripe.Client, p *payable) error {
	if p.CustomerID == nil || *p.CustomerID == "" {
		return nil // every online payment has a customer, stored before it is made
	}
	var since time.Time
	var known []string
	if err := m.a.DB.QueryRow(ctx, `select i.created_at, (select coalesce(array_agg(y.stripe_payment_intent_id), '{}') from payments y
			where y.invoice_id = i.id and y.stripe_payment_intent_id is not null) from invoices i where i.id = $1`, p.ID).Scan(&since, &known); err != nil {
		return err
	}
	// Not older than the invoice (the two clocks can differ a little): after a backup is restored, invoice IDs are given again.
	params := &stripe.PaymentIntentListParams{Customer: p.CustomerID, CreatedRange: &stripe.RangeQueryParams{GreaterThanOrEqual: since.Add(-10 * time.Minute).Unix()}}
	params.Limit = stripe.Int64(100)
	params.AddExpand("data.latest_charge")
	for pi, err := range sc.V1PaymentIntents.List(ctx, params).All(ctx) {
		if err != nil {
			return &httpx.Error{Status: http.StatusBadGateway, Message: stripeMessage(err)}
		}
		if pi.Metadata["kajigger_invoice_id"] != strconv.FormatInt(p.ID, 10) || slices.Contains(known, pi.ID) ||
			(pi.Status != stripe.PaymentIntentStatusSucceeded && pi.Status != stripe.PaymentIntentStatusProcessing) {
			continue
		}
		if err := m.applyIntent(ctx, pi); err != nil {
			return err
		}
		if pi.LatestCharge != nil && pi.LatestCharge.AmountRefunded > 0 {
			if err := m.applyRefundTotal(ctx, pi.ID, pi.LatestCharge.AmountRefunded); err != nil {
				return err
			}
		}
	}
	return nil
}

// syncPending refreshes pending online payments for an invoice from Stripe. It covers the gap when a webhook
// is late or not configured, and cancels attempts the payer abandoned mid-verification (3-D Secure) after
// 15 minutes so they can try again.
func (m *module) syncPending(ctx context.Context, sc *stripe.Client, invoiceID int64) {
	rows, err := m.a.DB.Query(ctx, `select stripe_payment_intent_id from payments
		where invoice_id = $1 and status = 'pending' and stripe_payment_intent_id is not null limit 10`, invoiceID)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		params := &stripe.PaymentIntentRetrieveParams{}
		params.AddExpand("latest_charge")
		pi, err := sc.V1PaymentIntents.Retrieve(ctx, id, params)
		if err != nil {
			slog.Warn("refresh payment from Stripe", "err", stripeMessage(err))
			continue
		}
		stale := time.Since(time.Unix(pi.Created, 0)) > 15*time.Minute
		if stale && (pi.Status == stripe.PaymentIntentStatusRequiresAction || pi.Status == stripe.PaymentIntentStatusRequiresConfirmation) {
			if canceled, err := sc.V1PaymentIntents.Cancel(ctx, id, nil); err == nil {
				pi = canceled
			}
		}
		if err := m.applyIntent(ctx, pi); err != nil {
			slog.Warn("apply payment state", "err", err)
		}
	}
}

// POST /public/invoices/{key}/sync: refresh this invoice's in-flight payments from Stripe (called by the page
// after the payer returns from bank or card verification).
func (m *module) publicSync(w http.ResponseWriter, r *http.Request) error {
	p, err := m.loadPayable(r.Context(), "i.public_key = $1", chi.URLParam(r, "key"))
	if err != nil {
		return err
	}
	if sc, _, err := m.stripeClient(r.Context()); err == nil {
		m.syncPending(r.Context(), sc, p.ID)
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}
