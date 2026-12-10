package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/stripe/stripe-go/v87"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// Saving a payment method outside a payment, for the client portal: a Stripe SetupIntent collects a card or bank
// account (in Stripe's Payment Element; card and bank details never reach this server) and it becomes the
// client's saved method, the one autopay charges.

// PaymentSetup is what the client portal shows about paying online.
type PaymentSetup struct {
	Enabled        bool           `json:"enabled"`         // online payments are set up and accept a card or bank account
	Methods        []string       `json:"methods"`         // card, us_bank_account
	Saved          map[string]any `json:"saved"`           // {type: card|ach, brand, last4, funding, bank_name}; nil when none
	Autopay        bool           `json:"autopay"`         // recurring invoices or agreements charge it automatically
	FeeNote        string         `json:"fee_note"`        // card processing fee, when it is passed on
	CardFee        bool           `json:"card_fee"`        // a card processing fee applies to this client
	PublishableKey string         `json:"publishable_key"` // for Stripe.js
	TestMode       bool           `json:"test_mode"`
}

// FeeNote explains the card processing fee a client pays, or "" when none is passed on.
func (s Settings) FeeNote(exempt bool) string {
	if !s.CardEnabled || !s.CardFeeEnabled || exempt || (s.CardFeePercent <= 0 && s.CardFeeFixed <= 0) {
		return ""
	}
	var parts []string
	if s.CardFeePercent > 0 {
		parts = append(parts, strconv.FormatFloat(s.CardFeePercent, 'f', -1, 64)+"%")
	}
	if s.CardFeeFixed > 0 {
		parts = append(parts, money(int64(s.CardFeeFixed*100+0.5), s.Currency))
	}
	note := "Card payments include a processing fee of " + strings.Join(parts, " + ")
	if s.CardFeeCreditOnly {
		note += " on credit cards; debit and prepaid cards have no fee"
	}
	note += "."
	if s.ACHEnabled {
		note += " Bank account (ACH) payments have no processing fee."
	}
	return note
}

// OnlinePaymentsReady reports whether Stripe is set up and accepts a card or bank account, so clients can pay
// and save payment methods online.
func OnlinePaymentsReady(ctx context.Context, a *app.App) bool {
	s, err := (&module{a: a}).settings(ctx)
	if err != nil || s.StripePublishableKey == "" || len(s.methods()) == 0 {
		return false
	}
	secret, _ := a.GetSecret(ctx, "stripe.secret_key")
	return secret != ""
}

// PortalPaymentSetup returns the client's online payment options and saved method.
func PortalPaymentSetup(ctx context.Context, a *app.App, clientID int64) (*PaymentSetup, error) {
	m := &module{a: a}
	s, err := m.settings(ctx)
	if err != nil {
		return nil, err
	}
	secret, _ := a.GetSecret(ctx, "stripe.secret_key")
	out := &PaymentSetup{Methods: s.methods(), PublishableKey: s.StripePublishableKey, TestMode: strings.Contains(s.StripePublishableKey, "_test_")}
	out.Enabled = secret != "" && s.StripePublishableKey != "" && len(out.Methods) > 0
	if out.Methods == nil {
		out.Methods = []string{}
	}
	var exempt bool
	var saved []byte
	if err := a.DB.QueryRow(ctx, `select card_fee_exempt, autopay_method from clients where id = $1`, clientID).Scan(&exempt, &saved); err != nil {
		return nil, err
	}
	if len(saved) > 0 {
		_ = json.Unmarshal(saved, &out.Saved)
	}
	out.FeeNote = s.FeeNote(exempt)
	out.CardFee = out.FeeNote != ""
	_ = a.DB.QueryRow(ctx, `select exists(select 1 from recurring_invoices where client_id = $1 and autopay)
		or exists(select 1 from agreements where client_id = $1 and autopay and status = 'active')`, clientID).Scan(&out.Autopay)
	return out, nil
}

// PortalStartSetup creates a SetupIntent for the client and returns its client secret for Stripe.js.
func PortalStartSetup(ctx context.Context, a *app.App, clientID int64, contactName string) (string, error) {
	m := &module{a: a}
	sc, s, err := m.stripeClient(ctx)
	if err != nil {
		return "", err
	}
	if len(s.methods()) == 0 {
		return "", httpx.BadRequest("online payments are turned off")
	}
	p := &payable{ClientID: clientID}
	if err := a.DB.QueryRow(ctx, `select name, stripe_customer_id, billing_email::text from clients where id = $1`, clientID).
		Scan(&p.ClientName, &p.CustomerID, &p.BillingEmail); err != nil {
		return "", err
	}
	cust, err := m.ensureCustomer(ctx, sc, p)
	if err != nil {
		return "", unavailable("create the Stripe customer", clientID, err)
	}
	params := &stripe.SetupIntentCreateParams{
		Customer:                  stripe.String(cust),
		AllowedPaymentMethodTypes: stripe.StringSlice(s.methods()),
		Usage:                     stripe.String("off_session"),
		Metadata: map[string]string{"kajigger_client_id": strconv.FormatInt(clientID, 10), "kajigger_purpose": "portal_payment_method",
			"saved_by": contactName},
	}
	if s.ACHEnabled {
		params.PaymentMethodOptions = &stripe.SetupIntentCreatePaymentMethodOptionsParams{
			USBankAccount: &stripe.SetupIntentCreatePaymentMethodOptionsUSBankAccountParams{
				VerificationMethod: stripe.String("automatic"),
				FinancialConnections: &stripe.SetupIntentCreatePaymentMethodOptionsUSBankAccountFinancialConnectionsParams{
					Permissions: stripe.StringSlice([]string{"payment_method"}),
				},
			},
		}
	}
	si, err := sc.V1SetupIntents.Create(ctx, params)
	if err != nil {
		return "", unavailable("start saving a payment method", clientID, err)
	}
	return si.ClientSecret, nil
}

// unavailable logs a Stripe problem for the MSP and gives the client a plain message (Stripe's own can name keys
// and account settings).
func unavailable(what string, clientID int64, err error) error {
	slog.Warn("client portal payment method: "+what, "client", clientID, "err", stripeMessage(err))
	return &httpx.Error{Status: http.StatusBadGateway, Message: "online payments are not available right now; please contact us"}
}

// PortalFinishSetup saves the payment method of a confirmed SetupIntent as the client's saved method. A bank
// account that still needs micro-deposit verification is saved when Stripe reports it verified (webhook).
func PortalFinishSetup(ctx context.Context, a *app.App, clientID int64, setupIntentID string) (string, error) {
	m := &module{a: a}
	sc, _, err := m.stripeClient(ctx)
	if err != nil {
		return "", err
	}
	params := &stripe.SetupIntentRetrieveParams{}
	params.AddExpand("payment_method")
	si, err := sc.V1SetupIntents.Retrieve(ctx, setupIntentID, params)
	if err != nil {
		return "", unavailable("read the saved payment method", clientID, err)
	}
	if si.Metadata["kajigger_client_id"] != strconv.FormatInt(clientID, 10) {
		return "", httpx.NotFound("setup")
	}
	switch si.Status {
	case stripe.SetupIntentStatusSucceeded:
		return "saved", m.savePaymentMethod(ctx, sc, clientID, si.PaymentMethod, si.Metadata["saved_by"])
	case stripe.SetupIntentStatusProcessing, stripe.SetupIntentStatusRequiresAction:
		return "verifying", nil
	default:
		return "", httpx.BadRequest("the payment method was not confirmed; try again")
	}
}

// savePaymentMethod makes pm the client's saved method and detaches the one it replaces.
func (m *module) savePaymentMethod(ctx context.Context, sc *stripe.Client, clientID int64, pm *stripe.PaymentMethod, savedBy string) error {
	if pm == nil || pm.ID == "" {
		return errors.New("the setup has no payment method")
	}
	detail := map[string]any{}
	label := ""
	switch {
	case pm.Card != nil:
		detail = map[string]any{"type": "card", "brand": string(pm.Card.Brand), "last4": pm.Card.Last4, "funding": string(pm.Card.Funding)}
		label = fmt.Sprintf("%s card ending %s", strings.ToUpper(string(pm.Card.Brand)), pm.Card.Last4)
	case pm.USBankAccount != nil:
		detail = map[string]any{"type": "ach", "bank_name": pm.USBankAccount.BankName, "last4": pm.USBankAccount.Last4}
		label = fmt.Sprintf("bank account ending %s", pm.USBankAccount.Last4)
	default:
		return errors.New("that payment method type is not accepted")
	}
	var old *string
	if err := m.a.DB.QueryRow(ctx, `select autopay_method_id from clients where id = $1`, clientID).Scan(&old); err != nil {
		return err
	}
	dj, _ := json.Marshal(detail)
	if _, err := m.a.DB.Exec(ctx, `update clients set autopay_method_id = $2, autopay_method = $3::text::jsonb where id = $1`, clientID, pm.ID, string(dj)); err != nil {
		return err
	}
	if old != nil && *old != "" && *old != pm.ID && sc != nil {
		if _, err := sc.V1PaymentMethods.Detach(ctx, *old, nil); err != nil {
			slog.Warn("detach the replaced payment method", "client", clientID, "err", stripeMessage(err))
		}
	}
	msg := "Saved a " + label + " for payments"
	if savedBy != "" {
		msg += " in the client portal (" + savedBy + ")"
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.method_saved", Severity: "success", Message: msg})
	return nil
}

// PortalRemoveMethod forgets the client's saved payment method and turns off autopay that relied on it.
func PortalRemoveMethod(ctx context.Context, a *app.App, clientID int64, removedBy string) error {
	m := &module{a: a}
	var pmID *string
	err := a.DB.QueryRow(ctx, `select autopay_method_id from clients where id = $1`, clientID).Scan(&pmID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && pmID == nil) {
		return nil
	}
	if err != nil {
		return err
	}
	if sc, _, err := m.stripeClient(ctx); err == nil {
		if _, err := sc.V1PaymentMethods.Detach(ctx, *pmID, nil); err != nil {
			slog.Warn("detach payment method", "client", clientID, "err", stripeMessage(err))
		}
	}
	if _, err := a.DB.Exec(ctx, `update clients set autopay_method_id = null, autopay_method = null where id = $1`, clientID); err != nil {
		return err
	}
	_, _ = a.DB.Exec(ctx, `update recurring_invoices set autopay = false where client_id = $1`, clientID)
	_, _ = a.DB.Exec(ctx, `update agreements set autopay = false where client_id = $1`, clientID)
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, Kind: "billing.method_removed", Severity: "warning",
		Message: "Removed the saved payment method in the client portal (" + removedBy + "); automatic payments are off"})
	return nil
}

// onSetupIntent saves a portal payment method that Stripe verified later (a bank account verified by micro-deposits).
func (m *module) onSetupIntent(ctx context.Context, si *stripe.SetupIntent) error {
	if si.Metadata["kajigger_purpose"] != "portal_payment_method" || si.Status != stripe.SetupIntentStatusSucceeded {
		return nil
	}
	clientID, err := strconv.ParseInt(si.Metadata["kajigger_client_id"], 10, 64)
	if err != nil || si.PaymentMethod == nil {
		return nil
	}
	var current *string
	if err := m.a.DB.QueryRow(ctx, `select autopay_method_id from clients where id = $1`, clientID).Scan(&current); err != nil {
		return nil
	}
	if current != nil && *current == si.PaymentMethod.ID {
		return nil
	}
	sc, _, err := m.stripeClient(ctx)
	if err != nil {
		return err
	}
	pm, err := sc.V1PaymentMethods.Retrieve(ctx, si.PaymentMethod.ID, nil)
	if err != nil {
		return err
	}
	return m.savePaymentMethod(ctx, sc, clientID, pm, si.Metadata["saved_by"])
}
