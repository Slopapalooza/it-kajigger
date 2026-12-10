// Package billing implements products, invoices, payments, recurring invoices, and Stripe payments
// (cards and ACH) with an optional card processing fee passed on to the client.
package billing

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/crud"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

type module struct{ a *app.App }

// Settings is the "billing" setting. Stripe's secret (restricted) key and webhook signing secret are sealed
// secrets ("stripe.secret_key", "stripe.webhook_secret") and are never returned.
type Settings struct {
	Currency       string `json:"currency"`         // ISO code, lowercase; default usd
	InvoicePrefix  string `json:"invoice_prefix"`   // default INV-
	NetDays        int    `json:"net_days"`         // default payment terms
	InvoiceFooter  string `json:"invoice_footer"`   // printed at the bottom of every invoice
	PaymentTerms   string `json:"payment_terms"`    // free text shown on the invoice
	CardEnabled    bool   `json:"card_enabled"`     // accept cards online
	ACHEnabled     bool   `json:"ach_enabled"`      // accept ACH direct debit online
	CardFeeEnabled bool   `json:"card_fee_enabled"` // pass card processing fees on to the client
	// Fee = percent of the amount paid + a fixed amount. Applies to card payments only, never ACH.
	CardFeePercent float64 `json:"card_fee_percent"`
	CardFeeFixed   float64 `json:"card_fee_fixed"`
	// CardFeeCreditOnly charges the fee on credit cards only (debit and prepaid cards pay no fee).
	CardFeeCreditOnly    bool   `json:"card_fee_credit_only"`
	StripePublishableKey string `json:"stripe_publishable_key"`

	// Time and materials.
	DefaultHourlyRate float64 `json:"default_hourly_rate"`    // used when a client has no hourly rate of its own
	TimeIncrement     int     `json:"time_increment_minutes"` // bill time rounded up to this many minutes per ticket; 0 = exact
	LaborTaxRateID    *int64  `json:"labor_tax_rate_id"`      // tax rate for time lines; null = labor is not taxed
	// MaterialsBillOn is when a material becomes ready to bill: "received" (received or used) or "ordered".
	MaterialsBillOn string `json:"materials_bill_on"`
	// MaterialMarkupPercent prices a material that has a cost but no price: cost plus this percentage.
	MaterialMarkupPercent float64 `json:"material_markup_percent"`
	PurchasePrefix        string  `json:"purchase_prefix"` // default PO-

	// Quotes.
	QuotePrefix    string `json:"quote_prefix"`     // default Q-
	QuoteValidDays int    `json:"quote_valid_days"` // a new quote's "valid until" is this many days out; 0 = no end date
}

func (s Settings) markupText() string {
	return strconv.FormatFloat(s.MaterialMarkupPercent, 'f', 4, 64)
}

func defaultSettings() Settings {
	return Settings{Currency: "usd", InvoicePrefix: "INV-", NetDays: 30, CardEnabled: true, ACHEnabled: true,
		CardFeePercent: 2.9, CardFeeFixed: 0.30, CardFeeCreditOnly: true, MaterialsBillOn: "received", PurchasePrefix: "PO-",
		QuotePrefix: "Q-", QuoteValidDays: 30}
}

func (m *module) settings(ctx context.Context) (Settings, error) {
	s := defaultSettings()
	_, err := m.a.GetSetting(ctx, "billing", &s)
	if s.Currency == "" {
		s.Currency = "usd"
	}
	if s.MaterialsBillOn != "ordered" {
		s.MaterialsBillOn = "received"
	}
	return s, err
}

// cardFeeCents returns the fee for paying base (in cents) with a card of the given funding type.
func (s Settings) cardFeeCents(base int64, funding string, clientExempt bool) int64 {
	if !s.CardFeeEnabled || clientExempt || base <= 0 {
		return 0
	}
	if s.CardFeeCreditOnly && funding != "credit" {
		return 0
	}
	bp := int64(s.CardFeePercent*100 + 0.5) // basis points
	fixed := int64(s.CardFeeFixed*100 + 0.5)
	return (base*bp+5000)/10000 + fixed
}

// Mount registers billing routes. pub needs no sign-in (the public invoice page and the Stripe webhook).
//
// Routes in msp (and pubMSP) exist only in MSP mode: invoicing, quotes, agreements, payments, and client billing
// answer 404 "msp_only" in single company mode. Purchasing (purchases, their payment methods, reading the product
// catalog) and the shared settings (currency, outgoing email) work in both modes.
func Mount(pub, priv chi.Router, a *app.App) {
	m := &module{a: a}
	h := httpx.H
	admin := priv.With(auth.RequireAdmin)
	adminMSP := admin.With(a.RequireMSP)
	pubMSP := pub.With(a.RequireMSP)

	priv.Route("/billing", func(r chi.Router) {
		msp := r.With(a.RequireMSP)
		r.Get("/settings", h(m.getSettings))
		r.Get("/summary", h(m.summary)) // counts; the Purchases page shows its purchasing ones in both modes
		// The product catalog feeds purchase lines in both modes; changing it is for MSP mode (Products page).
		r.Route("/products", func(p chi.Router) {
			p.Use(mspWrites(a))
			products.Mount(p, a)
		})
		msp.Route("/tax-rates", func(p chi.Router) { taxRates.Mount(p, a) })

		msp.Get("/invoices", h(m.listInvoices))
		msp.Post("/invoices", h(m.createInvoice))
		msp.Get("/invoices/{id}", h(m.getInvoice))
		msp.Patch("/invoices/{id}", h(m.updateInvoice))
		msp.Delete("/invoices/{id}", h(m.deleteInvoice))
		for _, action := range []string{"send", "void", "reopen", "duplicate", "charge"} {
			msp.Post("/invoices/{id}/"+action, h(m.invoiceAction(action)))
		}
		msp.Post("/invoices/{id}/payments", h(m.recordPayment))

		msp.Get("/payments", h(m.listPayments))
		msp.Delete("/payments/{id}", h(m.deletePayment))
		msp.Post("/payments/{id}/refund", h(m.refundPayment))

		msp.Get("/unbilled", h(m.listUnbilled))
		msp.Post("/unbilled/invoice", h(m.invoiceUnbilled))

		// Ticket materials (parts billed to the client).
		msp.Get("/materials", h(m.listMaterials))
		msp.Post("/materials", h(m.createMaterial))
		msp.Patch("/materials/{id}", h(m.updateMaterial))
		msp.Delete("/materials/{id}", h(m.deleteMaterial))

		r.Route("/purchase-payment-methods", func(p chi.Router) { purchasePaymentMethods.Mount(p, a) })
		r.Get("/purchases", h(m.listPurchases))
		r.Post("/purchases", h(m.createPurchase))
		r.Get("/purchases/{id}", h(m.getPurchase))
		r.Patch("/purchases/{id}", h(m.updatePurchase))
		r.Delete("/purchases/{id}", h(m.deletePurchase))
		for _, action := range []string{"order", "receive", "cancel", "reopen"} {
			r.Post("/purchases/{id}/"+action, h(m.purchaseAction(action)))
		}

		msp.Get("/clients/{id}", h(m.clientProfile))
		msp.Patch("/clients/{id}/auto-billing", h(m.putAutoBilling))
		msp.Post("/clients/{id}/sweep", h(m.sweepClient))

		msp.Route("/agreements", m.agreementRoutes)
		msp.Route("/quotes", m.quoteRoutes)
		msp.Get("/recurring", h(m.listRecurring))
		msp.Post("/recurring", h(m.saveRecurring))
		msp.Get("/recurring/{id}", h(m.getRecurring))
		msp.Patch("/recurring/{id}", h(m.saveRecurring))
		msp.Delete("/recurring/{id}", h(m.deleteRecurring))
		msp.Post("/recurring/{id}/run", h(m.runRecurringNow))

		msp.Delete("/clients/{id}/autopay", h(m.clearAutopay))
	})
	admin.Put("/billing/settings", h(m.putSettings))
	adminMSP.Post("/billing/stripe/test", h(m.testStripe))
	adminMSP.Post("/billing/auto-billing/run", h(m.runAutoBilling))
	admin.Get("/settings-mail", h(m.getMail))
	admin.Put("/settings-mail", h(m.putMail))
	admin.Post("/settings-mail/test", h(m.testMail))

	m.mountPublicQuotes(pubMSP)
	pubMSP.Get("/public/invoices/{key}", h(m.publicInvoice))
	pubMSP.Post("/public/invoices/{key}/quote", h(m.publicQuote))
	pubMSP.Post("/public/invoices/{key}/pay", h(m.publicPay))
	pubMSP.Post("/public/invoices/{key}/sync", h(m.publicSync))
	// Not guarded: a payment started before a switch to single company mode is still recorded when Stripe reports it.
	pub.Post("/stripe/webhook", m.stripeWebhook)
}

// mspWrites lets reads through in both modes and changes only in MSP mode.
func mspWrites(a *app.App) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		guarded := a.RequireMSP(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				next.ServeHTTP(w, r)
				return
			}
			guarded.ServeHTTP(w, r)
		})
	}
}

// StartWorkers launches the recurring invoice generator and automatic billing.
func StartWorkers(ctx context.Context, a *app.App) { go (&module{a: a}).runWorker(ctx) }

var products = &crud.Resource{
	Table: "products", Label: "product", SoftDelete: true, Sort: "t.name", Search: []string{"t.name", "t.description", "t.category", "t.sku"},
	Fields: []crud.Field{{Name: "name", Required: true}, {Name: "description"}, {Name: "category"}, {Name: "unit"},
		{Name: "unit_price", Kind: crud.Numeric}, {Name: "taxable", Kind: crud.Bool}, {Name: "tax_rate_id", Kind: crud.Int},
		{Name: "kind"}, {Name: "sku"}, {Name: "cost", Kind: crud.Numeric}, {Name: "is_stocked", Kind: crud.Bool}, {Name: "stock_qty", Kind: crud.Numeric}},
	Filters: map[string]string{"kind": "t.kind"},
	BeforeSave: func(r *http.Request, id int64, in map[string]any) error {
		if k, ok := in["kind"].(string); ok && k != "service" && k != "part" {
			return httpx.BadRequest("kind must be service or part")
		}
		return nil
	},
	Extra: `, (select r.name from tax_rates r where r.id = t.tax_rate_id) as tax_rate_name,
		(select r.percent from tax_rates r where r.id = t.tax_rate_id) as tax_percent`,
}

var taxRates = &crud.Resource{
	Table: "tax_rates", Label: "tax rate", SoftDelete: true, Sort: "t.name", Search: []string{"t.name"},
	Fields: []crud.Field{{Name: "name", Required: true}, {Name: "percent", Kind: crud.Numeric, Required: true}},
}

// ---------------------------------------------------------------- settings

type settingsView struct {
	Settings
	StripeConfigured    bool   `json:"stripe_configured"`
	StripeMode          string `json:"stripe_mode"` // test | live | ""
	HasWebhookSecret    bool   `json:"has_webhook_secret"`
	WebhookURL          string `json:"webhook_url"`
	MailConfigured      bool   `json:"mail_configured"`
	PublicURLIsLoopback bool   `json:"public_url_is_loopback"`
}

func (m *module) view(ctx context.Context) (*settingsView, error) {
	s, err := m.settings(ctx)
	if err != nil {
		return nil, err
	}
	key, err := m.a.GetSecret(ctx, "stripe.secret_key")
	if err != nil {
		return nil, err
	}
	wh, err := m.a.GetSecret(ctx, "stripe.webhook_secret")
	if err != nil {
		return nil, err
	}
	_, _, mailOK, _ := mail.Load(ctx, m.a)
	v := &settingsView{Settings: s, StripeConfigured: key != "" && s.StripePublishableKey != "", HasWebhookSecret: wh != "",
		WebhookURL: m.a.PublicURL() + "/api/v1/stripe/webhook", MailConfigured: mailOK,
		PublicURLIsLoopback: strings.Contains(m.a.PublicURL(), "://localhost") || strings.Contains(m.a.PublicURL(), "://127.")}
	switch {
	case strings.Contains(key, "_live_"):
		v.StripeMode = "live"
	case key != "":
		v.StripeMode = "test"
	}
	return v, nil
}

func (m *module) getSettings(w http.ResponseWriter, r *http.Request) error {
	v, err := m.view(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

var (
	currencyRe = regexp.MustCompile(`^[a-z]{3}$`)
	pkRe       = regexp.MustCompile(`^pk_(test|live)_[A-Za-z0-9]+$`)
	skRe       = regexp.MustCompile(`^(rk|sk)_(test|live)_[A-Za-z0-9]+$`)
	whRe       = regexp.MustCompile(`^whsec_[A-Za-z0-9]+$`)
)

func (m *module) putSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Settings
		StripeSecretKey     *string `json:"stripe_secret_key"`     // omit or "" to keep the stored key
		StripeWebhookSecret *string `json:"stripe_webhook_secret"` // omit or "" to keep
		ClearStripe         bool    `json:"clear_stripe"`
	}
	in.Settings = defaultSettings()
	if cur, err := m.settings(r.Context()); err == nil {
		in.Settings = cur
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	s := in.Settings
	s.Currency = strings.ToLower(strings.TrimSpace(s.Currency))
	s.StripePublishableKey = strings.TrimSpace(s.StripePublishableKey)
	switch {
	case !currencyRe.MatchString(s.Currency):
		return httpx.BadRequest("currency must be a three-letter code such as usd")
	case s.NetDays < 0 || s.NetDays > 365:
		return httpx.BadRequest("payment terms must be between 0 and 365 days")
	case s.CardFeePercent < 0 || s.CardFeePercent > 10 || s.CardFeeFixed < 0 || s.CardFeeFixed > 10:
		return httpx.BadRequest("the card fee must be between 0 and 10 percent, plus a fixed amount of at most 10.00")
	case s.StripePublishableKey != "" && !pkRe.MatchString(s.StripePublishableKey):
		return httpx.BadRequest("the publishable key should start with pk_test_ or pk_live_")
	case len(s.InvoicePrefix) > 12 || len(s.PurchasePrefix) > 12 || len(s.QuotePrefix) > 12:
		return httpx.BadRequest("the invoice, quote, and PO prefixes are limited to 12 characters")
	case s.QuoteValidDays < 0 || s.QuoteValidDays > 365:
		return httpx.BadRequest("quotes can be valid for 0 to 365 days")
	case s.DefaultHourlyRate < 0 || s.DefaultHourlyRate > 100000:
		return httpx.BadRequest("the default hourly rate is not a valid amount")
	case !map[int]bool{0: true, 1: true, 5: true, 6: true, 10: true, 15: true, 30: true, 60: true}[s.TimeIncrement]:
		return httpx.BadRequest("the time increment must be 0 (exact), 1, 5, 6, 10, 15, 30, or 60 minutes")
	case s.MaterialsBillOn != "received" && s.MaterialsBillOn != "ordered":
		return httpx.BadRequest("materials are billed when received or when ordered")
	case s.MaterialMarkupPercent < 0 || s.MaterialMarkupPercent > 1000:
		return httpx.BadRequest("the material markup must be between 0 and 1000 percent")
	}
	if s.LaborTaxRateID != nil {
		var ok bool
		if err := m.a.DB.QueryRow(r.Context(), `select exists (select 1 from tax_rates where id = $1)`, *s.LaborTaxRateID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return httpx.BadRequest("the labor tax rate does not exist")
		}
	}
	ctx := r.Context()
	if in.ClearStripe {
		s.StripePublishableKey = ""
		if err := m.a.SetSecret(ctx, "stripe.secret_key", ""); err != nil {
			return err
		}
		if err := m.a.SetSecret(ctx, "stripe.webhook_secret", ""); err != nil {
			return err
		}
	}
	if in.StripeSecretKey != nil && strings.TrimSpace(*in.StripeSecretKey) != "" {
		k := strings.TrimSpace(*in.StripeSecretKey)
		if !skRe.MatchString(k) {
			return httpx.BadRequest("the secret key should be a restricted key (rk_...) or secret key (sk_...)")
		}
		if s.StripePublishableKey != "" && strings.Contains(k, "_live_") != strings.Contains(s.StripePublishableKey, "_live_") {
			return httpx.BadRequest("the publishable key and the secret key are from different modes (test and live)")
		}
		if err := m.a.SetSecret(ctx, "stripe.secret_key", k); err != nil {
			return err
		}
	}
	if in.StripeWebhookSecret != nil && strings.TrimSpace(*in.StripeWebhookSecret) != "" {
		k := strings.TrimSpace(*in.StripeWebhookSecret)
		if !whRe.MatchString(k) {
			return httpx.BadRequest("the webhook signing secret should start with whsec_")
		}
		if err := m.a.SetSecret(ctx, "stripe.webhook_secret", k); err != nil {
			return err
		}
	}
	if err := m.a.SetSetting(ctx, "billing", s); err != nil {
		return err
	}
	m.a.Audit(r, "update", "setting", "billing", 0, "Updated billing settings")
	return m.getSettings(w, r)
}

// ---------------------------------------------------------------- outgoing mail settings

func (m *module) getMail(w http.ResponseWriter, r *http.Request) error {
	cfg, pw, ok, err := mail.Load(r.Context(), m.a)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"config": cfg, "has_password": pw != "", "configured": ok})
	return nil
}

func (m *module) putMail(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		mail.Config
		Password      *string `json:"password"`       // omit or "" to keep the stored password
		ClearPassword bool    `json:"clear_password"` // remove the stored password (a server that needs none)
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Host, in.From = strings.TrimSpace(in.Host), strings.TrimSpace(in.From)
	if in.Host != "" && !strings.Contains(in.From, "@") {
		return httpx.BadRequest("a from address is required")
	}
	if in.TLS != "tls" && in.TLS != "none" {
		in.TLS = "starttls"
	}
	if in.Port < 0 || in.Port > 65535 {
		return httpx.BadRequest("invalid port")
	}
	if err := m.a.SetSetting(r.Context(), "mail", in.Config); err != nil {
		return err
	}
	if in.ClearPassword {
		if err := m.a.SetSecret(r.Context(), "mail.password", ""); err != nil {
			return err
		}
	} else if in.Password != nil && *in.Password != "" {
		if err := m.a.SetSecret(r.Context(), "mail.password", *in.Password); err != nil {
			return err
		}
	}
	m.a.Audit(r, "update", "setting", "mail", 0, "Updated outgoing email settings")
	return m.getMail(w, r)
}

func (m *module) testMail(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	err := mail.Send(r.Context(), m.a, []string{u.Email}, "IT-Kajigger test email",
		"This is a test from IT-Kajigger. If you can read it, outgoing email works.")
	if err != nil {
		httpx.OK(w, map[string]any{"ok": false, "error": err.Error(), "to": u.Email})
		return nil
	}
	httpx.OK(w, map[string]any{"ok": true, "to": u.Email})
	return nil
}
