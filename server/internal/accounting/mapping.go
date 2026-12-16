package accounting

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"kajigger/internal/app"
)

// Mapping keys. Invoice lines map to items in QuickBooks Online and Desktop (an item carries the income account,
// and QuickBooks invoice lines must name an item) and to revenue accounts in Xero. A line takes the most specific
// key that is mapped: its product, its product's category, discount (lines below zero), its kind of work, where
// the invoice came from, and finally the default. Everything else maps to accounts, except vendor.default.
const (
	keyIncomeDefault   = "income.default"
	keyIncomeLabor     = "income.labor" // + "." + work type id
	keyIncomeRecurring = "income.recurring"
	keyIncomeProject   = "income.project"
	keyIncomeProducts  = "income.products"
	keyIncomeMaterials = "income.materials"
	keyIncomeCategory  = "income.category." // + category key
	keyDiscount        = "discount"
	keySurcharge       = "income.surcharge"
	keyAR              = "ar"

	keyDepositDefault = "deposit.default"
	keyStripeCard     = "deposit.stripe_card"
	keyStripeACH      = "deposit.stripe_ach"
	keyPayoutBank     = "stripe.payout_bank"
	keyStripeFees     = "stripe.fees"

	keyAP              = "ap"
	keyExpenseDefault  = "expense.default"
	keyExpenseParts    = "expense.parts"
	keyExpenseStock    = "expense.stock"
	keyExpenseCategory = "expense.category." // + category key
	keyExpenseShipping = "expense.shipping"
	keyExpenseTax      = "expense.tax"
	keyPaidFromDefault = "paid_from.default"
	keyVendorDefault   = "vendor.default"
)

// manualMethods are the payment methods recorded by hand, each with its own deposit account.
var manualMethods = []struct{ method, label string }{
	{"check", "Checks"}, {"cash", "Cash"}, {"bank_transfer", "Bank transfers"}, {"ach", "ACH recorded by hand"},
	{"card", "Cards recorded by hand"}, {"other", "Other payments"},
}

const mapHint = "under Administration › Accounting › Mapping"

// missingError is a sync failure the administrator fixes with a mapping or a link. Its key is kept on the record
// (accounting_sync.missing) so the record is tried again as soon as something changes.
type missingError struct{ key, msg string }

func (e *missingError) Error() string { return e.msg }

func missingf(key, format string, args ...any) error {
	return &missingError{key: key, msg: fmt.Sprintf(format, args...)}
}

// missingKey returns the mapping or link a failure waits for ("" for other failures).
func missingKey(err error) string {
	var me *missingError
	if errors.As(err, &me) {
		return me.key
	}
	return ""
}

// categoryKey makes a product category usable in a key.
func categoryKey(c string) string { return strings.ToLower(strings.Join(strings.Fields(c), " ")) }

func negative(amount string) bool { return strings.HasPrefix(strings.TrimSpace(amount), "-") }

// incomeKeys are the keys an invoice line can take, most specific first.
func incomeKeys(inv *invoice, l line) []string {
	var keys []string
	if l.ProductID != 0 {
		keys = append(keys, fmt.Sprint("product.", l.ProductID))
	}
	if l.Category != "" {
		keys = append(keys, keyIncomeCategory+categoryKey(l.Category))
	}
	if negative(l.Amount) {
		keys = append(keys, keyDiscount)
	}
	switch l.Kind {
	case "time":
		if l.WorkTypeID != 0 {
			keys = append(keys, fmt.Sprint(keyIncomeLabor, ".", l.WorkTypeID))
		}
		keys = append(keys, keyIncomeLabor)
	case "material":
		keys = append(keys, keyIncomeMaterials, keyIncomeProducts)
	}
	switch inv.Source {
	case "recurring":
		keys = append(keys, keyIncomeRecurring)
	case "project":
		keys = append(keys, keyIncomeProject)
	}
	if l.ProductKind == "part" && l.Kind != "material" {
		keys = append(keys, keyIncomeProducts)
	}
	return append(keys, keyIncomeDefault)
}

// lineKind describes a line for error messages.
func lineKind(inv *invoice, l line) string {
	var parts []string
	switch l.Kind {
	case "time":
		parts = append(parts, "labor")
		if l.WorkType != "" {
			parts[0] = "labor, work type " + l.WorkType
		}
	case "material":
		parts = append(parts, "material")
	}
	if l.Product != "" {
		parts = append(parts, "product "+l.Product)
	}
	switch inv.Source {
	case "recurring":
		parts = append(parts, "agreement or recurring invoice")
	case "project":
		parts = append(parts, "from a quote")
	}
	if len(parts) == 0 {
		return "invoice line"
	}
	return strings.Join(parts, "; ")
}

func incomeWord(provider string) string {
	if provider == "xero" {
		return "Xero revenue account"
	}
	return providerName(provider) + " item"
}

// incomeRef returns the item (QuickBooks) or account (Xero) for an invoice line.
func (s *Settings) incomeRef(provider string, inv *invoice, l line) (Ref, error) {
	for _, k := range incomeKeys(inv, l) {
		if r := s.Map[k]; r.ID != "" {
			return r, nil
		}
	}
	return Ref{}, missingf(keyIncomeDefault, "No %s for the line %q (%s): map it, or the default for invoice lines, %s",
		incomeWord(provider), trunc(l.Description, 60), lineKind(inv, l), mapHint)
}

// xeroIncome returns a Xero line's account code and item code. A product mapped to a Xero item uses the item's
// sales account when it has one.
func (s *Settings) xeroIncome(inv *invoice, l line, cat *catalog) (account, item string, err error) {
	keys := incomeKeys(inv, l)
	if l.ProductID != 0 {
		if it := s.Map[keys[0]]; it.ID != "" {
			item = it.Code
			if e := cat.get("item", it.ID); e != nil && e.AccountID != "" {
				return e.AccountID, item, nil
			}
		}
		keys = keys[1:]
	}
	for _, k := range keys {
		if r := s.Map[k]; r.ID != "" {
			if r.Code == "" {
				return "", "", missingf(k, "The Xero account %q has no code, and Xero invoice lines need one: give it a code in Xero, refresh the lists, and map it again", r.Name)
			}
			return r.Code, item, nil
		}
	}
	return "", "", missingf(keyIncomeDefault, "No Xero revenue account for the line %q (%s): map it, or the default for invoice lines, %s",
		trunc(l.Description, 60), lineKind(inv, l), mapHint)
}

// taxKey is the tax mapping a line uses: its rate, or "tax.0" for lines without tax.
func taxKey(l line) string {
	if !l.taxed() {
		return "tax.0"
	}
	return fmt.Sprint("tax.", l.TaxRateID)
}

// depositKeys are the deposit accounts a payment can go to, most specific first.
func depositKeys(p *payment) []string {
	if p.Stripe {
		if p.Method == "ach" {
			return []string{keyStripeACH, keyDepositDefault}
		}
		return []string{keyStripeCard, keyDepositDefault}
	}
	return []string{"deposit." + p.Method, keyDepositDefault}
}

// depositRef returns where a payment is deposited; empty means QuickBooks' Undeposited Funds.
func (s *Settings) depositRef(p *payment) Ref {
	for _, k := range depositKeys(p) {
		if r := s.Map[k]; r.ID != "" {
			return r
		}
	}
	return Ref{}
}

// ---------------------------------------------------------------- what the mapping screen shows

// facts are what IT-Kajigger has that needs mapping.
type facts struct {
	WorkTypes  []named
	Categories []string // product categories as written
	TaxRates   []named
	Products   []named
	PayMethods []payMethod
	Stocked    int
	Billing    billingFacts
}

type named struct {
	ID   int64
	Name string
}

type payMethod struct {
	ID               int64
	Name, Kind, Last string
}

// billingFacts are the billing settings that decide which mappings are needed.
type billingFacts struct {
	CardEnabled    bool `json:"card_enabled"`
	ACHEnabled     bool `json:"ach_enabled"`
	CardFeeEnabled bool `json:"card_fee_enabled"`
	StripeKey      bool `json:"stripe_configured"` // a Stripe secret key and publishable key are saved
}

func loadFacts(ctx context.Context, a *app.App) (*facts, error) {
	f := &facts{}
	list := func(sql string) ([]named, error) {
		rows, err := a.DB.Query(ctx, sql)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []named
		for rows.Next() {
			var n named
			if err := rows.Scan(&n.ID, &n.Name); err != nil {
				return nil, err
			}
			out = append(out, n)
		}
		return out, rows.Err()
	}
	var err error
	if f.WorkTypes, err = list(`select id, name from work_types where archived_at is null and billable order by name`); err != nil {
		return nil, err
	}
	if f.TaxRates, err = list(`select id, name || ' (' || trim_scale(percent)::text || '%)' from tax_rates where archived_at is null order by name`); err != nil {
		return nil, err
	}
	if f.Products, err = list(`select id, name from products where archived_at is null order by name limit 1000`); err != nil {
		return nil, err
	}
	cats, err := list(`select min(id), min(trim(category)) from products where archived_at is null and coalesce(trim(category), '') <> ''
		group by lower(trim(category)) order by 2`)
	if err != nil {
		return nil, err
	}
	for _, c := range cats {
		f.Categories = append(f.Categories, c.Name)
	}
	rows, err := a.DB.Query(ctx, `select id, name, kind, coalesce(last4, '') from purchase_payment_methods where archived_at is null order by name`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p payMethod
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind, &p.Last); err != nil {
			rows.Close()
			return nil, err
		}
		f.PayMethods = append(f.PayMethods, p)
	}
	rows.Close()
	if err := a.DB.QueryRow(ctx, `select count(*) from products where archived_at is null and is_stocked`).Scan(&f.Stocked); err != nil {
		return nil, err
	}
	var bs struct {
		CardEnabled    *bool  `json:"card_enabled"`
		ACHEnabled     *bool  `json:"ach_enabled"`
		CardFeeEnabled bool   `json:"card_fee_enabled"`
		Publishable    string `json:"stripe_publishable_key"`
	}
	if _, err := a.GetSetting(ctx, "billing", &bs); err != nil {
		return nil, err
	}
	key, _ := a.GetSecret(ctx, "stripe.secret_key")
	f.Billing = billingFacts{CardEnabled: bs.CardEnabled == nil || *bs.CardEnabled, ACHEnabled: bs.ACHEnabled == nil || *bs.ACHEnabled,
		CardFeeEnabled: bs.CardFeeEnabled, StripeKey: key != "" && bs.Publishable != ""}
	return f, nil
}

// mapRow is one mapping the administrator can set.
type mapRow struct {
	Key      string   `json:"key"`
	Section  string   `json:"section"` // income | products | tax | receivables | payments | stripe | payables | paid_from
	Label    string   `json:"label"`
	Hint     string   `json:"hint,omitempty"`
	Target   string   `json:"target"`           // item | account | tax_code | vendor
	Groups   []string `json:"groups,omitempty"` // account groups offered first
	Required bool     `json:"required"`
	Fallback string   `json:"fallback,omitempty"` // what is used when it is not mapped
	Stale    bool     `json:"stale,omitempty"`    // mapped to something the latest catalog does not have
}

// taxRequired: every tax rate needs a code when QuickBooks or Xero computes tax per line (Xero, QuickBooks Online
// outside the US). With US sales tax, QuickBooks applies the company's sales tax and the mapping is optional.
func (s *Settings) taxRequired() bool {
	return s.Provider == "xero" || (s.Provider == "qbo" && !s.USSalesTax)
}

// mapRows lists every mapping for the provider, with what is required given the settings and billing.
func mapRows(cfg *Settings, f *facts, cat *catalog) []mapRow {
	p := cfg.Provider
	incomeTarget, incomeGroups := "item", []string(nil)
	if p == "xero" {
		incomeTarget, incomeGroups = "account", []string{"income"}
	}
	var rows []mapRow
	add := func(r mapRow) { rows = append(rows, r) }
	inc := func(key, label, hint, fallback string, required bool) {
		add(mapRow{Key: key, Section: "income", Label: label, Hint: hint, Target: incomeTarget, Groups: incomeGroups, Fallback: fallback, Required: required})
	}
	defHint := "Lines that match nothing more specific."
	if p != "xero" {
		defHint += " Its income account is where they post; a service item is usual."
	}
	inc(keyIncomeDefault, "Default for invoice lines", defHint, "", true)
	inc(keyIncomeLabor, "Labor (ticket and project time)", "", "Default", false)
	for _, wt := range f.WorkTypes {
		inc(fmt.Sprint(keyIncomeLabor, ".", wt.ID), "Labor: "+wt.Name, "", "Labor", false)
	}
	inc(keyIncomeRecurring, "Agreements and recurring invoices", "Managed services and other recurring lines.", "Default", false)
	inc(keyIncomeProject, "Lines from accepted quotes and projects", "", "Default", false)
	inc(keyIncomeProducts, "Products and parts sold", "Lines with a product of the part kind.", "Default", false)
	inc(keyIncomeMaterials, "Materials used on tickets", "Part orders and stock used on tickets.", "Products and parts sold", false)
	for _, c := range f.Categories {
		inc(keyIncomeCategory+categoryKey(c), "Product category: "+c, "", "By the kind of line", false)
	}
	inc(keyDiscount, "Discounts and credits", "Lines below zero.", "Same as a line of its kind", false)
	inc(keySurcharge, "Card surcharges", "The card processing fee clients pay on top of an invoice. Sent with each card payment.", "",
		cfg.SyncPayments && f.Billing.CardFeeEnabled)

	for _, pr := range f.Products {
		target := "item"
		hint := ""
		if p == "xero" {
			hint = "A Xero item: its code goes on the line, and its sales account (if it has one) is used."
		}
		add(mapRow{Key: fmt.Sprint("product.", pr.ID), Section: "products", Label: pr.Name, Hint: hint, Target: target, Fallback: "By category or kind of line"})
	}

	taxReq := cfg.taxRequired()
	taxFallback := ""
	if !taxReq {
		taxFallback = "The company's sales tax"
		if p == "qbd" {
			taxFallback = "The customer's sales tax item"
		}
	}
	for _, t := range f.TaxRates {
		add(mapRow{Key: fmt.Sprint("tax.", t.ID), Section: "tax", Label: t.Name, Target: "tax_code", Required: taxReq, Fallback: taxFallback})
	}
	if taxReq {
		add(mapRow{Key: "tax.0", Section: "tax", Label: "Lines without tax", Hint: "The tax code for untaxed and tax-exempt lines.", Target: "tax_code", Required: true})
	}

	// QuickBooks Online invoices always post to the default A/R account (the API has no A/R account on invoices),
	// and Xero has one A/R account, so only QuickBooks Desktop maps it.
	if p == "qbd" {
		add(mapRow{Key: keyAR, Section: "receivables", Label: "Accounts receivable", Hint: "Invoices and payments post to this A/R account.",
			Target: "account", Groups: []string{"ar"}, Fallback: "The company's default A/R account"})
	}

	bank := []string{"bank", "asset"}
	undeposited := "Undeposited Funds"
	if p == "xero" {
		undeposited = ""
	}
	add(mapRow{Key: keyDepositDefault, Section: "payments", Label: "Default deposit account", Hint: "Payments with nothing more specific below.",
		Target: "account", Groups: bank, Fallback: undeposited, Required: cfg.SyncPayments && p == "xero"})
	clearingHint := "Usually a \"Stripe clearing\" account: payments land here and each payout moves them to the bank."
	if p == "xero" {
		clearingHint = "A Xero bank account for Stripe (bank transactions and transfers need one)."
	}
	add(mapRow{Key: keyStripeCard, Section: "payments", Label: "Stripe card payments", Hint: clearingHint, Target: "account", Groups: bank,
		Fallback: "Default deposit account", Required: cfg.SyncPayouts && f.Billing.CardEnabled})
	add(mapRow{Key: keyStripeACH, Section: "payments", Label: "Stripe ACH payments", Hint: "Can be the same clearing account as cards.", Target: "account", Groups: bank,
		Fallback: "Default deposit account", Required: cfg.SyncPayouts && f.Billing.ACHEnabled})
	for _, mm := range manualMethods {
		add(mapRow{Key: "deposit." + mm.method, Section: "payments", Label: mm.label, Target: "account", Groups: bank, Fallback: "Default deposit account"})
	}

	add(mapRow{Key: keyPayoutBank, Section: "stripe", Label: "Bank account payouts arrive in", Target: "account", Groups: []string{"bank"}, Required: cfg.SyncPayouts})
	add(mapRow{Key: keyStripeFees, Section: "stripe", Label: "Stripe fees", Hint: "Processing fees Stripe keeps from each payout.", Target: "account",
		Groups: []string{"expense", "cogs"}, Required: cfg.SyncPayouts})

	ap := cfg.SyncPurchases
	exp := []string{"expense", "cogs"}
	if p != "xero" {
		add(mapRow{Key: keyAP, Section: "payables", Label: "Accounts payable", Hint: "Bills post to this A/P account.", Target: "account", Groups: []string{"ap"},
			Fallback: "The company's default A/P account"})
	}
	add(mapRow{Key: keyExpenseDefault, Section: "payables", Label: "Default for purchase lines", Hint: "Lines that match nothing more specific.", Target: "account", Groups: exp, Required: ap})
	add(mapRow{Key: keyExpenseParts, Section: "payables", Label: "Part orders and purchases for a client", Hint: "Usually cost of goods sold.", Target: "account",
		Groups: []string{"cogs", "expense"}, Fallback: "Default for purchase lines"})
	stockHint := "Usually an inventory asset account."
	if p != "xero" {
		stockHint += " IT-Kajigger does not track QuickBooks inventory quantities, so choose an asset account other than QuickBooks' own Inventory Asset."
	}
	add(mapRow{Key: keyExpenseStock, Section: "payables", Label: "Stocked parts", Hint: stockHint, Target: "account", Groups: []string{"asset", "cogs"},
		Fallback: "Default for purchase lines"})
	for _, c := range f.Categories {
		add(mapRow{Key: keyExpenseCategory + categoryKey(c), Section: "payables", Label: "Product category: " + c, Target: "account", Groups: exp, Fallback: "By the kind of line"})
	}
	add(mapRow{Key: keyExpenseShipping, Section: "payables", Label: "Shipping on purchases", Target: "account", Groups: exp, Fallback: "Default for purchase lines"})
	add(mapRow{Key: keyExpenseTax, Section: "payables", Label: "Tax on purchases", Hint: "Sales tax or VAT paid to vendors.", Target: "account",
		Groups: []string{"expense", "liability", "asset"}, Fallback: "Default for purchase lines"})
	add(mapRow{Key: keyVendorDefault, Section: "payables", Label: "Vendor for purchases with no vendor on file", Target: "vendor",
		Fallback: "Such purchases wait until a vendor is chosen"})
	add(mapRow{Key: keyPaidFromDefault, Section: "paid_from", Label: "Bills paid later", Hint: "Purchases on terms, or with no payment method, are paid from this account when marked paid.",
		Target: "account", Groups: []string{"bank", "card"}, Required: ap})
	for _, pm := range f.PayMethods {
		if pm.Kind == "terms" {
			continue
		}
		label := pm.Name
		if pm.Last != "" {
			label += " ••" + pm.Last
		}
		add(mapRow{Key: fmt.Sprint("paid_from.", pm.ID), Section: "paid_from", Label: label, Hint: "Pays with " + pm.Kind + ".", Target: "account",
			Groups: []string{"card", "bank"}, Required: ap})
	}

	for i := range rows {
		r := &rows[i]
		ref := cfg.Map[r.Key]
		if ref.ID == "" || cat == nil || !cat.loaded {
			continue
		}
		switch r.Target {
		case "account":
			r.Stale = cat.get("account", ref.ID) == nil
		case "item":
			r.Stale = cat.get("item", ref.ID) == nil
		case "tax_code":
			r.Stale = cat.get("tax_code", ref.ID) == nil
		case "vendor":
			r.Stale = cat.party("vendor", ref.ID) == nil
		}
	}
	return rows
}

// ---------------------------------------------------------------- the setup checklist

type checkItem struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Detail   string `json:"detail,omitempty"`
	Done     bool   `json:"done"`
	Required bool   `json:"required"`
	Tab      string `json:"tab"` // where it is fixed: setup | mapping | customers | vendors
}

type checklist struct {
	Items []checkItem `json:"items"`
	Ready bool        `json:"ready"` // every required item is done, so syncing may run
}

// blocking lists the required items left.
func (c *checklist) blocking() []string {
	var out []string
	for _, it := range c.Items {
		if it.Required && !it.Done {
			out = append(out, it.Label)
		}
	}
	return out
}

// errSetupIncomplete stops a pass until the checklist is done.
type errSetupIncomplete struct{ left []string }

func (e *errSetupIncomplete) Error() string {
	return "Syncing waits for the setup checklist under Administration › Accounting: " + strings.Join(e.left, "; ")
}

// buildChecklist works out what is left before syncing may run.
func buildChecklist(cfg *Settings, connected bool, conn *Connection, cat *catalog, rows []mapRow, f *facts, customers, vendors *reviewCounts) *checklist {
	c := &checklist{}
	add := func(it checkItem) { c.Items = append(c.Items, it) }
	add(checkItem{Key: "system", Label: "Choose the accounting system", Done: cfg.Provider != "", Required: true, Tab: "setup"})
	if cfg.Provider == "" {
		return c
	}
	name := providerName(cfg.Provider)
	if cfg.Provider == "qbd" {
		add(checkItem{Key: "connect", Label: "Set up the QuickBooks Web Connector", Detail: "Make the password, add the .qwc file, and let it run once.",
			Done: connected && conn.QBWCAt != nil, Required: true, Tab: "setup"})
	} else {
		add(checkItem{Key: "connect", Label: "Connect to " + name, Done: connected, Required: true, Tab: "setup"})
	}
	catDetail := "Accounts, items, tax codes, customers, and vendors"
	if cfg.Provider == "qbd" {
		catDetail += " arrive with a Web Connector run"
	}
	add(checkItem{Key: "catalog", Label: "Read the chart of accounts and lists from " + name, Detail: catDetail, Done: cat != nil && cat.loaded, Required: true, Tab: "mapping"})
	add(checkItem{Key: "start", Label: "Confirm the first date to send", Detail: "Records dated before it are never sent, so the books are not doubled up.",
		Done: cfg.SyncFrom != "", Required: true, Tab: "setup"})

	sections := []struct{ section, key, label string }{
		{"income", "income", "Map invoice lines to " + map[bool]string{true: "revenue accounts", false: "items"}[cfg.Provider == "xero"]},
		{"tax", "tax", "Map tax rates"},
		{"payments", "payments", "Choose where payments are deposited"},
		{"stripe", "stripe", "Map Stripe payouts and fees"},
		{"payables", "payables", "Map purchases to expense and asset accounts"},
		{"paid_from", "paid_from", "Choose the accounts purchase payment methods pay from"},
	}
	for _, s := range sections {
		var left, stale []string
		any := false
		for _, r := range rows {
			if r.Section != s.section {
				continue
			}
			if r.Required {
				any = true
				if !cfg.has(r.Key) {
					left = append(left, r.Label)
				}
			}
			if r.Stale {
				stale = append(stale, r.Label)
			}
		}
		if !any && len(stale) == 0 {
			continue
		}
		var detail []string
		if len(left) > 0 {
			detail = append(detail, "Not mapped: "+strings.Join(limit(left, 6), ", "))
		}
		if len(stale) > 0 {
			detail = append(detail, "No longer in "+name+": "+strings.Join(limit(stale, 6), ", "))
		}
		add(checkItem{Key: s.key, Label: s.label, Detail: strings.Join(detail, ". "), Done: len(left) == 0 && len(stale) == 0, Required: true, Tab: "mapping"})
	}
	if cfg.Provider == "xero" && cat != nil && cat.loaded && (cfg.SyncPayouts || (cfg.SyncPayments && f.Billing.CardFeeEnabled)) {
		var bad []string
		for _, k := range []string{keyStripeCard, keyStripeACH, keyDepositDefault} {
			if r := cfg.ref(k); r.ID != "" {
				if g := cat.accountGroupOf(r.ID); g != "bank" && g != "card" && (k != keyDepositDefault || (!cfg.has(keyStripeCard) && !cfg.has(keyStripeACH))) {
					bad = append(bad, r.Name)
				}
			}
		}
		if len(bad) > 0 {
			add(checkItem{Key: "xero_clearing", Label: "Use a Xero bank account for Stripe", Required: true, Tab: "mapping",
				Detail: "Card surcharges and payouts are recorded as bank transactions, which need a bank account: " + strings.Join(bad, ", ")})
		}
	}
	if cfg.SyncPayouts && !f.Billing.StripeKey {
		add(checkItem{Key: "stripe_key", Label: "Save the Stripe keys", Detail: "Payouts are read from Stripe with its secret key, saved under Administration › Receivables settings.", Required: true, Tab: "/admin/billing/receivables"})
	}
	if customers != nil {
		add(reviewItem("customers", "clients", "customer", name, customers))
	}
	if vendors != nil && cfg.SyncPurchases {
		add(reviewItem("vendors", "vendors", "vendor", name, vendors))
	}
	c.Ready = len(c.blocking()) == 0
	return c
}

// reviewItem summarizes the matching of clients or vendors. It never blocks: records with a likely match wait on
// their own until someone decides.
func reviewItem(tab, plural, word, system string, rc *reviewCounts) checkItem {
	var parts []string
	if rc.Likely > 0 {
		parts = append(parts, fmt.Sprintf("%d with a likely match to review", rc.Likely))
	}
	if rc.Undecided > rc.Likely {
		parts = append(parts, fmt.Sprintf("%d with no match", rc.Undecided-rc.Likely))
	}
	parts = append(parts, fmt.Sprintf("%d linked", rc.Linked))
	if rc.Skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", rc.Skipped))
	}
	return checkItem{Key: tab, Label: fmt.Sprintf("Match %s to %s %ss", plural, system, word), Detail: strings.Join(parts, ", "), Done: rc.Likely == 0, Tab: tab}
}

func limit(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	out := append([]string{}, s[:n]...)
	return append(out, fmt.Sprintf("and %d more", len(s)-n))
}
