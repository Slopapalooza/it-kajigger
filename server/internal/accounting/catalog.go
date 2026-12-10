package accounting

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// The catalog is a cached copy of the accounting system's chart of accounts, items, tax codes, customers, and
// vendors, read when connecting and on Refresh (QuickBooks Desktop: on the next Web Connector run). The mapping
// screens choose from it, matching suggests links from it, and the checklist uses it to find mappings that point
// to something the accounting system no longer has.

// entry is one catalog record.
type entry struct {
	Kind             string `json:"kind"`
	ID               string `json:"id"`
	Name             string `json:"name"`
	Code             string `json:"code,omitempty"`
	Type             string `json:"type,omitempty"`
	Detail           string `json:"detail,omitempty"`
	Email            string `json:"email,omitempty"`
	TaxID            string `json:"tax_id,omitempty"`
	AccountID        string `json:"account_id,omitempty"`         // items: the income account (Xero: its code)
	ExpenseAccountID string `json:"expense_account_id,omitempty"` // items: the expense or cost account
	Parent           string `json:"parent,omitempty"`
	Group            string `json:"group,omitempty"` // accounts: income | expense | cogs | asset | bank | card | ar | ap | liability | equity | other
}

// catalogKinds are what a full refresh replaces.
var catalogKinds = []string{"account", "item", "tax_code", "customer", "vendor", "contact"}

// accountGroup sorts an account type into the groups the mapping screens offer first.
func accountGroup(provider, typ, detail string) string {
	t := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(typ, " ", ""), "_", ""))
	switch provider {
	case "xero":
		switch t {
		case "revenue", "sales", "otherincome":
			return "income"
		case "expense", "overheads":
			return "expense"
		case "directcosts":
			return "cogs"
		case "bank":
			if detail == "CREDITCARD" {
				return "card"
			}
			return "bank"
		case "current", "inventory", "fixed", "noncurrent", "prepayment":
			return "asset"
		case "currliab", "liability", "termliab", "paygliability", "superannuationliability", "wagespayableliability":
			return "liability"
		case "equity":
			return "equity"
		}
		return "other"
	}
	// QuickBooks Online ("Other Current Asset") and Desktop ("OtherCurrentAsset") account types.
	switch t {
	case "income", "otherincome":
		return "income"
	case "expense", "otherexpense":
		return "expense"
	case "costofgoodssold":
		return "cogs"
	case "bank":
		return "bank"
	case "creditcard":
		return "card"
	case "othercurrentasset", "fixedasset", "otherasset":
		return "asset"
	case "accountsreceivable":
		return "ar"
	case "accountspayable":
		return "ap"
	case "othercurrentliability", "longtermliability":
		return "liability"
	case "equity":
		return "equity"
	}
	return "other"
}

// saveCatalog replaces the given kinds of the provider's catalog with what was read.
func saveCatalog(ctx context.Context, a *app.App, provider string, kinds []string, entries []entry) error {
	return pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from accounting_catalog where provider = $1 and kind = any($2)`, provider, kinds); err != nil {
			return err
		}
		seen := map[string]bool{}
		rows := make([][]any, 0, len(entries))
		now := time.Now()
		for _, e := range entries {
			if e.ID == "" || seen[e.Kind+"\x00"+e.ID] {
				continue
			}
			seen[e.Kind+"\x00"+e.ID] = true
			rows = append(rows, []any{provider, e.Kind, e.ID, trunc(nonEmpty(e.Name, e.Code, e.ID), 500), nullIf(e.Code), nullIf(e.Type), nullIf(e.Detail),
				nullIf(e.Email), nullIf(e.TaxID), nullIf(e.AccountID), nullIf(e.ExpenseAccountID), nullIf(e.Parent), now})
		}
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"accounting_catalog"},
			[]string{"provider", "kind", "external_id", "name", "code", "type", "detail", "email", "tax_id", "account_id", "expense_account_id", "parent", "fetched_at"},
			pgx.CopyFromRows(rows))
		return err
	})
}

// addToCatalog keeps a customer or vendor the sync just created, so matching sees it before the next refresh.
func addToCatalog(ctx context.Context, a *app.App, provider string, e entry) {
	_, _ = a.DB.Exec(ctx, `insert into accounting_catalog(provider, kind, external_id, name, email) values($1,$2,$3,$4,$5)
		on conflict (provider, kind, external_id) do nothing`, provider, e.Kind, e.ID, trunc(nonEmpty(e.Name, e.ID), 500), nullIf(e.Email))
}

// catalog is the provider's catalog in memory, for one sync pass or one status request.
type catalog struct {
	provider string
	byKey    map[string]*entry // kind + ":" + id
	loaded   bool              // anything was ever read
}

func loadCatalog(ctx context.Context, a *app.App, provider string, kinds ...string) (*catalog, error) {
	c := &catalog{provider: provider, byKey: map[string]*entry{}}
	if len(kinds) == 0 {
		kinds = catalogKinds
	}
	rows, err := a.DB.Query(ctx, `select kind, external_id, name, coalesce(code, ''), coalesce(type, ''), coalesce(detail, ''), coalesce(email, ''),
			coalesce(tax_id, ''), coalesce(account_id, ''), coalesce(expense_account_id, ''), coalesce(parent, '')
		from accounting_catalog where provider = $1 and kind = any($2)`, provider, kinds)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e := &entry{}
		if err := rows.Scan(&e.Kind, &e.ID, &e.Name, &e.Code, &e.Type, &e.Detail, &e.Email, &e.TaxID, &e.AccountID, &e.ExpenseAccountID, &e.Parent); err != nil {
			return nil, err
		}
		if e.Kind == "account" {
			e.Group = accountGroup(provider, e.Type, e.Detail)
		}
		c.byKey[e.Kind+":"+e.ID] = e
		c.loaded = true
	}
	return c, rows.Err()
}

func (c *catalog) get(kind, id string) *entry {
	if c == nil || id == "" {
		return nil
	}
	return c.byKey[kind+":"+id]
}

// party returns a customer or vendor record; Xero keeps both as contacts.
func (c *catalog) party(kind, id string) *entry {
	if e := c.get(kind, id); e != nil {
		return e
	}
	return c.get("contact", id)
}

// accountGroupOf returns the group of a mapped account ("" when the catalog does not have it).
func (c *catalog) accountGroupOf(id string) string {
	if e := c.get("account", id); e != nil {
		return e.Group
	}
	return ""
}

type catalogSummary struct {
	FetchedAt *time.Time     `json:"fetched_at"`
	Counts    map[string]int `json:"counts"`
	Refresh   bool           `json:"refresh_requested"` // QuickBooks Desktop: read on the next Web Connector run
}

func summarizeCatalog(ctx context.Context, a *app.App, provider string, conn *Connection) (*catalogSummary, error) {
	s := &catalogSummary{Counts: map[string]int{}, Refresh: conn.QBDRefresh}
	rows, err := a.DB.Query(ctx, `select kind, count(*), max(fetched_at) from accounting_catalog where provider = $1 group by kind`, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var n int
		var at time.Time
		if err := rows.Scan(&kind, &n, &at); err != nil {
			return nil, err
		}
		if kind == "contact" {
			s.Counts["customer"] += n
			s.Counts["vendor"] += n
		} else {
			s.Counts[kind] += n
		}
		if s.FetchedAt == nil || at.After(*s.FetchedAt) {
			t := at
			s.FetchedAt = &t
		}
	}
	return s, rows.Err()
}

// GET /accounting/catalog?kind=account|item|tax_code|customer|vendor&q=&limit=
// Customers and vendors are searched (at most 50 by default); the other kinds are returned whole.
func (m *module) catalogList(w http.ResponseWriter, r *http.Request) error {
	cfg, err := loadSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	kind := q.Get("kind")
	kinds := []string{kind}
	switch kind {
	case "account", "item", "tax_code":
	case "customer", "vendor":
		kinds = append(kinds, "contact")
	default:
		return httpx.BadRequest("kind is account, item, tax_code, customer, or vendor")
	}
	limit := 5000
	if kind == "customer" || kind == "vendor" {
		limit = 50
	}
	if n, ok := httpx.QInt64(r, "limit"); ok && n > 0 && n < int64(limit) {
		limit = int(n)
	}
	// A search finds the whole text in the name, code, or email, or any of its words in the name (so a client's full
	// name finds "Dell Technologies" for "Dell ProSupport"), most words first.
	search := strings.TrimSpace(q.Get("q"))
	words := nameTokens(search)
	if len(words) > 8 {
		words = words[:8]
	}
	rows, err := m.a.DB.Query(r.Context(), `select kind, external_id, name, coalesce(code, ''), coalesce(type, ''), coalesce(detail, ''), coalesce(email, ''),
			coalesce(account_id, ''), coalesce(expense_account_id, ''), coalesce(parent, '')
		from accounting_catalog c where provider = $1 and kind = any($2)
			and ($3 = '' or name ilike '%' || $3 || '%' or code ilike $3 || '%' or email ilike '%' || $3 || '%'
				or exists (select 1 from unnest($5::text[]) w where c.name ilike '%' || w || '%'))
		order by $3 <> '' and name ilike '%' || $3 || '%' desc,
			(select count(*) from unnest($5::text[]) w where c.name ilike '%' || w || '%') desc, lower(name)
		limit $4`, cfg.Provider, kinds, search, limit, words)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []entry{}
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.Kind, &e.ID, &e.Name, &e.Code, &e.Type, &e.Detail, &e.Email, &e.AccountID, &e.ExpenseAccountID, &e.Parent); err != nil {
			return err
		}
		if e.Kind == "account" {
			e.Group = accountGroup(cfg.Provider, e.Type, e.Detail)
		}
		items = append(items, e)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": items, "total": len(items)})
	return nil
}

// POST /accounting/catalog/refresh reads the catalog again (QuickBooks Desktop: asks for it on the next Web
// Connector run).
func (m *module) refreshCatalog(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	if cfg.Provider == "qbd" {
		conn, err := loadConnection(ctx, m.a)
		if err != nil {
			return err
		}
		conn.QBDRefresh = true
		if err := m.a.SetSetting(ctx, keyConnection, conn); err != nil {
			return err
		}
		return m.status(w, r)
	}
	rm, _, err := m.remote(ctx)
	if err != nil {
		return m.problem(err)
	}
	if err := m.fetchCatalog(ctx, cfg.Provider, rm); err != nil {
		return m.problem(err)
	}
	m.a.Audit(r, "refresh", "accounting", cfg.Provider, 0, "Read the "+providerName(cfg.Provider)+" accounts, items, tax codes, customers, and vendors")
	return m.status(w, r)
}

// fetchCatalog reads and keeps the whole catalog, then retries records that were waiting for a mapping or a link
// (something new in the accounting system may resolve them).
func (m *module) fetchCatalog(ctx context.Context, provider string, rm remote) error {
	entries, err := rm.catalog(ctx)
	if err != nil {
		return err
	}
	if err := saveCatalog(ctx, m.a, provider, catalogKinds, entries); err != nil {
		return err
	}
	return retryMissing(ctx, m.a, provider, "")
}

// retryMissing lets failed records that wait for a mapping or link be tried on the next pass. prefix narrows it
// ("link:client:12"); "" is every one.
func retryMissing(ctx context.Context, a *app.App, provider, prefix string) error {
	_, err := a.DB.Exec(ctx, `update accounting_sync set attempts = 0, next_try_at = now()
		where provider = $1 and status = 'failed' and missing is not null and ($2 = '' or missing = $2)`, provider, prefix)
	return err
}
