// Package accounting sends invoices, payments, card surcharges, purchases (as bills), bill payments, and Stripe
// payouts to QuickBooks Online, Xero, or QuickBooks Desktop (through the QuickBooks Web Connector). The sync is
// one way: IT-Kajigger is where these are made. Each kind of record posts to the accounts or items the
// administrator mapped (mapping.go), clients and vendors are linked to existing records before anything is
// created (match.go), and nothing is sent until the setup checklist is done. See docs/accounting-setup.md and
// docs/api/billing.md, "Accounting sync".
package accounting

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/oauth2"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/db"
	"kajigger/internal/httpx"
)

// Ref is a record in the accounting system: an item, account, tax code, customer, or vendor.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Code string `json:"code,omitempty"` // Xero account and item codes
}

// Settings are the administrator's choices.
type Settings struct {
	Provider     string `json:"provider"`  // "" (off) | qbo | xero | qbd
	ClientID     string `json:"client_id"` // the QuickBooks Online or Xero app
	Sandbox      bool   `json:"sandbox"`   // a QuickBooks Online sandbox company
	XeroScopes   string `json:"xero_scopes"`
	SyncFrom     string `json:"sync_from"` // invoices, purchases, and payouts on or after this date; "" = not confirmed yet
	AutoSync     bool   `json:"auto_sync"`
	SyncPayments bool   `json:"sync_payments"` // payments, and card surcharges collected with them
	// SyncPurchases sends vendors, purchases (as bills), and their payments.
	SyncPurchases bool `json:"sync_purchases"`
	// SyncPayouts records each Stripe payout: the clearing account(s) to the bank, less Stripe's fees.
	SyncPayouts bool `json:"sync_payouts"`
	// What happens to a client or vendor with no link yet: "create" makes a new record unless a likely match
	// exists (then it waits for a decision); "wait" sends nothing for it until it is linked or set to create.
	NewCustomers string `json:"new_customers"`
	NewVendors   string `json:"new_vendors"`
	// USSalesTax: QuickBooks lines are marked taxable or not and the company's US sales tax applies (QuickBooks
	// Online US companies and QuickBooks Desktop). Off: each line gets the mapped tax code (other countries).
	USSalesTax bool `json:"us_sales_tax"`
	// Map holds every mapping by key (see mapping.go): income items or accounts by kind of line, tax codes,
	// deposit and clearing accounts, payables accounts, and the account each purchase payment method pays from.
	Map map[string]Ref `json:"map"`

	// The mappings of the first version (one item, one deposit account, products, tax rates), moved into Map
	// when read.
	LegacyDefaultItem    *Ref           `json:"default_item,omitempty"`
	LegacyDepositAccount *Ref           `json:"deposit_account,omitempty"`
	LegacyItems          map[string]Ref `json:"items,omitempty"`
	LegacyTaxes          map[string]Ref `json:"taxes,omitempty"`
}

// ref returns the mapping for a key (an empty Ref when it is not mapped).
func (s *Settings) ref(key string) Ref { return s.Map[key] }

// has reports whether a key is mapped.
func (s *Settings) has(key string) bool { return s.Map[key].ID != "" }

// Connection is the state of the link to the accounting system, kept by the server.
type Connection struct {
	Company     string     `json:"company"`
	TenantID    string     `json:"tenant_id"` // QuickBooks Online company (realm) or Xero organization
	ConnectedAt *time.Time `json:"connected_at"`
	ConnectedBy string     `json:"connected_by"`
	LastPassAt  *time.Time `json:"last_pass_at"`
	LastError   string     `json:"last_error"`
	QBWCAt      *time.Time `json:"qbwc_at"` // last Web Connector session
	QBWCOwnerID string     `json:"qbwc_owner_id"`
	QBWCFileID  string     `json:"qbwc_file_id"`
	QBDRefresh  bool       `json:"qbd_refresh"` // read the catalog on the next Web Connector run
}

const (
	keySettings   = "accounting"
	keyConnection = "accounting.connection"
	keyState      = "accounting.oauth_state"
	keySecret     = "accounting.client_secret"
	keyToken      = "accounting.token"
	keyQBDPass    = "accounting.qbd_password"
	qbdUser       = "kajigger"

	passLock = 7342001 // the advisory lock a sync pass holds
)

func (s *Settings) syncFrom() string {
	if s.SyncFrom == "" {
		return db.Today().Format("2006-01-02") // today in the business time zone
	}
	return s.SyncFrom
}

type module struct{ a *app.App }

func loadSettings(ctx context.Context, a *app.App) (*Settings, error) {
	s := &Settings{AutoSync: true, SyncPayments: true, USSalesTax: true, XeroScopes: xeroDefaultScopes, NewCustomers: "create", NewVendors: "create"}
	if _, err := a.GetSetting(ctx, keySettings, s); err != nil {
		return nil, err
	}
	s.normalize()
	return s, nil
}

// normalize fills defaults and moves the first version's mappings into Map.
func (s *Settings) normalize() {
	if s.Map == nil {
		s.Map = map[string]Ref{}
	}
	move := func(key string, r Ref) {
		if r.ID != "" && !s.has(key) {
			s.Map[key] = r
		}
	}
	if s.LegacyDefaultItem != nil {
		move(keyIncomeDefault, *s.LegacyDefaultItem)
	}
	if s.LegacyDepositAccount != nil {
		move(keyDepositDefault, *s.LegacyDepositAccount)
	}
	for id, r := range s.LegacyItems {
		move("product."+id, r)
	}
	for id, r := range s.LegacyTaxes {
		move("tax."+id, r)
	}
	s.LegacyDefaultItem, s.LegacyDepositAccount, s.LegacyItems, s.LegacyTaxes = nil, nil, nil, nil
	for k, r := range s.Map {
		if r.ID == "" {
			delete(s.Map, k)
		}
	}
	if s.NewCustomers != "wait" {
		s.NewCustomers = "create"
	}
	if s.NewVendors != "wait" {
		s.NewVendors = "create"
	}
}

func loadConnection(ctx context.Context, a *app.App) (*Connection, error) {
	c := &Connection{}
	_, err := a.GetSetting(ctx, keyConnection, c)
	return c, err
}

func providerName(p string) string {
	return map[string]string{"qbo": "QuickBooks Online", "xero": "Xero", "qbd": "QuickBooks Desktop"}[p]
}

// Mount registers the administrator endpoints and the public Web Connector endpoint.
func Mount(pub, priv chi.Router, a *app.App) {
	m := &module{a: a}
	// Accounting sync exists only in MSP mode: in single company mode these answer 404 "msp_only".
	pub.With(a.RequireMSP).Post("/public/accounting/qbwc", m.qbwc)
	priv.Route("/accounting", func(r chi.Router) {
		r.Use(auth.RequireAdmin, a.RequireMSP)
		r.Get("/", httpx.H(m.status))
		r.Put("/", httpx.H(m.save))
		r.Post("/connect", httpx.H(m.connect))
		r.Get("/callback", m.callback)
		r.Post("/disconnect", httpx.H(m.disconnect))
		r.Post("/company", httpx.H(m.decideCompany))
		r.Post("/lists", httpx.H(m.refreshCatalog)) // the first version's name
		r.Get("/catalog", httpx.H(m.catalogList))
		r.Post("/catalog/refresh", httpx.H(m.refreshCatalog))
		r.Get("/matches", httpx.H(m.matches))
		r.Post("/matches", httpx.H(m.decide))
		r.Post("/matches/accept", httpx.H(m.acceptMatches))
		r.Post("/sync", httpx.H(m.syncNow))
		r.Get("/records", httpx.H(m.records))
		r.Post("/retry", httpx.H(m.retry))
		r.Post("/qbd/password", httpx.H(m.qbdPassword))
		r.Get("/qbd/app.qwc", httpx.H(m.qwcFile))
	})
}

// StartWorkers sends pending work to QuickBooks Online or Xero every two minutes when automatic sync is on. For
// QuickBooks Desktop it only reads new Stripe payouts, which the next Web Connector run sends.
func StartWorkers(ctx context.Context, a *app.App) {
	m := &module{a: a}
	go func() {
		t := time.NewTicker(2 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if a.Maint.Active() { // maintenance mode: no background work
				continue
			}
			if a.SingleCompany(ctx) { // accounting sync is turned off in single company mode
				continue
			}
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						slog.Error("accounting worker panicked", "panic", rec)
					}
				}()
				cfg, err := loadSettings(ctx, a)
				if err != nil {
					return
				}
				if cfg.Provider == "qbd" && cfg.SyncPayouts && cfg.SyncFrom != "" {
					if err := fetchPayouts(ctx, a, cfg); err != nil {
						slog.Warn("accounting payouts", "err", err)
					}
					return
				}
				if !cfg.AutoSync || (cfg.Provider != "qbo" && cfg.Provider != "xero") {
					return
				}
				var incomplete *errSetupIncomplete
				if _, err := m.runPass(ctx); err != nil && !errors.Is(err, errNotConnected) && !errors.Is(err, errBusy) && !errors.As(err, &incomplete) {
					slog.Warn("accounting sync", "err", err)
				}
			}()
		}
	}()
}

var errNotConnected = errors.New("not connected to an accounting system")

// runPass sends what is pending to QuickBooks Online or Xero, one pass at a time across servers.
func (m *module) runPass(ctx context.Context) (Stats, error) {
	conn, err := m.a.DB.Acquire(ctx)
	if err != nil {
		return Stats{}, err
	}
	defer conn.Release()
	var got bool
	if err := conn.QueryRow(ctx, `select pg_try_advisory_lock($1)`, passLock).Scan(&got); err != nil {
		return Stats{}, err
	}
	if !got {
		return Stats{}, errBusy
	}
	defer conn.Exec(context.Background(), `select pg_advisory_unlock($1)`, passLock) //nolint:errcheck
	r, cfg, err := m.remote(ctx)
	if err != nil {
		return Stats{}, err
	}
	c, _ := loadConnection(ctx, m.a)
	ck, err := m.checklistFor(ctx, cfg, c)
	if err != nil {
		return Stats{}, err
	}
	if !ck.Ready {
		return Stats{}, &errSetupIncomplete{left: ck.blocking()}
	}
	cat, err := loadCatalog(ctx, m.a, cfg.Provider)
	if err != nil {
		return Stats{}, err
	}
	if x, ok := r.(*xero); ok {
		x.cat = cat
	}
	var payoutErr error
	if cfg.SyncPayouts {
		payoutErr = fetchPayouts(ctx, m.a, cfg)
	}
	p := newPusher(m.a, cfg, r, cat)
	st, err := p.pass(ctx)
	if err == nil {
		err = payoutErr
	}
	now := time.Now()
	c.LastPassAt, c.LastError = &now, ""
	if err != nil {
		c.LastError = err.Error()
	}
	_ = m.a.SetSetting(ctx, keyConnection, c)
	return st, err
}

// isConnected reports whether the accounting system can be reached (QuickBooks Desktop: a Web Connector
// password exists).
func (m *module) isConnected(ctx context.Context, cfg *Settings, conn *Connection) bool {
	switch cfg.Provider {
	case "qbd":
		pass, _ := m.a.GetSecret(ctx, keyQBDPass)
		return pass != ""
	case "qbo", "xero":
		token, _ := m.a.GetSecret(ctx, keyToken)
		return token != "" && conn.TenantID != ""
	}
	return false
}

// setup gathers what the mapping screen and the checklist need.
type setup struct {
	facts     *facts
	cat       *catalog
	rows      []mapRow
	customers *reviewCounts
	vendors   *reviewCounts
	checklist *checklist
}

func (m *module) loadSetup(ctx context.Context, cfg *Settings, conn *Connection) (*setup, error) {
	su := &setup{}
	var err error
	if su.facts, err = loadFacts(ctx, m.a); err != nil {
		return nil, err
	}
	if cfg.Provider != "" {
		if su.cat, err = loadCatalog(ctx, m.a, cfg.Provider, "account", "item", "tax_code", "vendor", "contact"); err != nil {
			return nil, err
		}
		if _, su.customers, err = review(ctx, m.a, cfg.Provider, "client"); err != nil {
			return nil, err
		}
		if cfg.SyncPurchases {
			if _, su.vendors, err = review(ctx, m.a, cfg.Provider, "vendor"); err != nil {
				return nil, err
			}
		}
	}
	su.rows = mapRows(cfg, su.facts, su.cat)
	su.checklist = buildChecklist(cfg, m.isConnected(ctx, cfg, conn), conn, su.cat, su.rows, su.facts, su.customers, su.vendors)
	return su, nil
}

// checklistFor works out the setup checklist.
func (m *module) checklistFor(ctx context.Context, cfg *Settings, conn *Connection) (*checklist, error) {
	su, err := m.loadSetup(ctx, cfg, conn)
	if err != nil {
		return nil, err
	}
	return su.checklist, nil
}

// ---------------------------------------------------------------- OAuth (QuickBooks Online, Xero)

func (m *module) redirectURL() string { return m.a.PublicURL() + "/api/v1/accounting/callback" }

func (m *module) oauthConfig(ctx context.Context, cfg *Settings) (*oauth2.Config, error) {
	secret, err := m.a.GetSecret(ctx, keySecret)
	if err != nil {
		return nil, err
	}
	if cfg.ClientID == "" || secret == "" {
		return nil, httpx.BadRequest("enter the app's client ID and client secret first")
	}
	oc := &oauth2.Config{ClientID: cfg.ClientID, ClientSecret: secret, RedirectURL: m.redirectURL()}
	switch cfg.Provider {
	case "qbo":
		oc.Scopes = []string{"com.intuit.quickbooks.accounting"}
		oc.Endpoint = oauth2.Endpoint{AuthURL: qboAuthURL, TokenURL: qboTokenURL, AuthStyle: oauth2.AuthStyleInHeader}
	case "xero":
		scopes := cfg.XeroScopes
		if strings.TrimSpace(scopes) == "" {
			scopes = xeroDefaultScopes
		}
		oc.Scopes = strings.Fields(scopes)
		oc.Endpoint = oauth2.Endpoint{AuthURL: xeroAuthURL, TokenURL: xeroTokenURL, AuthStyle: oauth2.AuthStyleInHeader}
	default:
		return nil, httpx.BadRequest("choose QuickBooks Online or Xero first")
	}
	return oc, nil
}

func tokenContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: 30 * time.Second})
}

// httpClient returns a client that signs requests with the stored token, refreshing and saving it as needed.
func (m *module) httpClient(ctx context.Context, cfg *Settings) (*http.Client, error) {
	raw, err := m.a.GetSecret(ctx, keyToken)
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, errNotConnected
	}
	var tok oauth2.Token
	if err := json.Unmarshal([]byte(raw), &tok); err != nil {
		return nil, errNotConnected
	}
	oc, err := m.oauthConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	fresh, err := oc.TokenSource(tokenContext(ctx), &tok).Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && (re.ErrorCode == "invalid_grant" || re.Response.StatusCode == http.StatusUnauthorized) {
			return nil, errDisconnected
		}
		return nil, fmt.Errorf("refresh the %s authorization: %w", providerName(cfg.Provider), err)
	}
	if fresh.AccessToken != tok.AccessToken || fresh.RefreshToken != tok.RefreshToken {
		b, _ := json.Marshal(fresh)
		if err := m.a.SetSecret(ctx, keyToken, string(b)); err != nil {
			return nil, err
		}
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: &oauth2.Transport{Source: oauth2.StaticTokenSource(fresh)}}, nil
}

// remote returns the connected accounting system's API client.
func (m *module) remote(ctx context.Context) (remote, *Settings, error) {
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return nil, nil, err
	}
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return nil, nil, err
	}
	if (cfg.Provider != "qbo" && cfg.Provider != "xero") || conn.TenantID == "" {
		return nil, cfg, errNotConnected
	}
	if err := m.checkCompany(ctx, cfg.Provider, conn); err != nil {
		return nil, cfg, err
	}
	c, err := m.httpClient(ctx, cfg)
	if err != nil {
		return nil, cfg, err
	}
	if cfg.Provider == "qbo" {
		return &qbo{c: c, base: qboBase(cfg.Sandbox), realm: conn.TenantID, cfg: cfg}, cfg, nil
	}
	return &xero{c: c, tenant: conn.TenantID, cfg: cfg, cat: &catalog{byKey: map[string]*entry{}}}, cfg, nil
}

type oauthState struct {
	State    string    `json:"state"`
	Provider string    `json:"provider"`
	UserID   int64     `json:"user_id"`
	Expires  time.Time `json:"expires"`
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// POST /accounting/connect returns the address that asks the accounting system for access.
func (m *module) connect(w http.ResponseWriter, r *http.Request) error {
	cfg, err := loadSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	oc, err := m.oauthConfig(r.Context(), cfg)
	if err != nil {
		return err
	}
	st := oauthState{State: randomHex(24), Provider: cfg.Provider, UserID: auth.From(r.Context()).ID, Expires: time.Now().Add(15 * time.Minute)}
	if err := m.a.SetSetting(r.Context(), keyState, st); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"url": oc.AuthCodeURL(st.State, oauth2.AccessTypeOffline)})
	return nil
}

// GET /accounting/callback: the accounting system sends the administrator back here.
func (m *module) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	back := func(problem string) {
		u := "/admin/accounting?connected=1"
		if problem != "" {
			u = "/admin/accounting?error=" + urlQueryEscape(problem)
		}
		http.Redirect(w, r, u, http.StatusFound)
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		back("The accounting system did not grant access (" + e + ").")
		return
	}
	var st oauthState
	_, _ = m.a.GetSetting(ctx, keyState, &st)
	_ = m.a.SetSetting(ctx, keyState, oauthState{})
	u := auth.From(ctx)
	if st.State == "" || q.Get("state") != st.State || time.Now().After(st.Expires) || u == nil || u.ID != st.UserID {
		back("The sign-in expired or did not start here. Try Connect again.")
		return
	}
	cfg, err := loadSettings(ctx, m.a)
	if err != nil || cfg.Provider != st.Provider {
		back("The accounting system changed while connecting. Try again.")
		return
	}
	oc, err := m.oauthConfig(ctx, cfg)
	if err != nil {
		back(err.Error())
		return
	}
	tok, err := oc.Exchange(tokenContext(ctx), q.Get("code"))
	if err != nil {
		slog.Warn("accounting token exchange", "err", err)
		back("The accounting system refused the sign-in. Check the client ID, client secret, and redirect address.")
		return
	}
	b, _ := json.Marshal(tok)
	n := &newCompany{Provider: cfg.Provider, FoundAt: time.Now(), FoundBy: u.Name, token: string(b)}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &oauth2.Transport{Source: oauth2.StaticTokenSource(tok)}}
	switch cfg.Provider {
	case "qbo":
		n.ID = q.Get("realmId")
		n.Name, err = (&qbo{c: client, base: qboBase(cfg.Sandbox), realm: n.ID, cfg: cfg}).company(ctx)
	case "xero":
		n.ID, n.Name, err = xeroTenant(ctx, client)
	}
	if err != nil || n.ID == "" {
		slog.Warn("accounting connect", "err", err)
		back("The company could not be read, so nothing changed. Try Connect again.")
		return
	}
	waits, err := m.arrived(ctx, cfg, n)
	if err != nil {
		slog.Warn("accounting connect", "err", err)
		var he *httpx.Error
		if errors.As(err, &he) {
			back("The connection was not saved: " + he.Message + ".")
			return
		}
		back("The connection could not be saved.")
		return
	}
	if waits {
		http.Redirect(w, r, "/admin/accounting", http.StatusFound) // the page shows the company and asks
		return
	}
	m.a.Audit(r, "connect", "accounting", cfg.Provider, 0, "Connected "+providerName(cfg.Provider)+": "+n.Name)
	m.readLists(ctx)
	back("")
}

// readLists reads the catalog of a company that was just connected.
func (m *module) readLists(ctx context.Context) {
	if rm, cfg, err := m.remote(ctx); err == nil {
		if err := m.fetchCatalog(ctx, cfg.Provider, rm); err != nil {
			slog.Warn("accounting catalog", "err", err)
		}
	}
}

func urlQueryEscape(s string) string {
	return strings.NewReplacer("%", "%25", "&", "%26", "#", "%23", "+", "%2B", " ", "+", "?", "%3F", "=", "%3D").Replace(s)
}

// POST /accounting/disconnect forgets the authorization (the sync history stays, with the company it belongs to).
func (m *module) disconnect(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return err
	}
	if _, err := m.linkedCompany(ctx, cfg.Provider, conn); err != nil {
		return err
	}
	if err := m.a.SetSecret(ctx, keyToken, ""); err != nil {
		return err
	}
	if err := m.forgetNewCompany(ctx); err != nil {
		return err
	}
	conn.TenantID, conn.Company, conn.ConnectedAt, conn.ConnectedBy = "", "", nil, ""
	if err := m.a.SetSetting(ctx, keyConnection, conn); err != nil {
		return err
	}
	m.a.Audit(r, "disconnect", "accounting", cfg.Provider, 0, "Disconnected "+providerName(cfg.Provider))
	return m.status(w, r)
}

// ---------------------------------------------------------------- settings and status

// GET /accounting
func (m *module) status(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return err
	}
	linked, err := m.linkedCompany(ctx, cfg.Provider, conn)
	if err != nil {
		return err
	}
	waiting, err := m.waitingCompany(ctx, cfg.Provider)
	if err != nil {
		return err
	}
	secret, _ := m.a.GetSecret(ctx, keySecret)
	qbdPass, _ := m.a.GetSecret(ctx, keyQBDPass)
	counts := map[string]int{}
	rows, err := m.a.DB.Query(ctx, `select case when status = 'failed' and missing is not null then 'waiting' else status end, count(*)
		from accounting_sync where provider = $1 and entity not in ('client', 'vendor') group by 1`, cfg.Provider)
	if err != nil {
		return err
	}
	for rows.Next() {
		var s string
		var n int
		if rows.Scan(&s, &n) == nil {
			counts[s] = n
		}
	}
	rows.Close()
	pendingCount := 0
	if cfg.Provider != "" {
		if w, err := pending(ctx, m.a, cfg.Provider, cfg, 1000); err == nil {
			pendingCount = w.count()
		}
	}
	su, err := m.loadSetup(ctx, cfg, conn)
	if err != nil {
		return err
	}
	cat, err := summarizeCatalog(ctx, m.a, cfg.Provider, conn)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{
		"settings": cfg, "connection": conn, "company": linked, "new_company": waiting, "catalog": cat, "connected": m.isConnected(ctx, cfg, conn),
		"has_client_secret": secret != "", "has_qbd_password": qbdPass != "",
		"redirect_url": m.redirectURL(), "qbwc_url": m.a.PublicURL() + "/api/v1/public/accounting/qbwc",
		"counts": counts, "pending": pendingCount, "sync_from": cfg.syncFrom(),
		"checklist": su.checklist, "mapping": su.rows, "billing": su.facts.Billing,
		"review": map[string]*reviewCounts{"client": su.customers, "vendor": su.vendors},
	})
	return nil
}

// PUT /accounting {settings..., client_secret, company_id}
func (m *module) save(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Settings
		ClientSecret *string `json:"client_secret"`
		CompanyID    *string `json:"company_id"` // the company the page was loaded for
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	old, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return err
	}
	if err := m.checkPageCompany(ctx, old.Provider, conn, in.CompanyID); err != nil {
		return err
	}
	s := in.Settings
	if s.Provider != "" && providerName(s.Provider) == "" {
		return httpx.BadRequest("choose qbo, xero, or qbd")
	}
	if s.SyncFrom == "" {
		s.SyncFrom = old.syncFrom()
	}
	if _, err := time.Parse("2006-01-02", s.SyncFrom); err != nil {
		return httpx.BadRequest("sync from is a date like 2026-12-01")
	}
	s.ClientID, s.XeroScopes = strings.TrimSpace(s.ClientID), strings.Join(strings.Fields(s.XeroScopes), " ")
	s.normalize()
	for k, ref := range s.Map {
		if !validKey(k) {
			return httpx.BadRequest("unknown mapping " + k)
		}
		s.Map[k] = Ref{ID: strings.TrimSpace(ref.ID), Name: trunc(ref.Name, 500), Code: trunc(ref.Code, 50)}
	}
	if s.Provider != old.Provider || s.ClientID != old.ClientID || s.Sandbox != old.Sandbox {
		// Another system or app: the old authorization, lists, and mappings no longer apply. Links and records stay with
		// their company, which the next connection is compared with.
		if _, err := m.linkedCompany(ctx, old.Provider, conn); err != nil {
			return err
		}
		if err := m.forgetNewCompany(ctx); err != nil {
			return err
		}
		_ = m.a.SetSecret(ctx, keyToken, "")
		conn.TenantID, conn.Company, conn.ConnectedAt, conn.ConnectedBy, conn.LastError = "", "", nil, "", ""
		_ = m.a.SetSetting(ctx, keyConnection, conn)
		if s.Provider != old.Provider {
			s.Map = map[string]Ref{}
		}
	}
	if in.ClientSecret != nil {
		if err := m.a.SetSecret(ctx, keySecret, strings.TrimSpace(*in.ClientSecret)); err != nil {
			return err
		}
	}
	if err := m.a.SetSetting(ctx, keySettings, s); err != nil {
		return err
	}
	m.a.Audit(r, "update", "setting", keySettings, 0, "Updated accounting sync settings"+mapChanges(old, &s))
	// A new mapping or rule may unblock records that wait for one.
	if s.Provider != "" {
		if err := retryMissing(ctx, m.a, s.Provider, ""); err != nil {
			return err
		}
	}
	return m.status(w, r)
}

// validKey accepts the mapping keys mapping.go defines.
func validKey(k string) bool {
	switch k {
	case keyIncomeDefault, keyIncomeLabor, keyIncomeRecurring, keyIncomeProject, keyIncomeProducts, keyIncomeMaterials, keyDiscount, keySurcharge,
		keyAR, keyDepositDefault, keyStripeCard, keyStripeACH, keyPayoutBank, keyStripeFees, keyAP, keyExpenseDefault, keyExpenseParts,
		keyExpenseStock, keyExpenseShipping, keyExpenseTax, keyPaidFromDefault, keyVendorDefault, "tax.0":
		return true
	}
	for _, mm := range manualMethods {
		if k == "deposit."+mm.method {
			return true
		}
	}
	for _, prefix := range []string{keyIncomeLabor + ".", "product.", "tax.", "paid_from."} {
		if rest, ok := strings.CutPrefix(k, prefix); ok {
			_, err := strconv.ParseInt(rest, 10, 64)
			return err == nil
		}
	}
	for _, prefix := range []string{keyIncomeCategory, keyExpenseCategory} {
		if rest, ok := strings.CutPrefix(k, prefix); ok {
			return rest != "" && len(rest) <= 100
		}
	}
	return false
}

// mapChanges describes mapping changes for the audit log.
func mapChanges(old, cur *Settings) string {
	var changed []string
	for k, r := range cur.Map {
		if old.Map[k] != r {
			changed = append(changed, k+" → "+nonEmpty(r.Name, r.Code, r.ID))
		}
	}
	for k := range old.Map {
		if _, ok := cur.Map[k]; !ok {
			changed = append(changed, k+" cleared")
		}
	}
	if len(changed) == 0 {
		return ""
	}
	sort.Strings(changed)
	return ": " + strings.Join(limit(changed, 20), "; ")
}

// problem turns an accounting system's error into a message for the administrator.
func (m *module) problem(err error) error {
	var he *httpx.Error
	if errors.As(err, &he) {
		return err
	}
	if errors.Is(err, errNotConnected) || errors.Is(err, errDisconnected) {
		return httpx.BadRequest(err.Error())
	}
	return &httpx.Error{Status: http.StatusBadGateway, Message: err.Error()}
}

// POST /accounting/sync runs a pass now.
func (m *module) syncNow(w http.ResponseWriter, r *http.Request) error {
	cfg, err := loadSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	if cfg.Provider == "qbd" {
		return httpx.BadRequest("QuickBooks Desktop receives records when the Web Connector runs; use Update Selected in the Web Connector")
	}
	// Not tied to the request: a closed tab or a proxy timeout must not stop a pass between a remote create and
	// recording it.
	st, err := m.runPass(context.WithoutCancel(r.Context()))
	if errors.Is(err, errBusy) {
		return httpx.Conflict("a sync is already running; try again in a minute")
	}
	var incomplete *errSetupIncomplete
	if errors.As(err, &incomplete) {
		return &httpx.Error{Status: http.StatusConflict, Code: "setup_incomplete", Message: err.Error()}
	}
	if err != nil {
		return m.problem(err)
	}
	m.a.Audit(r, "sync", "accounting", cfg.Provider, 0, fmt.Sprintf("Synced %d invoices, %d payments, %d surcharges, %d purchases, %d bill payments, %d payouts, %d voids; %d failed",
		st.Invoices, st.Payments, st.Surcharges, st.Purchases, st.BillPays, st.Payouts, st.Voids, st.Failed))
	httpx.OK(w, st)
	return nil
}

// GET /accounting/records?status=failed|waiting|synced|voided&entity=
func (m *module) records(w http.ResponseWriter, r *http.Request) error {
	cfg, err := loadSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	status := q.Get("status")
	items, err := m.a.QueryMaps(r.Context(), `select s.entity, s.local_id, s.status, s.external_id, s.external_number, s.error, s.warning, s.missing,
			s.attempts, s.next_try_at, s.synced_at, s.updated_at,
			case s.entity when 'invoice' then (select i.prefix || i.number from invoices i where i.id = s.local_id)
				when 'client' then (select c.name from clients c where c.id = s.local_id)
				when 'vendor' then (select v.name from vendors v where v.id = s.local_id)
				when 'purchase' then (select p.po_number from purchases p where p.id = s.local_id)
				when 'purchase_payment' then (select p.po_number from purchases p where p.id = s.local_id)
				when 'payout' then (select o.stripe_payout_id from accounting_payouts o where o.id = s.local_id)
				else (select i.prefix || i.number from payments y join invoices i on i.id = y.invoice_id where y.id = s.local_id) end as label,
			case s.entity when 'invoice' then (select c.name from invoices i join clients c on c.id = i.client_id where i.id = s.local_id)
				when 'payment' then (select c.name from payments y join clients c on c.id = y.client_id where y.id = s.local_id)
				when 'surcharge' then (select c.name from payments y join clients c on c.id = y.client_id where y.id = s.local_id)
				when 'purchase' then (select coalesce(v.name, p.vendor_name) from purchases p left join vendors v on v.id = p.vendor_id where p.id = s.local_id)
				when 'purchase_payment' then (select coalesce(v.name, p.vendor_name) from purchases p left join vendors v on v.id = p.vendor_id where p.id = s.local_id)
				end as client_name
		from accounting_sync s where s.provider = $1 and s.status not in ('skipped', 'create')
			and ($2 = '' or ($2 = 'waiting' and s.status = 'failed' and s.missing is not null) or ($2 = 'failed' and s.status = 'failed') or s.status = $2)
			and ($3 = '' or s.entity = $3)
		order by s.updated_at desc limit 200`, cfg.Provider, status, q.Get("entity"))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// POST /accounting/retry tries every failed record again on the next pass.
func (m *module) retry(w http.ResponseWriter, r *http.Request) error {
	cfg, err := loadSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	tag, err := m.a.DB.Exec(r.Context(), `update accounting_sync set attempts = 0, next_try_at = now() where provider = $1 and status = 'failed'`, cfg.Provider)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"retrying": tag.RowsAffected()})
	return nil
}
