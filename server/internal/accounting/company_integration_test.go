//go:build integration

package accounting

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// companies stands in for QuickBooks Online and Xero: it has any number of companies and notes what each one is sent.
type companies struct {
	mu   sync.Mutex
	sent map[string][]string // company -> what was created or changed in it
	org  string              // the organization the next Xero authorization covers
}

func (c *companies) take(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := strings.Join(c.sent[id], ",")
	delete(c.sent, id)
	return s
}

func (c *companies) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/token":
		_, _ = io.WriteString(w, `{"access_token":"stand-in","refresh_token":"stand-in","token_type":"bearer","expires_in":3600}`)
	case r.URL.Path == "/connections":
		fmt.Fprintf(w, `[{"tenantId":%q,"tenantName":"Company %s","tenantType":"ORGANISATION"}]`, c.org, c.org)
	case parts[0] == "v3":
		id, what := parts[2], parts[3]
		q := r.URL.Query().Get("query")
		switch {
		case what == "companyinfo":
			fmt.Fprintf(w, `{"CompanyInfo":{"CompanyName":"Company %s"}}`, id)
		case strings.Contains(q, "from Item "):
			_, _ = io.WriteString(w, `{"QueryResponse":{"Item":[{"Id":"1","Name":"Services of `+id+`","Type":"Service","IncomeAccountRef":{"value":"79"}}]}}`)
		case strings.Contains(q, "from Account "):
			_, _ = io.WriteString(w, `{"QueryResponse":{"Account":[{"Id":"79","Name":"Sales","AccountType":"Income"},{"Id":"35","Name":"Checking","AccountType":"Bank"}]}}`)
		case what == "query":
			_, _ = io.WriteString(w, `{"QueryResponse":{}}`)
		case r.Method == "GET":
			_, _ = io.WriteString(w, `{"Invoice":{"Id":"130","SyncToken":"0"}}`)
		default:
			c.sent[id] = append(c.sent[id], what)
			_, _ = io.WriteString(w, `{"Customer":{"Id":"58","DisplayName":"C"},"Invoice":{"Id":"130","SyncToken":"0","DocNumber":"1","TotalAmt":150},"Payment":{"Id":"140"}}`)
		}
	default: // Xero lists
		if r.Method != "GET" {
			c.sent[r.Header.Get("Xero-Tenant-Id")] = append(c.sent[r.Header.Get("Xero-Tenant-Id")], r.URL.Path)
		}
		_, _ = io.WriteString(w, `{}`)
	}
}

// newCompanies points the module's requests to the stand-in for the length of the test.
func newCompanies(t *testing.T) *companies {
	c := &companies{sent: map[string][]string{}}
	srv := httptest.NewServer(c)
	was := []string{qboTokenURL, qboAPI, xeroTokenURL, xeroAPI, qboSandboxAPI}
	qboTokenURL, qboAPI, xeroTokenURL, xeroAPI, qboSandboxAPI = srv.URL+"/token", srv.URL, srv.URL+"/token", srv.URL, srv.URL
	t.Cleanup(func() {
		qboTokenURL, qboAPI, xeroTokenURL, xeroAPI, qboSandboxAPI = was[0], was[1], was[2], was[3], was[4]
		srv.Close()
	})
	return c
}

type companyFixture struct {
	t                   *testing.T
	ctx                 context.Context
	m                   *module
	client, inv, pay    int64
	skipped             int64
	provider, connected string
}

type companyStatus struct {
	Connected bool `json:"connected"`
	Settings  Settings
	Company   *company    `json:"company"`
	New       *newCompany `json:"new_company"`
	Conn      Connection  `json:"connection"`
	Catalog   catalogSummary
}

// newCompanyFixture sets up a provider with a client, an invoice, and a payment to send, and a client that is never sent.
func newCompanyFixture(t *testing.T, provider string) *companyFixture {
	featuresOnly(t)
	keepState(t)
	f := &companyFixture{t: t, ctx: context.Background(), m: &module{a: testApp}, provider: provider}
	f.client, f.inv, f.pay = fixture(t, stampNow())
	f.exec(`delete from settings where key like 'accounting%'`)
	f.exec(`delete from accounting_catalog`)
	// Links of other tests' leftovers would count as links here.
	var leftovers int
	f.must(testApp.DB.QueryRow(f.ctx, `select count(*) from accounting_sync where provider = $1`, provider).Scan(&leftovers))
	if leftovers > 0 {
		t.Fatalf("%d sync records of another test are left", leftovers)
	}
	f.must(testApp.DB.QueryRow(f.ctx, `insert into clients (name) values ($1) returning id`, "Never sent "+stampNow()).Scan(&f.skipped))
	f.exec(`insert into accounting_sync (provider, entity, local_id, status) values ($1, 'client', $2, 'skipped')`, provider, f.skipped)
	t.Cleanup(func() {
		f.exec(`delete from accounting_sync where provider = $1`, provider)
		f.exec(`delete from clients where id = $1`, f.skipped)
	})
	f.setup()
	f.must(testApp.SetSecret(f.ctx, keySecret, "stand-in"))
	return f
}

func (f *companyFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *companyFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := testApp.DB.Exec(f.ctx, q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

// setup saves complete settings, as the administrator does on the mapping screen.
func (f *companyFixture) setup() {
	f.t.Helper()
	id := map[string]string{"qbo": "1", "xero": "1", "qbd": "80000001-1"}[f.provider]
	f.must(testApp.SetSetting(f.ctx, keySettings, Settings{Provider: f.provider, ClientID: "app", SyncFrom: "2030-01-01", SyncPayments: true, USSalesTax: true,
		NewCustomers: "create", NewVendors: "create", Map: map[string]Ref{"income.default": {ID: id}, "income.surcharge": {ID: id}, "deposit.default": {ID: "35"}}}))
}

// connect signs in to a company the way the browser does and returns where it is sent back to.
func (f *companyFixture) connect(id string) string {
	f.t.Helper()
	admin := &auth.User{ID: 1, Name: "Admin", Role: "admin"}
	ctx := auth.WithUser(f.ctx, admin)
	w := httptest.NewRecorder()
	httpx.H(f.m.connect).ServeHTTP(w, httptest.NewRequest("POST", "/accounting/connect", nil).WithContext(ctx))
	var res struct{ URL string }
	f.must(json.Unmarshal(w.Body.Bytes(), &res))
	u, err := url.Parse(res.URL)
	f.must(err)
	w = httptest.NewRecorder()
	f.m.callback(w, httptest.NewRequest("GET", "/accounting/callback?code=x&realmId="+id+"&state="+u.Query().Get("state"), nil).WithContext(ctx))
	return w.Header().Get("Location")
}

func (f *companyFixture) status() (s companyStatus) {
	f.t.Helper()
	f.must(json.Unmarshal(call(f.t, f.m.status, "GET", ""), &s))
	return s
}

// decide answers the question about a company and returns the status code.
func (f *companyFixture) decide(id, action string) int {
	f.t.Helper()
	b, _ := json.Marshal(map[string]string{"id": id, "action": action})
	r := httptest.NewRequest("POST", "/accounting/company", strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	httpx.H(f.m.decideCompany).ServeHTTP(w, r)
	return w.Code
}

// links counts the sync records that point to a record in the accounting system.
func (f *companyFixture) links() (n int) {
	f.t.Helper()
	f.must(testApp.DB.QueryRow(f.ctx, `select count(*) from accounting_sync where provider = $1 and external_id is not null`, f.provider).Scan(&n))
	return n
}

func TestConnectingAnotherCompany(t *testing.T) {
	f := newCompanyFixture(t, "qbo")
	c := newCompanies(t)
	const asked, done = "/admin/accounting", "/admin/accounting?connected=1"

	// A connection made before the company was kept: it goes on, and the next pass keeps the company.
	f.must(testApp.SetSetting(f.ctx, keyConnection, Connection{TenantID: "100", Company: "Company 100"}))
	f.must(testApp.SetSecret(f.ctx, keyToken, `{"access_token":"earlier","token_type":"bearer"}`))
	f.must(saveCatalog(f.ctx, testApp, "qbo", catalogKinds, []entry{{Kind: "item", ID: "1", Name: "Services", AccountID: "79"}, {Kind: "account", ID: "35", Name: "Checking", Type: "Bank"}}))
	if st, err := f.m.runPass(f.ctx); err != nil || st.Invoices != 1 || st.Payments != 1 {
		t.Fatalf("the existing connection does not go on: %+v, %v", st, err)
	}
	if got := c.take("100"); got != "customer,invoice,payment" {
		t.Fatalf("company 100 was sent %q", got)
	}
	if s := f.status(); s.Company == nil || s.Company.ID != "100" || s.New != nil {
		t.Fatalf("the company was not kept: %+v, waiting %+v", s.Company, s.New)
	}

	// Another company connects: the administrator is asked, and passes go on with the first one.
	if loc := f.connect("200"); loc != asked {
		t.Fatalf("connecting another company went to %s", loc)
	}
	s := f.status()
	if s.New == nil || s.New.ID != "200" || s.New.Name != "Company 200" || s.New.CanKeep || s.Conn.TenantID != "100" || !s.Connected {
		t.Fatalf("waiting: %+v, connection: %+v", s.New, s.Conn)
	}
	f.exec(`update invoices set due_date = '2030-02-15', updated_at = now() where id = $1`, f.inv)
	if _, err := f.m.runPass(f.ctx); err != nil {
		t.Fatal(err)
	}
	if one, two := c.take("100"), c.take("200"); one != "invoice" || two != "" {
		t.Errorf("while asking, company 100 was sent %q and company 200 %q", one, two)
	}
	if code := f.decide("200", "same_company"); code != http.StatusBadRequest {
		t.Errorf("another company was taken for the same one: %d", code)
	}

	// Cancel: everything stays.
	if code := f.decide("200", "cancel"); code != http.StatusOK {
		t.Fatalf("cancel: %d", code)
	}
	if s := f.status(); s.New != nil || s.Conn.TenantID != "100" || len(s.Settings.Map) != 3 || f.links() != 3 {
		t.Errorf("after cancel: %+v with %d links", s, f.links())
	}
	if tok, _ := testApp.GetSecret(f.ctx, keyNewToken); tok != "" {
		t.Error("the authorization of the company that was not connected is still stored")
	}

	// The same company again: nothing is asked, and everything stays.
	if loc := f.connect("100"); loc != done || f.links() != 3 {
		t.Errorf("connecting the same company went to %s with %d links", loc, f.links())
	}

	// Start with new links. The answer counts only for the company that was shown.
	f.connect("300")
	f.connect("200")
	if code := f.decide("300", "new_links"); code != http.StatusConflict || f.links() != 3 {
		t.Errorf("an answer about another company: %d, %d links", code, f.links())
	}
	if code := f.decide("200", "new_links"); code != http.StatusOK {
		t.Fatalf("new links: %d", code)
	}
	s = f.status()
	if s.New != nil || s.Company.ID != "200" || s.Conn.TenantID != "200" || len(s.Settings.Map) != 0 || s.Settings.SyncFrom != "" || f.links() != 0 {
		t.Errorf("after starting with new links: %+v with %d links", s, f.links())
	}
	if cat, err := loadCatalog(f.ctx, testApp, "qbo"); err != nil || cat.get("item", "1") == nil || cat.get("item", "1").Name != "Services of 200" {
		t.Errorf("the lists of the new company were not read: %v", err)
	}
	var skipped bool
	f.must(testApp.DB.QueryRow(f.ctx, `select exists (select 1 from accounting_sync where provider = 'qbo' and entity = 'client' and local_id = $1 and status = 'skipped')`, f.skipped).Scan(&skipped))
	if !skipped {
		t.Error("a client that is never sent lost that decision")
	}
	if _, err := f.m.runPass(f.ctx); err == nil {
		t.Error("a pass ran before the setup was done for the new company")
	}
	if one, two := c.take("100"), c.take("200"); one != "" || two != "" {
		t.Errorf("before the setup was done, company 100 was sent %q and company 200 %q", one, two)
	}
	// A page that still shows the first company cannot bring its mappings back.
	r := httptest.NewRequest("PUT", "/accounting", strings.NewReader(`{"provider":"qbo","client_id":"app","company_id":"100","map":{"income.default":{"id":"9"}}}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	if httpx.H(f.m.save).ServeHTTP(w, r); w.Code != http.StatusConflict {
		t.Errorf("settings for the earlier company were saved: %d", w.Code)
	}
	// Set up again: the invoice goes to the new company as a new one.
	f.setup()
	if _, err := f.m.runPass(f.ctx); err != nil {
		t.Fatal(err)
	}
	if one, two := c.take("100"), c.take("200"); one != "" || two != "customer,invoice,payment" {
		t.Errorf("after the setup, company 100 was sent %q and company 200 %q", one, two)
	}

	// Disconnecting keeps the company the links belong to.
	call(t, f.m.disconnect, "POST", "")
	if loc := f.connect("100"); loc != asked {
		t.Errorf("connecting another company after disconnecting went to %s", loc)
	}
	if s := f.status(); s.Connected || s.New == nil || s.New.CanKeep || s.Company.ID != "200" {
		t.Errorf("after disconnecting and connecting another company: %+v", s)
	}
	if _, err := f.m.runPass(f.ctx); err == nil || c.take("100") != "" {
		t.Errorf("something was sent while disconnected: %v", err)
	}
}

// Links whose company was disconnected before it was kept: the administrator says whether the company is the same.
func TestConnectingAfterAnUnknownCompany(t *testing.T) {
	f := newCompanyFixture(t, "qbo")
	c := newCompanies(t)
	f.exec(`insert into accounting_sync (provider, entity, local_id, status, external_id) values ('qbo', 'client', $1, 'synced', '58')`, f.client)
	if loc := f.connect("100"); loc != "/admin/accounting" {
		t.Fatalf("went to %s", loc)
	}
	if s := f.status(); s.New == nil || !s.New.CanKeep || s.Company != nil || s.Connected {
		t.Fatalf("status: %+v", s)
	}
	if _, err := f.m.runPass(f.ctx); err == nil || c.take("100") != "" {
		t.Errorf("something was sent before the decision: %v", err)
	}
	if code := f.decide("100", "same_company"); code != http.StatusOK {
		t.Fatalf("same company: %d", code)
	}
	if s := f.status(); !s.Connected || s.New != nil || s.Company == nil || s.Company.ID != "100" || len(s.Settings.Map) != 3 || f.links() != 1 {
		t.Errorf("after keeping the links: %+v with %d links", s, f.links())
	}
	if _, err := f.m.runPass(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := c.take("100"); got != "invoice,payment" {
		t.Errorf("company 100 was sent %q, want the invoice and payment of the linked customer", got)
	}
}

// The first company connects without a question, and Xero organizations are told apart the same way.
func TestConnectingXeroOrganizations(t *testing.T) {
	f := newCompanyFixture(t, "xero")
	c := newCompanies(t)
	f.exec(`update settings set value = jsonb_set(value, '{map}', '{}') where key = $1`, keySettings)
	c.org = "org-1"
	if loc := f.connect(""); loc != "/admin/accounting?connected=1" {
		t.Fatalf("the first organization went to %s", loc)
	}
	f.setup()
	c.org = "org-2"
	if loc := f.connect(""); loc != "/admin/accounting" {
		t.Errorf("another organization went to %s", loc)
	}
	if s := f.status(); s.New == nil || s.New.ID != "org-2" || s.Conn.TenantID != "org-1" {
		t.Errorf("status: %+v", s)
	}
	c.org = "org-1"
	if loc := f.connect(""); loc != "/admin/accounting?connected=1" {
		t.Errorf("the first organization again went to %s", loc)
	}
	if s := f.status(); s.New != nil || len(s.Settings.Map) != 3 {
		t.Errorf("status after the first organization came back: %+v", s)
	}
}

// QuickBooks Desktop: the first company file is kept without a question. A run with another file gets no request and
// says why, until the administrator decides or the file is open again.
func TestAnotherCompanyFile(t *testing.T) {
	f := newCompanyFixture(t, "qbd")
	f.must(testApp.SetSecret(f.ctx, keyQBDPass, "web-connector-pass"))
	reset := func() {
		sessions.Lock()
		sessions.m = map[string]*qbdSession{}
		sessions.Unlock()
	}
	reset()
	t.Cleanup(reset)
	f.exec(`delete from activities where kind = 'accounting.other_company'`)
	const first, moved, other = `C:\Books\First.qbw`, `D:\Books\First.qbw`, `C:\Books\Other.qbw`
	lists := `<ItemQueryRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><ItemServiceRet><ListID>80000001-1</ListID>` +
		`<FullName>Services</FullName></ItemServiceRet></ItemQueryRs>` +
		`<AccountQueryRs requestID="2" statusCode="0" statusSeverity="Info" statusMessage="OK"><AccountRet><ListID>35</ListID>` +
		`<FullName>Checking</FullName><AccountType>Bank</AccountType></AccountRet></AccountQueryRs>`
	// run is one Web Connector run with a file open. It returns the kinds of requests it got and the last error.
	run := func(file string) (reqs []string, last string) {
		t.Helper()
		ticket, status, _ := strings.Cut(soap(t, f.m, "authenticate", `<strUserName>kajigger</strUserName><strPassword>web-connector-pass</strPassword>`), "|")
		if status != "" {
			return nil, status
		}
		answers := map[string]string{"ItemQuery": lists,
			"CustomerAdd":       `<CustomerAddRs requestID="1" statusCode="0"><CustomerRet><ListID>8000000C-1</ListID><FullName>C</FullName></CustomerRet></CustomerAddRs>`,
			"InvoiceAdd":        `<InvoiceAddRs requestID="1" statusCode="0"><InvoiceRet><TxnID>1A-1</TxnID><RefNumber>1</RefNumber></InvoiceRet></InvoiceAddRs>`,
			"ReceivePaymentAdd": `<ReceivePaymentAddRs requestID="1" statusCode="0"><ReceivePaymentRet><TxnID>1B-1</TxnID></ReceivePaymentRet></ReceivePaymentAddRs>`}
		for range 10 {
			req := soap(t, f.m, "sendRequestXML", `<ticket>`+ticket+`</ticket><strHCPResponse></strHCPResponse><strCompanyFileName>`+file+`</strCompanyFileName><qbXMLMajorVers>16</qbXMLMajorVers>`)
			if req == "" {
				break
			}
			for kind, resp := range answers {
				if strings.Contains(req, "<"+kind+"Rq") {
					reqs = append(reqs, kind)
					var b strings.Builder
					_ = xml.EscapeText(&b, []byte(`<?xml version="1.0" ?><QBXML><QBXMLMsgsRs>`+resp+`</QBXMLMsgsRs></QBXML>`))
					soap(t, f.m, "receiveResponseXML", `<ticket>`+ticket+`</ticket><response>`+b.String()+`</response><hresult></hresult><message></message>`)
				}
			}
		}
		last = soap(t, f.m, "getLastError", `<ticket>`+ticket+`</ticket>`)
		soap(t, f.m, "closeConnection", `<ticket>`+ticket+`</ticket>`)
		return reqs, last
	}
	expect := func(what, file string, want string) {
		t.Helper()
		if reqs, last := run(file); strings.Join(reqs, ",") != want {
			t.Errorf("%s: requests %v (last error %q), want %s", what, reqs, last, want)
		}
	}
	refresh := func() { t.Helper(); call(t, f.m.refreshCatalog, "POST", "") }

	expect("the first run", first, "ItemQuery,CustomerAdd,InvoiceAdd,ReceivePaymentAdd")
	if s := f.status(); s.Company == nil || s.Company.ID != first || s.Company.Name != "First.qbw" || s.New != nil {
		t.Fatalf("the company file was not kept: %+v, waiting %+v", s.Company, s.New)
	}
	for range 2 {
		refresh()
		if reqs, last := run(other); len(reqs) != 0 || !strings.Contains(last, "Other.qbw") || !strings.Contains(last, "First.qbw") {
			t.Errorf("with another file open: requests %v, last error %q", reqs, last)
		}
	}
	var told int
	f.must(testApp.DB.QueryRow(f.ctx, `select count(*) from activities where kind = 'accounting.other_company'`).Scan(&told))
	if s := f.status(); s.New == nil || s.New.ID != other || !s.New.CanKeep || told != 1 {
		t.Errorf("waiting: %+v, told %d times", s.New, told)
	}
	expect("the first file again", strings.ToUpper(first), "ItemQuery")
	if s := f.status(); s.New != nil {
		t.Errorf("still waiting with the first file open: %+v", s.New)
	}

	// The file was moved: it is the same company, by both paths.
	refresh()
	if reqs, last := run(moved); len(reqs) != 0 || !strings.Contains(last, moved) || !strings.Contains(last, first) {
		t.Errorf("the moved file, which has the same name: requests %v, last error %q; want both paths", reqs, last)
	}
	var message string
	f.must(testApp.DB.QueryRow(f.ctx, `select message from activities where kind = 'accounting.other_company' order by id desc limit 1`).Scan(&message))
	if !strings.Contains(message, moved) || !strings.Contains(message, first) {
		t.Errorf("the activity says %q, want both paths", message)
	}
	if code := f.decide(moved, "same_company"); code != http.StatusOK || f.links() != 3 {
		t.Fatalf("same company: %d with %d links", code, f.links())
	}
	expect("the moved file, once it is known", moved, "ItemQuery")
	refresh()
	expect("the first path", first, "ItemQuery")

	// Another company from here on: its lists are read, and nothing else happens before the setup is done.
	refresh()
	expect("another file", other, "")
	if code := f.decide(other, "new_links"); code != http.StatusOK || f.links() != 0 {
		t.Fatalf("new links: %d with %d links", code, f.links())
	}
	expect("the new company", other, "ItemQuery")
	if s := f.status(); s.Company.ID != other || len(s.Settings.Map) != 0 || s.Settings.SyncFrom != "" {
		t.Errorf("after starting with new links: %+v", s)
	}
	f.setup()
	expect("the new company, set up", other, "CustomerAdd,InvoiceAdd,ReceivePaymentAdd")
}
