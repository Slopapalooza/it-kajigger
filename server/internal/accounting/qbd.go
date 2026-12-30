package accounting

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"kajigger/internal/httpx"
)

// QuickBooks Desktop has no cloud API. The QuickBooks Web Connector, installed beside QuickBooks, calls this
// server's SOAP endpoint on a schedule, asks for qbXML requests one at a time, runs them against the open
// company file, and returns the responses. Each Web Connector session reads the catalog when it is old or a
// refresh was asked for, then (once the setup checklist is done) sends the pending customers, invoices,
// payments, card surcharges, vendors, bills, bill payments, payouts, and voids.

const qbdNS = "http://developer.intuit.com/"

// qbdStep is one qbXML request in a session and what it is for.
type qbdStep struct {
	kind     string // catalog | customer_add | customer_query | vendor_add | vendor_query | invoice_add | payment_add | surcharge_add | txn_void | bill_add | bill_void | bill_pay | payout_add
	localID  int64
	clientID int64
	hash     string
	updated  *time.Time
	xml      string
	ref      string // a lookup: the reference number and date of the transaction it looks for
	date     string
}

type qbdSession struct {
	mu       sync.Mutex // the Web Connector calls one at a time, but nothing stops two calls with one ticket
	created  time.Time
	used     time.Time // the last call; a session idle for an hour is dropped
	pending  *qbdStep  // sent, waiting for its response
	next     *qbdStep  // found while handling the last response
	skip     map[string]bool
	steps    int
	catalog  bool
	lastErr  string
	file     string // the company file this session may work with (checkFile)
	majorVer int
	rv       *resolver
}

type qbdSessions struct {
	sync.Mutex
	m map[string]*qbdSession
}

var sessions = &qbdSessions{m: map[string]*qbdSession{}}

func (s *qbdSessions) get(ticket string) *qbdSession {
	s.Lock()
	defer s.Unlock()
	s.expire()
	v := s.m[ticket]
	if v != nil {
		v.used = time.Now()
	}
	return v
}

// live reports whether ticket names a running session, without counting as a call.
func (s *qbdSessions) live(ticket string) bool {
	s.Lock()
	defer s.Unlock()
	s.expire()
	return s.m[ticket] != nil
}

// expire drops sessions idle for an hour (a long run against a slow company file keeps its session). Locked.
func (s *qbdSessions) expire() {
	for k, v := range s.m {
		if time.Since(v.used) > time.Hour {
			delete(s.m, k)
		}
	}
}

// busy reports whether another Web Connector session is running (it called in the last 10 minutes). Two at once,
// say from two workstations with the same .qwc file, would both send the same invoices.
func (s *qbdSessions) busy() bool {
	s.Lock()
	defer s.Unlock()
	s.expire()
	for _, v := range s.m {
		if time.Since(v.used) < 10*time.Minute {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- SOAP

type qbwcCall struct {
	XMLName            xml.Name
	StrUserName        string `xml:"strUserName"`
	StrPassword        string `xml:"strPassword"`
	Ticket             string `xml:"ticket"`
	StrVersion         string `xml:"strVersion"`
	StrCompanyFileName string `xml:"strCompanyFileName"`
	QBXMLMajorVers     int    `xml:"qbXMLMajorVers"`
	Response           string `xml:"response"`
	HResult            string `xml:"hresult"`
	Message            string `xml:"message"`
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func soapReply(w http.ResponseWriter, method, inner string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" `+
		`xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body>`+
		`<%sResponse xmlns="%s"><%sResult>%s</%sResult></%sResponse></soap:Body></soap:Envelope>`, method, qbdNS, method, inner, method, method)
}

// POST /public/accounting/qbwc: the Web Connector's SOAP calls.
func (m *module) qbwc(w http.ResponseWriter, r *http.Request) {
	// The endpoint is public and its requests can be large: read nothing unless QuickBooks Desktop is the chosen
	// accounting system (the password check comes later, inside the SOAP call).
	if cfg, err := loadSettings(r.Context(), m.a); err != nil || cfg.Provider != "qbd" {
		http.NotFound(w, r)
		return
	}
	// readQBWC has size limits of its own. The deadline goes once the call names a running session: a company file's
	// whole catalog can take minutes over a slow line.
	httpx.BodyLimit(r, httpx.NoBodyLimit, qbwcOpenTime)
	body, err := readQBWC(r.Body, func(ticket string) bool {
		if !sessions.live(ticket) {
			return false
		}
		httpx.TrustBody(r)
		return true
	})
	switch {
	case errors.Is(err, errQBWCTooLarge):
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	case err != nil:
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var env struct {
		Body struct {
			Inner []byte `xml:",innerxml"`
		} `xml:"Body"`
	}
	var call qbwcCall
	if xml.Unmarshal(body, &env) != nil || xml.Unmarshal(env.Body.Inner, &call) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	method := call.XMLName.Local
	switch method {
	case "serverVersion":
		soapReply(w, method, "1.0")
	case "clientVersion":
		soapReply(w, method, "") // any Web Connector version is fine
	case "authenticate":
		ticket, status := m.qbdAuthenticate(ctx, call.StrUserName, call.StrPassword)
		soapReply(w, method, "<string>"+esc(ticket)+"</string><string>"+esc(status)+"</string>")
	case "sendRequestXML":
		soapReply(w, method, esc(m.qbdSend(ctx, call.Ticket, call.StrCompanyFileName, call.QBXMLMajorVers)))
	case "receiveResponseXML":
		soapReply(w, method, fmt.Sprint(m.qbdReceive(ctx, call.Ticket, call.Response, call.HResult, call.Message)))
	case "connectionError":
		// Logged and kept only for a live session: the method needs no password, so anyone can call it.
		if s := sessions.get(call.Ticket); s != nil {
			msg := clipRunes(call.Message, 200)
			s.mu.Lock()
			s.lastErr = "QuickBooks could not be opened: " + msg
			s.mu.Unlock()
			slog.Warn("QuickBooks Web Connector connection error", "hresult", clipRunes(call.HResult, 40), "message", msg)
		}
		soapReply(w, method, "done")
	case "getLastError":
		msg := "No error"
		if s := sessions.get(call.Ticket); s != nil {
			s.mu.Lock()
			if s.lastErr != "" {
				msg = s.lastErr
			}
			s.mu.Unlock()
		}
		soapReply(w, method, esc(msg))
	case "closeConnection":
		sessions.Lock()
		delete(sessions.m, call.Ticket)
		sessions.Unlock()
		soapReply(w, method, "OK")
	default:
		http.Error(w, "unknown method", http.StatusBadRequest)
	}
}

// Web Connector request sizes. Only a call that carries a live session's ticket can bring a large qbXML document
// (the company's host details, or a response such as the whole catalog); every other call is small, so a caller
// without a ticket cannot make the server buffer and parse a large body.
const (
	qbwcMaxSmall = 64 << 10
	qbwcMaxLarge = 32 << 20
	qbwcOpenTime = 10 * time.Second // for all of a call without such a ticket
)

var errQBWCTooLarge = errors.New("request too large")

// limitReader reads up to limit bytes and fails with errQBWCTooLarge past that. The limit can be raised while
// reading.
type limitReader struct {
	r     io.Reader
	n     int64
	limit int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n > l.limit {
		return 0, errQBWCTooLarge
	}
	if room := l.limit - l.n + 1; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.limit {
		return n, errQBWCTooLarge
	}
	return n, err
}

// readQBWC reads a Web Connector request. It first reads the SOAP method and, for the calls that send qbXML, the
// ticket, which comes first in those calls; the body may then grow past qbwcMaxSmall only when live says the ticket
// names a running session.
func readQBWC(body io.Reader, live func(ticket string) bool) ([]byte, error) {
	lr := &limitReader{r: body, limit: qbwcMaxSmall}
	var buf bytes.Buffer
	dec := xml.NewDecoder(io.TeeReader(lr, &buf))
	method, ticket, err := peekQBWC(dec)
	if err != nil {
		if errors.Is(err, errQBWCTooLarge) {
			return nil, err
		}
		// Not a SOAP call this server reads; let the full parse refuse it.
	}
	if (method == "sendRequestXML" || method == "receiveResponseXML") && ticket != "" && live(ticket) {
		lr.limit = qbwcMaxLarge
	}
	if _, err := io.Copy(&buf, lr); err != nil {
		if errors.Is(err, errQBWCTooLarge) && lr.limit == qbwcMaxLarge {
			slog.Warn("QuickBooks Web Connector request is larger than 32 MB; refused")
		}
		return nil, err
	}
	return buf.Bytes(), nil
}

// peekQBWC reads the envelope up to the method's first field and returns the method and, when that field is the
// ticket, the ticket.
func peekQBWC(dec *xml.Decoder) (method, ticket string, err error) {
	depth, inBody := 0, false
	for {
		tok, err := dec.Token()
		if err != nil {
			return method, "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 2:
				inBody = t.Name.Local == "Body"
			case depth == 3 && inBody: // Envelope > Body > method
				method = t.Name.Local
			case depth == 4 && inBody:
				if t.Name.Local != "ticket" {
					return method, "", nil
				}
				var v string
				if err := dec.DecodeElement(&v, &t); err != nil {
					return method, "", err
				}
				return method, strings.TrimSpace(v), nil
			}
		case xml.EndElement:
			if depth == 3 && inBody {
				return method, "", nil // a method with no fields
			}
			depth--
		}
	}
}

// clipRunes shortens s to at most n runes.
func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// qbdAuthenticate checks the Web Connector's password and opens a session. The status is "" (use the company file
// QuickBooks has open), "none" (nothing to do), or "nvu" (wrong user name or password).
func (m *module) qbdAuthenticate(ctx context.Context, user, pass string) (string, string) {
	cfg, err := loadSettings(ctx, m.a)
	want, _ := m.a.GetSecret(ctx, keyQBDPass)
	if err != nil || cfg.Provider != "qbd" || want == "" || user != qbdUser || subtle.ConstantTimeCompare([]byte(pass), []byte(want)) != 1 {
		return "", "nvu"
	}
	conn, _ := loadConnection(ctx, m.a)
	now := time.Now()
	conn.QBWCAt = &now
	_ = m.a.SetSetting(ctx, keyConnection, conn)
	ticket := randomHex(16)
	if sessions.busy() {
		return ticket, "none"
	}
	s := &qbdSession{created: now, used: now, skip: map[string]bool{}, rv: newResolver(m.a, "qbd", cfg)}
	sum, _ := summarizeCatalog(ctx, m.a, "qbd", conn)
	s.catalog = conn.QBDRefresh || sum == nil || sum.FetchedAt == nil || time.Since(*sum.FetchedAt) > 12*time.Hour
	if !s.catalog {
		if ck, err := m.checklistFor(ctx, cfg, conn); err != nil || !ck.Ready {
			return ticket, "none"
		}
		if w, err := pending(ctx, m.a, "qbd", cfg, 1); (err != nil || w.count() == 0) && !m.qbdHasUnconfirmed(ctx) {
			return ticket, "none"
		}
	}
	sessions.Lock()
	sessions.m[ticket] = s
	sessions.Unlock()
	return ticket, ""
}

func qbxml(major int, body string) string {
	ver := "13.0"
	if major > 0 && major < 13 {
		ver = fmt.Sprintf("%d.0", major)
	}
	return `<?xml version="1.0" encoding="utf-8"?><?qbxml version="` + ver + `"?><QBXML><QBXMLMsgsRq onError="continueOnError">` + body + `</QBXMLMsgsRq></QBXML>`
}

func (m *module) qbdSend(ctx context.Context, ticket, file string, major int) string {
	s := sessions.get(ticket)
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.majorVer = major
	if err := m.checkFile(ctx, s, file); err != nil {
		s.lastErr = err.Error()
		return ""
	}
	step := s.next
	s.next = nil
	if step == nil {
		var err error
		if step, err = m.qbdNext(ctx, s); err != nil {
			s.lastErr = err.Error()
			return ""
		}
	}
	if step == nil {
		return ""
	}
	// An add is marked in flight first, so a lost answer never leads to adding it twice (qbd_inflight.go).
	if entity, ok := qbdAddKinds[step.kind]; ok {
		if err := m.markSending(ctx, entity, step.localID); err != nil {
			s.lastErr = err.Error()
			return ""
		}
	}
	s.pending = step
	s.steps++
	return qbxml(major, step.xml)
}

// qbdNext finds the next request of the session: the catalog when it is due, then each pending invoice (and its
// customer), void, payment, surcharge, purchase (and its vendor), bill void, bill payment, and payout. Records
// that failed in this session are not tried again until the next one.
func (m *module) qbdNext(ctx context.Context, s *qbdSession) (*qbdStep, error) {
	if s.steps >= 500 {
		return nil, nil
	}
	if s.catalog {
		s.catalog = false
		return &qbdStep{kind: "catalog", xml: `<ItemQueryRq requestID="1"><ActiveStatus>ActiveOnly</ActiveStatus></ItemQueryRq>` +
			`<AccountQueryRq requestID="2"><ActiveStatus>ActiveOnly</ActiveStatus></AccountQueryRq>` +
			`<CustomerQueryRq requestID="3"><ActiveStatus>ActiveOnly</ActiveStatus></CustomerQueryRq>` +
			`<VendorQueryRq requestID="4"><ActiveStatus>ActiveOnly</ActiveStatus></VendorQueryRq>`}, nil
	}
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return nil, err
	}
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return nil, err
	}
	ck, err := m.checklistFor(ctx, cfg, conn)
	if err != nil {
		return nil, err
	}
	if !ck.Ready {
		s.lastErr = (&errSetupIncomplete{left: ck.blocking()}).Error()
		return nil, nil
	}
	s.rv.cfg = cfg
	// Settle adds whose answer never arrived before sending anything new.
	if step, err := m.qbdUnconfirmed(ctx, s, cfg); err != nil || step != nil {
		return step, err
	}
	w, err := pending(ctx, m.a, "qbd", cfg, 200)
	if err != nil {
		return nil, err
	}
	// partyFor returns a client's or vendor's ListID, or the step that adds it, or skip/missing.
	partyFor := func(entity string, id int64) (string, *qbdStep, error) {
		listID, create, err := s.rv.target(ctx, entity, id)
		if err != nil || !create {
			return listID, nil, err
		}
		if entity == "vendor" {
			v, err := loadVendor(ctx, m.a, id)
			if err != nil {
				return "", nil, err
			}
			return "", &qbdStep{kind: "vendor_add", localID: id, xml: vendorAddXML(v)}, nil
		}
		c, err := loadCustomer(ctx, m.a, id)
		if err != nil {
			return "", nil, err
		}
		return "", &qbdStep{kind: "customer_add", localID: id, xml: customerAddXML(c)}, nil
	}
	// blocked records a record that cannot go yet and moves on; errSkipped records nothing.
	blocked := func(entity, skipKey string, id int64, err error) {
		s.skip[skipKey] = true
		if !errors.Is(err, errSkipped) {
			failed(ctx, m.a, "qbd", entity, id, err, nil)
		}
	}
	for _, id := range w.Invoices {
		key := fmt.Sprint("invoice:", id)
		if s.skip[key] {
			continue
		}
		inv, err := loadInvoice(ctx, m.a, id)
		if err != nil {
			return nil, err
		}
		if s.skip[fmt.Sprint("client:", inv.ClientID)] {
			continue
		}
		listID, add, err := partyFor("client", inv.ClientID)
		if err != nil {
			blocked("invoice", key, id, err)
			continue
		}
		if add != nil {
			return add, nil
		}
		x, err := invoiceAddXML(inv, listID, cfg)
		if err != nil {
			blocked("invoice", key, id, err)
			continue
		}
		return &qbdStep{kind: "invoice_add", localID: id, hash: inv.hash(), updated: &inv.UpdatedAt, xml: x}, nil
	}
	for _, id := range w.Voids {
		if s.skip[fmt.Sprint("void:", id)] {
			continue
		}
		rec, err := getRecord(ctx, m.a, "qbd", "invoice", id)
		if err != nil || rec == nil {
			continue
		}
		return &qbdStep{kind: "txn_void", localID: id, xml: txnVoidXML("Invoice", rec.ExternalID)}, nil
	}
	for _, kind := range []string{"payment", "surcharge"} {
		ids := w.Payments
		if kind == "surcharge" {
			ids = w.Surcharges
		}
		for _, id := range ids {
			key := fmt.Sprint(kind, ":", id)
			if s.skip[key] {
				continue
			}
			p, err := loadPayment(ctx, m.a, id)
			if err != nil {
				return nil, err
			}
			inv, err := getRecord(ctx, m.a, "qbd", "invoice", p.InvoiceID)
			if err != nil || inv == nil {
				continue
			}
			if s.skip[fmt.Sprint("client:", p.ClientID)] {
				continue
			}
			listID, add, err := partyFor("client", p.ClientID)
			if err != nil {
				blocked(kind, key, id, err)
				continue
			}
			if add != nil {
				return add, nil
			}
			if kind == "payment" {
				return &qbdStep{kind: "payment_add", localID: id, xml: paymentAddXML(p, listID, inv.ExternalID, cfg)}, nil
			}
			if zero(p.Surcharge) || negative(p.Surcharge) {
				if err := synced(ctx, m.a, "qbd", "surcharge", id, "synced", "", "", "", "", nil); err != nil {
					return nil, err
				}
				continue
			}
			x, err := salesReceiptAddXML(p, listID, cfg)
			if err != nil {
				blocked(kind, key, id, err)
				continue
			}
			return &qbdStep{kind: "surcharge_add", localID: id, xml: x}, nil
		}
	}
	for _, id := range w.Purchases {
		key := fmt.Sprint("purchase:", id)
		if s.skip[key] {
			continue
		}
		pu, err := loadPurchase(ctx, m.a, id)
		if err != nil {
			return nil, err
		}
		lines, err := cfg.billLines(pu)
		if err != nil {
			blocked("purchase", key, id, err)
			continue
		}
		listID, add, err := m.qbdVendor(ctx, s, cfg, pu, partyFor)
		if err != nil {
			blocked("purchase", key, id, err)
			continue
		}
		if add != nil {
			return add, nil
		}
		return &qbdStep{kind: "bill_add", localID: id, hash: hashOf(pu), updated: &pu.UpdatedAt, xml: billAddXML(pu, lines, listID, cfg)}, nil
	}
	for _, id := range w.PurchaseVoids {
		if s.skip[fmt.Sprint("billvoid:", id)] {
			continue
		}
		rec, err := getRecord(ctx, m.a, "qbd", "purchase", id)
		if err != nil || rec == nil {
			continue
		}
		return &qbdStep{kind: "bill_void", localID: id, xml: txnVoidXML("Bill", rec.ExternalID)}, nil
	}
	cat, err := loadCatalog(ctx, m.a, "qbd", "account")
	if err != nil {
		return nil, err
	}
	for _, id := range w.BillPays {
		key := fmt.Sprint("billpay:", id)
		if s.skip[key] {
			continue
		}
		pu, err := loadPurchase(ctx, m.a, id)
		if err != nil {
			return nil, err
		}
		bill, err := getRecord(ctx, m.a, "qbd", "purchase", id)
		if err != nil || bill == nil {
			continue
		}
		from, err := cfg.paidFrom(pu)
		if err != nil {
			blocked("purchase_payment", key, id, err)
			continue
		}
		listID, add, err := m.qbdVendor(ctx, s, cfg, pu, partyFor)
		if err != nil {
			blocked("purchase_payment", key, id, err)
			continue
		}
		if add != nil {
			return add, nil
		}
		return &qbdStep{kind: "bill_pay", localID: id, xml: billPaymentXML(pu, listID, bill.ExternalID, from, cat.accountGroupOf(from.ID), cfg)}, nil
	}
	for _, id := range w.Payouts {
		key := fmt.Sprint("payout:", id)
		if s.skip[key] {
			continue
		}
		plan, err := loadPayoutPlan(ctx, m.a, cfg, id)
		if err != nil {
			blocked("payout", key, id, err)
			continue
		}
		return &qbdStep{kind: "payout_add", localID: id, xml: journalEntryXML(plan)}, nil
	}
	return nil, nil
}

// qbdVendor returns a purchase's vendor ListID (the mapped default vendor when the purchase has none on file).
func (m *module) qbdVendor(ctx context.Context, s *qbdSession, cfg *Settings, pu *purchase,
	partyFor func(string, int64) (string, *qbdStep, error)) (string, *qbdStep, error) {
	if pu.VendorID == 0 {
		if r := cfg.ref(keyVendorDefault); r.ID != "" {
			return r.ID, nil, nil
		}
		return "", nil, missingf(keyVendorDefault, "Purchase %s has no vendor on file: choose a vendor on the purchase, or map a vendor for such purchases %s", pu.Number, mapHint)
	}
	if s.skip[fmt.Sprint("vendor:", pu.VendorID)] {
		return "", nil, errSkipped
	}
	return partyFor("vendor", pu.VendorID)
}

// ---------------------------------------------------------------- qbXML requests (element order matters to QuickBooks)

func el(name, value string) string {
	if value == "" {
		return ""
	}
	return "<" + name + ">" + esc(value) + "</" + name + ">"
}

func listRef(name, listID string) string {
	if listID == "" {
		return ""
	}
	return "<" + name + "><ListID>" + esc(listID) + "</ListID></" + name + ">"
}

func customerAddXML(c *customer) string {
	addr := ""
	if c.Address != "" || c.City != "" {
		addr = "<BillAddress>" + el("Addr1", trunc(c.Address, 41)) + el("City", trunc(c.City, 31)) + el("State", trunc(c.State, 21)) +
			el("PostalCode", trunc(c.PostalCode, 13)) + el("Country", trunc(c.Country, 31)) + "</BillAddress>"
	}
	return `<CustomerAddRq requestID="1"><CustomerAdd>` + el("Name", trunc(c.Name, 41)) + el("CompanyName", trunc(c.Name, 41)) + addr +
		el("Phone", trunc(c.Phone, 21)) + el("Email", trunc(c.Email, 1023)) + `</CustomerAdd></CustomerAddRq>`
}

func vendorAddXML(v *vendorRec) string {
	return `<VendorAddRq requestID="1"><VendorAdd>` + el("Name", trunc(v.Name, 41)) + el("CompanyName", trunc(v.Name, 41)) +
		el("Phone", trunc(v.Phone, 21)) + el("Email", trunc(v.Email, 1023)) + el("AccountNumber", trunc(v.Account, 99)) + `</VendorAdd></VendorAddRq>`
}

func invoiceAddXML(inv *invoice, customerListID string, cfg *Settings) (string, error) {
	var lines strings.Builder
	taxItem := ""
	for _, l := range inv.Lines {
		item, err := cfg.incomeRef("qbd", inv, l)
		if err != nil {
			return "", err
		}
		code := "Non"
		if l.taxed() {
			code = "Tax"
			if t := cfg.ref(taxKey(l)); t.ID != "" && taxItem == "" {
				taxItem = t.ID
			}
		}
		lines.WriteString("<InvoiceLineAdd>" + listRef("ItemRef", item.ID) + el("Desc", trunc(l.Description, 4095)) +
			el("Quantity", l.Quantity) + el("Amount", l.Amount) + "<SalesTaxCodeRef><FullName>" + code + "</FullName></SalesTaxCodeRef></InvoiceLineAdd>")
	}
	if lines.Len() == 0 {
		return "", errors.New("the invoice has no lines")
	}
	return `<InvoiceAddRq requestID="1"><InvoiceAdd>` + listRef("CustomerRef", customerListID) + listRef("ARAccountRef", cfg.ref(keyAR).ID) +
		el("TxnDate", inv.IssueDate) + el("RefNumber", trunc(inv.Number, 11)) + el("DueDate", inv.DueDate) + listRef("ItemSalesTaxRef", taxItem) +
		el("Memo", trunc(inv.Notes, 4095)) + lines.String() + `</InvoiceAdd></InvoiceAddRq>`, nil
}

func paymentAddXML(p *payment, customerListID, invoiceTxnID string, cfg *Settings) string {
	return `<ReceivePaymentAddRq requestID="1"><ReceivePaymentAdd>` + listRef("CustomerRef", customerListID) + listRef("ARAccountRef", cfg.ref(keyAR).ID) +
		el("TxnDate", p.PaidOn) + el("RefNumber", trunc(p.Ref, 20)) + el("TotalAmount", p.Amount) + listRef("DepositToAccountRef", cfg.depositRef(p).ID) +
		`<AppliedToTxnAdd><TxnID>` + esc(invoiceTxnID) + `</TxnID>` + el("PaymentAmount", p.Amount) + `</AppliedToTxnAdd>` +
		`</ReceivePaymentAdd></ReceivePaymentAddRq>`
}

// salesReceiptAddXML records a card surcharge: the surcharge item, deposited with its payment.
func salesReceiptAddXML(p *payment, customerListID string, cfg *Settings) (string, error) {
	item := cfg.ref(keySurcharge)
	if item.ID == "" {
		return "", missingf(keySurcharge, "No QuickBooks item for card surcharges: map it %s", mapHint)
	}
	return `<SalesReceiptAddRq requestID="1"><SalesReceiptAdd>` + listRef("CustomerRef", customerListID) + el("TxnDate", p.PaidOn) +
		el("Memo", "Card surcharge on the payment for "+p.InvoiceNumber) + listRef("DepositToAccountRef", cfg.depositRef(p).ID) +
		`<SalesReceiptLineAdd>` + listRef("ItemRef", item.ID) + el("Desc", "Card processing fee, invoice "+p.InvoiceNumber) + el("Quantity", "1") +
		el("Amount", p.Surcharge) + `<SalesTaxCodeRef><FullName>Non</FullName></SalesTaxCodeRef></SalesReceiptLineAdd></SalesReceiptAdd></SalesReceiptAddRq>`, nil
}

func txnVoidXML(kind, txnID string) string {
	return `<TxnVoidRq requestID="1"><TxnVoidType>` + kind + `</TxnVoidType><TxnID>` + esc(txnID) + `</TxnID></TxnVoidRq>`
}

func billAddXML(pu *purchase, lines []billLine, vendorListID string, cfg *Settings) string {
	var ls strings.Builder
	for _, l := range lines {
		ls.WriteString("<ExpenseLineAdd>" + listRef("AccountRef", l.Account.ID) + el("Amount", l.Amount) + el("Memo", trunc(l.Description, 4095)) + "</ExpenseLineAdd>")
	}
	return `<BillAddRq requestID="1"><BillAdd>` + listRef("VendorRef", vendorListID) + listRef("APAccountRef", cfg.ref(keyAP).ID) + el("TxnDate", pu.Date) +
		el("DueDate", pu.Date) + el("RefNumber", trunc(billNumber(pu), 20)) + el("Memo", trunc(billMemo(pu), 4095)) + ls.String() + `</BillAdd></BillAddRq>`
}

func billPaymentXML(pu *purchase, vendorListID, billTxnID string, from Ref, fromGroup string, cfg *Settings) string {
	applied := `<AppliedToTxnAdd><TxnID>` + esc(billTxnID) + `</TxnID>` + el("PaymentAmount", pu.Total) + `</AppliedToTxnAdd>`
	memo := el("Memo", "IT-Kajigger purchase "+pu.Number)
	if fromGroup == "card" {
		return `<BillPaymentCreditCardAddRq requestID="1"><BillPaymentCreditCardAdd>` + listRef("PayeeEntityRef", vendorListID) +
			listRef("APAccountRef", cfg.ref(keyAP).ID) + el("TxnDate", pu.PaidDate) + listRef("CreditCardAccountRef", from.ID) + memo + applied +
			`</BillPaymentCreditCardAdd></BillPaymentCreditCardAddRq>`
	}
	return `<BillPaymentCheckAddRq requestID="1"><BillPaymentCheckAdd>` + listRef("PayeeEntityRef", vendorListID) +
		listRef("APAccountRef", cfg.ref(keyAP).ID) + el("TxnDate", pu.PaidDate) + listRef("BankAccountRef", from.ID) + memo + applied +
		`</BillPaymentCheckAdd></BillPaymentCheckAddRq>`
}

func journalEntryXML(pl *payoutPlan) string {
	var ls strings.Builder
	for _, l := range pl.journal() {
		tag := "JournalCreditLine"
		if l.Debit {
			tag = "JournalDebitLine"
		}
		ls.WriteString("<" + tag + ">" + listRef("AccountRef", l.Account.ID) + el("Amount", money(l.Cents)) + el("Memo", l.Memo+" "+pl.StripeID) + "</" + tag + ">")
	}
	return `<JournalEntryAddRq requestID="1"><JournalEntryAdd>` + el("TxnDate", pl.Date) + el("RefNumber", trunc(strings.TrimPrefix(pl.StripeID, "po_"), 11)) +
		ls.String() + `</JournalEntryAdd></JournalEntryAddRq>`
}

// ---------------------------------------------------------------- qbXML responses

type qbRet struct {
	XMLName         xml.Name
	ListID          string `xml:"ListID"`
	TxnID           string `xml:"TxnID"`
	Name            string `xml:"Name"`
	FullName        string `xml:"FullName"`
	RefNumber       string `xml:"RefNumber"`
	TxnDate         string `xml:"TxnDate"`
	Subtotal        string `xml:"Subtotal"`      // InvoiceRet
	SalesTaxTotal   string `xml:"SalesTaxTotal"` // InvoiceRet
	AccountType     string `xml:"AccountType"`
	AccountNumber   string `xml:"AccountNumber"`
	Email           string `xml:"Email"`
	VendorTaxIdent  string `xml:"VendorTaxIdent"`
	Parent          string `xml:"ParentRef>FullName"`
	SalesAccount    string `xml:"SalesOrPurchase>AccountRef>ListID"`
	SalesIncome     string `xml:"SalesAndPurchase>IncomeAccountRef>ListID"`
	SalesExpense    string `xml:"SalesAndPurchase>ExpenseAccountRef>ListID"`
	IncomeAccount   string `xml:"IncomeAccountRef>ListID"`
	COGSAccount     string `xml:"COGSAccountRef>ListID"`
	DirectAccountID string `xml:"AccountRef>ListID"` // discount and sales tax items
}

type qbRs struct {
	XMLName       xml.Name
	StatusCode    string  `xml:"statusCode,attr"`
	StatusSev     string  `xml:"statusSeverity,attr"`
	StatusMessage string  `xml:"statusMessage,attr"`
	Rets          []qbRet `xml:",any"`
}

func parseQBXML(resp string) ([]qbRs, error) {
	var doc struct {
		Msgs struct {
			Rs []qbRs `xml:",any"`
		} `xml:"QBXMLMsgsRs"`
	}
	if err := xml.Unmarshal([]byte(resp), &doc); err != nil {
		return nil, fmt.Errorf("QuickBooks sent a response that could not be read: %w", err)
	}
	return doc.Msgs.Rs, nil
}

func (rs qbRs) err() error {
	if rs.StatusSev == "Error" || (rs.StatusCode != "0" && rs.StatusCode != "" && rs.StatusSev != "Info" && rs.StatusSev != "Warn") {
		return fmt.Errorf("QuickBooks Desktop: %s (%s)", rs.StatusMessage, rs.StatusCode)
	}
	return nil
}

// qbdReceive handles a response and returns the session's progress: 100 when done, less while there is more,
// and -1 to stop after an error (the Web Connector then asks for getLastError).
func (m *module) qbdReceive(ctx context.Context, ticket, resp, hresult, message string) int {
	s := sessions.get(ticket)
	if s == nil {
		return -1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// What QuickBooks answered must be recorded even if the Web Connector hangs up meanwhile.
	ctx = context.WithoutCancel(ctx)
	step := s.pending
	s.pending = nil
	if step == nil {
		return 100
	}
	if hresult != "" {
		err := fmt.Errorf("QuickBooks Desktop: %s (%s)", message, hresult)
		s.lastErr = err.Error()
		if _, add := qbdAddKinds[step.kind]; add {
			// QuickBooks may have added it anyway: the record stays marked in flight and is looked up, not resent.
			s.skip[fmt.Sprint(qbdStepRecords[step.kind][1], step.localID)] = true
		} else {
			m.qbdFailed(ctx, s, step, err)
		}
	} else if err := m.qbdApply(ctx, s, step, resp); err != nil {
		s.lastErr = err.Error()
		m.qbdFailed(ctx, s, step, err)
	}
	if s.next == nil {
		next, err := m.qbdNext(ctx, s)
		if err != nil {
			s.lastErr = err.Error()
			return -1
		}
		s.next = next
	}
	if s.next == nil {
		return 100
	}
	return 50
}

// qbdStepRecords says, for each kind of step, which record a failure belongs to and its session skip key.
var qbdStepRecords = map[string][2]string{
	"customer_add": {"client", "client:"}, "customer_query": {"client", "client:"}, "vendor_add": {"vendor", "vendor:"},
	"vendor_query": {"vendor", "vendor:"}, "invoice_add": {"invoice", "invoice:"}, "txn_void": {"invoice", "void:"},
	"payment_add": {"payment", "payment:"}, "surcharge_add": {"surcharge", "surcharge:"}, "bill_add": {"purchase", "purchase:"},
	"bill_void": {"purchase", "billvoid:"}, "bill_pay": {"purchase_payment", "billpay:"}, "payout_add": {"payout", "payout:"},
}

func (m *module) qbdFailed(ctx context.Context, s *qbdSession, step *qbdStep, err error) {
	if step.kind == "catalog" {
		slog.Warn("QuickBooks Desktop lists", "err", err)
		return
	}
	rec, ok := qbdStepRecords[step.kind]
	if !ok {
		return
	}
	if step.kind == "txn_void" || step.kind == "bill_void" {
		err = fmt.Errorf("void: %w", err)
	}
	s.skip[fmt.Sprint(rec[1], step.localID)] = true
	failed(ctx, m.a, "qbd", rec[0], step.localID, err, nil)
}

func (m *module) qbdApply(ctx context.Context, s *qbdSession, step *qbdStep, resp string) error {
	rss, err := parseQBXML(resp)
	if err != nil {
		return err
	}
	if len(rss) == 0 {
		return errors.New("QuickBooks Desktop sent an empty response")
	}
	if step.kind == "catalog" {
		return m.qbdCatalog(ctx, rss)
	}
	rs := rss[0]
	if _, check := qbdCheckKinds[step.kind]; check {
		return m.qbdApplyCheck(ctx, step, rs)
	}
	if entity, add := qbdAddKinds[step.kind]; add && rs.err() != nil {
		// A clear rejection: nothing was added, so the record may be sent again after the usual wait.
		if err := m.clearSending(ctx, entity, step.localID); err != nil {
			return err
		}
	}
	if (step.kind == "customer_add" || step.kind == "vendor_add") && rs.StatusCode == "3100" {
		// The name is already in use: look the record up instead. (QuickBooks names are unique across customers,
		// vendors, employees, and other names, so a vendor named like a customer is not found and fails here.)
		if step.kind == "customer_add" {
			c, err := loadCustomer(ctx, m.a, step.localID)
			if err != nil {
				return err
			}
			s.next = &qbdStep{kind: "customer_query", localID: step.localID, xml: `<CustomerQueryRq requestID="1">` + el("FullName", trunc(c.Name, 41)) + `</CustomerQueryRq>`}
		} else {
			v, err := loadVendor(ctx, m.a, step.localID)
			if err != nil {
				return err
			}
			s.next = &qbdStep{kind: "vendor_query", localID: step.localID, xml: `<VendorQueryRq requestID="1">` + el("FullName", trunc(v.Name, 41)) + `</VendorQueryRq>`}
		}
		return nil
	}
	if err := rs.err(); err != nil {
		if step.kind == "vendor_query" && rs.StatusCode == "1" {
			return errors.New("QuickBooks Desktop: the vendor's name is already used by a customer, employee, or other name; link the vendor by hand")
		}
		return err
	}
	if len(rs.Rets) == 0 && step.kind != "txn_void" && step.kind != "bill_void" {
		return fmt.Errorf("QuickBooks Desktop: %s", nonEmpty(rs.StatusMessage, "no record returned"))
	}
	var ret qbRet
	if len(rs.Rets) > 0 {
		ret = rs.Rets[0]
	}
	switch step.kind {
	case "customer_add", "customer_query":
		c, _ := loadCustomer(ctx, m.a, step.localID)
		email := ""
		if c != nil {
			email = c.Email
		}
		return s.rv.created(ctx, "client", step.localID, ret.ListID, nonEmpty(ret.FullName, ret.Name), email, step.kind == "customer_query")
	case "vendor_add", "vendor_query":
		v, _ := loadVendor(ctx, m.a, step.localID)
		email := ""
		if v != nil {
			email = v.Email
		}
		return s.rv.created(ctx, "vendor", step.localID, ret.ListID, nonEmpty(ret.FullName, ret.Name), email, step.kind == "vendor_query")
	case "invoice_add":
		// QuickBooks works out sales tax itself; say so when its total differs from the invoice's (as for QBO and Xero).
		warning := ""
		if inv, err := loadInvoice(ctx, m.a, step.localID); err == nil && ret.Subtotal != "" {
			sub, e1 := strconv.ParseFloat(ret.Subtotal, 64)
			tax, e2 := strconv.ParseFloat(nonEmpty(ret.SalesTaxTotal, "0"), 64)
			if e1 == nil && e2 == nil {
				warning = totalWarning("QuickBooks Desktop", inv.Total, strconv.FormatFloat(sub+tax, 'f', 2, 64))
			}
		}
		return synced(ctx, m.a, "qbd", "invoice", step.localID, "synced", ret.TxnID, ret.RefNumber, step.hash, warning, step.updated)
	case "payment_add":
		return synced(ctx, m.a, "qbd", "payment", step.localID, "synced", ret.TxnID, ret.RefNumber, "", "", nil)
	case "surcharge_add":
		return synced(ctx, m.a, "qbd", "surcharge", step.localID, "synced", ret.TxnID, ret.RefNumber, "", "", nil)
	case "txn_void":
		return synced(ctx, m.a, "qbd", "invoice", step.localID, "voided", "", "", "", "", nil)
	case "bill_add":
		return synced(ctx, m.a, "qbd", "purchase", step.localID, "synced", ret.TxnID, ret.RefNumber, step.hash, "", step.updated)
	case "bill_void":
		return synced(ctx, m.a, "qbd", "purchase", step.localID, "voided", "", "", "", "", nil)
	case "bill_pay":
		return synced(ctx, m.a, "qbd", "purchase_payment", step.localID, "synced", ret.TxnID, ret.RefNumber, "", "", nil)
	case "payout_add":
		return synced(ctx, m.a, "qbd", "payout", step.localID, "synced", ret.TxnID, ret.RefNumber, "", "", nil)
	}
	return nil
}

// qbdCatalog keeps the accounts, items, sales tax items, customers, and vendors QuickBooks Desktop sent.
func (m *module) qbdCatalog(ctx context.Context, rss []qbRs) error {
	var out []entry
	for _, rs := range rss {
		if rs.err() != nil {
			continue
		}
		for _, r := range rs.Rets {
			name := nonEmpty(r.FullName, r.Name)
			switch kind := r.XMLName.Local; kind {
			case "ItemServiceRet", "ItemNonInventoryRet", "ItemOtherChargeRet", "ItemInventoryRet", "ItemInventoryAssemblyRet", "ItemDiscountRet", "ItemPaymentRet":
				out = append(out, entry{Kind: "item", ID: r.ListID, Name: name, Type: strings.TrimSuffix(strings.TrimPrefix(kind, "Item"), "Ret"),
					AccountID: nonEmpty(r.SalesIncome, r.SalesAccount, r.IncomeAccount, r.DirectAccountID), ExpenseAccountID: nonEmpty(r.SalesExpense, r.COGSAccount)})
			case "ItemSalesTaxRet", "ItemSalesTaxGroupRet":
				out = append(out, entry{Kind: "tax_code", ID: r.ListID, Name: name})
			case "AccountRet":
				out = append(out, entry{Kind: "account", ID: r.ListID, Name: name, Code: r.AccountNumber, Type: r.AccountType})
			case "CustomerRet":
				out = append(out, entry{Kind: "customer", ID: r.ListID, Name: name, Email: r.Email, Parent: r.Parent})
			case "VendorRet":
				out = append(out, entry{Kind: "vendor", ID: r.ListID, Name: name, Email: r.Email, TaxID: r.VendorTaxIdent, Code: r.AccountNumber})
			}
		}
	}
	if err := saveCatalog(ctx, m.a, "qbd", catalogKinds, out); err != nil {
		return err
	}
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return err
	}
	if conn.QBDRefresh {
		conn.QBDRefresh = false
		if err := m.a.SetSetting(ctx, keyConnection, conn); err != nil {
			return err
		}
	}
	return retryMissing(ctx, m.a, "qbd", "")
}

// ---------------------------------------------------------------- setup

// POST /accounting/qbd/password makes a new Web Connector password and returns it once.
func (m *module) qbdPassword(w http.ResponseWriter, r *http.Request) error {
	cfg, err := loadSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	if cfg.Provider != "qbd" {
		return httpx.BadRequest("choose QuickBooks Desktop first")
	}
	pass := randomHex(12)
	if err := m.a.SetSecret(r.Context(), keyQBDPass, pass); err != nil {
		return err
	}
	m.a.Audit(r, "update", "accounting", "qbd", 0, "Made a new QuickBooks Web Connector password")
	httpx.OK(w, map[string]any{"user_name": qbdUser, "password": pass})
	return nil
}

// GET /accounting/qbd/app.qwc: the file the Web Connector loads (Add an Application).
func (m *module) qwcFile(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	conn, err := loadConnection(ctx, m.a)
	if err != nil {
		return err
	}
	if conn.QBWCOwnerID == "" {
		conn.QBWCOwnerID, conn.QBWCFileID = guid(), guid()
		if err := m.a.SetSetting(ctx, keyConnection, conn); err != nil {
			return err
		}
	}
	base := m.a.PublicURL()
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("Content-Disposition", `attachment; filename="it-kajigger.qwc"`)
	_, err = fmt.Fprintf(w, `<?xml version="1.0"?>
<QBWCXML>
  <AppName>IT-Kajigger</AppName>
  <AppID></AppID>
  <AppURL>%s/api/v1/public/accounting/qbwc</AppURL>
  <AppDescription>Sends IT-Kajigger invoices, payments, and purchases to QuickBooks.</AppDescription>
  <AppSupport>%s/</AppSupport>
  <UserName>%s</UserName>
  <OwnerID>%s</OwnerID>
  <FileID>%s</FileID>
  <QBType>QBFS</QBType>
  <Scheduler>
    <RunEveryNMinutes>15</RunEveryNMinutes>
  </Scheduler>
  <IsReadOnly>false</IsReadOnly>
</QBWCXML>
`, esc(base), esc(base), qbdUser, conn.QBWCOwnerID, conn.QBWCFileID)
	return err
}

func guid() string {
	h := randomHex(16)
	return "{" + strings.ToUpper(h[0:8]+"-"+h[8:12]+"-4"+h[13:16]+"-a"+h[17:20]+"-"+h[20:32]) + "}"
}
