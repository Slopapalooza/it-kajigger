//go:build integration

package accounting

import (
	"context"
	"encoding/xml"
	"strings"
	"testing"
)

// D1-10: when the Web Connector's answer to an add is lost (here: the server restarts between sending the request and
// receiving the response), the next session looks the invoice up instead of adding it again, and holds a payment for a
// person to check instead of recording it twice.
func TestWebConnectorLostAnswer(t *testing.T) {
	featuresOnly(t)
	ctx := context.Background()
	a := testApp
	keepState(t)
	stamp := stampNow()
	_, invoiceID, paymentID := fixture(t, stamp)
	m := &module{a: a}
	cfg := Settings{Provider: "qbd", SyncFrom: "2030-01-01", SyncPayments: true, NewCustomers: "create", NewVendors: "create",
		Map: map[string]Ref{"income.default": {ID: "80000001-1"}, "income.surcharge": {ID: "80000001-1"}, "deposit.default": {ID: "80000002-1"}}}
	if err := a.SetSetting(ctx, keySettings, cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.SetSetting(ctx, keyConnection, Connection{}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetSecret(ctx, keyQBDPass, "web-connector-pass"); err != nil {
		t.Fatal(err)
	}
	restart := func() {
		sessions.Lock()
		sessions.m = map[string]*qbdSession{}
		sessions.Unlock()
	}
	restart()
	t.Cleanup(restart)
	var ticket string
	open := func() {
		t.Helper()
		got := soap(t, m, "authenticate", `<strUserName>kajigger</strUserName><strPassword>web-connector-pass</strPassword>`)
		var status string
		ticket, status, _ = strings.Cut(got, "|")
		if status != "" {
			t.Fatalf("authenticate: %q", got)
		}
	}
	send := func() string {
		return soap(t, m, "sendRequestXML", `<ticket>`+ticket+`</ticket><strHCPResponse></strHCPResponse><strCompanyFileName>C:\co.qbw</strCompanyFileName>`+
			`<qbXMLCountry>US</qbXMLCountry><qbXMLMajorVers>16</qbXMLMajorVers><qbXMLMinorVers>0</qbXMLMinorVers>`)
	}
	receive := func(resp string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(`<?xml version="1.0" ?><QBXML><QBXMLMsgsRs>`+resp+`</QBXMLMsgsRs></QBXML>`))
		return soap(t, m, "receiveResponseXML", `<ticket>`+ticket+`</ticket><response>`+b.String()+`</response><hresult></hresult><message></message>`)
	}
	expect := func(req, contains string) {
		t.Helper()
		if !strings.Contains(req, contains) {
			t.Fatalf("expected a request with %s, got %s", contains, req)
		}
	}
	sending := func(entity string, id int64) bool {
		var ok bool
		_ = a.DB.QueryRow(ctx, `select sending_at is not null from accounting_sync where provider = 'qbd' and entity = $1 and local_id = $2`, entity, id).Scan(&ok)
		return ok
	}
	inv, err := loadInvoice(ctx, a, invoiceID)
	if err != nil {
		t.Fatal(err)
	}

	open()
	expect(send(), "<ItemQueryRq")
	receive(`<ItemQueryRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><ItemServiceRet><ListID>80000001-1</ListID>` +
		`<FullName>Services</FullName></ItemServiceRet></ItemQueryRs>` +
		`<AccountQueryRs requestID="2" statusCode="0" statusSeverity="Info" statusMessage="OK"><AccountRet><ListID>80000002-1</ListID>` +
		`<FullName>Checking</FullName><AccountType>Bank</AccountType></AccountRet></AccountQueryRs>`)
	expect(send(), "<CustomerAddRq")
	receive(`<CustomerAddRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><CustomerRet><ListID>8000000C-1</ListID>` +
		`<FullName>Accounting Test</FullName></CustomerRet></CustomerAddRs>`)
	// The invoice goes out, and the server restarts before the answer comes back.
	expect(send(), "<InvoiceAddRq")
	if !sending("invoice", invoiceID) {
		t.Fatal("the invoice was sent without an in-flight mark")
	}
	restart()

	// The next session looks the invoice up by its number and adopts what QuickBooks has.
	open()
	req := send()
	expect(req, "<InvoiceQueryRq")
	expect(req, "<RefNumber>"+inv.Number+"</RefNumber>")
	receive(`<InvoiceQueryRs requestID="1" statusCode="0" statusSeverity="Info" statusMessage="OK"><InvoiceRet><TxnID>1A-1</TxnID>` +
		`<TxnDate>2030-01-01</TxnDate><RefNumber>` + inv.Number + `</RefNumber></InvoiceRet></InvoiceQueryRs>`)
	if rec, _ := getRecord(ctx, a, "qbd", "invoice", invoiceID); rec == nil || rec.Status != "synced" || rec.ExternalID != "1A-1" || sending("invoice", invoiceID) {
		t.Fatalf("invoice record after the lookup: %+v", rec)
	}
	// Then the payment goes out, and its answer is lost too.
	expect(send(), "<ReceivePaymentAddRq")
	restart()

	// A payment cannot be looked up: it is held for a person to check, never added a second time.
	open()
	if req := send(); strings.Contains(req, "<ReceivePaymentAddRq") {
		t.Fatalf("the payment was sent again: %s", req)
	}
	rec, _ := getRecord(ctx, a, "qbd", "payment", paymentID)
	if rec == nil || rec.Status != "failed" || sending("payment", paymentID) {
		t.Fatalf("payment record: %+v", rec)
	}
	var msg string
	_ = a.DB.QueryRow(ctx, `select coalesce(error, '') from accounting_sync where provider = 'qbd' and entity = 'payment' and local_id = $1`, paymentID).Scan(&msg)
	if !strings.Contains(msg, "check there") {
		t.Errorf("payment hold message: %q", msg)
	}
	restart()

	// An invoice QuickBooks does not have is sent again.
	_, _ = a.DB.Exec(ctx, `update accounting_sync set status = 'failed', external_id = null, sending_at = now() where provider = 'qbd' and entity = 'invoice' and local_id = $1`, invoiceID)
	open()
	expect(send(), "<InvoiceQueryRq")
	receive(`<InvoiceQueryRs requestID="1" statusCode="1" statusSeverity="Info" statusMessage="A query request did not find a matching object in QuickBooks"/>`)
	expect(send(), "<InvoiceAddRq")
}
