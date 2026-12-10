package accounting

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestKey(t *testing.T) {
	ctx := context.Background()
	if k := requestKey(ctx, "POST", "invoice", 50); k != "" {
		t.Fatalf("no record key should give no request key, got %q", k)
	}
	rc := withRecordKey(ctx, "qbo-invoice-7-abc")
	a := requestKey(rc, "POST", "invoice", 50)
	if a == "" || len(a) > 50 || a != requestKey(rc, "POST", "invoice", 50) {
		t.Fatalf("key must be stable and at most 50 characters: %q", a)
	}
	if a == requestKey(rc, "POST", "customer", 50) {
		t.Fatal("two writes of one push (customer, then invoice) need different keys")
	}
	if a == requestKey(withRecordKey(ctx, "qbo-invoice-7-def"), "POST", "invoice", 50) {
		t.Fatal("changed content needs a new key")
	}
}

// A QuickBooks Online write carries the record's requestid, so a retry after a lost answer is not created twice.
func TestQBORequestID(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Query().Get("requestid"))
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	q := &qbo{c: srv.Client(), base: srv.URL, realm: "1", cfg: &Settings{}}
	ctx := withRecordKey(context.Background(), "qbo-payment-3")
	for i := 0; i < 2; i++ {
		if err := q.do(ctx, http.MethodPost, "payment", nil, map[string]any{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.do(ctx, http.MethodGet, "query", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != got[1] || !strings.HasPrefix(got[0], "POST kj") || got[2] != "GET " {
		t.Fatalf("requests: %q", got)
	}
}

// QuickBooks Desktop's invoice answer carries its own totals, compared with the invoice's for the sync warning.
func TestQBDInvoiceTotals(t *testing.T) {
	rs, err := parseQBXML(`<?xml version="1.0"?><QBXML><QBXMLMsgsRs><InvoiceAddRs statusCode="0" statusSeverity="Info"><InvoiceRet>` +
		`<TxnID>1A-2</TxnID><RefNumber>INV-1001</RefNumber><Subtotal>319.00</Subtotal><SalesTaxTotal>10.33</SalesTaxTotal></InvoiceRet></InvoiceAddRs></QBXMLMsgsRs></QBXML>`)
	if err != nil || len(rs) != 1 || len(rs[0].Rets) != 1 {
		t.Fatalf("parse: %v %+v", err, rs)
	}
	r := rs[0].Rets[0]
	if r.Subtotal != "319.00" || r.SalesTaxTotal != "10.33" {
		t.Fatalf("totals not read: %+v", r)
	}
	if w := totalWarning("QuickBooks Desktop", "329.32", "329.33"); w == "" {
		t.Error("a one-cent difference must be reported")
	}
}
