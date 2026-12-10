//go:build integration

package billing

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
)

func TestQuoteLifecycle(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := time.Now().Format("150405.000")
	var clientID, quoteID, userID int64
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Quote "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `update quotes set invoice_id = null, project_id = null where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from invoice_items where invoice_id in (select id from invoices where client_id = $1)`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from invoices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from projects where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from quotes where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	key, _ := auth.NewToken("")
	must(a.DB.QueryRow(ctx, `insert into quotes (client_id, title, public_key, expires_on) values ($1, 'Firewall replacement', $2, current_date + 30) returning id`,
		clientID, key).Scan(&quoteID))
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		return writeQuoteItems(ctx, tx, quoteID, false, []itemInput{
			{Description: "Firewall appliance", Quantity: json.Number("1"), UnitPrice: json.Number("1200")},
			{Description: "Installation (hours)", Quantity: json.Number("4.5"), UnitPrice: json.Number("150")},
		})
	}))
	var total string
	must(a.DB.QueryRow(ctx, `select total::text from quotes where id = $1`, quoteID).Scan(&total))
	if total != "1875.00" {
		t.Fatalf("quote total %s, want 1875.00", total)
	}

	// A draft is not visible on the public page; a sent quote is, and the client accepts it by name.
	r := chi.NewRouter()
	m.mountPublicQuotes(r)
	srv := httptest.NewServer(r)
	defer srv.Close()
	if resp, _ := http.Get(srv.URL + "/public/quotes/" + key); resp.StatusCode != http.StatusNotFound {
		t.Errorf("draft quote on the public page: %d", resp.StatusCode)
	}
	_, _ = a.DB.Exec(ctx, `update quotes set status = 'sent', sent_at = now() where id = $1`, quoteID)
	resp, err := http.Get(srv.URL + "/public/quotes/" + key)
	must(err)
	var view struct {
		Quote map[string]any `json:"quote"`
	}
	must(json.NewDecoder(resp.Body).Decode(&view))
	resp.Body.Close()
	if view.Quote["title"] != "Firewall replacement" || view.Quote["internal_note"] != nil || len(view.Quote["items"].([]any)) != 2 {
		t.Errorf("public view: %v", view.Quote)
	}
	post := func(path, body string) int {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		must(err)
		resp.Body.Close()
		return resp.StatusCode
	}
	if st := post("/public/quotes/"+key+"/accept", `{"name":""}`); st != http.StatusBadRequest {
		t.Errorf("accept without a name: %d", st)
	}
	if st := post("/public/quotes/"+key+"/accept", `{"name":"Pat Client"}`); st != http.StatusOK {
		t.Fatalf("accept: %d", st)
	}
	if st := post("/public/quotes/"+key+"/decline", `{"reason":"changed my mind"}`); st != http.StatusConflict {
		t.Errorf("a second answer: %d", st)
	}
	var status, by string
	must(a.DB.QueryRow(ctx, `select status, accepted_by from quotes where id = $1`, quoteID).Scan(&status, &by))
	if status != "accepted" || by != "Pat Client" {
		t.Errorf("after accepting: %s by %s", status, by)
	}

	// Invoicing copies the lines into a draft invoice with the same total, once.
	invID, err := m.invoiceQuote(ctx, quoteID, userID)
	must(err)
	var invTotal string
	var linked *int64
	must(a.DB.QueryRow(ctx, `select total::text, quote_id from invoices where id = $1`, invID).Scan(&invTotal, &linked))
	if invTotal != "1875.00" || linked == nil || *linked != quoteID {
		t.Errorf("invoice total %s linked to %v", invTotal, linked)
	}
	if _, err := m.invoiceQuote(ctx, quoteID, userID); err == nil {
		t.Error("a quote was invoiced twice")
	}

	// A technician recording acceptance can start a project with the quote's subtotal as its budget.
	key2, _ := auth.NewToken("")
	var q2 int64
	must(a.DB.QueryRow(ctx, `insert into quotes (client_id, title, public_key, status) values ($1, 'Office move', $2, 'sent') returning id`, clientID, key2).Scan(&q2))
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		return writeQuoteItems(ctx, tx, q2, false, []itemInput{{Description: "Move and recable", Quantity: json.Number("1"), UnitPrice: json.Number("3000")}})
	}))
	must(m.answerQuote(ctx, q2, true, "Tech", "", "", true, userID))
	var projName, budget string
	must(a.DB.QueryRow(ctx, `select p.name, p.budget_amount::text from quotes q join projects p on p.id = q.project_id where q.id = $1`, q2).Scan(&projName, &budget))
	if projName != "Office move" || budget != "3000.00" {
		t.Errorf("project %q budget %s", projName, budget)
	}
}
