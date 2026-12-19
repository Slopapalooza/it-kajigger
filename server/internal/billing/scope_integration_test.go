//go:build integration

package billing

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Links between billing records must stay inside one client: a quote's contact, an invoice line's ticket, and a
// purchase's ticket.
func TestClientLinks(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := time.Now().Format("150405.000")
	var own, other, ticket, contact, quote, invoice, purchase int64
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Links A "+stamp).Scan(&own))
	must(a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Links B "+stamp).Scan(&other))
	t.Cleanup(func() {
		for _, q := range []string{
			`delete from purchases where client_id = any($1) or ticket_id in (select id from tickets where client_id = any($1))`,
			`delete from invoice_items where invoice_id in (select id from invoices where client_id = any($1))`,
			`delete from invoices where client_id = any($1)`, `delete from quotes where client_id = any($1)`,
			`delete from contacts where client_id = any($1)`, `delete from tickets where client_id = any($1)`, `delete from clients where id = any($1)`,
		} {
			_, _ = a.DB.Exec(ctx, q, []int64{own, other})
		}
	})
	must(a.DB.QueryRow(ctx, `insert into tickets (client_id, subject) values ($1, 'Other client''s ticket') returning id`, other).Scan(&ticket))
	must(a.DB.QueryRow(ctx, `insert into contacts (client_id, name) values ($1, 'Other contact') returning id`, other).Scan(&contact))
	must(a.DB.QueryRow(ctx, `insert into quotes (client_id, title, public_key, contact_id) values ($1, 'Q', $2, $3) returning id`, own, "k"+stamp, contact).Scan(&quote))
	must(a.DB.QueryRow(ctx, `insert into invoices (client_id, public_key) values ($1, $2) returning id`, own, "i"+stamp).Scan(&invoice))
	must(a.DB.QueryRow(ctx, `insert into purchases (number, po_number, client_id, ticket_id) values (nextval('purchase_number_seq'), $1, $2, $3) returning id`,
		"PO-T"+stamp, own, ticket).Scan(&purchase))

	inTx := func(fn func(tx pgx.Tx) error) error {
		tx, err := a.DB.Begin(ctx)
		must(err)
		defer tx.Rollback(ctx) //nolint:errcheck
		return fn(tx)
	}
	if err := inTx(func(tx pgx.Tx) error { return checkQuoteContact(ctx, tx, quote) }); err == nil {
		t.Error("a quote accepted another client's contact")
	}
	if err := inTx(func(tx pgx.Tx) error {
		return writeItems(ctx, tx, invoice, false, []itemInput{{Description: "Work", TicketID: &ticket, Quantity: json.Number("1"), UnitPrice: json.Number("10")}})
	}); err == nil {
		t.Error("an invoice line accepted another client's ticket")
	}
	r := httptest.NewRequest("PATCH", "/", nil)
	if err := inTx(func(tx pgx.Tx) error { return checkPurchaseLinks(r, tx, purchase, true) }); err == nil {
		t.Error("a purchase accepted another client's ticket")
	}
	// A purchase with a ticket and no client takes the ticket's client.
	must(inTx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `update purchases set client_id = null where id = $1`, purchase); err != nil {
			return err
		}
		if err := checkPurchaseLinks(r, tx, purchase, true); err != nil {
			return err
		}
		var c int64
		if err := tx.QueryRow(ctx, `select client_id from purchases where id = $1`, purchase).Scan(&c); err != nil || c != other {
			t.Errorf("purchase client %d, want %d (%v)", c, other, err)
		}
		return nil
	}))
}
