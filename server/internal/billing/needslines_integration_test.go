//go:build integration

package billing

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// A quote without lines can't be sent or answered; once it has a line it can.
func TestNeedsLines(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	var clientID, quoteID int64
	if err := a.DB.QueryRow(ctx, `insert into clients (name) values ($1) returning id`, "Needs lines "+time.Now().Format("150405.000")).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from quotes where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	key, _ := auth.NewToken("")
	if err := a.DB.QueryRow(ctx, `insert into quotes (client_id, title, public_key) values ($1, 'Empty', $2) returning id`, clientID, key).Scan(&quoteID); err != nil {
		t.Fatal(err)
	}
	var he *httpx.Error
	if err := needsLines(ctx, a.DB, "quote_items", "quote_id", quoteID, "quote"); !errors.As(err, &he) || he.Status != http.StatusConflict {
		t.Fatalf("empty quote: %v, want a 409", err)
	}
	if err := pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		return writeQuoteItems(ctx, tx, quoteID, false, []itemInput{{Description: "Firewall", Quantity: json.Number("1"), UnitPrice: json.Number("100")}})
	}); err != nil {
		t.Fatal(err)
	}
	if err := needsLines(ctx, a.DB, "quote_items", "quote_id", quoteID, "quote"); err != nil {
		t.Fatalf("quote with a line: %v", err)
	}
}
