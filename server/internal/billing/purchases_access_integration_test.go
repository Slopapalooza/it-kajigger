//go:build integration

package billing

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"kajigger/internal/auth"
)

// A2-26, A2-27: a technician limited to selected clients keeps purchases inside their clients: no other client's
// vendor, no purchase without a client, no detaching a client, and another client's part orders on a purchase stay
// hidden and untouched.
func TestPurchaseAccessForLimitedTechnicians(t *testing.T) {
	f := newMoneyFixture(t, "Purchase access")
	a := f.m.a
	var other, otherVendor, sharedVendor, otherTicket, otherMaterial int64
	f.must(a.DB.QueryRow(f.ctx, `insert into clients (name) values ($1) returning id`, "Purchase other "+f.stamp).Scan(&other))
	t.Cleanup(func() {
		ids := []int64{f.clientID, other}
		for _, q := range []string{
			`delete from purchases where client_id = any($1)
				or id in (select pi.purchase_id from purchase_items pi join ticket_materials tm on tm.id = pi.ticket_material_id where tm.client_id = any($1))`,
			`delete from ticket_materials where client_id = any($1)`,
			`delete from tickets where client_id = any($1)`,
			`delete from vendors where client_id = any($1)`,
			`delete from clients where id = any($1) and id <> ` + "0" + ` and name like 'Purchase other %'`,
		} {
			if _, err := a.DB.Exec(f.ctx, q, ids); err != nil {
				t.Logf("cleanup: %v", err)
			}
		}
		_, _ = a.DB.Exec(f.ctx, `delete from vendors where id = $1`, sharedVendor)
	})
	f.must(a.DB.QueryRow(f.ctx, `insert into vendors (client_id, name) values ($1, 'Other client ISP') returning id`, other).Scan(&otherVendor))
	f.must(a.DB.QueryRow(f.ctx, `insert into vendors (name) values ($1) returning id`, "Shared supplier "+f.stamp).Scan(&sharedVendor))
	f.must(a.DB.QueryRow(f.ctx, `insert into tickets (client_id, subject) values ($1, 'Other ticket') returning id`, other).Scan(&otherTicket))
	f.must(a.DB.QueryRow(f.ctx, `insert into ticket_materials (ticket_id, client_id, description, unit_price) values ($1, $2, 'Other part', 99) returning id`,
		otherTicket, other).Scan(&otherMaterial))

	admin := f.user
	limited := &auth.User{ID: admin.ID, Name: "Limited", Role: "technician", ClientIDs: []int64{f.clientID}}
	as := func(u *auth.User) { f.user = u }
	create := func(body map[string]any) (int, string) {
		code, out := f.call(f.m.createPurchase, 0, body)
		return code, out
	}
	item := []map[string]any{{"description": "Cable", "quantity": "1", "unit_cost": "5"}}

	as(limited)
	if code, msg := create(map[string]any{"client_id": f.clientID, "vendor_id": otherVendor, "items": item}); code != http.StatusBadRequest {
		t.Errorf("another client's vendor: %d %s", code, msg)
	}
	if code, msg := create(map[string]any{"items": item}); code != http.StatusForbidden {
		t.Errorf("a purchase without a client: %d %s", code, msg)
	}
	code, body := create(map[string]any{"client_id": f.clientID, "vendor_id": sharedVendor, "items": item})
	if code != http.StatusCreated {
		t.Fatalf("own client with a shared vendor: %d %s", code, body)
	}
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &created)
	patch := func(id int64, b map[string]any) int {
		code, _ := f.call(func(w http.ResponseWriter, r *http.Request) error {
			r.Method = http.MethodPatch
			return f.m.updatePurchase(w, r)
		}, id, b)
		return code
	}
	if code := patch(created.ID, map[string]any{"clear": []string{"client_id"}}); code != http.StatusForbidden {
		t.Errorf("detaching the client: %d", code)
	}
	if code := patch(created.ID, map[string]any{"vendor_id": otherVendor}); code != http.StatusBadRequest {
		t.Errorf("switching to another client's vendor: %d", code)
	}

	// A purchase of the technician's client that also fulfills another client's part order (made by an administrator).
	f.must(a.DB.QueryRow(f.ctx, `insert into purchases (number, po_number, client_id, status) values (nextval('purchase_number_seq'), $1, $2, 'ordered') returning id`,
		"PO-MIX"+f.stamp, f.clientID).Scan(&created.ID))
	_, err := a.DB.Exec(f.ctx, `insert into purchase_items (purchase_id, position, description, quantity, unit_cost, ticket_material_id)
		values ($1, 0, 'Mine', 1, 5, null), ($1, 1, 'Other part', 1, 50, $2)`, created.ID, otherMaterial)
	f.must(err)
	_, _ = a.DB.Exec(f.ctx, `update ticket_materials set status = 'ordered' where id = $1`, otherMaterial)
	as(limited)
	code, body = f.call(f.m.getPurchase, created.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("read the mixed purchase: %d %s", code, body)
	}
	var detail struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal([]byte(body), &detail)
	for _, it := range detail.Items {
		if it["description"] == "Other part" && (it["ticket_material_id"] != nil || it["client_name"] != nil || it["material_unit_price"] != nil || it["ticket_id"] != nil) {
			t.Errorf("another client's part order shows through: %v", it)
		}
	}
	if strings.Contains(body, "Purchase other") || len(detail.Items) != 2 {
		t.Errorf("mixed purchase detail: %s", body)
	}
	if code, _ := f.call(f.m.purchaseAction("cancel"), created.ID, nil); code != http.StatusForbidden {
		t.Errorf("canceling another client's part order: %d", code)
	}
	var status string
	f.must(a.DB.QueryRow(f.ctx, `select status from ticket_materials where id = $1`, otherMaterial).Scan(&status))
	if status != "ordered" {
		t.Errorf("another client's part order went from ordered to %s", status)
	}
	f.user = admin
}
