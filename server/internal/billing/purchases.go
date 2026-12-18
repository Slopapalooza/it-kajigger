package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/crud"
	"kajigger/internal/httpx"
)

// Purchases record what the business bought from a vendor: the lines, what they cost, shipping, tax, the PO
// number, and how it was paid. A line can fulfill a ticket material (a part order), which then follows the
// purchase's status and takes its cost. Receipts are files attached with entity_type "purchase".

var purchasePaymentMethods = &crud.Resource{
	Table: "purchase_payment_methods", Label: "purchase payment method", SoftDelete: true, Sort: "t.name", Search: []string{"t.name", "t.last4"},
	Fields: []crud.Field{{Name: "name", Required: true}, {Name: "kind"}, {Name: "last4"}, {Name: "notes"}},
	BeforeSave: func(r *http.Request, id int64, in map[string]any) error {
		if k, ok := in["kind"].(string); ok && !map[string]bool{"card": true, "ach": true, "check": true, "cash": true, "terms": true, "other": true}[k] {
			return httpx.BadRequest("kind must be card, ach, check, cash, terms, or other")
		}
		if l, ok := in["last4"].(string); ok && len(l) > 4 {
			return httpx.BadRequest("enter only the last four digits")
		}
		return nil
	},
}

const purchaseSelect = `select p.id, p.number, p.po_number, p.vendor_id, p.vendor_name, coalesce(v.name, p.vendor_name) as vendor, p.client_id, p.ticket_id,
	p.status, p.order_date, p.expected_date, p.received_date, p.payment_method_id, p.paid, p.paid_date, p.reference, p.tracking,
	p.subtotal, p.shipping, p.tax, p.total, p.notes, p.created_at, p.updated_at,
	c.name as client_name, t.number as ticket_number, t.subject as ticket_subject,
	pm.name as payment_method_name, pm.kind as payment_method_kind, pm.last4 as payment_method_last4,
	(select count(*) from purchase_items pi where pi.purchase_id = p.id) as item_count,
	(select count(*) from files f where f.entity_type = 'purchase' and f.entity_id = p.id) as receipt_count,
	(select u.name from users u where u.id = p.created_by) as created_by_name
	from purchases p
	left join vendors v on v.id = p.vendor_id
	left join clients c on c.id = p.client_id
	left join tickets t on t.id = p.ticket_id
	left join purchase_payment_methods pm on pm.id = p.payment_method_id`

// GET /billing/purchases
func (m *module) listPurchases(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	// A purchase belongs to a client when it was bought for that client or any of its lines is for one of
	// the client's tickets.
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add(`(p.client_id = ? or exists (select 1 from purchase_items pi join ticket_materials tm on tm.id = pi.ticket_material_id
			where pi.purchase_id = p.id and tm.client_id = ?))`, v)
	}
	if v, ok := httpx.QInt64(r, "ticket_id"); ok {
		add(`(p.ticket_id = ? or exists (select 1 from purchase_items pi join ticket_materials tm on tm.id = pi.ticket_material_id
			where pi.purchase_id = p.id and tm.ticket_id = ?))`, v)
	}
	if v, ok := httpx.QInt64(r, "vendor_id"); ok {
		add("p.vendor_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "payment_method_id"); ok {
		add("p.payment_method_id = ?", v)
	}
	switch v := q.Get("status"); v {
	case "":
	case "open":
		where = append(where, "p.status in ('draft','ordered')")
	default:
		add("p.status = any(string_to_array(?, ','))", v)
	}
	switch q.Get("paid") {
	case "1":
		where = append(where, "p.paid")
	case "0":
		where = append(where, "not p.paid and p.status <> 'canceled'")
	}
	if v := q.Get("from"); v != "" {
		add("coalesce(p.order_date, p.created_at::date) >= ?::text::date", v)
	}
	if v := q.Get("to"); v != "" {
		add("coalesce(p.order_date, p.created_at::date) <= ?::text::date", v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add(`(p.po_number ilike '%' || ? || '%' or coalesce(v.name, p.vendor_name) ilike '%' || ? || '%' or p.reference ilike '%' || ? || '%'
			or c.name ilike '%' || ? || '%' or exists (select 1 from purchase_items pi where pi.purchase_id = p.id and pi.description ilike '%' || ? || '%'))`, v)
	}
	where = append(where, access.FilterArgs(r, "p.client_id", &args, false))
	cond := " where " + strings.Join(where, " and ")
	from := ` from purchases p left join vendors v on v.id = p.vendor_id left join clients c on c.id = p.client_id`
	var total int64
	var sum, unpaid string
	if err := m.a.DB.QueryRow(r.Context(), `select count(*), coalesce(sum(p.total) filter (where p.status <> 'canceled'), 0)::text,
		coalesce(sum(p.total) filter (where p.status <> 'canceled' and not p.paid), 0)::text`+from+cond, args...).Scan(&total, &sum, &unpaid); err != nil {
		return err
	}
	order := "p.number desc"
	sorts := map[string]string{"number": "p.number", "po_number": "p.po_number", "vendor": "coalesce(v.name, p.vendor_name)", "client": "c.name",
		"order_date": "p.order_date", "total": "p.total", "status": "p.status"}
	if s := q.Get("sort"); s != "" {
		dir := "asc"
		if strings.HasPrefix(s, "-") {
			dir, s = "desc", s[1:]
		}
		if expr, ok := sorts[s]; ok {
			order = expr + " " + dir + " nulls last, p.number desc"
		}
	}
	items, err := m.a.QueryMaps(r.Context(), purchaseSelect+cond+" order by "+order+" limit "+
		strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": items, "total": total, "sum_total": json.Number(sum), "sum_unpaid": json.Number(unpaid)})
	return nil
}

// allowed is access.Clients of the request: for a technician limited to some clients, lines that fulfill another
// client's part orders keep their description, quantity, and cost but not that client's name, ticket, price, or invoice.
func (m *module) purchaseDetail(ctx context.Context, id int64, allowed []int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, purchaseSelect+" where p.id = $1", id)
	if err != nil {
		return nil, err
	}
	if row["items"], err = m.a.QueryMaps(ctx, `select pi.id, pi.position, pi.product_id, pi.description, pi.quantity, pi.unit_cost, pi.amount,
			case when $2::bigint[] is null or tm.client_id = any($2) then pi.ticket_material_id end as ticket_material_id,
			pr.name as product_name, pr.sku, pr.is_stocked,
			tm.ticket_id, tm.status as material_status, tm.unit_price as material_unit_price, tm.billable as material_billable,
			(select t.number from tickets t where t.id = tm.ticket_id) as ticket_number,
			(select c.name from clients c where c.id = tm.client_id) as client_name,
			(select i.prefix || i.number from invoices i where i.id = tm.invoice_id) as invoice_number, tm.invoice_id
		from purchase_items pi left join products pr on pr.id = pi.product_id
			left join ticket_materials tm on tm.id = pi.ticket_material_id and ($2::bigint[] is null or tm.client_id = any($2))
		where pi.purchase_id = $1 order by pi.position, pi.id`, id, allowed); err != nil {
		return nil, err
	}
	if row["receipts"], err = m.a.QueryMaps(ctx, `select f.id, f.name, f.mime, f.size, f.description, f.created_at,
			(select u.name from users u where u.id = f.uploaded_by) as uploaded_by_name
		from files f where f.entity_type = 'purchase' and f.entity_id = $1 order by f.created_at, f.id`, id); err != nil {
		return nil, err
	}
	return row, nil
}

func (m *module) getPurchase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.purchaseDetail(r.Context(), id, access.Clients(r))
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

type purchaseItemInput struct {
	ProductID        *int64      `json:"product_id"`
	Description      string      `json:"description"`
	Quantity         json.Number `json:"quantity"`
	UnitCost         json.Number `json:"unit_cost"`
	TicketMaterialID *int64      `json:"ticket_material_id"`
}

type purchaseInput struct {
	PONumber        *string              `json:"po_number"`
	VendorID        *int64               `json:"vendor_id"`
	VendorName      *string              `json:"vendor_name"`
	ClientID        *int64               `json:"client_id"`
	TicketID        *int64               `json:"ticket_id"`
	Status          *string              `json:"status"` // on create only: draft (default), ordered, or received
	OrderDate       *string              `json:"order_date"`
	ExpectedDate    *string              `json:"expected_date"`
	ReceivedDate    *string              `json:"received_date"`
	PaymentMethodID *int64               `json:"payment_method_id"`
	Paid            *bool                `json:"paid"`
	PaidDate        *string              `json:"paid_date"`
	Reference       *string              `json:"reference"`
	Tracking        *string              `json:"tracking"`
	Shipping        *json.Number         `json:"shipping"`
	Tax             *json.Number         `json:"tax"`
	Notes           *string              `json:"notes"`
	Items           *[]purchaseItemInput `json:"items"`
	// Nullable links are cleared by listing them here: vendor_id, client_id, ticket_id, payment_method_id,
	// order_date, expected_date, received_date, paid_date.
	Clear []string `json:"clear"`
}

// releaseMaterials unlinks the purchase's lines from their ticket materials; materials that were waiting on
// the purchase go back to "requested".
func releaseMaterials(ctx context.Context, tx pgx.Tx, purchaseID int64) error {
	_, err := tx.Exec(ctx, `update ticket_materials set purchase_item_id = null, updated_at = now(),
			status = case when status in ('ordered', 'received') then 'requested' else status end
		where purchase_item_id in (select id from purchase_items where purchase_id = $1)`, purchaseID)
	return err
}

// syncMaterials links each line's ticket material to it, copies the cost, and moves the material's status
// along with the purchase (a material already marked used stays used). A material that has no price yet is
// priced at cost plus the default markup, so a part is never billed at zero by accident.
func syncMaterials(ctx context.Context, tx pgx.Tx, purchaseID int64, s Settings) error {
	_, err := tx.Exec(ctx, `update ticket_materials tm set purchase_item_id = pi.id, unit_cost = pi.unit_cost, updated_at = now(),
			unit_price = case when tm.unit_price = 0 and tm.invoice_id is null then round(pi.unit_cost * (1 + $2::text::numeric / 100), 2) else tm.unit_price end,
			status = case when tm.status = 'used' then 'used' when p.status = 'received' then 'received' when p.status = 'ordered' then 'ordered' else 'requested' end
		from purchase_items pi join purchases p on p.id = pi.purchase_id
		where pi.purchase_id = $1 and pi.ticket_material_id = tm.id and p.status <> 'canceled'`, purchaseID, s.markupText())
	return err
}

// writePurchaseItems replaces a purchase's lines and recalculates its totals.
func writePurchaseItems(ctx context.Context, tx pgx.Tx, purchaseID int64, items []purchaseItemInput) error {
	if len(items) > 200 {
		return httpx.BadRequest("a purchase is limited to 200 lines")
	}
	if err := releaseMaterials(ctx, tx, purchaseID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `delete from purchase_items where purchase_id = $1`, purchaseID); err != nil {
		return err
	}
	seen := map[int64]bool{}
	for i, it := range items {
		desc := strings.TrimSpace(it.Description)
		qtyIn, costIn := it.Quantity, it.UnitCost
		if it.TicketMaterialID != nil {
			if seen[*it.TicketMaterialID] {
				return httpx.BadRequest(fmt.Sprintf("line %d repeats a part order that is already on this purchase", i+1))
			}
			seen[*it.TicketMaterialID] = true
			var mDesc, mQty string
			var mCost *string
			var mProduct, linked *int64
			var fromStock bool
			err := tx.QueryRow(ctx, `select description, quantity::text, unit_cost::text, product_id, purchase_item_id, from_stock from ticket_materials where id = $1 for update`,
				*it.TicketMaterialID).Scan(&mDesc, &mQty, &mCost, &mProduct, &linked, &fromStock)
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.BadRequest(fmt.Sprintf("line %d refers to a part order that no longer exists", i+1))
			}
			if err != nil {
				return err
			}
			if linked != nil {
				return httpx.Conflict(fmt.Sprintf("line %d: that part order is already on another purchase", i+1))
			}
			if fromStock {
				return httpx.BadRequest(fmt.Sprintf("line %d: that material was taken from stock, so there is nothing to order", i+1))
			}
			if desc == "" {
				desc = mDesc
			}
			if strings.TrimSpace(qtyIn.String()) == "" {
				qtyIn = json.Number(mQty)
			}
			if strings.TrimSpace(costIn.String()) == "" && mCost != nil {
				costIn = json.Number(*mCost)
			}
			if it.ProductID == nil {
				it.ProductID = mProduct
			}
		}
		if desc == "" && it.ProductID != nil {
			_ = tx.QueryRow(ctx, `select name from products where id = $1`, *it.ProductID).Scan(&desc)
		}
		if desc == "" {
			return httpx.BadRequest(fmt.Sprintf("line %d needs a description", i+1))
		}
		qty, err := decimalText(qtyIn, "1", fmt.Sprintf("line %d quantity", i+1), false)
		if err != nil {
			return err
		}
		if qty == "0" {
			return httpx.BadRequest(fmt.Sprintf("line %d needs a quantity", i+1))
		}
		cost, err := decimalText(costIn, "0", fmt.Sprintf("line %d cost", i+1), false)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into purchase_items(purchase_id, position, product_id, description, quantity, unit_cost, amount, ticket_material_id)
			values($1,$2,$3,$4,$5::text::numeric,$6::text::numeric, round($5::text::numeric * $6::text::numeric, 2), $7)`,
			purchaseID, i, it.ProductID, desc, qty, cost, it.TicketMaterialID); err != nil {
			return err
		}
	}
	return nil
}

func recalcPurchase(ctx context.Context, tx pgx.Tx, id int64) error {
	_, err := tx.Exec(ctx, `update purchases p set subtotal = x.s, total = x.s + p.shipping + p.tax, updated_at = now()
		from (select coalesce(sum(amount), 0) as s from purchase_items where purchase_id = $1) x where p.id = $1`, id)
	return err
}

// applyStock adds (sign 1) or takes back (sign -1) received quantities of stocked catalog items that were
// not bought for a ticket, and on receipt records the latest cost on the catalog item.
func applyStock(ctx context.Context, tx pgx.Tx, purchaseID int64, sign int) error {
	if _, err := tx.Exec(ctx, `update products pr set stock_qty = pr.stock_qty + $2::int * x.qty, updated_at = now()
		from (select product_id, sum(quantity) as qty from purchase_items where purchase_id = $1 and product_id is not null and ticket_material_id is null group by product_id) x
		where pr.id = x.product_id and pr.is_stocked`, purchaseID, sign); err != nil {
		return err
	}
	if sign < 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `update products pr set cost = x.unit_cost, updated_at = now()
		from (select distinct on (product_id) product_id, unit_cost from purchase_items where purchase_id = $1 and product_id is not null and unit_cost > 0
			order by product_id, position desc) x
		where pr.id = x.product_id`, purchaseID)
	return err
}

var purchaseClearable = map[string]string{"vendor_id": "vendor_id", "client_id": "client_id", "ticket_id": "ticket_id", "payment_method_id": "payment_method_id",
	"order_date": "order_date", "expected_date": "expected_date", "received_date": "received_date", "paid_date": "paid_date"}

func (in *purchaseInput) amounts() (shipping, tax *string, err error) {
	if shipping, err = optDecimal(in.Shipping, "shipping", false); err != nil {
		return
	}
	tax, err = optDecimal(in.Tax, "tax", false)
	return
}

// POST /billing/purchases
func (m *module) createPurchase(w http.ResponseWriter, r *http.Request) error {
	var in purchaseInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	shipping, tax, err := in.amounts()
	if err != nil {
		return err
	}
	status := "draft"
	if in.Status != nil {
		status = *in.Status
	}
	if status != "draft" && status != "ordered" && status != "received" {
		return httpx.BadRequest("status must be draft, ordered, or received")
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	var items []purchaseItemInput
	if in.Items != nil {
		items = *in.Items
	}
	po := ""
	if in.PONumber != nil {
		po = strings.TrimSpace(*in.PONumber)
	}
	var id int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// A purchase raised from part orders takes its client and ticket from them when all lines agree.
		if in.ClientID == nil || in.TicketID == nil {
			var ids []int64
			for _, it := range items {
				if it.TicketMaterialID != nil {
					ids = append(ids, *it.TicketMaterialID)
				}
			}
			if len(ids) > 0 {
				var clients, tickets []int64
				if err := tx.QueryRow(ctx, `select array_agg(distinct client_id), array_agg(distinct ticket_id) from ticket_materials where id = any($1)`, ids).Scan(&clients, &tickets); err != nil {
					return err
				}
				if in.ClientID == nil && len(clients) == 1 {
					in.ClientID = &clients[0]
				}
				if in.TicketID == nil && len(tickets) == 1 {
					in.TicketID = &tickets[0]
				}
			}
		}
		if err := tx.QueryRow(ctx, `with n as (select nextval('purchase_number_seq') as n)
			insert into purchases(number, po_number, vendor_id, vendor_name, client_id, ticket_id, status, order_date, expected_date, received_date,
				payment_method_id, paid, paid_date, reference, tracking, shipping, tax, notes, created_by)
			select n.n, coalesce(nullif($1, ''), $2::text || n.n::text), $3, nullif($4, ''), $5, $6, $7,
				coalesce($8::text::date, case when $7 <> 'draft' then current_date end), $9::text::date,
				coalesce($10::text::date, case when $7 = 'received' then current_date end),
				$11, coalesce($12, false), coalesce($13::text::date, case when $12 then current_date end), nullif($14, ''), nullif($15, ''),
				coalesce($16::text::numeric, 0), coalesce($17::text::numeric, 0), $18, $19
			from n returning id`,
			po, s.PurchasePrefix, in.VendorID, strings.TrimSpace(deref(in.VendorName)), in.ClientID, in.TicketID, status, in.OrderDate, in.ExpectedDate, in.ReceivedDate,
			in.PaymentMethodID, in.Paid, in.PaidDate, strings.TrimSpace(deref(in.Reference)), strings.TrimSpace(deref(in.Tracking)), shipping, tax, in.Notes,
			auth.From(ctx).ID).Scan(&id); err != nil {
			return fkError(err)
		}
		if err := writePurchaseItems(ctx, tx, id, items); err != nil {
			return err
		}
		if err := checkPurchaseLinks(r, tx, id, true); err != nil {
			return err
		}
		if err := recalcPurchase(ctx, tx, id); err != nil {
			return err
		}
		if err := syncMaterials(ctx, tx, id, s); err != nil {
			return err
		}
		if status == "received" {
			return applyStock(ctx, tx, id, 1)
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "purchase", id, derefID(in.ClientID), "Created a purchase")
	row, err := m.purchaseDetail(ctx, id, access.Clients(r))
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefID(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// fkError turns a foreign key violation (a vendor, client, ticket, or payment method that does not exist)
// into a 400.
func fkError(err error) error {
	if err != nil && strings.Contains(err.Error(), "SQLSTATE 23503") {
		return httpx.BadRequest("the vendor, client, ticket, product, or payment method on this purchase does not exist")
	}
	return err
}

// checkPurchaseLinks keeps a purchase's links inside clients the technician may work with: its ticket must belong
// to its client (a purchase with a ticket and no client takes the ticket's client), every part order on it must be
// for a client the technician has, and the purchase itself must have a client the technician has (only technicians
// with every client keep purchases without one, such as stock orders). Part orders of several clients on one purchase
// (a stock order) stay allowed. With vendorChanged (a new purchase, or its vendor or client changed), a vendor on file
// that belongs to a client must belong to the purchase's client.
func checkPurchaseLinks(r *http.Request, tx pgx.Tx, id int64, vendorChanged bool) error {
	ctx := r.Context()
	var client, ticketClient, vendorClient *int64
	if err := tx.QueryRow(ctx, `select p.client_id, t.client_id, v.client_id from purchases p left join tickets t on t.id = p.ticket_id
		left join vendors v on v.id = p.vendor_id where p.id = $1`, id).Scan(&client, &ticketClient, &vendorClient); err != nil {
		return err
	}
	if ticketClient != nil {
		if client == nil {
			if _, err := tx.Exec(ctx, `update purchases set client_id = $2 where id = $1`, id, *ticketClient); err != nil {
				return err
			}
			client = ticketClient
		} else if *client != *ticketClient {
			return httpx.BadRequest("that ticket belongs to another client")
		}
	}
	if vendorChanged && vendorClient != nil {
		if client != nil && *client != *vendorClient {
			return httpx.BadRequest("that vendor belongs to another client")
		}
		if err := access.Allowed(r, vendorClient, false); err != nil {
			return err
		}
	}
	if err := checkMaterialClients(r, tx, id); err != nil {
		return err
	}
	return access.Allowed(r, client, false)
}

// checkMaterialClients refuses a technician limited to some clients when the purchase fulfills part orders of a client
// they do not have: receiving, canceling, or deleting it would change that client's part orders.
func checkMaterialClients(r *http.Request, tx pgx.Tx, id int64) error {
	if access.Clients(r) == nil {
		return nil
	}
	rows, err := tx.Query(r.Context(), `select distinct tm.client_id from purchase_items pi join ticket_materials tm on tm.id = pi.ticket_material_id where pi.purchase_id = $1`, id)
	if err != nil {
		return err
	}
	clients, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, c := range clients {
		if err := access.Allowed(r, &c, false); err != nil {
			return err
		}
	}
	return nil
}

// PATCH /billing/purchases/{id}. Lines can change while the purchase is a draft or on order; the rest
// (payment, dates, shipping, tax, notes) can change at any time.
func (m *module) updatePurchase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in purchaseInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	shipping, tax, err := in.amounts()
	if err != nil {
		return err
	}
	if in.PONumber != nil && strings.TrimSpace(*in.PONumber) == "" {
		return httpx.BadRequest("the PO number cannot be empty")
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	var clientID *int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, `select status, client_id from purchases where id = $1 for update`, id).Scan(&status, &clientID); err != nil {
			return err
		}
		if in.Items != nil && status != "draft" && status != "ordered" {
			return httpx.Conflict("the lines of a " + status + " purchase cannot change; reopen it first")
		}
		for _, name := range in.Clear {
			col, ok := purchaseClearable[name]
			if !ok {
				return httpx.BadRequest("cannot clear " + name)
			}
			if _, err := tx.Exec(ctx, `update purchases set `+col+` = null where id = $1`, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `update purchases set po_number = coalesce($2, po_number), vendor_id = coalesce($3, vendor_id),
				vendor_name = case when $4::boolean then nullif($5, '') else vendor_name end, client_id = coalesce($6, client_id), ticket_id = coalesce($7, ticket_id),
				order_date = coalesce($8::text::date, order_date), expected_date = coalesce($9::text::date, expected_date),
				received_date = coalesce($10::text::date, received_date), payment_method_id = coalesce($11, payment_method_id),
				paid = coalesce($12, paid),
				paid_date = case when $12 is false then null else coalesce($13::text::date, paid_date, case when $12 then current_date end) end,
				reference = case when $14::boolean then nullif($15, '') else reference end, tracking = case when $16::boolean then nullif($17, '') else tracking end,
				shipping = coalesce($18::text::numeric, shipping), tax = coalesce($19::text::numeric, tax),
				notes = case when $20::boolean then $21 else notes end, updated_at = now()
			where id = $1`, id, trimPtr(in.PONumber), in.VendorID, in.VendorName != nil, strings.TrimSpace(deref(in.VendorName)), in.ClientID, in.TicketID,
			in.OrderDate, in.ExpectedDate, in.ReceivedDate, in.PaymentMethodID, in.Paid, in.PaidDate,
			in.Reference != nil, strings.TrimSpace(deref(in.Reference)), in.Tracking != nil, strings.TrimSpace(deref(in.Tracking)),
			shipping, tax, in.Notes != nil, in.Notes); err != nil {
			return fkError(err)
		}
		if in.Items != nil {
			if err := writePurchaseItems(ctx, tx, id, *in.Items); err != nil {
				return err
			}
			if err := syncMaterials(ctx, tx, id, s); err != nil {
				return err
			}
		}
		vendorChanged := in.VendorID != nil || in.ClientID != nil || slices.Contains(in.Clear, "client_id")
		if err := checkPurchaseLinks(r, tx, id, vendorChanged); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `select client_id from purchases where id = $1`, id).Scan(&clientID); err != nil {
			return err
		}
		return recalcPurchase(ctx, tx, id)
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "purchase", id, derefID(clientID), "Updated a purchase")
	return m.getPurchase(w, r)
}

func trimPtr(s *string) *string {
	if s == nil {
		return nil
	}
	t := strings.TrimSpace(*s)
	return &t
}

// POST /billing/purchases/{id}/{action}: order | receive | cancel | reopen
//
//	order    draft -> ordered
//	receive  draft or ordered -> received (stocked items not bought for a ticket are added to stock)
//	cancel   draft or ordered -> canceled (part orders on it go back to "requested")
//	reopen   canceled -> draft, or received -> ordered (stock added on receipt is taken back)
func (m *module) purchaseAction(action string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		ctx := r.Context()
		s, err := m.settings(ctx)
		if err != nil {
			return err
		}
		var clientID *int64
		err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var status string
			if err := tx.QueryRow(ctx, `select status, client_id from purchases where id = $1 for update`, id).Scan(&status, &clientID); err != nil {
				return err
			}
			if err := checkMaterialClients(r, tx, id); err != nil {
				return err
			}
			set := func(next, extra string) error {
				_, err := tx.Exec(ctx, `update purchases set status = $2, updated_at = now()`+extra+` where id = $1`, id, next)
				return err
			}
			switch action {
			case "order":
				if status != "draft" {
					return httpx.Conflict("only a draft purchase can be marked as ordered")
				}
				if err := set("ordered", ", order_date = coalesce(order_date, current_date)"); err != nil {
					return err
				}
			case "receive":
				if status != "draft" && status != "ordered" {
					return httpx.Conflict("this purchase is already " + status)
				}
				if err := set("received", ", order_date = coalesce(order_date, current_date), received_date = coalesce(received_date, current_date)"); err != nil {
					return err
				}
				if err := applyStock(ctx, tx, id, 1); err != nil {
					return err
				}
			case "cancel":
				if status != "draft" && status != "ordered" {
					return httpx.Conflict("a " + status + " purchase cannot be canceled; reopen it first")
				}
				if err := releaseMaterials(ctx, tx, id); err != nil {
					return err
				}
				return set("canceled", "")
			case "reopen":
				switch status {
				case "canceled":
					// Part orders that found another purchase in the meantime stay with it.
					if _, err := tx.Exec(ctx, `update purchase_items pi set ticket_material_id = null
						where pi.purchase_id = $1 and pi.ticket_material_id is not null
							and exists (select 1 from ticket_materials tm where tm.id = pi.ticket_material_id and (tm.purchase_item_id is not null or tm.from_stock))`, id); err != nil {
						return err
					}
					if err := set("draft", ""); err != nil {
						return err
					}
				case "received":
					if err := applyStock(ctx, tx, id, -1); err != nil {
						return err
					}
					if err := set("ordered", ", received_date = null"); err != nil {
						return err
					}
				default:
					return httpx.Conflict("only a canceled or received purchase can be reopened")
				}
			}
			return syncMaterials(ctx, tx, id, s)
		})
		if err != nil {
			return err
		}
		m.a.Audit(r, action, "purchase", id, derefID(clientID), strings.ToUpper(action[:1])+action[1:]+" purchase")
		return m.getPurchase(w, r)
	}
}

// DELETE /billing/purchases/{id}: drafts and canceled purchases without receipts. Anything else is canceled
// instead, so the record stays for the books.
func (m *module) deletePurchase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var clientID *int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var status string
		var receipts int
		if err := tx.QueryRow(ctx, `select status, client_id, (select count(*) from files f where f.entity_type = 'purchase' and f.entity_id = p.id)
			from purchases p where id = $1 for update of p`, id).Scan(&status, &clientID, &receipts); err != nil {
			return err
		}
		if status != "draft" && status != "canceled" {
			return httpx.Conflict("only draft or canceled purchases can be deleted; cancel it instead")
		}
		if err := checkMaterialClients(r, tx, id); err != nil {
			return err
		}
		if receipts > 0 {
			return httpx.Conflict("remove the attached receipts before deleting this purchase")
		}
		if err := releaseMaterials(ctx, tx, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from purchases where id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "purchase", id, derefID(clientID), "Deleted a purchase")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}
