package billing

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Ticket materials ("part orders"): parts and other materials used on a ticket, either taken from stock or
// ordered for the job. Each can be tied to the purchase that bought it and to the invoice that billed it.

const materialSelect = `select m.id, m.ticket_id, m.client_id, m.product_id, m.description, m.quantity, m.unit_cost, m.unit_price, m.tax_rate_id,
	m.billable, m.from_stock, m.status, m.purchase_item_id, m.invoice_id, m.notes, m.created_at, m.updated_at,
	round(m.quantity * m.unit_price, 2) as amount, round(m.quantity * m.unit_cost, 2) as cost_amount,
	t.number as ticket_number, t.subject as ticket_subject, t.status as ticket_status, c.name as client_name,
	p.name as product_name, p.sku, p.is_stocked, p.stock_qty,
	(select r.percent from tax_rates r where r.id = m.tax_rate_id) as tax_percent,
	(select i.prefix || i.number from invoices i where i.id = m.invoice_id) as invoice_number,
	pi.purchase_id, (select pu.po_number from purchases pu where pu.id = pi.purchase_id) as po_number,
	(select pu.status from purchases pu where pu.id = pi.purchase_id) as purchase_status,
	(select u.name from users u where u.id = m.added_by) as added_by_name
	from ticket_materials m
	join tickets t on t.id = m.ticket_id
	join clients c on c.id = m.client_id
	left join products p on p.id = m.product_id
	left join purchase_items pi on pi.id = m.purchase_item_id`

// GET /billing/materials
func (m *module) listMaterials(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	if v, ok := httpx.QInt64(r, "ticket_id"); ok {
		add("m.ticket_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("m.client_id = ?", v)
	}
	if v := q.Get("status"); v != "" {
		add("m.status = any(string_to_array(?, ','))", v)
	}
	if q.Get("unbilled") == "1" {
		where = append(where, "m.billable and m.invoice_id is null")
	}
	if q.Get("unordered") == "1" { // still needs to be bought
		where = append(where, "m.status = 'requested' and m.purchase_item_id is null and not m.from_stock")
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add("(m.description ilike '%' || ? || '%' or p.sku ilike '%' || ? || '%' or c.name ilike '%' || ? || '%' or t.number::text = ?)", v)
	}
	where = append(where, access.FilterArgs(r, "m.client_id", &args, false))
	cond := " where " + strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), `select count(*) from ticket_materials m join tickets t on t.id = m.ticket_id
		join clients c on c.id = m.client_id left join products p on p.id = m.product_id`+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), materialSelect+cond+" order by m.created_at desc, m.id desc limit "+
		strconv.Itoa(httpx.QInt(r, "limit", 200, 1, 1000))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

type materialInput struct {
	TicketID    int64        `json:"ticket_id"`
	ProductID   *int64       `json:"product_id"`
	Description *string      `json:"description"`
	Quantity    *json.Number `json:"quantity"`
	UnitCost    *json.Number `json:"unit_cost"`
	UnitPrice   *json.Number `json:"unit_price"`
	TaxRateID   *int64       `json:"tax_rate_id"`
	ClearTax    bool         `json:"clear_tax"`
	Billable    *bool        `json:"billable"`
	FromStock   *bool        `json:"from_stock"`
	Status      *string      `json:"status"`
	Notes       *string      `json:"notes"`
}

func optDecimal(n *json.Number, what string, negative bool) (*string, error) {
	if n == nil || strings.TrimSpace(n.String()) == "" {
		return nil, nil
	}
	s, err := decimalText(*n, "", what, negative)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

var materialStatuses = map[string]bool{"requested": true, "ordered": true, "received": true, "used": true}

// POST /billing/materials: add a material to a ticket. With a product, blank fields default from the catalog.
// A one-off with a cost but no price is priced at cost plus the default markup. from_stock takes it off the
// shelf: the stock count drops and the material is marked used.
func (m *module) createMaterial(w http.ResponseWriter, r *http.Request) error {
	var in materialInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	qty, err := optDecimal(in.Quantity, "quantity", false)
	if err != nil {
		return err
	}
	cost, err := optDecimal(in.UnitCost, "cost", false)
	if err != nil {
		return err
	}
	price, err := optDecimal(in.UnitPrice, "price", false)
	if err != nil {
		return err
	}
	if in.Status != nil && !materialStatuses[*in.Status] {
		return httpx.BadRequest("status must be requested, ordered, received, or used")
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	var id, clientID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var cid *int64
		if err := tx.QueryRow(ctx, `select client_id from tickets where id = $1`, in.TicketID).Scan(&cid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.BadRequest("ticket not found")
			}
			return err
		}
		if cid == nil {
			return httpx.Conflict("assign the ticket to a client before adding materials")
		}
		if err := access.Allowed(r, cid, false); err != nil {
			return err
		}
		clientID = *cid
		desc := ""
		if in.Description != nil {
			desc = strings.TrimSpace(*in.Description)
		}
		fromStock := in.FromStock != nil && *in.FromStock
		taxID := in.TaxRateID
		if in.ProductID != nil {
			var name string
			var pPrice string
			var pCost *string
			var pTax *int64
			var taxable, stocked bool
			if err := tx.QueryRow(ctx, `select name, unit_price::text, cost::text, tax_rate_id, taxable, is_stocked from products where id = $1 for update`,
				*in.ProductID).Scan(&name, &pPrice, &pCost, &pTax, &taxable, &stocked); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return httpx.BadRequest("product not found")
				}
				return err
			}
			if desc == "" {
				desc = name
			}
			if price == nil {
				price = &pPrice
			}
			if cost == nil {
				cost = pCost
			}
			if taxID == nil && taxable && !in.ClearTax {
				taxID = pTax
			}
			if fromStock && !stocked {
				return httpx.BadRequest("that product is not a stocked item")
			}
		} else if fromStock {
			return httpx.BadRequest("only catalog items can be taken from stock")
		}
		if desc == "" {
			return httpx.BadRequest("describe the material or choose a catalog item")
		}
		status := "requested"
		if in.Status != nil {
			status = *in.Status
		}
		if fromStock {
			status = "used"
		}
		if err := tx.QueryRow(ctx, `insert into ticket_materials(ticket_id, client_id, product_id, description, quantity, unit_cost, unit_price, tax_rate_id,
				billable, from_stock, status, notes, added_by)
			values($1,$2,$3,$4,coalesce($5::text::numeric, 1),$6::text::numeric,
				coalesce($7::text::numeric, round($6::text::numeric * (1 + $14::text::numeric / 100), 2), 0),$8,coalesce($9, true),$10,$11,$12,$13) returning id`,
			in.TicketID, clientID, in.ProductID, desc, qty, cost, price, taxID, in.Billable, fromStock, status, in.Notes, auth.From(ctx).ID, s.markupText()).Scan(&id); err != nil {
			return err
		}
		if fromStock {
			_, err := tx.Exec(ctx, `update products set stock_qty = stock_qty - (select quantity from ticket_materials where id = $2), updated_at = now() where id = $1`, *in.ProductID, id)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "ticket_material", id, clientID, "Added a material to a ticket")
	row, err := m.a.QueryMap(ctx, materialSelect+" where m.id = $1", id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// PATCH /billing/materials/{id}. Once a material is on an invoice only its notes can change.
func (m *module) updateMaterial(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in materialInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	qty, err := optDecimal(in.Quantity, "quantity", false)
	if err != nil {
		return err
	}
	cost, err := optDecimal(in.UnitCost, "cost", false)
	if err != nil {
		return err
	}
	price, err := optDecimal(in.UnitPrice, "price", false)
	if err != nil {
		return err
	}
	if in.Status != nil && !materialStatuses[*in.Status] {
		return httpx.BadRequest("status must be requested, ordered, received, or used")
	}
	if in.Description != nil && strings.TrimSpace(*in.Description) == "" {
		return httpx.BadRequest("the description cannot be empty")
	}
	ctx := r.Context()
	var clientID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var invoiced, fromStock bool
		var productID *int64
		if err := tx.QueryRow(ctx, `select client_id, invoice_id is not null, from_stock, product_id from ticket_materials where id = $1 for update`,
			id).Scan(&clientID, &invoiced, &fromStock, &productID); err != nil {
			return err
		}
		changes := in.Description != nil || qty != nil || cost != nil || price != nil || in.TaxRateID != nil || in.ClearTax || in.Billable != nil || in.Status != nil
		if invoiced && changes {
			return httpx.Conflict("this material is on an invoice; void the invoice to change it")
		}
		if fromStock && qty != nil && productID != nil {
			// Keep the stock count in step with the quantity taken.
			if _, err := tx.Exec(ctx, `update products set stock_qty = stock_qty + (select quantity from ticket_materials where id = $2) - $3::text::numeric,
				updated_at = now() where id = $1`, *productID, id, *qty); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `update ticket_materials set description = coalesce($2, description), quantity = coalesce($3::text::numeric, quantity),
				unit_cost = coalesce($4::text::numeric, unit_cost), unit_price = coalesce($5::text::numeric, unit_price),
				tax_rate_id = case when $6::boolean then null else coalesce($7, tax_rate_id) end, billable = coalesce($8, billable),
				status = coalesce($9, status), notes = case when $10::boolean then $11 else notes end, updated_at = now()
			where id = $1`, id, in.Description, qty, cost, price, in.ClearTax, in.TaxRateID, in.Billable, in.Status, in.Notes != nil, in.Notes)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "ticket_material", id, clientID, "Updated a ticket material")
	row, err := m.a.QueryMap(ctx, materialSelect+" where m.id = $1", id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// DELETE /billing/materials/{id}: not once invoiced. Stock taken for it goes back on the shelf.
func (m *module) deleteMaterial(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var clientID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var invoiced, fromStock bool
		var productID *int64
		if err := tx.QueryRow(ctx, `select client_id, invoice_id is not null, from_stock, product_id from ticket_materials where id = $1 for update`,
			id).Scan(&clientID, &invoiced, &fromStock, &productID); err != nil {
			return err
		}
		if invoiced {
			return httpx.Conflict("this material is on an invoice and cannot be removed")
		}
		if fromStock && productID != nil {
			if _, err := tx.Exec(ctx, `update products set stock_qty = stock_qty + (select quantity from ticket_materials where id = $2), updated_at = now() where id = $1`, *productID, id); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `delete from ticket_materials where id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "ticket_material", id, clientID, "Removed a ticket material")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}
