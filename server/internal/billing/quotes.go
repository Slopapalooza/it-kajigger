package billing

// Quotes: an estimate a client accepts or declines (on the public page with the link, or a technician records it),
// that becomes a draft invoice, and that can start a project when accepted.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	kdb "kajigger/internal/db"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

func (m *module) quoteRoutes(r chi.Router) {
	h := httpx.H
	r.Get("/", h(m.listQuotes))
	r.Post("/", h(m.saveQuote))
	r.Get("/{id}", h(m.getQuote))
	r.Patch("/{id}", h(m.saveQuote))
	r.Delete("/{id}", h(m.deleteQuote))
	for _, action := range []string{"send", "accept", "decline", "reopen", "invoice", "duplicate"} {
		r.Post("/{id}/"+action, h(m.quoteAction(action)))
	}
}

func (m *module) mountPublicQuotes(pub chi.Router) {
	h := httpx.H
	pub.Get("/public/quotes/{key}", h(m.publicQuoteView))
	pub.Post("/public/quotes/{key}/accept", h(m.publicQuoteAnswer(true)))
	pub.Post("/public/quotes/{key}/decline", h(m.publicQuoteAnswer(false)))
}

const quoteCols = `q.id, q.number, q.prefix, q.prefix || q.number as display_number, q.client_id, c.name as client_name, q.contact_id,
	(select k.name from contacts k where k.id = q.contact_id) as contact_name, q.title, q.status, q.issue_date, q.expires_on, q.currency,
	q.subtotal, q.tax_total, q.total, q.sent_at, q.viewed_at, q.accepted_at, q.accepted_by, q.declined_at, q.decline_reason,
	q.invoice_id, (select i.prefix || i.number from invoices i where i.id = q.invoice_id) as invoice_number, q.project_id,
	(select p.name from projects p where p.id = q.project_id) as project_name,
	(q.status = 'sent' and q.expires_on is not null and q.expires_on < current_date) as expired, q.created_at, q.updated_at`

func (m *module) listQuotes(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	qs := r.URL.Query()
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("q.client_id = ?", v)
	}
	switch v := qs.Get("status"); v {
	case "":
	case "open":
		where = append(where, "q.status in ('draft','sent') and not (q.status = 'sent' and q.expires_on is not null and q.expires_on < current_date)")
	case "expired":
		where = append(where, "q.status = 'sent' and q.expires_on is not null and q.expires_on < current_date")
	default:
		add("q.status = any(string_to_array(?, ','))", v)
	}
	if v := strings.TrimSpace(qs.Get("q")); v != "" {
		add("(q.title ilike '%' || ? || '%' or c.name ilike '%' || ? || '%' or (q.prefix || q.number) ilike '%' || ? || '%')", v)
	}
	where = append(where, access.FilterArgs(r, "q.client_id", &args, false))
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from quotes q join clients c on c.id = q.client_id where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	order := "q.number desc"
	sorts := map[string]string{"number": "q.number", "title": "q.title", "client": "c.name", "status": "q.status", "expires_on": "q.expires_on", "total": "q.total"}
	if s := qs.Get("sort"); s != "" {
		dir := "asc"
		if strings.HasPrefix(s, "-") {
			dir, s = "desc", s[1:]
		}
		if expr, ok := sorts[s]; ok {
			order = expr + " " + dir + " nulls last, q.number desc"
		}
	}
	items, err := m.a.QueryMaps(r.Context(), "select "+quoteCols+" from quotes q join clients c on c.id = q.client_id where "+cond+
		" order by "+order+" limit "+strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// checkQuoteContact refuses a contact of another client: the contact is who "send" emails the quote to.
func checkQuoteContact(ctx context.Context, tx pgx.Tx, id int64) error {
	var foreign bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from quotes q join contacts k on k.id = q.contact_id where q.id = $1 and k.client_id <> q.client_id)`, id).Scan(&foreign); err != nil {
		return err
	}
	if foreign {
		return httpx.BadRequest("that contact belongs to another client")
	}
	return nil
}

func (m *module) quoteDetail(ctx context.Context, id int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, `select `+quoteCols+`, q.intro, q.terms, q.internal_note, q.public_key, c.tax_exempt
		from quotes q join clients c on c.id = q.client_id where q.id = $1`, id)
	if err != nil {
		return nil, err
	}
	if row["items"], err = m.a.QueryMaps(ctx, `select it.id, it.position, 'item' as kind, it.product_id, it.description, it.quantity, it.unit_price,
			it.tax_rate_id, it.tax_percent, it.amount, it.tax_amount, (select p.unit from products p where p.id = it.product_id) as unit
		from quote_items it where it.quote_id = $1 order by it.position, it.id`, id); err != nil {
		return nil, err
	}
	row["public_url"] = m.a.PublicURL() + "/quote/" + row["public_key"].(string)
	return row, nil
}

func (m *module) getQuote(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.quoteDetail(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

func writeQuoteItems(ctx context.Context, tx pgx.Tx, quoteID int64, taxExempt bool, items []itemInput) error {
	if len(items) > 500 {
		return httpx.BadRequest("a quote is limited to 500 lines")
	}
	if _, err := tx.Exec(ctx, `delete from quote_items where quote_id = $1`, quoteID); err != nil {
		return err
	}
	for i, it := range items {
		desc := strings.TrimSpace(it.Description)
		if desc == "" {
			return httpx.BadRequest(fmt.Sprintf("line %d needs a description", i+1))
		}
		qty, err := decimalText(it.Quantity, "1", fmt.Sprintf("line %d quantity", i+1), false)
		if err != nil {
			return err
		}
		price, err := decimalText(it.UnitPrice, "0", fmt.Sprintf("line %d price", i+1), true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into quote_items (quote_id, position, product_id, description, quantity, unit_price, tax_rate_id, tax_percent)
			values ($1, $2, $3, $4, $5::text::numeric, $6::text::numeric, $7, case when $8 then 0 else coalesce((select percent from tax_rates where id = $7), 0) end)`,
			quoteID, i, it.ProductID, desc, qty, price, it.TaxRateID, taxExempt); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `select recalc_quote($1)`, quoteID)
	return err
}

func (m *module) saveQuote(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if chi.URLParam(r, "id") != "" {
		v, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		id = v
	}
	var in struct {
		ClientID     *int64       `json:"client_id"`
		ContactID    *int64       `json:"contact_id"`
		Title        *string      `json:"title"`
		IssueDate    *string      `json:"issue_date"`
		ExpiresOn    *string      `json:"expires_on"`
		ClearExpires bool         `json:"clear_expires_on"`
		Intro        *string      `json:"intro"`
		Terms        *string      `json:"terms"`
		InternalNote *string      `json:"internal_note"`
		Items        *[]itemInput `json:"items"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.settings(ctx)
	if err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if id == 0 {
			if in.ClientID == nil || in.Title == nil || strings.TrimSpace(*in.Title) == "" {
				return httpx.BadRequest("client_id and title are required")
			}
			if err := access.Allowed(r, in.ClientID, false); err != nil {
				return err
			}
			key, _ := auth.NewToken("")
			var exp *string
			if s.QuoteValidDays > 0 {
				v := kdb.Today().AddDate(0, 0, s.QuoteValidDays).Format("2006-01-02")
				exp = &v
			}
			if err := tx.QueryRow(ctx, `insert into quotes (prefix, client_id, title, public_key, currency, expires_on, terms, created_by)
				values ($1, $2, $3, $4, $5, $6::text::date, $7, $8) returning id`, s.QuotePrefix, *in.ClientID, strings.TrimSpace(*in.Title), key, s.Currency, exp,
				nullText(s.PaymentTerms), auth.From(ctx).ID).Scan(&id); err != nil {
				if strings.Contains(err.Error(), "violates foreign key") {
					return httpx.BadRequest("client_id does not exist")
				}
				return err
			}
		} else {
			var status string
			if err := tx.QueryRow(ctx, `select status from quotes where id = $1 for update`, id).Scan(&status); err != nil {
				return err
			}
			if status != "draft" && status != "sent" {
				return httpx.Conflict("an accepted, declined, or invoiced quote cannot change; reopen it first")
			}
		}
		if _, err := tx.Exec(ctx, `update quotes set title = coalesce(nullif(trim($2), ''), title), contact_id = case when $3::bigint is null then contact_id when $3 = 0 then null else $3 end,
				issue_date = coalesce($4::text::date, issue_date), expires_on = case when $5 then null else coalesce($6::text::date, expires_on) end,
				intro = coalesce($7, intro), terms = coalesce($8, terms), internal_note = coalesce($9, internal_note), updated_at = now() where id = $1`,
			id, in.Title, in.ContactID, in.IssueDate, in.ClearExpires, in.ExpiresOn, in.Intro, in.Terms, in.InternalNote); err != nil {
			return err
		}
		if err := checkQuoteContact(ctx, tx, id); err != nil {
			return err
		}
		if in.Items != nil {
			var taxExempt bool
			if err := tx.QueryRow(ctx, `select c.tax_exempt from quotes q join clients c on c.id = q.client_id where q.id = $1`, id).Scan(&taxExempt); err != nil {
				return err
			}
			return writeQuoteItems(ctx, tx, id, taxExempt, *in.Items)
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "quote", id, derefID(in.ClientID), "Saved a quote")
	row, err := m.quoteDetail(ctx, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

func nullText(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &s
}

func (m *module) deleteQuote(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	tag, err := m.a.DB.Exec(r.Context(), `delete from quotes where id = $1 and status in ('draft', 'declined')`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.Conflict("only a draft or declined quote can be deleted")
	}
	m.a.Audit(r, "delete", "quote", id, 0, "Deleted a quote")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (m *module) emailQuote(ctx context.Context, id int64) ([]string, error) {
	var number, key, currency, title string
	var clientID int64
	var contactEmail *string
	var total float64
	var expires *time.Time
	if err := m.a.DB.QueryRow(ctx, `select q.prefix || q.number, q.public_key, q.currency, q.title, q.client_id, q.total::float8, q.expires_on,
			(select k.email::text from contacts k where k.id = q.contact_id)
		from quotes q where q.id = $1`, id).Scan(&number, &key, &currency, &title, &clientID, &total, &expires, &contactEmail); err != nil {
		return nil, err
	}
	to := m.recipients(ctx, clientID)
	if contactEmail != nil && strings.Contains(*contactEmail, "@") {
		to = []string{*contactEmail}
	}
	if len(to) == 0 {
		return nil, errors.New("the quote has no contact with an email address, and the client has no billing email")
	}
	var clientName string
	_ = m.a.DB.QueryRow(ctx, `select name from clients where id = $1`, clientID).Scan(&clientName)
	vars := map[string]string{"quote_number": number, "quote_title": title, "client_name": clientName,
		"quote_total": amountText(currency, total), "quote_link": m.a.PublicURL() + "/quote/" + key}
	if expires != nil {
		vars["valid_until"] = expires.Format("January 2, 2006")
	}
	subject, body, err := mail.RenderEmail(ctx, m.a, "quote", vars)
	if err != nil {
		return nil, err
	}
	return to, mail.Send(ctx, m.a, to, subject, body)
}

// POST /billing/quotes/{id}/{action}: send | accept | decline | reopen | invoice | duplicate
func (m *module) quoteAction(action string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		ctx := r.Context()
		u := auth.From(ctx)
		var status string
		var clientID int64
		var invoiceID *int64
		if err := m.a.DB.QueryRow(ctx, `select status, client_id, invoice_id from quotes where id = $1`, id).Scan(&status, &clientID, &invoiceID); err != nil {
			return err
		}
		var in struct {
			Email         *bool  `json:"email"`
			Name          string `json:"name"`
			Reason        string `json:"reason"`
			CreateProject bool   `json:"create_project"`
		}
		_ = httpx.Decode(r, &in)
		out := map[string]any{"ok": true}
		switch action {
		case "send":
			if status != "draft" && status != "sent" {
				return httpx.Conflict("only a draft quote can be sent")
			}
			if err := needsLines(ctx, m.a.DB, "quote_items", "quote_id", id, "quote"); err != nil {
				return err
			}
			if _, err := m.a.DB.Exec(ctx, `update quotes set status = 'sent', sent_at = coalesce(sent_at, now()), updated_at = now() where id = $1`, id); err != nil {
				return err
			}
			if in.Email == nil || *in.Email {
				to, err := m.emailQuote(ctx, id)
				out["emailed"], out["to"] = err == nil, to
				if err != nil {
					out["email_error"] = err.Error()
				}
			}
		case "accept", "decline":
			if status != "draft" && status != "sent" {
				return httpx.Conflict("this quote was already answered")
			}
			if action == "accept" {
				if err := needsLines(ctx, m.a.DB, "quote_items", "quote_id", id, "quote"); err != nil {
					return err
				}
			}
			name := strings.TrimSpace(in.Name)
			if name == "" {
				name = u.Name + " (recorded by a technician)"
			}
			if err := m.answerQuote(ctx, id, action == "accept", name, in.Reason, httpx.ClientIP(r), in.CreateProject, u.ID); err != nil {
				return err
			}
		case "reopen":
			if status != "accepted" && status != "declined" {
				return httpx.Conflict("only an accepted or declined quote can be reopened")
			}
			if invoiceID != nil {
				return httpx.Conflict("this quote has been invoiced")
			}
			if _, err := m.a.DB.Exec(ctx, `update quotes set status = 'draft', accepted_at = null, accepted_by = null, accepted_ip = null,
				declined_at = null, decline_reason = null, updated_at = now() where id = $1`, id); err != nil {
				return err
			}
		case "invoice":
			if status != "accepted" {
				return httpx.Conflict("only an accepted quote can be invoiced")
			}
			invID, err := m.invoiceQuote(ctx, id, u.ID)
			if err != nil {
				return err
			}
			out["invoice_id"] = invID
		case "duplicate":
			var newID int64
			s, err := m.settings(ctx)
			if err != nil {
				return err
			}
			err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
				key, _ := auth.NewToken("")
				if err := tx.QueryRow(ctx, `insert into quotes (prefix, client_id, contact_id, title, currency, intro, terms, internal_note, public_key, expires_on, created_by)
					select $4, client_id, contact_id, title || ' (copy)', currency, intro, terms, internal_note, $2, case when $5::int > 0 then current_date + $5::int end, $3
					from quotes where id = $1 returning id`,
					id, key, u.ID, s.QuotePrefix, s.QuoteValidDays).Scan(&newID); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `insert into quote_items (quote_id, position, product_id, description, quantity, unit_price, tax_rate_id, tax_percent)
					select $2, position, product_id, description, quantity, unit_price, tax_rate_id, tax_percent from quote_items where quote_id = $1`, id, newID); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `select recalc_quote($1)`, newID)
				return err
			})
			if err != nil {
				return err
			}
			out["quote_id"] = newID
		}
		m.a.Audit(r, action, "quote", id, clientID, "Quote "+action)
		httpx.OK(w, out)
		return nil
	}
}

// answerQuote records acceptance or a decline. Accepting can create a project for the work.
func (m *module) answerQuote(ctx context.Context, id int64, accept bool, name, reason, ip string, createProject bool, userID int64) error {
	return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if !accept {
			_, err := tx.Exec(ctx, `update quotes set status = 'declined', declined_at = now(), decline_reason = nullif(trim($2), ''), updated_at = now()
				where id = $1 and status in ('draft', 'sent')`, id, reason)
			return err
		}
		tag, err := tx.Exec(ctx, `update quotes set status = 'accepted', accepted_at = now(), accepted_by = $2, accepted_ip = $3, updated_at = now()
			where id = $1 and status in ('draft', 'sent')`, id, name, ip)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.Conflict("this quote was already answered")
		}
		if !createProject {
			return nil
		}
		var projectID int64
		var uid *int64
		if userID != 0 {
			uid = &userID
		}
		if err := tx.QueryRow(ctx, `insert into projects (client_id, name, description, status, budget_amount, quote_id, created_by)
			select client_id, title, coalesce(intro, ''), 'planned', subtotal, id, $2 from quotes where id = $1 returning id`, id, uid).Scan(&projectID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update quotes set project_id = $2 where id = $1`, id, projectID)
		return err
	})
}

// invoiceQuote copies an accepted quote's lines into a draft invoice.
func (m *module) invoiceQuote(ctx context.Context, id, userID int64) (int64, error) {
	s, err := m.settings(ctx)
	if err != nil {
		return 0, err
	}
	var invID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var clientID int64
		var number, title string
		var invoiced *int64
		if err := tx.QueryRow(ctx, `select client_id, prefix || number, title, invoice_id from quotes where id = $1 for update`, id).Scan(&clientID, &number, &title, &invoiced); err != nil {
			return err
		}
		if invoiced != nil {
			return httpx.Conflict("this quote has already been invoiced")
		}
		rows, err := tx.Query(ctx, `select product_id, description, quantity::text, unit_price::text, tax_rate_id from quote_items where quote_id = $1 order by position, id`, id)
		if err != nil {
			return err
		}
		var items []itemInput
		for rows.Next() {
			var it itemInput
			var qty, price string
			if err := rows.Scan(&it.ProductID, &it.Description, &qty, &price, &it.TaxRateID); err != nil {
				rows.Close()
				return err
			}
			it.Kind, it.Quantity, it.UnitPrice = "item", json.Number(qty), json.Number(price)
			items = append(items, it)
		}
		rows.Close()
		note := "From quote " + number + ": " + title
		if invID, err = m.newInvoice(ctx, tx, s, invoiceInput{ClientID: clientID, Items: &items, InternalNote: &note}, "draft", 0, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update invoices set quote_id = $2 where id = $1`, invID, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update quotes set status = 'invoiced', invoice_id = $2, updated_at = now() where id = $1`, id, invID)
		return err
	})
	return invID, err
}

// ---------------------------------------------------------------- public page (the key in the link is the credential)

func (m *module) publicQuoteView(w http.ResponseWriter, r *http.Request) error {
	key := chi.URLParam(r, "key")
	var id int64
	if err := m.a.DB.QueryRow(r.Context(), `select id from quotes where public_key = $1 and status <> 'draft'`, key).Scan(&id); err != nil {
		return httpx.NotFound("quote")
	}
	if auth.From(r.Context()) == nil {
		_, _ = m.a.DB.Exec(r.Context(), `update quotes set viewed_at = coalesce(viewed_at, now()) where id = $1`, id)
	}
	row, err := m.quoteDetail(r.Context(), id)
	if err != nil {
		return err
	}
	for _, k := range []string{"internal_note", "public_key", "client_id", "contact_id", "invoice_id", "project_id", "project_name", "created_at", "updated_at"} {
		delete(row, k)
	}
	company := map[string]any{}
	_, _ = m.a.GetSetting(r.Context(), "company", &company)
	company["logo_url"] = m.a.LogoURL(r.Context())
	httpx.OK(w, map[string]any{"quote": row, "company": company})
	return nil
}

func (m *module) publicQuoteAnswer(accept bool) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		key := chi.URLParam(r, "key")
		var in struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		}
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
		var id, clientID int64
		var status string
		var expires *time.Time
		if err := m.a.DB.QueryRow(r.Context(), `select id, client_id, status, expires_on from quotes where public_key = $1 and status <> 'draft'`, key).
			Scan(&id, &clientID, &status, &expires); err != nil {
			return httpx.NotFound("quote")
		}
		if status != "sent" {
			return httpx.Conflict("this quote was already answered")
		}
		if accept {
			if expires != nil && expires.Before(kdb.Today()) {
				return httpx.Conflict("this quote has expired; ask for a new one")
			}
			if len(strings.TrimSpace(in.Name)) < 2 {
				return httpx.BadRequest("type your name to accept")
			}
		}
		if err := m.answerQuote(r.Context(), id, accept, strings.TrimSpace(in.Name), in.Reason, httpx.ClientIP(r), false, 0); err != nil {
			return err
		}
		what := "declined"
		if accept {
			what = "accepted by " + strings.TrimSpace(in.Name)
		}
		_, _ = m.a.DB.Exec(r.Context(), `insert into audit_log (client_id, action, entity_type, entity_id, summary, ip) values ($1, $2, 'quote', $3, $4, $5)`,
			clientID, map[bool]string{true: "accept", false: "decline"}[accept], strconv.FormatInt(id, 10), "Quote "+what+" online", httpx.ClientIP(r))
		httpx.OK(w, map[string]any{"ok": true})
		return nil
	}
}

// needsLines refuses to send (or answer) an invoice or quote that has no lines: the client would get an empty
// document. table and col are fixed names from the callers, never input.
func needsLines(ctx context.Context, db *pgxpool.Pool, table, col string, id int64, noun string) error {
	var n int
	if err := db.QueryRow(ctx, `select count(*) from `+table+` where `+col+` = $1`, id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return httpx.Conflict("add at least one line to the " + noun + " first")
	}
	return nil
}
