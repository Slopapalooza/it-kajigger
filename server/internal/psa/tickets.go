package psa

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	cfields "kajigger/internal/fields"
	"kajigger/internal/httpx"
)

var (
	ticketStatuses   = []string{"new", "open", "on_hold", "resolved", "closed"}
	ticketPriorities = []string{"low", "medium", "high", "critical"}
	ticketSources    = []string{"technician", "portal", "email", "agent", "alert", "api"}
)

func (m *module) ticketRoutes(r chi.Router) {
	r.Get("/", httpx.H(m.listTickets))
	r.Post("/", httpx.H(m.createTicket))
	r.Get("/summary", httpx.H(m.ticketSummary))
	r.Get("/{id}", httpx.H(m.getTicket))
	r.Patch("/{id}", httpx.H(m.updateTicket))
	r.With(auth.RequireAdmin).Delete("/{id}", httpx.H(m.deleteTicket))

	r.Post("/{id}/replies", httpx.H(m.createReply))
	r.Patch("/{id}/replies/{replyId}", httpx.H(m.updateReply))
	r.Delete("/{id}/replies/{replyId}", httpx.H(m.deleteReply))
	r.Post("/{id}/merge", httpx.H(m.mergeTicket))
	r.Post("/{id}/watchers", httpx.H(m.addWatcher))
	r.Delete("/{id}/watchers/{email}", httpx.H(m.removeWatcher))
}

// ---------------------------------------------------------------- reading

const ticketCols = `select t.*, c.name as client_name, ct.name as contact_name, au.name as assigned_name,
	cu.name as created_by_name, coalesce(d.display_name, d.hostname) as device_name,
	(select count(*) from ticket_replies r where r.ticket_id = t.id and r.kind <> 'system') as reply_count,
	(select coalesce(sum(e.minutes), 0) from time_entries e where e.ticket_id = t.id) as minutes_total,
	(select coalesce(sum(e.minutes), 0) from time_entries e where e.ticket_id = t.id and e.invoice_id is null and e.billable) as minutes_unbilled,
	(select max(r.created_at) from ticket_replies r where r.ticket_id = t.id and r.kind <> 'system') as last_reply_at,
	(select p.name from sla_policies p where p.id = t.sla_policy_id) as sla_policy_name`

const ticketFrom = ` from tickets t
	left join clients c on c.id = t.client_id
	left join contacts ct on ct.id = t.contact_id
	left join users au on au.id = t.assigned_to
	left join users cu on cu.id = t.created_by
	left join devices d on d.id = t.device_id`

const openTicket = "t.status not in ('resolved', 'closed')"

var ticketSorts = map[string]string{
	"id": "t.id", "number": "t.number", "subject": "lower(t.subject)", "category": "t.category",
	"status":     "array_position(array['new', 'open', 'on_hold', 'resolved', 'closed'], t.status)",
	"priority":   "array_position(array['low', 'medium', 'high', 'critical'], t.priority)",
	"created_at": "t.created_at", "updated_at": "t.updated_at", "due_at": "t.due_at", "last_reply_at": "last_reply_at",
	"client_name": "c.name", "contact_name": "ct.name", "assigned_name": "au.name",
	"response_due_at": "t.response_due_at", "resolve_due_at": "t.resolve_due_at",
}

func (m *module) listTickets(w http.ResponseWriter, r *http.Request) error {
	q, f := r.URL.Query(), &filter{}
	if err := f.ids(r, "client_id", "t.client_id", "device_id", "t.device_id", "contact_id", "t.contact_id", "project_id", "t.project_id"); err != nil {
		return err
	}
	for _, enum := range []struct {
		param, col string
		allowed    []string
	}{{"status", "t.status", ticketStatuses}, {"priority", "t.priority", ticketPriorities}} {
		if q.Get(enum.param) == "" {
			continue
		}
		values := strings.Split(q.Get(enum.param), ",")
		for i, v := range values {
			values[i] = strings.TrimSpace(v)
			if !slices.Contains(enum.allowed, values[i]) {
				return httpx.BadRequest(enum.param + " must be a comma-separated list of: " + strings.Join(enum.allowed, ", "))
			}
		}
		f.add(enum.col+" = any(?)", values)
	}
	if open, ok, err := qBool(r, "open"); err != nil {
		return err
	} else if ok && open {
		f.raw(openTicket)
	}
	// overdue: open and past the ticket's own due date (the summary's overdue count).
	if overdue, ok, err := qBool(r, "overdue"); err != nil {
		return err
	} else if ok && overdue {
		f.raw(openTicket + " and t.due_at < now()")
	}
	switch v := q.Get("assigned_to"); v {
	case "":
	case "me":
		f.add("t.assigned_to = ?", auth.From(r.Context()).ID)
	case "none":
		f.raw("t.assigned_to is null")
	default:
		uid, err := strconv.ParseInt(v, 10, 64)
		if err != nil || uid <= 0 {
			return httpx.BadRequest("assigned_to must be a user id, me, or none")
		}
		f.add("t.assigned_to = ?", uid)
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		p, num := f.arg(s), f.arg(strings.TrimPrefix(s, "#"))
		f.raw("(t.subject ilike '%' || " + p + " || '%' or t.number::text like " + num + " || '%' or t.requester_name ilike '%' || " + p +
			" || '%' or t.requester_email ilike '%' || " + p + " || '%' or ct.name ilike '%' || " + p + " || '%')")
	}
	switch q.Get("sla") {
	case "":
	case "breached":
		f.raw("(t.sla_response_breached or t.sla_resolve_breached)")
	case "due_soon": // a target falls due within the next two hours
		f.raw(openTicket + ` and ((t.first_response_at is null and not t.sla_response_breached and t.response_due_at < now() + interval '2 hours')
			or (t.sla_paused_at is null and not t.sla_resolve_breached and t.resolve_due_at < now() + interval '2 hours'))`)
	default:
		return httpx.BadRequest("sla must be breached or due_soon")
	}
	f.access(r, "t.client_id", false)
	list, err := m.page(r, ticketCols, ticketFrom, f, orderBy(r, ticketSorts, "t.created_at desc, t.id desc"))
	if err != nil {
		return err
	}
	if items, ok := list.Items.([]map[string]any); ok {
		if err := cfields.Attach(r.Context(), m.a.DB, cfields.Ticket, items...); err != nil {
			return err
		}
	}
	httpx.OK(w, list)
	return nil
}

func (m *module) ticketSummary(w http.ResponseWriter, r *http.Request) error {
	f := &filter{}
	me := f.arg(auth.From(r.Context()).ID)
	if err := f.ids(r, "client_id", "t.client_id"); err != nil {
		return err
	}
	f.access(r, "t.client_id", false)
	var byStatus [5]int64
	var open, mine, unassigned, overdue, slaBreached int64
	err := m.a.DB.QueryRow(r.Context(), `select
			count(*) filter (where t.status = 'new'), count(*) filter (where t.status = 'open'),
			count(*) filter (where t.status = 'on_hold'), count(*) filter (where t.status = 'resolved'),
			count(*) filter (where t.status = 'closed'),
			count(*) filter (where `+openTicket+`),
			count(*) filter (where `+openTicket+` and t.assigned_to = `+me+`),
			count(*) filter (where `+openTicket+` and t.assigned_to is null),
			count(*) filter (where `+openTicket+` and t.due_at < now()),
			count(*) filter (where `+openTicket+` and (t.sla_response_breached or t.sla_resolve_breached))
		from tickets t where `+f.sql(), f.args...).
		Scan(&byStatus[0], &byStatus[1], &byStatus[2], &byStatus[3], &byStatus[4], &open, &mine, &unassigned, &overdue, &slaBreached)
	if err != nil {
		return err
	}
	status := map[string]int64{}
	for i, s := range ticketStatuses {
		status[s] = byStatus[i]
	}
	httpx.OK(w, map[string]any{"by_status": status, "open": open, "mine_open": mine, "unassigned_open": unassigned, "overdue": overdue, "sla_breached": slaBreached})
	return nil
}

func (m *module) getTicket(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	return m.writeTicket(w, r, http.StatusOK, id)
}

// writeTicket responds with the full ticket (replies, attachments, watchers). Every ticket mutation returns
// this shape so the UI can replace its copy without a second request.
func (m *module) writeTicket(w http.ResponseWriter, r *http.Request, status int, id int64) error {
	t, err := m.ticketDetail(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.JSON(w, status, t)
	return nil
}

const replyCols = `select r.id, r.ticket_id, r.kind, r.author_user_id, r.author_contact_id,
	coalesce(u.name, ct.name, r.author_name, 'System') as author_name, r.body, r.minutes_worked, r.created_at, r.via,
	(select e.invoice_id from time_entries e where e.reply_id = r.id) as invoice_id,
	(select e.work_type_id from time_entries e where e.reply_id = r.id) as work_type_id,
	(select wt.name from time_entries e join work_types wt on wt.id = e.work_type_id where e.reply_id = r.id) as work_type_name
	from ticket_replies r
	left join users u on u.id = r.author_user_id
	left join contacts ct on ct.id = r.author_contact_id`

func (m *module) ticketDetail(ctx context.Context, id int64) (map[string]any, error) {
	t, err := m.a.QueryMap(ctx, ticketCols+ticketFrom+" where t.id = $1", id)
	if err != nil {
		return nil, notFound(err, "ticket")
	}
	if t["replies"], err = m.a.QueryMaps(ctx, replyCols+" where r.ticket_id = $1 order by r.created_at, r.id", id); err != nil {
		return nil, err
	}
	if t["attachments"], err = m.a.QueryMaps(ctx, fileCols+fileFrom+" where t.entity_type = 'ticket' and t.entity_id = $1 order by t.created_at, t.id", id); err != nil {
		return nil, err
	}
	if t["watchers"], err = ticketWatchers(ctx, m.a.DB, id); err != nil {
		return nil, err
	}
	if err := cfields.Attach(ctx, m.a.DB, cfields.Ticket, t); err != nil {
		return nil, err
	}
	// Ticket email about this ticket: what was sent (or not) to whom, newest last.
	if t["emails"], err = m.a.QueryMaps(ctx, `select id, reply_id, kind, to_addrs, cc_addrs, status, last_error, attempts, created_at, sent_at
		from email_outbox where ticket_id = $1 order by id`, id); err != nil {
		return nil, err
	}
	return t, nil
}

func ticketWatchers(ctx context.Context, db dbtx, id int64) ([]string, error) {
	rows, err := db.Query(ctx, `select email::text from ticket_watchers where ticket_id = $1 order by email`, id)
	if err != nil {
		return nil, err
	}
	emails, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if emails == nil {
		emails = []string{}
	}
	return emails, err
}

// ---------------------------------------------------------------- state shared by the write handlers

// ticketState is the part of a ticket the write handlers reason about, read under a row lock.
type ticketState struct {
	ID, Number                                int64
	ClientID, ContactID, AssignedTo, DeviceID *int64
	Subject, Details, Status, Priority        string
	FirstResponseAt                           *time.Time
}

func (t *ticketState) ref() string { return fmt.Sprintf("#%d %s", t.Number, t.Subject) }

func lockTicket(ctx context.Context, tx pgx.Tx, id int64) (*ticketState, error) {
	t := &ticketState{}
	err := tx.QueryRow(ctx, `select id, number, client_id, contact_id, assigned_to, device_id, subject, details, status, priority,
		first_response_at from tickets where id = $1 for update`, id).
		Scan(&t.ID, &t.Number, &t.ClientID, &t.ContactID, &t.AssignedTo, &t.DeviceID, &t.Subject, &t.Details, &t.Status, &t.Priority, &t.FirstResponseAt)
	return t, notFound(err, "ticket")
}

// lockOpenTicket is lockTicket for operations that a closed ticket does not allow.
func lockOpenTicket(ctx context.Context, tx pgx.Tx, id int64) (*ticketState, error) {
	t, err := lockTicket(ctx, tx, id)
	if err == nil && t.Status == "closed" {
		return nil, errTicketClosed
	}
	return t, err
}

var errTicketClosed = httpx.Conflict("this ticket is closed; an administrator must reopen it before it can be changed")

// label turns an enum value into display text: on_hold -> "On hold".
func label(v string) string {
	if v == "" {
		return v
	}
	s := strings.ReplaceAll(v, "_", " ")
	return strings.ToUpper(s[:1]) + s[1:]
}

// setStatus adds the status change and the timestamps that follow from it.
func setStatus(s *setter, to string) {
	s.set("status", to)
	switch to {
	case "resolved":
		s.raw("resolved_at = now()")
		s.raw("closed_at = null")
	case "closed":
		s.raw("resolved_at = coalesce(resolved_at, now())")
		s.raw("closed_at = now()")
	default:
		s.raw("resolved_at = null")
		s.raw("closed_at = null")
	}
}

func statusNote(from, to, by string) string {
	return fmt.Sprintf("Status changed from %s to %s by %s", label(from), label(to), by)
}

func addSystemReply(ctx context.Context, db dbtx, ticketID int64, u *auth.User, body string) error {
	var uid *int64
	name := "System"
	if u != nil {
		uid, name = &u.ID, u.Name
	}
	_, err := db.Exec(ctx, `insert into ticket_replies(ticket_id, kind, author_user_id, author_name, body)
		values($1, 'system', $2, $3, $4)`, ticketID, uid, name, body)
	return err
}

// activeUserName returns the name of a technician a ticket can be assigned to.
func activeUserName(ctx context.Context, db dbtx, id int64) (string, error) {
	var name string
	var disabled bool
	err := db.QueryRow(ctx, `select name, disabled from users where id = $1`, id).Scan(&name, &disabled)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && disabled) {
		return "", httpx.BadRequest("assigned_to is not an active user")
	}
	return name, err
}

// ticketLinks are the records a ticket points at that must agree on the client.
type ticketLinks struct{ client, contact, device *int64 }

// resolveLinks checks that the contact and device belong to the ticket's client. A ticket without a client
// adopts the client of a contact or device named in the request. A contact or device that was already on the
// ticket (not named in the request) is dropped when it no longer matches the client.
func resolveLinks(ctx context.Context, db dbtx, l ticketLinks, clientNamed, contactNamed, deviceNamed bool) (ticketLinks, error) {
	if clientNamed && l.client != nil {
		if err := clientExists(ctx, db, *l.client); err != nil {
			return l, err
		}
	}
	for _, link := range []struct {
		id    **int64
		named bool
		table string
		field string
	}{{&l.contact, contactNamed, "contacts", "contact_id"}, {&l.device, deviceNamed, "devices", "device_id"}} {
		if *link.id == nil {
			continue
		}
		owner, found, err := clientOf(ctx, db, link.table, **link.id)
		if err != nil {
			return l, err
		}
		switch {
		case !found && link.named:
			return l, httpx.BadRequest(link.field + " does not exist")
		case !found:
			*link.id = nil
		case l.client == nil && link.named && !clientNamed:
			l.client = owner
		case !sameID(owner, l.client) && link.named:
			return l, httpx.BadRequest(link.field + " belongs to a different client than the ticket")
		case !sameID(owner, l.client):
			*link.id = nil
		}
	}
	return l, nil
}

// ---------------------------------------------------------------- create

// newTicket is everything needed to insert a ticket, whether it comes from the REST API or another module.
type newTicket struct {
	ticketLinks
	alertID, assignedTo, createdBy                 *int64
	subject, details, status, priority, source     string
	category, requesterName, requesterEmail, dueAt *string
	billable                                       bool
}

func insertTicket(ctx context.Context, db dbtx, t newTicket) (id, number int64, err error) {
	err = db.QueryRow(ctx, `insert into tickets(client_id, contact_id, device_id, alert_id, assigned_to, created_by, subject, details,
			status, priority, source, category, requester_name, requester_email, due_at, billable, resolved_at, closed_at)
		values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15::text::timestamptz, $16,
			case when $9 in ('resolved', 'closed') then now() end, case when $9 = 'closed' then now() end)
		returning id, number`,
		t.client, t.contact, t.device, t.alertID, t.assignedTo, t.createdBy, t.subject, t.details,
		t.status, t.priority, t.source, t.category, t.requesterName, t.requesterEmail, t.dueAt, t.billable).Scan(&id, &number)
	return id, number, err
}

func (m *module) createTicket(w http.ResponseWriter, r *http.Request) error {
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	t := newTicket{priority: "medium", source: "technician", createdBy: &u.ID}
	if u.ViaAPIKey {
		t.source = "api"
	}
	subject := in.text("subject")
	t.details = in.str("details")
	t.category, t.requesterName, t.requesterEmail = in.text("category"), in.text("requester_name"), in.email("requester_email")
	t.dueAt, t.billable = in.timestamp("due_at"), in.flag("billable")
	t.client, t.contact, t.device, t.assignedTo = in.id("client_id"), in.id("contact_id"), in.id("device_id"), in.id("assigned_to")
	if in.has("priority") {
		t.priority = in.enum("priority", ticketPriorities)
	}
	if in.has("source") {
		t.source = in.enum("source", ticketSources)
	}
	if in.has("status") {
		t.status = in.enum("status", ticketStatuses)
	}
	if in.err != nil {
		return in.err
	}
	if subject == nil {
		return httpx.BadRequest("subject is required")
	}
	t.subject = *subject
	// Custom fields: checked before anything is written; required fields need a value.
	cf, err := cfields.Check(ctx, m.a.DB, cfields.Ticket, in.m["custom_fields"], true)
	if err != nil {
		return err
	}
	if t.ticketLinks, err = resolveLinks(ctx, m.a.DB, t.ticketLinks, t.client != nil, true, true); err != nil {
		return err
	}
	if err := access.Allowed(r, t.client, false); err != nil {
		return err
	}
	if t.assignedTo != nil {
		if _, err := activeUserName(ctx, m.a.DB, *t.assignedTo); err != nil {
			return err
		}
	}
	if t.status == "" {
		t.status = "new"
		if t.assignedTo != nil {
			t.status = "open"
		}
	}
	// Check the optional links before inserting, so a bad one cannot leave a ticket behind with a 400.
	slaPolicy, project := in.id("sla_policy_id"), in.id("project_id")
	if in.err != nil {
		return in.err
	}
	if slaPolicy != nil {
		if err := slaPolicyExists(ctx, m.a.DB, *slaPolicy); err != nil {
			return err
		}
	}
	if project != nil {
		if err := projectFits(ctx, m.a.DB, *project, t.client); err != nil {
			return err
		}
	}
	var id, number int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if id, number, err = insertTicket(ctx, tx, t); err != nil {
			return err
		}
		if in.has("sla_policy_id") {
			if _, err := tx.Exec(ctx, `update tickets set sla_policy_id = $2 where id = $1`, id, slaPolicy); err != nil {
				return err
			}
		}
		if project != nil {
			if _, err := tx.Exec(ctx, `update tickets set project_id = $2 where id = $1`, id, *project); err != nil {
				return err
			}
		}
		_, err = cf.Save(ctx, m.a, tx, id, u.ID)
		return err
	})
	if err != nil {
		return err
	}
	m.syncSLA(ctx, m.a.DB, id, true)
	m.a.Audit(r, "create", "ticket", id, deref(t.client), fmt.Sprintf("#%d %s", number, t.subject))
	m.notifyCreated(ctx, id)
	if t.assignedTo != nil && *t.assignedTo != auth.From(ctx).ID {
		m.notifyAssigned(ctx, id, auth.From(ctx).Name)
	}
	return m.writeTicket(w, r, http.StatusCreated, id)
}

// ---------------------------------------------------------------- update

func (m *module) updateTicket(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	var t *ticketState
	var fieldsChanged []string
	resolvedNow, assignedTo := false, (*int64)(nil)
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if t, err = lockTicket(ctx, tx, id); err != nil {
			return err
		}
		set, notes := &setter{}, []string{}

		status := t.Status
		if in.has("status") {
			status = in.enum("status", ticketStatuses)
		}
		if in.err != nil {
			return in.err
		}
		if t.Status == "closed" {
			// The only change a closed ticket accepts is being reopened, and only by an administrator.
			if status == "closed" {
				return errTicketClosed
			}
			if !u.IsAdmin() {
				return httpx.Forbidden("only an administrator can reopen a closed ticket")
			}
		}
		if status != t.Status {
			setStatus(set, status)
			notes = append(notes, statusNote(t.Status, status, u.Name))
			resolvedNow = status == "resolved"
		}

		if in.has("subject") {
			subject := in.text("subject")
			if subject == nil && in.err == nil {
				return httpx.BadRequest("subject cannot be empty")
			}
			set.set("subject", subject)
		}
		if in.has("details") {
			set.set("details", in.str("details"))
		}
		if in.has("priority") {
			if p := in.enum("priority", ticketPriorities); p != t.Priority && in.err == nil {
				set.set("priority", p)
				notes = append(notes, fmt.Sprintf("Priority changed from %s to %s by %s", label(t.Priority), label(p), u.Name))
			}
		}
		for _, k := range []string{"category", "requester_name"} {
			if in.has(k) {
				set.set(k, in.text(k))
			}
		}
		if in.has("requester_email") {
			set.set("requester_email", in.email("requester_email"))
		}
		if in.has("billable") {
			set.set("billable", in.flag("billable"))
		}
		if in.has("due_at") {
			set.set("due_at", in.timestamp("due_at"), "::text::timestamptz")
		}
		if in.has("sla_policy_id") {
			pid := in.id("sla_policy_id")
			if pid != nil {
				if err := slaPolicyExists(ctx, tx, *pid); err != nil {
					return err
				}
			}
			set.set("sla_policy_id", pid)
			if pid == nil {
				// No SLA for this ticket.
				set.raw("response_due_at = null, resolve_due_at = null, sla_paused_at = null, sla_response_breached = false, sla_resolve_breached = false")
			}
		}

		finalClient := t.ClientID
		if in.has("client_id") || in.has("contact_id") || in.has("device_id") {
			links := ticketLinks{client: t.ClientID, contact: t.ContactID, device: t.DeviceID}
			if in.has("client_id") {
				links.client = in.id("client_id")
			}
			if in.has("contact_id") {
				links.contact = in.id("contact_id")
			}
			if in.has("device_id") {
				links.device = in.id("device_id")
			}
			if in.err != nil {
				return in.err
			}
			if links, err = resolveLinks(ctx, tx, links, in.has("client_id"), in.has("contact_id"), in.has("device_id")); err != nil {
				return err
			}
			if err := access.Allowed(r, links.client, false); err != nil {
				return err
			}
			if !sameID(links.client, t.ClientID) {
				if err := moveTicketClient(ctx, tx, id, links.client); err != nil {
					return err
				}
				if !in.has("project_id") {
					set.set("project_id", nil) // a project belongs to one client
				}
			}
			set.set("client_id", links.client)
			finalClient = links.client
			set.set("contact_id", links.contact)
			set.set("device_id", links.device)
		}

		if in.has("project_id") {
			pid := in.id("project_id")
			if pid != nil {
				// Checked against the client the ticket has after this request.
				if err := projectFits(ctx, tx, *pid, finalClient); err != nil {
					return err
				}
			}
			set.set("project_id", pid)
		}

		if in.has("assigned_to") {
			if to := in.id("assigned_to"); in.err == nil && !sameID(to, t.AssignedTo) {
				note, err := assignmentNote(ctx, tx, t.AssignedTo, to, u.Name)
				if err != nil {
					return err
				}
				set.set("assigned_to", to)
				notes = append(notes, note)
				assignedTo = to
			}
		}
		if in.err != nil {
			return in.err
		}
		var cf *cfields.Pending
		if in.has("custom_fields") {
			if cf, err = cfields.Check(ctx, tx, cfields.Ticket, in.m["custom_fields"], false); err != nil {
				return err
			}
		}
		if set.empty() && !in.has("status") && !in.has("priority") && !in.has("assigned_to") && !in.has("custom_fields") {
			return httpx.BadRequest("no fields provided")
		}
		set.raw("updated_at = now()")
		if err := set.exec(ctx, tx, "tickets", id); err != nil {
			return err
		}
		if fieldsChanged, err = cf.Save(ctx, m.a, tx, id, u.ID); err != nil {
			return err
		}
		if err := m.slaSync(ctx, tx, id, false); err != nil {
			return err
		}
		for _, note := range notes {
			if err := addSystemReply(ctx, tx, id, u, note); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "ticket", id, deref(t.ClientID), t.ref())
	if len(fieldsChanged) > 0 {
		m.a.Audit(r, "update", "ticket", id, deref(t.ClientID), t.ref()+": "+cfields.ChangeSummary(fieldsChanged))
	}
	if resolvedNow {
		m.notifyResolved(ctx, id)
	}
	if assignedTo != nil && *assignedTo != u.ID {
		m.notifyAssigned(ctx, id, u.Name)
	}
	return m.writeTicket(w, r, http.StatusOK, id)
}

func assignmentNote(ctx context.Context, db dbtx, from, to *int64, by string) (string, error) {
	var fromName, toName string
	if from != nil {
		// The previous assignee may have been disabled since; only the name is needed.
		if err := db.QueryRow(ctx, `select name from users where id = $1`, *from).Scan(&fromName); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if to != nil {
		var err error
		if toName, err = activeUserName(ctx, db, *to); err != nil {
			return "", err
		}
	}
	switch {
	case to == nil:
		return fmt.Sprintf("Unassigned from %s by %s", fromName, by), nil
	case from == nil || fromName == "":
		return fmt.Sprintf("Assigned to %s by %s", toName, by), nil
	}
	return fmt.Sprintf("Assignment changed from %s to %s by %s", fromName, toName, by), nil
}

// moveTicketClient carries what a ticket owns to its new client: attachments and unbilled materials. A ticket whose
// time or materials are already on an invoice stays with the client that was billed.
func moveTicketClient(ctx context.Context, tx pgx.Tx, ticketID int64, to *int64) error {
	var billed, materials bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from time_entries where ticket_id = $1 and invoice_id is not null)
			or exists (select 1 from ticket_materials where ticket_id = $1 and invoice_id is not null),
		exists (select 1 from ticket_materials where ticket_id = $1)`, ticketID).Scan(&billed, &materials); err != nil {
		return err
	}
	if billed {
		return httpx.Conflict("this ticket has time or materials on an invoice, so it cannot move to another client")
	}
	if to == nil && materials {
		return httpx.BadRequest("a ticket with materials needs a client")
	}
	if to != nil {
		if _, err := tx.Exec(ctx, `update ticket_materials set client_id = $2 where ticket_id = $1`, ticketID, *to); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `update files set client_id = $2 where entity_type = 'ticket' and entity_id = $1`, ticketID, to)
	return err
}

func slaPolicyExists(ctx context.Context, db dbtx, id int64) error {
	var ok bool
	if err := db.QueryRow(ctx, `select exists (select 1 from sla_policies where id = $1)`, id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return httpx.BadRequest("sla_policy_id does not exist")
	}
	return nil
}

// ---------------------------------------------------------------- delete

func (m *module) deleteTicket(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var number int64
	var subject string
	var clientID *int64
	if err := m.a.DB.QueryRow(ctx, `select number, subject, client_id from tickets where id = $1`, id).Scan(&number, &subject, &clientID); err != nil {
		return notFound(err, "ticket")
	}
	// Deleting would cascade to invoiced time and materials and leave the invoice pointing at nothing.
	var billed bool
	if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from time_entries where ticket_id = $1 and invoice_id is not null)
		or exists (select 1 from ticket_materials where ticket_id = $1 and invoice_id is not null)`, id).Scan(&billed); err != nil {
		return err
	}
	if billed {
		return httpx.Conflict("this ticket has time or materials on an invoice; close it instead of deleting it")
	}
	// Attachments are not covered by a foreign key, so remove them (and unshared blobs) explicitly.
	if err := m.deleteFilesWhere(ctx, "entity_type = 'ticket' and entity_id = $1", id); err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `delete from tickets where id = $1`, id); err != nil {
		return err
	}
	m.a.Audit(r, "delete", "ticket", id, deref(clientID), fmt.Sprintf("#%d %s", number, subject))
	httpx.OK(w, map[string]any{"ok": true, "action": "delete"})
	return nil
}
