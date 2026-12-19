package psa

// Time tracking. time_entries is the record of work: billing reads it (internal/billing), a reply with minutes
// worked owns one entry (kept in step by syncReplyTime), and technicians can log time without a reply or a ticket,
// or with a timer. Work types set the rate: a fixed hourly rate, or the client's rate times a multiplier.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/crud"
	kdb "kajigger/internal/db"
	"kajigger/internal/httpx"
)

func (m *module) timeRoutes(r chi.Router) {
	h := httpx.H
	r.Get("/", h(m.listTime))
	r.Post("/", h(m.createTime))
	r.Get("/timesheet", h(m.timesheet))
	r.Get("/timer", h(m.getTimer))
	r.Post("/timer/start", h(m.startTimer))
	r.Post("/timer/stop", h(m.stopTimer))
	r.Patch("/{id}", h(m.updateTime))
	r.Delete("/{id}", h(m.deleteTime))
}

var workTypes = &crud.Resource{
	Table: "work_types", Label: "work type", SoftDelete: true, Sort: "t.is_default desc, lower(t.name)",
	Fields: []crud.Field{
		{Name: "name", Required: true}, {Name: "description"}, {Name: "rate", Kind: crud.Numeric},
		{Name: "rate_multiplier", Kind: crud.Numeric}, {Name: "billable", Kind: crud.Bool}, {Name: "is_default", Kind: crud.Bool},
	},
	Search: []string{"t.name"},
	BeforeSave: func(r *http.Request, id int64, in map[string]any) error {
		if !auth.From(r.Context()).IsAdmin() {
			return httpx.Forbidden("administrator role required")
		}
		return nil
	},
}

func (m *module) workTypeRoutes(r chi.Router) {
	// One default: making a work type the default takes it from the others first.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Method == http.MethodPost || r.Method == http.MethodPatch) && strings.Contains(r.Header.Get("Content-Type"), "json") {
				// The crud handler decodes the body itself; peek without consuming it.
				body, err := peekJSON(r)
				if err == nil {
					if v, ok := body["is_default"].(bool); ok && v {
						_, _ = m.a.DB.Exec(r.Context(), `update work_types set is_default = false where is_default`)
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	workTypes.Mount(r, m.a)
}

const timeCols = `select e.id, e.user_id, coalesce(u.name, e.user_name) as user_name, e.ticket_id, t.number as ticket_number, t.subject as ticket_subject,
	coalesce(t.client_id, e.client_id) as client_id, c.name as client_name, e.reply_id, e.work_type_id, wt.name as work_type_name,
	e.started_at, e.minutes, e.notes, e.billable and (t.id is null or t.billable) and coalesce(wt.billable, true) as billable, e.billable as entry_billable,
	e.invoice_id, (select i.prefix || i.number from invoices i where i.id = e.invoice_id) as invoice_number, e.created_at, e.updated_at,
	e.agreement_id, (select ag.name from agreements ag where ag.id = e.agreement_id) as agreement_name`

const timeFrom = ` from time_entries e
	left join tickets t on t.id = e.ticket_id
	left join clients c on c.id = coalesce(t.client_id, e.client_id)
	left join users u on u.id = e.user_id
	left join work_types wt on wt.id = e.work_type_id`

// GET /time?user_id=&client_id=&ticket_id=&from=&to=&unbilled=1
func (m *module) listTime(w http.ResponseWriter, r *http.Request) error {
	f := &filter{}
	q := r.URL.Query()
	if q.Get("user_id") == "me" {
		f.add("e.user_id = ?", auth.From(r.Context()).ID)
	} else if err := f.ids(r, "user_id", "e.user_id"); err != nil {
		return err
	}
	if err := f.ids(r, "ticket_id", "e.ticket_id", "work_type_id", "e.work_type_id"); err != nil {
		return err
	}
	if cid, ok, err := qID(r, "client_id"); err != nil {
		return err
	} else if ok {
		f.add("coalesce(t.client_id, e.client_id) = ?", cid)
	}
	if v := q.Get("from"); v != "" {
		f.add("e.started_at >= ?::text::timestamptz", v)
	}
	if v := q.Get("to"); v != "" {
		f.add("e.started_at < ?::text::timestamptz", v)
	}
	if q.Get("unbilled") == "1" {
		f.raw("e.invoice_id is null")
	}
	f.search(r, "e.notes", "t.subject")
	f.access(r, "coalesce(t.client_id, e.client_id)", true)
	if access.Limited(r) {
		// Internal time has no client; a ticket without a client is closed to these technicians, so its time is too.
		f.raw("(e.ticket_id is null or t.client_id is not null)")
	}
	list, err := m.page(r, timeCols, timeFrom, f, orderBy(r, map[string]string{"started_at": "e.started_at", "minutes": "e.minutes", "user_name": "user_name", "client_name": "c.name"}, "e.started_at desc, e.id desc"))
	if err != nil {
		return err
	}
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select coalesce(sum(e.minutes), 0)"+timeFrom+" where "+f.sql(), f.args...).Scan(&total); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": list.Items, "total": list.Total, "minutes": total})
	return nil
}

type timeInput struct {
	ticketID, clientID, workTypeID *int64
	startedAt                      *string
	minutes                        *int64
	notes                          *string
	billable                       *bool
	userID                         *int64
}

func readTimeInput(in *fields) timeInput {
	var t timeInput
	if in.has("ticket_id") {
		t.ticketID = in.id("ticket_id")
	}
	if in.has("client_id") {
		t.clientID = in.id("client_id")
	}
	if in.has("work_type_id") {
		t.workTypeID = in.id("work_type_id")
	}
	if in.has("started_at") {
		t.startedAt = in.timestamp("started_at")
	}
	if in.has("minutes") {
		t.minutes = in.integer("minutes")
	}
	if in.has("notes") {
		t.notes = in.text("notes")
	}
	if in.has("billable") {
		b := in.flag("billable")
		t.billable = &b
	}
	if in.has("user_id") {
		t.userID = in.id("user_id")
	}
	return t
}

// timeClient checks the ticket or client of an entry and returns the client (nil for internal time).
func timeClient(ctx context.Context, db dbtx, ticketID, clientID *int64) (*int64, error) {
	if ticketID != nil {
		var cid *int64
		var status string
		err := db.QueryRow(ctx, `select client_id, status from tickets where id = $1`, *ticketID).Scan(&cid, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, httpx.BadRequest("ticket_id does not exist")
		}
		if status == "closed" {
			return nil, errTicketClosed
		}
		return cid, err
	}
	if clientID != nil {
		if err := clientExists(ctx, db, *clientID); err != nil {
			return nil, err
		}
	}
	return clientID, nil
}

func defaultWorkType(ctx context.Context, db dbtx) *int64 {
	var id int64
	if err := db.QueryRow(ctx, `select id from work_types where is_default and archived_at is null`).Scan(&id); err != nil {
		return nil
	}
	return &id
}

// POST /time {ticket_id | client_id, work_type_id, started_at, minutes, notes, billable, user_id (administrators)}
func (m *module) createTime(w http.ResponseWriter, r *http.Request) error {
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	t := readTimeInput(in)
	if in.err != nil {
		return in.err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	if t.minutes == nil || *t.minutes < 1 || *t.minutes > maxMinutesWorked {
		return httpx.BadRequest("minutes must be between 1 and 10080")
	}
	if t.ticketID != nil && t.clientID != nil {
		t.clientID = nil // a ticket's time belongs to the ticket's client
	}
	cid, err := timeClient(ctx, m.a.DB, t.ticketID, t.clientID)
	if err != nil {
		return err
	}
	if err := timeAllowed(r, t.ticketID, cid); err != nil {
		return err
	}
	userID, userName := u.ID, u.Name
	if t.userID != nil && *t.userID != u.ID {
		if !u.IsAdmin() {
			return httpx.Forbidden("only an administrator can log time for someone else")
		}
		if userName, err = activeUserName(ctx, m.a.DB, *t.userID); err != nil {
			return err
		}
		userID = *t.userID
	}
	if t.workTypeID == nil {
		t.workTypeID = defaultWorkType(ctx, m.a.DB)
	}
	billable := true
	if t.billable != nil {
		billable = *t.billable
	}
	var id int64
	err = m.a.DB.QueryRow(ctx, `insert into time_entries (user_id, user_name, ticket_id, client_id, work_type_id, started_at, minutes, notes, billable)
		values ($1, $2, $3, $4, $5, coalesce($6::text::timestamptz, now() - make_interval(mins => $7::int)), $7, $8, $9) returning id`,
		userID, userName, t.ticketID, nilIf(t.ticketID != nil, t.clientID), t.workTypeID, t.startedAt, *t.minutes, t.notes, billable).Scan(&id)
	if err != nil {
		return err
	}
	if t.ticketID != nil {
		_, _ = m.a.DB.Exec(ctx, `update tickets set updated_at = now() where id = $1`, *t.ticketID)
	}
	m.a.Audit(r, "create", "time_entry", id, deref(cid), "Logged time")
	return m.writeTime(w, r, http.StatusCreated, id)
}

// timeAllowed checks the client of time being logged. Internal time (no ticket, no client) is open to every
// technician; time on a ticket follows the ticket, and a ticket without a client is closed to technicians limited to
// some clients, as it is on every ticket route.
func timeAllowed(r *http.Request, ticketID, clientID *int64) error {
	return access.Allowed(r, clientID, ticketID == nil)
}

// timeEntryClient is the client a time entry belongs to (its ticket's, else its own), 0 for internal time.
func timeEntryClient(ctx context.Context, db dbtx, id int64) int64 {
	var cid *int64
	_ = db.QueryRow(ctx, `select coalesce(t.client_id, e.client_id) from time_entries e left join tickets t on t.id = e.ticket_id
		where e.id = $1`, id).Scan(&cid)
	return deref(cid)
}

func nilIf[T any](cond bool, v *T) *T {
	if cond {
		return nil
	}
	return v
}

func (m *module) writeTime(w http.ResponseWriter, r *http.Request, status int, id int64) error {
	row, err := m.a.QueryMap(r.Context(), timeCols+timeFrom+" where e.id = $1", id)
	if err != nil {
		return notFound(err, "time entry")
	}
	httpx.JSON(w, status, row)
	return nil
}

// lockEntry loads an entry for a change: only its technician or an administrator, never once it is invoiced.
func lockEntry(ctx context.Context, tx pgx.Tx, u *auth.User, id int64) (replyID, ticketID *int64, err error) {
	var userID, invoiceID *int64
	err = tx.QueryRow(ctx, `select user_id, invoice_id, reply_id, ticket_id from time_entries where id = $1 for update`, id).Scan(&userID, &invoiceID, &replyID, &ticketID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, httpx.NotFound("time entry")
	}
	if err != nil {
		return nil, nil, err
	}
	if !u.IsAdmin() && deref(userID) != u.ID {
		return nil, nil, httpx.Forbidden("only the technician who logged it or an administrator can change this time")
	}
	if invoiceID != nil {
		return nil, nil, httpx.Conflict("this time has been invoiced; void the invoice to change it")
	}
	return replyID, ticketID, nil
}

func (m *module) updateTime(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	t := readTimeInput(in)
	if in.err != nil {
		return in.err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		replyID, _, err := lockEntry(ctx, tx, u, id)
		if err != nil {
			return err
		}
		set := &setter{}
		if t.minutes != nil {
			if *t.minutes < 1 || *t.minutes > maxMinutesWorked {
				return httpx.BadRequest("minutes must be between 1 and 10080")
			}
			set.set("minutes", *t.minutes)
		}
		if in.has("work_type_id") {
			set.set("work_type_id", t.workTypeID)
		}
		if t.startedAt != nil {
			set.set("started_at", t.startedAt, "::text::timestamptz")
		}
		if in.has("notes") {
			set.set("notes", t.notes)
		}
		if t.billable != nil {
			set.set("billable", *t.billable)
		}
		if (in.has("ticket_id") || in.has("client_id")) && replyID == nil {
			cid, err := timeClient(ctx, tx, t.ticketID, nilIf(t.ticketID != nil, t.clientID))
			if err != nil {
				return err
			}
			if err := timeAllowed(r, t.ticketID, cid); err != nil {
				return err
			}
			set.set("ticket_id", t.ticketID)
			set.set("client_id", nilIf(t.ticketID != nil, t.clientID))
		}
		if set.empty() {
			return httpx.BadRequest("no fields provided")
		}
		set.raw("updated_at = now()")
		if err := set.exec(ctx, tx, "time_entries", id); err != nil {
			return err
		}
		if replyID != nil && t.minutes != nil {
			_, err := tx.Exec(ctx, `update ticket_replies set minutes_worked = $2 where id = $1`, *replyID, *t.minutes)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "time_entry", id, timeEntryClient(ctx, m.a.DB, id), "Changed logged time")
	return m.writeTime(w, r, http.StatusOK, id)
}

func (m *module) deleteTime(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	var clientID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		replyID, _, err := lockEntry(ctx, tx, u, id)
		if err != nil {
			return err
		}
		clientID = timeEntryClient(ctx, tx, id)
		if replyID != nil {
			if _, err := tx.Exec(ctx, `update ticket_replies set minutes_worked = 0 where id = $1`, *replyID); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `delete from time_entries where id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "time_entry", id, clientID, "Deleted logged time")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// syncReplyTime keeps the time entry of a reply in step with its minutes worked: creates, changes, or removes it.
// It refuses to change time that has been invoiced.
func syncReplyTime(ctx context.Context, tx pgx.Tx, replyID, ticketID int64, u *auth.User, minutes int64, workTypeID *int64) error {
	var entryID int64
	var current int
	var invoiced bool
	var currentType *int64
	err := tx.QueryRow(ctx, `select id, minutes, invoice_id is not null, work_type_id from time_entries where reply_id = $1 for update`, replyID).
		Scan(&entryID, &current, &invoiced, &currentType)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if exists && invoiced && (int64(current) != minutes || (workTypeID != nil && !sameID(workTypeID, currentType))) {
		return httpx.Conflict("the time on this reply has been invoiced; void the invoice to change it")
	}
	err = nil
	switch {
	case minutes <= 0 && exists:
		_, err = tx.Exec(ctx, `delete from time_entries where id = $1`, entryID)
	case minutes > 0 && exists:
		_, err = tx.Exec(ctx, `update time_entries set minutes = $2, work_type_id = coalesce($3, work_type_id), updated_at = now() where id = $1`, entryID, minutes, workTypeID)
	case minutes > 0:
		if workTypeID == nil {
			workTypeID = defaultWorkType(ctx, tx)
		}
		// The time is the reply author's, also when an administrator adds the minutes to someone else's reply.
		_, err = tx.Exec(ctx, `insert into time_entries (user_id, user_name, ticket_id, reply_id, work_type_id, started_at, minutes)
			select coalesce(r.author_user_id, $1), coalesce(au.name, $2), $3, $4, $5, now() - make_interval(mins => $6::int), $6
			from ticket_replies r left join users au on au.id = r.author_user_id where r.id = $4`, u.ID, u.Name, ticketID, replyID, workTypeID, minutes)
	}
	return err
}

// ---------------------------------------------------------------- timers

func (m *module) timerRow(ctx context.Context, userID int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, `select tm.user_id, tm.ticket_id, t.number as ticket_number, t.subject as ticket_subject,
			coalesce(t.client_id, tm.client_id) as client_id, c.name as client_name, tm.work_type_id, wt.name as work_type_name,
			tm.notes, tm.started_at, floor(extract(epoch from now() - tm.started_at))::bigint as seconds
		from timers tm left join tickets t on t.id = tm.ticket_id left join clients c on c.id = coalesce(t.client_id, tm.client_id)
		left join work_types wt on wt.id = tm.work_type_id where tm.user_id = $1`, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return row, err
}

func (m *module) getTimer(w http.ResponseWriter, r *http.Request) error {
	row, err := m.timerRow(r.Context(), auth.From(r.Context()).ID)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"timer": row})
	return nil
}

// POST /time/timer/start {ticket_id | client_id, work_type_id, notes}: a running timer is stopped (and logged) first.
func (m *module) startTimer(w http.ResponseWriter, r *http.Request) error {
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	t := readTimeInput(in)
	if in.err != nil {
		return in.err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	cid, err := timeClient(ctx, m.a.DB, t.ticketID, nilIf(t.ticketID != nil, t.clientID))
	if err != nil {
		return err
	}
	if err := timeAllowed(r, t.ticketID, cid); err != nil {
		return err
	}
	if t.workTypeID == nil {
		t.workTypeID = defaultWorkType(ctx, m.a.DB)
	}
	var logged *int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if logged, err = stopTimerTx(ctx, tx, u, nil, nil, false); err != nil {
			return err
		}
		// Two quick starts can both find no timer to stop; the later one wins instead of failing on the key.
		_, err := tx.Exec(ctx, `insert into timers (user_id, ticket_id, client_id, work_type_id, notes) values ($1, $2, $3, $4, $5)
			on conflict (user_id) do update set ticket_id = excluded.ticket_id, client_id = excluded.client_id,
				work_type_id = excluded.work_type_id, notes = excluded.notes, started_at = now()`,
			u.ID, t.ticketID, nilIf(t.ticketID != nil, t.clientID), t.workTypeID, t.notes)
		return err
	})
	if err != nil {
		return err
	}
	row, err := m.timerRow(ctx, u.ID)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"timer": row, "logged_entry_id": logged})
	return nil
}

// stopTimerTx ends the technician's timer and logs its time (at least one minute) unless discard. It returns the
// new entry's id, or nil when there was no timer or it was discarded.
func stopTimerTx(ctx context.Context, tx pgx.Tx, u *auth.User, notes *string, workType *int64, discard bool) (*int64, error) {
	var ticketID, clientID, wt *int64
	var tnotes *string
	var started time.Time
	err := tx.QueryRow(ctx, `delete from timers where user_id = $1 returning ticket_id, client_id, work_type_id, notes, started_at`, u.ID).
		Scan(&ticketID, &clientID, &wt, &tnotes, &started)
	if errors.Is(err, pgx.ErrNoRows) || discard {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if notes != nil {
		tnotes = notes
	}
	if workType != nil {
		wt = workType
	}
	minutes := int(time.Since(started).Round(time.Minute).Minutes())
	if minutes < 1 {
		minutes = 1
	}
	if minutes > maxMinutesWorked {
		minutes = maxMinutesWorked
	}
	if ticketID != nil {
		var status string
		if err := tx.QueryRow(ctx, `select status from tickets where id = $1`, *ticketID).Scan(&status); err == nil && status == "closed" {
			// The ticket was closed while the timer ran: keep the time as the client's.
			_ = tx.QueryRow(ctx, `select client_id from tickets where id = $1`, *ticketID).Scan(&clientID)
			ticketID = nil
		}
	}
	var id int64
	err = tx.QueryRow(ctx, `insert into time_entries (user_id, user_name, ticket_id, client_id, work_type_id, started_at, minutes, notes)
		values ($1, $2, $3, $4, $5, $6, $7, $8) returning id`, u.ID, u.Name, ticketID, nilIf(ticketID != nil, clientID), wt, started, minutes, tnotes).Scan(&id)
	return &id, err
}

// POST /time/timer/stop {notes, work_type_id, discard}
func (m *module) stopTimer(w http.ResponseWriter, r *http.Request) error {
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	notes, wt, discard := in.text("notes"), in.id("work_type_id"), in.flag("discard")
	if in.err != nil {
		return in.err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	var id *int64
	if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var err error
		id, err = stopTimerTx(ctx, tx, u, notes, wt, discard)
		return err
	}); err != nil {
		return err
	}
	if id == nil {
		httpx.OK(w, map[string]any{"entry": nil})
		return nil
	}
	m.a.Audit(r, "create", "time_entry", *id, timeEntryClient(ctx, m.a.DB, *id), "Logged time from a timer")
	row, err := m.a.QueryMap(ctx, timeCols+timeFrom+" where e.id = $1", *id)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"entry": row})
	return nil
}

// GET /time/timesheet?user_id=&week=YYYY-MM-DD&client_id= (any day of the week; Monday starts it): a technician's week by day.
func (m *module) timesheet(w http.ResponseWriter, r *http.Request) error {
	u := auth.From(r.Context())
	userID := u.ID
	if v, ok := httpx.QInt64(r, "user_id"); ok && v != u.ID {
		if !u.IsAdmin() {
			return httpx.Forbidden("only an administrator can see another technician's timesheet")
		}
		userID = v
	}
	day := kdb.Today()
	if v := r.URL.Query().Get("week"); v != "" {
		d, err := time.Parse("2006-01-02", v)
		if err != nil {
			return httpx.BadRequest("week must be a date like 2026-12-01")
		}
		day = d
	}
	offset := (int(day.Weekday()) + 6) % 7
	start := time.Date(day.Year(), day.Month(), day.Day()-offset, 0, 0, 0, 0, time.UTC)
	// The browser's zone, else the business time zone (days are cut at that zone's midnight).
	tz := r.URL.Query().Get("tz")
	if _, err := time.LoadLocation(tz); tz == "" || strings.EqualFold(tz, "local") || err != nil {
		tz = kdb.TimeZoneName()
	}
	if tz == "" {
		tz = "UTC"
	}
	// Optional client_id: the one-client view of the timesheet (0 or absent: every client).
	clientID, _ := httpx.QInt64(r, "client_id")
	items, err := m.a.QueryMaps(r.Context(), timeCols+`, to_char(e.started_at at time zone $4, 'YYYY-MM-DD') as day`+timeFrom+`
		where e.user_id = $1 and e.started_at >= ($2::date::timestamp at time zone $4) and e.started_at < ($3::date::timestamp at time zone $4)
			and ($5 = 0 or coalesce(t.client_id, e.client_id) = $5)
		order by e.started_at`, userID, start.Format("2006-01-02"), start.AddDate(0, 0, 7).Format("2006-01-02"), tz, clientID)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"user_id": userID, "week_start": start.Format("2006-01-02"), "items": items})
	return nil
}

// peekJSON decodes a JSON object body and puts the bytes back for the next handler.
func peekJSON(r *http.Request) (map[string]any, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}
