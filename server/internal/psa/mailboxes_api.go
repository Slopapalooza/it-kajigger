package psa

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

// Administration of ticket email: mailboxes, notification settings, and the inbound and outgoing logs.

func (m *module) mailboxRoutes(r chi.Router) {
	r.Use(auth.RequireAdmin)
	h := httpx.H
	r.Get("/", h(m.listMailboxes))
	r.Post("/", h(m.saveMailbox))
	r.Get("/settings", h(m.getEmailSettings))
	r.Put("/settings", h(m.putEmailSettings))
	r.Get("/log", h(m.inboundLog))
	r.Get("/outbox", h(m.outboxLog))
	r.Post("/outbox/{id}/retry", h(m.retryOutbox))
	r.Patch("/{id}", h(m.saveMailbox))
	r.Delete("/{id}", h(m.deleteMailbox))
	r.Post("/{id}/test", h(m.testMailbox))
	r.Post("/{id}/check", h(m.checkMailbox))
}

const mailboxListCols = `select id, name, kind, address::text as address, imap_host, imap_port, imap_security, imap_username, imap_folder,
	imap_password_enc is not null as has_imap_password, graph_tenant_id, graph_client_id, graph_secret_enc is not null as has_graph_secret,
	send_via_graph, default_client_id, (select c.name from clients c where c.id = default_client_id) as default_client_name,
	default_priority, default_category, enabled, last_checked_at, last_error, created_at, updated_at,
	(select count(*) from email_inbound ei where ei.mailbox_id = mailboxes.id and ei.created_at > now() - interval '7 days') as messages_7d
	from mailboxes`

func (m *module) listMailboxes(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), mailboxListCols+` order by id`)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) saveMailbox(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if chi.URLParam(r, "id") != "" {
		v, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		id = v
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	set := &setter{}
	if in.has("name") || id == 0 {
		name := in.text("name")
		if name == nil && in.err == nil {
			return httpx.BadRequest("name is required")
		}
		set.set("name", name)
	}
	if in.has("kind") || id == 0 {
		set.set("kind", in.enum("kind", []string{"imap", "graph"}))
	}
	if in.has("address") || id == 0 {
		addr := in.email("address")
		if addr == nil && in.err == nil {
			return httpx.BadRequest("address must be the mailbox's email address")
		}
		set.set("address", addr)
	}
	for _, k := range []string{"imap_host", "imap_username", "graph_tenant_id", "graph_client_id", "default_category"} {
		if in.has(k) {
			set.set(k, in.text(k))
		}
	}
	if in.has("imap_folder") {
		f := in.text("imap_folder")
		if f == nil {
			f = ptr("INBOX")
		}
		set.set("imap_folder", f)
	}
	if in.has("imap_port") {
		set.set("imap_port", in.integer("imap_port"))
	}
	if in.has("imap_security") {
		set.set("imap_security", in.enum("imap_security", []string{"tls", "starttls", "none"}))
	}
	if in.has("default_priority") {
		set.set("default_priority", in.enum("default_priority", ticketPriorities))
	}
	if in.has("default_client_id") {
		cid := in.id("default_client_id")
		if cid != nil {
			if err := clientExists(ctx, m.a.DB, *cid); err != nil {
				return err
			}
		}
		set.set("default_client_id", cid)
	}
	for _, k := range []string{"send_via_graph", "enabled"} {
		if in.has(k) {
			set.set(k, in.flag(k))
		}
	}
	if id != 0 && strings.TrimSpace(in.str("imap_password")) == "" && in.err == nil {
		// The stored password goes only to the server it was entered for: pointing the mailbox at another host,
		// account, or weaker security without typing it again clears it, so "Test" cannot send it elsewhere.
		var host, user, security string
		var port int64
		if err := m.a.DB.QueryRow(ctx, `select coalesce(imap_host, ''), coalesce(imap_username, ''), coalesce(imap_security, ''), coalesce(imap_port, 0)
			from mailboxes where id = $1`, id).Scan(&host, &user, &security, &port); err != nil {
			return notFound(err, "mailbox")
		}
		changed := func(k, cur string) bool {
			v := ""
			if p := in.text(k); p != nil {
				v = *p
			}
			return in.has(k) && !strings.EqualFold(v, cur)
		}
		if changed("imap_host", host) || changed("imap_username", user) || changed("imap_security", security) ||
			(in.has("imap_port") && deref(in.integer("imap_port")) != port) {
			set.set("imap_password_enc", nil)
		}
	}
	for field, col := range map[string]string{"imap_password": "imap_password_enc", "graph_secret": "graph_secret_enc"} {
		if v := in.str(field); strings.TrimSpace(v) != "" {
			enc, err := m.a.Vault.Seal(strings.TrimSpace(v))
			if err != nil {
				return err
			}
			set.set(col, enc)
		}
	}
	if in.err != nil {
		return in.err
	}
	if id == 0 {
		cols, vals := []string{}, []string{}
		for i, s := range set.sets {
			col, val, _ := strings.Cut(s, " = ")
			cols, vals = append(cols, col), append(vals, val)
			_ = i
		}
		if err := m.a.DB.QueryRow(ctx, "insert into mailboxes ("+strings.Join(cols, ", ")+") values ("+strings.Join(vals, ", ")+") returning id", set.args...).Scan(&id); err != nil {
			return err
		}
		m.a.Audit(r, "create", "mailbox", id, 0, "Added a ticket mailbox")
	} else {
		if set.empty() {
			return httpx.BadRequest("no fields provided")
		}
		set.raw("updated_at = now()")
		if err := set.exec(ctx, m.a.DB, "mailboxes", id); err != nil {
			return err
		}
		m.a.Audit(r, "update", "mailbox", id, 0, "Changed a ticket mailbox")
	}
	row, err := m.a.QueryMap(ctx, mailboxListCols+` where id = $1`, id)
	if err != nil {
		return notFound(err, "mailbox")
	}
	httpx.OK(w, row)
	return nil
}

func (m *module) deleteMailbox(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	tag, err := m.a.DB.Exec(r.Context(), `delete from mailboxes where id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound("mailbox")
	}
	m.a.Audit(r, "delete", "mailbox", id, 0, "Removed a ticket mailbox")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (m *module) loadMailbox(ctx context.Context, id int64) (mailboxRow, error) {
	mb, err := scanMailbox(m.a.DB.QueryRow(ctx, `select `+mailboxCols+` from mailboxes where id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return mb, httpx.NotFound("mailbox")
	}
	return mb, err
}

// POST /mailboxes/{id}/test: sign in and open the folder, reading nothing.
func (m *module) testMailbox(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	mb, err := m.loadMailbox(r.Context(), id)
	if err != nil {
		return err
	}
	var testErr error
	switch mb.Kind {
	case "imap":
		var c mail.IMAP
		if c, testErr = m.imapFor(mb); testErr == nil {
			testErr = c.Check(r.Context())
		}
	case "graph":
		var g *mail.Graph
		if g, testErr = m.graphFor(r.Context(), mb.ID); testErr == nil {
			testErr = g.Check(r.Context())
		}
	}
	if testErr != nil {
		httpx.OK(w, map[string]any{"ok": false, "error": testErr.Error()})
		return nil
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// POST /mailboxes/{id}/check: read new mail now instead of waiting for the next poll.
func (m *module) checkMailbox(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	mb, err := m.loadMailbox(r.Context(), id)
	if err != nil {
		return err
	}
	n, err := m.pollMailbox(r.Context(), mb)
	out := map[string]any{"ok": err == nil, "processed": n}
	if err != nil {
		out["error"] = err.Error()
	}
	httpx.OK(w, out)
	return nil
}

func (m *module) getEmailSettings(w http.ResponseWriter, r *http.Request) error {
	s, err := loadEmailSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	_, _, smtpOK, err := mail.Load(r.Context(), m.a)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"settings": s, "smtp_configured": smtpOK})
	return nil
}

func (m *module) putEmailSettings(w http.ResponseWriter, r *http.Request) error {
	s, err := loadEmailSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	if err := httpx.Decode(r, &s); err != nil {
		return err
	}
	s.NewTicketTo = cleanAddrs(s.NewTicketTo)
	if s.NewTicketTo == nil {
		s.NewTicketTo = []string{}
	}
	s.FromName = strings.TrimSpace(s.FromName)
	if len(s.Signature) > 2000 {
		return httpx.BadRequest("the signature can be at most 2,000 characters")
	}
	if err := m.a.SetSetting(r.Context(), "ticket_email", s); err != nil {
		return err
	}
	m.a.Audit(r, "update", "setting", "ticket_email", 0, "Updated ticket email settings")
	return m.getEmailSettings(w, r)
}

func (m *module) inboundLog(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), `select e.id, e.mailbox_id, mb.name as mailbox_name, e.message_id, e.from_addr, e.subject, e.outcome, e.note,
			e.ticket_id, t.number as ticket_number, e.reply_id, e.created_at
		from email_inbound e left join mailboxes mb on mb.id = e.mailbox_id left join tickets t on t.id = e.ticket_id
		where ($1 = 0 or e.mailbox_id = $1) order by e.id desc limit $2`, qInt64(r, "mailbox_id"), httpx.QInt(r, "limit", 100, 1, 500))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) outboxLog(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), `select o.id, o.ticket_id, t.number as ticket_number, o.reply_id, o.kind, o.to_addrs, o.cc_addrs, o.subject,
			o.status, o.attempts, o.last_error, o.created_at, o.sent_at, o.next_attempt_at
		from email_outbox o left join tickets t on t.id = o.ticket_id
		where ($1 = '' or o.status = $1) order by o.id desc limit $2`, r.URL.Query().Get("status"), httpx.QInt(r, "limit", 100, 1, 500))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) retryOutbox(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	tag, err := m.a.DB.Exec(r.Context(), `update email_outbox set status = 'queued', attempts = 0, next_attempt_at = now(), last_error = null
		where id = $1 and status = 'failed'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.Conflict("only a failed message can be sent again")
	}
	go func() { _ = m.sendOutbox(context.WithoutCancel(r.Context())) }()
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func qInt64(r *http.Request, name string) int64 {
	v, _ := httpx.QInt64(r, name)
	return v
}

func ptr[T any](v T) *T { return &v }
