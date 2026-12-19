package psa

// Outgoing ticket email. Notifications are queued in email_outbox inside or right after the change that causes
// them and sent by the worker (sendOutbox), which retries with backoff. Every message carries the ticket number in
// the subject ("[#1004]") and threading headers, so replies come back to the same ticket (see mailbox.go).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	kdb "kajigger/internal/db"
	"kajigger/internal/mail"
)

// emailSettings is the "ticket_email" setting. Absent keys keep the defaults below.
type emailSettings struct {
	RequesterCreated  bool     `json:"requester_created"`  // acknowledge a new ticket to the requester
	RequesterReply    bool     `json:"requester_reply"`    // email public replies to the requester and watchers
	RequesterResolved bool     `json:"requester_resolved"` // tell the requester when the ticket is resolved
	TechAssigned      bool     `json:"tech_assigned"`      // tell a technician a ticket was assigned to them
	TechClientReply   bool     `json:"tech_client_reply"`  // tell the assignee when the client replies
	NewTicketTo       []string `json:"new_ticket_to"`      // told about new tickets from email, the portal, and the tray
	FromName          string   `json:"from_name"`          // display name on ticket email ("Acme Support")
	Signature         string   `json:"signature"`
	AddCCWatchers     bool     `json:"add_cc_watchers"` // people copied on an incoming email become watchers
	CreateContacts    bool     `json:"create_contacts"` // add an unknown sender as a contact when their domain belongs to one client
}

func defaultEmailSettings() emailSettings {
	return emailSettings{RequesterCreated: true, RequesterReply: true, RequesterResolved: true, TechAssigned: true,
		TechClientReply: true, AddCCWatchers: true, NewTicketTo: []string{}}
}

func loadEmailSettings(ctx context.Context, a *app.App) (emailSettings, error) {
	s := defaultEmailSettings()
	_, err := a.GetSetting(ctx, "ticket_email", &s)
	if s.NewTicketTo == nil {
		s.NewTicketTo = []string{}
	}
	return s, err
}

// ticketMail is what composing a ticket email needs to know about the ticket.
type ticketMail struct {
	ID, Number          int64
	Subject, Status     string
	ClientName          *string
	RequesterEmail      *string
	RequesterName       *string
	Watchers            []string
	AssigneeEmail       *string
	AssigneeName        *string
	MailboxID           *int64
	MailboxAddress      *string
	LastInboundID       *string
	AssigneeID          *int64
	Source              string
	Details             string
	Priority            string
	DefaultMailboxID    *int64
	DefaultMailboxEmail *string
}

func loadTicketMail(ctx context.Context, db dbtx, id int64) (*ticketMail, error) {
	t := &ticketMail{}
	err := db.QueryRow(ctx, `select t.id, t.number, t.subject, t.status, c.name, coalesce(k.email::text, t.requester_email),
			coalesce(k.name, t.requester_name),
			coalesce((select array_agg(w.email::text order by w.email) from ticket_watchers w where w.ticket_id = t.id), '{}'),
			u.email::text, u.name, t.mailbox_id, mb.address::text,
			(select ei.message_id from email_inbound ei where ei.ticket_id = t.id and ei.message_id is not null order by ei.id desc limit 1),
			t.assigned_to, t.source, t.details, t.priority,
			(select d.id from mailboxes d where d.enabled order by d.id limit 1),
			(select d.address::text from mailboxes d where d.enabled order by d.id limit 1)
		from tickets t
		left join clients c on c.id = t.client_id
		left join contacts k on k.id = t.contact_id
		left join users u on u.id = t.assigned_to and not u.disabled
		left join mailboxes mb on mb.id = t.mailbox_id
		where t.id = $1`, id).Scan(&t.ID, &t.Number, &t.Subject, &t.Status, &t.ClientName, &t.RequesterEmail, &t.RequesterName,
		&t.Watchers, &t.AssigneeEmail, &t.AssigneeName, &t.MailboxID, &t.MailboxAddress, &t.LastInboundID, &t.AssigneeID,
		&t.Source, &t.Details, &t.Priority, &t.DefaultMailboxID, &t.DefaultMailboxEmail)
	return t, err
}

// replyTo is the address replies should go to: the ticket's mailbox, else the first mailbox.
func (t *ticketMail) replyTo() (*int64, string) {
	if t.MailboxID != nil && t.MailboxAddress != nil {
		return t.MailboxID, *t.MailboxAddress
	}
	if t.DefaultMailboxID != nil && t.DefaultMailboxEmail != nil {
		return t.DefaultMailboxID, *t.DefaultMailboxEmail
	}
	return nil, ""
}

func (t *ticketMail) tag() string { return fmt.Sprintf("[#%d]", t.Number) }

// threadRef is a stable reference every message about the ticket carries, so mail clients thread them.
func threadRef(a *app.App, ticketID int64) string {
	host := "it-kajigger.local"
	if u, err := url.Parse(a.PublicURL()); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	return fmt.Sprintf("kj-ticket-%d@%s", ticketID, host)
}

func (m *module) ticketLink(id int64) string {
	return fmt.Sprintf("%s/tickets/%d", strings.TrimRight(m.a.PublicURL(), "/"), id)
}

type outbound struct {
	TicketID int64
	ReplyID  *int64
	Kind     string
	To, Cc   []string
	Subject  string
	Body     string
}

// cleanAddrs drops invalid, duplicate, and excluded addresses (compared case-insensitively).
func cleanAddrs(list []string, exclude ...string) []string {
	skip := map[string]bool{}
	for _, e := range exclude {
		skip[strings.ToLower(strings.TrimSpace(e))] = true
	}
	out := []string{}
	for _, a := range list {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || !strings.Contains(a, "@") || strings.ContainsAny(a, " ,;<>\r\n") || skip[a] {
			continue
		}
		skip[a] = true
		out = append(out, a)
	}
	return out
}

// enqueue stores one message for the worker. Messages with no recipients are dropped.
func (m *module) enqueue(ctx context.Context, db dbtx, t *ticketMail, o outbound) error {
	o.To = cleanAddrs(o.To)
	o.Cc = cleanAddrs(o.Cc, o.To...)
	if len(o.To) == 0 {
		if len(o.Cc) == 0 {
			return nil
		}
		o.To, o.Cc = o.Cc[:1], o.Cc[1:]
	}
	mailboxID, replyTo := t.replyTo()
	domainSource := replyTo
	if domainSource == "" {
		domainSource = mail.FromAddress(ctx, m.a)
	}
	var inReplyTo *string
	if t.LastInboundID != nil {
		inReplyTo = t.LastInboundID
	}
	refs := []string{threadRef(m.a, t.ID)}
	if inReplyTo != nil {
		refs = append(refs, *inReplyTo)
	}
	_, err := db.Exec(ctx, `insert into email_outbox (ticket_id, reply_id, kind, to_addrs, cc_addrs, reply_to, subject, body, message_id,
			in_reply_to, refs, mailbox_id)
		values ($1, $2, $3, $4, $5, nullif($6, ''), $7, $8, $9, $10, $11, $12)`,
		t.ID, o.ReplyID, o.Kind, o.To, o.Cc, replyTo, o.Subject, o.Body, mail.NewMessageID("kj."+strings.ReplaceAll(o.Kind, "_", "-"), domainSource),
		inReplyTo, refs, mailboxID)
	return err
}

// vars returns the placeholders every ticket email has (see mail.Templates).
func (t *ticketMail) vars(s emailSettings, m *module) map[string]string {
	v := map[string]string{
		"ticket_number": fmt.Sprint(t.Number), "ticket_tag": t.tag(), "ticket_subject": t.Subject, "status": label(t.Status),
		"priority": label(t.Priority), "client_name": "no client", "signature": strings.TrimSpace(s.Signature),
		"ticket_link": m.ticketLink(t.ID), "details": truncateText(t.Details, 4000),
	}
	if t.ClientName != nil {
		v["client_name"] = *t.ClientName
	}
	if t.RequesterName != nil {
		v["requester_name"] = strings.TrimSpace(*t.RequesterName)
		if f := strings.Fields(*t.RequesterName); len(f) > 0 {
			v["requester_first_name"] = f[0]
		}
	}
	return v
}

// enqueueTemplate renders a ticket email from its template and queues it.
func (m *module) enqueueTemplate(ctx context.Context, t *ticketMail, key string, vars map[string]string, o outbound) error {
	subject, body, err := mail.RenderEmail(ctx, m.a, key, vars)
	if err != nil {
		return err
	}
	o.TicketID, o.Subject, o.Body = t.ID, subject, body
	return m.enqueue(ctx, m.a.DB, t, o)
}

// ---------------------------------------------------------------- notifications

// notifyCreated acknowledges a new ticket to its requester and tells the new-ticket list about tickets that came
// in from outside (email, portal, tray).
func (m *module) notifyCreated(ctx context.Context, ticketID int64) {
	m.notifyCreatedAck(ctx, ticketID, true)
}

// notifyCreatedAck is notifyCreated; with ack false the requester gets no acknowledgement (technicians are still told).
func (m *module) notifyCreatedAck(ctx context.Context, ticketID int64, ack bool) {
	m.notify(ctx, ticketID, "ticket created", func(s emailSettings, t *ticketMail) error {
		if ack && s.RequesterCreated && t.RequesterEmail != nil && t.Source != "alert" && !m.ackFlooded(ctx, *t.RequesterEmail) &&
			(t.Source != "agent" || m.trayAckAllowed(ctx, t.ID, *t.RequesterEmail)) {
			if err := m.enqueueTemplate(ctx, t, "ticket_created", t.vars(s, m), outbound{Kind: "requester_created", To: []string{*t.RequesterEmail}}); err != nil {
				return err
			}
		}
		if len(s.NewTicketTo) > 0 && (t.Source == "email" || t.Source == "portal" || t.Source == "agent") {
			from := "someone"
			if t.RequesterName != nil {
				from = *t.RequesterName
			}
			if t.RequesterEmail != nil {
				from += " <" + *t.RequesterEmail + ">"
			}
			v := t.vars(s, m)
			v["requester"] = from
			v["priority"] = t.Priority // this email always said "priority high"
			if t.ClientName == nil {
				v["client_name"] = "no client yet"
			}
			return m.enqueueTemplate(ctx, t, "ticket_new_tech", v, outbound{Kind: "tech_new_ticket", To: s.NewTicketTo})
		}
		return nil
	})
}

// maxAcksPerHour caps new-ticket acknowledgements to one address. The sender of an email is not verified, so
// without a cap a forged or looping sender could make the server mail an address over and over.
const maxAcksPerHour = 5

// ackFlooded reports whether the address already got the hourly maximum of acknowledgements.
func (m *module) ackFlooded(ctx context.Context, addr string) bool {
	var n int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from email_outbox where kind = 'requester_created' and $1 in (select lower(a) from unnest(to_addrs) a)
		and created_at > now() - interval '1 hour'`, strings.ToLower(addr)).Scan(&n); err != nil {
		return false
	}
	if n >= maxAcksPerHour {
		slog.Warn("ticket acknowledgement skipped: hourly limit for this address reached", "to", addr)
		return true
	}
	return false
}

// maxTrayAcksPerDeviceHour caps acknowledgements of help requests from one device's tray.
const maxTrayAcksPerDeviceHour = 10

// trayAckAllowed decides whether a help request from the tray is acknowledged by email. The address there is
// whatever the user typed, so the server mails it only when it is a contact of the ticket's client or shares a
// domain with one, and at most maxTrayAcksPerDeviceHour times an hour per device. Otherwise a device (or someone
// holding its key) could make the server send mail with a subject of its choosing to any address.
func (m *module) trayAckAllowed(ctx context.Context, ticketID int64, addr string) bool {
	domain := ""
	if at := strings.LastIndexByte(addr, '@'); at >= 0 {
		domain = strings.ToLower(addr[at+1:])
	}
	var known bool
	var sent int
	err := m.a.DB.QueryRow(ctx, `select
			t.contact_id is not null or exists(select 1 from contacts k where k.client_id = t.client_id and k.archived_at is null
				and k.email is not null and lower(split_part(k.email::text, '@', 2)) = $2),
			(select count(*) from email_outbox o join tickets t2 on t2.id = o.ticket_id
				where o.kind = 'requester_created' and t2.device_id = t.device_id and o.created_at > now() - interval '1 hour')
		from tickets t where t.id = $1`, ticketID, domain).Scan(&known, &sent)
	if err != nil {
		slog.Warn("ticket acknowledgement skipped", "ticket", ticketID, "err", err)
		return false
	}
	if !known {
		slog.Info("tray help request not acknowledged: the address is not a contact's and has no contact's domain", "ticket", ticketID)
		return false
	}
	if sent >= maxTrayAcksPerDeviceHour {
		slog.Warn("tray help request not acknowledged: hourly limit for this device reached", "ticket", ticketID)
		return false
	}
	return true
}

// notifyReply emails a technician's public reply to the requester and watchers. resolved says the same reply
// resolved the ticket.
func (m *module) notifyReply(ctx context.Context, ticketID, replyID int64, author, authorEmail, body string, resolved bool) {
	m.notify(ctx, ticketID, "reply", func(s emailSettings, t *ticketMail) error {
		if !s.RequesterReply {
			return nil
		}
		var to []string
		if t.RequesterEmail != nil {
			to = append(to, *t.RequesterEmail)
		}
		to = cleanAddrs(to, authorEmail)
		cc := cleanAddrs(t.Watchers, append(to, authorEmail)...)
		v := t.vars(s, m)
		v["reply"], v["author"] = strings.TrimSpace(body), author
		if resolved && s.RequesterResolved {
			v["resolved"] = "yes"
		}
		return m.enqueueTemplate(ctx, t, "ticket_reply", v, outbound{ReplyID: &replyID, Kind: "requester_reply", To: to, Cc: cc})
	})
}

// notifyResolved tells the requester a ticket was resolved (without a reply that already said so).
func (m *module) notifyResolved(ctx context.Context, ticketID int64) {
	m.notify(ctx, ticketID, "resolved", func(s emailSettings, t *ticketMail) error {
		if !s.RequesterResolved || t.RequesterEmail == nil {
			return nil
		}
		return m.enqueueTemplate(ctx, t, "ticket_resolved", t.vars(s, m), outbound{Kind: "requester_resolved", To: []string{*t.RequesterEmail}})
	})
}

// notifyAssigned tells a technician a ticket was assigned to them by someone else.
func (m *module) notifyAssigned(ctx context.Context, ticketID int64, by string) {
	m.notify(ctx, ticketID, "assigned", func(s emailSettings, t *ticketMail) error {
		if !s.TechAssigned || t.AssigneeEmail == nil {
			return nil
		}
		v := t.vars(s, m)
		v["assigned_by"] = by
		return m.enqueueTemplate(ctx, t, "ticket_assigned", v, outbound{Kind: "tech_assigned", To: []string{*t.AssigneeEmail}})
	})
}

// notifyClientReply tells the assignee (or, with nobody assigned, the new-ticket list) that the client replied.
func (m *module) notifyClientReply(ctx context.Context, ticketID, replyID int64, from, body string) {
	m.notify(ctx, ticketID, "client reply", func(s emailSettings, t *ticketMail) error {
		if !s.TechClientReply {
			return nil
		}
		to := s.NewTicketTo
		if t.AssigneeEmail != nil {
			to = []string{*t.AssigneeEmail}
		}
		v := t.vars(s, m)
		v["from"], v["reply"] = from, truncateText(body, 6000)
		return m.enqueueTemplate(ctx, t, "ticket_client_reply", v, outbound{ReplyID: &replyID, Kind: "tech_client_reply", To: to})
	})
}

// notify loads settings and the ticket and runs compose. Ticket email must never fail the change that caused it,
// so errors are logged only.
func (m *module) notify(ctx context.Context, ticketID int64, what string, compose func(emailSettings, *ticketMail) error) {
	ctx = context.WithoutCancel(ctx)
	s, err := loadEmailSettings(ctx, m.a)
	if err == nil {
		var t *ticketMail
		if t, err = loadTicketMail(ctx, m.a.DB, ticketID); err == nil {
			err = compose(s, t)
		}
	}
	if err != nil {
		slog.Warn("ticket email", "event", what, "ticket_id", ticketID, "err", err)
	}
}

func truncateText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n[…]"
}

// notifySLABreach tells the assignee (or the new-ticket list) and the policy's escalation list that a target was missed.
func (m *module) notifySLABreach(ctx context.Context, ticketID int64, what string, due time.Time, escalate []string) {
	m.notify(ctx, ticketID, "sla breach", func(s emailSettings, t *ticketMail) error {
		to := s.NewTicketTo
		if t.AssigneeEmail != nil {
			to = []string{*t.AssigneeEmail}
		}
		v := t.vars(s, m)
		v["target"], v["due"] = what, due.In(kdb.Location()).Format("Mon Jan 2, 15:04 MST") // the business time zone
		return m.enqueueTemplate(ctx, t, "ticket_sla_breach", v, outbound{Kind: "tech_sla_breach", To: to, Cc: escalate})
	})
}

// ---------------------------------------------------------------- sending

// graphFor returns the (cached, so its access token is reused) Graph client of a Microsoft 365 mailbox.
func (m *module) graphFor(ctx context.Context, mailboxID int64) (*mail.Graph, error) {
	return mail.MailboxGraph(ctx, m.a, mailboxID, false)
}

var outboxMu sync.Mutex

// sendOutbox sends queued ticket email: through the ticket's Microsoft 365 mailbox when it sends ticket email, else by
// the outgoing email method. Failures retry after 1, 5, 15, 60, then 240 minutes; after six attempts the message is
// marked failed. A provider that asks to slow down is not a failure: the message waits as long as asked (one minute
// to an hour) without using up an attempt, the rest of the batch for that sender waits with it, and only a message
// still held back a day after it was queued fails.
func (m *module) sendOutbox(ctx context.Context) error {
	outboxMu.Lock()
	defer outboxMu.Unlock()
	type row struct {
		ID                   int64
		To, Cc, Refs         []string
		ReplyTo, InReplyTo   *string
		Subject, Body, MsgID string
		MailboxID            *int64
		Attempts             int
		ViaGraph             bool
		MailboxAddress       *string
		Created              time.Time
	}
	rows, err := m.a.DB.Query(ctx, `update email_outbox o set attempts = o.attempts + 1, next_attempt_at = now() + interval '10 minutes'
		where o.id in (select id from email_outbox where status = 'queued' and next_attempt_at <= now() order by id limit 25 for update skip locked)
		returning o.id, o.to_addrs, o.cc_addrs, o.refs, o.reply_to, o.in_reply_to, o.subject, o.body, o.message_id, o.mailbox_id, o.attempts,
			coalesce((select mb.send_via_graph and mb.kind = 'graph' from mailboxes mb where mb.id = o.mailbox_id), false),
			(select mb.address::text from mailboxes mb where mb.id = o.mailbox_id), o.created_at`)
	if err != nil {
		return err
	}
	batch, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		err := r.Scan(&x.ID, &x.To, &x.Cc, &x.Refs, &x.ReplyTo, &x.InReplyTo, &x.Subject, &x.Body, &x.MsgID, &x.MailboxID, &x.Attempts,
			&x.ViaGraph, &x.MailboxAddress, &x.Created)
		return x, err
	})
	if err != nil {
		return err
	}
	if len(batch) == 0 {
		return nil
	}
	s, err := loadEmailSettings(ctx, m.a)
	if err != nil {
		return err
	}
	outgoing, outgoingErr := mail.Outgoing(ctx, m.a)
	held := map[string]*mail.ThrottledError{} // senders that asked to slow down in this run
	for _, x := range batch {
		msg := &mail.Message{To: x.To, Cc: x.Cc, Subject: x.Subject, Text: x.Body, MessageID: x.MsgID, References: x.Refs, Auto: true,
			FromName: s.FromName}
		if x.ReplyTo != nil {
			msg.ReplyTo = *x.ReplyTo
		}
		if x.InReplyTo != nil {
			msg.InReplyTo = *x.InReplyTo
		}
		senderKey := "outgoing"
		if x.ViaGraph && x.MailboxID != nil && x.MailboxAddress != nil {
			senderKey = fmt.Sprintf("mailbox:%d", *x.MailboxID)
		}
		var sendErr error
		if t := held[senderKey]; t != nil {
			sendErr = t
		} else {
			mail.Brand(ctx, m.a, msg)
			if senderKey != "outgoing" {
				msg.From = *x.MailboxAddress
				var g *mail.Graph
				if g, sendErr = m.graphFor(ctx, *x.MailboxID); sendErr == nil {
					var raw []byte
					if raw, sendErr = msg.Build(*x.MailboxAddress, s.FromName); sendErr == nil {
						sendErr = g.SendMIME(ctx, raw)
					}
				}
			} else if outgoingErr != nil {
				sendErr = outgoingErr
			} else {
				sendErr = outgoing.Send(ctx, msg)
			}
			if t, ok := mail.IsThrottled(sendErr); ok {
				held[senderKey] = t
			}
		}
		switch t, throttled := mail.IsThrottled(sendErr); {
		case sendErr == nil:
			_, err = m.a.DB.Exec(ctx, `update email_outbox set status = 'sent', sent_at = now(), last_error = null where id = $1`, x.ID)
		case throttled && time.Since(x.Created) < 24*time.Hour:
			wait := min(max(t.RetryAfter, time.Minute), time.Hour)
			_, err = m.a.DB.Exec(ctx, `update email_outbox set attempts = greatest(attempts - 1, 0), last_error = $2,
				next_attempt_at = now() + make_interval(secs => $3) where id = $1`, x.ID, truncateText(sendErr.Error(), 500), wait.Seconds())
			slog.Info("ticket email held back by the provider", "outbox_id", x.ID, "retry_in", wait)
		default:
			final := x.Attempts >= 6 || errors.Is(sendErr, mail.ErrNotConfigured) || throttled
			delay := []int{1, 5, 15, 60, 240, 240}[min(x.Attempts, 6)-1]
			_, err = m.a.DB.Exec(ctx, `update email_outbox set status = case when $2 then 'failed' else 'queued' end, last_error = $3,
				next_attempt_at = now() + make_interval(mins => $4) where id = $1`, x.ID, final, truncateText(sendErr.Error(), 500), delay)
			slog.Warn("ticket email not sent", "outbox_id", x.ID, "attempt", x.Attempts, "final", final, "err", sendErr)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
