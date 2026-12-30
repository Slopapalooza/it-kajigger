package psa

// Incoming ticket email. The worker polls each enabled mailbox (IMAP or Microsoft 365 through Graph) and turns
// every unread message into a reply on the ticket it answers, or into a new ticket:
//   - It belongs to a ticket when In-Reply-To/References name a message we sent or received for the ticket, or the
//     subject carries "[#1004]".
//   - A reply is accepted from the requester, a watcher, a contact of the ticket's client, or a technician. Anyone
//     else, and any reply to a closed ticket, starts a new ticket instead.
//   - Auto-replies, bounces, list mail, and our own messages are logged and skipped.
// Every message is logged in email_inbound, which also stops the same message being processed twice.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/mail"
)

// BackupMail, when set (by the RMM module), sees every new incoming message first. It returns true when the
// message was a backup notification, which is then logged with its note and never becomes a ticket.
var BackupMail func(ctx context.Context, in *mail.Inbound) (handled bool, note string, err error)

type mailboxRow struct {
	ID                             int64
	Name, Kind, Address            string
	IMAPHost, IMAPUser, IMAPFolder string
	IMAPPort                       int
	IMAPSecurity                   string
	IMAPPassEnc                    []byte
	DefaultClient                  *int64
	DefaultPriority                string
	DefaultCategory                *string
}

const mailboxCols = `id, name, kind, address::text, coalesce(imap_host, ''), coalesce(imap_username, ''), imap_folder, coalesce(imap_port, 0),
	imap_security, imap_password_enc, default_client_id, default_priority, default_category`

func scanMailbox(row pgx.Row) (mailboxRow, error) {
	var mb mailboxRow
	err := row.Scan(&mb.ID, &mb.Name, &mb.Kind, &mb.Address, &mb.IMAPHost, &mb.IMAPUser, &mb.IMAPFolder, &mb.IMAPPort,
		&mb.IMAPSecurity, &mb.IMAPPassEnc, &mb.DefaultClient, &mb.DefaultPriority, &mb.DefaultCategory)
	return mb, err
}

// imapTestInsecure lets tests use a local IMAP server with a self-signed certificate.
var imapTestInsecure bool

func (m *module) imapFor(mb mailboxRow) (mail.IMAP, error) {
	pass, err := m.a.Vault.Open(mb.IMAPPassEnc)
	if err != nil {
		return mail.IMAP{}, err
	}
	return mail.IMAP{Host: mb.IMAPHost, Port: mb.IMAPPort, Security: mb.IMAPSecurity, Username: mb.IMAPUser, Password: pass,
		Folder: mb.IMAPFolder, InsecureSkipVerify: imapTestInsecure}, nil
}

const pollBatch = 25

// pollMailboxes checks every enabled mailbox once.
func (m *module) pollMailboxes(ctx context.Context) error {
	rows, err := m.a.DB.Query(ctx, `select `+mailboxCols+` from mailboxes where enabled order by id`)
	if err != nil {
		return err
	}
	boxes, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (mailboxRow, error) { return scanMailbox(r) })
	if err != nil {
		return err
	}
	for _, mb := range boxes {
		if ctx.Err() != nil {
			return nil
		}
		func() {
			// Attachments go into the data folder: an update waits for a mailbox being read, and the others wait for it.
			done, on := m.a.Maint.Begin()
			if on != nil {
				return
			}
			defer done()
			if _, err := m.pollMailbox(ctx, mb); err != nil {
				slog.Warn("mailbox check failed", "mailbox", mb.Name, "err", err)
			}
		}()
	}
	return nil
}

// pollMailbox reads one mailbox and records the outcome on the mailbox row.
func (m *module) pollMailbox(ctx context.Context, mb mailboxRow) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	// One reader per mailbox: the worker and "Check now" must not handle the same message twice.
	conn, err := m.a.DB.Acquire(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Release()
	var locked bool
	if err := conn.QueryRow(ctx, `select pg_try_advisory_lock($1::int4, ($2::bigint % 2147483647)::int4)`, mailboxLockClass, mb.ID).Scan(&locked); err != nil {
		return 0, err
	}
	if !locked {
		return 0, errors.New("this mailbox is being read right now; try again in a minute")
	}
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), `select pg_advisory_unlock($1::int4, ($2::bigint % 2147483647)::int4)`, mailboxLockClass, mb.ID)
	}()
	n, err := m.readMailbox(ctx, mb)
	var msg *string
	if err != nil {
		s := truncateText(err.Error(), 500)
		msg = &s
	}
	_, _ = m.a.DB.Exec(context.WithoutCancel(ctx), `update mailboxes set last_checked_at = now(), last_error = $2 where id = $1`, mb.ID, msg)
	return n, err
}

func (m *module) readMailbox(ctx context.Context, mb mailboxRow) (int, error) {
	switch mb.Kind {
	case "imap":
		c, err := m.imapFor(mb)
		if err != nil {
			return 0, err
		}
		return c.FetchUnseen(ctx, pollBatch, func(raw []byte, tooLarge bool) error { return m.processInbound(ctx, mb, raw, tooLarge) })
	case "graph":
		g, err := m.graphFor(ctx, mb.ID)
		if err != nil {
			return 0, err
		}
		ids, err := g.UnreadIDs(ctx, pollBatch)
		if err != nil {
			return 0, err
		}
		// A message that fails stays unread for the next poll, but does not hold up the ones after it.
		n, firstErr := 0, error(nil)
		for _, id := range ids {
			if ctx.Err() != nil {
				break
			}
			raw, err := g.MIME(ctx, id)
			tooLarge := errors.Is(err, mail.ErrTooLarge)
			if err == nil || tooLarge {
				err = m.processInbound(ctx, mb, raw, tooLarge)
			}
			if err == nil {
				err = g.MarkRead(ctx, id)
			}
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			n++
		}
		return n, firstErr
	}
	return 0, fmt.Errorf("unknown mailbox kind %q", mb.Kind)
}

// mailboxLockClass is the first key of the advisory lock that serializes reading one mailbox.
const mailboxLockClass int32 = 0x6b6d6278 // "kmbx"

type inboundLog struct {
	outcome, note     string
	ticketID, replyID *int64
}

func (m *module) logInbound(ctx context.Context, mb mailboxRow, in *mail.Inbound, l inboundLog) error {
	_, err := logInboundTx(ctx, m.a.DB, mb, in, l)
	return err
}

// logInboundTx writes the log row in a transaction. A message that becomes a ticket or a reply is logged in the same
// transaction, so its Message-ID is marked filed exactly when the ticket or reply exists: a failure in between can
// neither file it twice nor lose it. filed is false when the Message-ID was already logged as filed.
func logInboundTx(ctx context.Context, db dbtx, mb mailboxRow, in *mail.Inbound, l inboundLog) (filed bool, err error) {
	var msgID, from, subject *string
	if in != nil {
		if in.MessageID != "" {
			msgID = &in.MessageID
		}
		from, subject = &in.From, &in.Subject
	}
	tag, err := db.Exec(ctx, `insert into email_inbound (mailbox_id, message_id, from_addr, subject, outcome, note, ticket_id, reply_id)
		values ($1, $2, $3, $4, $5, nullif($6, ''), $7, $8) on conflict do nothing`, mb.ID, msgID, from, subject, l.outcome, l.note, l.ticketID, l.replyID)
	return err == nil && tag.RowsAffected() == 1, err
}

// fileInbound logs a message as filed in the transaction that files it, and rolls that back when the same
// Message-ID was filed meanwhile.
func fileInbound(ctx context.Context, tx pgx.Tx, mb mailboxRow, in *mail.Inbound, l inboundLog) error {
	filed, err := logInboundTx(ctx, tx, mb, in, l)
	if err == nil && !filed {
		err = errors.New("the message was filed meanwhile")
	}
	return err
}

var subjectTag = regexp.MustCompile(`\[#(\d{1,12})\]`)
var threadRefRE = regexp.MustCompile(`^kj-ticket-(\d+)@`)

// maxInboundFailures is how often a message may fail before it is logged as an error and treated as handled, so
// one message the database keeps refusing cannot hold up the mailbox.
const maxInboundFailures = 3

// processInbound handles one received message. It returns an error only when the message should be tried again.
// The handling itself runs without the poll's deadline: stopping between the ticket's commit and the log row would
// make the next poll create the ticket again.
func (m *module) processInbound(ctx context.Context, mb mailboxRow, raw []byte, tooLarge bool) error {
	if tooLarge {
		// Only the start was read: log it (the headers are there) and leave it in the mailbox for a person.
		in, _ := mail.Parse(raw)
		slog.Warn("inbound email larger than 50 MB not filed", "mailbox", mb.Name, "message_id", messageIDOf(in))
		return m.logInbound(context.WithoutCancel(ctx), mb, in, inboundLog{outcome: "ignored",
			note: "larger than 50 MB, so it was not filed; open it in the mailbox"})
	}
	err := m.handleInbound(context.WithoutCancel(ctx), mb, raw)
	if err == nil {
		return nil
	}
	in, _ := mail.Parse(raw)
	lctx := context.WithoutCancel(ctx)
	if lerr := m.logInbound(lctx, mb, in, inboundLog{outcome: "error", note: truncateText(err.Error(), 500)}); lerr != nil {
		return err // the database itself is unavailable: try again later
	}
	failures := maxInboundFailures
	if in != nil && in.MessageID != "" {
		if qerr := m.a.DB.QueryRow(lctx, `select count(*) from email_inbound where mailbox_id = $1 and message_id = $2 and outcome = 'error'`,
			mb.ID, in.MessageID).Scan(&failures); qerr != nil {
			return err
		}
	}
	if failures < maxInboundFailures {
		return err
	}
	slog.Error("inbound email given up after repeated failures", "mailbox", mb.Name, "message_id", messageIDOf(in), "err", err)
	return nil
}

func messageIDOf(in *mail.Inbound) string {
	if in == nil {
		return ""
	}
	return in.MessageID
}

// handleInbound does the work of processInbound.
func (m *module) handleInbound(ctx context.Context, mb mailboxRow, raw []byte) error {
	in, err := mail.Parse(raw)
	if err != nil || in == nil {
		return m.logInbound(ctx, mb, nil, inboundLog{outcome: "ignored", note: "the message could not be read"})
	}
	if in.MessageID != "" {
		var seen bool
		if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from email_inbound where mailbox_id = $1 and message_id = $2 and outcome <> 'error')`,
			mb.ID, in.MessageID).Scan(&seen); err != nil {
			return err
		}
		if seen {
			// The same Message-ID was already filed (a resend, or a sender reusing IDs). Say so in the log; the row has no
			// Message-ID because the log keeps one row per ID.
			dup := *in
			dup.MessageID = ""
			slog.Info("inbound email with an already filed Message-ID skipped", "mailbox", mb.Name, "message_id", in.MessageID)
			return m.logInbound(ctx, mb, &dup, inboundLog{outcome: "ignored", note: "same Message-ID as a message already filed: " + truncateText(in.MessageID, 200)})
		}
	}
	if in.From == "" {
		return m.logInbound(ctx, mb, in, inboundLog{outcome: "ignored", note: "no sender address"})
	}
	// Backup notifications (to a backup monitor's address, or from a sender a monitor watches) never become tickets.
	if BackupMail != nil {
		handled, note, err := BackupMail(ctx, in)
		if err != nil {
			return err
		}
		if handled {
			return m.logInbound(ctx, mb, in, inboundLog{outcome: "backup", note: note})
		}
	}
	ours, err := m.ownAddresses(ctx)
	if err != nil {
		return err
	}
	if ours[in.From] {
		return m.logInbound(ctx, mb, in, inboundLog{outcome: "ignored", note: "sent by IT-Kajigger itself"})
	}
	if in.Auto {
		return m.logInbound(ctx, mb, in, inboundLog{outcome: "ignored", note: "automatic reply, bounce, or list mail"})
	}
	s, err := loadEmailSettings(ctx, m.a)
	if err != nil {
		return err
	}
	ticketID, err := m.findTicket(ctx, mb.ID, in)
	if err != nil {
		return err
	}
	// The receiving mailbox found the From address forged (its SPF, DKIM, or DMARC check failed): the message
	// identifies nobody, so it never joins a ticket, matches a client, or adds watchers (inboundTicket).
	if ticketID != 0 && !senderFailed(in) {
		handled, err := m.inboundReply(ctx, mb, in, ticketID, s, ours)
		if err != nil || handled {
			return err
		}
	}
	return m.inboundTicket(ctx, mb, in, s, ours, ticketID)
}

// ownAddresses is every address IT-Kajigger sends from or receives at.
func (m *module) ownAddresses(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	rows, err := m.a.DB.Query(ctx, `select lower(address::text) from mailboxes`)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		out[a] = true
	}
	for _, a := range mail.FromAddresses(ctx, m.a) {
		out[strings.ToLower(a)] = true
	}
	return out, nil
}

// findTicket returns the ticket a message answers, or 0.
func (m *module) findTicket(ctx context.Context, mailboxID int64, in *mail.Inbound) (int64, error) {
	refs := append(append([]string{}, in.InReplyTo...), in.References...)
	for _, r := range refs {
		if mm := threadRefRE.FindStringSubmatch(r); mm != nil {
			id, _ := strconv.ParseInt(mm[1], 10, 64)
			var ok bool
			if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from tickets where id = $1)`, id).Scan(&ok); err != nil {
				return 0, err
			}
			if ok {
				return id, nil
			}
		}
	}
	if len(refs) > 0 {
		var id int64
		// Message-IDs we generated come first, the newest (after a merge, the surviving ticket). An inbound Message-ID
		// is whatever its sender chose, so only this mailbox's mail counts, and the first message filed with that ID
		// wins (a later copy cannot take the thread over).
		err := m.a.DB.QueryRow(ctx, `select ticket_id from (
				select ticket_id, 0 as rank, created_at from email_outbox where message_id = any($1) and ticket_id is not null
				union all
				select ticket_id, 1, created_at from email_inbound where message_id = any($1) and ticket_id is not null and mailbox_id = $2
			) x order by rank, case when rank = 0 then created_at end desc, created_at limit 1`, refs, mailboxID).Scan(&id)
		if err == nil {
			return id, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return 0, err
		}
	}
	if mm := subjectTag.FindStringSubmatch(in.Subject); mm != nil {
		number, _ := strconv.ParseInt(mm[1], 10, 64)
		var id int64
		err := m.a.DB.QueryRow(ctx, `select id from tickets where number = $1`, number).Scan(&id)
		if err == nil {
			return id, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return 0, err
		}
	}
	return 0, nil
}

type sender struct {
	userID, contactID *int64
	name              string
	technician        bool
}

// inboundReply adds the message as a reply. handled is false when the message should become a new ticket instead
// (the ticket is closed, or the sender has nothing to do with it).
func (m *module) inboundReply(ctx context.Context, mb mailboxRow, in *mail.Inbound, ticketID int64, s emailSettings, ours map[string]bool) (bool, error) {
	var status string
	var clientID *int64
	var requester *string
	if err := m.a.DB.QueryRow(ctx, `select t.status, t.client_id, coalesce(k.email::text, t.requester_email) from tickets t
		left join contacts k on k.id = t.contact_id where t.id = $1`, ticketID).Scan(&status, &clientID, &requester); err != nil {
		return false, err
	}
	if status == "closed" {
		return false, nil
	}
	who, ok, err := m.identifySender(ctx, in, ticketID, clientID, requester)
	if err != nil || !ok {
		return false, err
	}
	body := mail.StripReply(in.Text)
	if body == "" {
		body = "(The email had no text.)"
	}
	var replyID int64
	reopened := false
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		t, err := lockTicket(ctx, tx, ticketID)
		if err != nil {
			return err
		}
		// Mail from a technician's address is kept as an internal note: the From header proves nothing, so it is
		// never sent on to the client and does not count as a first response. Technicians answer clients in the app.
		kind, text := "public", body
		if who.technician {
			kind = "internal"
			text = body + "\n\n_Received by email from " + in.From + ". Not sent to the client; post it as a reply if it is meant for them._"
		}
		if err := tx.QueryRow(ctx, `insert into ticket_replies (ticket_id, kind, author_user_id, author_contact_id, author_name, body, via)
			values ($1, $6, $2, $3, $4, $5, 'email') returning id`, ticketID, who.userID, who.contactID, who.name, text, kind).Scan(&replyID); err != nil {
			return err
		}
		set := &setter{}
		set.raw("updated_at = now()")
		if !who.technician && (t.Status == "resolved" || t.Status == "on_hold") {
			setStatus(set, "open")
			reopened = true
		}
		if err := set.exec(ctx, tx, "tickets", ticketID); err != nil {
			return err
		}
		if err := m.slaSync(ctx, tx, ticketID, false); err != nil {
			return err
		}
		if reopened {
			if err := addSystemReply(ctx, tx, ticketID, nil, fmt.Sprintf("Status changed from %s to Open by an email from %s", label(t.Status), who.name)); err != nil {
				return err
			}
		}
		return fileInbound(ctx, tx, mb, in, inboundLog{outcome: "reply", ticketID: &ticketID, replyID: &replyID})
	})
	if err != nil {
		return false, err
	}
	m.saveInboundFiles(ctx, in, ticketID, clientID, who.technician) // a technician's mail is an internal note, and so are its files
	if s.AddCCWatchers && !who.technician {
		m.addInboundWatchers(ctx, in, ticketID, ours, requester)
	}
	if !who.technician {
		m.notifyClientReply(ctx, ticketID, replyID, senderLabel(in), body)
	}
	return true, nil
}

func senderLabel(in *mail.Inbound) string {
	if n := strings.TrimSpace(in.FromName); n != "" {
		return n + " <" + in.From + ">"
	}
	return in.From
}

// identifySender says who wrote a reply and whether they may add to the ticket.
func (m *module) identifySender(ctx context.Context, in *mail.Inbound, ticketID int64, clientID *int64, requester *string) (sender, bool, error) {
	var who sender
	if in.FromLoose {
		return who, false, nil // an address dug out of a malformed From header identifies nobody
	}
	var uid int64
	var uname string
	err := m.a.DB.QueryRow(ctx, `select id, name from users where lower(email::text) = $1 and not disabled`, in.From).Scan(&uid, &uname)
	if err == nil {
		return sender{userID: &uid, name: uname, technician: true}, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return who, false, err
	}
	who.name = senderLabel(in)
	if clientID != nil {
		var cid int64
		var cname string
		err := m.a.DB.QueryRow(ctx, `select id, name from contacts where client_id = $1 and lower(email::text) = $2 and archived_at is null
			order by is_primary desc, id limit 1`, *clientID, in.From).Scan(&cid, &cname)
		if err == nil {
			return sender{contactID: &cid, name: cname}, true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return who, false, err
		}
	}
	if requester != nil && strings.EqualFold(*requester, in.From) {
		return who, true, nil
	}
	var watcher bool
	if err := m.a.DB.QueryRow(ctx, `select exists (select 1 from ticket_watchers where ticket_id = $1 and email = $2)`, ticketID, in.From).Scan(&watcher); err != nil {
		return who, false, err
	}
	return who, watcher, nil
}

// senderFailed reports a message whose receiving mailbox recorded that the From address failed its sender checks.
// No verdict (a mailbox that adds no Authentication-Results header) is not a failure.
func senderFailed(in *mail.Inbound) bool { return in.SenderAuth == "fail" }

// unverifiedNote heads a ticket made from a message whose sender failed the mailbox's checks.
const unverifiedNote = "**Sender could not be verified.** The receiving mailbox's sender checks (SPF, DKIM, or DMARC) failed for %s, " +
	"so the From address may be forged. This email was not matched to a contact, a client, or an existing ticket, nobody on it was added " +
	"as a watcher, and no acknowledgement was sent. Check with the sender another way before acting on it."

// inboundTicket creates a ticket from a message. related is a ticket the message tried to answer (closed, or the
// sender was not part of it), mentioned in the new ticket.
func (m *module) inboundTicket(ctx context.Context, mb mailboxRow, in *mail.Inbound, s emailSettings, ours map[string]bool, related int64) error {
	unverified := senderFailed(in)
	var clientID, contactID *int64
	if !unverified {
		var err error
		if clientID, contactID, err = m.matchClient(ctx, in, s); err != nil {
			return err
		}
	}
	if clientID == nil {
		clientID = mb.DefaultClient
	}
	if md := m.a.GetMode(ctx); clientID == nil && md.Single() && md.CompanyClientID != 0 {
		clientID = &md.CompanyClientID // single company mode: every ticket is the company's
	}
	subject := strings.TrimSpace(subjectTag.ReplaceAllString(in.Subject, ""))
	subject = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(subject, "Re:"), "RE:"))
	if subject == "" {
		subject = "(no subject)"
	}
	details := strings.TrimSpace(in.Text)
	if related != 0 {
		var number int64
		_ = m.a.DB.QueryRow(ctx, `select number from tickets where id = $1`, related).Scan(&number)
		if number != 0 && unverified {
			details = fmt.Sprintf("This email names ticket #%d.\n\n%s", number, mail.StripReply(in.Text))
		} else if number != 0 {
			details = fmt.Sprintf("This email answered ticket #%d, which is closed or which the sender is not part of.\n\n%s", number, mail.StripReply(in.Text))
		}
	}
	if unverified {
		details = fmt.Sprintf(unverifiedNote, in.From) + "\n\n" + details
	}
	name := strings.TrimSpace(in.FromName)
	t := newTicket{
		ticketLinks: ticketLinks{client: clientID, contact: contactID},
		subject:     truncateText(subject, 250), details: details, status: "new", priority: mb.DefaultPriority, source: "email",
		category: mb.DefaultCategory, requesterEmail: &in.From,
	}
	if name != "" {
		t.requesterName = &name
	}
	var id int64
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var err error
		if t.ticketLinks, err = resolveLinks(ctx, tx, t.ticketLinks, t.client != nil, true, true); err != nil {
			return err
		}
		if id, _, err = insertTicket(ctx, tx, t); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `update tickets set mailbox_id = $2 where id = $1`, id, mb.ID); err != nil {
			return err
		}
		if err := m.slaSync(ctx, tx, id, true); err != nil {
			return err
		}
		l := inboundLog{outcome: "new_ticket", ticketID: &id}
		if unverified {
			l.note = "the sender failed the mailbox's sender checks"
		}
		return fileInbound(ctx, tx, mb, in, l)
	})
	if err != nil {
		return err
	}
	m.saveInboundFiles(ctx, in, id, clientID, false)
	if s.AddCCWatchers && !unverified {
		m.addInboundWatchers(ctx, in, id, ours, &in.From)
	}
	// No acknowledgement to an address that may be forged: it would go to the real owner of the address.
	m.notifyCreatedAck(ctx, id, !unverified)
	return nil
}

// matchClient finds the sender's client: a contact with their address, else (with only one candidate) the client
// whose contacts share their email domain, optionally adding them as a contact there. An address that is a contact
// of more than one client picks none: a technician files the ticket (a copy of someone's address in another client
// must not draw their new tickets there).
func (m *module) matchClient(ctx context.Context, in *mail.Inbound, s emailSettings) (*int64, *int64, error) {
	var clientID, contactID int64
	rows, err := m.a.DB.Query(ctx, `select k.client_id, (array_agg(k.id order by k.is_primary desc, k.id))[1]
		from contacts k join clients c on c.id = k.client_id and c.archived_at is null
		where lower(k.email::text) = $1 and k.archived_at is null group by k.client_id limit 2`, in.From)
	if err != nil {
		return nil, nil, err
	}
	type match struct{ Client, Contact int64 }
	matches, err := pgx.CollectRows(rows, pgx.RowToStructByPos[match])
	if err != nil {
		return nil, nil, err
	}
	switch len(matches) {
	case 1:
		clientID, contactID = matches[0].Client, matches[0].Contact
		return &clientID, &contactID, nil
	case 2:
		return nil, nil, nil
	}
	_, domain, _ := strings.Cut(in.From, "@")
	if domain == "" || freeMailDomains[domain] {
		return nil, nil, nil
	}
	rows, err = m.a.DB.Query(ctx, `select distinct k.client_id from contacts k join clients c on c.id = k.client_id and c.archived_at is null
		where k.archived_at is null and lower(split_part(k.email::text, '@', 2)) = $1 limit 2`, domain)
	if err != nil {
		return nil, nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || len(ids) != 1 {
		return nil, nil, err
	}
	clientID = ids[0]
	if !s.CreateContacts {
		return &clientID, nil, nil
	}
	name := strings.TrimSpace(in.FromName)
	if name == "" {
		name = in.From
	}
	if err := m.a.DB.QueryRow(ctx, `insert into contacts (client_id, name, email, notes) values ($1, $2, $3, 'Added from an incoming email.') returning id`,
		clientID, name, in.From).Scan(&contactID); err != nil {
		return &clientID, nil, nil
	}
	return &clientID, &contactID, nil
}

// Domains shared by many people never identify a client.
var freeMailDomains = map[string]bool{
	"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true, "live.com": true, "msn.com": true,
	"yahoo.com": true, "icloud.com": true, "me.com": true, "aol.com": true, "proton.me": true, "protonmail.com": true,
	"gmx.com": true, "mail.com": true, "comcast.net": true, "att.net": true, "verizon.net": true,
	"yahoo.co.uk": true, "yahoo.ca": true, "yahoo.fr": true, "yahoo.de": true, "ymail.com": true, "rocketmail.com": true,
	"hotmail.co.uk": true, "hotmail.fr": true, "hotmail.de": true, "outlook.de": true, "outlook.fr": true, "live.co.uk": true,
	"live.ca": true, "sbcglobal.net": true, "cox.net": true, "charter.net": true, "earthlink.net": true, "bellsouth.net": true,
	"optonline.net": true, "frontier.com": true, "windstream.net": true, "web.de": true, "gmx.de": true, "gmx.net": true,
	"t-online.de": true, "orange.fr": true, "free.fr": true, "laposte.net": true, "btinternet.com": true, "sky.com": true,
	"virginmedia.com": true, "shaw.ca": true, "rogers.com": true, "sympatico.ca": true, "bigpond.com": true,
	"qq.com": true, "163.com": true, "126.com": true, "yandex.com": true, "yandex.ru": true, "mail.ru": true,
	"fastmail.com": true, "zoho.com": true, "tutanota.com": true, "hey.com": true, "pm.me": true, "mac.com": true,
}

// saveInboundFiles attaches the message's files to the ticket; internal keeps them out of the client portal.
func (m *module) saveInboundFiles(ctx context.Context, in *mail.Inbound, ticketID int64, clientID *int64, internal bool) {
	// Mail programs re-embed the images of the message they answer, which would add our own logo to the ticket
	// with every reply.
	var logoSHA string
	_ = m.a.DB.QueryRow(ctx, `select sha256 from brand_assets where name = 'logo'`).Scan(&logoSHA)
	for _, att := range in.Attachments {
		if logoSHA != "" {
			if sum := sha256.Sum256(att.Data); hex.EncodeToString(sum[:]) == logoSHA {
				continue
			}
		}
		_, err := SaveFile(ctx, m.a, FileInput{ClientID: deref(clientID), EntityType: "ticket", EntityID: ticketID, Name: att.Name,
			Mime: att.ContentType, Content: bytes.NewReader(att.Data), Internal: internal})
		if err != nil {
			slog.Warn("email attachment not saved", "ticket_id", ticketID, "file", att.Name, "err", err)
		}
	}
}

func (m *module) addInboundWatchers(ctx context.Context, in *mail.Inbound, ticketID int64, ours map[string]bool, requester *string) {
	skip := map[string]bool{in.From: true}
	if requester != nil {
		skip[strings.ToLower(*requester)] = true
	}
	for _, a := range append(append([]string{}, in.To...), in.Cc...) {
		a = strings.ToLower(a)
		if ours[a] || skip[a] || !strings.Contains(a, "@") {
			continue
		}
		skip[a] = true
		_, _ = m.a.DB.Exec(ctx, `insert into ticket_watchers (ticket_id, email) values ($1, $2) on conflict do nothing`, ticketID, a)
	}
}
