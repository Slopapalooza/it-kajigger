package psa

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Replies, merging, and watchers: the conversation side of a ticket.

var replyKinds = []string{"public", "internal"}

const maxMinutesWorked = 7 * 24 * 60

func (m *module) createReply(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	kind, status := "public", ""
	if in.has("kind") {
		kind = in.enum("kind", replyKinds)
	}
	if in.m["status"] != nil {
		status = in.enum("status", ticketStatuses)
	}
	body, minutes, workType := in.text("body"), deref(in.integer("minutes_worked")), in.id("work_type_id")
	if in.err != nil {
		return in.err
	}
	if body == nil {
		return httpx.BadRequest("body is required")
	}
	if minutes < 0 || minutes > maxMinutesWorked {
		return httpx.BadRequest(fmt.Sprintf("minutes_worked must be between 0 and %d", maxMinutesWorked))
	}

	var t *ticketState
	var replyID int64
	resolvedNow := false
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if t, err = lockOpenTicket(ctx, tx, id); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `insert into ticket_replies(ticket_id, kind, author_user_id, author_name, body, minutes_worked)
			values($1, $2, $3, $4, $5, $6) returning id`, id, kind, u.ID, u.Name, *body, minutes).Scan(&replyID); err != nil {
			return err
		}
		if err := syncReplyTime(ctx, tx, replyID, id, u, minutes, workType); err != nil {
			return err
		}
		set := &setter{}
		set.raw("updated_at = now()")
		if kind == "public" && t.FirstResponseAt == nil {
			set.raw("first_response_at = now()")
		}
		// A reply shows someone has picked the ticket up, so a new ticket becomes open unless told otherwise.
		to := status
		if to == "" && t.Status == "new" {
			to = "open"
		}
		changed := to != "" && to != t.Status
		if changed {
			setStatus(set, to)
			resolvedNow = to == "resolved"
		}
		if err := set.exec(ctx, tx, "tickets", id); err != nil {
			return err
		}
		if err := m.slaSync(ctx, tx, id, false); err != nil {
			return err
		}
		if changed {
			return addSystemReply(ctx, tx, id, u, statusNote(t.Status, to, u.Name))
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "ticket_reply", replyID, deref(t.ClientID), label(kind)+" reply on "+t.ref())
	if kind == "public" {
		m.notifyReply(ctx, id, replyID, u.Name, u.Email, *body, resolvedNow)
	} else if resolvedNow {
		m.notifyResolved(ctx, id)
	}
	return m.writeTicket(w, r, http.StatusCreated, id)
}

// lockReply locks the ticket and one of its replies, and checks that the caller may change the reply.
func lockReply(ctx context.Context, tx pgx.Tx, u *auth.User, ticketID, replyID int64, verb string) (*ticketState, error) {
	t, err := lockOpenTicket(ctx, tx, ticketID)
	if err != nil {
		return nil, err
	}
	var kind string
	var author *int64
	err = tx.QueryRow(ctx, `select kind, author_user_id from ticket_replies where id = $1 and ticket_id = $2 for update`,
		replyID, ticketID).Scan(&kind, &author)
	if err != nil {
		return nil, notFound(err, "reply")
	}
	if kind == "system" {
		return nil, httpx.BadRequest("system replies cannot be " + verb)
	}
	if !u.IsAdmin() && deref(author) != u.ID {
		return nil, httpx.Forbidden("only the author or an administrator can change this reply")
	}
	return t, nil
}

// replyNotBilled refuses to delete a reply whose time is on an invoice.
func replyNotBilled(ctx context.Context, tx pgx.Tx, replyID int64) error {
	var billed bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from time_entries where reply_id = $1 and invoice_id is not null)`, replyID).Scan(&billed); err != nil {
		return err
	}
	if billed {
		return httpx.Conflict("the time on this reply has been invoiced; void the invoice to change it")
	}
	return nil
}

func (m *module) updateReply(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	replyID, err := httpx.ID(r, "replyId")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	set := &setter{}
	if in.has("body") {
		body := in.text("body")
		if body == nil && in.err == nil {
			return httpx.BadRequest("body cannot be empty")
		}
		set.set("body", body)
	}
	if in.has("kind") {
		set.set("kind", in.enum("kind", replyKinds))
	}
	if in.has("minutes_worked") {
		minutes := deref(in.integer("minutes_worked"))
		if minutes < 0 || minutes > maxMinutesWorked {
			return httpx.BadRequest(fmt.Sprintf("minutes_worked must be between 0 and %d", maxMinutesWorked))
		}
		set.set("minutes_worked", minutes)
	}
	if in.err != nil {
		return in.err
	}
	if set.empty() {
		return httpx.BadRequest("no fields provided")
	}
	ctx, u := r.Context(), auth.From(r.Context())
	var t *ticketState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if t, err = lockReply(ctx, tx, u, id, replyID, "edited"); err != nil {
			return err
		}
		if in.has("minutes_worked") {
			if err := syncReplyTime(ctx, tx, replyID, id, u, deref(in.integer("minutes_worked")), in.id("work_type_id")); err != nil {
				return err
			}
		}
		if err := set.exec(ctx, tx, "ticket_replies", replyID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update tickets set updated_at = now() where id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "ticket_reply", replyID, deref(t.ClientID), "Edited a reply on "+t.ref())
	return m.writeTicket(w, r, http.StatusOK, id)
}

func (m *module) deleteReply(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	replyID, err := httpx.ID(r, "replyId")
	if err != nil {
		return err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	var t *ticketState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if t, err = lockReply(ctx, tx, u, id, replyID, "deleted"); err != nil {
			return err
		}
		if err := replyNotBilled(ctx, tx, replyID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from ticket_replies where id = $1`, replyID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update tickets set updated_at = now() where id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "ticket_reply", replyID, deref(t.ClientID), "Deleted a reply on "+t.ref())
	return m.writeTicket(w, r, http.StatusOK, id)
}

// ---------------------------------------------------------------- merge

// mergeTicket moves the conversation of one ticket into another ticket of the same client and closes the source.
func (m *module) mergeTicket(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	into := in.id("into_ticket_id")
	if in.err != nil {
		return in.err
	}
	if into == nil {
		return httpx.BadRequest("into_ticket_id is required")
	}
	if *into == id {
		return httpx.BadRequest("a ticket cannot be merged into itself")
	}
	ctx, u := r.Context(), auth.From(r.Context())
	var src, dst *ticketState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// Lock in id order so two opposite merges cannot deadlock.
		ids := []int64{id, *into}
		slices.Sort(ids)
		locked := map[int64]*ticketState{}
		for _, tid := range ids {
			t, err := lockTicket(ctx, tx, tid)
			var he *httpx.Error
			if tid == *into && errors.As(err, &he) && he.Status == http.StatusNotFound {
				return httpx.BadRequest("into_ticket_id does not exist")
			}
			if err != nil {
				return err
			}
			locked[tid] = t
		}
		src, dst = locked[id], locked[*into]
		switch {
		case src.Status == "closed":
			return errTicketClosed
		case dst.Status == "closed":
			return httpx.Conflict("the target ticket is closed; reopen it or choose another ticket")
		case !sameID(src.ClientID, dst.ClientID):
			return httpx.BadRequest("tickets can only be merged within the same client")
		}

		for _, move := range []string{
			`update ticket_replies set ticket_id = $2 where ticket_id = $1`,
			`update time_entries set ticket_id = $2 where ticket_id = $1`,
			`update timers set ticket_id = $2 where ticket_id = $1`, // a running timer logs to the ticket that stays open
			`update ticket_materials set ticket_id = $2 where ticket_id = $1`,
			`update files set entity_id = $2 where entity_type = 'ticket' and entity_id = $1`,
			`insert into ticket_watchers(ticket_id, email) select $2, email from ticket_watchers where ticket_id = $1 on conflict do nothing`,
		} {
			if _, err := tx.Exec(ctx, move, src.ID, dst.ID); err != nil {
				return err
			}
		}
		intoNote := fmt.Sprintf("Ticket #%d %q was merged into this ticket by %s.", src.Number, src.Subject, u.Name)
		if details := strings.TrimSpace(src.Details); details != "" {
			intoNote += "\n\nOriginal details:\n\n" + details
		}
		fromNote := fmt.Sprintf("Merged into ticket #%d %q by %s. Replies and attachments were moved there.", dst.Number, dst.Subject, u.Name)
		for _, note := range []struct {
			ticket int64
			body   string
		}{{dst.ID, intoNote}, {src.ID, fromNote}} {
			if _, err := tx.Exec(ctx, `insert into ticket_replies(ticket_id, kind, author_user_id, author_name, body)
				values($1, 'internal', $2, $3, $4)`, note.ticket, u.ID, u.Name, note.body); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `update tickets set updated_at = now(), first_response_at = least(first_response_at, $2)
			where id = $1`, dst.ID, src.FirstResponseAt); err != nil {
			return err
		}
		if err := m.slaSync(ctx, tx, dst.ID, false); err != nil {
			return err
		}
		closeSrc := &setter{}
		setStatus(closeSrc, "closed")
		closeSrc.raw("updated_at = now()")
		if err := closeSrc.exec(ctx, tx, "tickets", src.ID); err != nil {
			return err
		}
		return addSystemReply(ctx, tx, src.ID, u, statusNote(src.Status, "closed", u.Name))
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "ticket", src.ID, deref(src.ClientID), fmt.Sprintf("Merged #%d into #%d", src.Number, dst.Number))
	return m.writeTicket(w, r, http.StatusOK, dst.ID)
}

// ---------------------------------------------------------------- watchers

func (m *module) addWatcher(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	email := in.email("email")
	if in.err != nil {
		return in.err
	}
	if email == nil {
		return httpx.BadRequest("email is required")
	}
	ctx := r.Context()
	var t *ticketState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if t, err = lockOpenTicket(ctx, tx, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into ticket_watchers(ticket_id, email) values($1, $2) on conflict do nothing`, id, strings.ToLower(*email))
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "ticket", id, deref(t.ClientID), "Added watcher "+strings.ToLower(*email)+" to "+t.ref())
	return m.writeTicket(w, r, http.StatusCreated, id)
}

func (m *module) removeWatcher(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	email, err := url.PathUnescape(chi.URLParam(r, "email"))
	if err != nil || strings.TrimSpace(email) == "" {
		return httpx.BadRequest("invalid email")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	ctx := r.Context()
	var t *ticketState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if t, err = lockOpenTicket(ctx, tx, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `delete from ticket_watchers where ticket_id = $1 and email = $2`, id, email)
		if err == nil && tag.RowsAffected() == 0 {
			return httpx.NotFound("watcher")
		}
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "ticket", id, deref(t.ClientID), "Removed watcher "+email+" from "+t.ref())
	return m.writeTicket(w, r, http.StatusOK, id)
}
