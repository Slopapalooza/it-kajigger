package psa

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// This file is the contract other modules (rmm) call. Keep the signatures stable.
// Validation failures are returned as httpx errors, so a calling handler can return them unchanged.

// TicketInput describes a ticket created by the system rather than through the REST API.
type TicketInput struct {
	ClientID       int64 // 0 = no client
	ContactID      int64 // 0 = none; when 0 and RequesterEmail matches a contact of the client, that contact is used
	DeviceID       int64 // 0 = none
	AlertID        int64 // 0 = none
	Subject        string
	Details        string // Markdown
	Priority       string // low | medium | high | critical ("" = medium)
	Category       string
	Source         string // technician | portal | email | agent | alert | api
	RequesterName  string
	RequesterEmail string
	CreatedBy      int64 // technician user id, 0 = system
}

// CreateTicket inserts a ticket and returns its id and human-facing number.
// The ticket starts as "new". Without a ClientID it takes the client of the contact or device; an empty Source
// is recorded as "technician" when CreatedBy is set and "api" otherwise.
func CreateTicket(ctx context.Context, a *app.App, in TicketInput) (id, number int64, err error) {
	t := newTicket{
		ticketLinks: ticketLinks{client: idPtr(in.ClientID), contact: idPtr(in.ContactID), device: idPtr(in.DeviceID)},
		alertID:     idPtr(in.AlertID), createdBy: idPtr(in.CreatedBy),
		subject: strings.TrimSpace(in.Subject), details: in.Details, status: "new", priority: in.Priority, source: in.Source,
		category: textPtr(in.Category), requesterName: textPtr(in.RequesterName), requesterEmail: textPtr(in.RequesterEmail),
	}
	if t.subject == "" {
		return 0, 0, httpx.BadRequest("subject is required")
	}
	if t.priority == "" {
		t.priority = "medium"
	}
	if t.source == "" {
		t.source = "api"
		if t.createdBy != nil {
			t.source = "technician"
		}
	}
	if !slices.Contains(ticketPriorities, t.priority) {
		return 0, 0, httpx.BadRequest("priority must be one of: " + strings.Join(ticketPriorities, ", "))
	}
	if !slices.Contains(ticketSources, t.source) {
		return 0, 0, httpx.BadRequest("source must be one of: " + strings.Join(ticketSources, ", "))
	}
	if t.contact == nil && t.client != nil && t.requesterEmail != nil {
		var contactID int64
		err := a.DB.QueryRow(ctx, `select id from contacts where client_id = $1 and email = $2 and archived_at is null
			order by is_primary desc, id limit 1`, *t.client, *t.requesterEmail).Scan(&contactID)
		switch {
		case err == nil:
			t.contact = &contactID
		case !errors.Is(err, pgx.ErrNoRows):
			return 0, 0, err
		}
	}
	if t.ticketLinks, err = resolveLinks(ctx, a.DB, t.ticketLinks, t.client != nil, true, true); err != nil {
		return 0, 0, err
	}
	if id, number, err = insertTicket(ctx, a.DB, t); err != nil {
		return 0, 0, err
	}
	nm := newModule(a)
	nm.syncSLA(ctx, a.DB, id, true)
	nm.notifyCreated(ctx, id)
	return id, number, nil
}

// AddSystemReply appends a system note to a ticket (for example "Alert reset: CPU back to normal").
func AddSystemReply(ctx context.Context, a *app.App, ticketID int64, body string) error {
	body = strings.TrimSpace(body)
	if body == "" {
		return httpx.BadRequest("body is required")
	}
	tag, err := a.DB.Exec(ctx, `with note as (
			insert into ticket_replies(ticket_id, kind, author_name, body)
			select id, 'system', 'System', $2 from tickets where id = $1 returning ticket_id)
		update tickets set updated_at = now() where id in (select ticket_id from note)`, ticketID, body)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound("ticket")
	}
	return nil
}

// FileInput describes a file stored on behalf of another module.
type FileInput struct {
	ClientID   int64  // 0 = none
	EntityType string // e.g. "ticket"
	EntityID   int64
	Name       string
	Mime       string    // "" = detect from content
	Content    io.Reader // read fully; callers must bound the size
	UploadedBy int64     // technician user id, 0 = system
	Limit      int64     // > 0: longer content fails with a 413 (errTooLarge)
	Internal   bool      // a ticket attachment only technicians see (the client portal neither lists nor serves it)
}

// SaveFile stores content under the data directory and records it in the files table.
// Name is only a display name: the content is stored under its SHA-256 digest.
func SaveFile(ctx context.Context, a *app.App, in FileInput) (id int64, err error) {
	if in.Content == nil {
		return 0, httpx.BadRequest("file content is required")
	}
	blob, err := spoolBlob(a, in.Content, in.Limit)
	if err != nil {
		return 0, err
	}
	if blob.size == 0 {
		blob.discard()
		return 0, httpx.BadRequest("the file is empty")
	}
	meta := fileMeta{name: cleanFileName(in.Name), mime: baseType(in.Mime), clientID: idPtr(in.ClientID), uploadedBy: idPtr(in.UploadedBy),
		internal: in.Internal}
	if meta.mime == "" {
		meta.mime = detectMime(blob.head, meta.name)
	}
	if entityType := strings.TrimSpace(in.EntityType); entityType != "" && in.EntityID > 0 {
		meta.entityType, meta.entityID = &entityType, &in.EntityID
	}
	return storeFile(ctx, a, blob, meta)
}

func idPtr(v int64) *int64 {
	if v <= 0 {
		return nil
	}
	return &v
}

func textPtr(s string) *string {
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	return &s
}
