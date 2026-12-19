package psa

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/crud"
	cfields "kajigger/internal/fields"
	"kajigger/internal/httpx"
)

// Record types that are plain tables use crud.Resource; the hooks below add the few rules they need.

const clientNameExtra = `,
		(select c.name from clients c where c.id = t.client_id) as client_name`

// checkNewClient gives a clear 400 when a create request names a client that does not exist (the foreign key
// alone would surface as a vague conflict). Updates cannot change the client, so they are skipped.
func (m *module) checkNewClient(r *http.Request, id int64, in map[string]any) error {
	if id != 0 {
		return nil
	}
	if cid, ok := anyID(in["client_id"]); ok {
		return clientExists(r.Context(), m.a.DB, cid)
	}
	return nil
}

// ---------------------------------------------------------------- contacts

func (m *module) contactResource() *crud.Resource {
	return &crud.Resource{
		Table: "contacts", Label: "contact", Client: crud.ClientRequired, SoftDelete: true, Sort: "t.name",
		Search: []string{"t.name", "t.email", "t.phone", "t.mobile", "t.title", "t.department"},
		Fields: []crud.Field{
			{Name: "name", Required: true}, {Name: "title"}, {Name: "department"}, {Name: "email"}, {Name: "phone"},
			{Name: "extension"}, {Name: "mobile"}, {Name: "is_primary", Kind: crud.Bool}, {Name: "is_billing", Kind: crud.Bool},
			{Name: "is_technical", Kind: crud.Bool}, {Name: "is_important", Kind: crud.Bool},
			{Name: "netbox_site_id", Kind: crud.Int}, {Name: "notes"},
			{Name: "portal_access", Kind: crud.Bool}, {Name: "portal_role"},
		},
		Filters: map[string]string{"netbox_site_id": "t.netbox_site_id"},
		Extra:   clientNameExtra,
		BeforeSave: func(r *http.Request, id int64, in map[string]any) error {
			if err := m.checkNewClient(r, id, in); err != nil {
				return err
			}
			if s, ok := in["email"].(string); ok && strings.TrimSpace(s) != "" {
				s = strings.TrimSpace(s)
				if !validEmail(s) {
					return httpx.BadRequest("email must be a valid email address")
				}
				in["email"] = s
				if err := m.checkContactEmailElsewhere(r, id, in, s); err != nil {
					return err
				}
			}
			return m.checkContactPortal(r, id, in)
		},
		SaveTx: func(ctx context.Context, tx pgx.Tx, r *http.Request, id int64, created bool, in map[string]any) error {
			if err := m.auditContactPortal(ctx, tx, r, id, in); err != nil {
				return err
			}
			return m.saveContactFields(ctx, tx, r, id, created, in)
		},
		Decorate: func(ctx context.Context, rows []map[string]any) error {
			return cfields.Attach(ctx, m.a.DB, cfields.Contact, rows...)
		},
		AfterSave: func(r *http.Request, id int64, _ bool) {
			// At most one primary contact per client: the contact just saved wins. Archived contacts lose the
			// flag too, so restoring one later cannot create a second primary.
			_, err := m.a.DB.Exec(r.Context(), `update contacts o set is_primary = false, updated_at = now()
				from contacts n where n.id = $1 and n.is_primary and o.client_id = n.client_id and o.id <> n.id and o.is_primary`, id)
			if err != nil {
				slog.Warn("clear other primary contacts", "contact_id", id, "err", err)
			}
		},
	}
}

// checkContactEmailElsewhere refuses, for technicians limited to some clients, an address that belongs to an active
// contact of another client. New email from that address (matchClient) and portal sign-in pick a contact by address,
// so a copy in a client the technician may use would draw that person's tickets and portal there. A technician with
// every client may still add a person who really is a contact of two clients.
func (m *module) checkContactEmailElsewhere(r *http.Request, id int64, in map[string]any, email string) error {
	if !access.Limited(r) {
		return nil
	}
	clientID, err := m.recordClient(r, "contacts", id, in)
	if err != nil || clientID == 0 {
		return err // a create without a client fails in the generic handler
	}
	var taken bool
	if err := m.a.DB.QueryRow(r.Context(), `select exists (select 1 from contacts where lower(email::text) = lower($1) and client_id <> $2
		and archived_at is null and id <> $3)`, email, clientID, id).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return httpx.Conflict("this email address belongs to a contact of another client; ask a technician with access to every client")
	}
	return nil
}

// Portal access is its own grant. A portal contact signs in with a link sent to their email and, as a manager or a
// billing contact, sees every ticket of the client, its invoices and quotes, and its saved payment method. So giving
// portal access, choosing the portal role, and changing the email or billing flag of a contact who has portal access
// need "Manage clients", not only "Edit documentation". The contact form sends every field on every save, so only a
// change is refused.

const permPortalGrant = "clients.edit"

var errPortalGrant = httpx.Forbidden(`giving portal access, or changing a portal contact's role, email, or billing flag, needs the "Manage clients" permission`)

// contactPortal is a contact's portal grant. checkContactPortal keeps the state before a save in the body under
// portalBeforeKey (not a field, so never written) for auditContactPortal.
type contactPortal struct {
	access, billing bool
	role, email     string
}

const portalBeforeKey = "\x00portal_before"

func (m *module) checkContactPortal(r *http.Request, id int64, in map[string]any) error {
	before := contactPortal{role: "user"}
	if id != 0 {
		var email *string
		if err := m.a.DB.QueryRow(r.Context(), `select portal_access, is_billing, portal_role, email::text from contacts where id = $1`, id).
			Scan(&before.access, &before.billing, &before.role, &email); err != nil {
			return notFound(err, "contact")
		}
		if email != nil {
			before.email = *email
		}
	}
	in[portalBeforeKey] = before
	if u := auth.From(r.Context()); u == nil || u.Can(permPortalGrant) {
		return nil
	}
	after := before
	if v, ok := in["portal_access"].(bool); ok {
		after.access = v
	}
	if v, ok := in["portal_role"].(string); ok {
		after.role = v
	}
	if v, ok := in["is_billing"].(bool); ok {
		after.billing = v
	}
	if v, present := in["email"]; present {
		s, _ := v.(string)
		after.email = strings.TrimSpace(s)
	}
	switch {
	case after.access != before.access && after.access, // taking access away is allowed: it only closes the portal
		after.role != before.role && (after.access || after.role == "manager"),
		before.access && after.access && !strings.EqualFold(after.email, before.email),
		before.access && after.access && after.billing != before.billing:
		return errPortalGrant
	}
	return nil
}

// auditContactPortal records a portal grant with the role and the address the sign-in links go to.
func (m *module) auditContactPortal(ctx context.Context, tx pgx.Tx, r *http.Request, id int64, in map[string]any) error {
	before, _ := in[portalBeforeKey].(contactPortal)
	var after contactPortal
	var email *string
	var clientID int64
	if err := tx.QueryRow(ctx, `select portal_access, is_billing, portal_role, email::text, client_id from contacts where id = $1`, id).
		Scan(&after.access, &after.billing, &after.role, &email, &clientID); err != nil {
		return err
	}
	if email != nil {
		after.email = *email
	}
	if !after.access {
		if before.access {
			m.a.Audit(r, "portal_revoke", "contact", id, clientID, "Portal access removed")
		}
		return nil
	}
	if before.access && before.role == after.role && before.billing == after.billing && strings.EqualFold(before.email, after.email) {
		return nil
	}
	m.a.Audit(r, "portal_grant", "contact", id, clientID, portalGrantSummary(after))
	return nil
}

func portalGrantSummary(p contactPortal) string {
	role := "their own requests"
	if p.role == "manager" {
		role = "manager: all of the client's requests, invoices, and quotes"
	} else if p.billing {
		role = "their own requests, and invoices and quotes as a billing contact"
	}
	to := p.email
	if to == "" {
		to = "no email address"
	}
	return "Portal access (" + role + "), sign-in links to " + to
}

// ---------------------------------------------------------------- vendors

func (m *module) vendorResource() *crud.Resource {
	return &crud.Resource{
		Table: "vendors", Label: "vendor", Client: crud.ClientOptional, SoftDelete: true, Sort: "t.name",
		Search: []string{"t.name", "t.description", "t.contact_name", "t.email", "t.account_number", "t.code"},
		Fields: []crud.Field{
			{Name: "name", Required: true}, {Name: "description"}, {Name: "contact_name"}, {Name: "phone"}, {Name: "email"},
			{Name: "website"}, {Name: "account_number"}, {Name: "hours"}, {Name: "sla"}, {Name: "code"}, {Name: "notes"},
			{Name: "tax_id"}, // matches the vendor to its accounting vendor
		},
		Extra:      clientNameExtra,
		BeforeSave: m.checkNewClient,
	}
}

// ---------------------------------------------------------------- folders

func (m *module) folderResource() *crud.Resource {
	return &crud.Resource{
		Table: "folders", Label: "folder", Client: crud.ClientOptional, NoUpdatedAt: true, Sort: "t.name",
		Search: []string{"t.name"},
		Fields: []crud.Field{{Name: "name", Required: true}, {Name: "kind"}, {Name: "parent_id", Kind: crud.Int}},
		// parent_id=0 lists top-level folders.
		Filters: map[string]string{"kind": "t.kind", "parent_id": "coalesce(t.parent_id, 0)"},
		Extra: clientNameExtra + `,
		(select count(*) from folders s where s.parent_id = t.id) as folder_count,
		case t.kind when 'file' then (select count(*) from files x where x.folder_id = t.id)
			else (select count(*) from documents x where x.folder_id = t.id and x.archived_at is null) end as item_count`,
		BeforeSave: m.beforeSaveFolder,
	}
}

var folderKinds = []string{"document", "file"}

// beforeSaveFolder keeps the folder tree consistent: a parent must be the same kind and client, the kind is
// fixed at creation, and a folder cannot be moved under itself.
func (m *module) beforeSaveFolder(r *http.Request, id int64, in map[string]any) error {
	ctx := r.Context()
	if err := m.checkNewClient(r, id, in); err != nil {
		return err
	}
	kind := "document"
	var clientID *int64
	if id == 0 {
		if k, present := in["kind"]; present && k != nil {
			s, _ := k.(string)
			if s != "document" && s != "file" {
				return httpx.BadRequest("kind must be one of: " + strings.Join(folderKinds, ", "))
			}
			kind = s
		}
		if cid, ok := anyID(in["client_id"]); ok {
			clientID = &cid
		}
	} else {
		if err := m.a.DB.QueryRow(ctx, `select kind, client_id from folders where id = $1`, id).Scan(&kind, &clientID); err != nil {
			return notFound(err, "folder")
		}
		if k, present := in["kind"]; present && k != kind {
			return httpx.BadRequest("kind cannot be changed after the folder is created")
		}
	}
	parent, present := in["parent_id"]
	if !present || parent == nil || parent == "" || parent == float64(0) {
		if present {
			in["parent_id"] = nil
		}
		return nil
	}
	pid, ok := anyID(parent)
	if !ok {
		return httpx.BadRequest("parent_id must be a whole number")
	}
	var parentKind string
	var parentClient *int64
	err := m.a.DB.QueryRow(ctx, `select kind, client_id from folders where id = $1`, pid).Scan(&parentKind, &parentClient)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.BadRequest("parent_id does not exist")
	}
	if err != nil {
		return err
	}
	if parentKind != kind {
		return httpx.BadRequest("the parent folder must be the same kind (" + kind + ")")
	}
	if !sameID(parentClient, clientID) {
		return httpx.BadRequest("the parent folder belongs to a different client")
	}
	if id != 0 {
		var cycle bool
		err := m.a.DB.QueryRow(ctx, `with recursive up as (
				select id, parent_id from folders where id = $1
				union all select f.id, f.parent_id from folders f join up on f.id = up.parent_id)
			select exists(select 1 from up where id = $2)`, pid, id).Scan(&cycle)
		if err != nil {
			return err
		}
		if cycle {
			return httpx.BadRequest("a folder cannot be moved into itself or one of its subfolders")
		}
	}
	return nil
}

// ---------------------------------------------------------------- domains

func (m *module) domainResource() *crud.Resource {
	return &crud.Resource{
		Table: "domains", Label: "domain", Client: crud.ClientRequired, SoftDelete: true, Sort: "t.name",
		Search: []string{"t.name", "t.description", "t.notes"},
		Fields: []crud.Field{
			{Name: "name", Required: true}, {Name: "description"}, {Name: "registrar_id", Kind: crud.Int},
			{Name: "dns_host_id", Kind: crud.Int}, {Name: "web_host_id", Kind: crud.Int}, {Name: "mail_host_id", Kind: crud.Int},
			{Name: "expires_at", Kind: crud.Date}, {Name: "notes"},
		},
		Extra: clientNameExtra + `,
		(select v.name from vendors v where v.id = t.registrar_id) as registrar_name,
		(select v.name from vendors v where v.id = t.dns_host_id) as dns_host_name,
		(select v.name from vendors v where v.id = t.web_host_id) as web_host_name,
		(select v.name from vendors v where v.id = t.mail_host_id) as mail_host_name`,
		BeforeSave: func(r *http.Request, id int64, in map[string]any) error {
			if err := m.checkNewClient(r, id, in); err != nil {
				return err
			}
			if s, ok := in["name"].(string); ok && strings.TrimSpace(s) != "" {
				name, ok := normalizeDomain(s)
				if !ok {
					return httpx.BadRequest("name must be a domain name such as example.com")
				}
				in["name"] = name
			}
			return m.checkVendorRefs(r, "domains", id, in, "registrar_id", "dns_host_id", "web_host_id", "mail_host_id")
		},
	}
}

var domainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// normalizeDomain lowercases a domain and strips a pasted scheme, path, port, or trailing dot.
func normalizeDomain(s string) (string, bool) {
	s = stripURLParts(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimSuffix(s, ".")
	return s, len(s) <= 253 && domainRE.MatchString(s)
}

func stripURLParts(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return s
}

// checkVendorRefs verifies that each vendor reference in the body is an MSP-wide vendor or one of the same client.
func (m *module) checkVendorRefs(r *http.Request, table string, id int64, in map[string]any, keys ...string) error {
	var clientID int64
	for _, k := range keys {
		vid, ok := anyID(in[k])
		if !ok {
			continue // absent, null, or malformed (the generic handler reports malformed values)
		}
		if clientID == 0 {
			var err error
			if clientID, err = m.recordClient(r, table, id, in); err != nil || clientID == 0 {
				return err
			}
		}
		if err := checkOwned(r.Context(), m.a.DB, "vendors", k, &vid, clientID, true); err != nil {
			return err
		}
	}
	return nil
}

// recordClient returns the client of the row being saved: from the body on create, from the table on update.
// 0 means it could not be determined, in which case the generic handler reports the problem.
func (m *module) recordClient(r *http.Request, table string, id int64, in map[string]any) (int64, error) {
	if id == 0 {
		cid, _ := anyID(in["client_id"])
		return cid, nil
	}
	cid, _, err := clientOf(r.Context(), m.a.DB, table, id)
	return deref(cid), err
}

// ---------------------------------------------------------------- certificates

func (m *module) certificateResource() *crud.Resource {
	return &crud.Resource{
		Table: "certificates", Label: "certificate", Client: crud.ClientRequired, SoftDelete: true, Sort: "t.name",
		Search: []string{"t.name", "t.domain", "t.description", "t.subject", "t.issued_by"},
		Fields: []crud.Field{
			{Name: "name", Required: true}, {Name: "domain"}, {Name: "port", Kind: crud.Int}, {Name: "description"},
			{Name: "issued_by"}, {Name: "subject"}, {Name: "expires_at", Kind: crud.Time}, {Name: "public_key"},
			{Name: "domain_id", Kind: crud.Int}, {Name: "notes"},
		},
		Filters: map[string]string{"domain_id": "t.domain_id"},
		Extra: clientNameExtra + `,
		(select d.name from domains d where d.id = t.domain_id) as domain_name`,
		BeforeSave: func(r *http.Request, id int64, in map[string]any) error {
			if err := m.checkNewClient(r, id, in); err != nil {
				return err
			}
			if s, ok := in["domain"].(string); ok && strings.TrimSpace(s) != "" {
				host, ok := normalizeHost(s)
				if !ok {
					return httpx.BadRequest("domain must be a host name or IP address")
				}
				in["domain"] = host
			}
			if p, present := in["port"]; present {
				if n, ok := anyID(p); !ok || n > 65535 {
					return httpx.BadRequest("port must be a whole number between 1 and 65535")
				}
			}
			if did, ok := anyID(in["domain_id"]); ok {
				clientID, err := m.recordClient(r, "certificates", id, in)
				if err != nil || clientID == 0 {
					return err
				}
				return checkOwned(r.Context(), m.a.DB, "domains", "domain_id", &did, clientID, false)
			}
			return nil
		},
	}
}

var hostRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9])?$`)

// normalizeHost accepts a host name or IP address, stripping a pasted scheme or path.
func normalizeHost(s string) (string, bool) {
	s = stripURLParts(s)
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String(), true
	}
	s = strings.TrimSuffix(s, ".")
	return s, hostRE.MatchString(s) && !strings.Contains(s, "..")
}
