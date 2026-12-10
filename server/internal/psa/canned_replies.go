package psa

// Canned replies: reusable text for ticket replies and internal notes.
//
// A reply is shared (user_id null, offered to every technician, changed by those with canned_replies.manage) or
// personal (offered to and changed by its owner only). An optional client limits it to that client's tickets.
// Placeholders such as {{contact.first_name}} are filled from the ticket when a technician inserts the reply.

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// PermManageCanned lets a technician create and change shared canned replies.
const PermManageCanned = "canned_replies.manage"

const cannedLabel = "canned reply"

func (m *module) cannedRoutes(r chi.Router) {
	h := httpx.H
	r.Get("/", h(m.listCanned))
	r.Post("/", h(m.saveCanned))
	r.Get("/placeholders", h(m.cannedPlaceholders))
	r.Get("/categories", h(m.cannedCategories))
	r.Get("/{id}", h(m.getCanned))
	r.Patch("/{id}", h(m.saveCanned))
	r.Delete("/{id}", h(m.deleteCanned))
	r.Post("/{id}/restore", h(m.restoreCanned))
	r.Post("/{id}/render", h(m.renderCanned))
}

// ---------------------------------------------------------------- placeholders

// Placeholder is one value a canned reply can include as {{key}}.
type Placeholder struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// cannedPlaceholders is the catalog, in the order the UI lists it.
var placeholderCatalog = []Placeholder{
	{"contact.name", "Contact's full name (the requester when no contact is linked)"},
	{"contact.first_name", "Contact's first name"},
	{"contact.last_name", "Contact's last name"},
	{"contact.email", "Contact's email address"},
	{"client.name", "Client name"},
	{"ticket.number", "Ticket number"},
	{"ticket.subject", "Ticket subject"},
	{"ticket.status", "Ticket status"},
	{"ticket.priority", "Ticket priority"},
	{"ticket.category", "Ticket category"},
	{"ticket.assignee", "Assigned technician's name"},
	{"technician.name", "Your name"},
	{"technician.first_name", "Your first name"},
	{"technician.email", "Your email address"},
	{"company.name", "Your company's name (Settings)"},
	{"company.phone", "Your company's support phone"},
	{"company.email", "Your company's support email"},
}

var knownPlaceholder = func() map[string]bool {
	m := make(map[string]bool, len(placeholderCatalog))
	for _, p := range placeholderCatalog {
		m[p.Key] = true
	}
	return m
}()

// placeholderRE matches {{key}} with optional spaces inside the braces. Keys are lowercase words joined by dots.
var placeholderRE = regexp.MustCompile(`\{\{\s*([a-zA-Z_]+(?:\.[a-zA-Z_]+)*)\s*\}\}`)

// unknownPlaceholders returns the distinct placeholder keys in body that are not in the catalog.
func unknownPlaceholders(body string) []string {
	var out []string
	for _, m := range placeholderRE.FindAllStringSubmatch(body, -1) {
		k := strings.ToLower(m[1])
		if !knownPlaceholder[k] && !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// fillPlaceholders replaces every known placeholder with its value. Unknown placeholders stay as written; known
// ones without a value become empty and are listed in missing (each once, in order of appearance).
// A value that starts with "#" (the ticket number) drops it when the text already has one: "ticket
// #{{ticket.number}}" reads "ticket #42", not "ticket ##42".
// maxCannedBody bounds a canned reply's text (characters); a reply is a message, not a document.
const maxCannedBody = 20000

func fillPlaceholders(body string, values map[string]string) (out string, missing []string) {
	var b []byte
	last := 0
	for _, loc := range placeholderRE.FindAllStringSubmatchIndex(body, -1) {
		b = append(b, body[last:loc[0]]...)
		last = loc[1]
		k := strings.ToLower(body[loc[2]:loc[3]])
		if !knownPlaceholder[k] {
			b = append(b, body[loc[0]:loc[1]]...)
			continue
		}
		v := strings.TrimSpace(values[k])
		if v == "" && !slices.Contains(missing, k) {
			missing = append(missing, k)
		}
		// "Hi {{contact.first_name}}," with no contact reads "Hi," rather than "Hi ,".
		if v == "" && len(b) > 0 && b[len(b)-1] == ' ' && last < len(body) && strings.ContainsRune(",.;:!?)", rune(body[last])) {
			b = b[:len(b)-1]
		}
		if strings.HasPrefix(v, "#") && strings.HasSuffix(body[:loc[0]], "#") {
			v = v[1:]
		}
		b = append(b, v...)
	}
	b = append(b, body[last:]...)
	return string(b), missing
}

// splitName returns the first word of a name and the rest.
func splitName(name string) (first, rest string) {
	f := strings.Fields(name)
	if len(f) == 0 {
		return "", ""
	}
	return f[0], strings.Join(f[1:], " ")
}

// placeholderValues gathers the values for a ticket and the technician inserting the reply.
func (m *module) placeholderValues(ctx context.Context, ticketID int64, u *auth.User) (map[string]string, *int64, error) {
	var number int64
	var subject, status, priority string
	var category, clientName, contactName, contactEmail, requesterName, requesterEmail, assignee *string
	var clientID *int64
	err := m.a.DB.QueryRow(ctx, `select t.number, t.subject, t.status, t.priority, t.category, t.client_id, c.name,
			ct.name, ct.email, t.requester_name, t.requester_email, a.name
		from tickets t
		left join clients c on c.id = t.client_id
		left join contacts ct on ct.id = t.contact_id
		left join users a on a.id = t.assigned_to
		where t.id = $1`, ticketID).Scan(&number, &subject, &status, &priority, &category, &clientID, &clientName,
		&contactName, &contactEmail, &requesterName, &requesterEmail, &assignee)
	if err != nil {
		return nil, nil, notFound(err, "ticket")
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	name, email := str(contactName), str(contactEmail)
	if name == "" {
		name = str(requesterName)
	}
	if email == "" {
		email = str(requesterEmail)
	}
	first, last := splitName(name)
	techFirst, _ := splitName(u.Name)
	v := map[string]string{
		"contact.name": name, "contact.first_name": first, "contact.last_name": last, "contact.email": email,
		"client.name":   str(clientName),
		"ticket.number": "#" + strconv.FormatInt(number, 10), "ticket.subject": subject, "ticket.status": label(status),
		"ticket.priority": label(priority), "ticket.category": str(category), "ticket.assignee": str(assignee),
		"technician.name": u.Name, "technician.first_name": techFirst, "technician.email": u.Email,
	}
	var company map[string]any
	if _, err := m.a.GetSetting(ctx, "company", &company); err != nil {
		return nil, nil, err
	}
	for _, k := range []string{"name", "phone", "email"} {
		s, _ := company[k].(string)
		v["company."+k] = s
	}
	return v, clientID, nil
}

// ---------------------------------------------------------------- handlers

const cannedCols = `select t.id, t.name, t.body, t.category, t.client_id, t.user_id, t.created_by, t.use_count, t.last_used_at,
	t.archived_at, t.created_at, t.updated_at, (t.user_id is null) as shared,
	(select c.name from clients c where c.id = t.client_id) as client_name,
	(select u.name from users u where u.id = coalesce(t.user_id, t.created_by)) as owner_name`

const cannedFrom = " from canned_replies t"

// visible limits rows to shared replies and the technician's own, on clients the technician may see.
func (f *filter) cannedVisible(r *http.Request) {
	f.add("(t.user_id is null or t.user_id = ?)", auth.From(r.Context()).ID)
	f.access(r, "t.client_id", true)
}

// cannedEditable reports whether the technician may change a reply: their own personal reply, or a shared one with
// canned_replies.manage (a shared reply for every client also needs access to every client).
func cannedEditable(u *auth.User, ownerID, clientID *int64) bool {
	if ownerID != nil {
		return *ownerID == u.ID
	}
	return u.Can(PermManageCanned) && (clientID != nil || u.AllClients)
}

func markEditable(u *auth.User, rows ...map[string]any) {
	for _, row := range rows {
		owner, _ := row["user_id"].(int64)
		client, _ := row["client_id"].(int64)
		var op, cp *int64
		if row["user_id"] != nil {
			op = &owner
		}
		if row["client_id"] != nil {
			cp = &client
		}
		row["can_edit"] = cannedEditable(u, op, cp)
	}
}

var cannedSorts = map[string]string{
	"name": "lower(t.name)", "category": "lower(t.category)", "use_count": "t.use_count",
	"last_used_at": "t.last_used_at", "updated_at": "t.updated_at", "created_at": "t.created_at",
}

func (m *module) listCanned(w http.ResponseWriter, r *http.Request) error {
	f := &filter{}
	f.archived(r)
	if err := f.clientScope(r); err != nil {
		return err
	}
	switch r.URL.Query().Get("scope") {
	case "", "all":
	case "shared":
		f.raw("t.user_id is null")
	case "personal":
		f.raw("t.user_id is not null")
	default:
		return httpx.BadRequest("scope must be one of: all, shared, personal")
	}
	if c := strings.TrimSpace(r.URL.Query().Get("category")); c != "" {
		f.add("lower(t.category) = lower(?)", c)
	}
	f.search(r, "t.name", "t.category", "t.body")
	f.cannedVisible(r)
	list, err := m.page(r, cannedCols, cannedFrom, f, orderBy(r, cannedSorts, "lower(coalesce(t.category, '')), lower(t.name), t.id"))
	if err != nil {
		return err
	}
	if rows, ok := list.Items.([]map[string]any); ok {
		markEditable(auth.From(r.Context()), rows...)
	}
	httpx.OK(w, list)
	return nil
}

func (m *module) cannedPlaceholders(w http.ResponseWriter, r *http.Request) error {
	httpx.OK(w, httpx.List{Items: placeholderCatalog, Total: int64(len(placeholderCatalog))})
	return nil
}

// cannedCategories lists the categories in use, for suggestions in the editor and a filter in the picker.
func (m *module) cannedCategories(w http.ResponseWriter, r *http.Request) error {
	f := &filter{}
	f.raw("t.archived_at is null and t.category is not null")
	f.cannedVisible(r)
	rows, err := m.a.DB.Query(r.Context(), `select distinct on (lower(t.category)) t.category from canned_replies t where `+f.sql()+
		` order by lower(t.category), t.category`, f.args...)
	if err != nil {
		return err
	}
	cats, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: cats, Total: int64(len(cats))})
	return nil
}

// fetchCanned returns one reply the technician can see.
func (m *module) fetchCanned(r *http.Request, id int64) (map[string]any, error) {
	f := &filter{}
	f.add("t.id = ?", id)
	f.cannedVisible(r)
	row, err := m.a.QueryMap(r.Context(), cannedCols+cannedFrom+" where "+f.sql(), f.args...)
	if err != nil {
		return nil, notFound(err, cannedLabel)
	}
	markEditable(auth.From(r.Context()), row)
	return row, nil
}

func (m *module) getCanned(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.fetchCanned(r, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// cannedState is what the permission checks need to know about a stored reply.
type cannedState struct {
	ownerID, clientID *int64
	name              string
}

func (m *module) cannedForWrite(r *http.Request, id int64) (*cannedState, error) {
	row, err := m.fetchCanned(r, id)
	if err != nil {
		return nil, err
	}
	s := &cannedState{name: row["name"].(string)}
	if v, ok := row["user_id"].(int64); ok {
		s.ownerID = &v
	}
	if v, ok := row["client_id"].(int64); ok {
		s.clientID = &v
	}
	if !cannedEditable(auth.From(r.Context()), s.ownerID, s.clientID) {
		if s.ownerID == nil {
			return nil, httpx.Forbidden("changing shared canned replies needs the Manage shared canned replies permission")
		}
		return nil, httpx.Forbidden("this canned reply belongs to another technician")
	}
	return s, nil
}

func (m *module) saveCanned(w http.ResponseWriter, r *http.Request) error {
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
	ctx, u := r.Context(), auth.From(r.Context())
	cur := &cannedState{}
	if id != 0 {
		if cur, err = m.cannedForWrite(r, id); err != nil {
			return err
		}
	}
	set := &setter{}

	// Owner: shared (null) or the technician saving it. Only the creator of a personal reply can edit it, so
	// switching a reply between shared and personal always moves it to or from the current technician.
	owner := cur.ownerID
	if in.has("shared") || id == 0 {
		if in.flag("shared") {
			owner = nil
		} else {
			owner = &u.ID
		}
	}
	client := cur.clientID
	if in.has("client_id") || id == 0 {
		client = in.id("client_id")
	}
	if in.err != nil {
		return in.err
	}
	if client != nil && !sameID(client, cur.clientID) {
		if err := clientExists(ctx, m.a.DB, *client); err != nil {
			return err
		}
		if err := access.Allowed(r, client, false); err != nil {
			return err
		}
	}
	if owner == nil && !cannedEditable(u, nil, client) {
		if !u.Can(PermManageCanned) {
			return httpx.Forbidden("shared canned replies need the Manage shared canned replies permission; save it as a personal reply instead")
		}
		return httpx.Forbidden("a shared canned reply for every client needs access to every client; choose a client")
	}
	if id == 0 || !sameID(owner, cur.ownerID) {
		set.set("user_id", owner)
	}
	if id == 0 || !sameID(client, cur.clientID) {
		set.set("client_id", client)
	}

	if in.has("name") || id == 0 {
		name := in.text("name")
		if name == nil && in.err == nil {
			return httpx.BadRequest("name is required")
		}
		if name != nil && len([]rune(*name)) > 200 {
			return httpx.BadRequest("name must be at most 200 characters")
		}
		set.set("name", name)
		if name != nil {
			cur.name = *name
		}
	}
	if in.has("body") || id == 0 {
		body := in.str("body")
		if strings.TrimSpace(body) == "" && in.err == nil {
			return httpx.BadRequest("body is required")
		}
		if len([]rune(body)) > maxCannedBody {
			return httpx.BadRequest("the text is limited to 20,000 characters")
		}
		if bad := unknownPlaceholders(body); len(bad) > 0 {
			return httpx.BadRequest("unknown placeholder: {{" + strings.Join(bad, "}}, {{") + "}}")
		}
		set.set("body", strings.TrimRight(body, " \t\r\n"))
	}
	if in.has("category") {
		category := in.text("category")
		if category != nil && len([]rune(*category)) > 100 {
			return httpx.BadRequest("category must be at most 100 characters")
		}
		set.set("category", category)
	}
	if in.err != nil {
		return in.err
	}

	action := "update"
	if id == 0 {
		set.set("created_by", u.ID)
		if id, err = set.insert(ctx, m.a.DB, "canned_replies"); err != nil {
			return err
		}
		action = "create"
	} else {
		set.raw("updated_at = now()")
		if err := set.exec(ctx, m.a.DB, "canned_replies", id); err != nil {
			return err
		}
	}
	m.a.Audit(r, action, cannedLabel, id, deref(client), cannedSummary(cur.name, owner))
	row, err := m.fetchCanned(r, id)
	if err != nil {
		return err
	}
	status := http.StatusOK
	if action == "create" {
		status = http.StatusCreated
	}
	httpx.JSON(w, status, row)
	return nil
}

func cannedSummary(name string, owner *int64) string {
	if owner == nil {
		return name + " (shared)"
	}
	return name + " (personal)"
}

func (m *module) deleteCanned(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	cur, err := m.cannedForWrite(r, id)
	if err != nil {
		return err
	}
	action, sql := "archive", `update canned_replies set archived_at = coalesce(archived_at, now()) where id = $1`
	if r.URL.Query().Get("permanent") == "1" {
		action, sql = "delete", `delete from canned_replies where id = $1`
	}
	if _, err := m.a.DB.Exec(r.Context(), sql, id); err != nil {
		return err
	}
	m.a.Audit(r, action, cannedLabel, id, deref(cur.clientID), cannedSummary(cur.name, cur.ownerID))
	httpx.OK(w, map[string]any{"ok": true, "action": action})
	return nil
}

func (m *module) restoreCanned(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	cur, err := m.cannedForWrite(r, id)
	if err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(r.Context(), `update canned_replies set archived_at = null where id = $1`, id); err != nil {
		return err
	}
	m.a.Audit(r, "restore", cannedLabel, id, deref(cur.clientID), cannedSummary(cur.name, cur.ownerID))
	row, err := m.fetchCanned(r, id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// renderCanned fills a reply's placeholders for a ticket and counts the use. The text goes into the composer; nothing
// is sent from here.
func (m *module) renderCanned(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ticketID := in.id("ticket_id")
	if in.err != nil {
		return in.err
	}
	if ticketID == nil {
		return httpx.BadRequest("ticket_id is required")
	}
	ctx := r.Context()
	row, err := m.fetchCanned(r, id)
	if err != nil {
		return err
	}
	if row["archived_at"] != nil {
		return httpx.BadRequest("this canned reply is archived")
	}
	// The ticket's client is checked before anything about the ticket is read or told: a ticket without a client
	// is off limits to a technician with selected clients, as on every other ticket route, and an id they may not
	// open answers the same whether or not it exists.
	ticketClient, found, err := clientOf(ctx, m.a.DB, "tickets", *ticketID)
	if err != nil {
		return err
	}
	if !found {
		if access.Limited(r) {
			return access.Allowed(r, nil, false)
		}
		return httpx.NotFound("ticket")
	}
	if err := access.Allowed(r, ticketClient, false); err != nil {
		return err
	}
	values, _, err := m.placeholderValues(ctx, *ticketID, auth.From(ctx))
	if err != nil {
		return err
	}
	if cid, ok := row["client_id"].(int64); ok && (ticketClient == nil || *ticketClient != cid) {
		return httpx.BadRequest("this canned reply is for a different client")
	}
	body, missing := fillPlaceholders(row["body"].(string), values)
	if _, err := m.a.DB.Exec(ctx, `update canned_replies set use_count = use_count + 1, last_used_at = now() where id = $1`, id); err != nil {
		return err
	}
	if missing == nil {
		missing = []string{}
	}
	httpx.OK(w, map[string]any{"body": body, "missing": missing})
	return nil
}
