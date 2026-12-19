package psa

// Projects: a body of work for a client made of tickets (the tasks), with a manager, a due date, and a budget in
// hours and money that the tickets' time is measured against.

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func (m *module) projectRoutes(r chi.Router) {
	h := httpx.H
	r.Get("/", h(m.listProjects))
	r.Post("/", h(m.saveProject))
	r.Get("/{id}", h(m.getProject))
	r.Patch("/{id}", h(m.saveProject))
	r.Delete("/{id}", h(m.deleteProject))
}

var projectStatuses = []string{"planned", "active", "on_hold", "completed", "canceled"}

// projectCols selects a project with its client, manager, and rollups.
const projectCols = projectSelect + projectFrom

const projectFrom = ` from projects p join clients c on c.id = p.client_id`

const projectSelect = `select p.*, c.name as client_name, (select u.name from users u where u.id = p.manager_id) as manager_name,
	(select count(*) from tickets t where t.project_id = p.id) as tickets,
	(select count(*) from tickets t where t.project_id = p.id and t.status in ('resolved', 'closed')) as tickets_done,
	(select coalesce(sum(e.minutes), 0) from time_entries e join tickets t on t.id = e.ticket_id where t.project_id = p.id) as minutes,
	(select q.prefix || q.number from quotes q where q.id = p.quote_id) as quote_number,
	(p.status not in ('completed', 'canceled') and p.due_on is not null and p.due_on < current_date) as overdue`

func (m *module) listProjects(w http.ResponseWriter, r *http.Request) error {
	f := &filter{}
	if err := f.ids(r, "client_id", "p.client_id", "manager_id", "p.manager_id"); err != nil {
		return err
	}
	switch v := r.URL.Query().Get("status"); v {
	case "":
	case "open":
		f.raw("p.status not in ('completed', 'canceled')")
	default:
		f.add("p.status = any(string_to_array(?, ','))", v)
	}
	f.search(r, "p.name", "p.description", "c.name")
	f.access(r, "p.client_id", false)
	order := "(p.status in ('completed','canceled')), p.due_on nulls last, lower(p.name), p.id"
	sorts := map[string]string{"name": "lower(p.name)", "client": "lower(c.name)", "status": "p.status", "due_on": "p.due_on"}
	if v := r.URL.Query().Get("sort"); v != "" {
		dir := "asc"
		if strings.HasPrefix(v, "-") {
			dir, v = "desc", v[1:]
		}
		if expr, ok := sorts[v]; ok {
			order = expr + " " + dir + " nulls last, p.id"
		}
	}
	list, err := m.page(r, projectSelect, projectFrom, f, order)
	if err != nil {
		return err
	}
	httpx.OK(w, list)
	return nil
}

func (m *module) getProject(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), projectCols+" where p.id = $1", id)
	if err != nil {
		return notFound(err, "project")
	}
	if row["ticket_list"], err = m.a.QueryMaps(r.Context(), ticketCols+ticketFrom+` where t.project_id = $1
		order by (t.status in ('resolved','closed')), t.due_at nulls last, t.number`, id); err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

func (m *module) saveProject(w http.ResponseWriter, r *http.Request) error {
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
	created := id == 0
	if id == 0 {
		cid := in.id("client_id")
		if cid == nil && in.err == nil {
			return httpx.BadRequest("client_id is required")
		}
		if cid != nil {
			if err := clientExists(ctx, m.a.DB, *cid); err != nil {
				return err
			}
			if err := access.Allowed(r, cid, false); err != nil {
				return err
			}
		}
		set.set("client_id", cid)
		set.set("created_by", auth.From(ctx).ID)
	}
	if in.has("name") || id == 0 {
		name := in.text("name")
		if name == nil && in.err == nil {
			return httpx.BadRequest("name is required")
		}
		set.set("name", name)
	}
	if in.has("description") {
		set.set("description", in.str("description"))
	}
	if in.has("status") {
		st := in.enum("status", projectStatuses)
		set.set("status", st)
		if st == "completed" {
			set.raw("completed_at = coalesce(completed_at, now())")
		} else {
			set.raw("completed_at = null")
		}
	}
	if in.has("manager_id") {
		mid := in.id("manager_id")
		if mid != nil {
			if _, err := activeUserName(ctx, m.a.DB, *mid); err != nil {
				return err
			}
		}
		set.set("manager_id", mid)
	}
	for _, k := range []string{"starts_on", "due_on"} {
		if in.has(k) {
			v := in.timestamp(k)
			if v != nil && len(*v) > 10 {
				s := (*v)[:10]
				v = &s
			}
			set.set(k, v, "::text::date")
		}
	}
	for _, k := range []string{"budget_hours", "budget_amount"} {
		if in.has(k) {
			var v *string
			switch x := in.m[k].(type) {
			case float64:
				s := strings.TrimRight(strings.TrimRight(strings.TrimSpace(formatFloat(x)), "0"), ".")
				v = &s
			case string:
				if strings.TrimSpace(x) != "" {
					v = &x
				}
			}
			set.set(k, v, "::text::numeric")
		}
	}
	if in.err != nil {
		return in.err
	}
	if id == 0 {
		cols, vals := []string{}, []string{}
		for _, s := range set.sets {
			c, v, _ := strings.Cut(s, " = ")
			cols, vals = append(cols, c), append(vals, v)
		}
		if err := m.a.DB.QueryRow(ctx, "insert into projects ("+strings.Join(cols, ", ")+") values ("+strings.Join(vals, ", ")+") returning id", set.args...).Scan(&id); err != nil {
			return err
		}
	} else {
		if set.empty() {
			return httpx.BadRequest("no fields provided")
		}
		set.raw("updated_at = now()")
		if err := set.exec(ctx, m.a.DB, "projects", id); err != nil {
			return err
		}
	}
	row, err := m.a.QueryMap(ctx, projectCols+" where p.id = $1", id)
	if err != nil {
		return err
	}
	clientID, _ := row["client_id"].(int64)
	name, _ := row["name"].(string)
	if created {
		m.a.Audit(r, "create", "project", id, clientID, "Created the project "+name)
	} else {
		m.a.Audit(r, "update", "project", id, clientID, "Changed the project "+name)
	}
	httpx.OK(w, row)
	return nil
}

func formatFloat(f float64) string { return strconv.FormatFloat(f, 'f', 2, 64) }

func (m *module) deleteProject(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	// Tickets stay; they just leave the project.
	var clientID int64
	var name string
	if err := m.a.DB.QueryRow(r.Context(), `delete from projects where id = $1 returning client_id, name`, id).Scan(&clientID, &name); err != nil {
		return notFound(err, "project")
	}
	m.a.Audit(r, "delete", "project", id, clientID, "Deleted the project "+name)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// projectFits checks that a project exists and belongs to the ticket's client.
func projectFits(ctx context.Context, db dbtx, projectID int64, clientID *int64) error {
	var pc int64
	if err := db.QueryRow(ctx, `select client_id from projects where id = $1`, projectID).Scan(&pc); err != nil {
		return httpx.BadRequest("project_id does not exist")
	}
	if clientID == nil || *clientID != pc {
		return httpx.BadRequest("the project belongs to another client")
	}
	return nil
}
