// Package reports runs the built-in reports: time and utilization, tickets and SLAs, revenue, receivables aging,
// recurring revenue, device health, and a client summary. Every report is limited to the clients the technician
// can see, needs "Run reports" plus the permission for its data, and exports to CSV (except the summary).
package reports

import (
	"context"
	"encoding/csv"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/compliance"
	kdb "kajigger/internal/db"
	"kajigger/internal/httpx"
	"kajigger/internal/patching"
)

// Column describes one column of a report. Kinds: text, number, hours, money, percent.
type Column struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

// Stat is one figure of a summary section.
type Stat struct {
	Label string `json:"label"`
	Value any    `json:"value"`
	Kind  string `json:"kind"`
}

// Section is part of the client summary.
type Section struct {
	Title   string           `json:"title"`
	Stats   []Stat           `json:"stats,omitempty"`
	Columns []Column         `json:"columns,omitempty"`
	Rows    []map[string]any `json:"rows,omitempty"`
}

// Result is a report's output.
type Result struct {
	Key      string           `json:"key"`
	Title    string           `json:"title"`
	From     string           `json:"from,omitempty"`
	To       string           `json:"to,omitempty"`
	Group    string           `json:"group,omitempty"`
	Columns  []Column         `json:"columns,omitempty"`
	Rows     []map[string]any `json:"rows"`
	Totals   map[string]any   `json:"totals,omitempty"`
	Sections []Section        `json:"sections,omitempty"`
	Notes    []string         `json:"notes,omitempty"`
}

// Option is a choice of grouping.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type def struct {
	Key         string   `json:"key"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	Groups      []Option `json:"groups,omitempty"` // the first is the default
	Dated       bool     `json:"dated"`
	NeedsClient bool     `json:"needs_client"`
	perm        string   // needed besides reports.view
	msp         bool     // only in MSP mode (billing and client reports)
	single      string   // the description in single company mode, when it differs
	run         func(ctx context.Context, a *app.App, p *params) (*Result, error)
}

var catalog []def

func init() {
	catalog = []def{
		{Key: "time", Title: "Time and utilization", Category: "Service desk", perm: "tickets.view", Dated: true,
			Description: "Hours logged, billable share, covered by agreements, and invoiced. By technician it adds utilization against the working day set under Administration › Settings › Tickets and time.",
			single:      "Hours logged by technician and work type, with utilization against the working day set under Administration › Settings › Tickets and time.",
			Groups:      []Option{{"technician", "Technician"}, {"client", "Client"}, {"work_type", "Work type"}}, run: runTime},
		{Key: "tickets", Title: "Tickets and SLAs", Category: "Service desk", perm: "tickets.view", Dated: true,
			Description: "Tickets opened and resolved, average first response and resolution times, and how often SLA targets were met.",
			Groups:      []Option{{"client", "Client"}, {"technician", "Technician"}, {"priority", "Priority"}, {"source", "Source"}, {"category", "Category"}}, run: runTickets},
		{Key: "revenue", Title: "Revenue", Category: "Billing", perm: "billing.view", msp: true, Dated: true,
			Description: "Invoiced and collected in the period, and what is outstanding now.",
			Groups:      []Option{{"client", "Client"}, {"month", "Month"}}, run: runRevenue},
		{Key: "aging", Title: "Receivables aging", Category: "Billing", perm: "billing.view", msp: true,
			Description: "Unpaid invoice balances by how far past due they are, as of today.", run: runAging},
		{Key: "recurring", Title: "Recurring revenue", Category: "Billing", perm: "billing.view", msp: true,
			Description: "Monthly and annual value of active agreements at today's device and contact counts.", run: runRecurring},
		{Key: "devices", Title: "Device health", Category: "Devices", perm: "devices.view",
			Description: "Devices online and offline, patch compliance (no critical or important update missing at a recent search), restarts pending, backups, and open alerts.",
			Groups:      []Option{{"client", "Client"}, {"os", "Operating system"}, {"role", "Role"}}, run: runDevices},
		{Key: "compliance", Title: "Security compliance", Category: "Devices", perm: "devices.view",
			Description: "Whether each device meets the security requirements: encryption, firewall, antivirus, updates, Windows version, and configurations. For audits and cyber insurance.",
			Groups:      []Option{{"device", "Device"}, {"client", "Client"}, {"check", "Requirement"}}, run: runCompliance},
		{Key: "summary", Title: "Client summary", Category: "Clients", Dated: true, NeedsClient: true, msp: true,
			Description: "One client's period on one page, for business reviews: service desk, time, devices, and billing.", run: runSummary},
	}
}

// withoutClientGroup is a report as single company mode shows it: no grouping by client (there is one) and no
// billing words in the description. The copy leaves the catalog alone.
func withoutClientGroup(d def) def {
	if d.single != "" {
		d.Description = d.single
	}
	groups := make([]Option, 0, len(d.Groups))
	for _, g := range d.Groups {
		if g.Value != "client" {
			groups = append(groups, g)
		}
	}
	d.Groups = groups
	return d
}

func find(key string) *def {
	for i := range catalog {
		if catalog[i].Key == key {
			return &catalog[i]
		}
	}
	return nil
}

// Mount registers GET /reports (the reports the technician can run) and GET /reports/{key}.
func Mount(priv chi.Router, a *app.App) {
	priv.Get("/reports", httpx.H(func(w http.ResponseWriter, r *http.Request) error {
		u := auth.From(r.Context())
		single := a.SingleCompany(r.Context())
		items := []def{}
		for _, d := range catalog {
			if d.perm != "" && !u.Can(d.perm) {
				continue
			}
			if single {
				if d.msp {
					continue
				}
				d = withoutClientGroup(d)
			}
			items = append(items, d)
		}
		httpx.OK(w, map[string]any{"items": items, "total": len(items)})
		return nil
	}))
	priv.Get("/reports/{key}", httpx.H(func(w http.ResponseWriter, r *http.Request) error { return run(w, r, a) }))
}

// params are a report's inputs and its SQL arguments.
type params struct {
	r        *http.Request
	from, to time.Time // to is the day after the last day
	clientID int64
	group    string
	args     []any
}

func (p *params) arg(v any) string {
	p.args = append(p.args, v)
	return "$" + strconv.Itoa(len(p.args))
}

// dates adds the period as two date arguments (from, and the day after to).
func (p *params) dates() (from, to string) {
	return p.arg(p.from.Format("2006-01-02")) + "::text::date", p.arg(p.to.Format("2006-01-02")) + "::text::date"
}

// clients limits rows to the chosen client and to the clients the technician can see.
func (p *params) clients(col string, nullOK bool) string {
	c := access.FilterArgs(p.r, col, &p.args, nullOK)
	if p.clientID > 0 {
		c += " and " + col + " = " + p.arg(p.clientID)
	}
	return c
}

// clientlessTicketTime leaves out, for technicians limited to some clients, time on tickets without a client: those
// tickets are closed to them (internal time, with no ticket, stays). t is the entry's ticket, e the entry.
func clientlessTicketTime(r *http.Request) string {
	if access.Limited(r) {
		return "(e.ticket_id is null or t.client_id is not null)"
	}
	return "true"
}

func (p *params) fresh(group string) *params {
	return &params{r: p.r, from: p.from, to: p.to, clientID: p.clientID, group: group}
}

func run(w http.ResponseWriter, r *http.Request, a *app.App) error {
	d := find(chi.URLParam(r, "key"))
	if d == nil {
		return httpx.NotFound("report")
	}
	if a.SingleCompany(r.Context()) {
		if d.msp {
			return app.ErrMSPOnly()
		}
		sd := withoutClientGroup(*d)
		d = &sd
	}
	if u := auth.From(r.Context()); d.perm != "" && !u.Can(d.perm) {
		return httpx.Forbidden("this report needs a permission your role does not have")
	}
	q := r.URL.Query()
	today := kdb.Today() // the business time zone's date; SQL compares dates in that zone too
	p := &params{r: r, from: time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC), to: today.AddDate(0, 0, 1)}
	if v := q.Get("from"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			return httpx.BadRequest("from is a date like 2026-11-01")
		}
		p.from = t
	}
	if v := q.Get("to"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			return httpx.BadRequest("to is a date like 2026-11-30")
		}
		p.to = t.AddDate(0, 0, 1)
	}
	if !p.to.After(p.from) {
		return httpx.BadRequest("the period ends before it starts")
	}
	if p.to.Sub(p.from) > 3*366*24*time.Hour {
		return httpx.BadRequest("the period is at most three years")
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		p.clientID = v
		if err := access.Allowed(r, &v, false); err != nil {
			return err
		}
	}
	if d.NeedsClient && p.clientID == 0 {
		return httpx.BadRequest("choose a client")
	}
	p.group = q.Get("group")
	if len(d.Groups) > 0 {
		ok := false
		for _, g := range d.Groups {
			ok = ok || g.Value == p.group
		}
		if !ok {
			p.group = d.Groups[0].Value
		}
	}
	res, err := d.run(r.Context(), a, p)
	if err != nil {
		return err
	}
	res.Key, res.Title, res.Group = d.Key, d.Title, p.group
	if d.Dated {
		res.From, res.To = p.from.Format("2006-01-02"), p.to.AddDate(0, 0, -1).Format("2006-01-02")
	}
	if res.Rows == nil {
		res.Rows = []map[string]any{}
	}
	if q.Get("format") == "csv" {
		if len(res.Sections) > 0 {
			return httpx.BadRequest("this report has no CSV export; print it instead")
		}
		return writeCSV(w, res)
	}
	httpx.OK(w, res)
	return nil
}

func writeCSV(w http.ResponseWriter, res *Result) error {
	name := "report-" + res.Key
	if res.From != "" {
		name += "-" + res.From + "-to-" + res.To
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	cw := csv.NewWriter(w)
	head := make([]string, len(res.Columns))
	for i, c := range res.Columns {
		head[i] = c.Label
	}
	_ = cw.Write(head)
	line := func(row map[string]any) {
		out := make([]string, len(res.Columns))
		for i, c := range res.Columns {
			out[i] = csvValue(row[c.Key], c.Kind)
		}
		_ = cw.Write(out)
	}
	for _, row := range res.Rows {
		line(row)
	}
	if res.Totals != nil {
		line(res.Totals)
	}
	cw.Flush()
	return cw.Error()
}

func csvValue(v any, kind string) string {
	switch x := v.(type) {
	case nil:
		return ""
	case float64:
		if kind == "number" {
			return strconv.FormatFloat(x, 'f', -1, 64)
		}
		return strconv.FormatFloat(x, 'f', 2, 64)
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	default:
		s := fmt.Sprint(x)
		// Keep spreadsheet programs from running a cell as a formula.
		if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
			s = "'" + s
		}
		return s
	}
}

// ---------------------------------------------------------------- helpers

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int64:
		return float64(x)
	case int32:
		return float64(x)
	case int:
		return float64(x)
	}
	return 0
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

// pct is part / whole as a percentage, or nil when whole is 0.
func pct(part, whole float64) any {
	if whole == 0 {
		return nil
	}
	return round2(part / whole * 100)
}

// sumRows totals the given columns over the rows.
func sumRows(rows []map[string]any, keys ...string) map[string]any {
	t := map[string]any{}
	for _, k := range keys {
		s := 0.0
		for _, r := range rows {
			s += num(r[k])
		}
		t[k] = round2(s)
	}
	return t
}

// businessDays counts Monday to Friday in [from, to).
func businessDays(from, to time.Time) int {
	n := 0
	for d := from; d.Before(to); d = d.AddDate(0, 0, 1) {
		if wd := d.Weekday(); wd != time.Saturday && wd != time.Sunday {
			n++
		}
	}
	return n
}

func label(groups []Option, value string) string {
	for _, g := range groups {
		if g.Value == value {
			return g.Label
		}
	}
	return "Name"
}

// ---------------------------------------------------------------- time

func runTime(ctx context.Context, a *app.App, p *params) (*Result, error) {
	key, name := "e.user_id", "coalesce(u.name, e.user_name, 'Unknown')"
	switch p.group {
	case "client":
		key, name = "c.id", "coalesce(c.name, 'No client (internal)')"
	case "work_type":
		key, name = "w.id", "coalesce(w.name, 'No work type')"
	}
	from, to := p.dates()
	rows, err := a.QueryMaps(ctx, `select `+key+` as key, `+name+` as name,
			(sum(e.minutes) / 60.0)::float8 as hours,
			(coalesce(sum(e.minutes) filter (where e.billable and coalesce(w.billable, true)), 0) / 60.0)::float8 as billable_hours,
			(coalesce(sum(e.minutes) filter (where e.agreement_id is not null), 0) / 60.0)::float8 as covered_hours,
			(coalesce(sum(e.minutes) filter (where e.invoice_id is not null), 0) / 60.0)::float8 as invoiced_hours
		from time_entries e
		left join tickets t on t.id = e.ticket_id
		left join clients c on c.id = coalesce(t.client_id, e.client_id)
		left join work_types w on w.id = e.work_type_id
		left join users u on u.id = e.user_id
		where e.started_at >= `+from+` and e.started_at < `+to+` and `+p.clients("coalesce(t.client_id, e.client_id)", true)+`
			and `+clientlessTicketTime(p.r)+`
		group by 1, 2 order by hours desc`, p.args...)
	if err != nil {
		return nil, err
	}
	day := workDayHours(ctx, a)
	avail := float64(businessDays(p.from, p.to)) * day
	for _, r := range rows {
		h, b := num(r["hours"]), num(r["billable_hours"])
		r["hours"], r["billable_hours"] = round2(h), round2(b)
		r["covered_hours"], r["invoiced_hours"] = round2(num(r["covered_hours"])), round2(num(r["invoiced_hours"]))
		r["non_billable_hours"] = round2(h - b)
		r["billable_pct"] = pct(b, h)
		if p.group == "technician" {
			r["utilization_pct"] = pct(h, avail)
		}
	}
	cols := []Column{{"name", label(find("time").Groups, p.group), "text"}, {"hours", "Hours", "hours"}, {"billable_hours", "Billable", "hours"},
		{"non_billable_hours", "Not billable", "hours"}, {"billable_pct", "Billable share", "percent"}, {"covered_hours", "Covered by agreements", "hours"},
		{"invoiced_hours", "Invoiced", "hours"}}
	tot := sumRows(rows, "hours", "billable_hours", "non_billable_hours", "covered_hours", "invoiced_hours")
	tot["name"] = "Total"
	tot["billable_pct"] = pct(num(tot["billable_hours"]), num(tot["hours"]))
	res := &Result{Columns: cols, Rows: rows, Totals: tot}
	if p.group == "technician" {
		res.Columns = append(res.Columns, Column{"utilization_pct", "Utilization", "percent"})
		res.Notes = append(res.Notes, fmt.Sprintf("Utilization compares logged hours with %s available hours (%s hours on each of %d weekdays).",
			strconv.FormatFloat(avail, 'f', -1, 64), strconv.FormatFloat(day, 'f', -1, 64), businessDays(p.from, p.to)))
		// The hours are only those for the clients in view, the available hours are the whole day.
		if p.clientID > 0 {
			res.Notes = append(res.Notes, "Only time for this client is counted, so utilization shows the share of the working day spent on it.")
		} else if access.Limited(p.r) {
			res.Notes = append(res.Notes, "Only time for the clients you can see is counted, so utilization may be lower than the technicians' real workload.")
		}
	}
	return res, nil
}

// defaultWorkDay is the working day when the tickets setting has none.
const defaultWorkDay = 8.0

// workDayHours is the length of a working day for utilization (the tickets setting's work_day_hours).
func workDayHours(ctx context.Context, a *app.App) float64 {
	var s struct {
		WorkDayHours *float64 `json:"work_day_hours"`
	}
	if _, err := a.GetSetting(ctx, "tickets", &s); err != nil {
		slog.Warn("read tickets setting", "err", err)
	}
	if s.WorkDayHours == nil || *s.WorkDayHours < 1 || *s.WorkDayHours > 24 {
		return defaultWorkDay
	}
	return *s.WorkDayHours
}

// ---------------------------------------------------------------- tickets

func runTickets(ctx context.Context, a *app.App, p *params) (*Result, error) {
	key, name, order := "c.id", "coalesce(c.name, 'No client')", "opened desc"
	switch p.group {
	case "technician":
		key, name = "t.assigned_to", "coalesce(u.name, 'Unassigned')"
	case "priority":
		key, name = "t.priority", "initcap(t.priority)"
		order = "case t.priority when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end"
	case "source":
		key, name = "t.source", "initcap(t.source)"
	case "category":
		key, name = "coalesce(nullif(t.category, ''), '')", "coalesce(nullif(t.category, ''), 'No category')"
	}
	from, to := p.dates()
	created := "(t.created_at >= " + from + " and t.created_at < " + to + ")"
	resolved := "(t.resolved_at >= " + from + " and t.resolved_at < " + to + ")"
	rows, err := a.QueryMaps(ctx, `select `+key+` as key, `+name+` as name,
			count(*) filter (where `+created+`) as opened,
			count(*) filter (where `+resolved+`) as resolved,
			count(*) filter (where t.status not in ('resolved', 'closed')) as open_now,
			coalesce(sum(extract(epoch from t.first_response_at - t.created_at) / 3600) filter (where `+created+` and t.first_response_at is not null), 0)::float8 as response_sum,
			count(*) filter (where `+created+` and t.first_response_at is not null) as response_n,
			coalesce(sum(extract(epoch from t.resolved_at - t.created_at) / 3600) filter (where `+resolved+`), 0)::float8 as resolution_sum,
			count(*) filter (where `+created+` and t.response_due_at is not null
				and (t.first_response_at is not null or t.sla_response_breached or t.response_due_at < now())) as sla_response_n,
			count(*) filter (where `+created+` and t.response_due_at is not null and t.first_response_at <= t.response_due_at) as sla_response_met,
			count(*) filter (where `+resolved+` and t.resolve_due_at is not null) as sla_resolve_n,
			count(*) filter (where `+resolved+` and t.resolve_due_at is not null and not t.sla_resolve_breached) as sla_resolve_met
		from tickets t left join clients c on c.id = t.client_id left join users u on u.id = t.assigned_to
		where (`+created+` or `+resolved+` or t.status not in ('resolved', 'closed')) and `+p.clients("t.client_id", false)+`
		group by 1, 2 order by `+order, p.args...)
	if err != nil {
		return nil, err
	}
	raw := []string{"opened", "resolved", "open_now", "response_sum", "response_n", "resolution_sum", "sla_response_n", "sla_response_met", "sla_resolve_n", "sla_resolve_met"}
	finish := func(r map[string]any) {
		r["avg_response_hours"] = nil
		if n := num(r["response_n"]); n > 0 {
			r["avg_response_hours"] = round2(num(r["response_sum"]) / n)
		}
		r["avg_resolution_hours"] = nil
		if n := num(r["resolved"]); n > 0 {
			r["avg_resolution_hours"] = round2(num(r["resolution_sum"]) / n)
		}
		r["sla_response_pct"] = pct(num(r["sla_response_met"]), num(r["sla_response_n"]))
		r["sla_resolve_pct"] = pct(num(r["sla_resolve_met"]), num(r["sla_resolve_n"]))
	}
	for _, r := range rows {
		finish(r)
	}
	tot := sumRows(rows, raw...)
	tot["name"] = "Total"
	finish(tot)
	cols := []Column{{"name", label(find("tickets").Groups, p.group), "text"}, {"opened", "Opened", "number"}, {"resolved", "Resolved", "number"},
		{"open_now", "Open now", "number"}, {"avg_response_hours", "Average first response", "hours"}, {"avg_resolution_hours", "Average resolution", "hours"},
		{"sla_response_pct", "Response SLA met", "percent"}, {"sla_resolve_pct", "Resolution SLA met", "percent"}}
	return &Result{Columns: cols, Rows: rows, Totals: tot,
		Notes: []string{"Times are calendar hours from when the ticket was opened. SLA shares count tickets that had an SLA target."}}, nil
}

// ---------------------------------------------------------------- billing

func runRevenue(ctx context.Context, a *app.App, p *params) (*Result, error) {
	byMonth := p.group == "month"
	type acc struct {
		key, name                        string
		invoices                         float64
		invoiced, collected, outstanding float64
		hasOutstanding                   bool
	}
	merged := map[string]*acc{}
	get := func(key, name string) *acc {
		if merged[key] == nil {
			merged[key] = &acc{key: key, name: name}
		}
		return merged[key]
	}
	ikey, iname := "i.client_id::text", "c.name"
	pkey, pname := "y.client_id::text", "c.name"
	if byMonth {
		ikey, iname = "to_char(i.issue_date, 'YYYY-MM')", "to_char(i.issue_date, 'Mon YYYY')"
		pkey, pname = "to_char(y.paid_at, 'YYYY-MM')", "to_char(y.paid_at, 'Mon YYYY')"
	}
	q := p.fresh(p.group)
	from, to := q.dates()
	inv, err := a.QueryMaps(ctx, `select `+ikey+` as key, `+iname+` as name, count(*) as invoices, sum(i.total)::float8 as invoiced
		from invoices i join clients c on c.id = i.client_id
		where i.status not in ('draft', 'void') and i.issue_date >= `+from+` and i.issue_date < `+to+` and `+q.clients("i.client_id", false)+`
		group by 1, 2`, q.args...)
	if err != nil {
		return nil, err
	}
	for _, r := range inv {
		x := get(fmt.Sprint(r["key"]), fmt.Sprint(r["name"]))
		x.invoices, x.invoiced = num(r["invoices"]), num(r["invoiced"])
	}
	q = p.fresh(p.group)
	from, to = q.dates()
	paid, err := a.QueryMaps(ctx, `select `+pkey+` as key, `+pname+` as name, sum(y.amount - y.refunded_amount)::float8 as collected
		from payments y join clients c on c.id = y.client_id
		where y.status = 'succeeded' and y.paid_at >= `+from+` and y.paid_at < `+to+` and `+q.clients("y.client_id", false)+`
		group by 1, 2`, q.args...)
	if err != nil {
		return nil, err
	}
	for _, r := range paid {
		get(fmt.Sprint(r["key"]), fmt.Sprint(r["name"])).collected = num(r["collected"])
	}
	if !byMonth {
		q = p.fresh(p.group)
		open, err := a.QueryMaps(ctx, `select i.client_id::text as key, c.name as name, sum(i.total - i.amount_paid)::float8 as outstanding
			from invoices i join clients c on c.id = i.client_id
			where i.status in ('sent', 'viewed', 'partial') and i.total > i.amount_paid and `+q.clients("i.client_id", false)+`
			group by 1, 2`, q.args...)
		if err != nil {
			return nil, err
		}
		for _, r := range open {
			x := get(fmt.Sprint(r["key"]), fmt.Sprint(r["name"]))
			x.outstanding, x.hasOutstanding = num(r["outstanding"]), true
		}
	}
	list := make([]*acc, 0, len(merged))
	for _, x := range merged {
		list = append(list, x)
	}
	sort.Slice(list, func(i, j int) bool {
		if byMonth {
			return list[i].key < list[j].key
		}
		return list[i].invoiced > list[j].invoiced || (list[i].invoiced == list[j].invoiced && list[i].name < list[j].name)
	})
	rows := make([]map[string]any, 0, len(list))
	for _, x := range list {
		row := map[string]any{"key": x.key, "name": x.name, "invoices": x.invoices, "invoiced": round2(x.invoiced), "collected": round2(x.collected)}
		if !byMonth {
			row["outstanding"] = round2(x.outstanding)
		}
		rows = append(rows, row)
	}
	cols := []Column{{"name", label(find("revenue").Groups, p.group), "text"}, {"invoices", "Invoices", "number"}, {"invoiced", "Invoiced", "money"}, {"collected", "Collected", "money"}}
	keys := []string{"invoices", "invoiced", "collected"}
	if !byMonth {
		cols = append(cols, Column{"outstanding", "Outstanding now", "money"})
		keys = append(keys, "outstanding")
	}
	tot := sumRows(rows, keys...)
	tot["name"] = "Total"
	return &Result{Columns: cols, Rows: rows, Totals: tot,
		Notes: []string{"Invoiced counts invoices issued in the period (not drafts or voided ones); collected counts payments received in it, less refunds."}}, nil
}

func runAging(ctx context.Context, a *app.App, p *params) (*Result, error) {
	rows, err := a.QueryMaps(ctx, `select c.id as key, c.name as name,
			coalesce(sum(i.total - i.amount_paid) filter (where i.due_date >= current_date), 0)::float8 as current,
			coalesce(sum(i.total - i.amount_paid) filter (where current_date - i.due_date between 1 and 30), 0)::float8 as days_1_30,
			coalesce(sum(i.total - i.amount_paid) filter (where current_date - i.due_date between 31 and 60), 0)::float8 as days_31_60,
			coalesce(sum(i.total - i.amount_paid) filter (where current_date - i.due_date between 61 and 90), 0)::float8 as days_61_90,
			coalesce(sum(i.total - i.amount_paid) filter (where current_date - i.due_date > 90), 0)::float8 as days_over_90,
			sum(i.total - i.amount_paid)::float8 as total
		from invoices i join clients c on c.id = i.client_id
		where i.status in ('sent', 'viewed', 'partial') and i.total > i.amount_paid and `+p.clients("i.client_id", false)+`
		group by 1, 2 order by total desc`, p.args...)
	if err != nil {
		return nil, err
	}
	keys := []string{"current", "days_1_30", "days_31_60", "days_61_90", "days_over_90", "total"}
	for _, r := range rows {
		for _, k := range keys {
			r[k] = round2(num(r[k]))
		}
	}
	tot := sumRows(rows, keys...)
	tot["name"] = "Total"
	return &Result{Rows: rows, Totals: tot, Columns: []Column{{"name", "Client", "text"}, {"current", "Not yet due", "money"},
		{"days_1_30", "1-30 days", "money"}, {"days_31_60", "31-60 days", "money"}, {"days_61_90", "61-90 days", "money"},
		{"days_over_90", "Over 90 days", "money"}, {"total", "Total", "money"}}}, nil
}

func runRecurring(ctx context.Context, a *app.App, p *params) (*Result, error) {
	rows, err := a.QueryMaps(ctx, `select a.client_id as key, c.name as name, count(distinct a.id) as agreements,
			sum(case it.kind
				when 'per_device' then it.unit_price * (select count(*) from devices d where d.client_id = a.client_id and d.approval = 'approved'
					and (it.device_role = 'any' or d.role = it.device_role))
				when 'per_contact' then it.unit_price * (select count(*) from contacts k where k.client_id = a.client_id and k.archived_at is null)
				else it.unit_price * it.quantity end
				/ case a.frequency when 'quarterly' then 3 when 'annual' then 12 else 1 end)::float8 as monthly
		from agreements a join clients c on c.id = a.client_id join agreement_items it on it.agreement_id = a.id
		where a.status = 'active' and (a.ends_on is null or a.ends_on >= current_date) and `+p.clients("a.client_id", false)+`
		group by 1, 2 order by monthly desc`, p.args...)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		m := num(r["monthly"])
		r["monthly"], r["annual"] = round2(m), round2(m*12)
	}
	tot := sumRows(rows, "agreements", "monthly", "annual")
	tot["name"] = "Total"
	return &Result{Rows: rows, Totals: tot, Columns: []Column{{"name", "Client", "text"}, {"agreements", "Agreements", "number"},
		{"monthly", "Monthly", "money"}, {"annual", "Annual", "money"}},
		Notes: []string{"Quarterly and annual agreements are spread over their months. Per-device and per-contact lines use today's counts."}}, nil
}

// ---------------------------------------------------------------- devices

func runDevices(ctx context.Context, a *app.App, p *params) (*Result, error) {
	key, name := "c.id::text", "coalesce(c.name, 'No client')"
	switch p.group {
	case "os":
		key, name = "coalesce(d.os_name, '')", "coalesce(d.os_name, 'Unknown')"
	case "role":
		key, name = "d.role", "initcap(d.role)"
	}
	// Without a recent search for updates, "nothing is missing" is not known.
	searched := fmt.Sprintf("coalesce(%s >= now() - make_interval(days => %d), false)", patching.LastSearchSQL("d"), patching.KnownDays)
	rows, err := a.QueryMaps(ctx, `select `+key+` as key, `+name+` as name,
			count(*) as devices,
			count(*) filter (where d.online) as online,
			count(*) filter (where not d.online and (d.last_seen_at is null or d.last_seen_at < now() - interval '7 days')) as offline_7d,
			count(*) filter (where d.health = 'unhealthy') as unhealthy,
			count(*) filter (where d.health = 'attention') as attention,
			count(*) filter (where pt.missing = 0 and `+searched+`) as patched,
			count(*) filter (where pt.missing = 0 and not `+searched+`) as patch_unknown,
			count(*) filter (where pt.failed > 0) as patch_failed, sum(pt.blocked)::bigint as patch_blocked,
			count(*) filter (where d.reboot_pending) as reboot_pending,
			count(*) filter (where bk.jobs > 0) as backed_up,
			count(*) filter (where bk.bad > 0) as backup_problems,
			coalesce(sum(al.n), 0)::bigint as open_alerts
		from devices d
		left join clients c on c.id = d.client_id
		left join lateral (select count(*) filter (where `+patching.MissingSQL("x")+`) as missing, count(*) filter (where `+patching.BlockedSQL("x")+`) as blocked,
				count(*) filter (where x.status = 'failed') as failed
			from device_patches x where x.device_id = d.id) pt on true
		left join lateral (select count(*) as jobs, count(*) filter (where b.health in ('failed', 'blocked', 'missed')) as bad
			from backup_monitors b where b.enabled and (b.agent_device_id = d.id
				or exists (select 1 from backup_monitor_devices x where x.monitor_id = b.id and x.device_id = d.id))) bk on true
		left join lateral (select count(*) as n from alerts x where x.device_id = d.id and x.status <> 'resolved') al on true
		where d.approval = 'approved' and `+p.clients("d.client_id", false)+`
		group by 1, 2 order by devices desc, name`, p.args...)
	if err != nil {
		return nil, err
	}
	// The share of all devices, so one whose updates are not known lowers it; no figure when none is known.
	compliance := func(r map[string]any) any {
		if num(r["patch_unknown"]) == num(r["devices"]) {
			return nil
		}
		return pct(num(r["patched"]), num(r["devices"]))
	}
	for _, r := range rows {
		r["patch_compliance_pct"] = compliance(r)
	}
	keys := []string{"devices", "online", "offline_7d", "unhealthy", "attention", "patched", "patch_unknown", "patch_blocked", "patch_failed", "reboot_pending", "backed_up", "backup_problems", "open_alerts"}
	tot := sumRows(rows, keys...)
	tot["name"] = "Total"
	tot["patch_compliance_pct"] = compliance(tot)
	return &Result{Rows: rows, Totals: tot, Columns: []Column{{"name", label(find("devices").Groups, p.group), "text"},
		{"devices", "Devices", "number"}, {"online", "Online", "number"}, {"offline_7d", "Offline 7+ days", "number"},
		{"unhealthy", "Unhealthy", "number"}, {"attention", "Need attention", "number"}, {"patch_compliance_pct", "Patch compliance", "percent"},
		{"patch_unknown", "Updates not known", "number"}, {"patch_failed", "Patches failed", "number"}, {"reboot_pending", "Restart pending", "number"}, {"backed_up", "Backed up", "number"},
		{"backup_problems", "Backup problems", "number"}, {"open_alerts", "Open alerts", "number"}},
		Notes: []string{fmt.Sprintf("Patch compliance: the share of devices known to have no missing or failed critical or important Windows update. A security update Microsoft gave no rating counts as important, a critical update as critical. Blocked updates do not count (blocked now: %.0f). Updates not known: devices that have not completed a search for Windows updates in the last %d days; they do not count as patched.", num(tot["patch_blocked"]), patching.KnownDays),
			"Backed up: a backup monitor protects or collects on the device. Backup problems: one of those monitors failed or missed a backup."}}, nil
}

// ---------------------------------------------------------------- security compliance

func runCompliance(ctx context.Context, a *app.App, p *params) (*Result, error) {
	s, err := compliance.LoadSettings(ctx, a)
	if err != nil {
		return nil, err
	}
	where := p.clients("d.client_id", false)
	list, err := compliance.Load(ctx, a, s, where, p.args)
	if err != nil {
		return nil, err
	}
	var counted []compliance.Check
	for _, c := range compliance.Checks {
		if s.Checks[c.ID] {
			counted = append(counted, c)
		}
	}
	total := compliance.Count(list)
	res := &Result{Rows: []map[string]any{}, Notes: complianceNotes(s, counted, total)}
	switch p.group {
	case "client":
		res.Columns = []Column{{"name", "Client", "text"}, {"devices", "Devices", "number"}, {"compliant", "Compliant", "number"},
			{"compliant_pct", "Compliance", "percent"}, {"unknown", "Not known", "number"}}
		for _, c := range counted {
			res.Columns = append(res.Columns, Column{c.ID, "Fails " + strings.ToLower(c.Label[:1]) + c.Label[1:], "number"})
		}
		row := func(name string, t compliance.Tally) map[string]any {
			r := map[string]any{"name": name, "devices": t.Total, "compliant": t.Pass, "compliant_pct": pct(float64(t.Pass), float64(t.Total)), "unknown": t.Unknown}
			for _, c := range counted {
				r[c.ID] = t.Checks[c.ID][compliance.Fail]
			}
			return r
		}
		// The devices come by client.
		for i := 0; i < len(list); {
			j := i
			for j < len(list) && list[j].ClientID == list[i].ClientID {
				j++
			}
			res.Rows = append(res.Rows, row(list[i].ClientName, compliance.Count(list[i:j])))
			i = j
		}
		res.Totals = row("Total", total)
	case "check":
		res.Columns = []Column{{"name", "Requirement", "text"}, {"requirement", "What a device needs", "text"}, {"pass", "Meets it", "number"},
			{"fail", "Fails", "number"}, {"unknown", "Not known", "number"}, {"excepted", "Exception", "number"}, {"not_applicable", "Not for it", "number"}}
		for _, c := range counted {
			n := total.Checks[c.ID]
			res.Rows = append(res.Rows, map[string]any{"name": c.Label, "requirement": c.Requirement, "pass": n[compliance.Pass], "fail": n[compliance.Fail],
				"unknown": n[compliance.Unknown], "excepted": n[compliance.Excepted], "not_applicable": n[compliance.NotApplicable]})
		}
	default:
		res.Columns = []Column{{"name", "Device", "text"}}
		if p.clientID == 0 && !a.SingleCompany(ctx) {
			res.Columns = append(res.Columns, Column{"client", "Client", "text"})
		}
		res.Columns = append(res.Columns, Column{"state", "Compliant", "text"})
		for _, c := range counted {
			res.Columns = append(res.Columns, Column{c.ID, c.Label, "text"})
		}
		res.Columns = append(res.Columns, Column{"why", "What is missing", "text"})
		for _, d := range list {
			r := map[string]any{"name": d.Name, "client": d.ClientName, "state": map[string]string{compliance.Pass: "Yes", compliance.Fail: "No"}[d.State]}
			if r["state"] == "" {
				r["state"] = "Not known"
			}
			var why []string
			for _, c := range counted {
				x := d.Results[c.ID]
				r[c.ID] = complianceWords[x.State]
				switch x.State {
				case compliance.Pass:
					if x.AsOf != nil {
						why = append(why, x.Detail)
					}
				case compliance.Fail:
					why = append(why, x.Detail)
				case compliance.Unknown:
					why = append(why, strings.TrimSuffix(x.Detail+". "+x.Fix, "."))
				case compliance.Excepted:
					if e, ok := d.Exceptions[c.ID]; ok {
						why = append(why, c.Label+" excepted: "+e.Reason)
					}
				}
				for _, e := range x.Excused {
					why = append(why, fmt.Sprintf("%s (%s) excepted: %s", e.Configuration, e.Part, e.Reason))
				}
			}
			r["why"] = strings.Join(why, ". ")
			res.Rows = append(res.Rows, r)
		}
	}
	return res, nil
}

var complianceWords = map[string]string{compliance.Pass: "Yes", compliance.Fail: "No", compliance.Unknown: "Not known", compliance.Excepted: "Exception",
	compliance.NotApplicable: "Not needed"}

// complianceNotes says what the report counted, so it can be read without the settings at hand.
func complianceNotes(s compliance.Settings, counted []compliance.Check, t compliance.Tally) []string {
	notes := []string{fmt.Sprintf("As of %s: %d of %d Windows devices meet every requirement, %d do not, and %d have not reported enough to tell.",
		kdb.Today().Format("January 2, 2006"), t.Pass, t.Total, t.Fail, t.Unknown)}
	for _, c := range counted {
		text := c.Requirement
		switch c.ID {
		case "encryption":
			text += map[string]string{"laptops": " (laptops only)", "workstations": " (laptops and desktops)", "all": " (every device, servers and virtual machines included)"}[s.EncryptionFor]
		case "antivirus":
			text += fmt.Sprintf(" (at most %d days old). A device that is offline counts as it was when last online, for at most %d days. Without a current antivirus report it is not known",
				s.SignatureDays, patching.KnownDays)
		case "updates":
			text = fmt.Sprintf("No critical or important update has been missing for more than %d days. Blocked updates do not count", s.UpdateDays)
			if t.BlockedUpdates > 0 {
				text += fmt.Sprintf(" (blocked now: %d on %d of the devices)", t.BlockedUpdates, t.WithBlocked)
			}
		}
		notes = append(notes, c.Label+": "+text+".")
	}
	return notes
}

// ---------------------------------------------------------------- client summary

func runSummary(ctx context.Context, a *app.App, p *params) (*Result, error) {
	u := auth.From(ctx)
	if u == nil {
		u = auth.From(p.r.Context())
	}
	res := &Result{}
	var name string
	if err := a.DB.QueryRow(ctx, `select name from clients where id = $1`, p.clientID).Scan(&name); err != nil {
		return nil, httpx.NotFound("client")
	}
	res.Notes = append(res.Notes, name)
	if u.Can("tickets.view") {
		t, err := runTickets(ctx, a, p.fresh("priority"))
		if err != nil {
			return nil, err
		}
		tt := t.Totals
		res.Sections = append(res.Sections, Section{Title: "Service desk", Stats: []Stat{
			{"Tickets opened", tt["opened"], "number"}, {"Tickets resolved", tt["resolved"], "number"}, {"Open now", tt["open_now"], "number"},
			{"Average first response", tt["avg_response_hours"], "hours"}, {"Average resolution", tt["avg_resolution_hours"], "hours"},
			{"Response SLA met", tt["sla_response_pct"], "percent"},
		}, Columns: t.Columns[:4], Rows: t.Rows})
		tm, err := runTime(ctx, a, p.fresh("work_type"))
		if err != nil {
			return nil, err
		}
		res.Sections = append(res.Sections, Section{Title: "Time", Stats: []Stat{
			{"Hours worked", tm.Totals["hours"], "hours"}, {"Billable", tm.Totals["billable_hours"], "hours"},
			{"Covered by agreements", tm.Totals["covered_hours"], "hours"},
		}, Columns: []Column{tm.Columns[0], tm.Columns[1], tm.Columns[2], tm.Columns[5]}, Rows: tm.Rows})
	}
	if u.Can("devices.view") {
		d, err := runDevices(ctx, a, p.fresh("role"))
		if err != nil {
			return nil, err
		}
		q := p.fresh("")
		from, to := q.dates()
		alerts, err := a.QueryMaps(ctx, `select initcap(severity) as name, count(*) as alerts,
				count(*) filter (where ticket_id is not null) as with_ticket
			from alerts where client_id = `+q.arg(p.clientID)+` and triggered_at >= `+from+` and triggered_at < `+to+`
			group by severity order by case severity when 'critical' then 0 when 'major' then 1 when 'moderate' then 2 when 'minor' then 3 else 4 end`, q.args...)
		if err != nil {
			return nil, err
		}
		raised := 0.0
		for _, r := range alerts {
			raised += num(r["alerts"])
		}
		dt := d.Totals
		res.Sections = append(res.Sections, Section{Title: "Devices", Stats: []Stat{
			{"Managed devices", dt["devices"], "number"}, {"Patch compliance", dt["patch_compliance_pct"], "percent"},
			{"Devices with updates not known", dt["patch_unknown"], "number"}, {"Backup problems now", dt["backup_problems"], "number"}, {"Restart pending", dt["reboot_pending"], "number"},
			{"Alerts in the period", raised, "number"}, {"Open alerts", dt["open_alerts"], "number"},
		}, Columns: []Column{{"name", "Alerts by severity", "text"}, {"alerts", "Alerts", "number"}, {"with_ticket", "With a ticket", "number"}}, Rows: alerts})
	}
	if u.Can("billing.view") {
		rv, err := runRevenue(ctx, a, p.fresh("client"))
		if err != nil {
			return nil, err
		}
		rc, err := runRecurring(ctx, a, p.fresh(""))
		if err != nil {
			return nil, err
		}
		res.Sections = append(res.Sections, Section{Title: "Billing", Stats: []Stat{
			{"Invoiced", rv.Totals["invoiced"], "money"}, {"Collected", rv.Totals["collected"], "money"},
			{"Outstanding now", rv.Totals["outstanding"], "money"}, {"Monthly recurring", rc.Totals["monthly"], "money"},
		}})
	}
	if len(res.Sections) == 0 {
		return nil, httpx.Forbidden("your role has no access to the data in this report")
	}
	return res, nil
}
