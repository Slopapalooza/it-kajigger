package core

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// modeView is what GET /settings/mode returns: the mode plus what the switch page needs to explain a change.
type modeView struct {
	Mode            string `json:"mode"`
	CompanyClientID int64  `json:"company_client_id"`
	// CompanyName is the company in single company mode; in MSP mode, the client that would become the company
	// (the only active one), or null when there is not exactly one.
	CompanyName *string `json:"company_name"`
	// ActiveClients counts clients that are not archived: single company mode needs at most one.
	ActiveClients int `json:"active_clients"`
	// BillingRecords counts invoices, quotes, agreements, and recurring invoices, which single company mode hides.
	BillingRecords int `json:"billing_records"`
}

func (m *module) modeView(ctx context.Context) (*modeView, error) {
	md := m.a.GetMode(ctx)
	v := &modeView{Mode: md.Mode, CompanyClientID: md.CompanyClientID}
	company := int64(0)
	if md.Single() {
		company = md.CompanyClientID
	}
	err := m.a.DB.QueryRow(ctx, `select
		(select count(*) from clients where archived_at is null),
		(select count(*) from invoices) + (select count(*) from quotes) + (select count(*) from agreements) + (select count(*) from recurring_invoices),
		case when $1 > 0 then (select name from clients where id = $1)
			else (select min(name) from clients where archived_at is null having count(*) = 1) end`, company).Scan(&v.ActiveClients, &v.BillingRecords, &v.CompanyName)
	return v, err
}

// GET /settings/mode
func (m *module) getMode(w http.ResponseWriter, r *http.Request) error {
	v, err := m.modeView(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

// PUT /settings/mode {"mode": "single"|"msp"}. Switching to MSP mode always works and changes no data. Switching to
// single company mode needs at most one active client: that client becomes the company (with none, one is created
// from the company name). Billing records stay in the database, hidden until MSP mode is back.
func (m *module) putMode(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Mode string `json:"mode"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Mode != app.ModeSingle && in.Mode != app.ModeMSP {
		return httpx.BadRequest(`mode must be "single" or "msp"`)
	}
	ctx := r.Context()
	cur := m.a.GetMode(ctx)
	next := app.Mode{Mode: in.Mode, CompanyClientID: cur.CompanyClientID}
	if in.Mode == app.ModeSingle {
		id, err := m.companyFor(ctx)
		if err != nil {
			return err
		}
		next.CompanyClientID = id
	}
	if err := m.a.SaveMode(ctx, next); err != nil {
		return err
	}
	if cur.Mode != next.Mode {
		label := map[string]string{app.ModeSingle: "single company mode", app.ModeMSP: "MSP mode"}[next.Mode]
		m.a.Audit(r, "update", "setting", "mode", next.CompanyClientID, "Switched to "+label)
	}
	v, err := m.modeView(ctx)
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

// companyFor picks the client that becomes the company: the only active client, or a new one named after the
// company when there is none. More than one active client is refused: their records would mix into one company.
func (m *module) companyFor(ctx context.Context) (int64, error) {
	rows, err := m.a.DB.Query(ctx, `select id from clients where archived_at is null order by id limit 2`)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, err
	}
	switch len(ids) {
	case 1:
		return ids[0], nil
	case 0:
		return m.createCompany(ctx)
	}
	var n int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from clients where archived_at is null`).Scan(&n); err != nil {
		return 0, err
	}
	return 0, &httpx.Error{Status: http.StatusConflict, Code: "too_many_clients",
		Message: "single company mode needs exactly one active client, and there are " + itoa(n) + "; archive the others first"}
}

// createCompany adds the client that is the company, named after the company setting.
func (m *module) createCompany(ctx context.Context) (int64, error) {
	var company map[string]any
	if _, err := m.a.GetSetting(ctx, "company", &company); err != nil {
		return 0, err
	}
	name, _ := company["name"].(string)
	if name = strings.TrimSpace(name); name == "" {
		name = "My company"
	}
	var id int64
	// Device approval as for any new client (the client_defaults setting, review B-01).
	err := m.a.DB.QueryRow(ctx, `insert into clients(name, device_approval)
		values($1, coalesce((select value ->> 'device_approval' from settings where key = 'client_defaults'), 'manual')) returning id`, name).Scan(&id)
	return id, err
}

// singleCompanyClients refuses, in single company mode, the client changes that would add a second company or
// remove the one there is: creating, archiving or deleting, and restoring an archived client.
func (m *module) singleCompanyClients(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || !m.a.SingleCompany(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		path := strings.TrimSuffix(chi.RouteContext(r.Context()).RoutePath, "/")
		refused := ""
		switch {
		case r.Method == http.MethodPost && path == "":
			refused = "single company mode has one company; switch to MSP mode in Administration › Settings › Operating mode to add clients"
		case r.Method == http.MethodDelete && isClientRoot(path):
			refused = "the company cannot be archived or deleted in single company mode"
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/restore") && isClientRoot(strings.TrimSuffix(path, "/restore")):
			refused = "single company mode has one company; switch to MSP mode in Administration › Settings › Operating mode to restore other clients"
		}
		if refused != "" {
			httpx.Fail(w, r, &httpx.Error{Status: http.StatusConflict, Code: "single_company", Message: refused})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isClientRoot reports whether a path inside /clients is "/{id}".
func isClientRoot(path string) bool {
	rest, ok := strings.CutPrefix(path, "/")
	if !ok || rest == "" || strings.Contains(rest, "/") {
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// setupMode applies the mode chosen in first-run setup ("" keeps MSP mode).
func (m *module) setupMode(ctx context.Context, mode string) error {
	if mode != app.ModeSingle {
		return nil
	}
	id, err := m.companyFor(ctx)
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return nil // clients already exist (a restored database): stay in MSP mode
		}
		return err
	}
	return m.a.SaveMode(ctx, app.Mode{Mode: app.ModeSingle, CompanyClientID: id})
}
