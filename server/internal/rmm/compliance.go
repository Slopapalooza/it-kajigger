package rmm

// The compliance pages: which devices meet the security requirements (internal/compliance), what each one lacks, and the
// devices a technician excused.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/compliance"
	"kajigger/internal/httpx"
)

// complianceScope limits devices to the technician's clients, and to client_id when given.
func complianceScope(r *http.Request) (string, []any) {
	var args []any
	where := access.FilterArgs(r, "d.client_id", &args, false)
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		args = append(args, v)
		where += " and d.client_id = $" + strconv.Itoa(len(args))
	}
	return where, args
}

func (m *module) loadCompliance(r *http.Request) (compliance.Settings, []compliance.Device, error) {
	s, err := compliance.LoadSettings(r.Context(), m.a)
	if err != nil {
		return s, nil, err
	}
	where, args := complianceScope(r)
	list, err := compliance.Load(r.Context(), m.a, s, where, args)
	return s, list, err
}

// complianceChecks lists the checks with whether each counts, and extra fields.
func complianceChecks(s compliance.Settings, extra func(id string, row map[string]any)) []map[string]any {
	out := []map[string]any{}
	for _, c := range compliance.Checks {
		row := map[string]any{"id": c.ID, "label": c.Label, "requirement": c.Requirement, "counted": s.Checks[c.ID]}
		if extra != nil {
			extra(c.ID, row)
		}
		out = append(out, row)
	}
	return out
}

// GET /rmm/compliance/summary?client_id=
func (m *module) complianceSummary(w http.ResponseWriter, r *http.Request) error {
	s, list, err := m.loadCompliance(r)
	if err != nil {
		return err
	}
	t := compliance.Count(list)
	httpx.OK(w, map[string]any{"devices": map[string]int{"total": t.Total, "pass": t.Pass, "fail": t.Fail, "unknown": t.Unknown},
		"checks": complianceChecks(s, func(id string, row map[string]any) {
			for state, n := range t.Checks[id] {
				row[state] = n
			}
		}), "settings": s})
	return nil
}

// GET /rmm/compliance/devices?client_id=&state=&check=&q=&limit=&offset=
//
// state is a device's state (pass, fail, unknown), or with check the state of that check (excepted and not_applicable too).
func (m *module) complianceDevices(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	state, check, text := q.Get("state"), q.Get("check"), strings.ToLower(strings.TrimSpace(q.Get("q")))
	if check != "" && !compliance.Known(check) {
		return httpx.BadRequest("check must be the id of a compliance check, such as encryption")
	}
	switch state {
	case "", compliance.Pass, compliance.Fail, compliance.Unknown:
	case compliance.Excepted, compliance.NotApplicable:
		if check == "" {
			return httpx.BadRequest("state " + state + " needs a check")
		}
	default:
		return httpx.BadRequest("state must be pass, fail, unknown, excepted, or not_applicable")
	}
	_, list, err := m.loadCompliance(r)
	if err != nil {
		return err
	}
	items := []compliance.Device{}
	for _, d := range list {
		if text != "" && !strings.Contains(strings.ToLower(d.Name), text) && !strings.Contains(strings.ToLower(d.ClientName), text) {
			continue
		}
		have := d.State
		if check != "" {
			have = d.Results[check].State
		}
		if state != "" && have != state {
			continue
		}
		items = append(items, d)
	}
	total := len(items)
	offset, limit := httpx.QInt(r, "offset", 0, 0, 1<<30), httpx.QInt(r, "limit", 100, 1, 1000)
	offset = min(offset, total)
	httpx.OK(w, httpx.List{Items: items[offset:min(total, offset+limit)], Total: int64(total)})
	return nil
}

// GET /rmm/devices/{id}/compliance. reported is false for a device the checks are not for (not approved, or not Windows).
func (m *module) deviceCompliance(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if _, err := m.deviceBrief(r.Context(), id); err != nil {
		return err
	}
	return m.writeDeviceCompliance(w, r, id)
}

func (m *module) writeDeviceCompliance(w http.ResponseWriter, r *http.Request, id int64) error {
	s, err := compliance.LoadSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	list, err := compliance.Load(r.Context(), m.a, s, "d.id = $1", []any{id})
	if err != nil {
		return err
	}
	if len(list) == 0 {
		httpx.OK(w, map[string]any{"checked": false, "state": nil, "checks": []any{}})
		return nil
	}
	d := list[0]
	httpx.OK(w, map[string]any{"checked": true, "state": d.State, "checks": complianceChecks(s, func(id string, row map[string]any) {
		res := d.Results[id]
		row["state"], row["detail"], row["fix"], row["exception"], row["ended_exception"] = res.State, res.Detail, res.Fix, nil, nil
		if x, ok := d.Exceptions[id]; ok {
			row["exception"] = x
		}
		if x, ok := d.Ended[id]; ok {
			row["ended_exception"] = x
		}
		if len(res.Excused) > 0 {
			row["excused"] = res.Excused
		}
	})})
	return nil
}

// complianceCheckOf reads the check a path names.
func complianceCheckOf(r *http.Request) (compliance.Check, error) {
	id := chi.URLParam(r, "check")
	for _, c := range compliance.Checks {
		if c.ID == id {
			return c, nil
		}
	}
	return compliance.Check{}, httpx.NotFound("compliance check")
}

// PUT /rmm/devices/{id}/compliance/{check}/exception {reason, until?}: the device is excused from the check through that
// day, or until the exception is removed. A last day of today is refused: the device would fail again tomorrow, which
// nobody means who excuses it.
func (m *module) putComplianceException(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	check, err := complianceCheckOf(r)
	if err != nil {
		return err
	}
	var in struct {
		Reason string  `json:"reason"`
		Until  *string `json:"until"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || utf8Len(in.Reason) > 500 || hasControl(in.Reason) {
		return httpx.BadRequest("reason: say why, in 1 to 500 characters on one line")
	}
	if in.Until != nil && *in.Until == "" {
		in.Until = nil
	}
	if in.Until != nil {
		if _, err := time.Parse("2006-01-02", *in.Until); err != nil {
			return httpx.BadRequest("until is a date like 2027-03-31")
		}
	}
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	var stored bool
	err = m.a.DB.QueryRow(ctx, `insert into compliance_exceptions(device_id, check_id, reason, until, created_by)
		select $1, $2, $3, $4::text::date, nullif($5, 0) where $4::text is null or $4::text::date > current_date
		on conflict (device_id, check_id) do update set reason = excluded.reason, until = excluded.until, created_by = excluded.created_by, created_at = now()
		returning true`, id, check.ID, in.Reason, in.Until, userIDOf(r)).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.BadRequest("until is the last day the device is excused, so it must be after today. Leave it empty for no end.")
	}
	if err != nil {
		return err
	}
	summary := "Excused " + dev.Name + " from the compliance check " + check.Label
	if in.Until != nil {
		summary += " until " + *in.Until
	}
	m.a.Audit(r, "except", "device", id, dev.ClientID, summary+": "+in.Reason)
	return m.writeDeviceCompliance(w, r, id)
}

// DELETE /rmm/devices/{id}/compliance/{check}/exception
func (m *module) deleteComplianceException(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	check, err := complianceCheckOf(r)
	if err != nil {
		return err
	}
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	tag, err := m.a.DB.Exec(ctx, `delete from compliance_exceptions where device_id = $1 and check_id = $2`, id, check.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound("exception")
	}
	m.a.Audit(r, "unexcept", "device", id, dev.ClientID, "Ended the exception of "+dev.Name+" from the compliance check "+check.Label)
	return m.writeDeviceCompliance(w, r, id)
}

// GET /rmm/compliance/settings
func (m *module) getComplianceSettings(w http.ResponseWriter, r *http.Request) error {
	s, err := compliance.LoadSettings(r.Context(), m.a)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"settings": s, "defaults": compliance.Defaults(), "checks": complianceChecks(s, nil)})
	return nil
}

// PUT /rmm/compliance/settings: administrators. Fields left out keep their value.
func (m *module) putComplianceSettings(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	s, err := compliance.LoadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	// Decoded over the current settings: a field left out stays, and checks merge by id.
	if err := httpx.Decode(r, &s); err != nil {
		return err
	}
	if err := s.Check(); err != nil {
		return err
	}
	if err := m.a.SetSetting(ctx, compliance.SettingKey, s); err != nil {
		return err
	}
	var on []string
	for _, c := range compliance.Checks {
		if s.Checks[c.ID] {
			on = append(on, c.Label)
		}
	}
	m.a.Audit(r, "update", "setting", compliance.SettingKey, 0, "Compliance requirements: "+strings.Join(on, ", ")+
		"; encryption for "+s.EncryptionFor+", updates within "+strconv.Itoa(s.UpdateDays)+" days, definitions within "+strconv.Itoa(s.SignatureDays)+
		" days, devices online within "+strconv.Itoa(s.StaleDays)+" days")
	return m.getComplianceSettings(w, r)
}
