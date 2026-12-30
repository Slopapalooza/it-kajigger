package rmm

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

// BitLocker across the fleet: which Windows drives BitLocker can be turned on for or resumed, which it cannot yet (and
// why), and which are being encrypted. It reads the readiness each agent reports with its encryption inventory
// (bitlocker.go) and adds this server's checks, so a device listed as ready can be started from the list with the same
// request as from its Encryption tab.

// The list's views and the readiness states each one shows (bitlockerStateSQL). A drive whose protection is suspended
// is with the ready ones: it can be resumed from the list.
var bitlockerViews = map[string][]string{
	"ready":       {"ready", "suspended"},
	"blocked":     {"blocked"},
	"in_progress": {"in_progress", "pending_restart"},
}

// bitlockerScope is the part of the WHERE clause both endpoints share: approved devices whose agent reported
// readiness, in the caller's clients, optionally one client.
func bitlockerScope(r *http.Request) ([]string, []any) {
	where, args := []string{"d.approval = 'approved'", "d.encryption ? 'readiness'"}, []any{}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		args = append(args, v)
		where = append(where, "d.client_id = $"+strconv.Itoa(len(args)))
	}
	where = append(where, access.FilterArgs(r, "d.client_id", &args, false))
	return where, args
}

// bitlockerReasonID is what a readiness check's id looks like (tpm, secure_boot, group_policy).
var bitlockerReasonID = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// bitlockerFilters adds the list's filters to where: role (workstation | server), device_type (laptop | desktop |
// server | vm, as the device's icon shows it), online (true | false), and, unless skip names it, reason (the id of an
// agent check that fails; a comma list matches any of them). skip leaves out the filters a count must ignore.
func bitlockerFilters(r *http.Request, where []string, args []any, skip ...string) ([]string, []any, error) {
	q := r.URL.Query()
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	skipped := func(k string) bool { return slices.Contains(skip, k) }
	if v := q.Get("role"); v != "" && !skipped("role") {
		if v != "workstation" && v != "server" {
			return nil, nil, httpx.BadRequest("role must be workstation or server")
		}
		add("d.role = ?", v)
	}
	if v := q.Get("device_type"); v != "" && !skipped("device_type") {
		if !deviceTypes[v] {
			return nil, nil, httpx.BadRequest("device_type must be laptop, desktop, tablet, server, or vm")
		}
		add(deviceTypeSQL+" = ?", v)
	}
	if v := q.Get("online"); v != "" && !skipped("online") {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return nil, nil, httpx.BadRequest("online must be true or false")
		}
		add("d.online = ?", on)
	}
	if v := q.Get("reason"); v != "" && !skipped("reason") {
		ids := strings.Split(v, ",")
		for _, id := range ids {
			if !bitlockerReasonID.MatchString(id) {
				return nil, nil, httpx.BadRequest("reason must be the id of a readiness check, such as tpm")
			}
		}
		add(`exists (select 1 from jsonb_array_elements(case when jsonb_typeof(d.encryption->'readiness'->'checks') = 'array'
			then d.encryption->'readiness'->'checks' else '[]' end) c where c->>'status' = 'fail' and c->>'id' = any(?))`, ids)
	}
	return where, args, nil
}

// bitlockerReason is one reason drives are not ready: an agent check that fails, with how many drives it stops.
type bitlockerReason struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Devices int64  `json:"devices"`
}

// GET /rmm/bitlocker/summary?client_id=&role=&device_type=&online=: how many Windows drives are in each readiness
// state, with the list's filters (reason aside: it narrows the Not ready view only). servers counts the servers'
// drives in each state whatever the role filter says, so a list that hides servers can say how many it hides.
// reasons are the agent checks that fail on the drives that are not ready, most drives first.
func (m *module) bitlockerSummary(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	counts := func(skip ...string) (map[string]int64, error) {
		where, args := bitlockerScope(r)
		where, args, err := bitlockerFilters(r, where, args, append(skip, "reason")...)
		if err != nil {
			return nil, err
		}
		if slices.Contains(skip, "role") {
			where = append(where, "d.role = 'server'")
		}
		rows, err := m.a.DB.Query(ctx, `select `+bitlockerStateSQL+`, count(*) from devices d
			where `+strings.Join(where, " and ")+` group by 1`, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string]int64{"ready": 0, "suspended": 0, "blocked": 0, "protected": 0, "in_progress": 0, "pending_restart": 0}
		for rows.Next() {
			var state string
			var n int64
			if err := rows.Scan(&state, &n); err != nil {
				return nil, err
			}
			if _, ok := out[state]; ok {
				out[state] = n
			}
		}
		return out, rows.Err()
	}
	all, err := counts()
	if err != nil {
		return err
	}
	servers, err := counts("role")
	if err != nil {
		return err
	}
	where, args := bitlockerScope(r)
	if where, args, err = bitlockerFilters(r, where, args, "reason"); err != nil {
		return err
	}
	rows, err := m.a.DB.Query(ctx, `select c->>'id', coalesce(max(nullif(c->>'label', '')), c->>'id'), count(distinct d.id) from devices d
			cross join lateral jsonb_array_elements(case when jsonb_typeof(d.encryption->'readiness'->'checks') = 'array'
				then d.encryption->'readiness'->'checks' else '[]' end) c
		where `+strings.Join(where, " and ")+` and `+bitlockerStateSQL+` = 'blocked' and c->>'status' = 'fail' and c->>'id' <> ''
		group by 1 order by 3 desc, 2`, args...)
	if err != nil {
		return err
	}
	reasons, err := pgx.CollectRows(rows, pgx.RowToStructByPos[bitlockerReason])
	if err != nil {
		return err
	}
	out := map[string]any{"servers": servers, "reasons": reasons}
	for k, v := range all {
		out[k] = v
	}
	httpx.OK(w, out)
	return nil
}

// bitlockerJobBrief is the newest bitlocker_enable or bitlocker_resume job of a listed device.
type bitlockerJobBrief struct {
	ID         int64      `json:"id"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	Error      *string    `json:"error"`
	FinishedAt *time.Time `json:"finished_at"`
}

// GET /rmm/bitlocker/devices?view=ready|blocked|in_progress&q=&client_id=&role=&device_type=&online=&reason=&limit=&offset=:
// Windows drives in one readiness state, online devices first (filters as bitlockerFilters reads them). Each row
// carries the readiness, this server's checks that did not pass, whether BitLocker can be turned on or resumed (now, or
// when an offline device is back), and the newest attempt.
func (m *module) listBitLockerDevices(w http.ResponseWriter, r *http.Request) error {
	view := r.URL.Query().Get("view")
	if view == "" {
		view = "ready"
	}
	states, ok := bitlockerViews[view]
	if !ok {
		return httpx.BadRequest("view must be ready, blocked, or in_progress")
	}
	where, args := bitlockerScope(r)
	where, args, err := bitlockerFilters(r, where, args)
	if err != nil {
		return err
	}
	args = append(args, states)
	where = append(where, bitlockerStateSQL+" = any($"+strconv.Itoa(len(args))+")")
	if v := strings.TrimSpace(r.URL.Query().Get("q")); v != "" {
		args = append(args, v)
		n := "$" + strconv.Itoa(len(args))
		where = append(where, "(d.hostname ilike '%' || "+n+" || '%' or d.display_name ilike '%' || "+n+" || '%' or d.serial ilike '%' || "+n+
			" || '%' or c.name ilike '%' || "+n+" || '%')")
	}
	cond := " where " + strings.Join(where, " and ")
	ctx := r.Context()
	var total int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) from devices d left join clients c on c.id = d.client_id`+cond, args...).Scan(&total); err != nil {
		return err
	}
	rows, err := m.a.DB.Query(ctx, `select d.id, coalesce(d.display_name, d.hostname), d.client_id, c.name, d.online, d.os_name, d.agent_version,
			d.encryption, d.encryption_at, j.id, j.kind, j.status, j.error, j.finished_at
		from devices d left join clients c on c.id = d.client_id
		left join lateral (select id, kind, status, error, finished_at from jobs
			where device_id = d.id and kind in ('`+bitlockerJobKind+`', '`+bitlockerResumeJob+`') order by id desc limit 1) j on true`+cond+`
		order by d.online desc, lower(coalesce(d.display_name, d.hostname)), d.id
		limit `+strconv.Itoa(httpx.QInt(r, "limit", 25, 1, 100))+` offset `+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		ID                 int64                `json:"id"`
		Name               string               `json:"name"`
		ClientID           int64                `json:"client_id"`
		ClientName         *string              `json:"client_name"`
		Online             bool                 `json:"online"`
		OSName             *string              `json:"os_name"`
		AgentVersion       *string              `json:"agent_version"`
		ReportedAt         *time.Time           `json:"reported_at"`
		Readiness          *encryptionReadiness `json:"readiness"`
		Volume             *encryptionVolume    `json:"volume"`
		EncryptedByWindows *string              `json:"encrypted_by_windows"`
		ServerChecks       []readinessCheck     `json:"server_checks"`
		CanEnable          bool                 `json:"can_enable"`
		EnableJob          *bitlockerJobBrief   `json:"enable_job"`
		resume             bool                 // the drive's protection is suspended
		passed             bool                 // the agent's part: every check passed, or the drive is suspended
	}
	items := []*row{}
	for rows.Next() {
		var it row
		var raw []byte
		var jobID *int64
		var jobKind, jobStatus *string
		var job bitlockerJobBrief
		if err := rows.Scan(&it.ID, &it.Name, &it.ClientID, &it.ClientName, &it.Online, &it.OSName, &it.AgentVersion, &raw, &it.ReportedAt,
			&jobID, &jobKind, &jobStatus, &job.Error, &job.FinishedAt); err != nil {
			return err
		}
		var doc encryptionDoc
		_ = json.Unmarshal(raw, &doc)
		it.Readiness, it.resume = doc.shownReadiness(), doc.suspended()
		if it.Readiness != nil {
			it.passed = doc.Readiness.Ready || it.resume
			for _, v := range doc.Volumes {
				if strings.EqualFold(v.MountPoint, it.Readiness.MountPoint) {
					it.Volume = &v
					break
				}
			}
			if v, ok := encryptedByWindows(doc.Volumes, it.Readiness.MountPoint); ok {
				it.EncryptedByWindows = &v.Method
			}
		}
		if jobID != nil && jobKind != nil && jobStatus != nil {
			job.ID, job.Kind, job.Status = *jobID, *jobKind, *jobStatus
			it.EnableJob = &job
		}
		items = append(items, &it)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	// This server's checks (agent able, recovery key storage, no job running) matter only where BitLocker could be
	// turned on. The ones that passed are left out, as the agent's checks already say what passed; an offline device is
	// no failure, and its line says that the request is queued.
	for _, it := range items {
		it.ServerChecks = []readinessCheck{}
		if view == "in_progress" {
			continue
		}
		checks, err := m.bitlockerServerChecks(ctx, it.ID, it.resume, true)
		if err != nil {
			return err
		}
		for _, c := range checks {
			if c.Status != "pass" {
				it.ServerChecks = append(it.ServerChecks, c)
			}
		}
		it.CanEnable = it.passed && firstFailure(checks) == nil
	}
	httpx.OK(w, map[string]any{"items": items, "total": total})
	return nil
}
