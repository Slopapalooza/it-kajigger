package rmm

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

// BitLocker across the fleet: which Windows drives BitLocker can be turned on for, which it cannot yet (and why), and
// which are being encrypted. It reads the readiness each agent reports with its encryption inventory (bitlocker.go)
// and adds this server's checks, so a device listed as ready can be started from the list with the same request as
// from its Encryption tab.

// The list's views and the readiness states each one shows.
var bitlockerViews = map[string][]string{
	"ready":       {"ready"},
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

// GET /rmm/bitlocker/summary?client_id=: how many Windows drives are in each readiness state.
func (m *module) bitlockerSummary(w http.ResponseWriter, r *http.Request) error {
	where, args := bitlockerScope(r)
	rows, err := m.a.DB.Query(r.Context(), `select d.encryption->'readiness'->>'state', count(*) from devices d
		where `+strings.Join(where, " and ")+` group by 1`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := map[string]int64{"ready": 0, "blocked": 0, "protected": 0, "in_progress": 0, "pending_restart": 0}
	for rows.Next() {
		var state string
		var n int64
		if err := rows.Scan(&state, &n); err != nil {
			return err
		}
		if _, ok := out[state]; ok {
			out[state] = n
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpx.OK(w, out)
	return nil
}

// bitlockerJobBrief is the newest bitlocker_enable job of a listed device.
type bitlockerJobBrief struct {
	ID         int64      `json:"id"`
	Status     string     `json:"status"`
	Error      *string    `json:"error"`
	FinishedAt *time.Time `json:"finished_at"`
}

// GET /rmm/bitlocker/devices?view=ready|blocked|in_progress&q=&client_id=&limit=&offset=: Windows drives in one
// readiness state, online devices first. Each row carries the agent's readiness, this server's failed checks, whether
// BitLocker can be turned on now, and the newest attempt.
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
	args = append(args, states)
	where = append(where, "d.encryption->'readiness'->>'state' = any($"+strconv.Itoa(len(args))+")")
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
			d.encryption, d.encryption_at, j.id, j.status, j.error, j.finished_at
		from devices d left join clients c on c.id = d.client_id
		left join lateral (select id, status, error, finished_at from jobs where device_id = d.id and kind = '`+bitlockerJobKind+`'
			order by id desc limit 1) j on true`+cond+`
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
	}
	items := []*row{}
	for rows.Next() {
		var it row
		var raw []byte
		var jobID *int64
		var jobStatus *string
		var job bitlockerJobBrief
		if err := rows.Scan(&it.ID, &it.Name, &it.ClientID, &it.ClientName, &it.Online, &it.OSName, &it.AgentVersion, &raw, &it.ReportedAt,
			&jobID, &jobStatus, &job.Error, &job.FinishedAt); err != nil {
			return err
		}
		var doc encryptionDoc
		_ = json.Unmarshal(raw, &doc)
		it.Readiness = doc.Readiness
		if it.Readiness != nil {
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
		if jobID != nil && jobStatus != nil {
			job.ID, job.Status = *jobID, *jobStatus
			it.EnableJob = &job
		}
		items = append(items, &it)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	// This server's checks (online, agent able, recovery key storage, no job running) matter only where BitLocker
	// could be turned on; only the failed ones are returned, as the agent's checks already say what passed.
	for _, it := range items {
		it.ServerChecks = []readinessCheck{}
		if view == "in_progress" {
			continue
		}
		checks, err := m.bitlockerServerChecks(ctx, it.ID)
		if err != nil {
			return err
		}
		for _, c := range checks {
			if c.Status == "fail" {
				it.ServerChecks = append(it.ServerChecks, c)
			}
		}
		it.CanEnable = it.Readiness != nil && it.Readiness.Ready && len(it.ServerChecks) == 0
	}
	httpx.OK(w, map[string]any{"items": items, "total": total})
	return nil
}
