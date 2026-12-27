package rmm

// Windows updates that fail to install: what is recorded about them, and what the device's page shows.
//
// A patch_install job says how its own installs ended (applyPatchResults). Every scan of an agent that can say so adds what
// happened outside such a job: a new version of Windows installs during the restart that follows, and Windows installs
// updates by itself too. The cause is worked out when it is read (update_causes.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/httpx"
)

// sameFailure is how far the end of an install and Windows' own record of its failure lie apart at most.
const sameFailure = 2 * time.Minute

// clearFailureSQL forgets why an update failed.
const clearFailureSQL = `failure_code = null, failure_evidence = null, failure_at = null, failure_times = null, failure_first_at = null`

var updateCodeForm = regexp.MustCompile(`^0X[0-9A-F]{8}$`)

// updateCode is an error code as people look it up, 0xC19001E1, from that or from the signed number older agents send. Empty
// when there is none.
func updateCode(v any) string {
	switch v := v.(type) {
	case string:
		if c := strings.ToUpper(strings.TrimSpace(v)); updateCodeForm.MatchString(c) && c != "0X00000000" {
			return "0x" + c[2:]
		}
	case float64:
		if n := int64(v); n != 0 && float64(n) == v {
			return fmt.Sprintf("0x%08X", uint32(n))
		}
	}
	return ""
}

// installError is the reason stored for a failed install.
func installError(code string) string {
	if code == "" {
		return "Installation failed"
	}
	return "Installation failed (" + code + ")"
}

// updateFailure is one of the failures in a device's report.
type updateFailure struct {
	UpdateID string
	Code     string
	At       time.Time // device clock
	Times    int
	FirstAt  *time.Time
	Evidence []byte // as stored; nil when the device found nothing
}

func parseDeviceTime(s *string) *time.Time {
	if s = validTimestamp(s); s == nil {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, *s)
	if err != nil {
		return nil
	}
	return &t
}

// readFailures reads the failures in a report. One that cannot be read is left out; the rest of the report counts.
func readFailures(raw []json.RawMessage) []updateFailure {
	var out []updateFailure
	for _, r := range raw {
		var in struct {
			UpdateID      string          `json:"update_id"`
			Code          *string         `json:"code"`
			FailedAt      *string         `json:"failed_at"`
			Times         int             `json:"times"`
			FirstFailedAt *string         `json:"first_failed_at"`
			Evidence      json.RawMessage `json:"evidence"`
		}
		if json.Unmarshal(r, &in) != nil || in.UpdateID == "" || len(in.UpdateID) > 200 {
			continue
		}
		at := parseDeviceTime(in.FailedAt)
		if at == nil {
			continue
		}
		out = append(out, updateFailure{UpdateID: in.UpdateID, Code: updateCode(deref(in.Code)), At: *at, Times: min(max(in.Times, 1), 100_000),
			FirstAt: parseDeviceTime(in.FirstFailedAt), Evidence: cleanEvidence(in.Evidence)})
	}
	return out
}

// cleanEvidence makes what a device found fit to store: only what is known, no longer than any real value, and without
// characters PostgreSQL refuses.
func cleanEvidence(raw json.RawMessage) []byte {
	var e updateEvidence
	if len(raw) == 0 || json.Unmarshal(raw, &e) != nil {
		return nil
	}
	text := func(s string, n int) string {
		return clipText(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), ""), n)
	}
	list := func(in []string, n, each int) []string {
		var out []string
		for _, s := range in {
			if s = text(s, each); s != "" && len(out) < n {
				out = append(out, s)
			}
		}
		return out
	}
	e.SetupResult, e.Hold, e.Note = updateCode(e.SetupResult), text(e.Hold, 100), text(e.Note, 500)
	e.BlockingApps, e.BlockingDrivers, e.Log = list(e.BlockingApps, 20, 300), list(e.BlockingDrivers, 20, 300), list(e.Log, 20, 500)
	if o := e.ServiceOff; o != nil {
		if at := parseDeviceTime(&o.At); at != nil {
			o.At, o.Times = at.UTC().Format(time.RFC3339), min(max(o.Times, 1), 100_000)
		} else {
			e.ServiceOff = nil
		}
	}
	if d := e.SetupDiag; d != nil {
		d.Rule, d.Failure, d.Details, d.Advice = text(d.Rule, 200), text(d.Failure, 2000), text(d.Details, 2000), text(d.Advice, 2000)
		if d.Rule == "" {
			e.SetupDiag = nil
		}
	}
	out, err := json.Marshal(e)
	if err != nil || string(out) == "{}" {
		return nil
	}
	return out
}

// settleRestarts looks at the updates that were installed and waited for a restart, once the device has restarted: one it
// still lists did not finish. Runs before the report's updates are stored, so those keep who approved them.
func settleRestarts(ctx context.Context, tx pgx.Tx, deviceID int64, booted *time.Time, listed []string, complete bool, failures []updateFailure) error {
	if booted == nil {
		return nil // an agent that does not say so; the update counts as installed until it is listed again
	}
	rows, err := tx.Query(ctx, `select id, update_id, result_at from device_patches where device_id = $1 and kind = 'os' and status = 'installed'
		and await_restart and result_at < $2 and update_id = any($3)`, deviceID, *booted, listed)
	if err != nil {
		return err
	}
	type waiting struct {
		id     int64
		update string
		at     time.Time
	}
	back, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (w waiting, err error) { return w, r.Scan(&w.id, &w.update, &w.at) })
	if err != nil {
		return err
	}
	for _, w := range back {
		reason, at := cameBackError, *booted
		for _, f := range failures {
			if f.UpdateID == w.update && f.At.After(w.at.Add(sameFailure)) {
				if reason = installError(f.Code); f.At.After(at) {
					at = f.At
				}
			}
		}
		if _, err := tx.Exec(ctx, `update device_patches set `+failedRetrySQL+`, error = $2, result_at = $3, await_restart = false, installed_at = null,
			updated_at = now() where id = $1`, w.id, reason, at); err != nil {
			return err
		}
	}
	if !complete {
		return nil
	}
	_, err = tx.Exec(ctx, `update device_patches set await_restart = false where device_id = $1 and await_restart and result_at < $2`, deviceID, *booted)
	return err
}

// recordFailures stores what a report says about updates that failed. It never makes a decision: an update nobody approved
// stays pending although Windows tried it, since the install windows try failed ones again. An approved one counts as failed
// when it failed after the last install we know of: approving it again starts over, and the old failure does not come back.
func recordFailures(ctx context.Context, tx pgx.Tx, deviceID int64, failures []updateFailure) error {
	ids := []string{}
	for _, f := range failures {
		ids = append(ids, f.UpdateID)
		if _, err := tx.Exec(ctx, `update device_patches set failure_code = nullif($3, ''), failure_at = $4, failure_times = $5, failure_first_at = $6,
				failure_evidence = $7::text::jsonb
			where device_id = $1 and kind = 'os' and update_id = $2 and not (status = 'installed' and result_at >= $4)`,
			deviceID, f.UpdateID, f.Code, f.At, f.Times, f.FirstAt, nullBytes(f.Evidence)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update device_patches set `+failedRetrySQL+`, error = $3, result_at = $4, await_restart = false, installed_at = null, updated_at = now()
			where device_id = $1 and kind = 'os' and update_id = $2 and status in ('approved', 'installed') and result_at + make_interval(secs => $5) < $4`,
			deviceID, f.UpdateID, installError(f.Code), f.At, sameFailure.Seconds()); err != nil {
			return err
		}
		// Someone else tried a failed one again: the new reason counts, and it is not one of our tries.
		if _, err := tx.Exec(ctx, `update device_patches set error = $3, result_at = $4, updated_at = now()
			where device_id = $1 and kind = 'os' and update_id = $2 and status = 'failed' and result_at + make_interval(secs => $5) < $4`,
			deviceID, f.UpdateID, installError(f.Code), f.At, sameFailure.Seconds()); err != nil {
			return err
		}
	}
	// Windows no longer has a failure of these on record.
	_, err := tx.Exec(ctx, `update device_patches set `+clearFailureSQL+` where device_id = $1 and kind = 'os' and failure_at is not null
		and status in ('pending', 'approved', 'rejected') and not (update_id = any($2))`, deviceID, ids)
	return err
}

// failingUpdate is an update that fails on a device, as its page shows it.
type failingUpdate struct {
	ID         int64          `json:"id"`
	UpdateID   string         `json:"update_id"`
	KB         string         `json:"kb,omitempty"`
	Title      string         `json:"title"`
	Status     string         `json:"status"`
	Error      string         `json:"error,omitempty"`
	Code       string         `json:"code,omitempty"`
	FailedAt   *time.Time     `json:"failed_at"`
	Times      int            `json:"times"`
	RetryAfter *time.Time     `json:"retry_after"`
	Cause      updateCause    `json:"cause"`
	Evidence   updateEvidence `json:"evidence"`
	Repairs    []updateRepair `json:"repairs"` // the last 30 days, newest first
	// Helpless is set when repairs were done and it failed again afterwards.
	Helpless bool `json:"repairs_did_not_help"`

	lastFailed *time.Time // server clock
}

const failingSQL = `select p.id, p.update_id, coalesce(p.kb, ''), p.title, p.status, coalesce(p.error, ''), coalesce(p.failure_code, ''),
		coalesce(p.failure_at, p.last_failed_at), greatest(coalesce(p.failure_times, 0), p.failed_tries), p.retry_after, p.last_failed_at,
		coalesce(p.failure_evidence, '{}'), lower(coalesce(p.category, '')) like '%upgrade%', d.last_boot_at
	from device_patches p join devices d on d.id = p.device_id
	where p.kind = 'os' and (p.status = 'failed' or (p.status in ('pending', 'approved') and p.failure_at is not null)) and `

// readFailing reads failing Windows updates with their causes. cond is a constant, with $1 for arg.
func (m *module) readFailing(ctx context.Context, cond string, arg any) ([]failingUpdate, error) {
	rows, err := m.a.DB.Query(ctx, failingSQL+cond+` order by p.status <> 'failed', p.title, p.id`, arg)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (u failingUpdate, err error) {
		var evidence []byte
		f := failureFacts{}
		if err = r.Scan(&u.ID, &u.UpdateID, &u.KB, &u.Title, &u.Status, &u.Error, &u.Code, &u.FailedAt, &u.Times, &u.RetryAfter, &u.lastFailed,
			&evidence, &f.Feature, &f.LastBoot); err != nil {
			return u, err
		}
		_ = json.Unmarshal(evidence, &u.Evidence)
		f.Code, f.Error, f.FailedAt, f.Evidence = u.Code, u.Error, u.FailedAt, u.Evidence
		u.Cause = causeOf(f, now)
		return u, nil
	})
}

// addCauses gives the rows of a patch list the cause of their failure, and takes out what only the server works with.
func (m *module) addCauses(ctx context.Context, items []map[string]any) error {
	ids, byID := []int64{}, map[int64]map[string]any{}
	for _, it := range items {
		for _, k := range []string{"failure_evidence", "failure_at", "failure_times", "failure_first_at", "result_at", "await_restart"} {
			delete(it, k)
		}
		if id, ok := it["id"].(int64); ok {
			ids, byID[id] = append(ids, id), it
		}
	}
	list, err := m.readFailing(ctx, "p.id = any($1)", ids)
	for _, u := range list {
		byID[u.ID]["cause"] = u.Cause
	}
	return err
}

// failingUpdates lists the Windows updates that fail on a device, with their causes and repairs.
func (m *module) failingUpdates(ctx context.Context, deviceID int64) ([]failingUpdate, error) {
	list, err := m.readFailing(ctx, "p.device_id = $1", deviceID)
	if err != nil {
		return nil, err
	}
	repairs, err := m.recentRepairs(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	for i := range list {
		u := &list[i]
		u.Repairs = []updateRepair{}
		for _, r := range repairs {
			if r.UpdateID != u.UpdateID {
				continue
			}
			u.Repairs = append(u.Repairs, r)
			if r.Status == "success" && r.FinishedAt != nil && u.lastFailed != nil && u.lastFailed.After(*r.FinishedAt) {
				u.Helpless = true
			}
		}
	}
	return list, nil
}

// GET /rmm/devices/{id}/update-failures: the Windows updates that fail on the device, why, and what can be done.
func (m *module) deviceUpdateFailures(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if _, err := m.deviceBrief(r.Context(), id); err != nil {
		return err
	}
	list, err := m.failingUpdates(r.Context(), id)
	if err != nil {
		return err
	}
	if list == nil {
		list = []failingUpdate{}
	}
	active, err := m.activeRepair(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": list, "total": len(list), "repair_blocked": m.repairBlocked(id), "active_repair": active})
	return nil
}
