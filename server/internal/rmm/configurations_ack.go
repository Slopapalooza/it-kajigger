package rmm

// Acknowledged failures: a technician who knows that a part cannot apply on a device (BitLocker without a TPM) says so
// once. The part then shows as acknowledged, not failed, until it fails for another reason. New revisions do not change
// that. Once the part applies, the acknowledgment is gone: failing after that is news again.
//
// An acknowledged failure still counts against the device's compliance, unless the technician excused it as well. The
// excuse covers the same reasons and ends with the acknowledgment.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

const (
	cfgAckNoteMax = 500
	// cfgAckReasonsMax is how many reasons one acknowledgment remembers. A report holds at most 200 keys and 100 users.
	cfgAckReasonsMax = 1000
)

// cfgAck is a technician's acknowledgment of a part's failure on a device.
type cfgAck struct {
	Reasons []string
	Excused []string // those of Reasons that do not count against compliance either
	Note    string
	At      time.Time
	By      *string
}

// covers reports whether every one of the reasons was acknowledged.
func (a *cfgAck) covers(reasons []string) bool {
	return a != nil && coversAll(a.Reasons, reasons)
}

// excuses reports whether every one of the reasons was excused from compliance.
func (a *cfgAck) excuses(reasons []string) bool {
	return a != nil && coversAll(a.Excused, reasons)
}

func coversAll(known, reasons []string) bool {
	return len(reasons) > 0 && !slices.ContainsFunc(reasons, func(r string) bool { return !slices.Contains(known, r) })
}

// cfgPartReasons names why a part failed on a device, with the detail cfgDeviceState gave. What the server itself found
// comes before anything the device reported.
func cfgPartReasons(rp *resolvedPart, rep *dcReport, detail string) []string {
	if rp != nil && rp.Problem != "" {
		rep = nil
	}
	return cfgFailReasons(detail, rep)
}

// cfgFailReasons names why a part failed: each failing setting with its detail, what failed for users (whoever they are:
// the next user with the same problem is no news), and the part's own detail when none of those says it. detail is the
// one shown; rep is nil when the server itself found the problem.
func cfgFailReasons(detail string, rep *dcReport) []string {
	out := []string{}
	add := func(kind, a, b string) {
		sum := sha256.Sum256([]byte(kind + "\x00" + strings.ToLower(a) + "\x00" + b))
		if h := hex.EncodeToString(sum[:16]); !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	said := false
	if rep != nil {
		text := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
		for _, k := range rep.Keys {
			if d := text(k, "detail"); text(k, "state") == "failed" {
				add("key", text(k, "key"), d)
				said = said || d == detail
			}
		}
		for _, u := range rep.Users {
			if d := text(u, "detail"); text(u, "state") == "failed" {
				add("user", "", d)
				// The agent puts the account in front, and cuts the whole at the same length as d.
				said = said || d != "" && (detail == d || strings.HasPrefix(text(u, "account")+": "+d, detail) && detail != "")
			}
		}
	}
	if !said && (detail != "" || len(out) == 0) {
		add("part", "", detail)
	}
	return out
}

// loadCfgAcks reads acknowledgments by device and part; cond limits them ("a.device_id = $1").
func (m *module) loadCfgAcks(ctx context.Context, cond string, args ...any) (map[int64]map[int64]*cfgAck, error) {
	rows, err := m.a.DB.Query(ctx, `select a.device_id, a.part_id, a.reasons, a.excused_reasons, a.note, a.acknowledged_at, u.name
		from configuration_acknowledgments a left join users u on u.id = a.acknowledged_by where `+cond, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[int64]*cfgAck{}
	for rows.Next() {
		var did, pid int64
		var a cfgAck
		if err := rows.Scan(&did, &pid, &a.Reasons, &a.Excused, &a.Note, &a.At, &a.By); err != nil {
			return nil, err
		}
		if out[did] == nil {
			out[did] = map[int64]*cfgAck{}
		}
		out[did][pid] = &a
	}
	return out, rows.Err()
}

// syncCfgAcks brings device_configurations.acknowledged in line after a device's reports or acknowledgments changed, and
// drops the acknowledgments of parts that applied. A part that now fails for another reason counts as failing from now on.
func syncCfgAcks(ctx context.Context, tx pgx.Tx, deviceID int64) error {
	rows, err := tx.Query(ctx, `select dc.acknowledged, a.reasons, `+dcReportCols+` from device_configurations dc
		left join configuration_acknowledgments a on a.device_id = dc.device_id and a.part_id = dc.part_id
		where dc.device_id = $1 and (dc.acknowledged or a.part_id is not null)`, deviceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type change struct {
		part     int64
		on, news bool
	}
	var changes []change
	var applied []int64
	for rows.Next() {
		var was bool
		var reasons []string
		rep, err := scanDCReport(rows.Scan, &was, &reasons)
		if err != nil {
			return err
		}
		ack := &cfgAck{Reasons: reasons}
		now := rep.State == "failed" && ack.covers(cfgFailReasons(rep.Detail, rep))
		if now != was {
			changes = append(changes, change{rep.PartID, now, rep.State == "failed" && !now && reasons != nil})
		}
		if rep.State == "applied" && reasons != nil {
			applied = append(applied, rep.PartID)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range changes {
		if _, err := tx.Exec(ctx, `update device_configurations set acknowledged = $3, state_since = case when $4 then now() else state_since end
			where device_id = $1 and part_id = $2`, deviceID, c.part, c.on, c.news); err != nil {
			return err
		}
	}
	if len(applied) > 0 {
		_, err = tx.Exec(ctx, `delete from configuration_acknowledgments where device_id = $1 and part_id = any($2)`, deviceID, applied)
	}
	return err
}

// cfgAckRequest is the body of both calls: on which devices, and which parts (empty: every one that applies).
type cfgAckRequest struct {
	DeviceIDs []int64 `json:"device_ids"`
	PartIDs   []int64 `json:"part_ids"`
	Note      string  `json:"note"`
	// Excuse, for acknowledging: whether the failures count against compliance no longer. Left out, that stays as it is.
	Excuse *bool `json:"excuse"`
}

type cfgAckDevice struct {
	cfgDevice
	name string
}

// readCfgAck reads the request and the devices in it that the technician may manage.
func (m *module) readCfgAck(r *http.Request) (id int64, name string, in cfgAckRequest, devs []cfgAckDevice, err error) {
	ctx := r.Context()
	if id, err = httpx.ID(r, "id"); err != nil {
		return
	}
	if err = m.cfgVisible(r, id); err != nil {
		return
	}
	if err = httpx.Decode(r, &in); err != nil {
		return
	}
	in.Note = cfgLine(in.Note, cfgAckNoteMax)
	switch {
	case len(in.DeviceIDs) == 0:
		err = httpx.BadRequest("device_ids is required")
		return
	case len(in.DeviceIDs) > 500 || len(in.PartIDs) > 500:
		err = httpx.BadRequest("at most 500 devices and parts at a time")
		return
	}
	if err = m.a.DB.QueryRow(ctx, `select name from configurations where id = $1`, id).Scan(&name); err != nil {
		err = notFoundErr(err, "configuration")
		return
	}
	args := []any{in.DeviceIDs}
	cond := access.FilterArgs(r, "d.client_id", &args, false)
	rows, err := m.a.DB.Query(ctx, `select d.id, d.client_id, `+deviceFolderSQL+`, `+deviceClassSQL+`, coalesce(d.agent_version, ''),
			coalesce(d.policy_overrides ? 'configurations', false), coalesce(d.display_name, d.hostname)
		from devices d where d.id = any($1) and `+cond+` order by d.id`, args...)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var d cfgAckDevice
		var folder *int64
		if err = rows.Scan(&d.id, &d.clientID, &folder, &d.class, &d.ver, &d.ownCfgs, &d.name); err != nil {
			return
		}
		d.folderID = deref64(folder)
		devs = append(devs, d)
	}
	rows.Close()
	if err = rows.Err(); err == nil && len(devs) == 0 {
		err = httpx.NotFound("device")
	}
	return
}

// cfgAckWhere names the devices of an audit entry: one by its name, more by their number.
func cfgAckWhere(devs []cfgAckDevice) string {
	if len(devs) == 1 {
		return devs[0].name
	}
	return fmt.Sprintf("%d devices", len(devs))
}

// POST /rmm/configurations/{id}/acknowledge {device_ids, part_ids?, note?, excuse?}
//
// Acknowledges what fails now. Reasons acknowledged earlier stay, so a part that alternates between two does not come back.
// With excuse, what fails now does not count against the devices' compliance either; false takes that back.
func (m *module) acknowledgeConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, name, in, devs, err := m.readCfgAck(r)
	if err != nil {
		return err
	}
	excuse := in.Excuse != nil && *in.Excuse
	if excuse {
		// The same permission and the same reason as excusing a device from a whole check.
		if u := auth.From(ctx); u != nil && !u.Can("devices.manage") {
			return httpx.Forbidden("excusing a failure from compliance needs the permission Manage devices")
		}
		if in.Note == "" {
			return httpx.BadRequest("note: say why the failure is excused from compliance")
		}
	}
	reports := map[int64]map[int64]*dcReport{}
	ids := make([]int64, len(devs))
	for i, d := range devs {
		ids[i], reports[d.id] = d.id, map[int64]*dcReport{}
	}
	rows, err := m.a.DB.Query(ctx, `select dc.device_id, `+dcReportCols+` from device_configurations dc where dc.configuration_id = $1 and dc.device_id = any($2)`, id, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var did int64
		rep, err := scanDCReport(rows.Scan, &did)
		if err != nil {
			return err
		}
		reports[did][rep.PartID] = rep
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	acks, err := m.loadCfgAcks(ctx, "a.configuration_id = $1 and a.device_id = any($2)", id, ids)
	if err != nil {
		return err
	}
	resolver, err := m.newCfgResolver(ctx)
	if err != nil {
		return err
	}
	var uid *int64
	if u := auth.From(ctx); u != nil && u.ID != 0 {
		uid = &u.ID
	}
	parts := 0
	var changed []cfgAckDevice
	for _, d := range devs {
		list, err := resolver.resolve(ctx, d.cfgDevice)
		if err != nil {
			return err
		}
		rc := configIn(list, id)
		if rc == nil {
			continue
		}
		failing := map[int64][]string{}
		for i := range rc.Parts {
			rp := &rc.Parts[i]
			if len(in.PartIDs) > 0 && !slices.Contains(in.PartIDs, rp.ID) {
				continue
			}
			rep := reports[d.id][rp.ID]
			state, detail := cfgDeviceState(rc, rp, rep)
			if state != "failed" {
				continue
			}
			reasons, ack := cfgPartReasons(rp, rep, detail), acks[d.id][rp.ID]
			// Without part_ids, a part that already is as asked keeps its own note.
			if len(in.PartIDs) == 0 && (in.Excuse == nil && ack.covers(reasons) || excuse && ack.excuses(reasons)) {
				continue
			}
			failing[rp.ID] = reasons
		}
		if len(failing) == 0 {
			continue
		}
		if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			for pid, reasons := range failing {
				// Without a new note, the one that says why an earlier reason is excused stays.
				if _, err := tx.Exec(ctx, `insert into configuration_acknowledgments as a(device_id, part_id, configuration_id, reasons, note, acknowledged_by, excused_reasons)
					values($1, $2, $3, $4, $5, $6, case when $8::boolean then $4::text[] else '{}' end)
					on conflict (device_id, part_id) do update set configuration_id = excluded.configuration_id,
						note = case when excluded.note = '' and $8::boolean is null and cardinality(a.excused_reasons) > 0 then a.note else excluded.note end,
						acknowledged_by = excluded.acknowledged_by, acknowledged_at = now(),
						reasons = (excluded.reasons || array(select x from unnest(a.reasons) x where not (x = any(excluded.reasons))))[1:$7],
						excused_reasons = case when $8::boolean is null then a.excused_reasons
							else (excluded.excused_reasons || array(select x from unnest(a.excused_reasons) x where not (x = any(excluded.reasons))))[1:$7] end`,
					d.id, pid, id, reasons, in.Note, uid, cfgAckReasonsMax, in.Excuse); err != nil {
					return err
				}
			}
			return syncCfgAcks(ctx, tx, d.id)
		}); err != nil {
			return err
		}
		m.evalConfigAlert(ctx, d.id)
		parts += len(failing)
		changed = append(changed, d)
	}
	if parts > 0 {
		summary := fmt.Sprintf("Acknowledged that the configuration %s fails on %s", name, cfgAckWhere(changed))
		if excuse {
			summary += ", and excused it from compliance"
		}
		if in.Note != "" {
			summary += ": " + in.Note
		}
		m.a.AuditMeta(r, "acknowledge", "configuration", id, 0, summary, cfgAckMeta(changed, in))
	}
	httpx.OK(w, map[string]any{"devices": len(changed), "parts": parts})
	return nil
}

func cfgAckMeta(devs []cfgAckDevice, in cfgAckRequest) map[string]any {
	ids := make([]int64, len(devs))
	for i, d := range devs {
		ids[i] = d.id
	}
	meta := map[string]any{"device_ids": ids, "part_ids": emptyIfNil(in.PartIDs)}
	if in.Excuse != nil {
		meta["excuse"] = *in.Excuse
	}
	return meta
}

// POST /rmm/configurations/{id}/unacknowledge {device_ids, part_ids?}
func (m *module) unacknowledgeConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, name, in, devs, err := m.readCfgAck(r)
	if err != nil {
		return err
	}
	parts := 0
	var changed []cfgAckDevice
	for _, d := range devs {
		n := 0
		if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `delete from configuration_acknowledgments where device_id = $1 and configuration_id = $2
				and (cardinality($3::bigint[]) = 0 or part_id = any($3))`, d.id, id, emptyIfNil(in.PartIDs))
			if err != nil {
				return err
			}
			n = int(tag.RowsAffected())
			return syncCfgAcks(ctx, tx, d.id)
		}); err != nil {
			return err
		}
		if n > 0 {
			m.evalConfigAlert(ctx, d.id)
			parts += n
			changed = append(changed, d)
		}
	}
	if parts > 0 {
		m.a.AuditMeta(r, "unacknowledge", "configuration", id, 0,
			fmt.Sprintf("Shows the failures of the configuration %s on %s again", name, cfgAckWhere(changed)), cfgAckMeta(changed, in))
	}
	httpx.OK(w, map[string]any{"devices": len(changed), "parts": parts})
	return nil
}
