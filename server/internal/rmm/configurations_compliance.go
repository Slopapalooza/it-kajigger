package rmm

// What the compliance check "Configurations" (internal/compliance) reads: the configurations each device should have by
// its policies, compared with what its agent reported.

import (
	"context"
	"errors"
	"log/slog"
	"slices"

	"kajigger/internal/app"
	"kajigger/internal/compliance"
)

func init() {
	compliance.ConfigurationsOf = func(ctx context.Context, a *app.App, ids []int64) (map[int64]compliance.Configurations, error) {
		return get(a).complianceConfigurations(ctx, ids)
	}
}

func (m *module) complianceConfigurations(ctx context.Context, ids []int64) (map[int64]compliance.Configurations, error) {
	rows, err := m.a.DB.Query(ctx, `select d.id, d.client_id, `+deviceFolderSQL+`, `+deviceClassSQL+`, coalesce(d.agent_version, ''),
			coalesce(d.policy_overrides ? 'configurations', false)
		from devices d where d.id = any($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var devs []cfgDevice
	for rows.Next() {
		var d cfgDevice
		var folder *int64
		if err := rows.Scan(&d.id, &d.clientID, &folder, &d.class, &d.ver, &d.ownCfgs); err != nil {
			return nil, err
		}
		d.folderID = deref64(folder)
		devs = append(devs, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	reports := map[int64]map[int64]*dcReport{} // device -> part -> report
	rows, err = m.a.DB.Query(ctx, `select dc.device_id, `+dcReportCols+` from device_configurations dc where dc.device_id = any($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var did int64
		rep, err := scanDCReport(rows.Scan, &did)
		if err != nil {
			return nil, err
		}
		if reports[did] == nil {
			reports[did] = map[int64]*dcReport{}
		}
		reports[did][rep.PartID] = rep
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	acks, err := m.loadCfgAcks(ctx, "a.device_id = any($1)", ids)
	if err != nil {
		return nil, err
	}
	resolver, err := m.newCfgResolver(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]compliance.Configurations, len(devs))
	for _, d := range devs {
		list, err := resolver.resolve(ctx, d)
		if errors.Is(err, errPolicyUnread) {
			slog.Warn("compliance: configurations of a device", "device", d.id, "err", err)
			out[d.id] = compliance.Configurations{Unread: true}
			continue
		}
		if err != nil {
			return nil, err
		}
		out[d.id] = configurationProgress(list, reports[d.id], acks[d.id])
	}
	return out, nil
}

// configurationProgress sorts the configurations a device should have by how far it got with them. A part that waits only
// for people to sign in counts as applied: it has nothing left to do on the device until then, and an account nobody uses
// any more would keep it waiting for good. So does one that is not for this device, or that a stronger one overrides.
// Acknowledging a failure does not make a device compliant; excusing it as well does (configurations_ack.go). Only for
// BitLocker an acknowledged failure is left to the encryption check, which reports the same drive.
func configurationProgress(list []resolvedConfig, reports map[int64]*dcReport, acks map[int64]*cfgAck) compliance.Configurations {
	var out compliance.Configurations
	add := func(to *[]string, name string) {
		if !slices.Contains(*to, name) {
			*to = append(*to, name)
		}
	}
	for i := range list {
		rc := &list[i]
		if len(rc.Parts) == 0 {
			continue
		}
		out.Count++
		for j := range rc.Parts {
			rp := &rc.Parts[j]
			rep, ack := reports[rp.ID], acks[rp.ID]
			state, detail := cfgDeviceState(rc, rp, rep)
			switch {
			case state == "failed" && ack.excuses(cfgPartReasons(rp, rep, detail)):
				out.Excused = append(out.Excused, compliance.ExcusedFailure{ConfigurationID: rc.ID, Configuration: rc.Name, Part: rp.Label,
					Detail: detail, Reason: ack.Note, ByName: ack.By, At: ack.At})
			case state == "failed" && rp.Type == bitlockerPartType && rep != nil && rep.Acked:
			case state == "failed":
				add(&out.Failed, rc.Name)
			case state == "differs":
				add(&out.Differ, rc.Name)
			case state == "unsupported", state != "waiting_sign_in" && cfgStateGroup(state) == "waiting":
				add(&out.Waiting, rc.Name)
			}
		}
	}
	return out
}
