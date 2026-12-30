package rmm

// The bitlocker part type (docs/agent-protocol.md section 16.40): BitLocker turned on automatically. No item is sent to
// the agent. This server watches what each device reports about its drives, queues the job a technician would
// (bitlocker.go), and writes the part's state itself.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

const (
	bitlockerPartType  = "bitlocker"
	bitlockerResumeJob = "bitlocker_resume"
	// bitlockerSuspendedFor is how long a drive stays suspended before the server resumes it (and the device must have
	// restarted): a firmware update suspends BitLocker on purpose.
	bitlockerSuspendedFor = 24 * time.Hour
)

func init() {
	cfgTypes[bitlockerPartType] = &cfgType{Name: bitlockerPartType, Label: "BitLocker", Scope: "machine", Stage: 3, serverSide: true,
		normalize: normalizeBitlockerPart, keys: fixedKeys("bitlocker:system")}
}

// cfgServerTypes is the part types this server applies itself: agents never report them.
func cfgServerTypes() []string {
	out := []string{}
	for _, n := range cfgTypeNames() {
		if cfgTypes[n].serverSide {
			out = append(out, n)
		}
	}
	return out
}

func normalizeBitlockerPart(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Method        *string `json:"method"`
		UsedSpaceOnly *bool   `json:"used_space_only"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	method := "XtsAes128"
	if in.Method != nil {
		method = *in.Method
	}
	if method != "XtsAes128" && method != "XtsAes256" {
		return nil, settingErr("settings.method", "must be XtsAes128 or XtsAes256")
	}
	return map[string]any{"method": method, "used_space_only": boolOr(in.UsedSpaceOnly, true)}, nil
}

// bitlockerFacts is what the server knows about a device's Windows drive.
type bitlockerFacts struct {
	Doc            *encryptionDoc // nil: nothing reported yet
	Online         bool
	SafeMode       bool
	CanEnable      bool // the connected agent has bitlocker_enable
	CanResume      bool // and bitlocker_resume
	Virtual        bool
	Escrow         bool       // the device's policy stores recovery keys here
	KeyStored      bool       // a recovery key of the Windows drive is stored here
	Running        bool       // a job turning BitLocker on or resuming it is queued or runs (a technician's may wait for an offline device)
	AwaitingReport bool       // such a job succeeded after the last report
	Failures       int        // automatic jobs that failed since the last one that worked
	LastFailed     time.Time  // when the newest of them ended
	LastError      string     // and why
	LastBoot       *time.Time // the device's last restart
	SuspendedSince *time.Time // when the server first saw the drive suspended
	Now            time.Time
	Force          bool // a technician chose Retry: no waiting after a failure
}

// bitlockerVerdict is the part's state on a device, and what to do about it.
type bitlockerVerdict struct {
	State, Detail  string // State "": nothing to say yet (the device shows as pending)
	Warnings       []string
	Action         string // "" | enable | resume
	SuspendedSince *time.Time
}

// bitlockerBackoff is how long the server waits after n failed automatic jobs in a row.
func bitlockerBackoff(n int) time.Duration {
	switch {
	case n <= 0:
		return 0
	case n == 1:
		return time.Hour
	case n == 2:
		return 4 * time.Hour
	}
	return 24 * time.Hour
}

// suspendedVolume finds the drive when BitLocker is set up on it but its protection is suspended: encrypted, with a TPM
// protector, and not protected.
func suspendedVolume(volumes []encryptionVolume, mount string) bool {
	for _, v := range volumes {
		if strings.EqualFold(v.MountPoint, mount) && v.Status == "fully_encrypted" && v.Protection != "on" {
			return slices.ContainsFunc(v.Protectors, func(p string) bool { return strings.HasPrefix(p, "tpm") })
		}
	}
	return false
}

// decideBitlocker works out a part's state from the facts. With report, nothing is done: the state only says whether
// BitLocker is on.
func decideBitlocker(f bitlockerFacts, report bool) bitlockerVerdict {
	if f.Doc == nil {
		return bitlockerVerdict{}
	}
	if !f.Doc.Supported {
		return bitlockerVerdict{State: "not_applicable", Detail: nonEmpty(f.Doc.Reason, "The device does not report BitLocker")}
	}
	r := f.Doc.Readiness
	if r == nil {
		return bitlockerVerdict{State: "unsupported", Detail: "The agent on this device cannot turn BitLocker on; update it"}
	}
	waiting := f.LastFailed.Add(bitlockerBackoff(f.Failures))
	held := !f.Force && f.Failures > 0 && f.Now.Before(waiting)
	if f.Doc.suspended() {
		v := bitlockerVerdict{SuspendedSince: f.SuspendedSince}
		if v.SuspendedSince == nil {
			v.SuspendedSince = &f.Now
		}
		base := "BitLocker is suspended on " + r.MountPoint
		switch {
		case report:
			v.State, v.Detail = "differs", base
		case f.Running && !f.Online:
			v.State, v.Detail = "waiting_network", base+". It is turned back on when the device is online"
		case f.Running || f.AwaitingReport:
			v.State, v.Detail = "in_progress", base+" and is being turned back on"
		case !f.KeyStored:
			v.State, v.Detail = "failed", base+", and no recovery key for it is stored here. Resume it on the device once its key is stored"
		case f.LastBoot == nil || f.LastBoot.Before(*v.SuspendedSince) || f.Now.Sub(*v.SuspendedSince) < bitlockerSuspendedFor:
			v.State, v.Detail = "waiting_restart", base+". It is turned back on once the device has restarted and a day has passed"
		case held:
			v.State, v.Detail = "failed", base+", and turning it back on failed: "+f.LastError
		case !f.Online:
			v.State, v.Detail = "waiting_network", base+". It is turned back on when the device is online"
		case f.SafeMode || !f.CanResume:
			v.State, v.Detail = "failed", base+", and this agent cannot resume it. Update the agent"
		default:
			v.State, v.Detail, v.Action = "in_progress", base+" and is being turned back on", "resume"
		}
		return v
	}
	switch r.State {
	case "protected":
		v := bitlockerVerdict{State: "applied", Detail: "BitLocker is on for " + r.MountPoint}
		if !f.KeyStored {
			v.Warnings = []string{"No recovery key for " + r.MountPoint + " is stored here"}
		}
		return v
	case "in_progress":
		return bitlockerVerdict{State: "in_progress", Detail: r.MountPoint + " is being encrypted"}
	case "pending_restart":
		return bitlockerVerdict{State: "waiting_restart", Detail: "Encryption of " + r.MountPoint + " starts after the next restart"}
	}
	// Off, and either ready or blocked.
	fail := firstFailure(r.Checks)
	if fail != nil && (fail.ID == "edition" || fail.ID == "tpm" && f.Virtual) {
		// Nothing a retry or a technician's click fixes; the compliance check still counts the drive as not encrypted.
		return bitlockerVerdict{State: "not_applicable", Detail: strings.TrimSpace(fail.Detail + " " + fail.Fix)}
	}
	if report {
		return bitlockerVerdict{State: "differs", Detail: "BitLocker is off for " + r.MountPoint}
	}
	switch {
	case f.Running && !f.Online:
		return bitlockerVerdict{State: "waiting_network", Detail: "BitLocker is turned on when the device is online"}
	case f.Running:
		return bitlockerVerdict{State: "in_progress", Detail: "BitLocker is being turned on for " + r.MountPoint}
	case f.AwaitingReport:
		return bitlockerVerdict{State: "in_progress", Detail: "BitLocker was turned on for " + r.MountPoint + "; waiting for the device to report"}
	case !r.Ready:
		if fail != nil {
			return bitlockerVerdict{State: "failed", Detail: strings.TrimSpace(fail.Label + ": " + fail.Detail + " " + fail.Fix)}
		}
		return bitlockerVerdict{State: "failed", Detail: "BitLocker cannot be turned on for " + r.MountPoint + " yet"}
	case !f.Escrow:
		return bitlockerVerdict{State: "failed", Detail: "The device's policy does not store recovery keys here. " +
			`Turn on "Store BitLocker recovery keys" under Agent and tray in the device's policy`}
	case held:
		return bitlockerVerdict{State: "failed", Detail: "Turning BitLocker on failed: " + f.LastError}
	case !f.Online:
		return bitlockerVerdict{State: "waiting_network", Detail: "BitLocker is turned on when the device is online"}
	case f.SafeMode:
		return bitlockerVerdict{State: "unsupported", Detail: "The agent runs in safe mode, which never turns BitLocker on"}
	case !f.CanEnable:
		return bitlockerVerdict{State: "unsupported", Detail: "The agent on this device cannot turn BitLocker on; update it"}
	}
	return bitlockerVerdict{State: "in_progress", Detail: "BitLocker is being turned on for " + r.MountPoint, Action: "enable"}
}

// bitlockerPart is a bitlocker part that takes effect on a device, with its configuration.
type bitlockerPart struct {
	rc *resolvedConfig
	rp *resolvedPart
}

func (ep *effectivePolicy) bitlockerParts() []bitlockerPart {
	var out []bitlockerPart
	for i := range ep.Configs {
		for j := range ep.Configs[i].Parts {
			if rp := &ep.Configs[i].Parts[j]; rp.Type == bitlockerPartType && rp.Active() {
				out = append(out, bitlockerPart{&ep.Configs[i], rp})
			}
		}
	}
	return out
}

// evalBitlocker brings a device's bitlocker parts up to date: their states, and the job when one is due. force skips the
// wait after a failure (Retry). It reports whether any part applies to the device.
func (m *module) evalBitlocker(ctx context.Context, deviceID int64, force bool) (bool, error) {
	ep, err := m.cachedPolicy(ctx, deviceID)
	if err != nil {
		return false, err
	}
	parts := ep.bitlockerParts()
	kept := []int64{}
	if len(parts) > 0 {
		dev, err := m.deviceBrief(ctx, deviceID)
		if err != nil {
			return false, err
		}
		facts, err := m.bitlockerFacts(ctx, deviceID, dev.Approval == "approved")
		if err != nil {
			return false, err
		}
		facts.Force = force
		for _, p := range parts {
			v := decideBitlocker(facts, p.rc.Mode == "report")
			if v.State == "" {
				continue
			}
			if v.Action != "" {
				if err := m.actOnBitlocker(ctx, dev, p, facts.Doc.Readiness.MountPoint, v.Action); err != nil {
					var he *httpx.Error
					if !errors.As(err, &he) {
						return true, err
					}
					v.State, v.Detail = "failed", he.Message
				} else {
					facts.Running = true
				}
			}
			if err := m.saveBitlockerState(ctx, deviceID, p, v); err != nil {
				return true, err
			}
			kept = append(kept, p.rp.ID)
		}
	}
	tag, err := m.a.DB.Exec(ctx, `delete from device_configurations where device_id = $1 and type = $2 and not (part_id = any($3))`,
		deviceID, bitlockerPartType, kept)
	if err != nil {
		return len(parts) > 0, err
	}
	if len(kept) > 0 {
		if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error { return syncCfgAcks(ctx, tx, deviceID) }); err != nil {
			return true, err
		}
	}
	if len(kept) > 0 || tag.RowsAffected() > 0 {
		m.evalConfigAlert(ctx, deviceID)
	}
	return len(parts) > 0, nil
}

func (m *module) bitlockerFacts(ctx context.Context, deviceID int64, approved bool) (bitlockerFacts, error) {
	f := bitlockerFacts{Now: time.Now()}
	var raw, keys []byte
	var reportedAt, lastDone, lastFailed *time.Time
	var lastError *string
	err := m.a.DB.QueryRow(ctx, `select d.encryption, d.encryption_at, d.is_virtual, d.last_boot_at,
			coalesce((select dc.keys from device_configurations dc where dc.device_id = d.id and dc.type = $2 order by dc.updated_at desc limit 1), '[]'),
			exists(select 1 from recovery_keys k where k.device_id = d.id and k.active
				and upper(k.mount_point) = upper(coalesce(d.encryption -> 'readiness' ->> 'mount_point', ''))),
			exists(select 1 from jobs j where j.device_id = d.id and j.kind in ($3, $4) and j.status in ('queued', 'sent', 'running')),
			(select max(j.finished_at) from jobs j where j.device_id = d.id and j.kind in ($3, $4) and j.status = 'success')
		from devices d where d.id = $1`, deviceID, bitlockerPartType, bitlockerJobKind, bitlockerResumeJob).
		Scan(&raw, &reportedAt, &f.Virtual, &f.LastBoot, &keys, &f.KeyStored, &f.Running, &lastDone)
	if err != nil {
		return f, notFoundErr(err, "device")
	}
	if reportedAt != nil {
		var doc encryptionDoc
		if json.Unmarshal(raw, &doc) == nil {
			f.Doc = &doc
		}
		f.AwaitingReport = lastDone != nil && lastDone.After(*reportedAt)
	}
	var stored []struct {
		SuspendedSince *time.Time `json:"suspended_since"`
	}
	if json.Unmarshal(keys, &stored) == nil && len(stored) > 0 {
		f.SuspendedSince = stored[0].SuspendedSince
	}
	// A job that expired because the device went offline is not a failure: it is queued again when the device is back.
	if err := m.a.DB.QueryRow(ctx, `select count(*), max(finished_at), (array_agg(coalesce(nullif(error, ''), 'the job did not finish') order by id desc))[1]
		from jobs j where j.device_id = $1 and j.kind in ($2, $3) and j.source = 'policy' and j.status in ('failed', 'timeout', 'canceled')
			and j.finished_at > coalesce($4::timestamptz, '-infinity') and j.finished_at > now() - interval '30 days'`,
		deviceID, bitlockerJobKind, bitlockerResumeJob, lastDone).Scan(&f.Failures, &lastFailed, &lastError); err != nil {
		return f, err
	}
	if lastFailed != nil {
		f.LastFailed, f.LastError = *lastFailed, cutRunes(cfgLine(deref(lastError), 400), 400)
	}
	if c := m.hub.get(deviceID); c != nil && approved {
		f.Online, f.SafeMode = true, c.safeMode
		f.CanEnable, f.CanResume = c.caps[bitlockerJobKind], c.caps[bitlockerResumeJob]
	}
	escrow, err := m.escrowAllowed(ctx, deviceID)
	if err != nil {
		return f, err
	}
	f.Escrow = escrow
	return f, nil
}

// actOnBitlocker queues the job a verdict asks for.
func (m *module) actOnBitlocker(ctx context.Context, dev *deviceBrief, p bitlockerPart, mount, action string) error {
	var jobID int64
	var summary, kind string
	var err error
	ref := fmt.Sprintf("configuration:%d", p.rc.ID)
	if action == "resume" {
		kind = "device.bitlocker_resume"
		summary = fmt.Sprintf("Started turning suspended BitLocker protection back on for %s on %s", mount, dev.Name)
		jobID, err = m.createJob(ctx, jobSpec{DeviceID: dev.ID, Kind: bitlockerResumeJob, Name: "Resume BitLocker (" + mount + ")",
			Payload: map[string]any{"mount_point": mount}, Source: "policy", SourceRef: ref, Timeout: 300, ExpiresIn: 15 * time.Minute})
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return nil // already on its way
		}
	} else {
		kind = "device.bitlocker_enable"
		method, _ := p.rp.Settings["method"].(string)
		used, _ := p.rp.Settings["used_space_only"].(bool)
		var started *bitlockerStarted
		if started, err = m.startBitLocker(ctx, dev, bitlockerRequest{EncryptionMethod: method, UsedSpaceOnly: &used, Auto: true, SourceRef: ref}); err == nil {
			jobID, summary = started.JobID, started.Summary
		}
	}
	if err != nil {
		return err
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: dev.ClientID, DeviceID: dev.ID, Kind: kind, Severity: "info",
		Message: summary + ", as the configuration " + p.rc.Name + " asks", Data: map[string]any{"job_id": jobID, "configuration_id": p.rc.ID}})
	return nil
}

func (m *module) saveBitlockerState(ctx context.Context, deviceID int64, p bitlockerPart, v bitlockerVerdict) error {
	key := map[string]any{"key": "bitlocker:system", "state": v.State, "detail": v.Detail}
	if v.SuspendedSince != nil {
		key["suspended_since"] = v.SuspendedSince
	}
	kj, _ := json.Marshal([]map[string]any{key})
	wj, _ := json.Marshal(emptyIfNil(v.Warnings))
	_, err := m.a.DB.Exec(ctx, `insert into device_configurations(device_id, part_id, configuration_id, revision, type, state, detail, warnings, keys,
			applied_at, checked_at, mode, pilot)
		values($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb, $9::text::jsonb, case when $6 = 'applied' then now() end, now(), $10, $11)
		on conflict (device_id, part_id) do update set configuration_id = excluded.configuration_id, revision = excluded.revision, type = excluded.type,
			state_since = case when device_configurations.state = excluded.state then device_configurations.state_since else now() end,
			applied_at = case when excluded.state = 'applied' then coalesce(device_configurations.applied_at, now()) end,
			state = excluded.state, detail = excluded.detail, warnings = excluded.warnings, keys = excluded.keys, checked_at = now(),
			mode = excluded.mode, pilot = excluded.pilot, updated_at = now()`,
		deviceID, p.rp.ID, p.rc.ID, p.rc.Revision, bitlockerPartType, v.State, cutRunes(v.Detail, 500), string(wj), string(kj), p.rc.Mode, p.rc.Pilot)
	return err
}

// noteEncryptionReport looks at a device's bitlocker parts again after it reported its drives.
func (m *module) noteEncryptionReport(ctx context.Context, deviceID int64) {
	var any bool
	if m.a.DB.QueryRow(ctx, bitlockerInUse).Scan(&any) != nil || !any {
		return
	}
	c := m.hub.get(deviceID)
	force := c != nil && c.takeBitlockerForce(time.Now())
	if _, err := m.evalBitlocker(ctx, deviceID, force); err != nil {
		slog.Warn("bitlocker by configuration", "device", deviceID, "err", err)
	}
}

const bitlockerInUse = `select exists(select 1 from configuration_parts where type = 'bitlocker')
	or exists(select 1 from configuration_everyone_parts where type = 'bitlocker')
	or exists(select 1 from device_configurations where type = 'bitlocker')`

// sweepBitlocker runs every minute: devices whose drive is not in the wanted state, whose configuration changed, or that
// were not looked at for a while. A device's own report is handled as it arrives (noteEncryptionReport).
func (m *module) sweepBitlocker(ctx context.Context) {
	var any bool
	if err := m.a.DB.QueryRow(ctx, bitlockerInUse).Scan(&any); err != nil || !any {
		return
	}
	// Any policy change may add the part to a device or take it away: then every device in reach is looked at.
	changed := m.policies.changedSince(&m.bitlocker.gen)
	rows, err := m.a.DB.Query(ctx, `select d.id, dc.n is not null from devices d
		left join lateral (select count(*) as n, bool_or(dc.updated_at < now() - interval '6 hours'
				or dc.revision is distinct from case when c.rollout_stage = 'pilot' and not dc.pilot then c.everyone_revision else c.revision end
				or d.online and dc.state not in ('applied', 'not_applicable', 'differs')) as due
			from device_configurations dc join configurations c on c.id = dc.configuration_id
			where dc.device_id = d.id and dc.type = 'bitlocker' having count(*) > 0) dc on true
		where d.approval = 'approved' and d.os_family = 'windows' and case when dc.n is not null then $1 or dc.due
			else d.encryption_at is not null and exists(select 1 from configurations c
				where (exists(select 1 from configuration_parts p where p.configuration_id = c.id and p.type = 'bitlocker')
						or exists(select 1 from configuration_everyone_parts p where p.configuration_id = c.id and p.type = 'bitlocker'))
					and (c.device_class = 'all' or (c.device_class = 'server') = coalesce(d.role = 'server', false))
					and (c.all_clients or exists(select 1 from configuration_clients cc where cc.configuration_id = c.id and cc.client_id = d.client_id))) end
		order by d.id`, changed)
	if err != nil {
		slog.Warn("bitlocker by configuration", "err", err)
		return
	}
	type cand struct {
		id    int64
		known bool
	}
	var cands []cand
	for rows.Next() {
		var c cand
		if rows.Scan(&c.id, &c.known) == nil {
			cands = append(cands, c)
		}
	}
	rows.Close()
	if changed || m.bitlocker.none == nil {
		m.bitlocker.none = map[int64]time.Time{}
	}
	for _, c := range cands {
		// A device in reach whose policy does not apply the part is asked again after a while, not every minute.
		if at, ok := m.bitlocker.none[c.id]; ok && !c.known && time.Since(at) < 15*time.Minute {
			continue
		}
		applies, err := m.evalBitlocker(ctx, c.id, false)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("bitlocker by configuration", "device", c.id, "err", err)
			continue
		}
		if applies {
			delete(m.bitlocker.none, c.id)
		} else {
			m.bitlocker.none[c.id] = time.Now()
		}
	}
}

// bitlockerSweep is what the sweep remembers between passes (only its own goroutine uses it).
type bitlockerSweep struct {
	gen  int64               // the policy cache generation it last saw
	none map[int64]time.Time // devices the part does not apply to, and when that was found
}
